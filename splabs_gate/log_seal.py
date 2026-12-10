"""Verify the sealed record of a gate's log, with the standard library only.

The gate keeps, per account, a chain of entries: each recorded action, each later addition to what it read, each change
a person made around the rules (a rule published, a role, an opening, a closing, a connector). Each entry holds the
hash of the one before it, so a change to any entry, or to any action row an entry seals, breaks the chain from there
on. The server signs the chain's head every hour (Ed25519); a customer who keeps those signed heads can prove any later
change on the server's side.

This module is the one definition of how an entry is hashed: the server seals with it and a customer verifies with it.

    python -m splabs_gate.log_seal export.ndjson

reads an export (one JSON object per line: `{"entry": ...}`, `{"action": ...}`, `{"anchor": ...}`, `{"key": ...}`)
and prints "verified, N entries, from A to B" or the first entry that fails. Signatures need the `cryptography`
package; without it the chain and the rows are still checked and the anchors are reported as not checked.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone

ZERO = "0" * 64

# The columns of a recorded action that are sealed, in the gate's log (gt_actions). `reads` is sealed as first written:
# what the gate read to decide; what comes after (how the action ended) is sealed as `addition` entries.
ACTION_FIELDS = ("id", "user_id", "session_id", "seq", "shape_id", "ts", "agent", "source", "ref", "kind", "door",
                 "operation", "container", "action", "action_text", "outcome", "reason", "rule", "table_name",
                 "table_version", "opening", "opened_by", "expect", "reads", "gate_state", "run_label", "created_at")


def stamp(t) -> str:
    """A time as the seal writes it: UTC, microseconds, a Z."""
    if isinstance(t, str):
        return t
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _plain(v):
    if isinstance(v, datetime):
        return stamp(v)
    if isinstance(v, uuid.UUID):
        return str(v)
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return v


def canon(obj) -> str:
    """The canonical JSON of a value: keys sorted, no spaces, UTF-8 kept, times as `stamp` writes them."""
    return json.dumps(_plain(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def action_body(row: dict, first_reads=...) -> dict:
    """The sealed body of a recorded action: its columns, with `reads` as first written when given."""
    body = {k: _plain(row.get(k)) for k in ACTION_FIELDS}
    if first_reads is not ...:
        body["reads"] = _plain(first_reads)
    return body


def entry_hash(e: dict) -> str:
    return sha(canon({"account": str(e["account"]), "seq": int(e["seq"]), "at": stamp(e["at"]), "kind": e["kind"],
                      "ref": e.get("ref"), "body_hash": e["body_hash"], "prev": e["prev"]}))


def anchor_message(a: dict) -> bytes:
    """What an anchor's signature covers: the account, the head's sequence and hash, and when it was signed."""
    return canon({"account": str(a["account"]), "seq": int(a["seq"]), "hash": a["hash"], "at": stamp(a["at"])}).encode()


def anchor_leaf(a: dict) -> str:
    """The leaf of a signed head in the hour's tree: its fields and its signature, and its second, post-quantum
    signature when the head carries one (heads signed before 2026-12-10 carry none, and their leaf is unchanged)."""
    leaf = {"account": str(a["account"]), "seq": int(a["seq"]), "hash": a["hash"], "at": stamp(a["at"]),
            "key_id": a["key_id"], "signature": a["signature"]}
    if a.get("pq_signature"):
        leaf.update(pq_key_id=a["pq_key_id"], pq_signature=a["pq_signature"])
    return sha(canon(leaf))


def merkle(leaves: list[str]) -> tuple[str, list[list]]:
    """The root of a tree over hex leaves (a parent is sha256 of its two children's hex, left then right; a node with
    no partner goes up as it is), and for each leaf the path to the root: a list of ["L" or "R", sibling]."""
    if not leaves:
        return "", []
    proofs: list[list] = [[] for _ in leaves]
    level = [(h, [i]) for i, h in enumerate(leaves)]
    while len(level) > 1:
        up = []
        for j in range(0, len(level), 2):
            if j + 1 == len(level):
                up.append(level[j])
                continue
            (lh, li), (rh, ri) = level[j], level[j + 1]
            for i in li:
                proofs[i].append(["R", rh])
            for i in ri:
                proofs[i].append(["L", lh])
            up.append((sha(lh + rh), li + ri))
        level = up
    return level[0][0], proofs


def root_of(leaf: str, proof: list) -> str:
    h = leaf
    for side, sib in proof or []:
        h = sha(sib + h) if side == "L" else sha(h + sib)
    return h


def check_signature(public_key_b64: str, message: bytes, signature_b64: str):
    """True or False; None when the `cryptography` package is not installed."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(base64.b64decode(signature_b64), message)
        return True
    except (InvalidSignature, ValueError):
        return False


PQ_ALGORITHM = "ML-DSA-65"        # FIPS 204; the second signature of a head, beside Ed25519


def check_pq_signature(public_key_b64: str, message: bytes, signature_b64: str):
    """The second signature of a head (ML-DSA-65, FIPS 204). True or False; None when the installed `cryptography`
    package cannot check it (ML-DSA needs version 50 or later)."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except ImportError:
        return None
    try:
        MLDSA65PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(base64.b64decode(signature_b64), message)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify(entries: list[dict], actions: dict | None = None, anchors: list[dict] | None = None,
           keys: dict | None = None, start: dict | None = None, additions: dict | None = None) -> dict:
    """Check one account's chain. `entries` in `seq` order; `actions` the action rows by id (as the export gives them),
    to check that each matches the body its entry sealed; `anchors` and `keys` (key id to public key) to check the
    signed heads; `start` the checkpoint the chain resumes from after retention (`seq` and `hash` of the last entry
    removed); `additions` (action id to what it read first and last) when the entries given are not the whole chain.
    An action row that carries `reads_first` (as an export gives it) is checked against it. Returns {"ok", "entries", "first", "last", "problems": [...], "anchors_checked", "pq_anchors_checked", "pq_anchors_not_checked", "rows_checked"}:
    the last two count the heads whose post-quantum signature was checked, and those that carry one this machine's
    library could not check."""
    problems: list[str] = []
    prev = start["hash"] if start else ZERO
    want = int(start["seq"]) + 1 if start else (int(entries[0]["seq"]) if entries else 0)
    heads = {}
    first_reads, last_reads = {}, {}
    if additions is None:
        for e in entries:
            if e["kind"] == "addition" and e.get("body"):
                b = json.loads(e["body"])
                first_reads.setdefault(e["ref"], b.get("before"))
                last_reads[e["ref"]] = b.get("reads")
    else:
        for ref, (fr, lr) in additions.items():
            first_reads[ref], last_reads[ref] = fr, lr
    for e in entries:
        seq = int(e["seq"])
        if seq != want:
            problems.append(f"entry {seq}: expected sequence {want} (an entry is missing or out of order)")
        if e["prev"] != prev:
            problems.append(f"entry {seq}: does not follow the entry before it")
        if e.get("body") is not None and sha(e["body"]) != e["body_hash"]:
            problems.append(f"entry {seq}: its body was changed")
        if entry_hash(e) != e["hash"]:
            problems.append(f"entry {seq}: its hash does not match its content")
        if e["kind"] == "action" and actions is not None:
            row = actions.get(e["ref"]) if e["ref"] in actions else actions.get(str(e["ref"]))
            if row is not None:
                fr = row["reads_first"] if "reads_first" in row else first_reads.get(e["ref"], row.get("reads"))
                if sha(canon(action_body(row, fr))) != e["body_hash"]:
                    problems.append(f"entry {seq}: action {e['ref']} differs from what was sealed")
                elif ("reads_first" not in row and e["ref"] in last_reads
                      and canon(row.get("reads")) != canon(last_reads[e["ref"]])):
                    problems.append(f"entry {seq}: action {e['ref']}: what it read changed without an entry")
        heads[seq] = e["hash"]
        prev, want = e["hash"], seq + 1
        if len(problems) > 50:
            break
    checked = pq_checked = pq_unread = 0
    end = int(entries[-1]["seq"]) if entries else None
    for a in anchors or []:
        seq = int(a["seq"])
        if seq in heads and heads[seq] != a["hash"]:
            problems.append(f"anchor at entry {seq}: the chain was changed after it was signed")
        elif end is not None and seq > end:
            problems.append(f"anchor at entry {seq}: the chain ends at entry {end} before this signed head: "
                            "entries were removed from its end")
        pk = (keys or {}).get(a["key_id"])
        if pk is None:
            problems.append(f"anchor at entry {seq}: unknown key {a['key_id']}")
            continue
        if a.get("root") and root_of(anchor_leaf(a), a.get("proof")) != a["root"]:
            problems.append(f"anchor at entry {seq}: not in the tree whose root was time-stamped")
        ok = check_signature(pk, anchor_message(a), a["signature"])
        if ok is False:
            problems.append(f"anchor at entry {seq}: the signature does not match")
        elif ok:
            checked += 1
        if a.get("pq_signature"):
            pq = (keys or {}).get(a.get("pq_key_id"))
            if pq is None:
                problems.append(f"anchor at entry {seq}: unknown post-quantum key {a.get('pq_key_id')}")
                continue
            ok = check_pq_signature(pq, anchor_message(a), a["pq_signature"])
            if ok is False:
                problems.append(f"anchor at entry {seq}: the post-quantum signature does not match")
            elif ok:
                pq_checked += 1
            else:
                pq_unread += 1
    rows = sum(1 for e in entries if e["kind"] == "action" and actions is not None
               and (e["ref"] in actions or str(e["ref"]) in actions))
    return {"ok": not problems, "entries": len(entries),
            "first": stamp(entries[0]["at"]) if entries else None, "last": stamp(entries[-1]["at"]) if entries else None,
            "problems": problems, "anchors_checked": checked, "pq_anchors_checked": pq_checked,
            "pq_anchors_not_checked": pq_unread, "rows_checked": rows}


def read_export(lines) -> dict:
    """An export, one JSON object per line, grouped by account."""
    out: dict = {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        o = json.loads(line)
        for kind in ("entry", "action", "anchor", "start"):
            if kind in o:
                x = o[kind]
                acc = out.setdefault(str(x.get("account") or x.get("user_id")),
                                     {"entries": [], "actions": {}, "anchors": [], "start": None})
                if kind == "entry":
                    acc["entries"].append(x)
                elif kind == "action":
                    acc["actions"][x["id"]] = x
                elif kind == "anchor":
                    acc["anchors"].append(x)
                else:
                    acc["start"] = x
        if "key" in o:
            out.setdefault("_keys", {})[o["key"]["key_id"]] = o["key"]["public_key"]
    return out


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: python -m splabs_gate.log_seal export.ndjson")
        return 2
    with open(argv[0], encoding="utf-8") as f:
        data = read_export(f)
    keys = data.pop("_keys", {})
    bad = 0
    for account, d in data.items():
        d["entries"].sort(key=lambda e: int(e["seq"]))
        r = verify(d["entries"], d["actions"], d["anchors"], keys, d["start"])
        if r["ok"]:
            print(f"{account}: verified, {r['entries']} entries, from {r['first']} to {r['last']}, "
                  f"{r['rows_checked']} action rows, {r['anchors_checked']} signed anchors"
                  + (f", {r['pq_anchors_checked']} with their post-quantum signature" if r["pq_anchors_checked"] else "")
                  + (f" ({r['pq_anchors_not_checked']} post-quantum signatures not checked: this machine's "
                     f"cryptography package has no ML-DSA)" if r["pq_anchors_not_checked"] else ""))
        else:
            bad += 1
            print(f"{account}: NOT verified")
            for p in r["problems"][:20]:
                print("  " + p)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
