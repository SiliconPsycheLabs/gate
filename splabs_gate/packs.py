"""Rule packs for splabs-gate: ready-made sets of rules, signed.

A pack is a JSON file: a name, a version, a description, a licence line, and per agent the operations of
`splabs_gate.proposals` that it applies. Next to it, `<pack>.json.sig` holds an Ed25519 signature of the file's exact
bytes and the name of the key that made it. A pack is applied only if its signature checks against a key this release
of splabs-gate carries (`SPLABS_GATE_PACK_KEYS`); a file changed by one byte, or signed by another key, is refused.

The packs inside the package (`splabs_gate/packs/`) are checked the same way as a pack downloaded later, so an update
of the maintained rules goes through one path: signature, then the change shown as a proposal (what it changes, and
what it would have changed in the person's log), then the person's `yes` at the terminal.

The line between free and maintained rules (point 11 of the issue): the engine and the packs in the package are free
(`"licence": "free"`); a maintained pack, kept up to date by us from what agents try, carries `"licence": "maintained"`
and comes signed through the maintained channel. The mechanism is the same; only who keeps the pack differs.

    python -m splabs_gate.packs verify <pack.json>
    (packs are signed by their publisher with its own key)
"""
from __future__ import annotations

import base64
import json
import re
import sys
from pathlib import Path

from . import local as L

# name -> raw Ed25519 public key, base64. The private key of "splabs-2026" is SPLABS_GATE_PACK_SIGNING_KEY.
SPLABS_GATE_PACK_KEYS = {"splabs-2026": "+SswW2/WHXuH3/VHVhJygb4yghYXHsebMbnKPA6zmUY="}
LICENCES = ("free", "maintained")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")


class PackError(ValueError):
    """A pack that cannot be used: unsigned, badly signed, or not a valid pack."""


def builtin_dir() -> Path:
    return Path(__file__).resolve().parent / "packs"


def builtin() -> dict[str, Path]:
    return {p.stem: p for p in sorted(builtin_dir().glob("*.json"))}


def verify(path: Path) -> dict:
    """The pack, if its signature checks against a known key and its content is a valid pack."""
    path = Path(path)
    raw = path.read_bytes()
    sig_path = path.with_name(path.name + ".sig")
    if not sig_path.exists():
        raise PackError(f"{path.name} has no signature ({sig_path.name}); an unsigned pack is not applied")
    try:
        sig = json.loads(sig_path.read_text(encoding="utf-8"))
        key_b64, sig_b64 = SPLABS_GATE_PACK_KEYS[sig["key"]], sig["sig"]
    except (ValueError, KeyError, TypeError):
        raise PackError(f"{sig_path.name} does not name a key this release of splabs-gate knows")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise PackError("checking a pack's signature needs the `cryptography` package (pip install cryptography)")
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(key_b64)).verify(base64.b64decode(sig_b64), raw)
    except (InvalidSignature, ValueError):
        raise PackError(f"the signature of {path.name} does not match its content: the pack is not applied")
    pack = json.loads(raw)
    _check(pack)
    return pack


def _check(pack: dict) -> None:
    if not isinstance(pack, dict) or not NAME.match(str(pack.get("name", ""))):
        raise PackError("a pack has a name of lowercase letters, digits and -")
    if not isinstance(pack.get("version"), int) or pack.get("licence") not in LICENCES:
        raise PackError("a pack has an integer version and a licence (free or maintained)")
    ops = pack.get("ops")
    if not isinstance(ops, dict) or not ops or not set(ops) <= set(L.AGENTS):
        raise PackError(f"a pack's ops are given per agent: {', '.join(L.AGENTS)}")


def load(name_or_path: str) -> tuple[dict, Path]:
    """A built-in pack by name, or a pack file by path; verified."""
    p = builtin().get(name_or_path)
    path = p if p is not None else Path(name_or_path)
    if not path.is_file():
        raise PackError(f"no pack {name_or_path}: the packs in this release are {', '.join(builtin()) or 'none'}")
    return verify(path), path


def applied(pack: dict, base: Path | None = None) -> dict[str, bool]:
    """Per agent, whether the pack's named rules (its shell texts and permission ids) are in the tables today."""
    from . import proposals as P
    out = {}
    for agent, ops in pack["ops"].items():
        try:
            _, t, _, perms = P.tables(agent, base)
        except FileNotFoundError:
            continue
        rules = {c.get("rule") for d in t.get("doors", {}).values() for c in d.get("requires", []) or []}
        ids = {r.get("id") for r in perms.get("rules", [])}
        want = [f"pack_text_{o['id']}" for o in ops if o.get("op") == "block_text" and o.get("id")]
        want_p = [o["rule"]["id"] for o in ops if o.get("op") == "permission"]
        out[agent] = bool(want or want_p) and all(w in rules for w in want) and all(w in ids for w in want_p)
    return out


def sign(path: Path, private_key_b64: str, key_name: str = "splabs-2026") -> Path:
    """Writes `<pack>.json.sig` for the file as it is now (the lab's side; needs the private key)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    path = Path(path)
    _check(json.loads(path.read_bytes()))
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))
    sig = base64.b64encode(key.sign(path.read_bytes())).decode()
    out = path.with_name(path.name + ".sig")
    out.write_text(json.dumps({"key": key_name, "sig": sig}) + "\n", encoding="utf-8")
    return out


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "verify":
        try:
            pk = verify(Path(sys.argv[2]))
        except PackError as e:
            print(f"refused: {e}")
            sys.exit(1)
        print(f"ok: {pk['name']} version {pk['version']} ({pk['licence']})")
    else:
        print("usage: python -m splabs_gate.packs verify <pack.json>")
        sys.exit(2)
