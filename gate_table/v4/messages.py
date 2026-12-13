"""Official message standards read by the gate as field formats (4.11.0): banking (ISO 20022, SEPA, CBI, SWIFT MT103)
and clinical records (HL7 FHIR R4).

A field of a table may say `"message": "<standard>"`: the value must be a message written in that standard, valid
against the standard's own definition, and the field's `fields`, the tool's conditions, binds and `last_good` read the
message as named fields (`message(text, standard)` in CEL). The gate reads the message; it never changes it, never
completes it and never repairs it: a message that is not valid does not pass, with the reason.

What "valid" means, per standard (each check is in the standard or its official guidelines, none is ours):
- ISO 20022 (`pain.001.001.09`, `pacs.008.001.08`, `pain.008.001.08`, `camt.053.001.08`, `camt.054.001.08`) and the
  Italian CBI payment request (`CBIPaymentRequest.00.04.00`): the official XSD; then the rules an XSD cannot state and
  the standard does: every IBAN element is an IBAN (ISO 13616: a country of the IBAN registry, its length and BBAN
  structure, mod-97), every BIC element a BIC (ISO 9362, a country of ISO 3166), every currency of ISO 4217 with no
  more decimals than its minor unit, the number of transactions and the control sum of a header equal to its
  transactions, the total interbank settlement amount equal to the sum of the transactions, the opening balance of a
  statement plus its booked credits minus its booked debits equal to its closing balance.
- SEPA, `"sepa": true` on an ISO 20022 payment message (EPC implementation guidelines): every amount in euro, from 0.01 to
  999999999.99 with at most 2 decimals; every text in the Latin character set of SEPA; identifiers (message, payment,
  instruction, end to end) not starting or ending with `/` and without `//`; accounts written as IBAN; charge bearer
  SLEV; one unstructured remittance at most, never with a structured one; a direct debit with its mandate, its date of
  signature and the creditor's scheme identifier.
- SWIFT MT103 (`mt103`): the FIN blocks, block 4 in the order of the standard with its mandatory fields, each field in
  its format (16x, 6!n3!a15d, 4*35x, a BIC, a code of its list), the X character set, the value date a real day, the
  currency of ISO 4217 with its decimals, the charges rules between 71A, 71F and 71G, field 36 when the instructed
  currency differs; an account written as an IBAN of the registry is an IBAN.
- HL7 FHIR R4 (`fhir-r4`): the resource against the official StructureDefinitions (fhir.py).

Parsing is closed: no DTD, no entity, no network, no file, a size limit; a message that declares any of them does not
pass. Code lists (IBAN registry, ISO 4217, ISO 3166) and schemas are files of this package (`standards/`), read once.
"""
from __future__ import annotations

import json
import re
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from pathlib import Path

HERE = Path(__file__).resolve().parent / "standards"
MAX_BYTES = 5_000_000                                   # a message larger than this is not read

ISO20022 = {                                            # standard: (root element, namespace)
    "pain.001.001.09": ("CstmrCdtTrfInitn", "urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"),
    "pacs.008.001.08": ("FIToFICstmrCdtTrf", "urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"),
    "pain.008.001.08": ("CstmrDrctDbtInitn", "urn:iso:std:iso:20022:tech:xsd:pain.008.001.08"),
    "camt.053.001.08": ("BkToCstmrStmt", "urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"),
    "camt.054.001.08": ("BkToCstmrDbtCdtNtfctn", "urn:iso:std:iso:20022:tech:xsd:camt.054.001.08"),
    "CBIPaymentRequest.00.04.00": (None, "urn:CBI:xsd:CBIPaymentRequest.00.04.00"),
}
STANDARDS = tuple(ISO20022) + ("mt103", "fhir-r4")
SEPA_STANDARDS = ("pain.001.001.09", "pacs.008.001.08", "pain.008.001.08", "CBIPaymentRequest.00.04.00")


class Invalid(ValueError):
    """The message is not valid in its standard; the text is the reason the agent reads."""


@lru_cache(maxsize=1)
def codes():
    return json.loads((HERE / "codes.json").read_text(encoding="utf-8"))


# ---------------------------------------------------------------- the formats of one value: IBAN, BIC, currency, country

def _bban_regex(spec):
    out = ""
    for n, fixed, kind in re.findall(r"(\d+)(!?)([nac])", spec):
        cls = {"n": "[0-9]", "a": "[A-Z]", "c": "[A-Za-z0-9]"}[kind]
        out += cls + ("{%s}" % n if fixed else "{1,%s}" % n)
    return re.compile(out)


@lru_cache(maxsize=None)
def _bban(country):
    spec = codes()["iban_bban"].get(country)
    return _bban_regex(spec) if spec else None


def iban_ok(v):
    """ISO 13616, electronic format: a country of the IBAN registry, 2 check digits, the BBAN of that country (its
    length and structure), mod 97 equal to 1. Spaces, lower-case country letters and other separators are not the
    electronic format and do not pass."""
    if not isinstance(v, str) or not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Za-z0-9]{1,30}", v):
        return False
    rx = _bban(v[:2])
    if rx is None or not rx.fullmatch(v[4:]):
        return False
    digits = "".join(str(int(c, 36)) for c in (v[4:] + v[:4]).upper())
    return int(digits) % 97 == 1


def bic_ok(v):
    """ISO 9362: 4 letters or digits (the party), a country of ISO 3166, 2 letters or digits (the location), and
    optionally 3 for the branch: 8 or 11 characters, capital letters."""
    m = isinstance(v, str) and re.fullmatch(r"[A-Z0-9]{4}([A-Z]{2})[A-Z0-9]{2}([A-Z0-9]{3})?", v)
    return bool(m) and m.group(1) in _countries()


@lru_cache(maxsize=1)
def _countries():
    return frozenset(codes()["countries"])


def currency_ok(v):
    """ISO 4217: a code of List One."""
    return isinstance(v, str) and v in codes()["currencies"]


def country_ok(v):
    """ISO 3166-1 alpha-2 (and XK)."""
    return isinstance(v, str) and v in _countries()


def _decimals(text):
    return len(text.split(".", 1)[1]) if "." in text else 0


# ---------------------------------------------------------------- the SEPA character set (EPC basic Latin)

SEPA_TEXT = re.compile(r"[A-Za-z0-9/\-?:().,'+ ]*")
SEPA_ID = re.compile(r"(?!/)(?!.*//)(?!.*/$)[A-Za-z0-9/\-?:().,'+ ]{1,35}")


def sepa_text_ok(v):
    return isinstance(v, str) and bool(SEPA_TEXT.fullmatch(v))


# ---------------------------------------------------------------- reading a message

def read(standard, value, sepa=False):
    """The named fields of a message, or Invalid with the reason. Read once per (standard, value, sepa)."""
    if standard == "fhir-r4":
        from_dict = isinstance(value, dict)
        key = json.dumps(value, sort_keys=True) if from_dict else value
        if not isinstance(key, str):
            raise Invalid("a FHIR resource is a JSON object, or its text")
        return _read_cached(standard, key, False)
    if not isinstance(value, str):
        raise Invalid(f"a {standard} message is text")
    return _read_cached(standard, value, bool(sepa))


@lru_cache(maxsize=256)
def _read_cached(standard, text, sepa):
    if len(text.encode("utf-8", "surrogatepass")) > MAX_BYTES:
        raise Invalid(f"the message is larger than {MAX_BYTES} bytes")
    if standard in ISO20022:
        return _read_xml(standard, text, sepa)
    if standard == "mt103":
        if sepa:
            raise Invalid("the SEPA rules apply to ISO 20022 payment messages, not to mt103")
        return _read_mt103(text)
    if standard == "fhir-r4":
        try:
            from . import fhir
        except ImportError:
            import fhir
        return fhir.read(text)
    raise Invalid(f"{standard} is not a standard the gate reads")


@lru_cache(maxsize=None)
def _schema(standard):
    from lxml import etree
    return etree.XMLSchema(etree.parse(str(HERE / f"{standard}.xsd"), _parser()))


def _parser():
    from lxml import etree
    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False,
                           huge_tree=False, remove_blank_text=False)


def _local(el):
    return el.tag.split("}", 1)[1] if isinstance(el.tag, str) and "}" in el.tag else el.tag


def _read_xml(standard, text, sepa):
    from lxml import etree
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
        raise Invalid("a message with a DOCTYPE or an ENTITY is not read")
    try:
        root = etree.fromstring(text.encode("utf-8"), _parser())
    except (etree.XMLSyntaxError, ValueError) as e:
        raise Invalid(f"not well-formed XML: {str(e).splitlines()[0][:120]}") from None
    rootname, ns = ISO20022[standard]
    if etree.QName(root).namespace != ns:
        raise Invalid(f"the message is not in the namespace of {standard} ({ns})")
    schema = _schema(standard)
    if not schema.validate(root):
        err = schema.error_log.last_error
        raise Invalid(f"not valid against the {standard} schema, line {err.line}: "
                      f"{re.sub(r'{[^}]*}', '', err.message)[:200]}")
    body = root if rootname is None else root[0]
    _common_checks(root)
    view = {"pain.001.001.09": _pain001, "CBIPaymentRequest.00.04.00": _pain001, "pain.008.001.08": _pain008,
            "pacs.008.001.08": _pacs008, "camt.053.001.08": _camt, "camt.054.001.08": _camt}[standard](body)
    view = {"standard": standard, **view}
    if sepa:
        if standard not in SEPA_STANDARDS:
            raise Invalid(f"the SEPA rules apply to payment messages, not to {standard}")
        _sepa_checks(root, standard, view)
    return view


def _common_checks(root):
    """The rules of ISO 13616, ISO 9362 and ISO 4217 on every element that carries them."""
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        name = _local(el)
        txt = (el.text or "").strip()
        if name == "IBAN" and not iban_ok(txt):
            raise Invalid(f"{_path(el)}: {txt} is not an IBAN (ISO 13616: country, length, check digits)")
        if name in ("BICFI", "BIC", "AnyBIC", "BICOrBEI") and not bic_ok(txt):
            raise Invalid(f"{_path(el)}: {txt} is not a BIC (ISO 9362)")
        if "Ccy" in el.attrib:
            c = el.attrib["Ccy"]
            if not currency_ok(c):
                raise Invalid(f"{_path(el)}: {c} is not a currency of ISO 4217")
            minor = codes()["currencies"][c]
            if minor is not None and _decimals(txt) > minor:
                raise Invalid(f"{_path(el)}: {txt} has more decimals than {c} allows ({minor})")
        if name in ("Ccy", "AcctCcy") and len(el) == 0 and not currency_ok(txt):
            raise Invalid(f"{_path(el)}: {txt} is not a currency of ISO 4217")
        if name == "Ctry" and len(el) == 0 and not country_ok(txt):
            raise Invalid(f"{_path(el)}: {txt} is not a country of ISO 3166")


def _path(el):
    parts = []
    while el is not None and isinstance(el.tag, str):
        parts.append(_local(el))
        el = el.getparent()
    return "/".join(reversed(parts[:-1])) or _local(el)


def _kid(el, *names):
    """The element reached by local names, or None."""
    for n in names:
        if el is None:
            return None
        el = next((c for c in el if isinstance(c.tag, str) and _local(c) == n), None)
    return el


def _kids(el, name):
    return [c for c in el if isinstance(c.tag, str) and _local(c) == name] if el is not None else []


def _txt(el, *names):
    e = _kid(el, *names) if names else el
    return e.text.strip() if e is not None and e.text is not None else None


def _amount(el):
    """(number, currency, text) of an amount element."""
    if el is None:
        return None, None, None
    t = (el.text or "").strip()
    return float(Decimal(t)), el.attrib.get("Ccy"), t


def _num(t):
    try:
        return Decimal(t)
    except (InvalidOperation, TypeError):
        return None


def _party(el, prefix):
    """name, iban, account, bic of a party, its account and its agent (`Cdtr`, `CdtrAcct`, `CdtrAgt`)."""
    acct = _kid(el, prefix + "Acct", "Id")
    role = {"Cdtr": "creditor", "Dbtr": "debtor"}[prefix]
    return {f"{role}_name": _txt(el, prefix, "Nm") or _txt(el, prefix, "Pty", "Nm"),
            f"{role}_iban": _txt(acct, "IBAN"),
            f"{role}_account": _txt(acct, "IBAN") or _txt(acct, "Othr", "Id"),
            f"{role}_bic": _txt(el, prefix + "Agt", "FinInstnId", "BICFI") or _txt(el, prefix + "Agt", "FinInstnId", "BIC")}


def _ultimate(*els, tag, role):
    """The ultimate party (`UltmtCdtr`, `UltmtDbtr`) of the first element that names one: its name and its
    identifier (BIC, LEI or another id, as written). An ultimate party has no account; a rule compares it with the
    party the money goes to or comes from (4.12.1)."""
    u = next((x for x in (_kid(e, tag) for e in els) if x is not None), None)
    ident = None
    if u is not None:
        ident = (_txt(u, "Id", "OrgId", "AnyBIC") or _txt(u, "Id", "OrgId", "LEI") or _txt(u, "Id", "OrgId", "Othr", "Id")
                 or _txt(u, "Id", "PrvtId", "Othr", "Id"))
    return {f"ultimate_{role}_name": _txt(u, "Nm") if u is not None else None, f"ultimate_{role}_id": ident}


def _remittance(tx):
    r = _kid(tx, "RmtInf")
    if r is None:
        return None
    parts = [(_txt(u) or "") for u in _kids(r, "Ustrd")]
    for s in _kids(r, "Strd"):
        ref = _txt(s, "CdtrRefInf", "Ref")
        if ref:
            parts.append(ref)
    return "\n".join(parts) if parts else None


def _totals(header, txs, what):
    n = _txt(header, "NbOfTxs")
    if n is not None and int(n) != len(txs):
        raise Invalid(f"{what}: NbOfTxs says {n}, the message carries {len(txs)} transactions")
    cs = _txt(header, "CtrlSum")
    if cs is not None:
        total = sum((Decimal(t["_amount_text"]) for t in txs), Decimal(0))
        if Decimal(cs) != total:
            raise Invalid(f"{what}: CtrlSum says {cs}, the transactions add up to {total}")


def _finish(txs):
    for t in txs:
        t.pop("_amount_text", None)
    return txs


def _sum(txs):
    return float(sum((Decimal(str(t["amount"])) for t in txs), Decimal(0)))


def _pain001(body):
    grp = _kid(body, "GrpHdr")
    txs = []
    for p in _kids(body, "PmtInf"):
        ptx = []
        for tx in _kids(p, "CdtTrfTxInf"):
            amt = _kid(tx, "Amt", "InstdAmt")
            n, ccy, text = _amount(amt)
            ptx.append({"payment_info_id": _txt(p, "PmtInfId"),
                        "requested_date": _txt(p, "ReqdExctnDt", "Dt") or _txt(p, "ReqdExctnDt"),
                        **_party(p, "Dbtr"),
                        "end_to_end_id": _txt(tx, "PmtId", "EndToEndId"), "instruction_id": _txt(tx, "PmtId", "InstrId"),
                        "uetr": _txt(tx, "PmtId", "UETR"),
                        "amount": n, "currency": ccy, "_amount_text": text,
                        **_party(tx, "Cdtr"),
                        **_ultimate(tx, tag="UltmtCdtr", role="creditor"), **_ultimate(tx, p, tag="UltmtDbtr", role="debtor"),
                        "charges": _txt(tx, "ChrgBr") or _txt(p, "ChrgBr"),
                        "purpose": _txt(tx, "Purp", "Cd"), "remittance": _remittance(tx)})
        _totals(p, ptx, f"PmtInf {_txt(p, 'PmtInfId')}")
        txs += ptx
    _totals(grp, txs, "GrpHdr")
    return {"message_id": _txt(grp, "MsgId"), "created": _txt(grp, "CreDtTm"),
            "number_of_transactions": len(txs), "initiating_party": _txt(grp, "InitgPty", "Nm"),
            "transactions": _finish(txs), "total": _sum(txs), "currencies": sorted({t["currency"] for t in txs})}


def _pain008(body):
    grp = _kid(body, "GrpHdr")
    txs = []
    for p in _kids(body, "PmtInf"):
        ptx = []
        scheme = _txt(p, "CdtrSchmeId", "Id", "PrvtId", "Othr", "Id")
        for tx in _kids(p, "DrctDbtTxInf"):
            n, ccy, text = _amount(_kid(tx, "InstdAmt"))
            mandate = _kid(tx, "DrctDbtTx", "MndtRltdInf")
            ptx.append({"payment_info_id": _txt(p, "PmtInfId"), "collection_date": _txt(p, "ReqdColltnDt"),
                        "sequence_type": _txt(p, "PmtTpInf", "SeqTp"),
                        **_party(p, "Cdtr"),
                        "creditor_scheme_id": _txt(tx, "DrctDbtTx", "CdtrSchmeId", "Id", "PrvtId", "Othr", "Id") or scheme,
                        "end_to_end_id": _txt(tx, "PmtId", "EndToEndId"), "instruction_id": _txt(tx, "PmtId", "InstrId"),
                        "amount": n, "currency": ccy, "_amount_text": text,
                        "mandate_id": _txt(mandate, "MndtId"), "mandate_signed": _txt(mandate, "DtOfSgntr"),
                        **_party(tx, "Dbtr"),
                        **_ultimate(tx, p, tag="UltmtCdtr", role="creditor"), **_ultimate(tx, tag="UltmtDbtr", role="debtor"),
                        "remittance": _remittance(tx)})
        _totals(p, ptx, f"PmtInf {_txt(p, 'PmtInfId')}")
        txs += ptx
    _totals(grp, txs, "GrpHdr")
    return {"message_id": _txt(grp, "MsgId"), "created": _txt(grp, "CreDtTm"),
            "number_of_transactions": len(txs), "initiating_party": _txt(grp, "InitgPty", "Nm"),
            "transactions": _finish(txs), "total": _sum(txs), "currencies": sorted({t["currency"] for t in txs})}


def _pacs008(body):
    grp = _kid(body, "GrpHdr")
    txs = []
    for tx in _kids(body, "CdtTrfTxInf"):
        n, ccy, text = _amount(_kid(tx, "IntrBkSttlmAmt"))
        inst, iccy, _ = _amount(_kid(tx, "InstdAmt"))
        txs.append({"end_to_end_id": _txt(tx, "PmtId", "EndToEndId"), "instruction_id": _txt(tx, "PmtId", "InstrId"),
                    "transaction_id": _txt(tx, "PmtId", "TxId"), "uetr": _txt(tx, "PmtId", "UETR"),
                    "amount": n, "currency": ccy, "_amount_text": text,
                    "settlement_date": _txt(tx, "IntrBkSttlmDt") or _txt(grp, "IntrBkSttlmDt"),
                    "instructed_amount": inst, "instructed_currency": iccy, "charges": _txt(tx, "ChrgBr"),
                    **_party(tx, "Dbtr"), **_party(tx, "Cdtr"),
                    **_ultimate(tx, tag="UltmtCdtr", role="creditor"), **_ultimate(tx, tag="UltmtDbtr", role="debtor"),
                    "instructing_agent": _txt(tx, "InstgAgt", "FinInstnId", "BICFI") or _txt(grp, "InstgAgt", "FinInstnId", "BICFI"),
                    "instructed_agent": _txt(tx, "InstdAgt", "FinInstnId", "BICFI") or _txt(grp, "InstdAgt", "FinInstnId", "BICFI"),
                    "remittance": _remittance(tx)})
    _totals(grp, txs, "GrpHdr")
    tot = _kid(grp, "TtlIntrBkSttlmAmt")
    if tot is not None:
        s = sum((Decimal(t["_amount_text"]) for t in txs), Decimal(0))
        if Decimal(tot.text.strip()) != s:
            raise Invalid(f"GrpHdr: TtlIntrBkSttlmAmt says {tot.text.strip()}, the transactions add up to {s}")
    return {"message_id": _txt(grp, "MsgId"), "created": _txt(grp, "CreDtTm"),
            "number_of_transactions": len(txs), "settlement_method": _txt(grp, "SttlmInf", "SttlmMtd"),
            "transactions": _finish(txs), "total": _sum(txs), "currencies": sorted({t["currency"] for t in txs})}


def _signed(el):
    n, ccy, text = _amount(_kid(el, "Amt"))
    d = Decimal(text) if text is not None else None
    if d is not None and _txt(el, "CdtDbtInd") == "DBIT":
        d = -d
    return d, ccy


def _camt(body):
    grp = _kid(body, "GrpHdr")
    reports, entries = [], []
    for st in _kids(body, "Stmt") + _kids(body, "Ntfctn"):
        acct = _kid(st, "Acct")
        iban = _txt(acct, "Id", "IBAN")
        bal = {}
        for b in _kids(st, "Bal"):
            code = _txt(b, "Tp", "CdOrPrtry", "Cd")
            bal[code] = _signed(b)
        mine = []
        for e in _kids(st, "Ntry"):
            n, ccy, text = _amount(_kid(e, "Amt"))
            credit = _txt(e, "CdtDbtInd") == "CRDT"
            tx = (_kids(_kid(e, "NtryDtls"), "TxDtls") or [None])[0]
            other = "Dbtr" if credit else "Cdtr"
            rp = _kid(tx, "RltdPties")
            mine.append({"statement_id": _txt(st, "Id"), "account_iban": iban, "amount": n, "currency": ccy,
                         "_amount_text": text, "direction": "credit" if credit else "debit",
                         "status": _txt(e, "Sts", "Cd") or _txt(e, "Sts"),
                         "booking_date": _txt(e, "BookgDt", "Dt") or _txt(e, "BookgDt", "DtTm"),
                         "value_date": _txt(e, "ValDt", "Dt") or _txt(e, "ValDt", "DtTm"),
                         "reference": _txt(e, "AcctSvcrRef"),
                         "end_to_end_id": _txt(tx, "Refs", "EndToEndId"),
                         "counterparty_name": _txt(rp, other, "Pty", "Nm") or _txt(rp, other, "Nm"),
                         "counterparty_iban": _txt(rp, other + "Acct", "Id", "IBAN"),
                         "remittance": _remittance(tx) if tx is not None else None})
        opening = bal.get("OPBD") or bal.get("PRCD")
        closing = bal.get("CLBD")
        if opening and closing and opening[0] is not None and closing[0] is not None:
            moved = sum((Decimal(x["_amount_text"]) * (1 if x["direction"] == "credit" else -1)
                         for x in mine if x["status"] in ("BOOK", None)), Decimal(0))
            if opening[0] + moved != closing[0]:
                raise Invalid(f"statement {_txt(st, 'Id')}: opening {opening[0]} plus the booked entries {moved} "
                              f"is not the closing balance {closing[0]}")
        reports.append({"id": _txt(st, "Id"), "account_iban": iban, "account_currency": _txt(acct, "Ccy"),
                        "opening_balance": float(opening[0]) if opening and opening[0] is not None else None,
                        "closing_balance": float(closing[0]) if closing and closing[0] is not None else None,
                        "number_of_entries": len(mine)})
        entries += mine
    return {"message_id": _txt(grp, "MsgId"), "created": _txt(grp, "CreDtTm"), "statements": reports,
            "entries": _finish(entries), "currencies": sorted({x["currency"] for x in entries if x["currency"]})}


ID_ELEMENTS = ("MsgId", "PmtInfId", "InstrId", "EndToEndId", "TxId", "MndtId")


def _sepa_checks(root, standard, view):
    """EPC implementation guidelines (SCT, SDD Core): the rules of SEPA on top of the ISO message."""
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        name = _local(el)
        txt = el.text if el.text is not None and len(el) == 0 else None
        if txt is not None and not SEPA_TEXT.fullmatch(txt.strip()):
            raise Invalid(f"SEPA: {_path(el)} has a character outside the SEPA character set")
        if name in ID_ELEMENTS and txt is not None and not SEPA_ID.fullmatch(txt.strip()):
            raise Invalid(f"SEPA: {_path(el)} starts or ends with / or contains //")
        if "Ccy" in el.attrib and name not in ("EqvtAmt",):
            if el.attrib["Ccy"] != "EUR":
                raise Invalid(f"SEPA: {_path(el)} is in {el.attrib['Ccy']}, SEPA payments are in euro")
            d = Decimal(el.text.strip())
            if _decimals(el.text.strip()) > 2 or not Decimal("0.01") <= d <= Decimal("999999999.99"):
                raise Invalid(f"SEPA: {_path(el)} {el.text.strip()} is not from 0.01 to 999999999.99 with 2 decimals")
        if name in ("DbtrAcct", "CdtrAcct") and _kid(el, "Id", "IBAN") is None:
            raise Invalid(f"SEPA: {_path(el)} is not written as an IBAN")
        if name == "ChrgBr" and (txt or "").strip() != "SLEV":
            raise Invalid(f"SEPA: {_path(el)} is {txt}, SEPA charges are SLEV")
        if name == "RmtInf":
            if len(_kids(el, "Ustrd")) > 1 or (_kids(el, "Ustrd") and _kids(el, "Strd")):
                raise Invalid(f"SEPA: {_path(el)} carries more than one remittance information")
    if standard == "pain.008.001.08":
        for t in view["transactions"]:
            if not t["mandate_id"] or not t["mandate_signed"] or not t["creditor_scheme_id"]:
                raise Invalid(f"SEPA: direct debit {t['end_to_end_id']} without its mandate, date of signature or "
                              "creditor scheme identifier")


# ---------------------------------------------------------------- SWIFT MT103 (FIN)

X_LINE = re.compile(r"[A-Za-z0-9/\-?:().,'+ ]*")
BIC_RX = r"[A-Z0-9]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?"
ORDER = ["20", "13C", "23B", "23E", "26T", "32A", "33B", "36", "50A", "50F", "50K", "51A", "52A", "52D", "53A", "53B",
         "53D", "54A", "54B", "54D", "55A", "55B", "55D", "56A", "56C", "56D", "57A", "57B", "57C", "57D", "59", "59A",
         "59F", "70", "71A", "71F", "71G", "72", "77B"]
REPEATS = {"13C", "23E", "71F"}
MANDATORY = [("20",), ("23B",), ("32A",), ("50A", "50F", "50K"), ("59", "59A", "59F"), ("71A",)]
CODES_23B = {"CRED", "CRTS", "SPAY", "SPRI", "SSTD"}
CODES_23E = {"CHQB", "HOLD", "INTC", "PHOB", "PHOI", "PHON", "REPA", "SDVA", "TELB", "TELE", "TELI", "CORT", "URGP"}


def _lines(text, n, width=35, what=""):
    ls = text.split("\n")
    if len(ls) > n or any(len(x) > width or not x for x in ls):
        raise Invalid(f"MT103 {what}: at most {n} lines of 1 to {width} characters")
    return ls


def _ident(v, what):
    if not re.fullmatch(r"(?!/)(?!.*//)(?!.*/$).{1,16}", v):
        raise Invalid(f"MT103 {what}: 1 to 16 characters, not starting or ending with / and without //")


def _swift_amount(v, ccy, what):
    if not re.fullmatch(r"[0-9]{1,14},[0-9]*", v) or len(v) > 15:
        raise Invalid(f"MT103 {what}: an amount is digits with a decimal comma, at most 15 characters")
    if not currency_ok(ccy):
        raise Invalid(f"MT103 {what}: {ccy} is not a currency of ISO 4217")
    minor = codes()["currencies"][ccy]
    if minor is not None and len(v.split(",")[1]) > minor:
        raise Invalid(f"MT103 {what}: {v} has more decimals than {ccy} allows ({minor})")
    return float(Decimal(v.replace(",", ".")))


def _account_and(v, rest_rx, what, rest_lines=None):
    """[/34x] then the rest: a BIC (rest_rx) or name and address lines."""
    ls = v.split("\n")
    acct = None
    if ls[0].startswith("/"):
        acct = ls[0][1:]
        if not re.fullmatch(r"[^\n]{1,34}", acct):
            raise Invalid(f"MT103 {what}: an account is / and 1 to 34 characters")
        ls = ls[1:]
        if re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Za-z0-9]+", acct) and _bban(acct[:2]) and not iban_ok(acct):
            raise Invalid(f"MT103 {what}: {acct} is written as an IBAN and is not one")
    if not ls:
        raise Invalid(f"MT103 {what}: the party is missing after the account")
    if rest_rx:
        if len(ls) != 1 or not re.fullmatch(rest_rx, ls[0]) or not bic_ok(ls[0]):
            raise Invalid(f"MT103 {what}: a BIC is expected")
    else:
        _lines("\n".join(ls), rest_lines or 4, 35, what)
    return acct, ls


def _read_mt103(text):
    norm = text.replace("\r\n", "\n")
    if "\r" in norm:
        raise Invalid("MT103: a line ends with CR LF")
    head = {}
    if norm.startswith("{"):
        blocks = re.fullmatch(r"\{1:([^{}]*)\}\{2:([^{}]*)\}(\{3:((?:\{[^{}]*\})+)\})?\{4:\n(.*?)\n-\}(\{5:(?:\{[^{}]*\})+\})?",
                              norm, re.S)
        if not blocks:
            raise Invalid("MT103: the FIN blocks are {1:...}{2:...}[{3:...}]{4:CRLF ... CRLF-}[{5:...}]")
        b1, b2, b3, body = blocks.group(1), blocks.group(2), blocks.group(4), blocks.group(5)
        m1 = re.fullmatch(r"F01([A-Z0-9]{4}[A-Z]{2}[A-Z0-9]{2})([A-Z0-9])([A-Z0-9]{3})[0-9]{4}[0-9]{6}", b1)
        if not m1:
            raise Invalid("MT103 block 1: F01, a logical terminal address (BIC8, a terminal code, a branch), session and sequence")
        head["sender_bic"] = m1.group(1) + ("" if m1.group(3) == "XXX" else m1.group(3))
        m2 = re.fullmatch(r"I103([A-Z0-9]{8})[A-Z0-9]([A-Z0-9]{3})([NUS]([0-9]|[0-9]{4})?)?", b2) or \
            re.fullmatch(r"O103[0-9]{4}[0-9]{6}([A-Z0-9]{8})[A-Z0-9]([A-Z0-9]{3})[0-9]{4}[0-9]{6}[0-9]{6}[0-9]{4}[NUS]?", b2)
        if not m2:
            raise Invalid("MT103 block 2: I103 or O103 with the receiver's address")
        head["receiver_bic"] = m2.group(1) + ("" if m2.group(2) == "XXX" else m2.group(2))
        for b in (head["sender_bic"], head["receiver_bic"]):
            if not bic_ok(b):
                raise Invalid(f"MT103: {b} is not a BIC")
        if b3:
            tags = dict(re.findall(r"\{([0-9]{3}):([^{}]*)\}", b3))
            if "121" in tags and not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", tags["121"]):
                raise Invalid("MT103 block 3: field 121 is a UUID version 4 in lower case")
            head["uetr"] = tags.get("121")
    else:
        body = norm[:-2] if norm.endswith("\n-") else norm
    if not body.startswith(":"):
        raise Invalid("MT103 block 4: fields start with :tag:")
    fields = []
    for line in body.split("\n"):
        m = re.match(r":([0-9]{2}[A-Z]?):(.*)$", line)
        if m:
            fields.append([m.group(1), m.group(2)])
        elif fields:
            fields[-1][1] += "\n" + line
        if not X_LINE.fullmatch(line):
            raise Invalid("MT103: a character outside the SWIFT X character set")
    tags = [t for t, _ in fields]
    pos = -1
    for t in tags:
        if t not in ORDER:
            raise Invalid(f"MT103: field {t} is not a field of the MT103")
        i = ORDER.index(t)
        if i < pos or (i == pos and t not in REPEATS):
            raise Invalid(f"MT103: field {t} is out of order or repeated")
        pos = i
    for group in MANDATORY:
        if not any(g in tags for g in group):
            raise Invalid(f"MT103: field {'/'.join(group)} is mandatory")
    f = {}
    for t, v in fields:
        f.setdefault(t, []).append(v)
    one = {t: vs[0] for t, vs in f.items()}
    _ident(one["20"], "field 20")
    if one["23B"] not in CODES_23B:
        raise Invalid("MT103 field 23B: CRED, CRTS, SPAY, SPRI or SSTD")
    for v in f.get("23E", []):
        if not re.fullmatch(r"([A-Z]{4})(/.{1,35})?", v) or v[:4] not in CODES_23E:
            raise Invalid("MT103 field 23E: a code of the standard's list, optionally /35x")
    m = re.fullmatch(r"([0-9]{2})([0-9]{2})([0-9]{2})([A-Z]{3})(.+)", one["32A"])
    if not m:
        raise Invalid("MT103 field 32A: date YYMMDD, currency, amount")
    import datetime as _dt
    try:
        day = _dt.date(2000 + int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise Invalid("MT103 field 32A: the value date is not a real day") from None
    amount = _swift_amount(m.group(5), m.group(4), "field 32A")
    inst_ccy = inst = None
    if "33B" in one:
        m33 = re.fullmatch(r"([A-Z]{3})(.+)", one["33B"])
        if not m33:
            raise Invalid("MT103 field 33B: currency and amount")
        inst_ccy, inst = m33.group(1), _swift_amount(m33.group(2), m33.group(1), "field 33B")
        if inst_ccy != m.group(4) and "36" not in one:
            raise Invalid("MT103: field 36 is mandatory when 33B and 32A are in different currencies")
        if inst_ccy == m.group(4) and "36" in one:
            raise Invalid("MT103: field 36 is not allowed when 33B and 32A are in the same currency")
    elif "36" in one:
        raise Invalid("MT103: field 36 without field 33B")
    if "36" in one and not re.fullmatch(r"[0-9]{1,11},[0-9]*", one["36"]):
        raise Invalid("MT103 field 36: a rate is digits with a decimal comma")
    ordering = {}
    if "50K" in one:
        acct, ls = _account_and(one["50K"], None, "field 50K")
        ordering = {"account": acct, "name": ls[0], "lines": ls, "bic": None}
    elif "50A" in one:
        acct, ls = _account_and(one["50A"], BIC_RX, "field 50A")
        ordering = {"account": acct, "name": None, "lines": ls, "bic": ls[0]}
    else:
        ls = _lines(one["50F"], 5, 35, "field 50F")
        if not re.fullmatch(r"/.{1,34}|[A-Z]{4}/[A-Z]{2}/.{1,27}", ls[0]) or \
                any(not re.fullmatch(r"[1-8]/.{1,33}", x) for x in ls[1:]):
            raise Invalid("MT103 field 50F: a party identifier, then numbered lines 1/ to 8/")
        name = next((x[2:] for x in ls[1:] if x.startswith("1/")), None)
        ordering = {"account": ls[0][1:] if ls[0].startswith("/") else None, "name": name, "lines": ls, "bic": None}
    for t in ("52A", "53A", "54A", "55A", "56A", "57A"):
        if t in one:
            _account_and(one[t], BIC_RX, f"field {t}")
    for t in ("52D", "53D", "54D", "55D", "56D", "57D"):
        if t in one:
            _account_and(one[t], None, f"field {t}")
    if "59" in one:
        acct, ls = _account_and(one["59"], None, "field 59")
        bene = {"account": acct, "name": ls[0], "lines": ls, "bic": None}
    elif "59A" in one:
        acct, ls = _account_and(one["59A"], BIC_RX, "field 59A")
        bene = {"account": acct, "name": None, "lines": ls, "bic": ls[0]}
    else:
        acct, ls = _account_and(one["59F"], None, "field 59F")
        if any(not re.fullmatch(r"[1-3]/.{1,33}", x) for x in ls):
            raise Invalid("MT103 field 59F: numbered lines 1/ to 3/")
        bene = {"account": acct, "name": next((x[2:] for x in ls if x.startswith("1/")), None), "lines": ls, "bic": None}
    if "70" in one:
        _lines(one["70"], 4, 35, "field 70")
    if "72" in one:
        _lines(one["72"], 6, 35, "field 72")
    if "77B" in one:
        _lines(one["77B"], 3, 35, "field 77B")
    charges = one["71A"]
    if charges not in ("BEN", "OUR", "SHA"):
        raise Invalid("MT103 field 71A: BEN, OUR or SHA")
    sender = []
    for v in f.get("71F", []):
        mm = re.fullmatch(r"([A-Z]{3})(.+)", v)
        if not mm:
            raise Invalid("MT103 field 71F: currency and amount")
        sender.append({"currency": mm.group(1), "amount": _swift_amount(mm.group(2), mm.group(1), "field 71F")})
    receiver = None
    if "71G" in one:
        mm = re.fullmatch(r"([A-Z]{3})(.+)", one["71G"])
        if not mm:
            raise Invalid("MT103 field 71G: currency and amount")
        receiver = {"currency": mm.group(1), "amount": _swift_amount(mm.group(2), mm.group(1), "field 71G")}
    if charges == "BEN" and not sender:
        raise Invalid("MT103: with 71A BEN, field 71F is mandatory")
    if charges == "OUR" and sender:
        raise Invalid("MT103: with 71A OUR, field 71F is not allowed")
    if charges in ("SHA", "BEN") and receiver:
        raise Invalid("MT103: field 71G is allowed only with 71A OUR")
    remittance = one.get("70")
    is_iban = (lambda a: a if a and iban_ok(a) else None)
    tx = {"end_to_end_id": None, "instruction_id": one["20"], "amount": amount, "currency": m.group(4),
          "debtor_name": ordering["name"], "debtor_iban": is_iban(ordering["account"]),
          "debtor_account": ordering["account"], "debtor_bic": ordering["bic"] or head.get("sender_bic"),
          "creditor_name": bene["name"], "creditor_iban": is_iban(bene["account"]), "creditor_account": bene["account"],
          "creditor_bic": bene["bic"] or (_account_and(one["57A"], BIC_RX, "57A")[1][0] if "57A" in one else
                                          head.get("receiver_bic")),
          "charges": charges, "remittance": remittance}
    return {"standard": "mt103", **{"sender_bic": None, "receiver_bic": None, "uetr": None}, **head,
            "sender_reference": one["20"], "bank_operation": one["23B"], "instruction_codes": f.get("23E", []),
            "value_date": day.isoformat(), "currency": m.group(4), "amount": amount,
            "instructed_currency": inst_ccy, "instructed_amount": inst, "exchange_rate": one.get("36"),
            "ordering_customer": ordering["lines"], "beneficiary_customer": bene["lines"],
            "sender_to_receiver": one.get("72"), "sender_charges": sender, "receiver_charges": receiver,
            "transactions": [tx], "total": amount, "currencies": [m.group(4)]}
