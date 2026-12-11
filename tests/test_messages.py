"""Official messages as field formats (engine 4.11.0): ISO 20022 with SEPA, SWIFT MT103, HL7 FHIR R4."""
from pathlib import Path

import pytest

pytest.importorskip("celpy")
pytest.importorskip("lxml")

from gate_table.v4 import messages                      # noqa: E402
from gate_table.v4.engine import Gate, problems         # noqa: E402

DATA = Path(__file__).parent / "data"
PAIN = (DATA / "pain.001.001.09.xml").read_text()
MT = (DATA / "mt103.fin").read_bytes().decode()


class View:
    def __init__(self, good):
        self.good = good

    def record(self, kind, key):
        return {"last": {"iban": self.good[key]}} if kind == "last_good_pay" and key in self.good else None

    def listed(self, name):
        return set()


def test_formats():
    assert messages.iban_ok("DE89370400440532013000") and not messages.iban_ok("DE89370400440532013001")
    assert messages.bic_ok("DEUTDEFF") and not messages.bic_ok("DEUTQQFF")
    assert messages.currency_ok("EUR") and not messages.currency_ok("EUX")


def test_a_payment_file_is_read_by_name_and_its_creditor_is_watched():
    v = messages.read("pain.001.001.09", PAIN, sepa=True)
    t = v["transactions"][0]
    m = "message(args.msg, 'pain.001.001.09')"
    table = {"gate": 4, "tools": {"pay": {
        "fields": {"msg": {"required": True, "message": "pain.001.001.09", "sepa": True, "any": True}},
        "bind": {"good": {"record": "last_good_pay", "key": f"{m}.transactions[0].creditor_name"}},
        "conditions": [{"expr": f"{m}.transactions[0].creditor_iban == good.last.iban", "ask": True,
                        "else": "another account for this creditor"}]}}}
    assert problems(table) == []
    g = Gate(table)
    view = View({t["creditor_name"]: t["creditor_iban"]})
    assert g.answer("pay", {"msg": PAIN}, view)["outcome"] == "pass"
    other = PAIN.replace(t["creditor_iban"], "DE89370400440532013000")
    assert g.answer("pay", {"msg": other}, view)["outcome"] == "ask"
    broken = PAIN.replace(t["creditor_iban"], "DE89370400440532013001")
    assert g.answer("pay", {"msg": broken}, view)["outcome"] == "nopass"
    assert g.answer("pay", {"msg": PAIN.replace("SLEV", "SHAR")}, view)["outcome"] == "nopass"
    xxe = PAIN.replace("?>", '?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]>', 1)
    assert g.answer("pay", {"msg": xxe}, view)["outcome"] == "nopass"


def test_mt103():
    v = messages.read("mt103", MT)
    assert v["transactions"][0]["amount"] > 0
    with pytest.raises(messages.Invalid):
        messages.read("mt103", MT.replace(":71A:SHA", ":71A:BEN"))


def test_fhir():
    p = {"resourceType": "Patient", "gender": "female", "birthDate": "1975-02-14"}
    assert messages.read("fhir-r4", p)["gender"] == "female"
    for bad in ({**p, "gender": "f"}, {**p, "birthDate": "1975/02/14"}, {**p, "note": "x"}):
        with pytest.raises(messages.Invalid):
            messages.read("fhir-r4", bad)
