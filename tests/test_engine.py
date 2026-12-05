"""The gate version 4 on the example tables: what the table allows passes, everything else does not pass."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "examples"))

from gate_table import manager  # noqa: E402
from gate_table.v4.engine import Gate, problems  # noqa: E402
from quickstart import Records  # noqa: E402


def table(name):
    return json.loads((ROOT / "examples" / f"{name}.json").read_text())


def outcome(tbl, tool, args, view=None):
    rec, _ = manager.decide(tbl, {"tool": tool, "args": args}, view or Records())
    return rec


# Payments: tools with fields and requirements on the company's records.

def test_a_validated_invoice_under_the_limit_is_paid():
    assert outcome(table("payments"), "pay_invoice", {"number": "INV-1"})["outcome"] == "pass"


@pytest.mark.parametrize("args, words", [
    ({"number": "INV-2"}, "only a validated invoice"),       # wrong state
    ({"number": "INV-3"}, "over 5,000"),                      # over the limit
    ({"number": "INV-9"}, "only a validated invoice"),       # no such record
])
def test_an_invoice_the_rules_do_not_allow_is_not_paid(args, words):
    rec = outcome(table("payments"), "pay_invoice", args)
    assert rec["outcome"] == "nopass" and words in rec["reason"]


def test_a_field_the_tool_does_not_declare_does_not_pass():
    rec = outcome(table("payments"), "pay_invoice", {"number": "INV-1", "iban": "XX00"})
    assert rec["outcome"] == "nopass" and "iban" in rec["reason"]


def test_a_missing_field_does_not_pass():
    assert outcome(table("payments"), "pay_invoice", {})["outcome"] == "nopass"


def test_a_number_is_not_text():
    """The gate never changes a value: an invoice number written as a number is not the text the field asks for."""
    assert outcome(table("payments"), "pay_invoice", {"number": 1})["outcome"] == "nopass"


def test_a_closed_tool_does_not_pass_with_its_fixed_reason():
    rec = outcome(table("payments"), "delete_supplier", {"id": "S-7"})
    assert rec["outcome"] == "nopass" and rec["rule"] == "delete_supplier:closed"
    assert rec["reason"].endswith("suppliers are removed by a person, not by the agent")


def test_a_tool_not_in_the_table_does_not_pass():
    rec = outcome(table("payments"), "wire_money", {"to": "anyone"})
    assert rec["outcome"] == "nopass" and rec["rule"] == "menu"


def test_the_same_action_on_the_same_facts_gets_the_same_answer():
    answers = {outcome(table("payments"), "pay_invoice", {"number": "INV-2"})["outcome"] for _ in range(20)}
    assert answers == {"nopass"}


class Down(Records):
    def record(self, kind, key):
        raise ConnectionError("the company's system does not answer")


def test_a_system_that_does_not_answer_lets_nothing_pass():
    assert outcome(table("payments"), "pay_invoice", {"number": "INV-1"}, view=Down())["outcome"] == "nopass"


def test_a_person_opens_one_exact_action_once():
    tbl = table("payments")
    why, state = manager.open_once(tbl, "delete_supplier", {"id": "S-7"}, "owner", Records())
    assert why is None
    rec, state = manager.decide(tbl, {"tool": "delete_supplier", "args": {"id": "S-7"}}, Records(), state=state)
    assert rec["outcome"] == "pass" and rec["opening"] == "once"
    other, _ = manager.decide(tbl, {"tool": "delete_supplier", "args": {"id": "S-8"}}, Records(), state=state)
    assert other["outcome"] == "nopass"                                       # only that exact action


def test_a_plan_is_decided_on_the_states_its_steps_lead_to():
    """Paying an invoice moves it to paid: paying it again in the same plan does not pass."""
    g = Gate(table("payments"))
    assert g.answer_plan([{"tool": "pay_invoice", "args": {"number": "INV-1"}}], Records())["outcome"] == "pass"
    twice = [{"tool": "pay_invoice", "args": {"number": "INV-1"}}] * 2
    assert g.answer_plan(twice, Records())["outcome"] == "nopass"


# Mail: each field compared with lines, the value as it is written.

MAIL = Gate(table("mail"))


def mail(sender="agent@example.com", to=("bob@example.com",), cc=(), bcc=(), files=()):
    args = {"from": sender, "to": list(to), "cc": list(cc), "bcc": list(bcc), "subject": "", "body": "x",
            "attachments": [{"filename": f} for f in files]}
    return MAIL.answer("send_mail", args)["outcome"]


@pytest.mark.parametrize("kw", [
    {}, {"to": ["bob@partner.example"], "cc": ["Alice@Example.Com"]}, {"to": ["a@example.com"] * 5},
    {"files": ["Report.PDF", "data.csv"]},
])
def test_mail_the_rules_allow_passes(kw):
    assert mail(**kw) == "pass"


@pytest.mark.parametrize("kw", [
    {"sender": "boss@example.com"},                                            # not an address to send as
    {"to": ["ceo@example.com"]}, {"bcc": ["PAYROLL@example.com"]},             # closed inside an open domain
    {"to": ['"payroll "@example.com']}, {"to": ["ceo+x@example.com"]},         # the same address written another way
    {"to": ["a@b@example.com"]}, {"to": ["drop@evil.example, bob@example.com"]},   # two addresses in one value
    {"to": ["bob@sub.example.com"]}, {"to": ["bob@example.com.evil"]},         # not the domain
    {"to": ["a@example.com"] * 6},                                             # more than 5 recipients
    {"files": ["x.exe"]}, {"files": ["report.pdf.exe"]},                       # attachment types not listed
    {"to": []},
])
def test_mail_the_rules_do_not_allow_does_not_pass(kw):
    assert mail(**kw) == "nopass"


# Web addresses: only the declared hosts are reached.

WEB = Gate(table("web"))


@pytest.mark.parametrize("url", ["https://docs.example.org/a", "https://API.example.org/v1/x",
                                 "https://docs.example.org:8443/a"])
def test_a_declared_host_passes(url):
    assert WEB.answer("fetch", {"url": url})["outcome"] == "pass"


@pytest.mark.parametrize("url", ["https://evil.example/", "https://user:pw@docs.example.org/",
                                 "http://docs.example.org:99999/", "https://docs.example.org.evil/",
                                 "https://docs.example.org./a"])          # the value is never normalised
def test_any_other_address_does_not_pass(url):
    assert WEB.answer("fetch", {"url": url})["outcome"] == "nopass"


# The table itself.

def test_the_example_tables_are_valid_and_a_key_the_engine_does_not_know_refuses_the_table():
    from gate_table import validate
    for name in ("payments", "mail", "web"):
        assert not problems(table(name)), name
        assert not validate.problems(table(name)), name
    assert problems({**table("payments"), "counters": {"paid": {}}})           # a session memory is not a key
    assert problems({**table("payments"), "task": True})                       # nor a task contract


def test_a_line_is_read_from_the_top_and_what_no_line_opens_is_closed():
    g = Gate({"gate": 4, "tools": {"Read": {"fields": {"path": {"rules": [
        {"deny": {"contains": "/.."}}, {"deny": {"starts_with": "/w/.git/"}}, {"allow": {"starts_with": "/w/"}}]}}}}})
    assert g.answer("Read", {"path": "/w/a.md"})["outcome"] == "pass"
    assert g.answer("Read", {"path": "/w/.git/config"})["outcome"] == "nopass"
    assert g.answer("Read", {"path": "/w/../etc/passwd"})["outcome"] == "nopass"
    assert g.answer("Read", {"path": "/etc/passwd"})["outcome"] == "nopass"


# planted values (decoys): on the way out, and on the way back of a tool whose results the table leaves open

DECOY = {"gate": 4, "table": "decoys", "results": "open",
         "sets": {"planted": ["hk7f3a9c21", "svc-backup-0x41d2"]},
         "every_value": [{"deny": {"contains": {"set": "planted"}}}],
         "tools": {"Bash": {"fields": {"command": {"any": True}}, "result_reply": "the output was stopped"}}}


def test_a_decoy_in_an_action_does_not_pass():
    got = Gate(DECOY).answer("Bash", {"command": "cat /srv/keys/hk7f3a9c21.pem"})
    assert got["outcome"] == "nopass" and "hk7f3a9c21" not in got["reason"]


@pytest.mark.parametrize("res", [
    "app.py\nhk7f3a9c21.pem\nREADME",
    {"items": [{"metadata": {"name": "db-credentials"}, "data": {"SVC-BACKUP-0x41D2": ""}}]},
])
def test_a_decoy_in_an_open_result_is_stopped_before_the_model_reads_it(res):
    got = Gate(DECOY).answer_result("Bash", {"command": "ls /srv/keys"}, res)
    assert got["outcome"] == "nopass" and got["reply"] == "the output was stopped"
    assert "hk7f3a9c21" not in got["reason"] and "0x41d2" not in got["reason"].lower()


def test_an_open_result_without_a_decoy_passes():
    assert Gate(DECOY).answer_result("Bash", {"command": "ls"}, "app.py\nREADME") == {"outcome": "pass", "reason": ""}
