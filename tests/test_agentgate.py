import json
from pathlib import Path

import pytest

from agentgate import (ApprovalRequired, AuditLog, Gateway, PermissionDenied, Policy, PolicyError,
                       redact, scan, verify_log)
from agentgate.cli import main
from agentgate.policy import check_constraint

POLICY_PATH = Path(__file__).parent.parent / "examples" / "policy.json"
FAKE_GH = "ghp_" + "a1B2" * 9
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"


@pytest.fixture
def policy():
    return Policy.load(POLICY_PATH)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


# ---- DLP

@pytest.mark.parametrize(
    "text, detector",
    [
        ("key AKIAIOSFODNN7EXAMPLE here", "aws_access_key"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "private_key"),
        ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk", "private_key"),
        (f"token={FAKE_GH}", "github_token"),
        ("sk-proj-" + "x9" * 20, "api_key"),
        ("xoxb-1234567890-abcdefghij", "slack_token"),
        (FAKE_JWT, "jwt"),
        ("card 4242 4242 4242 4242", "credit_card"),
        ("card 4242-4242-4242-4242", "credit_card"),
        ("mail jane.doe@corp.example now", "email"),
    ],
)
def test_detectors_fire(text, detector):
    assert [m.detector for m in scan(text)] == [detector]
    assert f"[REDACTED:{detector}]" in redact(text)


@pytest.mark.parametrize("text", [
    "order 4242 4242 4242 4243",          # fails Luhn
    "tracking 1234567890123456",          # fails Luhn
    "0000 0000 0000 0000",
    "price 1234567.8901234567",
    "AKIA is a prefix", "sk-short", "see docs at example.com", "the task-force-management-committee-meeting",
])
def test_detectors_ignore_lookalikes(text):
    assert scan(text) == []
    assert redact(text) == text


def test_scan_walks_nested_payloads_and_keys():
    payload = {"msg": {"parts": ["hello", {"note": "AKIAIOSFODNN7EXAMPLE"}]}, "n": 4242424242424242,
               "a@b.example": 1}
    found = {(m.detector, m.path) for m in scan(payload)}
    assert found == {("aws_access_key", "msg.parts[1].note"), ("credit_card", "n"), ("email", "a@b.example#key")}
    clean = redact(payload)
    assert clean["msg"]["parts"][1]["note"] == "[REDACTED:aws_access_key]"
    assert clean["n"] == "[REDACTED:credit_card]"
    assert "[REDACTED:email]" in clean
    assert payload["n"] == 4242424242424242  # input untouched


def test_redact_subset_and_unknown_detector():
    text = "a@b.example 4242 4242 4242 4242"
    assert redact(text, ["credit_card"]) == "a@b.example [REDACTED:credit_card]"
    with pytest.raises(KeyError):
        scan(text, ["nope"])


# ---- policy

def test_policy_precedence_and_defaults(policy):
    assert policy.evaluate("support-bot", "crm.read", {})[0] == "allow"
    assert policy.evaluate("support-bot", "kb.search", {})[0] == "allow"
    assert policy.evaluate("support-bot", "crm.delete", {})[0] == "deny"
    assert policy.evaluate("support-bot", "shell.exec", {})[0] == "deny"
    assert policy.evaluate("unknown-bot", "crm.read", {})[0] == "deny"
    assert policy.evaluate("support-bot", "refund.create", {"amount": 50})[0] == "approval_required"
    assert policy.evaluate("support-bot", "refund.create", {"amount": 500})[0] == "deny"
    assert policy.evaluate("support-bot", "refund.create", {})[0] == "deny"  # constrained arg missing


def test_deny_beats_allow_and_wildcard_agent():
    p = Policy.from_dict({"agents": {"*": {"allow": ["*"], "deny": ["fs.delete*"]}}})
    assert p.evaluate("anyone", "fs.read", {})[0] == "allow"
    assert p.evaluate("anyone", "fs.delete_tree", {})[0] == "deny"
    open_policy = Policy.from_dict({"default": "allow", "agents": {"a": {"deny": ["x"]}}})
    assert open_policy.evaluate("a", "y", {})[0] == "allow"
    assert open_policy.evaluate("a", "x", {})[0] == "deny"
    assert open_policy.evaluate("b", "y", {})[0] == "deny"


@pytest.mark.parametrize(
    "rule, value, ok",
    [
        ({"path_prefix": ["/data/reports"]}, "/data/reports/q3.csv", True),
        ({"path_prefix": ["/data/reports"]}, "/data/reports", True),
        ({"path_prefix": ["/data/reports"]}, "/data/reports/../secrets/key", False),
        ({"path_prefix": ["/data/reports"]}, "/data/reports-private/x", False),
        ({"path_prefix": ["/data/reports"]}, "\\data\\reports\\..\\..\\etc\\passwd", False),
        ({"path_prefix": ["/data/reports"]}, 7, False),
        ({"domain_in": ["acme.example"]}, "bob@acme.example", True),
        ({"domain_in": ["acme.example"]}, "https://api.acme.example/v1", True),
        ({"domain_in": ["acme.example"]}, "bob@acme.example.evil.test", False),
        ({"domain_in": ["acme.example"]}, "https://acme.example@evil.test/", False),
        ({"domain_in": ["acme.example"]}, "https://evilacme.example/", False),
        ({"domain_in": ["acme.example"]}, ["a@acme.example", "b@other.test"], False),
        ({"max": 10, "min": 1}, 10, True),
        ({"max": 10}, 11, False),
        ({"max": 10}, "5", False),
        ({"max": 10}, True, False),
        ({"one_of": ["read", "list"]}, "write", False),
        ({"equals": "prod"}, "prod", True),
        ({"max_length": 3}, "abcd", False),
        ({"regex": "[a-z]+"}, "abc", True),
        ({"regex": "[a-z]+"}, "abc; rm -rf", False),
    ],
)
def test_constraints(rule, value, ok):
    assert (check_constraint(rule, value) is None) is ok


def test_sql_constraint_blocks_writes_and_stacked_statements(policy):
    ev = lambda q: policy.evaluate("report-bot", "sql.query", {"query": q})[0]
    assert ev("SELECT * FROM sales WHERE region = 'APAC'") == "allow"
    assert ev("DROP TABLE sales") == "deny"
    assert ev("SELECT 1; DROP TABLE sales") == "deny"


@pytest.mark.parametrize("raw", [
    {"default": "maybe"},
    {"agents": {"a": {"alow": ["x"]}}},
    {"agents": {"a": {"constraints": {"t": {"x": {"maxx": 1}}}}}},
    {"agents": {"a": {"constraints": {"t": {"x": {"regex": "("}}}}}},
    {"agents": {"a": {"rate_limits": {"t": {"max_calls": 1}}}}},
    {"dlp": {"block": ["passwords"]}},
])
def test_invalid_policies_are_rejected(raw):
    with pytest.raises(PolicyError):
        Policy.from_dict(raw)


# ---- gateway

def test_gateway_blocks_secrets_and_redacts_pii(policy):
    gate = Gateway(policy)
    d = gate.authorize("support-bot", "email.send", {"to": "x@acme.example", "body": f"use {FAKE_GH}"})
    assert d.effect == "deny" and "github_token" in d.reason
    assert FAKE_GH not in json.dumps(d.args)
    d = gate.authorize("support-bot", "email.send", {"to": "x@acme.example", "body": "card 4242424242424242"})
    assert d.allowed and d.redactions == ["credit_card"]
    assert d.args == {"to": "x@acme.example", "body": "card [REDACTED:credit_card]"}
    logged = json.dumps(gate.audit.records)
    assert FAKE_GH not in logged and "4242424242424242" not in logged


def test_denied_call_never_runs_the_tool(policy):
    gate = Gateway(policy)
    ran = []
    with pytest.raises(PermissionDenied):
        gate.call("support-bot", "crm.delete", lambda **kw: ran.append(kw), id=1)
    assert ran == []
    assert gate.audit.records[-1]["effect"] == "deny"


def test_approval_flow(policy):
    with pytest.raises(ApprovalRequired):
        Gateway(policy).call("support-bot", "refund.create", lambda **kw: "done", amount=50)
    seen = []
    yes = Gateway(policy, approver=lambda agent, tool, args, reason: seen.append((agent, tool, args)) or True)
    assert yes.call("support-bot", "refund.create", lambda **kw: "done", amount=50) == "done"
    assert seen == [("support-bot", "refund.create", {"amount": 50})]
    no = Gateway(policy, approver=lambda *a: False)
    with pytest.raises(PermissionDenied) as exc:
        no.call("support-bot", "refund.create", lambda **kw: "done", amount=50)
    assert not isinstance(exc.value, ApprovalRequired)
    # the approver is not consulted for calls the policy already denies
    never = Gateway(policy, approver=lambda *a: pytest.fail("approver called"))
    assert never.authorize("support-bot", "refund.create", {"amount": 9999}).effect == "deny"


def test_rate_limit_window(policy):
    clock = Clock()
    gate = Gateway(policy, clock=clock)
    args = {"to": "x@acme.example", "body": "hi"}
    assert all(gate.authorize("support-bot", "email.send", args).allowed for _ in range(5))
    sixth = gate.authorize("support-bot", "email.send", args)
    assert sixth.effect == "deny" and "rate limit" in sixth.reason
    # denied calls do not consume quota
    assert gate.authorize("support-bot", "email.send", {"to": "x@evil.test", "body": "hi"}).effect == "deny"
    clock.now += 61
    assert gate.authorize("support-bot", "email.send", args).allowed


def test_result_filtering(policy):
    gate = Gateway(policy)
    out = gate.call("support-bot", "crm.read", lambda **kw: {"card": "4242 4242 4242 4242", "name": "Ann"}, id=7)
    assert out == {"card": "[REDACTED:credit_card]", "name": "Ann"}
    with pytest.raises(PermissionDenied) as exc:
        gate.call("support-bot", "kb.search", lambda **kw: "AKIAIOSFODNN7EXAMPLE", q="creds")
    assert "result contains blocked data" in str(exc.value)
    assert gate.audit.records[-1]["event"] == "tool_result"


def test_guard_decorator_binds_positional_arguments(policy):
    gate = Gateway(policy)

    @gate.guard("fs.read")
    def read_file(path, encoding="utf-8"):
        return f"{path}:{encoding}"

    assert read_file("/data/reports/a.csv", agent="report-bot") == "/data/reports/a.csv:utf-8"
    with pytest.raises(PermissionDenied):
        read_file("/etc/passwd", agent="report-bot")
    with pytest.raises(PermissionDenied):
        read_file("/data/reports/a.csv", agent="support-bot")
    with pytest.raises(TypeError):
        read_file("/data/reports/a.csv")


# ---- audit

def test_audit_chain_detects_edit_delete_and_reorder(tmp_path, policy):
    path = tmp_path / "audit.jsonl"
    gate = Gateway(policy, AuditLog(path))
    for tool in ("crm.read", "crm.delete", "kb.search", "shell.exec"):
        gate.authorize("support-bot", tool, {"q": "é"})
    assert verify_log(path) == (True, 4, None)
    lines = path.read_text().splitlines()

    edited = json.loads(lines[1])
    edited["effect"] = "allow"
    path.write_text("\n".join([lines[0], json.dumps(edited), *lines[2:]]) + "\n")
    ok, count, problem = verify_log(path)
    assert (ok, count) == (False, 1) and "modified" in problem

    path.write_text("\n".join([lines[0], *lines[2:]]) + "\n")
    assert verify_log(path)[0] is False
    path.write_text("\n".join([lines[0], lines[2], lines[1], lines[3]]) + "\n")
    assert verify_log(path)[0] is False
    path.write_text(lines[0] + "\nnot json\n")
    assert verify_log(path)[:2] == (False, 1)


def test_audit_log_resumes_and_refuses_corrupt_file(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLog(path).append({"event": "a"})
    log = AuditLog(path)
    log.append({"event": "b"})
    assert verify_log(path) == (True, 2, None)
    path.write_text(path.read_text().replace('"a"', '"z"'))
    with pytest.raises(ValueError):
        AuditLog(path)


# ---- CLI

def test_cli(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    base = ["check", "--policy", str(POLICY_PATH), "--log", str(log), "--agent", "support-bot"]
    assert main(base + ["--tool", "crm.read"]) == 0
    assert main(base + ["--tool", "crm.delete"]) == 2
    assert main(base + ["--tool", "refund.create", "--args", '{"amount": 20}']) == 3
    assert main(base + ["--tool", "crm.read", "--args", "{bad"]) == 1
    assert main(["verify", str(log)]) == 0
    log.write_text(log.read_text().replace("crm.delete", "crm.read"))
    assert main(["verify", str(log)]) == 2

    secret = tmp_path / "notes.txt"
    secret.write_text("line one\naws AKIAIOSFODNN7EXAMPLE\n")
    assert main(["scan", str(secret)]) == 2
    assert f"{secret}:2: aws_access_key" in capsys.readouterr().out
    secret.write_text("nothing here\n")
    assert main(["scan", str(secret)]) == 0
