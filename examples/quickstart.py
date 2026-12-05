"""Run: python examples/quickstart.py"""
from pathlib import Path

from agentgate import ApprovalRequired, Gateway, PermissionDenied, Policy

gate = Gateway(Policy.load(Path(__file__).with_name("policy.json")))


@gate.guard("email.send")
def send_email(to: str, body: str) -> str:
    return f"sent to {to}: {body}"


@gate.guard("refund.create")
def create_refund(order: str, amount: float) -> str:
    return f"refunded {amount} on {order}"


@gate.guard("fs.read")
def read_file(path: str) -> str:
    return f"<contents of {path}>"


calls = [
    lambda: send_email("ops@acme.example", "Card on file 4242 4242 4242 4242 was charged.", agent="support-bot"),
    lambda: send_email("someone@evil.example", "customer list attached", agent="support-bot"),
    lambda: send_email("ops@acme.example", "use key AKIAIOSFODNN7EXAMPLE", agent="support-bot"),
    lambda: create_refund("A-1001", 80, agent="support-bot"),
    lambda: create_refund("A-1001", 5000, agent="support-bot"),
    lambda: read_file("/data/reports/../../etc/passwd", agent="report-bot"),
]
for call in calls:
    try:
        print("ALLOW   ", call())
    except ApprovalRequired as exc:
        print("APPROVAL", exc)
    except PermissionDenied as exc:
        print("DENY    ", exc)
print(f"{len(gate.audit.records)} decisions in the audit log")
