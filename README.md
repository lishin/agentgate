# agentgate

A permission gateway for AI agent tool calls. Every call an agent makes goes through one
function that decides allow, deny or "ask a human", strips or blocks secrets and personal
data in both directions, and writes the decision to a tamper-evident log.

Standard library only. Works with any agent framework: wrap the tool function.

## Why

An agent with a CRM, email and file tool can be talked into mailing the customer list
to an outside address or reading `/etc/passwd`. Prompt instructions do not stop that.
A check outside the model does.

## Install

```bash
pip install -e ".[dev]"
```

## Use

```python
from agentgate import AuditLog, Gateway, Policy

gate = Gateway(Policy.load("policy.json"), AuditLog("audit.jsonl"))

@gate.guard("email.send")
def send_email(to: str, body: str) -> str:
    ...

send_email("ops@acme.example", "Card 4242 4242 4242 4242 charged", agent="support-bot")
# runs with body "Card [REDACTED:credit_card] charged"

send_email("x@evil.example", "customer list", agent="support-bot")
# raises PermissionDenied: argument 'to' domain must be one of ['acme.example']
```

`python examples/quickstart.py` shows all six outcomes. Without a decorator, call
`gate.authorize(agent, tool, args)` and act on the returned `Decision`.

## Policy

```json
{
  "default": "deny",
  "dlp": {"block": ["private_key", "aws_access_key"], "redact": ["credit_card"]},
  "agents": {
    "support-bot": {
      "allow": ["crm.read", "email.send", "kb.*"],
      "require_approval": ["refund.create"],
      "deny": ["crm.delete"],
      "constraints": {
        "email.send": {"to": {"domain_in": ["acme.example"]}},
        "refund.create": {"amount": {"max": 200}}
      },
      "rate_limits": {"email.send": {"max_calls": 5, "per_seconds": 60}}
    }
  }
}
```

| Key | Behaviour |
| --- | --- |
| `allow`, `deny`, `require_approval` | Glob patterns on the tool name. Deny beats approval beats allow. |
| `constraints` | Per argument: `equals`, `one_of`, `min`, `max`, `max_length`, `regex` (full match), `path_prefix` (after resolving `..`), `domain_in` (email or URL host, subdomains included). A constrained argument must be present. |
| `rate_limits` | Sliding window per agent and tool pattern. Denied calls do not use quota. |
| `dlp.block` | Call is denied, or the tool result is withheld, if a detector fires. |
| `dlp.redact` | Value is replaced with `[REDACTED:<type>]` before the tool or the agent sees it. |
| `"*"` agent | Fallback for agents not listed. Unlisted agents are otherwise denied. |

Detectors: `private_key`, `aws_access_key`, `github_token`, `api_key`, `slack_token`,
`jwt`, `credit_card` (Luhn-checked), `email`.

Human approval: pass `approver=callable(agent, tool, args, reason) -> bool` to `Gateway`.
Without one, a call needing approval raises `ApprovalRequired`.

## Audit log

Each record carries the SHA-256 of the previous one, so an edited, deleted or reordered
record is detected. Arguments are stored after redaction by every detector; the log never
holds a detected secret.

```bash
agentgate verify audit.jsonl
# 4 records verified, chain intact
```

## CLI

```bash
agentgate check --policy examples/policy.json --agent support-bot --tool refund.create --args '{"amount": 20}'
agentgate scan notes.txt          # exit 2 if secrets or personal data are found
agentgate verify audit.jsonl      # exit 2 if the chain is broken
```

`check` exits 0 for allow, 2 for deny, 3 for approval required.

## Limits

- Detection is pattern based. It misses secrets with no recognisable format and data
  that has been encoded or split across calls.
- The hash chain shows tampering inside the file. Someone who can rewrite the whole file
  can rebuild the chain; ship the latest hash to a separate system to prevent that.
- Rate limits are in memory, per process.
- Enforcement only covers tools that are wrapped. Run the agent without other network or
  file access.

## Test

```bash
pytest -q
```

MIT licence.
