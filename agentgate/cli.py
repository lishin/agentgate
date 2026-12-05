"""Command line: `agentgate check | scan | verify`."""
from __future__ import annotations

import argparse
import json
import sys

from .audit import AuditLog, verify_log
from .dlp import redact, scan
from .gateway import Gateway
from .policy import Policy, PolicyError

EXIT = {"allow": 0, "deny": 2, "approval_required": 3}


def cmd_check(args) -> int:
    try:
        policy = Policy.load(args.policy)
        call_args = json.loads(args.args)
    except (OSError, PolicyError, ValueError) as exc:
        print(f"agentgate: {exc}", file=sys.stderr)
        return 1
    gateway = Gateway(policy, AuditLog(args.log) if args.log else None)
    decision = gateway.authorize(args.agent, args.tool, call_args)
    print(json.dumps({"effect": decision.effect, "reason": decision.reason, "args": decision.args,
                      "redactions": decision.redactions}, indent=2))
    return EXIT[decision.effect]


def cmd_scan(args) -> int:
    text = sys.stdin.read() if args.file == "-" else open(args.file, errors="replace").read()
    matches = scan(text)
    for m in matches:
        line = text.count("\n", 0, m.start) + 1
        print(f"{args.file}:{line}: {m.detector}")
    if args.redact:
        sys.stdout.write(redact(text))
    return 2 if matches else 0


def cmd_verify(args) -> int:
    try:
        ok, count, problem = verify_log(args.log)
    except OSError as exc:
        print(f"agentgate: {exc}", file=sys.stderr)
        return 1
    print(f"{count} records verified, chain intact" if ok else f"TAMPERED after {count} valid records: {problem}")
    return 0 if ok else 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="agentgate", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="evaluate one tool call against a policy")
    p.add_argument("--policy", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--tool", required=True)
    p.add_argument("--args", default="{}", help="tool arguments as JSON")
    p.add_argument("--log", help="append the decision to this audit log")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("scan", help="find secrets and personal data in a file ('-' for stdin)")
    p.add_argument("file")
    p.add_argument("--redact", action="store_true", help="also print the redacted text")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("verify", help="check an audit log's hash chain")
    p.add_argument("log")
    p.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
