"""Declarative policy: which agent may call which tool, with which arguments, how often."""
from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .dlp import DETECTORS

ALLOW, DENY, APPROVAL = "allow", "deny", "approval_required"
_CONSTRAINT_KEYS = {"equals", "one_of", "max", "min", "max_length", "regex", "path_prefix", "domain_in"}
_AGENT_KEYS = {"allow", "deny", "require_approval", "constraints", "rate_limits"}


class PolicyError(ValueError):
    pass


def _domain(value: str) -> str:
    value = value.strip().lower()
    if "://" in value:
        return urlsplit(value).hostname or ""
    if "@" in value:
        return value.rsplit("@", 1)[1]
    return value.split("/", 1)[0].split(":", 1)[0]


def check_constraint(rule: dict[str, Any], value: Any) -> str | None:
    """Return why ``value`` violates ``rule``, or None when it passes."""
    if "equals" in rule and value != rule["equals"]:
        return f"must equal {rule['equals']!r}"
    if "one_of" in rule and value not in rule["one_of"]:
        return f"must be one of {rule['one_of']!r}"
    if "max" in rule or "min" in rule:
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return "must be a number"
        if "max" in rule and value > rule["max"]:
            return f"must be <= {rule['max']}"
        if "min" in rule and value < rule["min"]:
            return f"must be >= {rule['min']}"
    if "max_length" in rule and (not hasattr(value, "__len__") or len(value) > rule["max_length"]):
        return f"must have length <= {rule['max_length']}"
    values = value if isinstance(value, (list, tuple)) else [value]
    if "regex" in rule:
        if not all(isinstance(v, str) and re.fullmatch(rule["regex"], v) for v in values):
            return f"must match /{rule['regex']}/"
    if "path_prefix" in rule:
        for v in values:
            if not isinstance(v, str) or "\x00" in v:
                return "must be a path"
            # Resolve `..` before comparing so /data/public/../secret does not pass.
            resolved = posixpath.normpath(v.replace("\\", "/"))
            if not any(
                resolved == p.rstrip("/") or resolved.startswith(p.rstrip("/") + "/")
                for p in rule["path_prefix"]
            ):
                return f"path must be under {rule['path_prefix']!r}"
    if "domain_in" in rule:
        allowed = [d.lower() for d in rule["domain_in"]]
        for v in values:
            host = _domain(v) if isinstance(v, str) else ""
            if not any(host == d or host.endswith("." + d) for d in allowed):
                return f"domain must be one of {rule['domain_in']!r}"
    return None


@dataclass
class AgentPolicy:
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    require_approval: list[str] = field(default_factory=list)
    constraints: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    rate_limits: dict[str, dict[str, float]] = field(default_factory=dict)


@dataclass
class Policy:
    default: str = DENY
    agents: dict[str, AgentPolicy] = field(default_factory=dict)
    dlp_block: list[str] = field(default_factory=list)
    dlp_redact: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Policy":
        default = raw.get("default", DENY)
        if default not in (ALLOW, DENY):
            raise PolicyError("default must be 'allow' or 'deny'")
        agents: dict[str, AgentPolicy] = {}
        for name, spec in raw.get("agents", {}).items():
            unknown = set(spec) - _AGENT_KEYS
            if unknown:
                raise PolicyError(f"agent {name!r}: unknown keys {sorted(unknown)}")
            for tool, fields_ in spec.get("constraints", {}).items():
                for arg, rule in fields_.items():
                    bad = set(rule) - _CONSTRAINT_KEYS
                    if bad:
                        raise PolicyError(f"agent {name!r}, {tool}.{arg}: unknown constraint {sorted(bad)}")
                    if "regex" in rule:
                        try:
                            re.compile(rule["regex"])
                        except re.error as exc:
                            raise PolicyError(f"agent {name!r}, {tool}.{arg}: bad regex: {exc}") from None
            for tool, limit in spec.get("rate_limits", {}).items():
                if set(limit) != {"max_calls", "per_seconds"} or limit["per_seconds"] <= 0:
                    raise PolicyError(f"agent {name!r}, rate limit for {tool}: need max_calls and per_seconds > 0")
            agents[name] = AgentPolicy(**spec)
        dlp = raw.get("dlp", {})
        for key in ("block", "redact"):
            unknown = [d for d in dlp.get(key, []) if d not in DETECTORS]
            if unknown:
                raise PolicyError(f"dlp.{key}: unknown detectors {unknown}; known: {sorted(DETECTORS)}")
        return cls(default, agents, list(dlp.get("block", [])), list(dlp.get("redact", [])))

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        with open(path) as fh:
            return cls.from_dict(json.load(fh))

    def agent(self, name: str) -> AgentPolicy | None:
        return self.agents.get(name) or self.agents.get("*")

    def evaluate(self, agent: str, tool: str, args: dict[str, Any]) -> tuple[str, str]:
        """Static decision (no rate limits, no DLP): (effect, reason). Deny wins over approval over allow."""
        spec = self.agent(agent)
        if spec is None:
            return DENY, f"agent {agent!r} is not in the policy"

        def matches(patterns: list[str]) -> str | None:
            return next((p for p in patterns if fnmatchcase(tool, p)), None)

        if (p := matches(spec.deny)) is not None:
            return DENY, f"tool {tool!r} is denied by rule {p!r}"
        approval = matches(spec.require_approval)
        allowed = matches(spec.allow)
        if approval is None and allowed is None:
            if self.default == ALLOW:
                return ALLOW, "allowed by default"
            return DENY, f"tool {tool!r} is not allowed for agent {agent!r}"

        for pattern, fields_ in spec.constraints.items():
            if not fnmatchcase(tool, pattern):
                continue
            for arg, rule in fields_.items():
                if arg not in args:
                    return DENY, f"argument {arg!r} is required by policy"
                problem = check_constraint(rule, args[arg])
                if problem:
                    return DENY, f"argument {arg!r} {problem}"
        if approval is not None:
            return APPROVAL, f"tool {tool!r} needs human approval (rule {approval!r})"
        return ALLOW, f"allowed by rule {allowed!r}"
