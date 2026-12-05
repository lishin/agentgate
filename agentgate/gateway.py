"""The enforcement point every agent tool call goes through."""
from __future__ import annotations

import functools
import inspect
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Callable

from .audit import AuditLog
from .dlp import redact, scan
from .policy import ALLOW, APPROVAL, DENY, Policy


class PermissionDenied(Exception):
    def __init__(self, decision: "Decision") -> None:
        super().__init__(decision.reason)
        self.decision = decision


class ApprovalRequired(PermissionDenied):
    """Raised when a call needs a human and no approver said yes."""


@dataclass
class Decision:
    effect: str
    reason: str
    agent: str
    tool: str
    args: dict[str, Any] = field(default_factory=dict)  # after redaction; pass these to the tool
    redactions: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.effect == ALLOW


# (agent, tool, redacted args, reason) -> True to approve
Approver = Callable[[str, str, dict, str], bool]


class Gateway:
    def __init__(
        self,
        policy: Policy,
        audit: AuditLog | None = None,
        approver: Approver | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.policy = policy
        self.audit = audit if audit is not None else AuditLog(clock=clock)
        self.approver = approver
        self.clock = clock
        self._calls: dict[tuple[str, str], deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _rate_limited(self, agent: str, tool: str) -> str | None:
        spec = self.policy.agent(agent)
        if spec is None:
            return None
        now = self.clock()
        with self._lock:
            hit = []
            for pattern, limit in spec.rate_limits.items():
                if not fnmatchcase(tool, pattern):
                    continue
                window = self._calls[(agent, pattern)]
                while window and window[0] <= now - limit["per_seconds"]:
                    window.popleft()
                if len(window) >= limit["max_calls"]:
                    return (f"rate limit for {pattern!r} exceeded "
                            f"({limit['max_calls']} calls per {limit['per_seconds']:g}s)")
                hit.append(window)
            for window in hit:
                window.append(now)
        return None

    def authorize(self, agent: str, tool: str, args: dict[str, Any] | None = None) -> Decision:
        """Decide one call and write it to the audit log. Never raises on a denial."""
        args = dict(args or {})
        redacted_args = redact(args)  # the log never stores a detected secret
        effect, reason = self.policy.evaluate(agent, tool, args)
        redactions: list[str] = []
        safe_args = args

        if effect != DENY:
            blocked = sorted({m.detector for m in scan(args, self.policy.dlp_block)})
            if blocked:
                effect, reason = DENY, f"arguments contain blocked data: {', '.join(blocked)}"
        if effect != DENY and self.policy.dlp_redact:
            redactions = sorted({m.detector for m in scan(args, self.policy.dlp_redact)})
            if redactions:
                safe_args = redact(args, self.policy.dlp_redact)
        if effect == APPROVAL and self.approver is not None:
            if self.approver(agent, tool, redacted_args, reason):
                effect, reason = ALLOW, f"approved by human ({reason})"
            else:
                effect, reason = DENY, f"human approval refused ({reason})"
        if effect == ALLOW:
            limited = self._rate_limited(agent, tool)
            if limited:
                effect, reason = DENY, limited

        decision = Decision(effect, reason, agent, tool, safe_args if effect == ALLOW else redacted_args, redactions)
        self.audit.append({
            "event": "tool_call", "agent": agent, "tool": tool, "args": redacted_args,
            "effect": effect, "reason": reason, "redactions": redactions,
        })
        return decision

    def filter_result(self, agent: str, tool: str, result: Any) -> Any:
        """Apply DLP to what a tool returned before the agent sees it."""
        blocked = sorted({m.detector for m in scan(result, self.policy.dlp_block)})
        redactions = sorted({m.detector for m in scan(result, self.policy.dlp_redact)})
        if blocked or redactions:
            self.audit.append({
                "event": "tool_result", "agent": agent, "tool": tool,
                "effect": DENY if blocked else ALLOW, "blocked": blocked, "redactions": redactions,
            })
        if blocked:
            raise PermissionDenied(Decision(
                DENY, f"result contains blocked data: {', '.join(blocked)}", agent, tool))
        return redact(result, self.policy.dlp_redact) if redactions else result

    def call(self, agent: str, tool: str, func: Callable[..., Any], **args: Any) -> Any:
        """Authorize, run ``func`` with the (possibly redacted) arguments, and filter its result."""
        decision = self.authorize(agent, tool, args)
        if decision.effect == APPROVAL:
            raise ApprovalRequired(decision)
        if not decision.allowed:
            raise PermissionDenied(decision)
        return self.filter_result(agent, tool, func(**decision.args))

    def guard(self, tool: str, agent_arg: str = "agent") -> Callable:
        """Decorator. The wrapped function gains a keyword-only ``agent`` argument."""

        def wrap(func: Callable[..., Any]) -> Callable[..., Any]:
            signature = inspect.signature(func)

            @functools.wraps(func)
            def inner(*a: Any, **kw: Any) -> Any:
                if agent_arg not in kw:
                    raise TypeError(f"{func.__name__}() requires the keyword argument {agent_arg!r}")
                agent = kw.pop(agent_arg)
                bound = signature.bind(*a, **kw)
                bound.apply_defaults()
                return self.call(agent, tool, func, **bound.arguments)

            return inner

        return wrap
