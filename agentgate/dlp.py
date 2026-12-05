"""Detect and redact secrets and personal data in tool arguments and results."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable


def _luhn(text: str) -> bool:
    digits = [int(c) for c in text if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


@dataclass(frozen=True)
class Detector:
    name: str
    pattern: re.Pattern
    validate: Callable[[str], bool] = lambda _: True


DETECTORS: dict[str, Detector] = {
    d.name: d
    for d in [
        Detector("private_key", re.compile(
            r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----.*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY-----|\Z)", re.S)),
        Detector("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
        Detector("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
        Detector("api_key", re.compile(r"\b(?:sk|rk|pk)[-_](?:live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{24,}\b")),
        Detector("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
        Detector("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
        Detector("credit_card", re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.])"), _luhn),
        Detector("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")),
    ]
}


@dataclass(frozen=True)
class Match:
    detector: str
    path: str  # where in the payload, e.g. "body.attachments[0]"
    start: int
    end: int


def _find(text: str, names: Iterable[str]) -> list[tuple[str, int, int]]:
    hits: list[tuple[str, int, int]] = []
    for name in names:
        det = DETECTORS[name]
        for m in det.pattern.finditer(text):
            if det.validate(m.group()):
                hits.append((name, m.start(), m.end()))
    # Drop hits nested inside an earlier, longer hit (an email inside a private key block).
    hits.sort(key=lambda h: (h[1], -(h[2] - h[1])))
    out: list[tuple[str, int, int]] = []
    for hit in hits:
        if not out or hit[1] >= out[-1][2]:
            out.append(hit)
    return out


def _walk(value: Any, path: str):
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _walk(str(key), f"{path}.{key}#key" if path else f"{key}#key")
            yield from _walk(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            yield from _walk(item, f"{path}[{i}]")
    elif isinstance(value, bytes):
        yield path, value.decode("utf-8", "replace")
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        yield path, str(value)


def scan(payload: Any, detectors: Iterable[str] | None = None) -> list[Match]:
    """Find sensitive values anywhere in a nested payload."""
    names = list(DETECTORS if detectors is None else detectors)
    unknown = [n for n in names if n not in DETECTORS]
    if unknown:
        raise KeyError(f"unknown detectors: {unknown}")
    return [
        Match(name, path, start, end)
        for path, text in _walk(payload, "")
        for name, start, end in _find(text, names)
    ]


def redact(payload: Any, detectors: Iterable[str] | None = None) -> Any:
    """Return a copy of the payload with every detected value replaced by ``[REDACTED:<type>]``."""
    names = list(DETECTORS if detectors is None else detectors)

    def clean(value: Any) -> Any:
        if isinstance(value, str):
            out, last = [], 0
            for name, start, end in _find(value, names):
                out += [value[last:start], f"[REDACTED:{name}]"]
                last = end
            return "".join(out) + value[last:]
        if isinstance(value, dict):
            return {clean(k) if isinstance(k, str) else k: clean(v) for k, v in value.items()}
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, tuple):
            return tuple(clean(v) for v in value)
        if isinstance(value, bytes):
            return clean(value.decode("utf-8", "replace")).encode()
        if isinstance(value, (int, float)) and not isinstance(value, bool) and _find(str(value), names):
            return clean(str(value))
        return value

    return clean(payload)
