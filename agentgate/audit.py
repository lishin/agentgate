"""Append-only, hash-chained audit log. Editing or deleting any record breaks the chain."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(prev: str, body: dict[str, Any]) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None = None, clock=time.time) -> None:
        self.path = Path(path) if path else None
        self.clock = clock
        self.records: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._last = GENESIS
        self._seq = 0
        if self.path and self.path.exists():
            ok, count, problem = verify_log(self.path)
            if not ok:
                raise ValueError(f"existing audit log {self.path} is corrupt: {problem}")
            if count:
                with open(self.path) as fh:
                    last = json.loads([line for line in fh if line.strip()][-1])
                self._last, self._seq = last["hash"], last["seq"] + 1

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            body = {"seq": self._seq, "ts": self.clock(), **event}
            # Round-trip through JSON so the hash covers exactly what is stored.
            body = json.loads(json.dumps(body, ensure_ascii=False, default=str))
            record = {**body, "prev": self._last, "hash": _digest(self._last, body)}
            if self.path:
                with open(self.path, "a") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
            self.records.append(record)
            self._last, self._seq = record["hash"], self._seq + 1
            return record


def verify_log(path: str | Path) -> tuple[bool, int, str | None]:
    """Return (intact, records checked, description of the first problem)."""
    prev, count = GENESIS, 0
    with open(path) as fh:
        for line_no, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                body = {k: v for k, v in record.items() if k not in ("prev", "hash")}
                stored_prev, stored_hash = record["prev"], record["hash"]
            except (ValueError, KeyError, TypeError, AttributeError):
                return False, count, f"line {line_no}: not a valid audit record"
            if body.get("seq") != count:
                return False, count, f"line {line_no}: expected seq {count}, found {body.get('seq')}"
            if stored_prev != prev:
                return False, count, f"line {line_no}: chain broken (a record was removed or reordered)"
            if _digest(prev, body) != stored_hash:
                return False, count, f"line {line_no}: record was modified"
            prev, count = stored_hash, count + 1
    return True, count, None
