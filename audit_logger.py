"""
Audit Logger Module
====================
Structured JSON audit logging for all sandbox operations.
Layer 6 of the security pipeline — provides a complete
audit trail of every action and violation.

Every execution attempt, policy decision, and resource
usage event is logged with timestamps and session context.
"""

import json
import os
import sys
import threading
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Optional


def _open_private(path: str, flags: int) -> int:
    """The log holds what people typed, so only its owner may read it."""
    return os.open(path, flags, 0o600)


@dataclass
class AuditEntry:
    """A single audit log entry."""
    timestamp: str
    session_id: str
    event_type: str  # EXECUTION or BLOCK
    input_text: str
    input_type: str
    verdict: str  # ALLOWED or BLOCKED
    severity: str
    details: dict = field(default_factory=dict)
    resource_usage: Optional[dict] = None
    execution_result: Optional[str] = None
    violations: list[str] = field(default_factory=list)
    duration_ms: float = 0.0
    user: str = "local"

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}


class AuditLogger:
    """
    Structured JSON audit logger for the sandbox.

    Provides:
    - JSON Lines (JSONL) log format for easy parsing
    - Session-level statistics
    - Log retrieval and filtering
    - Bounded size: the newest entries in memory, and two files on disk
    """

    def __init__(self, log_dir: Optional[str] = None, max_entries: int = 10_000,
                 max_bytes: int = 10 * 1024 * 1024):
        if log_dir is None:
            log_dir = os.path.join(os.path.dirname(__file__), "logs")
        os.makedirs(log_dir, mode=0o700, exist_ok=True)

        self.log_dir = log_dir
        self.log_file = os.path.join(log_dir, "audit_log.jsonl")
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self.session_id = self._generate_session_id()
        self._session_entries: deque[AuditEntry] = deque(maxlen=max_entries)

        # Session statistics: how often each user got each verdict
        self._session_start = datetime.now(timezone.utc).isoformat()
        self._verdicts: Counter[tuple[str, str]] = Counter()

    @staticmethod
    def _generate_session_id() -> str:
        """Generate a unique session identifier."""
        import hashlib
        seed = f"{time.time()}-{os.getpid()}"
        return hashlib.sha256(seed.encode()).hexdigest()[:12]

    @property
    def stats(self) -> dict:
        return self.stats_of(None)

    def stats_of(self, user: Optional[str]) -> dict:
        """The numbers of one user, or of everybody with None."""
        with self._lock:
            verdicts = Counter()
            for (name, verdict), count in self._verdicts.items():
                if user in (None, name):
                    verdicts[verdict] += count
        return {
            "session_id": self.session_id,
            "session_start": self._session_start,
            "total_executions": verdicts.total(),
            "total_blocked": verdicts["BLOCKED"],
            "total_allowed": verdicts["ALLOWED"],
        }

    def log(self, entry: AuditEntry):
        """
        Log an audit entry.

        Writes to both in-memory session log and persistent JSONL file.
        """
        entry.session_id = self.session_id
        with self._lock:
            self._session_entries.append(entry)
            self._verdicts[entry.user, entry.verdict] += 1

        # Write to JSONL file
        self._write_entry(entry)

    def log_execution(
        self,
        input_text: str,
        input_type: str,
        verdict: str,
        severity: str,
        result: Optional[str] = None,
        violations: Optional[list[str]] = None,
        resource_usage: Optional[dict] = None,
        details: Optional[dict] = None,
        duration_ms: float = 0.0,
        user: str = "local",
    ) -> AuditEntry:
        """Convenience method to log an execution event."""
        entry = AuditEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            session_id=self.session_id,
            event_type="EXECUTION" if verdict == "ALLOWED" else "BLOCK",
            input_text=input_text[:500],  # Truncate long inputs for the log
            input_type=input_type,
            verdict=verdict,
            severity=severity,
            details=details or {},
            resource_usage=resource_usage,
            execution_result=result[:1000] if result else None,  # Truncate long results
            violations=violations or [],
            duration_ms=duration_ms,
            user=user,
        )
        self.log(entry)
        return entry

    def _write_entry(self, entry: AuditEntry):
        """Write an entry to the JSONL log file."""
        line = json.dumps(entry.to_dict(), default=str) + "\n"
        try:
            with self._lock:
                if os.path.exists(self.log_file) and os.path.getsize(self.log_file) > self.max_bytes:
                    os.replace(self.log_file, self.log_file + ".1")
                with open(self.log_file, "a", encoding="utf-8", opener=_open_private) as f:
                    os.fchmod(f.fileno(), 0o600)  # an older version let every user read it
                    f.write(line)
        except OSError as e:
            print(f"[AUDIT] Failed to write log: {e}", file=sys.stderr)

    def get_session_logs(self, limit: int = 100, user: Optional[str] = None) -> list[dict]:
        """Get recent log entries from this session, of one user or of everybody with None."""
        return [e.to_dict() for e in self._entries(user)[-limit:]]

    def get_all_logs(self, limit: int = 100) -> list[dict]:
        """Read log entries from the persistent log file."""
        try:
            with open(self.log_file, encoding="utf-8") as f:
                lines = deque(f, maxlen=limit)
        except OSError:
            return []
        entries = []
        for line in lines:
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return entries

    def _entries(self, user: Optional[str] = None) -> list[AuditEntry]:
        with self._lock:
            return [e for e in self._session_entries if user in (None, e.user)]

    def get_violations_summary(self, user: Optional[str] = None) -> dict:
        """Get a summary of all violations in this session."""
        violations = {}
        for entry in self._entries(user):
            for v in entry.violations:
                violations[v] = violations.get(v, 0) + 1

        return {
            "total_violations": sum(violations.values()),
            "unique_violations": len(violations),
            "violation_counts": dict(
                sorted(violations.items(), key=lambda x: x[1], reverse=True)
            ),
        }

    def export_session(self, filepath: Optional[str] = None) -> str:
        """Export session logs to a JSON file."""
        if filepath is None:
            filepath = os.path.join(
                self.log_dir,
                f"session_{self.session_id}_{int(time.time())}.json"
            )

        data = {
            "session_id": self.session_id,
            "stats": self.stats,
            "violations_summary": self.get_violations_summary(),
            "entries": [e.to_dict() for e in self._entries()],
        }

        with open(filepath, 'w', encoding='utf-8', opener=_open_private) as f:
            json.dump(data, f, indent=2, default=str)

        return filepath
