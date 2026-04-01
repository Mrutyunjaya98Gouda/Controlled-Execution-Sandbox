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
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional, Any


@dataclass
class AuditEntry:
    """A single audit log entry."""
    timestamp: str
    session_id: str
    event_type: str  # EXECUTION, BLOCK, WARNING, ERROR, SYSTEM
    input_text: str
    input_type: str
    verdict: str  # ALLOWED, BLOCKED, ERROR
    severity: str
    details: dict = field(default_factory=dict)
    resource_usage: Optional[dict] = None
    execution_result: Optional[str] = None
    violations: list[str] = field(default_factory=list)
    duration_ms: float = 0.0

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}


class AuditLogger:
    """
    Structured JSON audit logger for the sandbox.

    Provides:
    - JSON Lines (JSONL) log format for easy parsing
    - Session-level statistics
    - Log retrieval and filtering
    - Automatic log rotation (configurable max size)
    """

    def __init__(self, log_dir: Optional[str] = None, max_entries: int = 10000):
        if log_dir is None:
            log_dir = os.path.join(os.path.dirname(__file__), "logs")
        os.makedirs(log_dir, exist_ok=True)

        self.log_dir = log_dir
        self.log_file = os.path.join(log_dir, "audit_log.jsonl")
        self.max_entries = max_entries
        self.session_id = self._generate_session_id()
        self._session_entries: list[AuditEntry] = []

        # Session statistics
        self._stats = {
            "session_start": datetime.now(timezone.utc).isoformat(),
            "total_executions": 0,
            "total_blocked": 0,
            "total_warnings": 0,
            "total_errors": 0,
            "total_allowed": 0,
        }

    @staticmethod
    def _generate_session_id() -> str:
        """Generate a unique session identifier."""
        import hashlib
        seed = f"{time.time()}-{os.getpid()}"
        return hashlib.sha256(seed.encode()).hexdigest()[:12]

    @property
    def stats(self) -> dict:
        return {
            "session_id": self.session_id,
            **self._stats,
            "entries_this_session": len(self._session_entries),
        }

    def log(self, entry: AuditEntry):
        """
        Log an audit entry.

        Writes to both in-memory session log and persistent JSONL file.
        """
        entry.session_id = self.session_id
        self._session_entries.append(entry)

        # Update stats
        self._stats["total_executions"] += 1
        if entry.verdict == "BLOCKED":
            self._stats["total_blocked"] += 1
        elif entry.verdict == "ALLOWED":
            self._stats["total_allowed"] += 1
        if entry.event_type == "WARNING":
            self._stats["total_warnings"] += 1
        if entry.event_type == "ERROR":
            self._stats["total_errors"] += 1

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
        )
        self.log(entry)
        return entry

    def _write_entry(self, entry: AuditEntry):
        """Write an entry to the JSONL log file."""
        try:
            with open(self.log_file, 'a') as f:
                f.write(json.dumps(entry.to_dict(), default=str) + '\n')
        except OSError as e:
            print(f"[AUDIT] Failed to write log: {e}")

    def get_session_logs(self, limit: int = 100) -> list[dict]:
        """Get recent log entries from this session."""
        entries = self._session_entries[-limit:]
        return [e.to_dict() for e in entries]

    def get_all_logs(self, limit: int = 100) -> list[dict]:
        """Read log entries from the persistent log file."""
        entries = []
        try:
            if os.path.exists(self.log_file):
                with open(self.log_file, 'r') as f:
                    lines = f.readlines()
                    for line in lines[-limit:]:
                        try:
                            entries.append(json.loads(line.strip()))
                        except json.JSONDecodeError:
                            continue
        except OSError:
            pass
        return entries

    def get_violations_summary(self) -> dict:
        """Get a summary of all violations in this session."""
        violations = {}
        for entry in self._session_entries:
            for v in entry.violations:
                violations[v] = violations.get(v, 0) + 1

        return {
            "total_violations": sum(violations.values()),
            "unique_violations": len(violations),
            "violation_counts": dict(
                sorted(violations.items(), key=lambda x: x[1], reverse=True)
            ),
        }

    def clear_session(self):
        """Clear the in-memory session log."""
        self._session_entries.clear()
        self._stats = {
            "session_start": datetime.now(timezone.utc).isoformat(),
            "total_executions": 0,
            "total_blocked": 0,
            "total_warnings": 0,
            "total_errors": 0,
            "total_allowed": 0,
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
            "entries": [e.to_dict() for e in self._session_entries],
        }

        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2, default=str)

        return filepath
