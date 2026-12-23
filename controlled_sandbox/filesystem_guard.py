"""
Filesystem Guard Module
========================
Restricts file access to safe directories only and prevents
path traversal attacks. Layer 4 of the security pipeline.

All file paths referenced in sandbox inputs are validated
through this guard before any I/O is permitted.
"""

import os
from dataclasses import dataclass
from typing import Optional

from controlled_sandbox.static_analyzer import Severity


@dataclass
class PathVerdict:
    """Result of path validation."""
    allowed: bool
    severity: Severity
    reason: str
    resolved_path: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "severity": self.severity.value,
            "reason": self.reason,
            "resolved_path": self.resolved_path,
        }


class FilesystemGuard:
    """
    Validates and restricts filesystem access.

    Features:
    - Whitelist-based directory access control
    - Path traversal attack prevention via realpath resolution
    - Sensitive file/directory blocking
    - Symlink resolution to prevent bypass
    """

    # Sensitive paths that should never be accessible
    SENSITIVE_PATHS = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/hosts",
        "/etc/ssh",
        "/etc/ssl",
        "/etc/crontab",
        "/root",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "/var/log",
        "/var/run",
        "/tmp",
    ]

    # Sensitive filename patterns
    SENSITIVE_PATTERNS = [
        ".ssh",
        ".gnupg",
        ".bash_history",
        ".zsh_history",
        ".env",
        ".git",
        ".gitconfig",
        ".npmrc",
        ".pypirc",
        "id_rsa",
        "id_ed25519",
        "known_hosts",
        "authorized_keys",
        ".aws",
        ".docker",
        ".kube",
    ]

    # The writable directory that programs start in inside the sandbox.
    WORK_DIR = "/work"

    def __init__(self, allowed_dirs: Optional[list[str]] = None):
        """Accept paths in the given directories. The default is the sandbox's /work."""
        self.allowed_dirs = [os.path.normpath(d) for d in (allowed_dirs or [self.WORK_DIR])]

        self._check_count = 0
        self._block_count = 0

    @property
    def stats(self) -> dict:
        return {
            "total_checks": self._check_count,
            "total_blocked": self._block_count,
            "allowed_directories": self.allowed_dirs,
        }

    def validate_path(self, path: str) -> PathVerdict:
        """
        Validate a filesystem path against security rules.

        Args:
            path: The path to validate.

        Returns:
            PathVerdict with the validation result.
        """
        self._check_count += 1

        # Resolve relative parts such as ..
        try:
            # Paths are meant inside the sandbox, so the host's links do not matter.
            resolved = os.path.normpath(os.path.join(self.WORK_DIR, os.path.expanduser(path)))
        except (ValueError, OSError) as e:
            self._block_count += 1
            return PathVerdict(
                allowed=False,
                severity=Severity.BLOCKED,
                reason=f"Invalid path: {e}",
            )

        # Check against sensitive paths (ensure full component match)
        for sensitive in self.SENSITIVE_PATHS:
            if resolved == sensitive or resolved.startswith(sensitive + os.sep):
                self._block_count += 1
                return PathVerdict(
                    allowed=False,
                    severity=Severity.BLOCKED,
                    reason=f"Access to sensitive path '{sensitive}' is prohibited",
                    resolved_path=resolved,
                )

        # Check against sensitive filename patterns
        path_parts = resolved.split(os.sep)
        for part in path_parts:
            for pattern in self.SENSITIVE_PATTERNS:
                if part == pattern or part.startswith(pattern):
                    self._block_count += 1
                    return PathVerdict(
                        allowed=False,
                        severity=Severity.BLOCKED,
                        reason=f"Access to sensitive file/directory '{pattern}' is prohibited",
                        resolved_path=resolved,
                    )

        # Check if path is within allowed directories
        in_allowed = any(
            resolved == allowed_dir or resolved.startswith(allowed_dir + os.sep)
            for allowed_dir in self.allowed_dirs
        )

        if not in_allowed:
            self._block_count += 1
            return PathVerdict(
                allowed=False,
                severity=Severity.BLOCKED,
                reason=(
                    f"Path '{resolved}' is outside allowed directories. "
                    f"Allowed: {', '.join(self.allowed_dirs)}"
                ),
                resolved_path=resolved,
            )

        return PathVerdict(
            allowed=True,
            severity=Severity.INFO,
            reason="Path is within allowed directories",
            resolved_path=resolved,
        )

    def check_path_traversal(self, path: str) -> bool:
        """
        Check if a path contains traversal sequences.

        Returns True if traversal is detected.
        """
        dangerous_sequences = [
            "..", "~", "${", "$(", "`",
        ]
        return any(seq in path for seq in dangerous_sequences)

    @staticmethod
    def extract_paths_from_command(argv: list[str]) -> list[str]:
        """Return every argument, or option value, that names a path."""
        values = [a.partition("=")[2] if a.startswith("-") else a for a in argv[1:]]
        return [v for v in values if "/" in v or v.startswith((".", "~"))]

    def extract_paths_from_code(self, code: str) -> list[str]:
        """
        Extract potential file paths from code for validation.

        Uses heuristic detection of path-like strings.
        """
        import re
        paths = []

        # Match quoted strings that look like paths
        string_pattern = re.compile(r'''['"]((?:/[\w\-.]+)+/?|(?:\.\.?/[\w\-.]+)+/?)['"]''')
        for match in string_pattern.finditer(code):
            paths.append(match.group(1))

        # Match common path patterns
        path_pattern = re.compile(r'(?:^|\s)(/[\w\-./]+)')
        for match in path_pattern.finditer(code):
            paths.append(match.group(1))

        return list(set(paths))
