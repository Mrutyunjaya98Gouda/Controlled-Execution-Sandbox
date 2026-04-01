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

from static_analyzer import Severity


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

    def __init__(self, allowed_dirs: Optional[list[str]] = None):
        """
        Initialize the filesystem guard.

        Args:
            allowed_dirs: List of directories that are accessible.
                          If None, a safe default sandbox directory is used.
        """
        if allowed_dirs is None:
            # Create a sandbox temp directory
            sandbox_dir = os.path.join(os.path.dirname(__file__), "sandbox_workspace")
            os.makedirs(sandbox_dir, exist_ok=True)
            self.allowed_dirs = [os.path.realpath(sandbox_dir)]
        else:
            self.allowed_dirs = [os.path.realpath(d) for d in allowed_dirs]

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

        # Resolve the real path (follows symlinks, normalizes ..)
        try:
            resolved = os.path.realpath(os.path.expanduser(path))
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
            resolved.startswith(allowed_dir)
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
