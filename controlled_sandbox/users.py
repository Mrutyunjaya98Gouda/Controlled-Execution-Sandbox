"""Who may use the dashboard. Tokens are random, and only their hashes are kept.

The file is JSON: {"alice": {"token_sha256": "...", "admin": false}}
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,31}")
MIN_TOKEN_LENGTH = 32


class UsersError(ValueError):
    """The file with the users is wrong, so nobody may be let in."""


@dataclass(frozen=True)
class User:
    name: str
    admin: bool = False  # sees the entries and numbers of everybody


def _hash(token: str) -> str:
    # A fast hash is enough, because nobody can guess 256 random bits.
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


class Users:
    def __init__(self, by_hash: dict[str, User], file: Path | None = None):
        self._by_hash = by_hash
        self._file = file
        self._version = self._file_version()

    @classmethod
    def with_one_token(cls, token: str) -> "Users":
        if len(token) < MIN_TOKEN_LENGTH:
            raise UsersError(f"The token needs at least {MIN_TOKEN_LENGTH} characters: openssl rand -hex 32")
        return cls({_hash(token): User("admin", admin=True)})

    @classmethod
    def load(cls, path: str | os.PathLike) -> "Users":
        users = cls({}, Path(path))
        users._by_hash = cls._load(users._file)
        return users

    @staticmethod
    def _load(path: Path) -> dict[str, User]:
        by_hash = {}
        for name, entry in _read(path).items():
            if entry["token_sha256"] in by_hash:
                raise UsersError(f"{path}: two users have the same token")
            by_hash[entry["token_sha256"]] = User(name, entry["admin"])
        if not by_hash:
            raise UsersError(f"{path} has no users")
        return by_hash

    def _file_version(self) -> tuple | None:
        if self._file is None:
            return None
        try:
            found = self._file.stat()
        except OSError:
            return ()
        return found.st_ino, found.st_mtime_ns, found.st_size

    def find(self, token: str) -> User | None:
        """The user with this token. A changed file counts at once, so that a token can be withdrawn."""
        version = self._file_version()
        if version != self._version:
            try:
                self._by_hash = self._load(self._file)
            except UsersError as e:
                print(f"Nobody can log in: {e}", file=sys.stderr)
                self._by_hash = {}
            self._version = version
        given = _hash(token)
        found = None
        for known, user in self._by_hash.items():
            if hmac.compare_digest(given, known):
                found = user
        return found


def _read(path: Path) -> dict:
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
        if path.stat().st_mode & 0o022:
            raise ValueError("other users of this machine can change it")
        if not isinstance(entries, dict):
            raise ValueError("it must be an object")
        for name, entry in entries.items():
            if not NAME.fullmatch(name):
                raise ValueError(f"{name!r} is not a valid name")
            if (
                not isinstance(entry, dict)
                or set(entry) != {"token_sha256", "admin"}
                or not re.fullmatch(r"[0-9a-f]{64}", str(entry["token_sha256"]))
                or type(entry["admin"]) is not bool
            ):
                raise ValueError(f"the entry of {name} is wrong")
    except (OSError, ValueError, RecursionError) as e:
        raise UsersError(f"{path} cannot be used: {e}") from e
    return entries


def _write(path: Path, entries: dict) -> None:
    """Replace the file as a whole, so that a crash leaves the old one or the new one."""
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")  # mode 0600
    try:
        with open(fd, "w", encoding="utf-8") as f:
            json.dump(entries, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        # The service may run as another user than the one who edits the file. So a file keeps its
        # owner and mode, and one that root creates can be read by the group of its folder.
        if path.exists():
            old = path.stat()
            os.chmod(temporary, old.st_mode & 0o777)
            if os.geteuid() == 0:
                os.chown(temporary, old.st_uid, old.st_gid)
        elif os.geteuid() == 0:
            os.chmod(temporary, 0o640)
            os.chown(temporary, 0, path.parent.stat().st_gid)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def add_user(path: str | os.PathLike, name: str, admin: bool = False) -> str:
    """Add a user, or give an existing one a new token. Returns the token, which is not kept."""
    if not NAME.fullmatch(name):
        raise UsersError("A name has up to 32 small letters, digits, '.', '_' and '-'")
    path = Path(path)
    entries = _read(path) if path.exists() else {}
    token = secrets.token_hex(32)
    entries[name] = {"token_sha256": _hash(token), "admin": admin}
    _write(path, entries)
    return token


def remove_user(path: str | os.PathLike, name: str) -> None:
    entries = _read(Path(path))
    if name not in entries:
        raise UsersError(f"There is no user {name}")
    del entries[name]
    _write(Path(path), entries)
