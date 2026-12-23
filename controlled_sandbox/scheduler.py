"""Decides who may run next, so that one user cannot take the whole machine.

A run starts at once if there is room. Otherwise it waits. A free place goes to the
user with the fewest runs in progress, and among those to the oldest request.
"""

import contextlib
import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

# How often a waiting request looks whether its client is still there.
CHECK_SECONDS = 0.5


@dataclass(frozen=True)
class LoadLimits:
    """Limits for all runs together, and for each user."""

    max_parallel_runs: int = 4
    max_parallel_runs_per_user: int = 2
    max_waiting_runs: int = 32
    max_waiting_runs_per_user: int = 8
    max_wait_seconds: int = 30
    total_memory_mb: int = 512  # needs control groups

    def __post_init__(self):
        for name, value in vars(self).items():
            least = 0 if "waiting" in name else 1
            if type(value) is not int or value < least:
                raise ValueError(f"{name} must be a whole number of at least {least}, not {value!r}")


class Refused(Exception):
    """There is no place for this run. The text is meant for the user."""


class ClientGone(Exception):
    """Nobody waits for the result any more, so the run was not started."""


class _Ticket:
    def __init__(self, user: str):
        self.user = user
        self.admitted = False


class Scheduler:
    def __init__(self, limits: LoadLimits):
        self.limits = limits
        self._changed = threading.Condition()
        self._running: Counter[str] = Counter()
        self._waiting: list[_Ticket] = []  # oldest first

    @property
    def stats(self) -> dict:
        with self._changed:
            return {"running": self._running.total(), "waiting": len(self._waiting)}

    @contextlib.contextmanager
    def place(self, user: str, is_gone: Callable[[], bool] = lambda: False):
        """Wait for a place, hold it during the with block, and give it to the next one."""
        self._enter(user, is_gone)
        try:
            yield
        finally:
            with self._changed:
                self._leave(user)

    def _leave(self, user: str) -> None:
        self._running[user] -= 1
        if not self._running[user]:
            del self._running[user]  # so that old names do not pile up
        self._admit()

    def _admit(self) -> None:
        while self._running.total() < self.limits.max_parallel_runs:
            able = [t for t in self._waiting if self._running[t.user] < self.limits.max_parallel_runs_per_user]
            if not able:
                return
            # min() returns the first of equals, which is the oldest.
            ticket = min(able, key=lambda t: self._running[t.user])
            self._waiting.remove(ticket)
            self._running[ticket.user] += 1
            ticket.admitted = True
            self._changed.notify_all()

    def _enter(self, user: str, is_gone: Callable[[], bool]) -> None:
        limits = self.limits
        deadline = time.monotonic() + limits.max_wait_seconds
        with self._changed:
            ticket = _Ticket(user)
            self._waiting.append(ticket)
            self._admit()
            if ticket.admitted:
                return
            try:
                # The new ticket is in the list itself.
                if sum(t.user == user for t in self._waiting) > limits.max_waiting_runs_per_user:
                    raise Refused("You have too many runs waiting. Try again soon.")
                if len(self._waiting) > limits.max_waiting_runs:
                    raise Refused("Too many runs are waiting. Try again soon.")
                while not ticket.admitted:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise Refused(f"No place became free in {limits.max_wait_seconds} seconds. Try again.")
                    self._changed.wait(min(left, CHECK_SECONDS))
                    if is_gone():
                        raise ClientGone
            except BaseException:
                # The place may have been given to this ticket in the meantime.
                if ticket.admitted:
                    self._leave(user)
                else:
                    self._waiting.remove(ticket)
                raise
