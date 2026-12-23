import random
import threading
import time
from collections import Counter

import pytest

from controlled_sandbox.scheduler import ClientGone, LoadLimits, Refused, Scheduler


class Request(threading.Thread):
    """Asks for a place, reports when it has one, and keeps it until told to stop."""

    def __init__(self, scheduler, user, order, is_gone=lambda: False):
        super().__init__(daemon=True)
        self.scheduler, self.user, self.order, self.is_gone = scheduler, user, order, is_gone
        self.stop, self.error = threading.Event(), None
        self.start()

    def run(self):
        try:
            with self.scheduler.place(self.user, self.is_gone):
                self.order.append(self.user)
                self.stop.wait(10)
        except (Refused, ClientGone) as e:
            self.error = e

    def finish(self):
        self.stop.set()
        self.join(10)


def until(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.002)


def add(scheduler, user, order, **kwargs):
    """Start a request, and return once the scheduler has seen it."""
    before = sum(scheduler.stats.values())
    request = Request(scheduler, user, order, **kwargs)
    until(lambda: sum(scheduler.stats.values()) > before or request.error)
    return request


def test_a_free_place_goes_to_the_user_with_the_fewest_runs():
    s = Scheduler(LoadLimits(max_parallel_runs=3, max_parallel_runs_per_user=2))
    order = []
    first = [add(s, "greedy", order) for _ in range(6)]
    until(lambda: len(order) == 2)
    assert s.stats == {"running": 2, "waiting": 4}  # one place stays free for others
    other = add(s, "other", order)
    until(lambda: len(order) == 3)
    late = add(s, "late", order)
    first[0].finish()  # "greedy" still has one run and four waiting requests, but "late" has none
    until(lambda: len(order) == 4)
    assert order == ["greedy", "greedy", "other", "late"]
    for request in [*first, other, late]:
        request.stop.set()
    for request in [*first, other, late]:
        request.join(10)
    assert s.stats == {"running": 0, "waiting": 0} and not s._running


def test_the_queue_is_bounded_for_each_user_and_in_total():
    s = Scheduler(LoadLimits(max_parallel_runs=1, max_waiting_runs=3, max_waiting_runs_per_user=2))
    order = []
    held = [add(s, "a", order) for _ in range(3)]
    refused = Request(s, "a", order)
    refused.join(5)
    assert "You have too many" in str(refused.error)
    held.append(add(s, "b", order))
    refused = Request(s, "c", order)
    refused.join(5)
    assert "Too many runs are waiting" in str(refused.error)
    assert s.stats == {"running": 1, "waiting": 3}
    for request in held:
        request.stop.set()
    for request in held:
        request.join(10)
    assert sorted(order) == ["a", "a", "a", "b"]


def test_waiting_ends():
    s = Scheduler(LoadLimits(max_parallel_runs=1, max_wait_seconds=1))
    with s.place("a"):
        started = time.monotonic()
        with pytest.raises(Refused, match="1 seconds"), s.place("b"):
            pass
        assert 0.9 < time.monotonic() - started < 3
        with pytest.raises(ClientGone), s.place("b", is_gone=lambda: True):
            pass
        assert s.stats == {"running": 1, "waiting": 0}
    assert s.stats == {"running": 0, "waiting": 0}


def test_an_error_in_a_run_frees_its_place():
    s = Scheduler(LoadLimits(max_parallel_runs=1))
    for _ in range(3):
        with pytest.raises(ZeroDivisionError), s.place("a"):
            raise ZeroDivisionError
    assert s.stats == {"running": 0, "waiting": 0}


def test_limits_hold_under_load():
    limits = LoadLimits(max_parallel_runs=5, max_parallel_runs_per_user=2, max_waiting_runs=20)
    s = Scheduler(limits)
    lock, running, worst, done = threading.Lock(), Counter(), Counter(), Counter()

    def client(user, seed):
        rng = random.Random(seed)
        for _ in range(40):
            try:
                with s.place(user, is_gone=lambda: rng.random() < 0.05):
                    with lock:
                        running[user] += 1
                        worst["total"] = max(worst["total"], running.total())
                        worst["user"] = max(worst["user"], running[user])
                    time.sleep(rng.random() * 0.003)
                    with lock:
                        running[user] -= 1
                        done[user] += 1
            except (Refused, ClientGone):
                done["refused"] += 1

    threads = [threading.Thread(target=client, args=(f"u{n % 4}", n)) for n in range(24)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert worst["total"] == 5 and worst["user"] == 2
    assert all(done[f"u{n}"] for n in range(4))
    assert s.stats == {"running": 0, "waiting": 0} and not s._running


@pytest.mark.parametrize("wrong", [-1, 1.5, "4", None, True])
def test_a_wrong_limit_is_refused(wrong):
    for name in vars(LoadLimits()):
        with pytest.raises(ValueError, match=name):
            LoadLimits(**{name: wrong})
    with pytest.raises(ValueError):
        LoadLimits(max_parallel_runs=0)
