"""Where a scan is, stage by stage, as the work itself reports it: for a person watching.

A Flow is set for the current thread with tracking(); the service, the analyzer, the bounded
child process (analysis.bounded.note) and the pipeline call begin(), mark(), package() and
fail() here as they reach each step, and these do nothing while no Flow is set. Nothing here
changes a report or exit code. The text CLI writes stage events to stderr and the dashboard
shows a snapshot on the page of a running check.

The stages, in the order the work runs them: the lockfile change (npm and the plan), the
package source (registry metadata, both tarballs, unpacking), feature extraction and the static
rules (both in the extraction child), the model score and the known malicious lookup (the
pipeline, change by change), and the verdict with its record (gate). fetch, extract and rules
are those of the latest package (target()); the others cover every change.
"""

import contextlib
import contextvars
import threading
import time
from collections.abc import Callable

STAGES = (
    ("lockfile", "lockfile 변경 확인"),
    ("fetch", "패키지 소스 확보"),
    ("extract", "특징 추출"),
    ("rules", "정적 규칙"),
    ("ml", "모델 점수"),
    ("known", "기지 악성 대조"),
    ("gate", "판정·기록"),
)
KEYS = tuple(key for key, _ in STAGES)
LABELS = dict(STAGES)
STATES = ("pending", "active", "done", "skipped", "cached", "failed")
PACKAGE_KEYS = ("fetch", "extract", "rules")  # reset for each package
OUTCOMES = ("done", "cached", "skipped", "failed")  # how one package's own stages ended
#: Keys the extraction child may announce (analysis.bounded); anything else it sends is ignored.
CHILD_KEYS = ("extract", "rules")

_current: contextvars.ContextVar["Flow | None"] = contextvars.ContextVar("flow", default=None)


class Flow:
    """The stages of one run. Thread-safe: a worker thread writes, a page reads view().

    listener, if given, is called with the Flow after every change, in the writing thread."""

    def __init__(self, listener: Callable[["Flow"], None] | None = None) -> None:
        self._lock = threading.Lock()
        self._listener = listener
        self.event: tuple[str, str, str | None] | None = None
        self._state = dict.fromkeys(KEYS, "pending")
        self._seconds: dict[str, float | None] = dict.fromkeys(KEYS)
        self._detail: dict[str, str | None] = dict.fromkeys(KEYS)
        self._started: dict[str, float] = {}
        self._target: dict | None = None
        self._ended = dict.fromkeys(OUTCOMES, 0)  # packages before the latest, by outcome

    def _close(self, key: str, state: str) -> None:
        started = self._started.pop(key, None)
        if started is not None and state != "skipped":  # a skipped stage has no duration
            spent = time.monotonic() - started
            self._seconds[key] = round((self._seconds[key] or 0.0) + spent, 3)
        self._state[key] = state

    def _changed(self, key: str | None = None, detail: str | None = None) -> None:
        if self._listener:
            self.event = (key, self._state[key], detail) if key else None
            self._listener(self)

    def _outcome(self) -> str | None:
        """How the latest package's own stages ended (OUTCOMES), None while one is unfinished."""
        mine = [self._state[key] for key in PACKAGE_KEYS]
        if self._target is None or "active" in mine or "pending" in mine:
            return None
        if "failed" in mine:
            return "failed"
        if mine[1] == "skipped":  # never extracted (prerelease, no baseline)
            return "skipped"
        return "cached" if mine[1] == "cached" else "done"

    def package(self, index: int, total: int, change: dict) -> None:
        """The analyzer starts change index of total: fetch, extract and rules are its own."""
        before, after = change.get("before") or {}, change.get("after") or {}
        with self._lock:
            ended = self._outcome()
            if self._target is not None:  # one that never ended (an error left it) failed
                self._ended[ended or "failed"] += 1
            for key in PACKAGE_KEYS:
                self._started.pop(key, None)
                self._state[key], self._seconds[key], self._detail[key] = "pending", None, None
            self._target = {
                "name": after.get("name"), "before_version": before.get("version"),
                "after_version": after.get("version"), "index": index, "total": total,
            }  # fmt: skip
        self._changed()

    def begin(self, key: str, detail: str | None = None, *, subject: str | None = None) -> None:
        """key starts now: an active stage ends done, and an earlier stage still pending was
        passed over (skipped). Beginning the active stage again changes nothing but detail."""
        with self._lock:
            if self._state[key] != "active":
                for other in KEYS:
                    if other != key and self._state[other] == "active":
                        self._close(other, "done")
                for other in KEYS[: KEYS.index(key)]:
                    if self._state[other] == "pending":
                        self._state[other] = "skipped"
                self._state[key] = "active"
                self._started[key] = time.monotonic()
            if detail is not None:
                self._detail[key] = detail
        self._changed(key, subject or detail)

    def mark(self, key: str, state: str, detail: str | None = None) -> None:
        """key ends (or is passed over) with state; its time counts if it was active."""
        if state not in STATES or state == "active":
            raise ValueError(f"Not a closing stage state: {state}")
        with self._lock:
            self._close(key, state)
            if detail is not None:
                self._detail[key] = detail
        self._changed(key, detail)

    def fail(self, detail: str | None = None) -> None:
        """The run stopped (an error, a time limit, an interruption): the active stage failed.
        Stages it never reached stay pending."""
        with self._lock:
            active = next(iter(self._started), None)
            for key in KEYS:
                if self._state[key] == "active":
                    self._close(key, "failed")
                    if detail is not None:
                        self._detail[key] = detail
        self._changed(active, detail)

    def finish(self) -> None:
        """The run's caller is done with it (the result is shown or recorded)."""
        with self._lock:
            active = next(iter(self._started), None)
            for key in KEYS:
                if self._state[key] == "active":
                    self._close(key, "done")
        self._changed(active)

    def view(self) -> list[dict]:
        """The stages in order: [{key, label, state, seconds, detail}]."""
        with self._lock:
            return [
                {"key": key, "label": LABELS[key], "state": self._state[key],
                 "seconds": None if self._state[key] == "active" else self._seconds[key],
                 "detail": self._detail[key]}
                for key in KEYS
            ]  # fmt: skip

    def target(self) -> dict | None:
        """The latest package: {name, before_version, after_version, index, total, outcomes},
        or None before the first one. outcomes counts the packages analyzed so far by how their
        own stages ended (done, cached, skipped, failed), the latest once it has ended: the
        stages shown are the latest package's, and outcomes says what the others did."""
        with self._lock:
            if self._target is None:
                return None
            outcomes = dict(self._ended)
            if (latest := self._outcome()) is not None:
                outcomes[latest] += 1
            return {**self._target, "outcomes": outcomes}

    def active(self) -> str | None:
        with self._lock:
            return next((key for key in KEYS if self._state[key] == "active"), None)


@contextlib.contextmanager
def tracking(flow: Flow):
    """flow is the current thread's Flow inside the block."""
    token = _current.set(flow)
    try:
        yield flow
    finally:
        _current.reset(token)


def current() -> Flow | None:
    return _current.get()


def begin(key: str, detail: str | None = None, *, subject: str | None = None) -> None:
    if (flow := _current.get()) is not None:
        flow.begin(key, detail, subject=subject)


def mark(key: str, state: str, detail: str | None = None) -> None:
    if (flow := _current.get()) is not None:
        flow.mark(key, state, detail)


def package(index: int, total: int, change: dict) -> None:
    if (flow := _current.get()) is not None:
        flow.package(index, total, change)


def fail(detail: str | None = None) -> None:
    if (flow := _current.get()) is not None:
        flow.fail(detail)
