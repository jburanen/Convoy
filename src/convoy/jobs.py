"""Background job runner: a persisted state machine for long-running operations.

A web click (or CLI call) *enqueues* a job and returns immediately; this runner
executes registered handlers with bounded concurrency and streams progress events
to the store, where the UI polls/SSEs them. Jobs survive restarts: anything still
RUNNING at startup is marked INTERRUPTED (never auto-resumed — the operator must
re-check host state first; installs may have half-happened).

Handlers are ``async``; blocking transport work (paramiko, scp) belongs in
``asyncio.to_thread`` inside the handler. Cancellation is cooperative: handlers
call ``ctx.raise_if_cancelled()`` between steps — we never hard-kill a handler
mid-install on a firewall.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable, Iterable
from typing import Any

from .concurrency import Caps, Lock, explain_conflict, host_lock, lock_order
from .errors import JobConflictError, JobError
from .reporting import get_logger
from .store import JobEvent, JobRecord, JobStatus, RequestKey, Store

logger = get_logger(__name__)


class JobCancelled(Exception):
    """Raised inside a handler when cancellation was requested (control flow)."""


class JobTimedOut(Exception):
    """Raised inside a handler when a poll loop gave up waiting for a slow,
    asynchronous confirmation without seeing an outright failure — finishes
    the job as TIMED_OUT (not FAILED), leaving it eligible for a later manual
    recheck (see services/patching.py's recheck_import)."""


class JobSucceededWithWarning(Exception):
    """Raised inside a handler, as its last act, when the work itself succeeded
    but something needs the operator's eye — finishes the job as SUCCEEDED_WARN
    with the message as its note (see services/flight_ops.py)."""


class JobContext:
    """What a handler gets: its job row, progress logging, and cancel checks."""

    def __init__(self, store: Store, job: JobRecord) -> None:
        self._store = store
        self.job = job

    def log(self, message: str, level: str = "info", *, replace: int | None = None) -> JobEvent:
        """Record one progress line — persisted for the UI/audit, mirrored to
        logs. Pass ``replace`` (the ``seq`` returned by a previous call) to
        overwrite that line in place instead of appending a new one — for a
        poll loop whose only real change between iterations is an attempt
        counter, so the job log doesn't accumulate one line per attempt (see
        PatchingService._wait_until_imported). Returns the event so the
        caller can chain further replacements off its ``seq``."""
        event = (
            self._store.update_event(self.job.id, replace, message, level=level)
            if replace is not None
            else self._store.append_event(self.job.id, message, level=level)
        )
        # Honour the caller's level. This was hardcoded to info(), so every
        # ctx.log(..., level="error") — job failures included — was emitted at
        # INFO and therefore filtered out by the default WARNING threshold.
        # Job failures were correctly recorded in the DB but never reached
        # `docker compose logs`, which is exactly where an operator looks first
        # and precisely the case log-level alerting exists for.
        log_at = getattr(logger, level, None)
        if not callable(log_at):
            log_at = logger.info
        log_at(message, job_id=self.job.id, kind=self.job.kind, target=self.job.target)
        return event

    def raise_if_cancelled(self) -> None:
        """Call between steps; safe points are where a job may stop."""
        if self._store.is_cancel_requested(self.job.id):
            raise JobCancelled(self.job.id)

    def set_status(self, text: str | None) -> None:
        """Overwrite the short "what's happening now" headline shown live in
        the Jobs tab's Output column while the job runs (JobRecord.
        status_text) — a single overwritten field, not an event log entry.
        Independent of ``log()``: call both at a milestone worth recording in
        each place, or either alone for a headline-only or log-only update."""
        self._store.set_status_text(self.job.id, text)


Handler = Callable[[JobContext], Awaitable[None]]


class JobRunner:
    """Claims PENDING jobs from the store and runs them, ``max_concurrent`` at a
    time and within ``caps`` per job class (see concurrency.py). Instantiate
    once per process; share the ``Store`` with the web app."""

    def __init__(
        self,
        store: Store,
        *,
        max_concurrent: int = 2,
        caps: Caps | None = None,
        on_job_finished: Callable[[str], None] | None = None,
    ) -> None:
        if max_concurrent < 1:
            raise JobError("max_concurrent must be >= 1")
        self._store = store
        self._max_concurrent = max_concurrent
        self._caps = caps
        self._handlers: dict[str, Handler] = {}
        self._wake = asyncio.Event()
        # The loop the runner is driven on, recorded when it starts. submit()
        # is mostly called from FastAPI's worker threads (sync routes), and an
        # asyncio.Event must only be set from its own loop's thread.
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stopping = False
        # Called with the job id after every job reaches a terminal state, for
        # any status. Used to purge in-memory job credentials; must not raise.
        self._on_job_finished = on_job_finished

    def register(self, kind: str, handler: Handler) -> Handler:
        """Bind a handler to a job kind (usable as ``runner.register("x", fn)``)."""
        if kind in self._handlers:
            raise JobError(f"handler already registered for job kind {kind!r}")
        self._handlers[kind] = handler
        return handler

    def recover(self) -> list[JobRecord]:
        """Run once at startup, before serving: fail-over jobs orphaned by a crash."""
        interrupted = self._store.mark_interrupted()
        for job in interrupted:
            logger.warning(
                "job interrupted by restart", job_id=job.id, kind=job.kind, target=job.target
            )
        return interrupted

    def submit(
        self,
        kind: str,
        *,
        target: str | None = None,
        params: dict[str, Any] | None = None,
        environment: str = "default",
        job_id: str | None = None,
        triggered_by: str | None = None,
        locks: Iterable[Lock] | None = None,
        request: RequestKey | None = None,
    ) -> JobRecord:
        """Persist a PENDING job and wake the runner. Returns immediately.

        ``locks`` are the resources the job holds until it finishes, from
        ``concurrency.plan_locks``; omitted, a job with a target holds just
        that host. A job whose locks conflict with a pending or running job's
        is refused with JobConflictError rather than queued.

        ``job_id`` lets the caller pre-register per-job state (e.g. in-memory
        credentials) *before* the job becomes claimable, closing the race where
        the runner would start it before that state exists. ``triggered_by`` is
        the logged-in username (None when auth is off), recorded for the Jobs
        tab's User column/filter. ``request`` is recorded with the job; if it
        already has one, RepeatedRequestError is raised and nothing starts."""
        if kind not in self._handlers:
            raise JobError(f"no handler registered for job kind {kind!r}")
        fields: dict[str, Any] = dict(
            kind=kind,
            target=target,
            params=params or {},
            environment=environment,
            username=triggered_by,
        )
        if job_id is not None:
            fields["id"] = job_id
        if locks is None:
            locks = [host_lock(environment, target)] if target else []
        fields["locks"] = sorted(set(locks), key=lock_order)
        job = JobRecord(**fields)
        conflict = self._store.insert_job_unless_conflict(job, request)
        if conflict is not None:
            raise JobConflictError(conflict_message(*conflict))
        self._notify()
        logger.info(
            "job submitted", job_id=job.id, kind=kind, target=target, environment=environment
        )
        return job

    def request_cancel(self, job_id: str) -> None:
        """Cooperative cancel: takes effect at the handler's next safe point."""
        self._store.request_cancel(job_id)
        logger.info("job cancel requested", job_id=job_id)

    def _notify(self) -> None:
        """Wake the runner from any thread."""
        loop = self._loop
        if loop is None:
            self._wake.set()  # not started yet: it claims on its first pass anyway
            return
        try:
            on_loop = asyncio.get_running_loop() is loop
        except RuntimeError:
            on_loop = False
        if on_loop:
            self._wake.set()
        else:
            # Closed loop (runner already shut down): the job stays PENDING
            # for the next start, so there is nothing to wake.
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(self._wake.set)

    async def run_until_idle(self, poll_interval: float = 1.0) -> None:
        """Process jobs until none are pending or running. For tests and CLI runs.

        A free slot is refilled as soon as a job is submitted, not only when a
        running job finishes: the wait below also wakes on submit(), and
        re-polls every ``poll_interval`` as a backstop. Waiting on running
        jobs alone left a second slot idle for the whole length of the first
        job (a 2 GB import held a queued install on another host in PENDING)."""
        self._loop = asyncio.get_running_loop()
        tasks: set[asyncio.Task[None]] = set()
        while True:
            # Cleared before claiming, so a submit landing mid-claim still
            # wakes the wait below rather than being lost.
            self._wake.clear()
            while len(tasks) < self._max_concurrent:
                job = self._store.claim_next_pending(self._caps)
                if job is None:
                    break
                tasks.add(asyncio.create_task(self._run(job)))
            if not tasks:
                return
            waiting: set[asyncio.Future[Any]] = set(tasks)
            woken: asyncio.Task[bool] | None = None
            if len(tasks) < self._max_concurrent:
                woken = asyncio.create_task(self._wake.wait())
                waiting.add(woken)
            finished, _ = await asyncio.wait(
                waiting,
                timeout=poll_interval if woken is not None else None,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if woken is not None:
                woken.cancel()
            done = {task for task in tasks if task in finished}
            tasks -= done
            # Retrieve every completed task's result. _run catches broadly, but
            # an exception from the terminal-status write ITSELF (a StoreError
            # on a full disk, say) escapes it — and an un-retrieved task
            # exception surfaces only as a "Task exception was never retrieved"
            # warning at GC, leaving the job stuck RUNNING with no explanation.
            for task in done:
                exc = task.exception()
                if exc is not None:
                    logger.error("job task failed outside its own error handling", error=str(exc))

    async def serve(self, poll_interval: float = 1.0) -> None:
        """Long-running loop for the web app. Polls as well as waking on submit,
        since submits may come from other threads (sync FastAPI routes)."""
        self._stopping = False
        self._loop = asyncio.get_running_loop()
        while not self._stopping:
            await self.run_until_idle(poll_interval)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), timeout=poll_interval)
            self._wake.clear()

    def stop(self) -> None:
        """Ask ``serve`` to exit after the current drain finishes."""
        self._stopping = True
        self._notify()

    async def _run(self, job: JobRecord) -> None:
        ctx = JobContext(self._store, job)
        try:
            try:
                ctx.raise_if_cancelled()  # cancelled while still queued
                await self._handlers[job.kind](ctx)
            except JobCancelled:
                self._store.finish_job(job.id, JobStatus.CANCELLED)
                ctx.log("job cancelled", level="warning")
            except JobTimedOut as exc:
                self._store.finish_job(job.id, JobStatus.TIMED_OUT, error=str(exc))
                ctx.log(f"job timed out: {exc}", level="warning")
            except JobSucceededWithWarning as exc:
                self._store.finish_job(job.id, JobStatus.SUCCEEDED_WARN, error=str(exc))
                ctx.log(f"job succeeded (!): {exc}", level="warning")
            except Exception as exc:  # job boundary: record failure, don't crash the runner
                error = f"{type(exc).__name__}: {exc}"
                self._store.finish_job(job.id, JobStatus.FAILED, error=error)
                ctx.log(f"job failed: {error}", level="error")
            else:
                self._store.finish_job(job.id, JobStatus.SUCCEEDED)
                ctx.log("job succeeded")
        finally:
            # Always drop any in-memory per-job state, whatever the outcome —
            # including cancellation while still queued (handler never ran).
            if self._on_job_finished is not None:
                try:
                    self._on_job_finished(job.id)
                except Exception as exc:  # never let cleanup crash the runner
                    logger.warning("job finalizer failed", job_id=job.id, error=str(exc))


def conflict_message(blocker: JobRecord, lock: Lock) -> str:
    status = blocker.status.value
    kind, _, rest = lock.key.partition(":")
    if kind == "host":
        host = rest.split("/", 1)[1]
        if blocker.target and host == blocker.target.strip().lower():
            host = blocker.target
            via = ""
        else:  # held as part of a CDT fleet run on another host
            via = f" ({blocker.kind} on {blocker.target!r} includes it)"
        return (
            f"a job is already {status} for {host!r}{via} — wait for it to finish "
            "before starting another"
        )
    return (
        f"refused: {blocker.kind} on {blocker.target!r} is already {status}, and "
        f"{explain_conflict(lock)} — wait for it to finish before starting this"
    )
