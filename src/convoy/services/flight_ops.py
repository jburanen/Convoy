"""Runs an install job's pre- and post-flight health checks (flightcheck.py).

Shared by the CPUSE and Spark install jobs. ``pre_flight`` takes the baseline
just before the install; it fails the job if a selected command can't be run,
since nothing has been changed yet and a baseline can't be taken later.
``post_flight`` runs once the install itself is confirmed, so a difference is
never a failed job: it ends as SUCCEEDED_WARN for the operator to review.

A host that has just rebooted hasn't re-established its BGP sessions and VPN
tunnels yet, so post-flight repeats any check that differs until it matches or
the settle time runs out, and only then calls it a difference.
"""

from __future__ import annotations

import shlex
import time
from collections.abc import Callable, Iterable

from ..errors import JobError, OrchestratorError, PreCheckError
from ..flightcheck import (
    Comparison,
    FlightCheck,
    Snapshot,
    checks_for_role,
    compare,
    snapshot,
)
from ..inventory import Host
from ..jobs import JobCancelled, JobContext, JobSucceededWithWarning
from ..store import JobRecord
from ..transport.ssh import CommandRunner, GaiaShell
from .common import Transport

SETTLE_TIMEOUT = 300.0
SETTLE_POLL_INTERVAL = 20.0
# Applied while a FlightCheck.slow_to_settle check still differs.
_SLOW_SETTLE_FACTOR = 3
_COMMAND_TIMEOUT = 120.0

# Per output, so a full Internet routing table can't bloat the job log. Only
# what is shown is cut; the comparison always uses everything.
_MAX_LOGGED_CHARS = 256 * 1024
_MAX_LOGGED_DIFFERENCES = 50

Baseline = dict[FlightCheck, Snapshot]


def normalize_checks(checks: Iterable[FlightCheck | str]) -> list[str]:
    """Known checks only, each once, in the order they are offered."""
    wanted = {FlightCheck(c) for c in checks}
    return [c.value for c in FlightCheck if c in wanted]


def checks_for_host(checks: Iterable[FlightCheck | str], host: Host) -> list[str]:
    """``normalize_checks``, refusing any the host's role isn't offered."""
    wanted = normalize_checks(checks)
    offered = checks_for_role(host.role)
    if unsuitable := [FlightCheck(c) for c in wanted if c not in offered]:
        raise JobError(
            f"{_names(unsuitable)} can't be used as a pre-/post-flight check on "
            f"{host.name!r} (role: {host.role.value})"
        )
    return wanted


def job_checks(job: JobRecord) -> list[FlightCheck]:
    return [FlightCheck(c) for c in job.params.get("flight_checks", [])]


def _run(client: CommandRunner, check: FlightCheck) -> Snapshot:
    in_bash = getattr(client, "shell", None) is GaiaShell.EXPERT
    if check.needs_expert:
        # A login shell when bash is reached by exec, so Check Point's profile
        # puts the command on PATH (see spark_patching.read_fw_ver); an
        # escalated clish session has already sourced it.
        wire = f"bash -lc {shlex.quote(check.command)}" if in_bash else check.command
        result = client.run_bash(wire, timeout=_COMMAND_TIMEOUT)
    else:
        wire = f"clish -c {shlex.quote(check.command)}" if in_bash else check.command
        result = client.run(wire, timeout=_COMMAND_TIMEOUT)
    # stderr only matters when there is nothing else to show: clish reports
    # its errors on stdout.
    return snapshot(check, result.stdout or result.stderr, result.exit_status)


def pre_flight(client: CommandRunner, checks: list[FlightCheck], ctx: JobContext) -> Baseline:
    baseline: Baseline = {}
    if not checks:
        return baseline
    ctx.set_status("pre-flight checks")
    for check in checks:
        ctx.raise_if_cancelled()
        try:
            baseline[check] = _run(client, check)
        except OrchestratorError as exc:
            raise PreCheckError(
                f"could not run the pre-flight check `{check.command}`, so nothing was "
                f"installed: {exc}"
            ) from exc
        if baseline[check].exit_status != 0:
            ctx.log(
                f"pre-flight `{check.command}` returned an error "
                f"(rc={baseline[check].exit_status}):\n{_shown(baseline[check])}",
                level="warning",
            )
    ctx.log("pre-flight collected: " + _names(checks))
    return baseline


def post_flight(
    connect: Callable[[], Transport],
    baseline: Baseline,
    ctx: JobContext,
    *,
    settle_timeout: float = SETTLE_TIMEOUT,
    poll_interval: float = SETTLE_POLL_INTERVAL,
) -> None:
    """Compare against ``baseline``, log the outputs, and raise
    JobSucceededWithWarning if any check still differs."""
    if not baseline:
        return
    ctx.set_status("post-flight checks")
    ctx.log("running post-flight checks: " + _names(baseline))
    after: Baseline = {}
    results: dict[FlightCheck, Comparison] = {}
    last_error: OrchestratorError | None = None
    started = time.monotonic()
    progress_seq: int | None = None
    while True:
        pending = [c for c in baseline if c not in results or not results[c].matches]
        try:
            client = connect()
            try:
                for check in pending:
                    after[check] = _run(client, check)
                    results[check] = compare(baseline[check], after[check])
            finally:
                client.close()
            last_error = None
        except OrchestratorError as exc:
            last_error = exc
        pending = [c for c in baseline if c not in results or not results[c].matches]
        settle = settle_timeout
        if any(check.slow_to_settle for check in pending):
            settle *= _SLOW_SETTLE_FACTOR
        remaining = started + settle - time.monotonic()
        if not pending or remaining <= 0:
            break
        try:
            ctx.raise_if_cancelled()
        except JobCancelled:
            # The install is already done, so "cancelled" would be the wrong
            # verdict: stop waiting and report what there is.
            ctx.log("cancel requested: not waiting any longer for post-flight to match")
            break
        reason = f"last error: {last_error}" if last_error else "may still be coming up"
        event = ctx.log(
            f"post-flight doesn't match pre-flight yet for {_names(pending)} ({reason}); "
            f"checking again for up to {remaining:.0f}s",
            replace=progress_seq,
        )
        progress_seq = event.seq
        time.sleep(poll_interval)

    if last_error is not None:
        ctx.log(f"post-flight could not be completed: {last_error}", level="warning")
    for check, before in baseline.items():
        _log_result(ctx, before, after.get(check), results.get(check))
    ctx.set_status(None)
    if pending:
        raise JobSucceededWithWarning(
            f"installed, but post-flight doesn't match pre-flight for {_names(pending)}. "
            "Review the job output."
        )


def _log_result(
    ctx: JobContext, before: Snapshot, after: Snapshot | None, result: Comparison | None
) -> None:
    command = before.check.command
    if after is None or result is None:
        ctx.log(
            f"post-flight `{command}` could not be collected. Pre-flight output:\n{_shown(before)}",
            level="warning",
        )
        return
    if result.matches:
        if before.facts is None:
            ctx.log(
                f"`{command}` output wasn't in a recognized format, so it was compared as "
                "plain text",
                level="warning",
            )
        ctx.log(f"post-flight `{command}` matches pre-flight:\n{_shown(after)}")
        return
    ctx.log(f"post-flight `{command}` DOES NOT MATCH pre-flight", level="warning")
    differences = [f"- {fact}" for fact in result.missing] + [f"+ {f}" for f in result.added]
    if differences:
        extra = len(differences) - _MAX_LOGGED_DIFFERENCES
        shown = differences[:_MAX_LOGGED_DIFFERENCES]
        if extra > 0:
            shown.append(f"... and {extra} more")
        ctx.log(
            f"`{command}` differences (- before only, + after only):\n" + "\n".join(shown),
            level="warning",
        )
    ctx.log(f"pre-flight `{command}`:\n{_shown(before)}", level="warning")
    ctx.log(f"post-flight `{command}`:\n{_shown(after)}", level="warning")


def _names(checks: Iterable[FlightCheck]) -> str:
    return ", ".join(f"`{c.command}`" for c in checks)


def _shown(snap: Snapshot) -> str:
    text = snap.output or "(no output)"
    if len(text) > _MAX_LOGGED_CHARS:
        cut = len(text) - _MAX_LOGGED_CHARS
        text = f"{text[:_MAX_LOGGED_CHARS]}\n... {cut} more characters not shown"
    return text
