"""Manual CPUSE Deployment Agent upgrade on a Gaia host, from a stored package.

One host per job, over SSH, management servers and firewalls alike — never
Spark (Gaia Embedded has no CPUSE). Follows sk92449's offline install (see
deployment_agent.py for the procedure and why not ``installer agent install``):

1. read the running DA build (``show installer status build``) and refuse a
   downgrade — sk92449 does not support installing a lower build. The same
   build is a no-op success: nothing is transferred or changed. An unreadable
   build fails closed, since the downgrade guard can't be evaluated;
2. unpack the package's one ``CPda-*.rpm`` from the stored tgz, locally;
3. check free space under the staging directory (3x the RPM);
4. transfer the RPM to the host and verify its size and sha1 there;
5. ``rpm -Uhv --force`` it — the last safe point to cancel is just before;
6. launch ``killall -v clish clishd``, ``tellpm process:confd``,
   ``tellpm process:confd t`` and ``$DADIR/bin/dastart`` as one detached
   script with a log — killing clish can take this job's own session down
   (deployment_agent.post_install_command), so everything after it runs on
   fresh connections;
7. reconnect and wait for that script's log to show it finished, logging each
   step's exit status;
8. poll ``show installer status build`` until the DA reports the new build —
   the verdict on the whole job;
9. remove the staged RPM and the script's log, whatever happened;
10. refresh the host's detected state (agent build included), whatever
    happened, so the UI's list is current.

The DA is CPUSE's own service: upgrading it neither reboots the host nor
touches the firewall data path, so there is no reboot-group lock and no
confirmation flag. It does hold the host lock (concurrency.py), so it never
overlaps a CPUSE import or install on the same box. Restarting clish and confd
does end other admins' clish sessions on the host — sk92449's own step.

``cpuse.dacloud`` is the online alternative: one clish command,
``installer agent update not-interactive``, with which the agent updates itself
from Check Point's cloud. Same host checks, lock and refresh; no package.

Step 10 runs inside the job, with the job's own credentials, rather than via
services/state_refresh.py's after-job hook: that hook needs stored
credentials, and this refresh must happen for every environment.
"""

from __future__ import annotations

import asyncio
import contextlib
import posixpath
import shlex
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from ..cpuse import CPUSE, DEFAULT_STAGING_DIR
from ..credentials import CredentialBundle, JobCredentialVault
from ..deployment_agent import (
    collapse_rpm_progress,
    da_build_from_filename,
    extract_da_rpm,
    parse_agent_build,
    parse_post_install_log,
    post_install_command,
)
from ..errors import (
    CPUSEError,
    InventoryError,
    OrchestratorError,
    PackageError,
    PreCheckError,
    TransportError,
)
from ..inventory import Host, Role
from ..jobs import JobContext, JobRunner
from ..packages import PackageStore
from ..store import JobRecord, RequestKey, Store
from .common import (
    EnvironmentRegistry,
    HostConnector,
    ProgressReporter,
    Transport,
    format_bytes,
    job_run_credentials,
    remote_free_bytes,
    submit_host_job,
    verify_uploaded_file,
)

JOB_AGENT_UPGRADE = "cpuse.daupgrade"
# The online alternative: the agent updates itself from Check Point's cloud.
JOB_AGENT_CLOUD = "cpuse.dacloud"

# What a session torn down under us can raise. The transport wraps socket
# errors as TransportError, but sk92449 step 4 kills clish mid-command, so a
# raw OSError ("Socket is closed") is caught alongside as a safety net: these
# handlers only ever retry, warn or defer the verdict to a later check.
_SESSION_ERRORS = (OrchestratorError, OSError)

# Runs the target's full state refresh and logs it to the job — in production
# PatchingService.refresh_in_job, the one every job uses. Must not raise.
StateRefresher = Callable[[JobContext, str, CredentialBundle | None], None]

_DISK_MULTIPLIER = 3
_RPM_TIMEOUT = 900.0  # seconds


class DeploymentAgentService:
    """Upgrades the CPUSE Deployment Agent on one Gaia host per job."""

    def __init__(
        self,
        *,
        registry: EnvironmentRegistry,
        packages: PackageStore,
        runner: JobRunner,
        vault: JobCredentialVault,
        store: Store,
        staging_dir: str = DEFAULT_STAGING_DIR,
        verify_attempts: int = 18,
        verify_delay: float = 10.0,
        refresh: StateRefresher | None = None,
    ) -> None:
        self.registry = registry
        self._packages = packages
        self.runner = runner
        self._vault = vault
        self._store = store
        self._staging_dir = staging_dir.rstrip("/") or "/"
        # Each wait — for the post-install script to finish, then for the
        # restarted DA to report its new build — gets this budget
        # (18 * 10s = 3 minutes).
        self._verify_attempts = verify_attempts
        self._verify_delay = verify_delay
        # Re-reads and caches a host's detected state: (environment, host,
        # credentials or None to resolve from the store). PatchingService.detect
        # in the app; None leaves the cache alone (unit tests).
        self._refresh = refresh
        runner.register(JOB_AGENT_UPGRADE, self._upgrade_job)
        runner.register(JOB_AGENT_CLOUD, self._cloud_job)

    # -- submission -------------------------------------------------------------

    def submit_upgrade(
        self,
        environment: str,
        host_name: str,
        package_filename: str,
        *,
        credentials: CredentialBundle | None = None,
        triggered_by: str | None = None,
        request: RequestKey | None = None,
    ) -> JobRecord:
        connector = self.registry.get(environment)
        host = self._gaia_host(connector, host_name)
        _require_da_build(package_filename)
        self._packages.path_for(package_filename)  # validates record + content file
        return submit_host_job(
            self.runner,
            self._vault,
            connector,
            host,
            JOB_AGENT_UPGRADE,
            store=self._store,
            params={"package": package_filename},
            credentials=credentials,
            triggered_by=triggered_by,
            request=request,
            require_expert=True,  # every sk92449 step is an expert-mode command
        )

    def submit_cloud_update(
        self,
        environment: str,
        host_name: str,
        *,
        credentials: CredentialBundle | None = None,
        triggered_by: str | None = None,
        request: RequestKey | None = None,
    ) -> JobRecord:
        """Enqueue ``installer agent update not-interactive`` — no package, no
        transfer; the host fetches the newest agent from Check Point's cloud."""
        connector = self.registry.get(environment)
        host = self._gaia_host(connector, host_name)
        return submit_host_job(
            self.runner,
            self._vault,
            connector,
            host,
            JOB_AGENT_CLOUD,
            store=self._store,
            params={},
            credentials=credentials,
            triggered_by=triggered_by,
            request=request,
            # clish-only: the update command and the build reads both are.
        )

    @staticmethod
    def _gaia_host(connector: HostConnector, host_name: str) -> Host:
        host = connector.patchable_host(host_name)
        if host.role is Role.SPARK_FIREWALL:
            raise InventoryError(
                f"host {host_name!r} is a Spark firewall — Gaia Embedded has no CPUSE "
                "Deployment Agent to upgrade"
            )
        return host

    # -- job --------------------------------------------------------------------

    async def _upgrade_job(self, ctx: JobContext) -> None:
        await asyncio.to_thread(self._do_upgrade, ctx)

    async def _cloud_job(self, ctx: JobContext) -> None:
        await asyncio.to_thread(self._do_cloud_update, ctx)

    def _do_cloud_update(self, ctx: JobContext) -> None:
        """Run the command; its success is the verdict. The build before and
        after are reported, not judged: Check Point's cloud may simply have
        nothing newer, which leaves the build unchanged and is not a failure.
        The agent must answer again afterwards, though — one that doesn't
        after updating itself is a real problem."""
        connector = self.registry.get(ctx.job.environment)
        host = self._gaia_host(connector, ctx.job.target or "")
        creds = job_run_credentials(connector, self._vault, ctx.job)
        try:
            client = connector.connect(host, creds)
            try:
                cpuse = CPUSE(client, shell=client.shell)
                ctx.set_status("checking agent build")
                before = parse_agent_build(cpuse.agent_build())
                ctx.log(f"Deployment Agent build before: {before if before else 'unknown'}")
                ctx.raise_if_cancelled()
                ctx.set_status("updating agent from the cloud")
                ctx.log("$ installer agent update not-interactive")
                try:
                    output = cpuse.agent_update()
                except (TransportError, OSError) as exc:
                    # The agent restarts itself as part of the update; if that
                    # takes this session with it, whether the update landed is
                    # for the build check below to say.
                    ctx.log(f"session ended during the update: {exc}", level="warning")
                else:
                    if output:
                        ctx.log(f"installer agent update output:\n{output}")
            finally:
                _close_quietly(client)
            after = self._wait_for_agent(connector, host, creds, ctx)
            if before is not None and after > before:
                ctx.log(f"Deployment Agent updated: build {before} → {after}")
            elif before is not None and after == before:
                ctx.log(
                    f"Deployment Agent still reports build {after} — Check Point's cloud had "
                    "no newer build for this host, or the update didn't apply (see the output "
                    "above)",
                    level="warning",
                )
            else:
                ctx.log(f"Deployment Agent now reports build {after}")
        finally:
            ctx.set_status(None)
            self._refresh_target(ctx, host, creds)

    def _wait_for_agent(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        ctx: JobContext,
    ) -> int:
        """The agent's build once it answers again, on fresh connections."""
        ctx.set_status("waiting for the agent")
        last = "no answer yet"
        for attempt in range(1, self._verify_attempts + 1):
            try:
                client = connector.connect(host, creds)
                try:
                    raw = CPUSE(client, shell=client.shell).agent_build()
                finally:
                    _close_quietly(client)
            except _SESSION_ERRORS as exc:
                last = str(exc)
            else:
                build = parse_agent_build(raw)
                if build is not None:
                    return build
                last = raw.strip() or "empty output"
            if attempt < self._verify_attempts:
                time.sleep(self._verify_delay)
        waited = self._verify_attempts * self._verify_delay
        raise CPUSEError(
            f"after the cloud update the Deployment Agent didn't answer with a build "
            f"within {waited:.0f}s (last: {last}) — check `show installer status build` "
            "on the host"
        )

    def _do_upgrade(self, ctx: JobContext) -> None:
        connector = self.registry.get(ctx.job.environment)
        host = self._gaia_host(connector, ctx.job.target or "")
        creds = job_run_credentials(connector, self._vault, ctx.job)
        try:
            self._upgrade(ctx, connector, host, creds)
        finally:
            self._refresh_target(ctx, host, creds)

    def _refresh_target(self, ctx: JobContext, host: Host, creds: CredentialBundle | None) -> None:
        """Best-effort, on every outcome: a failure here is a warning, never
        what the job is judged on."""
        if self._refresh is None:
            return
        self._refresh(ctx, host.name, creds)

    def _upgrade(
        self,
        ctx: JobContext,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
    ) -> None:
        package = str(ctx.job.params["package"])
        target_build = _require_da_build(package)
        local_tgz = self._packages.path_for(package)
        # The script's log is job-unique (the job id is hex, safe on a command
        # line); the RPM keeps the exact name it ships with, known once unpacked.
        remote_log = posixpath.join(self._staging_dir, f"convoy-da-{ctx.job.id[:12]}.log")
        remote_rpm: str | None = None
        staged = False

        try:
            with tempfile.TemporaryDirectory(
                dir=self._packages.directory, prefix=".da-extract-"
            ) as scratch:
                client = connector.connect(host, creds)
                try:
                    cpuse = CPUSE(client, shell=client.shell)
                    ctx.set_status("checking agent build")
                    current = self._current_build(cpuse)
                    if current > target_build:
                        raise PreCheckError(
                            f"{host.name} already runs Deployment Agent build {current}, newer "
                            f"than {target_build} in {package} — downgrading the agent is not "
                            "supported (sk92449)"
                        )
                    if current == target_build:
                        ctx.log(
                            f"{host.name} already runs Deployment Agent build {current} — "
                            "nothing to do"
                        )
                        return
                    ctx.log(f"upgrading Deployment Agent build {current} → {target_build}")

                    ctx.set_status("unpacking")
                    rpm = extract_da_rpm(local_tgz, Path(scratch))
                    ctx.log(f"unpacked {rpm.name} ({rpm.size} bytes) from {package}")

                    self._check_disk_space(client, rpm.size, rpm.name, ctx)

                    # Exactly as it ships in the tgz — never renamed.
                    remote_rpm = posixpath.join(self._staging_dir, rpm.name)
                    ctx.log(f"transferring {rpm.name} to {host.name}:{remote_rpm}")
                    staged = True  # from here on, a partial file may exist to clean up
                    remote_size = client.put(
                        str(rpm.path), remote_rpm, progress=ProgressReporter(ctx, rpm.size)
                    )
                    verify_uploaded_file(
                        client,
                        remote_rpm,
                        remote_size=remote_size,
                        expected_size=rpm.size,
                        expected_sha1=rpm.sha1,
                        ctx=ctx,
                    )

                    ctx.raise_if_cancelled()  # last safe stop before replacing the agent
                    ctx.set_status("installing agent")
                    self._install_rpm(client, remote_rpm, ctx)
                    launch_error = self._launch_post_install(client, remote_log, ctx)
                finally:
                    _close_quietly(client)

            self._wait_for_post_install(connector, host, creds, remote_log, launch_error, ctx)
            self._wait_for_build(connector, host, creds, target_build, ctx)
        finally:
            ctx.set_status(None)
            if staged and remote_rpm is not None:
                self._cleanup(connector, host, creds, [remote_rpm, remote_log], ctx)

    # -- steps ------------------------------------------------------------------

    @staticmethod
    def _current_build(cpuse: CPUSE) -> int:
        raw = cpuse.agent_build()
        build = parse_agent_build(raw)
        if build is None:
            raise PreCheckError(
                f"could not read the current Deployment Agent build from "
                f"`show installer status build` ({raw!r}) — refusing to install without "
                "knowing it isn't a downgrade"
            )
        return build

    def _check_disk_space(
        self, client: Transport, size: int, rpm_name: str, ctx: JobContext
    ) -> None:
        ctx.set_status("checking disk space")
        available = remote_free_bytes(client, self._staging_dir)
        required = size * _DISK_MULTIPLIER
        if available < required:
            raise PreCheckError(
                f"not enough free space on {self._staging_dir} for {rpm_name}: "
                f"{format_bytes(available)} available, {format_bytes(required)} required "
                f"({_DISK_MULTIPLIER}x the {format_bytes(size)} RPM)"
            )
        ctx.log(f"disk space OK on {self._staging_dir}: {format_bytes(available)} available")

    @staticmethod
    def _install_rpm(client: Transport, remote_rpm: str, ctx: JobContext) -> None:
        command = f"rpm -Uhv --force {shlex.quote(remote_rpm)}"
        ctx.log(f"$ {command}")
        result = client.run_bash(command, timeout=_RPM_TIMEOUT)
        output = collapse_rpm_progress((result.stdout + result.stderr).strip())
        if output:
            ctx.log(f"rpm output:\n{output}")
        if not result.ok:
            raise CPUSEError(
                f"rpm install of the Deployment Agent failed (exit {result.exit_status}) — "
                "the previous agent should still be in place; check "
                "`show installer status build` on the host"
            )

    @staticmethod
    def _launch_post_install(client: Transport, remote_log: str, ctx: JobContext) -> str | None:
        """Start sk92449 steps 4-6 detached. A dropped session here can be
        benign (step 4 kills clish, maybe ours) or a real failure to launch, so
        it is returned rather than judged: _wait_for_post_install settles it by
        whether the script's log exists."""
        ctx.log(
            "launching sk92449 post-install steps (killall -v clish clishd; tellpm "
            "process:confd; tellpm process:confd t; $DADIR/bin/dastart) — clish sessions "
            f"on the host restart; output goes to {remote_log}"
        )
        try:
            result = client.run_bash(post_install_command(remote_log))
        except _SESSION_ERRORS as exc:
            ctx.log(
                f"session ended while launching — checking the script's log to see whether it "
                f"started: {exc}",
                level="warning",
            )
            return str(exc)
        if not result.ok:
            detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.exit_status}"
            raise CPUSEError(f"could not launch the post-install steps: {detail}")
        return None

    def _wait_for_post_install(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        remote_log: str,
        launch_error: str | None,
        ctx: JobContext,
    ) -> None:
        """A log that doesn't exist once the host answers means the script
        never launched (its redirect creates the file at once): fail now with
        whatever the launch said, rather than wait out the budget for nothing."""
        ctx.set_status("restarting clish, confd and the agent")
        last = "no log yet"
        for _ in range(self._verify_attempts):
            time.sleep(self._verify_delay)
            try:
                text = self._read_remote(connector, host, creds, remote_log)
            except _SESSION_ERRORS as exc:
                last = f"host not answering yet: {exc}"
                continue
            if text is None:
                raise CPUSEError(
                    f"the RPM installed, but the post-install steps (clish/confd restart, "
                    f"dastart) never started — {remote_log} doesn't exist"
                    + (f"; launching them failed: {launch_error}" if launch_error else "")
                    + " — run them by hand per sk92449 and check `show installer status build`"
                )
            result = parse_post_install_log(text)
            if result.done:
                ctx.log(f"post-install steps finished:\n{text.strip()}")
                for cmd, rc in result.steps:
                    # killall's status only says whether anything was running.
                    if rc not in (0, None) and not cmd.startswith("killall"):
                        ctx.log(f"`{cmd}` exited {rc}", level="warning")
                return
            last = "still running" if text.strip() else "no log yet"
        waited = self._verify_attempts * self._verify_delay
        raise CPUSEError(
            f"the RPM installed, but the post-install steps (clish/confd restart, dastart) "
            f"didn't report finishing within {waited:.0f}s ({last}) — check {remote_log} "
            "and `show installer status build` on the host"
        )

    def _wait_for_build(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        target_build: int,
        ctx: JobContext,
    ) -> None:
        """Fresh connection per check: clish and confd have just restarted, so
        a read failure here is expected for a while, not a verdict."""
        ctx.set_status("waiting for the agent")
        last = "no answer yet"
        progress_seq: int | None = None
        for attempt in range(1, self._verify_attempts + 1):
            try:
                client = connector.connect(host, creds)
                try:
                    raw = CPUSE(client, shell=client.shell).agent_build()
                finally:
                    _close_quietly(client)
            except _SESSION_ERRORS as exc:
                last = str(exc)
            else:
                build = parse_agent_build(raw)
                if build == target_build:
                    ctx.log(f"confirmed: Deployment Agent now reports build {build}")
                    return
                last = raw.strip() or "empty output"
            if attempt < self._verify_attempts:
                event = ctx.log(
                    f"agent not reporting build {target_build} yet "
                    f"(check {attempt}/{self._verify_attempts}: {last}) — waiting",
                    replace=progress_seq,
                )
                progress_seq = event.seq
                time.sleep(self._verify_delay)
        waited = self._verify_attempts * self._verify_delay
        raise CPUSEError(
            f"the post-install steps ran, but after {waited:.0f}s the Deployment Agent still "
            f"doesn't report build {target_build} (last: {last}) — check "
            "`show installer status build` on the host"
        )

    @staticmethod
    def _read_remote(
        connector: HostConnector, host: Host, creds: CredentialBundle | None, path: str
    ) -> str | None:
        """The file's content, or None if it doesn't exist (or can't be read)."""
        client = connector.connect(host, creds)
        try:
            result = client.run_bash(f"cat {shlex.quote(path)} 2>/dev/null")
        finally:
            _close_quietly(client)
        return result.stdout if result.ok else None

    @staticmethod
    def _cleanup(
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        paths: list[str],
        ctx: JobContext,
    ) -> None:
        """Best-effort, on a fresh connection (the job's first one may be gone):
        the outcome is already decided, so a failure here is a warning."""
        joined = ", ".join(paths)
        try:
            client = connector.connect(host, creds)
            try:
                result = client.run_bash(f"rm -f {' '.join(shlex.quote(p) for p in paths)}")
            finally:
                _close_quietly(client)
        except _SESSION_ERRORS as exc:
            ctx.log(f"cleanup: could not remove {joined}: {exc}", level="warning")
            return
        if result.ok:
            ctx.log(f"cleanup: removed {joined}")
        else:
            detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.exit_status}"
            ctx.log(f"cleanup: could not remove {joined}: {detail}", level="warning")


def _close_quietly(client: Transport) -> None:
    """Closing a session clish has already killed can itself raise."""
    with contextlib.suppress(Exception):
        client.close()


def _require_da_build(package_filename: str) -> int:
    build = da_build_from_filename(package_filename)
    if build is None:
        raise PackageError(
            f"{package_filename!r} is not a Deployment Agent package — expected a name like "
            "DeploymentAgent_000002885_1.tgz"
        )
    return build


__all__ = ["JOB_AGENT_CLOUD", "JOB_AGENT_UPGRADE", "DeploymentAgentService"]
