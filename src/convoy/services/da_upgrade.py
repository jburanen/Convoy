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
    da_build_from_filename,
    extract_da_rpm,
    parse_agent_build,
    parse_post_install_log,
    post_install_command,
)
from ..errors import CPUSEError, InventoryError, OrchestratorError, PackageError, PreCheckError
from ..inventory import Host, Role
from ..jobs import JobContext, JobRunner
from ..packages import PackageStore
from ..store import JobRecord, Store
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

StateRefresher = Callable[[str, str, CredentialBundle | None], object]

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

    # -- submission -------------------------------------------------------------

    def submit_upgrade(
        self,
        environment: str,
        host_name: str,
        package_filename: str,
        *,
        credentials: CredentialBundle | None = None,
        triggered_by: str | None = None,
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
            require_expert=True,  # every sk92449 step is an expert-mode command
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
        ctx.log("refreshing detected state (version/JHF/agent build)")
        try:
            self._refresh(ctx.job.environment, host.name, creds)
        except OrchestratorError as exc:
            ctx.log(f"could not refresh detected state: {exc}", level="warning")
        else:
            ctx.log("detected state refreshed")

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
        # Job-unique names in the shared staging directory: the job id is hex,
        # so both are safe to put on a command line unquoted or quoted.
        tag = ctx.job.id[:12]
        remote_log = posixpath.join(self._staging_dir, f"convoy-da-{tag}.log")
        remote_rpm: str | None = None  # named after the RPM, once unpacked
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

                    remote_rpm = posixpath.join(self._staging_dir, f"convoy-da-{tag}-{rpm.name}")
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
                    self._launch_post_install(client, remote_log, ctx)
                finally:
                    _close_quietly(client)

            self._wait_for_post_install(connector, host, creds, remote_log, ctx)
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
        output = (result.stdout + result.stderr).strip()
        if output:
            ctx.log(f"rpm output:\n{output}")
        if not result.ok:
            raise CPUSEError(
                f"rpm install of the Deployment Agent failed (exit {result.exit_status}) — "
                "the previous agent should still be in place; check "
                "`show installer status build` on the host"
            )

    @staticmethod
    def _launch_post_install(client: Transport, remote_log: str, ctx: JobContext) -> None:
        """Start sk92449 steps 4-6 detached. A dropped session here is
        expected (step 4 kills clish, maybe ours): whether the script really
        started is settled by its log, in _wait_for_post_install."""
        ctx.log(
            "launching sk92449 post-install steps (killall -v clish clishd; tellpm "
            "process:confd; tellpm process:confd t; $DADIR/bin/dastart) — clish sessions "
            f"on the host restart; output goes to {remote_log}"
        )
        try:
            result = client.run_bash(post_install_command(remote_log))
        except OrchestratorError as exc:
            ctx.log(f"session ended while launching (expected when clish is killed): {exc}")
            return
        if not result.ok:
            detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.exit_status}"
            raise CPUSEError(f"could not launch the post-install steps: {detail}")

    def _wait_for_post_install(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        remote_log: str,
        ctx: JobContext,
    ) -> None:
        ctx.set_status("restarting clish, confd and the agent")
        last = "no log yet"
        for _ in range(self._verify_attempts):
            time.sleep(self._verify_delay)
            try:
                text = self._read_remote(connector, host, creds, remote_log)
            except OrchestratorError as exc:
                last = f"host not answering yet: {exc}"
                continue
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
            except OrchestratorError as exc:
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
    ) -> str:
        client = connector.connect(host, creds)
        try:
            result = client.run_bash(f"cat {shlex.quote(path)} 2>/dev/null")
        finally:
            _close_quietly(client)
        return result.stdout if result.ok else ""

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
        except OrchestratorError as exc:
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


__all__ = ["JOB_AGENT_UPGRADE", "DeploymentAgentService"]
