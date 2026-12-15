"""Manual CPUSE Deployment Agent upgrade on a Gaia host, from a stored package.

One host per job, over SSH, management servers and firewalls alike — never
Spark (Gaia Embedded has no CPUSE). The offline procedure from sk92449,
non-interactively (see deployment_agent.py for why not ``installer agent
install``):

1. read the running DA build (``show installer status build``) and refuse a
   downgrade — sk92449 does not support installing a lower build. The same
   build is a no-op success: nothing is uploaded or changed. An unreadable
   build fails closed, since the downgrade guard can't be evaluated;
2. check free space under the staging directory (3x the package — the tgz,
   its extracted RPM, and rpm's own working room);
3. SFTP the tgz to the staging directory and verify size and sha1 on the host;
4. extract it into a fresh ``mktemp -d`` directory and require exactly one RPM;
5. ``rpm -Uhv --force`` it — the last safe point to cancel is just before;
6. poll ``show installer status build`` until the DA reports the new build
   (the RPM's scripts restart the agent, so it is briefly unanswerable);
7. remove the staged tgz and the extraction directory, whatever happened.

The DA is CPUSE's own service: upgrading it neither reboots the host nor
touches the firewall data path, so there is no reboot-group lock and no
confirmation flag. It does hold the host lock (concurrency.py), so it never
overlaps a CPUSE import or install on the same box. The host's detected state
(agent build included) is refreshed after the job by services/state_refresh.py.
"""

from __future__ import annotations

import asyncio
import posixpath
import re
import shlex
import time

from ..cpuse import CPUSE, DEFAULT_STAGING_DIR
from ..credentials import CredentialBundle, JobCredentialVault
from ..deployment_agent import da_build_from_filename, parse_agent_build, rpm_paths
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

JOB_AGENT_UPGRADE = "cpuse.agent_upgrade"

_DISK_MULTIPLIER = 3
_RPM_TIMEOUT = 900.0  # seconds; the RPM is tens of MB, its scripts restart the DA
# What mktemp may hand back, checked before it is ever put in an `rm -rf`.
_WORKDIR_RE = re.compile(r"/[A-Za-z0-9/._-]+")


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
    ) -> None:
        self.registry = registry
        self._packages = packages
        self.runner = runner
        self._vault = vault
        self._store = store
        self._staging_dir = staging_dir.rstrip("/") or "/"
        # How long to wait for the restarted DA to answer with its new build
        # (18 * 10s = 3 minutes).
        self._verify_attempts = verify_attempts
        self._verify_delay = verify_delay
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
            require_expert=True,  # df, sha1sum, tar, rpm are all bash-native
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
        package = str(ctx.job.params["package"])
        target_build = _require_da_build(package)
        local_path = self._packages.path_for(package)
        local_size = local_path.stat().st_size
        expected_sha1 = self._packages.get(package).sha1
        remote_tgz = posixpath.join(self._staging_dir, package)

        creds = job_run_credentials(connector, self._vault, ctx.job)
        client = connector.connect(host, creds)
        workdir: str | None = None
        uploaded = False
        try:
            cpuse = CPUSE(client, shell=client.shell)
            ctx.set_status("checking agent build")
            current = self._current_build(cpuse)
            if current > target_build:
                raise PreCheckError(
                    f"{host.name} already runs Deployment Agent build {current}, newer than "
                    f"{target_build} in {package} — downgrading the agent is not supported "
                    "(sk92449)"
                )
            if current == target_build:
                ctx.log(
                    f"{host.name} already runs Deployment Agent build {current} — nothing to do"
                )
                return
            ctx.log(f"upgrading Deployment Agent build {current} → {target_build}")

            self._check_disk_space(client, local_size, ctx)

            ctx.log(f"uploading {package} ({local_size} bytes) to {host.name}:{remote_tgz}")
            uploaded = True  # from here on, a partial file may exist to clean up
            remote_size = client.put(
                str(local_path), remote_tgz, progress=ProgressReporter(ctx, local_size)
            )
            verify_uploaded_file(
                client,
                remote_tgz,
                remote_size=remote_size,
                expected_size=local_size,
                expected_sha1=expected_sha1,
                ctx=ctx,
            )

            ctx.set_status("extracting")
            workdir = self._make_workdir(client)
            rpm = self._extract_rpm(client, remote_tgz, workdir, ctx)

            ctx.raise_if_cancelled()  # last safe stop before replacing the agent
            ctx.set_status("installing agent")
            ctx.log(f"installing {posixpath.basename(rpm)} (rpm -Uhv --force)")
            result = client.run_bash(f"rpm -Uhv --force {shlex.quote(rpm)}", timeout=_RPM_TIMEOUT)
            output = (result.stdout + result.stderr).strip()
            if output:
                ctx.log(f"rpm output:\n{output}")
            if not result.ok:
                raise CPUSEError(
                    f"rpm install of the Deployment Agent failed (exit {result.exit_status}) — "
                    "the previous agent should still be in place; check "
                    "`show installer status build` on the host"
                )

            self._wait_for_build(cpuse, target_build, ctx)
        finally:
            ctx.set_status(None)
            try:
                if uploaded or workdir:
                    self._cleanup(client, remote_tgz if uploaded else None, workdir, ctx)
            finally:
                client.close()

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

    def _check_disk_space(self, client: Transport, local_size: int, ctx: JobContext) -> None:
        ctx.set_status("checking disk space")
        available = remote_free_bytes(client, self._staging_dir)
        required = local_size * _DISK_MULTIPLIER
        if available < required:
            raise PreCheckError(
                f"not enough free space on {self._staging_dir} for the Deployment Agent "
                f"package: {format_bytes(available)} available, {format_bytes(required)} "
                f"required ({_DISK_MULTIPLIER}x the {format_bytes(local_size)} package)"
            )
        ctx.log(f"disk space OK on {self._staging_dir}: {format_bytes(available)} available")

    def _make_workdir(self, client: Transport) -> str:
        template = posixpath.join(self._staging_dir, "convoy-da.XXXXXX")
        result = client.run_bash(f"mktemp -d {shlex.quote(template)}")
        path = result.stdout.strip().splitlines()[-1].strip() if result.stdout.strip() else ""
        prefix = posixpath.join(self._staging_dir, "convoy-da.")
        if not result.ok or not path.startswith(prefix) or not _WORKDIR_RE.fullmatch(path):
            detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.exit_status}"
            raise CPUSEError(f"could not create an extraction directory on the host: {detail}")
        return path

    def _extract_rpm(self, client: Transport, tgz: str, workdir: str, ctx: JobContext) -> str:
        result = client.run_bash(f"tar -xzf {shlex.quote(tgz)} -C {shlex.quote(workdir)}")
        if not result.ok:
            detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.exit_status}"
            raise PackageError(f"could not extract {posixpath.basename(tgz)} on the host: {detail}")
        listing = client.run_bash(f"find {shlex.quote(workdir)} -type f -name '*.rpm' 2>/dev/null")
        rpms = [p for p in rpm_paths(listing.stdout) if p.startswith(workdir + "/")]
        if len(rpms) != 1:
            found = ", ".join(posixpath.basename(p) for p in rpms) or "none"
            raise PackageError(
                f"expected exactly one RPM inside {posixpath.basename(tgz)}, found {found} — "
                "is this really a Deployment Agent package?"
            )
        ctx.log(f"extracted {posixpath.basename(rpms[0])}")
        return rpms[0]

    def _wait_for_build(self, cpuse: CPUSE, target_build: int, ctx: JobContext) -> None:
        """The RPM's scripts restart the DA, which then can't answer for a
        while — a read failure mid-restart is expected, not a verdict."""
        ctx.set_status("waiting for the agent")
        last = "no answer yet"
        progress_seq: int | None = None
        for attempt in range(1, self._verify_attempts + 1):
            try:
                raw = cpuse.agent_build()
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
            f"the RPM installed, but after {waited:.0f}s the Deployment Agent still doesn't "
            f"report build {target_build} (last: {last}) — check `show installer status "
            "build` on the host"
        )

    @staticmethod
    def _cleanup(client: Transport, tgz: str | None, workdir: str | None, ctx: JobContext) -> None:
        """Best-effort: the outcome is already decided, so a failure here is a
        warning. ``workdir`` was validated by _make_workdir before it got here."""
        targets = [p for p in (tgz, workdir) if p]
        try:
            result = client.run_bash(f"rm -rf {' '.join(shlex.quote(p) for p in targets)}")
        except OrchestratorError as exc:
            ctx.log(f"cleanup: could not remove {', '.join(targets)}: {exc}", level="warning")
            return
        if result.ok:
            ctx.log(f"cleanup: removed {', '.join(targets)}")
        else:
            detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.exit_status}"
            ctx.log(f"cleanup: could not remove {', '.join(targets)}: {detail}", level="warning")


def _require_da_build(package_filename: str) -> int:
    build = da_build_from_filename(package_filename)
    if build is None:
        raise PackageError(
            f"{package_filename!r} is not a Deployment Agent package — expected a name like "
            "DeploymentAgent_000002885_1.tgz"
        )
    return build


__all__ = ["JOB_AGENT_UPGRADE", "DeploymentAgentService"]
