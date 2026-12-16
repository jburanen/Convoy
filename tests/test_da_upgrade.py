from __future__ import annotations

import asyncio
import hashlib
import io
import tarfile
from collections.abc import Callable
from pathlib import Path

import pytest

from convoy.concurrency import JobClass, job_class
from convoy.credentials import CredentialStore, JobCredentialVault
from convoy.errors import InventoryError, PackageError, TransportError
from convoy.inventory import Host, Inventory, Role, Site
from convoy.jobs import JobContext, JobRunner
from convoy.packages import PackageStore
from convoy.services.common import EnvironmentRegistry, HostConnector
from convoy.services.da_upgrade import (
    JOB_AGENT_CLOUD,
    JOB_AGENT_UPGRADE,
    DeploymentAgentService,
)
from convoy.services.patching import PatchingService
from convoy.store import JobRecord, JobStatus, Store
from convoy.transport.ssh import CommandResult

from .fakes import FakeTransport, Resp, make_factory

DA_PKG = "DeploymentAgent_000002885_1.tgz"
RPM_CONTENT = b"fake CPda rpm payload"
RPM_SHA1 = hashlib.sha1(RPM_CONTENT).hexdigest()
OTHER_PKG = "jhf_t89.tgz"

POST_LOG_OK = """\
DADIR=/opt/CPda
+ killall -v clish clishd
Killed clish(1234) with signal 15
exit 0
+ tellpm process:confd
exit 0
+ tellpm process:confd t
exit 0
+ "$DADIR/bin/dastart"
exit 0
CONVOY_DA_POST_INSTALL_DONE
"""


def make_tgz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "orch.db")


@pytest.fixture
def creds(store: Store) -> CredentialStore:
    store.insert_environment("default", credential_storage_enabled=True)
    cs = CredentialStore(store, master_key="unit test master key")
    cs.put_set(
        "default",
        "primary",
        ssh_username="admin",
        ssh_password="gaia-pw",
        expert_password="expert-pw",
    )
    return cs


@pytest.fixture
def packages(store: Store, tmp_path: Path) -> PackageStore:
    ps = PackageStore(store, tmp_path / "packages")
    # Nested, as a real package may be: matched by basename.
    # The RPM name a real build-2885 package carries.
    ps.add_stream(DA_PKG, io.BytesIO(make_tgz({"DA/CPda-00-00.x86_64.rpm": RPM_CONTENT})))
    ps.add_stream(OTHER_PKG, io.BytesIO(b"jumbo"))
    return ps


@pytest.fixture
def inventory(store: Store, creds: CredentialStore) -> Inventory:
    row = store.get_credential_set_by_name("default", "primary")
    assert row is not None
    hosts = [
        Host(name="mgmt-01", address="192.0.2.10", role=Role.MANAGEMENT),
        Host(name="fw-01", address="192.0.2.20", role=Role.FIREWALL),
        Host(name="spark-01", address="192.0.2.30", role=Role.SPARK_FIREWALL),
    ]
    for h in hosts:
        h.credential_set_id = row.id
    return Inventory(sites=[Site(name="t", hosts=hosts)])


def _transport(
    builds: list[Resp],
    *,
    rpm: Resp = "Preparing...\nCPda ##########",
    post_log: Resp | list[Resp] = POST_LOG_OK,
) -> FakeTransport:
    return FakeTransport(
        responses={
            "show installer status build": list(builds),
            "( setsid nohup": "",
            "sha1sum": f"{RPM_SHA1}  /var/log/upload/x.rpm",
            "rpm -Uhv": rpm,
            "cat ": post_log,
            "rm -f": "",
        }
    )


def _service(
    store: Store,
    creds: CredentialStore,
    packages: PackageStore,
    inventory: Inventory,
    transport: FakeTransport,
    refreshed: list[str] | None = None,
) -> DeploymentAgentService:
    def refresh(ctx: JobContext, host: str, creds: object) -> None:
        ctx.log("refreshing detected state (fake)")
        if refreshed is not None:
            refreshed.append(host)

    registry = EnvironmentRegistry()
    registry.add("default", HostConnector(inventory, creds, make_factory(transport)))
    return DeploymentAgentService(
        registry=registry,
        packages=packages,
        runner=JobRunner(store),
        vault=JobCredentialVault(),
        store=store,
        verify_attempts=3,
        verify_delay=0,
        refresh=refresh,
    )


def _run(
    service: DeploymentAgentService, store: Store, host: str = "fw-01", package: str = DA_PKG
) -> JobRecord:
    job = service.submit_upgrade("default", host, package)
    asyncio.run(service.runner.run_until_idle())
    return store.get_job(job.id)


def _log(store: Store, job: JobRecord) -> str:
    return "\n".join(e.message for e in store.events(job.id))


Make = Callable[[FakeTransport], DeploymentAgentService]


@pytest.fixture
def make(
    store: Store, creds: CredentialStore, packages: PackageStore, inventory: Inventory
) -> Make:
    def build(transport: FakeTransport) -> DeploymentAgentService:
        return _service(store, creds, packages, inventory, transport)

    return build


def _index(commands: list[str], prefix: str) -> int:
    return next(i for i, c in enumerate(commands) if c.startswith(prefix))


def test_upgrade_follows_the_sk92449_sequence(make: Make, store: Store) -> None:
    transport = _transport(["Build number: 2417", "Build number: 2885"])
    job = _run(make(transport), store)

    assert job.status == JobStatus.SUCCEEDED, _log(store, job)
    assert job.kind == JOB_AGENT_UPGRADE
    tag = job.id[:12]
    # Transferred under exactly the name it ships with in the tgz.
    remote_rpm = "/var/log/upload/CPda-00-00.x86_64.rpm"
    remote_log = f"/var/log/upload/convoy-da-{tag}.log"

    # Only the RPM travels — unpacked locally, as sk92449 step 1 says.
    assert len(transport.puts) == 1
    local, remote = transport.puts[0]
    assert remote == remote_rpm
    assert Path(local).name == "CPda-00-00.x86_64.rpm"

    bash = transport.bash_commands
    assert f"rpm -Uhv --force {remote_rpm}" in bash
    launch = next(c for c in bash if c.startswith("( setsid nohup"))
    # Steps 4-6, in the SK's order, detached and logged.
    for earlier, later in [
        ("killall -v clish clishd", "tellpm process:confd;"),
        ("tellpm process:confd;", "tellpm process:confd t"),
        ("tellpm process:confd t", "$DADIR/bin/dastart"),
    ]:
        assert launch.index(earlier) < launch.index(later)
    assert ". /etc/profile.d/CP.sh" in launch
    assert launch.endswith(f"> {remote_log} 2>&1 < /dev/null & )")
    # sha1 verify → install → post-install → read its log → cleanup.
    order = [_index(bash, p) for p in ("sha1sum", "rpm -Uhv", "( setsid nohup", "cat ", "rm -f")]
    assert order == sorted(order)
    assert bash[-1] == f"rm -f {remote_rpm} {remote_log}"

    log = _log(store, job)
    assert "build 2417 → 2885" in log
    assert "post-install steps finished" in log
    assert "confirmed: Deployment Agent now reports build 2885" in log
    # The local unpack scratch directory is gone.
    assert not list(Path(local).parent.parent.glob(".da-extract-*"))


def test_upgrade_works_on_a_management_server(make: Make, store: Store) -> None:
    transport = _transport(["Build 2417", "Build 2885"])
    assert _run(make(transport), store, "mgmt-01").status == JobStatus.SUCCEEDED


@pytest.mark.parametrize(
    "error",
    [TransportError("channel closed"), OSError("Socket is closed")],
    ids=["transport-error", "raw-oserror"],
)
def test_session_killed_by_killall_is_expected(make: Make, store: Store, error: Exception) -> None:
    """On a clish-login account, killing clish can end the job's own session
    while the launch command is still returning. The log settles it. Seen on a
    real host as a raw paramiko OSError, which once failed a job whose upgrade
    had in fact succeeded."""
    transport = _transport(["Build 2417", "Build 2885"])
    real = transport.run_bash

    def run_bash(command: str, *, timeout: float | None = None) -> CommandResult:
        if command.startswith("( setsid nohup"):
            transport.bash_commands.append(command)
            raise error
        return real(command, timeout=timeout)

    transport.run_bash = run_bash  # type: ignore[method-assign]
    job = _run(make(transport), store)
    assert job.status == JobStatus.SUCCEEDED, _log(store, job)
    assert "session ended while launching" in _log(store, job)


def test_script_that_never_launched_fails_fast_with_the_launch_error(
    make: Make, store: Store
) -> None:
    """Seen on a real host: the launch errored and no log was ever written.
    The job must say so at the first check, not wait out its budget."""
    transport = _transport(["Build 2417"], post_log=(1, ""))  # cat: no such file
    real = transport.run_bash

    def run_bash(command: str, *, timeout: float | None = None) -> CommandResult:
        if command.startswith("( setsid nohup"):
            transport.bash_commands.append(command)
            raise TransportError("bash: syntax error near unexpected token `;'")
        return real(command, timeout=timeout)

    transport.run_bash = run_bash  # type: ignore[method-assign]
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "never started" in (job.error or "")
    assert "syntax error" in (job.error or "")
    assert sum(c.startswith("cat ") for c in transport.bash_commands) == 1


def test_waits_for_the_post_install_log(make: Make, store: Store) -> None:
    transport = _transport(
        ["Build 2417", "Build 2885"],
        post_log=["", "DADIR=/opt/CPda\n+ killall -v clish clishd\nexit 0\n", POST_LOG_OK],
    )
    assert _run(make(transport), store).status == JobStatus.SUCCEEDED


def test_post_install_that_never_finishes_fails(make: Make, store: Store) -> None:
    transport = _transport(["Build 2417"], post_log="+ killall -v clish clishd\n")
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "didn't report finishing" in (job.error or "")
    assert transport.bash_commands[-1].startswith("rm -f ")


def test_failed_post_install_step_is_a_warning_and_build_decides(make: Make, store: Store) -> None:
    log = POST_LOG_OK.replace('+ "$DADIR/bin/dastart"\nexit 0', '+ "$DADIR/bin/dastart"\nexit 127')
    transport = _transport(["Build 2417", "Build 2885"], post_log=log)
    job = _run(make(transport), store)
    assert job.status == JobStatus.SUCCEEDED
    assert '`"$DADIR/bin/dastart"` exited 127' in _log(store, job)


def test_restart_gap_is_tolerated(make: Make, store: Store) -> None:
    # The DA answers with an error while it restarts, then the new build.
    transport = _transport(["Build number: 2417", (1, "CPUSE is not running"), "Build 2885"])
    assert _run(make(transport), store).status == JobStatus.SUCCEEDED


def test_downgrade_is_refused_before_any_transfer(make: Make, store: Store) -> None:
    transport = _transport(["Build number: 3001"])
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "downgrading the agent is not supported" in (job.error or "")
    assert transport.puts == []
    assert not any(c.startswith(("rpm", "( setsid", "rm -f")) for c in transport.bash_commands)


def test_same_build_is_a_no_op(make: Make, store: Store) -> None:
    transport = _transport(["Build number: 2885"])
    job = _run(make(transport), store)
    assert job.status == JobStatus.SUCCEEDED
    assert "nothing to do" in _log(store, job)
    assert transport.puts == []


def test_unreadable_current_build_fails_closed(make: Make, store: Store) -> None:
    transport = _transport(["no idea"])
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "could not read the current Deployment Agent build" in (job.error or "")
    assert transport.puts == []


def test_rpm_failure_fails_the_job_and_skips_post_install(make: Make, store: Store) -> None:
    transport = _transport(["Build 2417"], rpm=(1, "error: unpacking failed"))
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "rpm install of the Deployment Agent failed" in (job.error or "")
    assert not any(c.startswith("( setsid") for c in transport.bash_commands)
    assert transport.bash_commands[-1].startswith("rm -f ")


@pytest.mark.parametrize(
    "members",
    [
        {"DA/other.rpm": b"x"},  # no CPda RPM
        {"a/CPda-00-00.x86_64.rpm": b"x", "b/CPda-00-00.x86_64.rpm": b"y"},  # ambiguous
        {"CPda-00-00.i386.rpm": b"x", "CPda-00-00.x86_64.rpm": b"y"},  # ambiguous
    ],
)
def test_package_without_exactly_one_cpda_rpm_is_refused(
    make: Make, store: Store, packages: PackageStore, members: dict[str, bytes]
) -> None:
    bad = "DeploymentAgent_000002886_1.tgz"
    packages.add_stream(bad, io.BytesIO(make_tgz(members)))
    transport = _transport(["Build 2417"])
    job = _run(make(transport), store, package=bad)
    assert job.status == JobStatus.FAILED
    assert "expected exactly one CPda-*.rpm" in (job.error or "")
    assert transport.puts == []


def test_build_never_updating_fails(make: Make, store: Store) -> None:
    transport = _transport(["Build 2417"])  # repeats forever
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "still doesn't report build 2885" in (job.error or "")


def test_low_disk_space_is_refused_before_transfer(make: Make, store: Store) -> None:
    transport = _transport(["Build 2417"])
    transport.responses["df -Pk"] = (
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 99 0 99% /"
    )
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "not enough free space" in (job.error or "")
    assert transport.puts == []


def test_spark_firewall_is_refused_at_submit(make: Make) -> None:
    service = make(_transport(["Build 2417"]))
    with pytest.raises(InventoryError, match="Spark"):
        service.submit_upgrade("default", "spark-01", DA_PKG)


def test_non_agent_package_is_refused_at_submit(make: Make) -> None:
    service = make(_transport(["Build 2417"]))
    with pytest.raises(PackageError, match="not a Deployment Agent package"):
        service.submit_upgrade("default", "fw-01", OTHER_PKG)


def test_cpuse_import_refuses_an_agent_package(
    store: Store, creds: CredentialStore, packages: PackageStore, inventory: Inventory
) -> None:
    registry = EnvironmentRegistry()
    registry.add("default", HostConnector(inventory, creds, make_factory(FakeTransport())))
    patching = PatchingService(
        registry=registry,
        packages=packages,
        runner=JobRunner(store),
        vault=JobCredentialVault(),
        store=store,
    )
    with pytest.raises(PackageError, match="Upgrade Deployment Agent"):
        patching.submit_import("default", "fw-01", DA_PKG)


def test_agent_upgrade_is_a_transfer_job_without_a_reboot_group() -> None:
    assert job_class(JOB_AGENT_UPGRADE) is JobClass.TRANSFER


@pytest.mark.parametrize(
    ("builds", "status"),
    [
        (["Build 2417", "Build 2885"], JobStatus.SUCCEEDED),
        (["Build 2885"], JobStatus.SUCCEEDED),  # no-op
        (["Build 3001"], JobStatus.FAILED),  # downgrade refused
        (["Build 2417"], JobStatus.FAILED),  # build never updates
    ],
)
def test_target_state_is_refreshed_on_every_outcome(
    store: Store,
    creds: CredentialStore,
    packages: PackageStore,
    inventory: Inventory,
    builds: list[Resp],
    status: JobStatus,
) -> None:
    refreshed: list[str] = []
    service = _service(store, creds, packages, inventory, _transport(builds), refreshed)
    job = _run(service, store)
    assert job.status == status
    assert refreshed == ["fw-01"]
    assert "refreshing detected state" in _log(store, job)


# -- cloud update (cpuse.dacloud) ------------------------------------------------


def _cloud_transport(builds: list[Resp], update: Resp = "Agent updated") -> FakeTransport:
    return FakeTransport(
        responses={
            "show installer status build": list(builds),
            "installer agent update": update,
        }
    )


def _run_cloud(service: DeploymentAgentService, store: Store, host: str = "fw-01") -> JobRecord:
    job = service.submit_cloud_update("default", host)
    asyncio.run(service.runner.run_until_idle())
    return store.get_job(job.id)


def test_cloud_update_runs_the_installer_command(make: Make, store: Store) -> None:
    transport = _cloud_transport(["Build 2806", "Build 2885"])
    job = _run_cloud(make(transport), store)
    assert job.status == JobStatus.SUCCEEDED, _log(store, job)
    assert job.kind == JOB_AGENT_CLOUD == "cpuse.dacloud"
    assert any("installer agent update not-interactive" in c for c in transport.commands)
    assert "build 2806 → 2885" in _log(store, job)
    # No package, no transfer, no expert-mode commands.
    assert transport.puts == []
    assert transport.bash_commands == []


def test_cloud_update_with_nothing_newer_succeeds_with_a_warning(make: Make, store: Store) -> None:
    transport = _cloud_transport(["Build 2885"])
    job = _run_cloud(make(transport), store)
    assert job.status == JobStatus.SUCCEEDED
    assert "still reports build 2885" in _log(store, job)


def test_cloud_update_command_failure_fails_the_job(make: Make, store: Store) -> None:
    transport = _cloud_transport(["Build 2806"], update=(1, "Unable to reach the cloud"))
    job = _run_cloud(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "agent update failed" in (job.error or "")


def test_cloud_update_tolerates_the_agent_restarting(make: Make, store: Store) -> None:
    transport = _cloud_transport(["Build 2806", (1, "CPUSE is not running"), "Build 2885"])
    job = _run_cloud(make(transport), store)
    assert job.status == JobStatus.SUCCEEDED, _log(store, job)
    assert "build 2806 → 2885" in _log(store, job)


def test_cloud_update_fails_if_the_agent_never_answers(make: Make, store: Store) -> None:
    transport = _cloud_transport(["Build 2806", (1, "CPUSE is not running")])
    job = _run_cloud(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "didn't answer with a build" in (job.error or "")


def test_cloud_update_refuses_spark_and_refreshes_the_host(
    store: Store, creds: CredentialStore, packages: PackageStore, inventory: Inventory
) -> None:
    refreshed: list[str] = []
    transport = _cloud_transport(["Build 2806", "Build 2885"])
    service = _service(store, creds, packages, inventory, transport, refreshed)
    with pytest.raises(InventoryError, match="Spark"):
        service.submit_cloud_update("default", "spark-01")
    _run_cloud(service, store)
    assert refreshed == ["fw-01"]
