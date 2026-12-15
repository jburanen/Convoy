from __future__ import annotations

import asyncio
import hashlib
import io
from collections.abc import Callable
from pathlib import Path

import pytest

from convoy.concurrency import JobClass, job_class
from convoy.credentials import CredentialStore, JobCredentialVault
from convoy.errors import InventoryError, PackageError
from convoy.inventory import Host, Inventory, Role, Site
from convoy.jobs import JobRunner
from convoy.packages import PackageStore
from convoy.services.common import EnvironmentRegistry, HostConnector
from convoy.services.da_upgrade import JOB_AGENT_UPGRADE, DeploymentAgentService
from convoy.services.patching import PatchingService
from convoy.store import JobRecord, JobStatus, Store

from .fakes import FakeTransport, make_factory

DA_PKG = "DeploymentAgent_000002885_1.tgz"
DA_CONTENT = b"fake deployment agent tgz"
DA_SHA1 = hashlib.sha1(DA_CONTENT).hexdigest()
OTHER_PKG = "jhf_t89.tgz"
WORKDIR = "/var/log/upload/convoy-da.Ab12Cd"
RPM = f"{WORKDIR}/CPda-00-00.i386.rpm"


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
    ps.add_stream(DA_PKG, io.BytesIO(DA_CONTENT))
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
    builds: list[str],
    *,
    rpm: str | tuple[int, str] = "Preparing...\nCPda ##########",
    find: str = RPM,
) -> FakeTransport:
    return FakeTransport(
        responses={
            "show installer status build": list(builds),  # type: ignore[dict-item]
            "sha1sum": f"{DA_SHA1}  /var/log/upload/{DA_PKG}",
            "mktemp -d": WORKDIR,
            "tar -xzf": "",
            "find ": find,
            "rpm -Uhv": rpm,
            "rm -rf": "",
        }
    )


def _service(
    store: Store,
    creds: CredentialStore,
    packages: PackageStore,
    inventory: Inventory,
    transport: FakeTransport,
) -> DeploymentAgentService:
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
    )


def _run(service: DeploymentAgentService, store: Store, host: str = "fw-01") -> JobRecord:
    job = service.submit_upgrade("default", host, DA_PKG)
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


def test_upgrade_uploads_extracts_installs_and_confirms(make: Make, store: Store) -> None:
    transport = _transport(["Build number: 2417", "Build number: 2885"])
    job = _run(make(transport), store)

    assert job.status == JobStatus.SUCCEEDED, _log(store, job)
    assert job.kind == JOB_AGENT_UPGRADE
    assert [remote for _, remote in transport.puts] == [f"/var/log/upload/{DA_PKG}"]
    bash = transport.bash_commands
    assert f"rpm -Uhv --force {RPM}" in bash
    # Cleanup takes both the staged tgz and the extraction directory.
    assert bash[-1] == f"rm -rf /var/log/upload/{DA_PKG} {WORKDIR}"
    # Ordering: verified upload → extract → install.
    order = [
        next(i for i, c in enumerate(bash) if c.startswith(p))
        for p in ("sha1sum", "mktemp", "tar -xzf", "rpm -Uhv")
    ]
    assert order == sorted(order)
    assert "build 2417 → 2885" in _log(store, job)
    assert transport.closed


def test_upgrade_works_on_a_management_server(make: Make, store: Store) -> None:
    transport = _transport(["Build 2417", "Build 2885"])
    assert _run(make(transport), store, "mgmt-01").status == JobStatus.SUCCEEDED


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
    assert not any(c.startswith(("rpm", "rm -rf")) for c in transport.bash_commands)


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


def test_rpm_failure_fails_the_job_and_still_cleans_up(make: Make, store: Store) -> None:
    transport = _transport(["Build 2417"], rpm=(1, "error: unpacking failed"))
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "rpm install of the Deployment Agent failed" in (job.error or "")
    assert transport.bash_commands[-1].startswith("rm -rf ")


def test_package_without_exactly_one_rpm_is_refused(make: Make, store: Store) -> None:
    transport = _transport(["Build 2417"], find=f"{RPM}\n{WORKDIR}/other.rpm")
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "expected exactly one RPM" in (job.error or "")
    assert not any(c.startswith("rpm -Uhv") for c in transport.bash_commands)


def test_build_never_updating_fails(make: Make, store: Store) -> None:
    transport = _transport(["Build 2417"])  # repeats forever
    job = _run(make(transport), store)
    assert job.status == JobStatus.FAILED
    assert "still doesn't report build 2885" in (job.error or "")


def test_low_disk_space_is_refused_before_upload(make: Make, store: Store) -> None:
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
