from __future__ import annotations

import asyncio
import io
from pathlib import Path

import pytest

from convoy.cdt import CandidatesFile
from convoy.credentials import (
    CredentialStore,
    JobCredentialVault,
)
from convoy.errors import CDTError, JobError
from convoy.inventory import Host, Inventory, Role, Site
from convoy.jobs import JobRunner
from convoy.packages import PackageStore
from convoy.services.cdt_ops import CDTService
from convoy.services.common import EnvironmentRegistry, HostConnector
from convoy.store import JobStatus, Store

from .fakes import FakeTransport, make_factory

PKG = "jhf_t89.tgz"
PKG_CONTENT = b"fake cdt package bytes"

CANDIDATES_CSV = "Object Name,IP,Upgrade Order\nfw-a1,192.0.2.31,1\nfw-a2,192.0.2.32,2\n"


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "orch.db")


@pytest.fixture
def transport() -> FakeTransport:
    return FakeTransport(
        {
            "cat /opt/CPcdt/orch_candidates.csv": CANDIDATES_CSV,
            # Unmatched commands default to rc 0, which would make pgrep report
            # a running CDT — be explicit that nothing is running by default.
            "pgrep": (1, ""),
        }
    )


@pytest.fixture
def service(store: Store, tmp_path: Path, transport: FakeTransport) -> CDTService:
    store.insert_environment("default", credential_storage_enabled=True)
    creds = CredentialStore(store, master_key="unit test master key")
    creds.put_set(
        "default",
        "primary",
        ssh_username="admin",
        ssh_password="pw",
        expert_password="expert-pw",
    )
    set_id = store.get_credential_set_by_name("default", "primary").id  # type: ignore[union-attr]
    packages = PackageStore(store, tmp_path / "packages")
    packages.add_stream(PKG, io.BytesIO(PKG_CONTENT))
    inventory = Inventory(
        sites=[
            Site(
                name="t",
                hosts=[
                    Host(
                        name="mgmt-01",
                        address="192.0.2.10",
                        role=Role.MANAGEMENT,
                        credential_set_id=set_id,
                    )
                ],
            )
        ]
    )
    registry = EnvironmentRegistry()
    registry.add("default", HostConnector(inventory, creds, make_factory(transport)))
    return CDTService(
        registry=registry,
        packages=packages,
        runner=JobRunner(store),
        vault=JobCredentialVault(),
        store=store,
        poll_interval=0.01,  # fast execute polling in tests
    )


def _run(service: CDTService) -> None:
    asyncio.run(service.runner.run_until_idle())


# -- sync queries ------------------------------------------------------------------


def test_get_candidates(service: CDTService) -> None:
    cands = service.get_candidates("default", "mgmt-01")
    assert [r[0] for r in cands.rows] == ["fw-a1", "fw-a2"]


def test_save_candidates_pushes_csv(service: CDTService, transport: FakeTransport) -> None:
    count = service.save_candidates(
        "default", "mgmt-01", CandidatesFile(header=["Object Name"], rows=[["fw-a2"], ["fw-a1"]])
    )
    assert count == 2
    assert transport.puts[-1][1] == "/opt/CPcdt/orch_candidates.csv"


def test_save_candidates_refused_while_running(
    service: CDTService, transport: FakeTransport
) -> None:
    transport.responses["pgrep"] = (0, "")  # CDT process alive
    with pytest.raises(CDTError, match="refusing to change candidates"):
        service.save_candidates("default", "mgmt-01", CandidatesFile(header=["x"], rows=[["y"]]))


def test_get_status(service: CDTService, transport: FakeTransport) -> None:
    transport.responses["test -x"] = (0, "")
    transport.responses["pgrep"] = (1, "")
    transport.responses["CDT_status_brief"] = "idle since boot"
    status = service.get_status("default", "mgmt-01")
    assert status == {"available": True, "running": False, "brief": "idle since boot"}


# -- jobs --------------------------------------------------------------------------


def test_stage_job_uploads_package_and_config(
    service: CDTService, store: Store, transport: FakeTransport
) -> None:
    transport.responses["stat -c %s"] = (1, "")  # not staged yet
    job = service.submit_stage("default", "mgmt-01", PKG)
    _run(service)

    finished = store.get_job(job.id)
    assert finished.status is JobStatus.SUCCEEDED, finished.error
    # Package upload, then the rendered XML config.
    assert transport.puts[0][1] == f"/var/log/upload/{PKG}"
    assert transport.puts[1][1] == "/opt/CPcdt/CentralDeploymentTool.xml"


def test_stage_job_skips_upload_when_size_matches(
    service: CDTService, store: Store, transport: FakeTransport
) -> None:
    transport.responses["stat -c %s"] = (0, str(len(PKG_CONTENT)))
    job = service.submit_stage("default", "mgmt-01", PKG)
    _run(service)

    assert store.get_job(job.id).status is JobStatus.SUCCEEDED
    # Only the config XML was pushed; the package upload was skipped.
    assert [p[1] for p in transport.puts] == ["/opt/CPcdt/CentralDeploymentTool.xml"]
    messages = " | ".join(e.message for e in store.events(job.id))
    assert "skip upload" in messages


def test_generate_job_reports_row_count(
    service: CDTService, store: Store, transport: FakeTransport
) -> None:
    job = service.submit_generate("default", "mgmt-01")
    _run(service)

    assert store.get_job(job.id).status is JobStatus.SUCCEEDED
    assert any("-generate" in c for c in transport.commands)
    messages = " | ".join(e.message for e in store.events(job.id))
    assert "generated 2 candidate(s)" in messages


def test_prepare_job_extended_flag(
    service: CDTService, store: Store, transport: FakeTransport
) -> None:
    job = service.submit_prepare("default", "mgmt-01", extended=True)
    _run(service)

    assert store.get_job(job.id).status is JobStatus.SUCCEEDED
    assert any("-extended_preparations" in c for c in transport.commands)


def test_execute_requires_confirmation(service: CDTService) -> None:
    with pytest.raises(JobError, match="explicit confirmation"):
        service.submit_execute("default", "mgmt-01", confirmed=False)


def test_execute_job_polls_until_done(
    service: CDTService, store: Store, transport: FakeTransport
) -> None:
    # pgrep: not running (pre-launch check) → running (one poll) → gone.
    transport.responses["pgrep"] = [(1, ""), (0, ""), (1, "")]
    transport.responses["nohup"] = "started"
    transport.responses["CDT_status_brief"] = "2 of 2 succeeded"

    job = service.submit_execute("default", "mgmt-01", confirmed=True)
    _run(service)

    finished = store.get_job(job.id)
    assert finished.status is JobStatus.SUCCEEDED, finished.error
    messages = " | ".join(e.message for e in store.events(job.id))
    assert "launching CDT execute for 2 candidate(s)" in messages
    assert "CDT execute finished" in messages


def test_execute_job_fails_when_status_reports_failures(
    service: CDTService, store: Store, transport: FakeTransport
) -> None:
    transport.responses["pgrep"] = [(1, ""), (1, "")]  # finishes immediately
    transport.responses["nohup"] = "started"
    transport.responses["CDT_status_brief"] = "1 succeeded, 1 Failed"

    job = service.submit_execute("default", "mgmt-01", confirmed=True)
    _run(service)

    finished = store.get_job(job.id)
    assert finished.status is JobStatus.FAILED
    assert finished.error is not None and "reported failures" in finished.error


# -- CDT submits gate on the host being free (H7) ----------------------------------
#
# CDT drives a whole fleet from one management server, so overlapping jobs there
# are the worst kind: a stage rewriting the shared candidates CSV underneath a
# running execute. ensure_host_free() already guarded PatchingService and
# SparkPatchingService; every CDT submit skipped it entirely.


def test_cdt_submits_refuse_a_host_that_already_has_a_running_job(
    service: CDTService, store: Store
) -> None:
    service.submit_stage("default", "mgmt-01", PKG)  # left PENDING, which counts

    for submit in (
        lambda: service.submit_stage("default", "mgmt-01", PKG),
        lambda: service.submit_generate("default", "mgmt-01"),
        lambda: service.submit_prepare("default", "mgmt-01"),
        lambda: service.submit_execute("default", "mgmt-01", confirmed=True),
    ):
        with pytest.raises(JobError, match="already"):
            submit()


# -- CDT fleet locks (concurrency.py R2) ---------------------------------------------


def _add_candidate_firewalls(store: Store) -> None:
    from convoy.store import FirewallRow

    for i, name in enumerate(("fw-a1", "fw-a2", "fw-other")):
        store.upsert_firewall(
            FirewallRow(environment="default", name=name, address=f"192.0.2.3{i}", role="firewall")
        )


def test_execute_locks_every_candidate_it_can_identify(service: CDTService, store: Store) -> None:
    _add_candidate_firewalls(store)
    job = service.submit_execute("default", "mgmt-01", confirmed=True)
    keys = {lock.key for lock in store.get_job(job.id).locks}
    assert {"host:default/mgmt-01", "host:default/fw-a1", "host:default/fw-a2"} <= keys
    assert "host:default/fw-other" not in keys


def test_a_firewall_in_a_queued_execute_refuses_its_own_jobs(
    service: CDTService, store: Store
) -> None:
    from convoy.errors import JobConflictError

    _add_candidate_firewalls(store)
    service.submit_execute("default", "mgmt-01", confirmed=True)

    async def noop(ctx: object) -> None:
        return None

    service.runner.register("cpuse.import", noop)  # type: ignore[arg-type]
    with pytest.raises(JobConflictError, match="includes it"):
        service.runner.submit("cpuse.import", target="fw-a1", environment="default")
    service.runner.submit("cpuse.import", target="fw-other", environment="default")


def test_candidates_cannot_change_under_a_queued_execute(service: CDTService) -> None:
    service.submit_execute("default", "mgmt-01", confirmed=True)  # left PENDING
    with pytest.raises(CDTError, match="refusing to change candidates"):
        service.save_candidates("default", "mgmt-01", CandidatesFile(header=["x"], rows=[["y"]]))
