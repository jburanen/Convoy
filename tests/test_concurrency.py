"""Job concurrency rules: lock planning (pure), the store's atomic submit check
and cap-aware claim, and the runner's refusal messages."""

from __future__ import annotations

from pathlib import Path

import pytest

from convoy.concurrency import (
    Caps,
    HostFacts,
    JobClass,
    Lock,
    LockMode,
    default_caps,
    find_conflict,
    plan_locks,
)
from convoy.errors import JobConflictError
from convoy.jobs import JobContext, JobRunner
from convoy.store import JobRecord, JobStatus, Store

ENV = "lab"
MGMT1 = HostFacts(name="mgmt-01", is_mgmt=True, is_primary=True)
MGMT2 = HostFacts(name="mgmt-02", is_mgmt=True)
FW_A1 = HostFacts(name="fw-a1", cluster="Cluster-A", is_cluster_member=True)
FW_A2 = HostFacts(name="fw-a2", cluster="cluster-a ", is_cluster_member=True)
FW_B1 = HostFacts(name="fw-b1", cluster="Cluster-B", is_cluster_member=True)
FW_SOLO = HostFacts(name="fw-solo")


def conflicts(a: frozenset[Lock], b: frozenset[Lock]) -> bool:
    return find_conflict(a, b) is not None


# -- plan_locks: what is refused --------------------------------------------------


def test_every_host_job_locks_its_host() -> None:
    assert conflicts(
        plan_locks("cpuse.import", ENV, FW_SOLO), plan_locks("spark.testcred", ENV, FW_SOLO)
    )
    assert not conflicts(
        plan_locks("cpuse.import", ENV, FW_SOLO), plan_locks("cpuse.install", ENV, MGMT2)
    )


def test_host_lock_ignores_case_but_not_environment() -> None:
    a = plan_locks("cpuse.import", ENV, HostFacts(name="FW-Solo"))
    assert conflicts(a, plan_locks("cpuse.import", ENV, FW_SOLO))
    assert not conflicts(a, plan_locks("cpuse.import", "other", FW_SOLO))


def test_installs_on_two_members_of_one_cluster_conflict() -> None:
    assert conflicts(
        plan_locks("cpuse.install", ENV, FW_A1), plan_locks("cpuse.install", ENV, FW_A2)
    )
    assert conflicts(
        plan_locks("cpuse.uninstall", ENV, FW_A1), plan_locks("cpuse.install", ENV, FW_A2)
    )


def test_cluster_peers_may_import_together_and_other_clusters_may_install() -> None:
    assert not conflicts(
        plan_locks("cpuse.import", ENV, FW_A1), plan_locks("cpuse.install", ENV, FW_A2)
    )
    assert not conflicts(
        plan_locks("cpuse.install", ENV, FW_A1), plan_locks("cpuse.install", ENV, FW_B1)
    )


def test_members_of_unknown_clusters_are_treated_as_peers() -> None:
    unknown1 = HostFacts(name="fw-u1", is_cluster_member=True)
    unknown2 = HostFacts(name="fw-u2", is_cluster_member=True)
    assert conflicts(
        plan_locks("cpuse.install", ENV, unknown1), plan_locks("cpuse.install", ENV, unknown2)
    )
    # ...but standalone firewalls never share a reboot group.
    assert not conflicts(
        plan_locks("cpuse.install", ENV, FW_SOLO),
        plan_locks("cpuse.install", ENV, HostFacts(name="fw-solo-2")),
    )


def test_two_management_servers_never_install_together() -> None:
    assert conflicts(
        plan_locks("cpuse.install", ENV, MGMT1), plan_locks("cpuse.install", ENV, MGMT2)
    )


def test_management_api_users_share_but_a_restart_or_primary_reboot_excludes_them() -> None:
    bootstrap = plan_locks("cred.bootstrap", ENV, FW_SOLO)
    push = plan_locks("pkgs.push_to_repo", ENV, MGMT1)
    assert not conflicts(bootstrap, push)
    assert conflicts(bootstrap, plan_locks("prov.repair_api_access", ENV, MGMT1))
    assert conflicts(bootstrap, plan_locks("cpuse.install", ENV, MGMT1))
    # A secondary's install doesn't touch the primary's API.
    assert not conflicts(bootstrap, plan_locks("cpuse.install", ENV, MGMT2))


def test_cdt_fleet_jobs_lock_their_candidates() -> None:
    execute = plan_locks("cdt.execute", ENV, MGMT1, fleet=[FW_A1, FW_SOLO])
    assert conflicts(execute, plan_locks("cpuse.import", ENV, FW_SOLO))
    # execute may reboot its candidates, so their cluster peers can't install...
    assert conflicts(execute, plan_locks("cpuse.install", ENV, FW_A2))
    # ...while prepare only holds the candidates themselves.
    prepare = plan_locks("cdt.prepare", ENV, MGMT1, fleet=[FW_A1])
    assert not conflicts(prepare, plan_locks("cpuse.install", ENV, FW_A2))
    assert conflicts(prepare, plan_locks("cpuse.install", ENV, FW_A1))


def test_aliases_lock_extra_names() -> None:
    by_ip = plan_locks(
        "prov.bootstrap_mgmt", ENV, HostFacts(name="192.0.2.10", is_mgmt=True), aliases=["mgmt-01"]
    )
    assert conflicts(by_ip, plan_locks("cpuse.import", ENV, MGMT1))


# -- store: atomic refusal and cap-aware claim --------------------------------------


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "orch.db")


def _job(kind: str, target: HostFacts, **plan: object) -> JobRecord:
    locks = plan_locks(kind, ENV, target, **plan)  # type: ignore[arg-type]
    return JobRecord(kind=kind, target=target.name, environment=ENV, locks=sorted(locks, key=str))


def test_insert_refuses_a_conflict_and_inserts_nothing(store: Store) -> None:
    first = _job("cpuse.install", FW_A1)
    assert store.insert_job_unless_conflict(first) is None
    second = _job("cpuse.install", FW_A2)
    blocker, lock = store.insert_job_unless_conflict(second) or (None, None)
    assert blocker is not None and blocker.id == first.id
    assert lock is not None and lock.key == "reboot:lab/cluster/cluster-a"
    assert [j.id for j in store.list_jobs()] == [first.id]


def test_a_finished_job_no_longer_blocks(store: Store) -> None:
    first = _job("cpuse.install", FW_A1)
    store.insert_job_unless_conflict(first)
    store.finish_job(first.id, JobStatus.SUCCEEDED)
    assert store.insert_job_unless_conflict(_job("cpuse.install", FW_A2)) is None


def test_a_job_queued_before_locks_existed_still_blocks_its_host(store: Store) -> None:
    store.insert_job(JobRecord(kind="cpuse.import", target="fw-a1", environment=ENV))
    assert store.insert_job_unless_conflict(_job("cpuse.install", FW_A1)) is not None


def test_locks_round_trip_through_the_store(store: Store) -> None:
    job = _job("cpuse.install", MGMT1)
    store.insert_job_unless_conflict(job)
    assert set(store.get_job(job.id).locks) == plan_locks("cpuse.install", ENV, MGMT1)
    assert Lock("mgmt-api:lab", LockMode.EXCLUSIVE) in store.get_job(job.id).locks


def test_claim_caps_transfers_without_blocking_the_queue(store: Store) -> None:
    caps = Caps(per_class={JobClass.TRANSFER: 3})
    imports = [_job("cpuse.import", HostFacts(name=f"fw-{i}")) for i in range(4)]
    light = _job("spark.testcred", HostFacts(name="spark-01"))
    for job in [*imports, light]:
        assert store.insert_job_unless_conflict(job) is None

    claimed = [store.claim_next_pending(caps) for _ in range(5)]
    assert [j.id for j in claimed if j is not None] == [*(j.id for j in imports[:3]), light.id]
    waiting = store.get_job(imports[3].id)
    assert waiting.status is JobStatus.PENDING
    assert waiting.status_text == "queued: package transfers are at their limit (3 of 3 running)"

    store.finish_job(imports[0].id, JobStatus.SUCCEEDED)
    started = store.claim_next_pending(caps)
    assert started is not None and started.id == imports[3].id
    assert started.status_text is None


def test_reboot_cap_follows_the_configured_blast_radius(store: Store) -> None:
    caps = default_caps(max_concurrent_firewalls=1)
    installs = [_job("cpuse.install", HostFacts(name=f"fw-{i}")) for i in range(2)]
    for job in installs:
        store.insert_job_unless_conflict(job)
    assert store.claim_next_pending(caps) is not None
    assert store.claim_next_pending(caps) is None
    assert store.get_job(installs[1].id).status_text == (
        "queued: installs are at their limit (1 of 1 running)"
    )


def test_a_cancelled_queued_job_is_claimed_despite_the_cap(store: Store) -> None:
    caps = Caps(per_class={JobClass.TRANSFER: 1})
    first, second = (_job("cpuse.import", HostFacts(name=f"fw-{i}")) for i in range(2))
    store.insert_job_unless_conflict(first)
    store.insert_job_unless_conflict(second)
    store.claim_next_pending(caps)
    store.request_cancel(second.id)
    claimed = store.claim_next_pending(caps)
    assert claimed is not None and claimed.id == second.id


# -- runner: refusal messages ------------------------------------------------------


@pytest.fixture
def runner(store: Store) -> JobRunner:
    r = JobRunner(store)

    async def noop(ctx: JobContext) -> None:
        return None

    for kind in ("cpuse.install", "cpuse.import", "cdt.execute"):
        r.register(kind, noop)
    return r


def test_same_host_refusal_keeps_its_message(runner: JobRunner) -> None:
    runner.submit("cpuse.import", target="fw-a1", environment=ENV)
    with pytest.raises(JobConflictError, match=r"already pending for 'fw-a1' — wait"):
        runner.submit("cpuse.install", target="fw-a1", environment=ENV)


def test_cluster_refusal_names_the_blocking_job_and_the_reason(runner: JobRunner) -> None:
    runner.submit(
        "cpuse.install",
        target="fw-a1",
        environment=ENV,
        locks=plan_locks("cpuse.install", ENV, FW_A1),
    )
    with pytest.raises(JobConflictError) as exc:
        runner.submit(
            "cpuse.install",
            target="fw-a2",
            environment=ENV,
            locks=plan_locks("cpuse.install", ENV, FW_A2),
        )
    assert "cpuse.install on 'fw-a1' is already pending" in str(exc.value)
    assert "same cluster" in str(exc.value)


def test_fleet_refusal_says_which_run_holds_the_host(runner: JobRunner) -> None:
    runner.submit(
        "cdt.execute",
        target="mgmt-01",
        environment=ENV,
        locks=plan_locks("cdt.execute", ENV, MGMT1, fleet=[FW_SOLO]),
    )
    with pytest.raises(
        JobConflictError, match=r"'fw-solo' \(cdt.execute on 'mgmt-01' includes it\)"
    ):
        runner.submit("cpuse.import", target="fw-solo", environment=ENV)
