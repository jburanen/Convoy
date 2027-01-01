"""Deployments started by another system, through the automation API.

Adds no way of its own to change a host: everything is submitted through the
same services the UI uses, with their confirmation gates, locks and caps. What
it adds is for a caller that can't see the UI: one list of hosts whatever their
kind, and a preflight that refuses an install the UI would not have offered.

Environments that don't store credentials are listed but can't be deployed to:
their credentials are for an operator to enter per job, not for a script to hold.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from ..checks import InstallAssessment, InstallFacts, PeerState, assess_install
from ..concurrency import find_conflict, plan_locks
from ..errors import CredentialError, JobError, StoreError
from ..flightcheck import checks_for_role
from ..inventory import FIREWALL_ROLES, Host, Role
from ..jobs import conflict_message
from ..store import JobEvent, JobRecord, JobStatus, ServerStateRow, Store, utcnow
from .common import EnvironmentRegistry, HostConnector, host_facts
from .da_upgrade import JOB_AGENT_CLOUD, JOB_AGENT_UPGRADE
from .flight_ops import checks_for_host
from .patching import (
    JOB_IMPORT,
    JOB_IMPORT_CLOUD,
    JOB_INSTALL,
    JOB_UNINSTALL,
    PatchingService,
    filename_matches_display_name,
)
from .spark_patching import JOB_INSTALL as JOB_SPARK_INSTALL
from .spark_patching import JOB_TRANSFER as JOB_SPARK_TRANSFER
from .spark_patching import SparkPatchingService

# The jobs the API shows and can cancel: those that deploy to one host. Others
# (credentials, provisioning, packages) are none of a deployment client's business.
JOB_KINDS = (
    JOB_IMPORT,
    JOB_IMPORT_CLOUD,
    JOB_INSTALL,
    JOB_UNINSTALL,
    JOB_AGENT_UPGRADE,
    JOB_AGENT_CLOUD,
    JOB_SPARK_TRANSFER,
    JOB_SPARK_INSTALL,
)
_ACTIVE = [JobStatus.PENDING, JobStatus.RUNNING]


@dataclass(frozen=True)
class HostView:
    environment: str
    host: Host
    state: ServerStateRow | None
    cluster: str | None
    flight_checks: list[str]
    problem: str | None  # why it can't be deployed to, or None


@dataclass(frozen=True)
class InstallPlan:
    environment: str
    host: str
    package: str | None
    flight_checks: list[str]
    assessment: InstallAssessment


def match_ready(requested: str, ready: Sequence[str]) -> str | None:
    """The package among ``ready`` that ``requested`` names: exactly, or by the
    file name it was imported from, which CPUSE may list under another name. Two
    that fit are as good as none: never guess what to install."""
    if requested in ready:
        return requested
    found = [name for name in ready if filename_matches_display_name(requested, name)]
    return found[0] if len(found) == 1 else None


class AutomationService:
    def __init__(
        self,
        *,
        registry: EnvironmentRegistry,
        patching: PatchingService,
        spark: SparkPatchingService,
        store: Store,
    ) -> None:
        self._registry = registry
        self._patching = patching
        self._spark = spark
        self._store = store

    # -- reading (never contacts a host) -------------------------------------------

    def hosts(self, environment: str | None = None) -> list[HostView]:
        names = [environment] if environment is not None else self._registry.names()
        found: list[HostView] = []
        for name in names:
            connector = self._registry.get(name)  # InventoryError if unknown
            states = self._store.list_server_states(name)
            clusters = {f.name: f.cluster_name for f in self._store.list_firewalls(name)}
            found += [
                HostView(
                    environment=name,
                    host=host,
                    state=states.get(host.name),
                    cluster=clusters.get(host.name),
                    flight_checks=[c.value for c in checks_for_role(host.role)],
                    problem=self._problem(connector, host),
                )
                for host in [*connector.management_servers(), *connector.firewalls()]
            ]
        return found

    def jobs(
        self,
        *,
        limit: int,
        environment: str | None = None,
        host: str | None = None,
        active: bool = False,
    ) -> list[JobRecord]:
        return self._store.list_jobs(
            limit=limit,
            kinds=list(JOB_KINDS),
            environments=[environment] if environment else None,
            targets=[host] if host else None,
            statuses=_ACTIVE if active else None,
        )

    def job(self, job_id: str) -> JobRecord:
        job = self._store.get_job(job_id)
        if job.kind not in JOB_KINDS:
            raise StoreError(f"job not found: {job_id!r}")
        return job

    def events(self, job_id: str, after: int = 0) -> list[JobEvent]:
        self.job(job_id)
        return self._store.events(job_id, after_seq=after)

    def plan_install(
        self, environment: str, name: str, package: str, flight_checks: Sequence[str] = ()
    ) -> InstallPlan:
        """Whether the install could start now, and what to know about it."""
        connector = self._registry.get(environment)
        host = connector.patchable_host(name)
        checks = checks_for_host(flight_checks, host)
        states = self._store.list_server_states(environment)
        state = states.get(host.name)
        ready = state.installable if state else []
        resolved = match_ready(package, ready)
        known = host_facts(self._store, environment, host)
        cluster = (known.cluster or "").strip() or None
        peers = [
            PeerState(
                f.name,
                states[f.name].cluster_role if f.name in states else None,
                states[f.name].ping_ok if f.name in states else None,
            )
            for f in self._store.list_firewalls(environment)
            if cluster
            and f.name != host.name
            and (f.cluster_name or "").strip().lower() == cluster.lower()
        ]
        facts = InstallFacts(
            host=host.name,
            requested=package,
            package=resolved,
            ready=ready,
            checked_at=state.checked_at if state else None,
            ping_ok=state.ping_ok if state else None,
            is_mgmt=host.role not in FIREWALL_ROLES,
            is_cluster_member=host.role is Role.CLUSTER_MEMBER,
            cluster=cluster,
            cluster_role=state.cluster_role if state else None,
            peers=peers,
            credential_problem=self._problem(connector, host),
            conflict=self._conflict(environment, host),
        )
        return InstallPlan(
            environment, host.name, resolved, checks, assess_install(facts, utcnow())
        )

    # -- changing hosts (jobs) -----------------------------------------------------

    def refresh(self, environment: str, name: str) -> HostView:
        """Detect the host's state again. Blocking (SSH)."""
        connector = self._registry.get(environment)
        host = connector.patchable_host(name)
        self._require_deployable(connector, host)
        service = self._spark if host.role is Role.SPARK_FIREWALL else self._patching
        service.detect(environment, host.name)
        return next(v for v in self.hosts(environment) if v.host.name == host.name)

    def submit_import(
        self, environment: str, name: str, package: str, *, triggered_by: str
    ) -> JobRecord:
        connector = self._registry.get(environment)
        host = connector.patchable_host(name)
        self._require_deployable(connector, host)
        if host.role is Role.SPARK_FIREWALL:
            return self._spark.submit_transfer(
                environment, host.name, package, triggered_by=triggered_by
            )
        return self._patching.submit_import(
            environment, host.name, package, triggered_by=triggered_by
        )

    def submit_install(
        self,
        environment: str,
        name: str,
        package: str,
        *,
        verify_first: bool,
        flight_checks: Sequence[str],
        triggered_by: str,
    ) -> JobRecord:
        """The caller has asked for a real run: that is its confirmation. The
        locks are checked again, atomically, when the job is submitted."""
        plan = self.plan_install(environment, name, package, flight_checks)
        if not plan.assessment.ok or plan.package is None:
            raise JobError("refused: " + "; ".join(plan.assessment.blockers))
        connector = self._registry.get(environment)
        if connector.patchable_host(name).role is Role.SPARK_FIREWALL:
            return self._spark.submit_install(
                environment,
                plan.host,
                plan.package,
                confirmed=True,
                flight_checks=plan.flight_checks,
                triggered_by=triggered_by,
            )
        return self._patching.submit_install(
            environment,
            plan.host,
            plan.package,
            confirmed=True,
            verify_first=verify_first,
            flight_checks=plan.flight_checks,
            triggered_by=triggered_by,
        )

    def cancel(self, job_id: str) -> None:
        self.job(job_id)
        self._patching.runner.request_cancel(job_id)

    # -- helpers -------------------------------------------------------------------

    def _require_deployable(self, connector: HostConnector, host: Host) -> None:
        if problem := self._problem(connector, host):
            raise CredentialError(problem)

    @staticmethod
    def _problem(connector: HostConnector, host: Host) -> str | None:
        if not connector.credential_storage_enabled:
            return (
                f"environment {connector.environment!r} does not store credentials, so its "
                "hosts can only be deployed to from Convoy's own UI"
            )
        try:
            connector.require_credentials(host, require_expert=True)
        except CredentialError as exc:
            return str(exc)
        return None

    def _conflict(self, environment: str, host: Host) -> str | None:
        kind = JOB_SPARK_INSTALL if host.role is Role.SPARK_FIREWALL else JOB_INSTALL
        wanted = plan_locks(kind, environment, host_facts(self._store, environment, host))
        for job in self._store.list_jobs(limit=500, statuses=_ACTIVE):
            if hit := find_conflict(wanted, job.effective_locks()):
                return conflict_message(job, hit[0])
        return None
