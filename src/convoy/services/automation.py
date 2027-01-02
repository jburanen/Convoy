"""Deployments started by another system, through the automation API.

Adds no way of its own to change a host: everything is submitted through the
same services the UI uses, with their confirmation gates, locks and caps. What
it adds is for a caller that can't see the UI: one list of hosts whatever their
kind, a preflight that refuses an install or uninstall the UI would not have
offered, and request ids, so that asking again never starts a job twice.

Environments that don't store credentials are listed but can't be deployed to:
their credentials are for an operator to enter per job, not for a script to hold.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..checks import InstallAssessment, InstallFacts, PeerState, assess_install
from ..concurrency import find_conflict, plan_locks
from ..errors import (
    CredentialError,
    InventoryError,
    JobConflictError,
    OrchestratorError,
    StoreError,
)
from ..flightcheck import checks_for_role
from ..inventory import FIREWALL_ROLES, Host, Role
from ..jobs import conflict_message
from ..reporting import get_logger
from ..store import JobEvent, JobRecord, JobStatus, RequestKey, ServerStateRow, Store, utcnow
from .api_access import JOB_REPAIR_API_ACCESS
from .common import EnvironmentRegistry, HostConnector, host_facts
from .connect_primary import JOB_CONNECT_PRIMARY
from .cred_ops import JOB_ADD as JOB_CRED_ADD
from .cred_ops import JOB_DELETE as JOB_CRED_DELETE
from .cred_ops import JOB_EDIT as JOB_CRED_EDIT
from .da_upgrade import JOB_AGENT_CLOUD, JOB_AGENT_UPGRADE, DeploymentAgentService
from .firewall_bootstrap import JOB_BOOTSTRAP_CREDENTIALS
from .flight_ops import checks_for_host
from .mgmt_bootstrap import JOB_BOOTSTRAP_MGMT
from .patching import (
    JOB_IMPORT,
    JOB_IMPORT_CLOUD,
    JOB_INSTALL,
    JOB_UNINSTALL,
    PatchingService,
    filename_matches_display_name,
)
from .pkgs_ops import JOB_DELETE, JOB_KEEP, JOB_NOTKEEP, JOB_UPLOAD, PackageJobService
from .prov_ops import JOB_ADD as JOB_PROV_ADD
from .prov_ops import JOB_DELETE as JOB_PROV_DELETE
from .prov_ops import JOB_EDIT as JOB_PROV_EDIT
from .s1c import JOB_CONNECT_S1C
from .spark_patching import JOB_INSTALL as JOB_SPARK_INSTALL
from .spark_patching import JOB_TRANSFER as JOB_SPARK_TRANSFER
from .spark_patching import SparkPatchingService

logger = get_logger(__name__)

# The jobs the API shows and can cancel: what it can start itself, whoever did.
# Those of the setup only with the scope for it: they are none of a deployment
# client's business. CDT's are not in the API at all.
HOST_JOB_KINDS = (
    JOB_IMPORT,
    JOB_IMPORT_CLOUD,
    JOB_INSTALL,
    JOB_UNINSTALL,
    JOB_AGENT_UPGRADE,
    JOB_AGENT_CLOUD,
    JOB_SPARK_TRANSFER,
    JOB_SPARK_INSTALL,
)
PACKAGE_JOB_KINDS = (JOB_UPLOAD, JOB_KEEP, JOB_NOTKEEP, JOB_DELETE)
JOB_KINDS = HOST_JOB_KINDS + PACKAGE_JOB_KINDS
# On a credential set rather than a host, which is their target.
CREDENTIAL_JOB_KINDS = (JOB_CRED_ADD, JOB_CRED_EDIT, JOB_CRED_DELETE)
SETUP_JOB_KINDS = (
    *CREDENTIAL_JOB_KINDS,
    JOB_BOOTSTRAP_CREDENTIALS,
    JOB_PROV_ADD,
    JOB_PROV_EDIT,
    JOB_PROV_DELETE,
    JOB_BOOTSTRAP_MGMT,
    JOB_CONNECT_PRIMARY,
    JOB_REPAIR_API_ACCESS,
    JOB_CONNECT_S1C,
)
_ACTIVE = [JobStatus.PENDING, JobStatus.RUNNING]


@dataclass(frozen=True)
class Caller:
    """Who asks. ``user`` is whatever the client says, so it is for the log and
    the Jobs tab only: what may be done is up to the token."""

    token: str
    user: str | None = None
    request_id: str | None = None

    @property
    def name(self) -> str:
        """No directory user name has a colon, and no token name has " via "."""
        return f"{self.user} via {self.token}" if self.user else f"api:{self.token}"

    def request(self, kind: str, *asked: object) -> RequestKey | None:
        if self.request_id is None:
            return None
        return RequestKey(self.token, self.request_id, json.dumps([kind, *asked]))


class DeploymentRefused(JobConflictError):
    """A real install or uninstall that its own dry run has blockers for."""

    def __init__(self, assessment: InstallAssessment) -> None:
        super().__init__("; ".join(assessment.blockers))
        self.assessment = assessment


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
    """Of an install or an uninstall."""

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


def once(store: Store, request: RequestKey | None, submit: Callable[[], JobRecord]) -> JobRecord:
    """The job ``request`` already has, or the one ``submit`` starts."""
    if request is None:
        return submit()
    if job := store.find_requested_job(request):
        return job
    try:
        return submit()
    except OrchestratorError:
        # The same request, sent twice at once: whatever refused this one, the
        # other may have started the job meanwhile. The store lets only one of
        # them record it (RepeatedRequestError).
        if job := store.find_requested_job(request):
            return job
        raise


class AutomationService:
    def __init__(
        self,
        *,
        registry: EnvironmentRegistry,
        patching: PatchingService,
        spark: SparkPatchingService,
        agent: DeploymentAgentService,
        packages: PackageJobService,
        store: Store,
    ) -> None:
        self._registry = registry
        self._patching = patching
        self._spark = spark
        self._agent = agent
        self._packages = packages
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
        setup: bool = False,
    ) -> list[JobRecord]:
        """``setup``: also those that set up Convoy."""
        # A package job has no environment or host, whatever its row says.
        kinds: tuple[str, ...] = HOST_JOB_KINDS if environment or host else JOB_KINDS
        if setup:
            # Nor has a credential set a host.
            kinds += tuple(k for k in SETUP_JOB_KINDS if not (host and k in CREDENTIAL_JOB_KINDS))
        return self._store.list_jobs(
            limit=limit,
            kinds=list(kinds),
            environments=[environment] if environment else None,
            targets=[host] if host else None,
            statuses=_ACTIVE if active else None,
        )

    def job(self, job_id: str, *, setup: bool = False) -> JobRecord:
        job = self._store.get_job(job_id)
        if job.kind not in JOB_KINDS and not (setup and job.kind in SETUP_JOB_KINDS):
            raise StoreError(f"job not found: {job_id!r}")
        return job

    def events(self, job_id: str, after: int = 0, *, setup: bool = False) -> list[JobEvent]:
        self.job(job_id, setup=setup)
        return self._store.events(job_id, after_seq=after)

    def _plan(
        self,
        environment: str,
        name: str,
        package: str,
        *,
        uninstall: bool,
        flight_checks: Sequence[str] = (),
    ) -> InstallPlan:
        """Whether it could start now, and what to know about it."""
        connector = self._registry.get(environment)
        host = connector.patchable_host(name)
        checks = checks_for_host(flight_checks, host)
        states = self._store.list_server_states(environment)
        state = states.get(host.name)
        spark = host.role is Role.SPARK_FIREWALL
        ready: list[str] = []
        if state:
            ready = state.installed if uninstall else state.installable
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
            uninstall=uninstall,
            unsupported=f"{host.name} is a Spark firewall, which can't uninstall"
            if uninstall and spark
            else None,
            checked_at=state.checked_at if state else None,
            ping_ok=state.ping_ok if state else None,
            is_mgmt=host.role not in FIREWALL_ROLES,
            is_cluster_member=host.role is Role.CLUSTER_MEMBER,
            cluster=cluster,
            cluster_role=state.cluster_role if state else None,
            peers=peers,
            credential_problem=self._problem(connector, host),
            conflict=self._conflict(
                JOB_UNINSTALL if uninstall else JOB_SPARK_INSTALL if spark else JOB_INSTALL,
                environment,
                host,
            ),
        )
        return InstallPlan(
            environment, host.name, resolved, checks, assess_install(facts, utcnow())
        )

    # -- changing hosts (jobs) -----------------------------------------------------

    def refresh(self, environment: str, name: str, caller: Caller) -> HostView:
        """Detect the host's state again. Blocking (SSH)."""
        host = self._deployable(environment, name)
        logger.info("host refresh", host=host.name, environment=environment, user=caller.name)
        service = self._spark if host.role is Role.SPARK_FIREWALL else self._patching
        service.detect(environment, host.name)
        return next(v for v in self.hosts(environment) if v.host.name == host.name)

    def import_package(
        self, environment: str, name: str, package: str, caller: Caller
    ) -> JobRecord:
        request = caller.request("import", environment, name, package)

        def submit() -> JobRecord:
            host = self._deployable(environment, name)
            spark = host.role is Role.SPARK_FIREWALL
            start = self._spark.submit_transfer if spark else self._patching.submit_import
            return start(environment, host.name, package, triggered_by=caller.name, request=request)

        return once(self._store, request, submit)

    def import_cloud(self, environment: str, name: str, package: str, caller: Caller) -> JobRecord:
        request = caller.request("import-cloud", environment, name, package)

        def submit() -> JobRecord:
            host = self._deployable(environment, name)
            if host.role is Role.SPARK_FIREWALL:
                raise InventoryError(
                    f"{host.name} is a Spark firewall, which can't import from Check Point's cloud"
                )
            return self._patching.submit_import_cloud(
                environment, host.name, package, triggered_by=caller.name, request=request
            )

        return once(self._store, request, submit)

    def upgrade_agent(self, environment: str, name: str, package: str, caller: Caller) -> JobRecord:
        request = caller.request("agent-upgrade", environment, name, package)

        def submit() -> JobRecord:
            host = self._deployable(environment, name)
            return self._agent.submit_upgrade(
                environment, host.name, package, triggered_by=caller.name, request=request
            )

        return once(self._store, request, submit)

    def update_agent_from_cloud(self, environment: str, name: str, caller: Caller) -> JobRecord:
        request = caller.request("agent-cloud-update", environment, name)

        def submit() -> JobRecord:
            host = self._deployable(environment, name)
            return self._agent.submit_cloud_update(
                environment, host.name, triggered_by=caller.name, request=request
            )

        return once(self._store, request, submit)

    def install(
        self,
        environment: str,
        name: str,
        package: str,
        caller: Caller,
        *,
        dry_run: bool = True,
        verify_first: bool = True,
        flight_checks: Sequence[str] = (),
    ) -> tuple[InstallPlan, JobRecord | None]:
        """The plan, and the job unless it is a dry run. Raises DeploymentRefused
        if a real run has a blocker. That the caller asked for a real run is its
        confirmation. The locks are checked again, atomically, at submit."""

        def plan() -> InstallPlan:
            return self._plan(
                environment, name, package, uninstall=False, flight_checks=flight_checks
            )

        request = caller.request(
            "install", environment, name, package, verify_first, sorted(flight_checks)
        )

        def start(found: InstallPlan, resolved: str) -> JobRecord:
            host = self._registry.get(environment).patchable_host(name)
            if host.role is Role.SPARK_FIREWALL:
                return self._spark.submit_install(
                    environment,
                    host.name,
                    resolved,
                    confirmed=True,
                    flight_checks=found.flight_checks,
                    triggered_by=caller.name,
                    request=request,
                )
            return self._patching.submit_install(
                environment,
                host.name,
                resolved,
                confirmed=True,
                verify_first=verify_first,
                flight_checks=found.flight_checks,
                triggered_by=caller.name,
                request=request,
            )

        return self._deploy(plan, start, request, dry_run=dry_run)

    def uninstall(
        self, environment: str, name: str, package: str, caller: Caller, *, dry_run: bool = True
    ) -> tuple[InstallPlan, JobRecord | None]:
        """As ``install``."""
        request = caller.request("uninstall", environment, name, package)

        def start(found: InstallPlan, resolved: str) -> JobRecord:
            return self._patching.submit_uninstall(
                environment,
                found.host,
                resolved,
                confirmed=True,
                triggered_by=caller.name,
                request=request,
            )

        return self._deploy(
            lambda: self._plan(environment, name, package, uninstall=True),
            start,
            request,
            dry_run=dry_run,
        )

    def _deploy(
        self,
        plan: Callable[[], InstallPlan],
        start: Callable[[InstallPlan, str], JobRecord],
        request: RequestKey | None,
        *,
        dry_run: bool,
    ) -> tuple[InstallPlan, JobRecord | None]:
        if dry_run:
            return plan(), None
        found: InstallPlan | None = None

        def submit() -> JobRecord:
            nonlocal found
            found = plan()
            if not found.assessment.ok or found.package is None:
                raise DeploymentRefused(found.assessment)
            return start(found, found.package)

        job = once(self._store, request, submit)
        if found is None or not found.assessment.ok:
            # Started by an earlier request: a plan made now is about that very job.
            package = job.params.get("package_id") or job.params.get("package")
            checks = list(job.params.get("flight_checks", []))
            found = InstallPlan(
                job.environment, job.target or "", str(package), checks, InstallAssessment()
            )
        return found, job

    def cancel(self, job_id: str, caller: Caller, *, setup: bool = False) -> JobRecord:
        job = self.job(job_id, setup=setup)
        finished = f"job {job_id!r} is already finished"
        if job.status.is_terminal:
            raise JobConflictError(finished)
        if not job.cancel_requested:
            try:
                self._patching.runner.request_cancel(job_id)
            except StoreError as exc:  # it finished just now
                raise JobConflictError(finished) from exc
            self._store.append_event(job_id, f"cancel requested by {caller.name}")
        return self.job(job_id, setup=setup)

    # -- packages (immediate jobs) -------------------------------------------------

    def keep_package(self, filename: str, keep: bool, caller: Caller) -> JobRecord:
        request = caller.request("keep", filename, keep)
        return once(
            self._store,
            request,
            lambda: self._packages.submit_retention(
                filename, keep, triggered_by=caller.name, request=request
            ),
        )

    def delete_package(self, filename: str, caller: Caller) -> JobRecord:
        request = caller.request("delete", filename)
        return once(
            self._store,
            request,
            lambda: self._packages.submit_delete(
                filename, triggered_by=caller.name, request=request
            ),
        )

    def uploaded(self, filename: str, size: int, caller: Caller) -> JobRecord | None:
        """The job of this upload, if it was already made."""
        request = caller.request("upload", filename, size)
        return None if request is None else self._store.find_requested_job(request)

    def store_upload(self, filename: str, size: int, staged: Path, caller: Caller) -> JobRecord:
        """``staged`` is the whole file, and the caller's to remove."""
        request = caller.request("upload", filename, size)
        return once(
            self._store,
            request,
            lambda: self._packages.submit_upload(
                filename, staged, triggered_by=caller.name, request=request
            ),
        )

    # -- helpers -------------------------------------------------------------------

    def _deployable(self, environment: str, name: str) -> Host:
        connector = self._registry.get(environment)
        host = connector.patchable_host(name)
        if problem := self._problem(connector, host):
            raise CredentialError(problem)
        return host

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

    def _conflict(self, kind: str, environment: str, host: Host) -> str | None:
        wanted = plan_locks(kind, environment, host_facts(self._store, environment, host))
        for job in self._store.list_jobs(limit=500, statuses=_ACTIVE):
            if hit := find_conflict(wanted, job.effective_locks()):
                return conflict_message(job, hit[0])
        return None
