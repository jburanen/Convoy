"""Which jobs may run together: resource locks and per-class caps.

Pure policy, no I/O. Services gather the facts (a host's role and cluster, the
firewalls in a CDT candidates file) and call ``plan_locks``; the store enforces
the result atomically. Two kinds of rule:

**Locks** decide what is *refused*. Each job declares the resources it holds
for its whole life, from submit to finish. A new job whose locks conflict with
any pending or running job's is refused at submit, not queued: none of these
conflicts is safe to resolve by just running the jobs one after the other,
because nothing yet checks that a cluster peer came back healthy before the
next member goes down.

- ``host:<env>/<name>``, exclusive: every job that acts on a host (R1).
  ``cdt.prepare`` and ``cdt.execute`` also hold it for every firewall in the
  candidates file (R2).
- ``reboot:<env>/...``, exclusive: install/uninstall, which may reboot. One
  group per cluster, and one for all of an environment's management servers,
  so two members of an HA pair never go down together (R3).
- ``mgmt-api:<env>``: shared by jobs that use the primary's Management API,
  exclusive for the ones that restart it or may reboot the primary (R4).

**Caps** decide what *waits*. A job that fits no free slot stays PENDING
until one frees up (R5): at most ``TRANSFER_CAP`` package transfers, at most
the configured blast radius of reboot jobs, ``OVERALL_CAP`` jobs in all. CDT
fleet jobs need no cap of their own: they hold the primary's host lock, so
there is never more than one per environment.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

OVERALL_CAP = 8
TRANSFER_CAP = 3
_UNKNOWN_CLUSTER = "?"


class LockMode(StrEnum):
    SHARED = "shared"
    EXCLUSIVE = "exclusive"


@dataclass(frozen=True)
class Lock:
    key: str
    mode: LockMode = LockMode.EXCLUSIVE

    def conflicts_with(self, other: Lock) -> bool:
        return self.key == other.key and LockMode.EXCLUSIVE in (self.mode, other.mode)

    def to_json(self) -> list[str]:
        return [self.key, self.mode.value]

    @classmethod
    def from_json(cls, value: Sequence[str]) -> Lock:
        return cls(key=value[0], mode=LockMode(value[1]))


class JobClass(StrEnum):
    TRANSFER = "transfer"  # moves a package (GB-scale) to or onto a host
    REBOOT = "reboot"  # may reboot the host it targets
    FLEET = "fleet"  # CDT, acting on many firewalls from one primary
    LIGHT = "light"  # everything else: short, or read-only


JOB_CLASSES: Mapping[str, JobClass] = {
    "cpuse.import": JobClass.TRANSFER,
    "cpuse.import_cloud": JobClass.TRANSFER,
    "spark.scp": JobClass.TRANSFER,
    "cdt.stage": JobClass.TRANSFER,
    "pkgs.push_to_repo": JobClass.TRANSFER,
    # Uploads a (small) Deployment Agent package; restarts CPUSE but never
    # reboots, so the host lock alone covers it — no reboot group.
    "cpuse.agent_upgrade": JobClass.TRANSFER,
    "cpuse.install": JobClass.REBOOT,
    "cpuse.uninstall": JobClass.REBOOT,
    "spark.install": JobClass.REBOOT,
    "cdt.prepare": JobClass.FLEET,
    "cdt.execute": JobClass.FLEET,
}

# Install/uninstall through CPUSE: may reboot, so they take a reboot-group lock.
# Spark appliances reboot too, but are never clustered or management servers,
# so the host lock alone already covers them.
_REBOOT_GROUP_KINDS = frozenset({"cpuse.install", "cpuse.uninstall"})
_FLEET_KINDS = frozenset({"cdt.prepare", "cdt.execute"})
_MGMT_API_SHARED = frozenset({"pkgs.push_to_repo", "prov.connect_primary", "cred.bootstrap"})
_MGMT_API_EXCLUSIVE = frozenset({"prov.repair_api_access"})


def job_class(kind: str) -> JobClass:
    return JOB_CLASSES.get(kind, JobClass.LIGHT)


@dataclass(frozen=True)
class HostFacts:
    """What the lock plan needs to know about one host."""

    name: str
    is_mgmt: bool = False
    is_primary: bool = False
    cluster: str | None = None  # firewall cluster object name, if known
    is_cluster_member: bool = False  # role says cluster member, name known or not


def _norm(text: str) -> str:
    return text.strip().lower()


def host_lock(environment: str, name: str) -> Lock:
    return Lock(f"host:{environment}/{_norm(name)}")


def reboot_lock(environment: str, host: HostFacts) -> Lock | None:
    if host.is_mgmt:
        return Lock(f"reboot:{environment}/mgmt")
    if host.cluster and host.cluster.strip():
        return Lock(f"reboot:{environment}/cluster/{_norm(host.cluster)}")
    if host.is_cluster_member:
        # Which cluster isn't known until discovery fills it in, so its peers
        # can't be told apart: every such member shares one group instead.
        return Lock(f"reboot:{environment}/cluster/{_UNKNOWN_CLUSTER}")
    return None  # standalone firewall: its host lock is enough


def mgmt_api_lock(environment: str, mode: LockMode) -> Lock:
    return Lock(f"mgmt-api:{environment}", mode)


def plan_locks(
    kind: str,
    environment: str,
    target: HostFacts | None,
    *,
    fleet: Sequence[HostFacts] = (),
    aliases: Iterable[str] = (),
) -> frozenset[Lock]:
    """The locks a ``kind`` job holds. ``fleet`` is the CDT candidates' hosts;
    ``aliases`` are extra names the target is also known by (a bootstrap
    addresses a server by IP before, or as well as, by its inventory name)."""
    locks: set[Lock] = set()
    if target is not None:
        locks.add(host_lock(environment, target.name))
        for alias in aliases:
            locks.add(host_lock(environment, alias))
        if kind in _REBOOT_GROUP_KINDS:
            group = reboot_lock(environment, target)
            if group is not None:
                locks.add(group)
            if target.is_primary:
                locks.add(mgmt_api_lock(environment, LockMode.EXCLUSIVE))
    if kind in _FLEET_KINDS:
        for member in fleet:
            locks.add(host_lock(environment, member.name))
            if kind == "cdt.execute":
                group = reboot_lock(environment, member)
                if group is not None:
                    locks.add(group)
    if kind in _MGMT_API_EXCLUSIVE:
        locks.add(mgmt_api_lock(environment, LockMode.EXCLUSIVE))
    elif kind in _MGMT_API_SHARED:
        locks.add(mgmt_api_lock(environment, LockMode.SHARED))
    return frozenset(locks)


_KEY_ORDER = ("host:", "reboot:", "mgmt-api:")


def lock_order(lock: Lock) -> tuple[int, str]:
    """Sort key putting the locks whose conflict is easiest to explain first —
    a job is refused naming the first of its locks that collides."""
    rank = next((i for i, p in enumerate(_KEY_ORDER) if lock.key.startswith(p)), len(_KEY_ORDER))
    return rank, lock.key


def find_conflict(wanted: Iterable[Lock], held: Iterable[Lock]) -> tuple[Lock, Lock] | None:
    """The first (wanted, held) pair that conflicts, or None."""
    held = list(held)
    for lock in wanted:
        for other in held:
            if lock.conflicts_with(other):
                return lock, other
    return None


def explain_conflict(lock: Lock) -> str:
    """Why two jobs holding ``lock`` can't overlap, for the refusal message."""
    kind, _, rest = lock.key.partition(":")
    if kind == "reboot":
        group = rest.split("/", 1)[1]
        if group == "mgmt":
            return (
                "only one management server per environment may install or "
                "uninstall at a time, so an HA pair never goes down together"
            )
        cluster = group.split("/", 1)[1]
        if cluster == _UNKNOWN_CLUSTER:
            return (
                "both are cluster members whose cluster isn't known yet, so they are "
                "treated as peers (run discovery to fill in their cluster names)"
            )
        return (
            f"they are in the same cluster ({cluster}), and only one member "
            "may install or uninstall at a time"
        )
    if kind == "mgmt-api":
        return (
            "the primary's Management API can't be restarted or rebooted while another job uses it"
        )
    return "two operations on the same host at once are unsafe"


@dataclass(frozen=True)
class Caps:
    overall: int = OVERALL_CAP
    per_class: Mapping[JobClass, int] | None = None

    def limit(self, cls: JobClass) -> int | None:
        return None if self.per_class is None else self.per_class.get(cls)


def default_caps(max_concurrent_firewalls: int) -> Caps:
    return Caps(
        overall=OVERALL_CAP,
        per_class={JobClass.TRANSFER: TRANSFER_CAP, JobClass.REBOOT: max_concurrent_firewalls},
    )


def cap_reason(kind: str, running_kinds: Iterable[str], caps: Caps) -> str | None:
    """Why a ``kind`` job can't start now given the running jobs, or None if it
    fits. Overall is enforced by the runner's slot count, not here."""
    counts = Counter(job_class(k) for k in running_kinds)
    cls = job_class(kind)
    limit = caps.limit(cls)
    if limit is not None and counts[cls] >= limit:
        noun = {JobClass.TRANSFER: "package transfers", JobClass.REBOOT: "installs"}.get(
            cls, f"{cls.value} jobs"
        )
        return f"queued: {noun} are at their limit ({counts[cls]} of {limit} running)"
    return None
