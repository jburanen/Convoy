"""Pre/post health checks that gate every deployment step.

The orchestrator calls these to decide whether a step may proceed (pre) and whether
a batch succeeded (post). Checks **fail closed**: an inconclusive result is a failure.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum

from .transport.ssh import CommandRunner


class CheckStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: CheckStatus
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status is CheckStatus.PASS


class HealthChecks:
    """Health probes for a single Gaia host, run over a ``CommandRunner``."""

    def __init__(self, runner: CommandRunner) -> None:
        self._runner = runner

    def cluster_state(self) -> CheckResult:
        """Confirm ClusterXL/HA state (`cphaprob state`) before/after patching a member."""
        # TODO: parse `cphaprob state`; require a healthy, expected role.
        raise NotImplementedError("cluster_state check not yet implemented")

    def free_disk(self, min_gb: int = 5) -> CheckResult:
        # TODO: parse `df -h` for the relevant partitions.
        raise NotImplementedError("free_disk check not yet implemented")

    def version(self) -> CheckResult:
        # TODO: capture current version/take for pre/post comparison.
        raise NotImplementedError("version check not yet implemented")

    def run_all(self) -> list[CheckResult]:
        """Run the standard pre-check battery. Order chosen cheapest-first."""
        # Wired once the individual checks are implemented.
        raise NotImplementedError("run_all not yet implemented")


# -- install preflight (the automation API's dry run) ------------------------------

# Detected state older than this is pointed out: someone may have changed the
# host outside Convoy since.
STALE_STATE = timedelta(hours=24)
# ClusterXL states of a member that can't take over. READY isn't one of them: a
# member that was upgraded first waits in it for the others.
_PEER_DOWN = ("DOWN", "LOST", "INIT")


@dataclass(frozen=True)
class PeerState:
    """What is known about another member of the host's cluster."""

    name: str
    cluster_role: str | None = None
    ping_ok: bool | None = None


@dataclass(frozen=True)
class InstallFacts:
    """What is known about an install, without contacting the host. Or about an
    uninstall, which can take the host down in the same way."""

    host: str
    requested: str  # as the caller named the package
    package: str | None  # the one it resolves to among ``ready``
    ready: Sequence[str] = ()  # ready to install; for an uninstall, what is installed
    uninstall: bool = False
    unsupported: str | None = None  # why this host can't do it at all
    checked_at: datetime | None = None  # when the host's state was last detected
    ping_ok: bool | None = None
    is_mgmt: bool = False
    is_cluster_member: bool = False
    cluster: str | None = None
    cluster_role: str | None = None
    peers: Sequence[PeerState] = ()
    credential_problem: str | None = None
    conflict: str | None = None  # the job that holds something this one needs


@dataclass(frozen=True)
class InstallAssessment:
    blockers: list[str] = field(default_factory=list)  # any one refuses the install
    warnings: list[str] = field(default_factory=list)  # for whoever decides to go on

    @property
    def ok(self) -> bool:
        return not self.blockers


def assess_install(facts: InstallFacts, now: datetime) -> InstallAssessment:
    """May this install be started by another system, and what should whoever
    decides know? Unlike an operator in the UI, a script can't see the table it
    acts on, so what the UI shows by its picker and badges is said here."""
    blockers: list[str] = []
    warnings: list[str] = []
    verb = "uninstalling" if facts.uninstall else "installing"
    if facts.unsupported:
        return InstallAssessment([facts.unsupported], [])
    if facts.credential_problem:
        blockers.append(facts.credential_problem)
    if facts.checked_at is None:
        blockers.append(f"{facts.host} has never been checked: refresh it first")
    elif facts.package is None:
        ready = ", ".join(facts.ready) or "nothing"
        blockers.append(
            f"{facts.requested!r} is not installed on {facts.host} (installed: {ready})"
            if facts.uninstall
            else f"{facts.requested!r} is not ready to install on {facts.host}: import it first "
            f"(ready now: {ready})"
        )
    if facts.conflict:
        blockers.append(facts.conflict)

    if facts.uninstall:
        warnings.append(f"uninstalling takes {facts.host} back to an earlier version")
    if facts.checked_at is not None and now - facts.checked_at > STALE_STATE:
        hours = int((now - facts.checked_at).total_seconds() // 3600)
        warnings.append(f"{facts.host} was last checked {hours} hours ago")
    if facts.ping_ok is False:
        warnings.append(f"{facts.host} did not answer ping when it was last checked")
    if facts.is_mgmt:
        warnings.append("a management server may restart: its Management API stops meanwhile")
    if (facts.cluster_role or "").upper().startswith("ACTIVE"):
        warnings.append(
            f"{facts.host} is the active member of its cluster: {verb} causes a failover"
        )
    if facts.is_cluster_member and not facts.cluster:
        warnings.append(
            f"the cluster of {facts.host} is not known, so its peers could not be looked at"
        )
    elif facts.cluster and not facts.peers:
        warnings.append(f"Convoy knows no other member of cluster {facts.cluster}")
    for peer in facts.peers:
        role = (peer.cluster_role or "").upper()
        if not role:
            warnings.append(f"the state of cluster peer {peer.name} is not known")
        elif role.startswith(_PEER_DOWN):
            blockers.append(
                f"cluster peer {peer.name} is {peer.cluster_role}: {verb} on {facts.host} "
                "could take the whole cluster down (if it has recovered, refresh it)"
            )
        elif not role.startswith(("ACTIVE", "STANDBY", "BACKUP")):
            warnings.append(f"cluster peer {peer.name} is {peer.cluster_role}")
        if peer.ping_ok is False:
            warnings.append(f"cluster peer {peer.name} did not answer ping when last checked")
    return InstallAssessment(blockers, warnings)
