"""The install preflight: what refuses an install, and what is only said."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

from convoy.checks import InstallFacts, PeerState, assess_install

NOW = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)
FINE = InstallFacts(
    host="fw-01", requested="jhf.tgz", package="jhf.tgz", ready=["jhf.tgz"], checked_at=NOW
)
MEMBER = replace(FINE, is_cluster_member=True, cluster="edge", cluster_role="STANDBY")


def test_nothing_to_say_about_a_healthy_standalone_firewall() -> None:
    found = assess_install(FINE, NOW)
    assert (found.ok, found.blockers, found.warnings) == (True, [], [])


def test_never_checked_blocks() -> None:
    found = assess_install(replace(FINE, checked_at=None, package=None, ready=[]), NOW)
    assert found.blockers == ["fw-01 has never been checked: refresh it first"]


def test_package_that_is_not_there_blocks_and_names_what_is() -> None:
    found = assess_install(replace(FINE, package=None, ready=["other.tgz"]), NOW)
    assert not found.ok
    assert "other.tgz" in found.blockers[0]


def test_credentials_and_conflicts_block() -> None:
    found = assess_install(replace(FINE, credential_problem="no login", conflict="busy"), NOW)
    assert found.blockers == ["no login", "busy"]


def test_peer_that_cannot_take_over_blocks() -> None:
    for role in ("DOWN", "LOST", "INIT", "down"):
        found = assess_install(replace(MEMBER, peers=[PeerState("fw-02", role)]), NOW)
        assert not found.ok, role
        assert "fw-02" in found.blockers[0]


def test_upgraded_peer_in_ready_only_warns() -> None:
    found = assess_install(replace(MEMBER, peers=[PeerState("fw-02", "READY")]), NOW)
    assert found.ok
    assert found.warnings == ["cluster peer fw-02 is READY"]


def test_healthy_peer_says_nothing_and_unknown_one_warns() -> None:
    assert assess_install(replace(MEMBER, peers=[PeerState("b", "ACTIVE(!)")]), NOW).warnings == []
    assert assess_install(replace(MEMBER, peers=[PeerState("b")]), NOW).warnings
    assert assess_install(replace(MEMBER, peers=[]), NOW).warnings
    assert assess_install(replace(MEMBER, cluster=None), NOW).warnings


def test_other_warnings() -> None:
    facts = replace(
        MEMBER,
        cluster_role="ACTIVE",
        peers=[PeerState("fw-02", "STANDBY", ping_ok=False)],
        ping_ok=False,
        is_mgmt=True,
        checked_at=NOW - timedelta(hours=30),
    )
    found = assess_install(facts, NOW)
    assert found.ok
    said = " ".join(found.warnings)
    for part in ("30 hours ago", "failover", "Management API", "peer fw-02 did not answer"):
        assert part in said
