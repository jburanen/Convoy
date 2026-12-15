from __future__ import annotations

import pytest

from convoy.deployment_agent import (
    da_build_from_filename,
    is_da_package,
    parse_agent_build,
    rpm_paths,
)
from convoy.packages import package_kind
from convoy.store import PackageRecord


@pytest.mark.parametrize(
    ("filename", "build"),
    [
        ("DeploymentAgent_000002885_1.tgz", 2885),
        ("DeploymentAgent_000002417_1.tgz", 2417),
        ("DeploymentAgent_000002885.tgz", 2885),
        ("deploymentagent_000002885_2.TGZ", 2885),
        ("DeploymentAgent_000000000_1.tgz", None),
        ("DeploymentAgent_000002885_1.tar", None),
        ("DeploymentAgent_latest.tgz", None),
        ("Check_Point_R82_10_JUMBO_HF_MAIN_Bundle_T40_FULL.tgz", None),
        ("x_DeploymentAgent_000002885_1.tgz", None),
    ],
)
def test_da_build_from_filename(filename: str, build: int | None) -> None:
    assert da_build_from_filename(filename) == build
    assert is_da_package(filename) is (build is not None)


@pytest.mark.parametrize(
    ("output", "build"),
    [
        ("Build number: 2885", 2885),
        ("Build 1234", 1234),
        ("\nThis machine is running Deployment Agent build 2417\n", 2417),
        ("", None),
        ("CPUSE is not responding", None),
        # Two different numbers: ambiguous, so no answer rather than a guess.
        ("Build number: 2417 (pending 2885)", None),
    ],
)
def test_parse_agent_build(output: str, build: int | None) -> None:
    assert parse_agent_build(output) == build


def test_rpm_paths_keeps_only_absolute_rpms() -> None:
    listing = (
        "\n/tmp/x/CPda-00-00.i386.rpm\nrelative.rpm\n"
        "/tmp/x/readme.txt\n/tmp/x/CPda-00-00.i386.rpm\n"
    )
    assert rpm_paths(listing) == ["/tmp/x/CPda-00-00.i386.rpm"]


def test_package_kind_recognises_deployment_agent() -> None:
    assert package_kind("DeploymentAgent_000002885_1.tgz") == "deployment_agent"
    assert package_kind("Check_Point_R82_JHF_T40.tgz") == "archive"


def test_package_record_exposes_da_build_in_api_json() -> None:
    def record(name: str) -> PackageRecord:
        return PackageRecord(filename=name, sha1="a", sha256="b", size=1)

    assert record("DeploymentAgent_000002885_1.tgz").model_dump()["da_build"] == 2885
    assert record("jhf.tgz").model_dump()["da_build"] is None
    # Round-trips: the derived field in a dump doesn't break re-validation.
    dumped = record("DeploymentAgent_000002885_1.tgz").model_dump()
    assert PackageRecord.model_validate(dumped).da_build == 2885
