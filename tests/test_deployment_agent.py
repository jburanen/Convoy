from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from convoy.deployment_agent import (
    POST_INSTALL_DONE,
    da_build_from_filename,
    extract_da_rpm,
    is_da_package,
    parse_agent_build,
    parse_post_install_log,
    post_install_command,
)
from convoy.errors import PackageError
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


def _tgz(path: Path, members: dict[str, bytes]) -> Path:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


def test_extract_da_rpm_writes_the_rpm_under_its_fixed_name(tmp_path: Path) -> None:
    tgz = _tgz(tmp_path / "da.tgz", {"x/y/CPda-00-00.i386.rpm": b"rpm-bytes", "readme": b"r"})
    out = tmp_path / "out"
    out.mkdir()
    rpm = extract_da_rpm(tgz, out)
    assert rpm.path == out / "CPda-00-00.i386.rpm"
    assert rpm.path.read_bytes() == b"rpm-bytes"
    assert rpm.size == 9
    assert [p.name for p in out.iterdir()] == ["CPda-00-00.i386.rpm"]


def test_extract_da_rpm_ignores_archive_paths(tmp_path: Path) -> None:
    # A traversal-shaped member name still lands in dest_dir, never outside.
    tgz = _tgz(tmp_path / "da.tgz", {"../../CPda-00-00.i386.rpm": b"rpm"})
    out = tmp_path / "out"
    out.mkdir()
    assert extract_da_rpm(tgz, out).path.parent == out


def test_extract_da_rpm_refuses_a_non_archive(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tgz"
    bad.write_bytes(b"not a tarball")
    with pytest.raises(PackageError, match="could not unpack"):
        extract_da_rpm(bad, tmp_path)


def test_post_install_command_runs_the_sk_steps_detached() -> None:
    cmd = post_install_command("/var/log/upload/convoy-da-abc.log")
    assert cmd.startswith("setsid nohup bash -c ")
    assert cmd.endswith("> /var/log/upload/convoy-da-abc.log 2>&1 < /dev/null &")
    steps = [
        "killall -v clish clishd",
        "tellpm process:confd;",
        "tellpm process:confd t",
        "$DADIR/bin/dastart",
        POST_INSTALL_DONE,
    ]
    positions = [cmd.index(s) for s in steps]
    assert positions == sorted(positions)


def test_parse_post_install_log() -> None:
    text = (
        "DADIR=/opt/CPda\n+ killall -v clish clishd\nKilled clish(1)\nexit 0\n"
        "+ tellpm process:confd\nexit 0\n+ tellpm process:confd t\nexit 1\n"
        f'+ "$DADIR/bin/dastart"\nexit 0\n{POST_INSTALL_DONE}\n'
    )
    result = parse_post_install_log(text)
    assert result.done
    assert result.steps == [
        ("killall -v clish clishd", 0),
        ("tellpm process:confd", 0),
        ("tellpm process:confd t", 1),
        ('"$DADIR/bin/dastart"', 0),
    ]
    assert not parse_post_install_log("+ killall -v clish clishd\n").done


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
