from __future__ import annotations

import io
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from convoy.deployment_agent import (
    POST_INSTALL_DONE,
    collapse_rpm_progress,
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


@pytest.mark.parametrize("rpm_name", ["CPda-00-00.x86_64.rpm", "CPda-00-00.i386.rpm"])
def test_extract_da_rpm_keeps_the_rpms_own_name(tmp_path: Path, rpm_name: str) -> None:
    tgz = _tgz(tmp_path / "da.tgz", {f"x/y/{rpm_name}": b"rpm-bytes", "readme": b"r"})
    out = tmp_path / "out"
    out.mkdir()
    rpm = extract_da_rpm(tgz, out)
    assert rpm.path == out / rpm_name
    assert rpm.name == rpm_name
    assert rpm.path.read_bytes() == b"rpm-bytes"
    assert rpm.size == 9
    assert [p.name for p in out.iterdir()] == [rpm_name]


def test_extract_da_rpm_ignores_archive_paths(tmp_path: Path) -> None:
    # A traversal-shaped member name still lands in dest_dir, never outside.
    tgz = _tgz(tmp_path / "da.tgz", {"../../CPda-00-00.x86_64.rpm": b"rpm"})
    out = tmp_path / "out"
    out.mkdir()
    assert extract_da_rpm(tgz, out).path.parent == out


def test_extract_da_rpm_refuses_an_unsafe_rpm_name(tmp_path: Path) -> None:
    # The name reaches a remote root shell: anything outside the safe set is
    # simply not a CPda RPM.
    tgz = _tgz(tmp_path / "da.tgz", {"CPda-00 00;reboot.rpm": b"rpm"})
    with pytest.raises(PackageError, match="expected exactly one CPda-"):
        extract_da_rpm(tgz, tmp_path)


def test_extract_da_rpm_refuses_a_non_archive(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tgz"
    bad.write_bytes(b"not a tarball")
    with pytest.raises(PackageError, match="could not unpack"):
        extract_da_rpm(bad, tmp_path)


def test_post_install_command_runs_the_sk_steps_detached() -> None:
    cmd = post_install_command("/var/log/upload/convoy-da-abc.log")
    assert cmd.startswith("( setsid nohup bash -c ")
    assert cmd.endswith("> /var/log/upload/convoy-da-abc.log 2>&1 < /dev/null & )")
    steps = [
        "killall -v clish clishd",
        "tellpm process:confd;",
        "tellpm process:confd t",
        "$DADIR/bin/dastart",
        POST_INSTALL_DONE,
    ]
    positions = [cmd.index(s) for s in steps]
    assert positions == sorted(positions)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash to syntax-check")
def test_post_install_command_parses_with_the_exit_status_marker_appended() -> None:
    """The expert session runs `<command>; echo <marker>:$?`. A trailing bare
    `&` made that `&;`, a syntax error on a real host — check the real shape."""
    cmd = post_install_command("/var/log/upload/convoy-da-abc.log")
    result = subprocess.run(
        ["bash", "-n", "-c", f"{cmd}; echo __CHKP_ORCH_RC__:$?"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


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


# rpm -Uhv as captured from a real Gaia host: every bar redrawn in place.
_RPM_REAL = (
    "Preparing...                                                            (100%)#"
    "                                 (100%)##                                (100%)"
    "################################# (100%)################################# [100%]\n"
    "cpwd_admin: \n"
    "Updating / installing...\n"
    "   1:CPda-00-00                                                         (  2%)#"
    "                                 (  4%)##                                ( 99%)"
    "################################# [100%]"
)


def test_collapse_rpm_progress_keeps_each_bars_final_state() -> None:
    assert collapse_rpm_progress(_RPM_REAL) == (
        "Preparing... ################################# [100%]\n"
        "cpwd_admin: \n"
        "Updating / installing...\n"
        "   1:CPda-00-00 ################################# [100%]"
    )


def test_collapse_rpm_progress_handles_carriage_return_redraws() -> None:
    assert collapse_rpm_progress("Preparing...\r##### ( 50%)\r########## [100%]") == (
        "Preparing... ########## [100%]"
    )


@pytest.mark.parametrize(
    "text",
    [
        "Preparing...    ########################################### [100%]",  # drawn once
        "error: unpacking of archive failed (50%) on file",
        "",
    ],
)
def test_collapse_rpm_progress_leaves_other_lines_alone(text: str) -> None:
    assert collapse_rpm_progress(text) == text
