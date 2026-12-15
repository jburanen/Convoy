"""CPUSE Deployment Agent (DA) packages: recognising them, unpacking them, and
the sk92449 offline-install commands.

Check Point ships the Gaia Deployment Agent as a ``.tgz`` wrapping
``CPda-00-00.i386.rpm``, named for its build —
``DeploymentAgent_000002885_1.tgz`` is build 2885. sk92449's offline install,
which services/da_upgrade.py follows:

1. unpack the tgz until you have ``CPda-00-00.i386.rpm`` (done here, locally);
2. transfer the RPM to the Gaia machine;
3. ``rpm -Uhv --force CPda-00-00.i386.rpm`` in expert mode;
4. ``killall -v clish clishd`` (they restart automatically);
5. ``tellpm process:confd`` then ``tellpm process:confd t`` (restart confd);
6. ``$DADIR/bin/dastart`` (start the agent).

clish's ``installer agent install <path>`` is interactive with no
``not-interactive`` flag, so it can't be driven reliably over ``clish -c``. Not
applicable to Spark (Gaia Embedded), which has no CPUSE at all.

Parsing and command construction only — sequencing and safety decisions live
in services/da_upgrade.py.
"""

from __future__ import annotations

import hashlib
import re
import shlex
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .errors import PackageError

DA_RPM_NAME = "CPda-00-00.i386.rpm"

# DeploymentAgent_<zero-padded build>[_<revision>].tgz
_DA_FILENAME_RE = re.compile(r"DeploymentAgent_(\d+)(?:_\d+)?\.tgz", re.IGNORECASE)

# `show installer status build` prints the build as its only number of any
# length ("Build number: 2885", or "Build 2885" on some versions), possibly
# under a CLINFR config-lock notice that cpuse.py already strips.
_BUILD_NUMBER_RE = re.compile(r"\b(\d{3,})\b")

POST_INSTALL_DONE = "CONVOY_DA_POST_INSTALL_DONE"
_STEP_RE = re.compile(r"^\+ (?P<cmd>.+)$")
_EXIT_RE = re.compile(r"^exit (?P<rc>\d+)$")
_CHUNK = 1024 * 1024

# sk92449 steps 4-6, in order. $DADIR comes from the Check Point environment,
# which a non-login shell has not loaded: the script sources it first.
POST_INSTALL_COMMANDS = (
    "killall -v clish clishd",
    "tellpm process:confd",
    "tellpm process:confd t",
    '"$DADIR/bin/dastart"',
)


def da_build_from_filename(filename: str) -> int | None:
    """The DA build a package filename names, or None if it isn't a
    Deployment Agent package. ``DeploymentAgent_000002885_1.tgz`` → 2885."""
    match = _DA_FILENAME_RE.fullmatch(filename.strip())
    if match is None:
        return None
    build = int(match.group(1))
    return build if build > 0 else None


def is_da_package(filename: str) -> bool:
    return da_build_from_filename(filename) is not None


def parse_agent_build(text: str) -> int | None:
    """The build number out of ``show installer status build`` output, or
    None if there isn't exactly one candidate (an ambiguous answer is not one
    to compare a downgrade against)."""
    numbers = {int(n) for n in _BUILD_NUMBER_RE.findall(text or "")}
    return numbers.pop() if len(numbers) == 1 else None


@dataclass(frozen=True)
class ExtractedRpm:
    path: Path
    size: int
    sha1: str


def extract_da_rpm(tgz: Path, dest_dir: Path) -> ExtractedRpm:
    """sk92449 step 1: pull ``CPda-00-00.i386.rpm`` out of the package into
    ``dest_dir``. Exactly one regular-file member with that name is required,
    wherever it sits in the archive; it is written under that fixed name, so
    nothing in the archive chooses a path on this side."""
    try:
        with tarfile.open(tgz, "r:gz") as tf:
            members = tf.getmembers()
            matches = [
                m for m in members if m.isfile() and PurePosixPath(m.name).name == DA_RPM_NAME
            ]
            if len(matches) != 1:
                rpms = [PurePosixPath(m.name).name for m in members if m.name.endswith(".rpm")]
                raise PackageError(
                    f"expected exactly one {DA_RPM_NAME} inside {tgz.name}, found "
                    f"{len(matches)} (RPMs present: {', '.join(rpms) or 'none'}) — is this "
                    "really a Deployment Agent package?"
                )
            source = tf.extractfile(matches[0])
            if source is None:
                raise PackageError(f"could not read {DA_RPM_NAME} from {tgz.name}")
            out_path = dest_dir / DA_RPM_NAME
            digest = hashlib.sha1()
            size = 0
            with source, out_path.open("wb") as out:
                while chunk := source.read(_CHUNK):
                    digest.update(chunk)
                    size += len(chunk)
                    out.write(chunk)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise PackageError(f"could not unpack {tgz.name}: {exc}") from exc
    if size == 0:
        raise PackageError(f"{DA_RPM_NAME} inside {tgz.name} is empty")
    return ExtractedRpm(path=out_path, size=size, sha1=digest.hexdigest())


def post_install_command(log_path: str) -> str:
    """sk92449 steps 4-6 as one detached bash invocation, writing each step
    and its exit status to ``log_path`` and a done marker at the end.

    Detached (``setsid nohup … &``) because step 4 kills every clish process,
    and on a clish-login account the expert shell running our commands is a
    child of one: run inline, the job's own session would die mid-sequence.
    The leading sleep lets the launching command return before that happens.
    """
    lines = [
        "sleep 2",
        ". /etc/profile.d/CP.sh >/dev/null 2>&1",
        'echo "DADIR=$DADIR"',
    ]
    for cmd in POST_INSTALL_COMMANDS:
        lines.append(f"echo {shlex.quote('+ ' + cmd)}")
        lines.append(cmd)
        lines.append('echo "exit $?"')
    lines.append(f"echo {POST_INSTALL_DONE}")
    script = "; ".join(lines)
    return (
        f"setsid nohup bash -c {shlex.quote(script)} > {shlex.quote(log_path)} 2>&1 < /dev/null &"
    )


@dataclass(frozen=True)
class PostInstallResult:
    done: bool
    steps: list[tuple[str, int | None]]  # (command as echoed, exit status)


def parse_post_install_log(text: str) -> PostInstallResult:
    steps: list[tuple[str, int | None]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if step := _STEP_RE.match(line):
            steps.append((step.group("cmd"), None))
        elif (rc := _EXIT_RE.match(line)) and steps and steps[-1][1] is None:
            steps[-1] = (steps[-1][0], int(rc.group("rc")))
    return PostInstallResult(done=POST_INSTALL_DONE in text, steps=steps)


__all__ = [
    "DA_RPM_NAME",
    "POST_INSTALL_COMMANDS",
    "POST_INSTALL_DONE",
    "ExtractedRpm",
    "PostInstallResult",
    "da_build_from_filename",
    "extract_da_rpm",
    "is_da_package",
    "parse_agent_build",
    "parse_post_install_log",
    "post_install_command",
]
