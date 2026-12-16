"""CPUSE Deployment Agent (DA) packages: recognising them, unpacking them, and
the sk92449 offline-install commands.

Check Point ships the Gaia Deployment Agent as a ``.tgz`` wrapping one CPda
RPM, named for its build — ``DeploymentAgent_000002885_1.tgz`` is build 2885.
sk92449 names the RPM ``CPda-00-00.i386.rpm``; current packages carry
``CPda-00-00.x86_64.rpm`` instead (seen on a real build-2885 package), so any
single ``CPda-*.rpm`` is accepted. sk92449's offline install, which
services/da_upgrade.py follows:

1. unpack the tgz until you have the CPda RPM (done here, locally);
2. transfer the RPM to the Gaia machine;
3. ``rpm -Uhv --force <the CPda RPM>`` in expert mode;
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

# The agent RPM inside a DA package: CPda-00-00.i386.rpm (sk92449's example),
# CPda-00-00.x86_64.rpm (current packages). Also what makes the name safe to
# write locally and put on a remote command line.
_DA_RPM_RE = re.compile(r"CPda-[A-Za-z0-9._-]+\.rpm")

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

    @property
    def name(self) -> str:
        return self.path.name


def extract_da_rpm(tgz: Path, dest_dir: Path) -> ExtractedRpm:
    """sk92449 step 1: pull the CPda RPM out of the package into ``dest_dir``.
    Exactly one regular-file member whose basename matches ``CPda-*.rpm`` is
    required, wherever it sits in the archive. Only that basename is used —
    already checked against a safe character set — so no directory in the
    archive chooses a path on this side."""
    try:
        with tarfile.open(tgz, "r:gz") as tf:
            members = tf.getmembers()
            matches = [
                m
                for m in members
                if m.isfile() and _DA_RPM_RE.fullmatch(PurePosixPath(m.name).name)
            ]
            if len(matches) != 1:
                rpms = [PurePosixPath(m.name).name for m in members if m.name.endswith(".rpm")]
                raise PackageError(
                    f"expected exactly one CPda-*.rpm inside {tgz.name}, found "
                    f"{len(matches)} (RPMs present: {', '.join(rpms) or 'none'}) — is this "
                    "really a Deployment Agent package?"
                )
            rpm_name = PurePosixPath(matches[0].name).name
            source = tf.extractfile(matches[0])
            if source is None:
                raise PackageError(f"could not read {rpm_name} from {tgz.name}")
            out_path = dest_dir / rpm_name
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
        raise PackageError(f"{out_path.name} inside {tgz.name} is empty")
    return ExtractedRpm(path=out_path, size=size, sha1=digest.hexdigest())


def post_install_command(log_path: str) -> str:
    """sk92449 steps 4-6 as one detached bash invocation, writing each step
    and its exit status to ``log_path`` and a done marker at the end.

    Detached (``setsid nohup … &``) because step 4 kills every clish process,
    and on a clish-login account the expert shell running our commands is a
    child of one: run inline, the job's own session would die mid-sequence.
    The leading sleep lets the launching command return before that happens.

    The whole thing sits in a subshell, ``( … & )``, so it is a complete
    command that something can follow: the expert session appends
    ``; echo <exit-status marker>`` to every command it runs, and a bare
    trailing ``&`` turned that into ``&;`` — a bash syntax error, so the
    script never started (seen on a real host, v1.6.2). The redirect creates
    the log as soon as the script launches, which is how the job tells.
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
        f"( setsid nohup bash -c {shlex.quote(script)} "
        f"> {shlex.quote(log_path)} 2>&1 < /dev/null & )"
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


# One rpm progress figure: "( 42%)" while running, "[100%]" when done.
_PCT_RE = re.compile(r"[\[(]\s*\d{1,3}%[\])]")
# A line's label, then nothing but hash marks, progress figures and spaces.
_PROGRESS_LINE_RE = re.compile(r"^(?P<label>.*?)(?P<bar>(?:#|\s|[\[(]\s*\d{1,3}%[\])])+)$")


def collapse_rpm_progress(output: str) -> str:
    """Reduce each of ``rpm -h``'s hash-mark progress bars to its final state.

    On a terminal rpm redraws a bar in place, dozens of times per package, so
    a captured line reads "label (  2%)# (  4%)## ... [100%]". Each such line
    becomes "label ####...# [100%]" (or wherever the bar stopped). Lines that
    aren't progress bars, and bars drawn only once, are left as they are."""
    out: list[str] = []
    for line in output.split("\n"):
        parts = [p for p in line.split("\r") if p.strip()]
        if not parts:
            out.append(line.replace("\r", ""))
            continue
        first, last = parts[0], parts[-1]
        redrawn = len(parts) > 1
        match = _PROGRESS_LINE_RE.match(last)
        if match is None or not _PCT_RE.search(match.group("bar")):
            out.append(last if redrawn else line)
            continue
        figures = _PCT_RE.findall(match.group("bar"))
        if len(figures) < 2 and not redrawn:
            out.append(line)  # drawn once: nothing to collapse
            continue
        label = match.group("label").rstrip()
        if not label and redrawn:
            # The label was drawn once, before the first redraw.
            head = _PROGRESS_LINE_RE.match(first)
            label = (head.group("label") if head else first).rstrip()
        bar = match.group("bar")
        before_figure = bar[: bar.rfind(figures[-1])].rstrip()
        hashes = before_figure[len(before_figure.rstrip("#")) :]
        out.append(" ".join(part for part in (label, hashes, figures[-1]) if part))
    return "\n".join(out)


__all__ = [
    "POST_INSTALL_COMMANDS",
    "POST_INSTALL_DONE",
    "ExtractedRpm",
    "PostInstallResult",
    "collapse_rpm_progress",
    "da_build_from_filename",
    "extract_da_rpm",
    "is_da_package",
    "parse_agent_build",
    "parse_post_install_log",
    "post_install_command",
]
