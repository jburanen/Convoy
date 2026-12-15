"""CPUSE Deployment Agent (DA) packages: recognising them and reading builds.

Check Point ships the Gaia Deployment Agent as a ``.tgz`` wrapping a single
RPM, named for its build — ``DeploymentAgent_000002885_1.tgz`` is build 2885.
The offline install (sk92449) is: extract the tgz, then ``rpm -Uhv --force``
the RPM inside, in expert mode. clish's ``installer agent install <path>`` does
the same but is interactive with no ``not-interactive`` flag, so it can't be
driven reliably over ``clish -c``. Not applicable to Spark (Gaia Embedded),
which has no CPUSE at all.

Pure parsing only — sequencing and safety decisions live in
services/da_upgrade.py.
"""

from __future__ import annotations

import re

# DeploymentAgent_<zero-padded build>[_<revision>].tgz
_DA_FILENAME_RE = re.compile(r"DeploymentAgent_(\d+)(?:_\d+)?\.tgz", re.IGNORECASE)

# `show installer status build` prints the build as its only number of any
# length ("Build number: 2885", or "Build 2885" on some versions), possibly
# under a CLINFR config-lock notice that cpuse.py already strips.
_BUILD_NUMBER_RE = re.compile(r"\b(\d{3,})\b")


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


def rpm_paths(find_output: str) -> list[str]:
    """Absolute ``*.rpm`` paths from a ``find`` listing, blank lines and
    anything that isn't an absolute .rpm path dropped."""
    paths: list[str] = []
    for line in find_output.splitlines():
        path = line.strip()
        if path.startswith("/") and path.lower().endswith(".rpm") and path not in paths:
            paths.append(path)
    return paths


__all__ = ["da_build_from_filename", "is_da_package", "parse_agent_build", "rpm_paths"]
