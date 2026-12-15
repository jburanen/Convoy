"""Package store: upload once, distribute to many hosts.

JHF/upgrade packages are GB-scale, so uploads stream to disk while hashing —
never buffered in memory. Files live in a git-ignored directory on the data
volume; metadata (SHA-1/SHA-256/size) lives in the Store so the operator can
compare checksums against Check Point's published values before distributing.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import BinaryIO, Literal

from .config import DEFAULT_PACKAGE_RETENTION_DAYS
from .deployment_agent import is_da_package
from .errors import PackageError
from .hfconfig import extract_package_metadata
from .store import PackageRecord, Store, utcnow

# Package filenames feed remote shell commands and filesystem paths — keep them
# boring. Check Point package names all fit this comfortably.
_SAFE_FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")

_CHUNK = 1024 * 1024  # 1 MiB


class PackageStore:
    """Content on disk + metadata in the Store, kept consistent."""

    def __init__(
        self,
        store: Store,
        directory: str | Path,
        *,
        retention_days: int = DEFAULT_PACKAGE_RETENTION_DAYS,
    ) -> None:
        self._store = store
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        # New uploads expire this many days after upload unless pinned; 0 (or
        # less) disables automatic expiry so everything is kept indefinitely.
        self.retention_days = retention_days

    # -- write ------------------------------------------------------------------

    def add_stream(self, filename: str, stream: BinaryIO) -> PackageRecord:
        """Stream an upload to disk, hashing as it goes. Idempotent: re-uploading
        identical content under the same name returns the existing record; the
        same name with *different* content is refused (delete first — packages
        are immutable once distributed)."""
        name = _check_filename(filename)
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()
        size = 0

        tmp_path = self.directory / f".incoming-{uuid.uuid4().hex}"
        try:
            with tmp_path.open("wb") as out:
                while chunk := stream.read(_CHUNK):
                    sha1.update(chunk)
                    sha256.update(chunk)
                    size += len(chunk)
                    out.write(chunk)

            if size == 0:
                raise PackageError(f"refusing to store empty package {name!r}")

            digest256 = sha256.hexdigest()
            existing = self._store.get_package(name)
            if existing is not None:
                if existing.sha256 == digest256:
                    return existing  # identical re-upload → no-op
                raise PackageError(
                    f"package {name!r} already exists with different content "
                    f"(stored sha256 {existing.sha256[:12]}…, uploaded {digest256[:12]}…). "
                    "Delete it first if you really mean to replace it."
                )

            # Best-effort: compatible major version / Take / category / arch
            # / prerequisite note, for the Packages tab. Cheap even for a
            # GB-scale package (the payload member is skipped by size before
            # ever being decompressed — see hfconfig.py) and tolerant of
            # anything that isn't a readable CPUSE archive (all fields None).
            metadata = extract_package_metadata(tmp_path)
            hf = metadata.hf_config
            rec = PackageRecord(
                filename=name,
                sha1=sha1.hexdigest(),
                sha256=digest256,
                size=size,
                expires_at=self._default_expiry(),
                direct_base_version=hf.direct_base_version if hf else None,
                take_number=hf.take_number if hf else None,
                category=hf.category if hf else None,
                arch=hf.arch if hf else None,
                compatibility_note=metadata.compatibility_note,
            )
            tmp_path.replace(self.directory / name)
            self._store.insert_package(rec)
            return rec
        finally:
            tmp_path.unlink(missing_ok=True)

    def add_file(self, path: str | Path) -> PackageRecord:
        """Convenience for CLI use: ingest an existing local file."""
        p = Path(path)
        if not p.is_file():
            raise PackageError(f"package file not found: {p}")
        with p.open("rb") as fh:
            return self.add_stream(p.name, fh)

    def delete(self, filename: str) -> bool:
        """Remove metadata and content. Returns False if it wasn't there."""
        name = _check_filename(filename)
        existed = self._store.delete_package(name)
        (self.directory / name).unlink(missing_ok=True)
        return existed

    # -- retention --------------------------------------------------------------

    def set_pinned(self, filename: str, pinned: bool) -> PackageRecord:
        """Pin a package to keep it indefinitely, or un-pin it so the retention
        window applies again (recomputed from now). Raises if it doesn't exist."""
        rec = self.get(filename)  # 404s via PackageError if missing
        expires_at = None if pinned else self._default_expiry()
        self._store.set_package_expiry(rec.filename, expires_at)
        return self.get(filename)

    def purge_expired(self, now: datetime | None = None) -> list[str]:
        """Delete packages whose retention deadline has passed. Pinned packages
        (no deadline) are never touched. Returns the filenames purged."""
        moment = now or utcnow()
        purged: list[str] = []
        for rec in self._store.list_expired_packages(moment):
            self.delete(rec.filename)
            purged.append(rec.filename)
        return purged

    def _default_expiry(self) -> datetime | None:
        if self.retention_days <= 0:
            return None
        return utcnow() + timedelta(days=self.retention_days)

    # -- read -------------------------------------------------------------------

    def list(self) -> list[PackageRecord]:
        return self._store.list_packages()

    def get(self, filename: str) -> PackageRecord:
        rec = self._store.get_package(_check_filename(filename))
        if rec is None:
            raise PackageError(f"no such package: {filename!r}")
        return rec

    def path_for(self, filename: str) -> Path:
        """Absolute path of a stored package (for SFTP upload to a host).
        Verifies the content file actually exists — fail closed on drift."""
        rec = self.get(filename)
        path = self.directory / rec.filename
        if not path.is_file():
            raise PackageError(
                f"metadata exists but content file is missing: {path} — "
                "the data volume and DB are out of sync"
            )
        return path

    def verify(self, filename: str) -> PackageRecord:
        """Re-hash the stored file and compare with recorded metadata."""
        rec = self.get(filename)
        path = self.path_for(filename)
        sha256 = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in _chunks(fh):
                sha256.update(chunk)
        if sha256.hexdigest() != rec.sha256:
            raise PackageError(
                f"stored file {path} no longer matches its recorded sha256 — "
                "content was modified or corrupted on the data volume"
            )
        return rec


PackageKind = Literal["spark_image", "deployment_agent", "archive", "unknown"]


def package_kind(filename: str) -> PackageKind:
    """Best-effort package kind from its filename extension — the only signal
    available, no dedicated 'kind' field is stored. ``"archive"`` is CPUSE's
    tar/tgz convention (same extension set as hfconfig._looks_like_archive,
    kept in sync by hand rather than a shared import — hfconfig.py is
    imported *by* this module, so the reverse import would be circular).
    ``"spark_image"`` is a bare ``.img``, Gaia Embedded's
    upgrade_revert_image.sh convention. ``"deployment_agent"`` is a CPUSE
    Deployment Agent tgz (deployment_agent.py) — an archive by extension, but
    installed by its own job rather than imported into CPUSE. Used both by the Spark transfer job
    (to reject a mismatched package before enqueuing) and mirrored in
    app.js as packageKind() for the Firewalls-panel selector filtering."""
    lower = filename.lower()
    if lower.endswith(".img"):
        return "spark_image"
    if is_da_package(filename):
        return "deployment_agent"
    if lower.endswith((".tar", ".tgz", ".tar.gz")):
        return "archive"
    return "unknown"


def _chunks(fh: BinaryIO) -> Iterator[bytes]:
    while chunk := fh.read(_CHUNK):
        yield chunk


def check_filename(filename: str) -> str:
    """Assert a package filename is safe to interpolate into a remote shell
    command or filesystem path, and return it unchanged.

    Public because presence in the store and *safety* of the name are two
    different properties, and some callers need only the second: Spark's
    install job runs against a ``.img`` already staged on the device, which
    may legitimately have aged out of the local store since it was
    transferred (see services/spark_patching.py). Those callers still must
    not skip this check — the filename reaches an expert-mode root shell."""
    if not _SAFE_FILENAME_RE.fullmatch(filename):
        raise PackageError(
            f"unsafe package filename: {filename!r} — letters, digits, dot, "
            "dash and underscore only (no paths)"
        )
    return filename


# Back-compat alias for the in-module call sites below.
_check_filename = check_filename
