"""SQLite persistence on the git-ignored data volume.

Holds background-job state, credential *ciphertext*, and (later) package metadata.
Secrets are stored only as ciphertext — encryption lives in ``credentials.py`` and
the master key never touches this module or the disk. Implemented on stdlib
``sqlite3`` (connection-per-call + WAL) to keep dependencies minimal; the schema is
small enough that an ORM would be more code than the SQL.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, computed_field

from .concurrency import Caps, Lock, cap_reason, find_conflict, host_lock
from .deployment_agent import da_build_from_filename
from .errors import RepeatedRequestError, RequestIdError, StoreError


def utcnow() -> datetime:
    return datetime.now(tz=UTC)


def new_id() -> str:
    return uuid.uuid4().hex


class JobStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    # The operation itself succeeded, but a selected post-flight check doesn't
    # match its pre-flight output; ``error`` holds the note asking the operator
    # to review. Shown as "succeeded (!)".
    SUCCEEDED_WARN = "succeeded_warn"
    FAILED = "failed"
    CANCELLED = "cancelled"
    # Was RUNNING when the process died (container restart mid-install).
    # Never resumed automatically — the operator re-checks host state first.
    INTERRUPTED = "interrupted"
    # A poll loop gave up waiting for a slow, asynchronous CPUSE/CDT-side
    # confirmation (e.g. `show installer packages imported`) without ever
    # seeing a failure — the underlying operation may still be running or may
    # since have finished server-side. Unlike FAILED, this is not a terminal
    # verdict: the Jobs tab offers a manual recheck (see
    # PatchingService.recheck_import) that can still resolve it to SUCCEEDED.
    TIMED_OUT = "timed_out"

    @property
    def is_terminal(self) -> bool:
        return self not in (JobStatus.PENDING, JobStatus.RUNNING)


class JobRecord(BaseModel):
    """One long-running operation (e.g. ``cpuse.import`` on one mgmt server)."""

    id: str = Field(default_factory=new_id)
    kind: str
    target: str | None = None  # inventory Host.name this job acts on
    environment: str = "default"  # which management environment it ran against
    # Who triggered it — the logged-in username, or None when auth is off (no
    # identity to record) or for jobs submitted outside a request (recovery).
    username: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    status: JobStatus = JobStatus.PENDING
    created_at: datetime = Field(default_factory=utcnow)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error: str | None = None
    cancel_requested: bool = False
    # A copy of CPUSE's own install log file *content* (install jobs only),
    # fetched from the path `show installer package <id>` reports once
    # available — shown on the Jobs tab as a collapsed section under the job
    # row. Archived to a flat file (see archive.py) along with the job's
    # progress log once the job ages out of the DB.
    install_log: str | None = None
    # The path that content was fetched from, on the target server — display
    # only (e.g. "Installation log (12.3 KB): /var/log/CPUpgrade.log"), since
    # the file itself may since have been rotated/deleted by CPUSE.
    install_log_path: str | None = None
    # Short, human-readable "what's happening right now" text (e.g. "waiting
    # for reboot", "pinging") — shown live in the Jobs tab's Output column
    # while the job is pending/running (see app.js renderJobRow). Distinct
    # from the append-only event log: this is a single overwritten field for
    # a headline status, not history. None for job kinds that never call
    # JobContext.set_status(); the UI falls back to blank while running.
    status_text: str | None = None
    # Resources this job holds from submit to finish (see concurrency.py).
    # Empty for jobs recorded before v32 and for the immediate pkgs./cred./
    # prov. records, which never wait in the queue.
    locks: list[Lock] = Field(default_factory=list)

    def effective_locks(self) -> list[Lock]:
        """``locks``, or for a row older than them, the host lock its target
        implies — so a job queued before an upgrade still blocks its host."""
        if self.locks:
            return self.locks
        return [host_lock(self.environment, self.target)] if self.target else []


@dataclass(frozen=True)
class RequestKey:
    """A client's id for one request that starts a job (the automation API).
    Sent again, it stands for the job that is already there."""

    client: str  # the API token's name: two clients may pick the same id
    request_id: str
    fingerprint: str  # what was asked, so an id can't be reused for another thing


class JobEvent(BaseModel):
    """One progress line of a job; streamed to the UI, kept for audit."""

    seq: int
    job_id: str
    ts: datetime
    level: str
    message: str


class PackageRecord(BaseModel):
    """Metadata for one uploaded package file (content lives on the data volume)."""

    id: str = Field(default_factory=new_id)
    filename: str
    sha1: str  # Check Point publishes SHA-1 (and SHA-256) per package — the UI
    sha256: str  # shows both so the operator can compare before distributing
    size: int
    created_at: datetime = Field(default_factory=utcnow)
    # When this package is auto-deleted. ``None`` means "keep indefinitely"
    # (pinned by the operator, or expiry disabled). Set at upload time from the
    # configured retention window.
    expires_at: datetime | None = None
    # Compatibility metadata extracted from the package file itself at upload
    # time (hfconfig.extract_package_metadata) — None for anything that
    # wasn't a readable CPUSE archive, or predates this field (no backfill).
    direct_base_version: str | None = None  # e.g. "R82.10"
    take_number: int | None = None
    category: str | None = None  # e.g. "JUMBO", "HOTFIX"
    arch: str | None = None  # e.g. "x86_64"
    compatibility_note: str | None = None  # free-text prereq/compat statement

    @property
    def pinned(self) -> bool:
        """Kept indefinitely — no retention deadline set."""
        return self.expires_at is None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def da_build(self) -> int | None:
        """CPUSE Deployment Agent build named by the filename
        (``DeploymentAgent_000002885_1.tgz`` → 2885), None for any other
        package. Derived, not stored: the filename is the only source."""
        return da_build_from_filename(self.filename)


class EnvironmentRow(BaseModel):
    """A management environment (name only; its servers live in env_hosts)."""

    name: str
    created_at: datetime = Field(default_factory=utcnow)
    # When False, credentials are NOT persisted for this environment: each job
    # (and live-state query) supplies them at request time and they live only in
    # memory until the operation finishes. New environments default to False.
    credential_storage_enabled: bool = False
    # Whether this environment is a Multi-Domain (MDS) estate rather than a plain
    # SMS one. An environment is always exactly one or the other — this decides
    # which command variants (discovery, and future MDS-vs-SMS-specific tasks)
    # apply across every server in it.
    is_mds: bool = False
    # Whether this environment is reachable ONLY via the Check Point
    # Management API — no SSH/SCP to the management server at all (e.g. a
    # cloud-hosted or third-party-managed SMS/MDS the operator only has an
    # API key for). Orthogonal to is_mds: an API-only estate can still be
    # Multi-Domain. See services/common.py's HostConnector.api_only.
    api_only: bool = False
    # UI default for the Management tab's per-install "skip verify" checkbox.
    # Some environments chronically fail `installer verify` for reasons
    # unrelated to whether the install itself would succeed (operator-
    # reported, 2026-07-22) — this just pre-checks the box, it never skips
    # verify on its own.
    skip_verify_by_default: bool = False
    # UI default for the install dialog's pre-/post-flight checks
    # (flightcheck.FlightCheck values), saved from that dialog. Like
    # skip_verify_by_default it only pre-checks boxes.
    flight_checks_default: list[str] = Field(default_factory=list)


class EnvHostRow(BaseModel):
    """One management server belonging to an environment. Firewalls are not
    stored here — CDT discovers them at deploy time."""

    id: str = Field(default_factory=new_id)
    environment: str
    name: str
    address: str
    role: str  # inventory Role value (management / mds)
    ssh_port: int = 22
    ssh_user: str = "admin"
    notes: str | None = None
    # Assigned credential set (credential_sets.id), or None when unassigned.
    credential_set_id: str | None = None
    # Smart-1 Cloud tenant UUID; None for on-prem servers. See migration v29.
    mgmt_api_context: str | None = None


class FirewallRow(BaseModel):
    """One firewall belonging to an environment, patched directly via
    CPUSE (distinct from env_hosts, which holds management-plane servers)."""

    id: str = Field(default_factory=new_id)
    environment: str
    name: str
    address: str
    role: str  # inventory Role value (firewall / cluster_member / spark_firewall)
    ssh_port: int = 22
    ssh_user: str = "admin"
    notes: str | None = None
    # Assigned credential set (credential_sets.id), or None when unassigned.
    credential_set_id: str | None = None
    # Real SmartConsole cluster object name, set at discovery time (via the
    # Management API) or by the Firewalls panel's "re-check cluster
    # membership" button — see clusterxl.py/services/discovery.py. None if
    # not a cluster member, or never checked.
    cluster_name: str | None = None
    # MDS Domain/CMA this firewall lives in, set at discovery-import time (the
    # operator-picked Domain that scan ran against — see
    # services/discovery.py's discover_firewalls) or edited by hand from the
    # Firewalls panel's edit modal. None on SMS environments, and on MDS
    # firewalls added before this shipped or added manually without setting it.
    # Management API calls scoped to one Domain (e.g. cluster-name re-check)
    # need this to log in correctly on a Multi-Domain server.
    mds_domain: str | None = None
    # Operator-entered free-text labels (e.g. "prod", "east-region") — plain
    # UI metadata, no CPUSE/CDT meaning. Ordinary operator-edited field like
    # notes (not discovery-set like cluster_name/mds_domain above), so it
    # rides through upsert_firewall's normal INSERT/UPDATE and is never
    # kind-gated. See store schema v26.
    tags: list[str] = Field(default_factory=list)


class ServerStateRow(BaseModel):
    """Last-known detected CPUSE state for one management server, cached so the
    UI can always show something instead of nothing until refreshed."""

    environment: str
    host: str
    version: str | None = None
    jhf: str | None = None
    agent_build: str | None = None
    checked_at: datetime
    # Identifiers of packages that are imported but not yet installed — the
    # Management tab's Install picker options.
    installable: list[str] = Field(default_factory=list)
    # Identifiers of packages currently installed on the host — the
    # Management tab's Uninstall picker options (see store schema v21).
    installed: list[str] = Field(default_factory=list)
    # Live ClusterXL role (e.g. "ACTIVE(!)", "STANDBY"), refreshed on every
    # check — see clusterxl.py. None if the host isn't a cluster member, or
    # hasn't been refreshed since this shipped. The cluster's *name* isn't
    # here: it doesn't change refresh-to-refresh, so it lives on FirewallRow
    # instead (set at discovery time or via "re-check cluster membership").
    cluster_role: str | None = None
    # Whether the host answered ICMP echo from Convoy at that refresh (see
    # netcheck.py): False = no reply, None = not tested (or this system can't
    # send ICMP). Refreshed with everything else; carried over by writers
    # that only touch the package lists.
    ping_ok: bool | None = None


class CredentialSetRow(BaseModel):
    """A named "login set" — ciphertext only; the store never sees plaintext.
    Each secret column is Fernet ciphertext (or None when that secret is unset).
    One of ssh_password_ct / ssh_private_key_ct is expected in practice."""

    id: str = Field(default_factory=new_id)
    environment: str = "default"  # credential namespaces are per-environment
    name: str  # operator-chosen label, unique within the environment
    ssh_username: str | None = None
    ssh_password_ct: bytes | None = None
    ssh_private_key_ct: bytes | None = None
    expert_password_ct: bytes | None = None
    api_key_ct: bytes | None = None
    is_default: bool = False  # the environment's default set (auto-assigned to new servers)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class SessionRow(BaseModel):
    """One authenticated web session. ``token_hash`` is the SHA-256 of the opaque
    cookie token — the raw token is never persisted."""

    token_hash: str
    username: str
    display_name: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    last_seen_at: datetime = Field(default_factory=utcnow)


class ApiTokenRow(BaseModel):
    """A bearer token for ``/api/v1`` (web/api_tokens.py). Like a session, only
    the SHA-256 of the token is stored."""

    id: str = Field(default_factory=new_id)
    name: str  # operator-chosen label, unique; jobs it starts run as "api:<name>"
    token_hash: str
    scope: str  # web.api_tokens.TokenScope value
    created_by: str
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime | None = None  # None: until revoked
    last_used_at: datetime | None = None


# Append-only: each entry is one schema version, applied in order. Never edit an
# entry that has shipped — add a new one.
_MIGRATIONS: tuple[str, ...] = (
    """
    CREATE TABLE meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );

    CREATE TABLE credentials (
        id         TEXT PRIMARY KEY,
        host       TEXT NOT NULL,
        kind       TEXT NOT NULL,
        username   TEXT,
        ciphertext BLOB NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (host, kind)
    );

    CREATE TABLE jobs (
        id               TEXT PRIMARY KEY,
        kind             TEXT NOT NULL,
        target           TEXT,
        params           TEXT NOT NULL DEFAULT '{}',
        status           TEXT NOT NULL,
        created_at       TEXT NOT NULL,
        started_at       TEXT,
        finished_at      TEXT,
        error            TEXT,
        cancel_requested INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX idx_jobs_status_created ON jobs (status, created_at);

    CREATE TABLE job_events (
        seq     INTEGER PRIMARY KEY AUTOINCREMENT,
        job_id  TEXT NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
        ts      TEXT NOT NULL,
        level   TEXT NOT NULL,
        message TEXT NOT NULL
    );
    CREATE INDEX idx_job_events_job ON job_events (job_id, seq);
    """,
    # v2: package metadata (Phase 2 — package store).
    """
    CREATE TABLE packages (
        id         TEXT PRIMARY KEY,
        filename   TEXT NOT NULL UNIQUE,
        sha1       TEXT NOT NULL,
        sha256     TEXT NOT NULL,
        size       INTEGER NOT NULL,
        created_at TEXT NOT NULL
    );
    """,
    # v3: independent management environments. Credentials get an environment
    # namespace (unique key rebuilt — SQLite can't alter constraints in place);
    # jobs record which environment they ran against. Existing rows land in
    # 'default'. Packages stay shared by design.
    """
    ALTER TABLE jobs ADD COLUMN environment TEXT NOT NULL DEFAULT 'default';

    CREATE TABLE credentials_v3 (
        id          TEXT PRIMARY KEY,
        environment TEXT NOT NULL DEFAULT 'default',
        host        TEXT NOT NULL,
        kind        TEXT NOT NULL,
        username    TEXT,
        ciphertext  BLOB NOT NULL,
        created_at  TEXT NOT NULL,
        updated_at  TEXT NOT NULL,
        UNIQUE (environment, host, kind)
    );
    INSERT INTO credentials_v3
        (id, environment, host, kind, username, ciphertext, created_at, updated_at)
        SELECT id, 'default', host, kind, username, ciphertext, created_at, updated_at
        FROM credentials;
    DROP TABLE credentials;
    ALTER TABLE credentials_v3 RENAME TO credentials;
    """,
    # v4: environments and their management servers become DB-backed so the web
    # UI can add/edit them. Seeded once from config/inventory files on first run
    # (see services/environments.py); the DB is authoritative thereafter.
    """
    CREATE TABLE environments (
        name       TEXT PRIMARY KEY,
        created_at TEXT NOT NULL
    );

    CREATE TABLE env_hosts (
        id          TEXT PRIMARY KEY,
        environment TEXT NOT NULL REFERENCES environments (name) ON DELETE CASCADE,
        name        TEXT NOT NULL,
        address     TEXT NOT NULL,
        role        TEXT NOT NULL,
        ssh_port    INTEGER NOT NULL DEFAULT 22,
        ssh_user    TEXT NOT NULL DEFAULT 'admin',
        notes       TEXT,
        UNIQUE (environment, name)
    );
    CREATE INDEX idx_env_hosts_env ON env_hosts (environment);
    """,
    # v5: per-package retention. NULL expires_at == keep indefinitely; existing
    # rows default to NULL so nothing already uploaded is retroactively expired.
    # New uploads get a deadline from the configured retention window.
    """
    ALTER TABLE packages ADD COLUMN expires_at TEXT;
    """,
    # v6: optional per-environment credential storage. Existing environments
    # default to 1 (enabled) to preserve behaviour; environments created after
    # this migration default to 0 (disabled) via insert_environment().
    """
    ALTER TABLE environments ADD COLUMN credential_storage_enabled INTEGER NOT NULL DEFAULT 1;
    """,
    # v7: web login sessions. Only the SHA-256 of the opaque session token is
    # stored, never the token itself — a DB leak must not grant a live session.
    # last_seen_at drives the sliding idle-timeout enforced by the auth layer.
    """
    CREATE TABLE sessions (
        token_hash   TEXT PRIMARY KEY,
        username     TEXT NOT NULL,
        display_name TEXT,
        created_at   TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
    );
    CREATE INDEX idx_sessions_last_seen ON sessions (last_seen_at);
    """,
    # v8: credentials become named "login set" objects assigned to servers, instead
    # of being keyed by host. This WIPES the old per-host credentials table (operator
    # chose re-entry over migration); sets are recreated in the new UI. env_hosts
    # gains a credential_set_id FK (ON DELETE SET NULL → deleting a set auto-unassigns
    # its servers; foreign_keys pragma is on per connection).
    """
    DROP TABLE credentials;

    CREATE TABLE credential_sets (
        id                 TEXT PRIMARY KEY,
        environment        TEXT NOT NULL REFERENCES environments (name) ON DELETE CASCADE,
        name               TEXT NOT NULL,
        ssh_username       TEXT,
        ssh_password_ct    BLOB,
        ssh_private_key_ct BLOB,
        expert_password_ct BLOB,
        api_key_ct         BLOB,
        created_at         TEXT NOT NULL,
        updated_at         TEXT NOT NULL,
        UNIQUE (environment, name)
    );
    CREATE INDEX idx_credential_sets_env ON credential_sets (environment);

    ALTER TABLE env_hosts ADD COLUMN credential_set_id TEXT
        REFERENCES credential_sets (id) ON DELETE SET NULL;
    """,
    # v9: one credential set per environment can be the "default" — auto-assigned
    # to newly added/discovered management servers. At most one row per environment
    # carries is_default = 1 (enforced in set_default_credential_set).
    """
    ALTER TABLE credential_sets ADD COLUMN is_default INTEGER NOT NULL DEFAULT 0;
    """,
    # v10: an environment is either an SMS estate or a Multi-Domain (MDS) one —
    # never both — so the operator declares it once instead of the tool guessing
    # per-request from whichever host role happens to be the discovery primary.
    # Existing environments default to 0 (SMS), preserving current behaviour.
    """
    ALTER TABLE environments ADD COLUMN is_mds INTEGER NOT NULL DEFAULT 0;
    """,
    # v11: cache the last detected CPUSE state per server so the UI can always
    # show something (instead of nothing until the operator clicks Refresh).
    # Keyed by (environment, host) rather than an env_hosts FK — same choice
    # as the pre-v8 credentials table — so it survives a server being removed
    # and re-added under the same name.
    """
    CREATE TABLE server_state (
        environment TEXT NOT NULL REFERENCES environments (name) ON DELETE CASCADE,
        host        TEXT NOT NULL,
        version     TEXT,
        jhf         TEXT,
        agent_build TEXT,
        checked_at  TEXT NOT NULL,
        PRIMARY KEY (environment, host)
    );
    """,
    # v12: cache which imported-but-not-installed packages a server has ready
    # to install, alongside its other detected state — so the Management tab's
    # Install picker can be populated without a live SSH query on every load.
    # JSON list of package identifiers; '[]' for existing rows (unknown until
    # next refresh).
    """
    ALTER TABLE server_state ADD COLUMN installable TEXT NOT NULL DEFAULT '[]';
    """,
    # v13: capture CPUSE's own "Installation log:" field (from
    # `show installer package <id>`) on the job record, for the Jobs tab.
    """
    ALTER TABLE jobs ADD COLUMN install_log TEXT;
    """,
    # v14: per-environment default for the Management tab's "skip verify"
    # install checkbox — some environments chronically fail `installer verify`
    # for reasons unrelated to the install itself. Existing environments
    # default to 0 (unchecked), preserving current behaviour.
    """
    ALTER TABLE environments ADD COLUMN skip_verify_by_default INTEGER NOT NULL DEFAULT 0;
    """,
    # v15: the on-host path the install_log content was fetched from, so the
    # Jobs tab can show operators where the original file lives on the target
    # server (display only — CPUSE may since have rotated or deleted it).
    """
    ALTER TABLE jobs ADD COLUMN install_log_path TEXT;
    """,
    # v16: firewalls (standalone/cluster members), patched directly via CPUSE —
    # a separate, first-class entity from env_hosts (management-plane servers).
    # Same shape as env_hosts, including its own credential_set_id FK; cached
    # CPUSE state reuses server_state as-is (keyed by host name, not an FK).
    """
    CREATE TABLE firewalls (
        id                TEXT PRIMARY KEY,
        environment       TEXT NOT NULL REFERENCES environments (name) ON DELETE CASCADE,
        name              TEXT NOT NULL,
        address           TEXT NOT NULL,
        role              TEXT NOT NULL,
        ssh_port          INTEGER NOT NULL DEFAULT 22,
        ssh_user          TEXT NOT NULL DEFAULT 'admin',
        notes             TEXT,
        credential_set_id TEXT REFERENCES credential_sets (id) ON DELETE SET NULL,
        UNIQUE (environment, name)
    );
    CREATE INDEX idx_firewalls_env ON firewalls (environment);
    """,
    # v17: who triggered each job (the logged-in username), for the Jobs tab's
    # User column/filter. NULL for jobs submitted before this migration, and
    # for any environment that doesn't run with authentication on.
    """
    ALTER TABLE jobs ADD COLUMN username TEXT;
    """,
    # v18: cache each host's live ClusterXL role alongside its other detected
    # state (see clusterxl.py) — cluster_name is a stand-in built from peer
    # hostnames, not the SmartConsole cluster object name (Check Point doesn't
    # expose that via CLI on the member itself). NULL for both on a host that
    # isn't a cluster member, or hasn't been refreshed since this shipped.
    """
    ALTER TABLE server_state ADD COLUMN cluster_role TEXT;
    ALTER TABLE server_state ADD COLUMN cluster_name TEXT;
    """,
    # v19: the parent cluster's *real* SmartConsole object name doesn't change
    # host-to-host the way live role does, so it moves to the firewall record
    # itself (set once, at discovery time via the Management API, or via the
    # Firewalls panel's "re-check cluster membership" button) rather than
    # being re-derived from `cphaprob` peer hostnames on every refresh.
    # server_state.cluster_name (v18) is dropped — cluster_role (live,
    # refreshed every check) stays there.
    """
    ALTER TABLE firewalls ADD COLUMN cluster_name TEXT;
    ALTER TABLE server_state DROP COLUMN cluster_name;
    """,
    # v20: which MDS Domain/CMA a firewall lives in, so Management API calls
    # scoped to one Domain (e.g. cluster-name re-check) can log in correctly
    # on a Multi-Domain server instead of failing for lack of a domain. Set at
    # discovery-import time (the operator-picked Domain the scan ran against)
    # or edited by hand from the Firewalls panel's edit modal — same targeted-
    # UPDATE pattern as cluster_name (v19), never touched by an ordinary
    # upsert_firewall add/edit.
    """
    ALTER TABLE firewalls ADD COLUMN mds_domain TEXT;
    """,
    # v21: cache which packages are currently installed on a host, alongside
    # the already-cached "installable" (imported-but-not-installed) list — the
    # Management/CPUSE tab's package pickers show both, grouped by type, and
    # the Uninstall action needs to know which identifiers are valid targets.
    # JSON list of package identifiers; '[]' for existing rows (unknown until
    # next refresh) — same convention as installable (v12).
    """
    ALTER TABLE server_state ADD COLUMN installed TEXT NOT NULL DEFAULT '[]';
    """,
    # v22: compatibility metadata extracted from a package file at upload
    # time (hfconfig.extract_package_metadata) — compatible major version,
    # Take number, category, arch, and a free-text prerequisite/compatibility
    # note, for display on the Packages tab. NULL for existing rows (no
    # backfill — only new uploads get this) and for anything that wasn't a
    # readable CPUSE archive.
    """
    ALTER TABLE packages ADD COLUMN direct_base_version TEXT;
    ALTER TABLE packages ADD COLUMN take_number INTEGER;
    ALTER TABLE packages ADD COLUMN category TEXT;
    ALTER TABLE packages ADD COLUMN arch TEXT;
    ALTER TABLE packages ADD COLUMN compatibility_note TEXT;
    """,
    # v23: drop the never-consumed "expert password" secret. It was captured,
    # encrypted, and decrypted into every CredentialBundle (CredentialKind.
    # EXPERT_PASSWORD), but no CPUSE/CDT code path ever read it back out —
    # dead plumbing from day one. Operator-directed removal, 2026-08-18.
    """
    ALTER TABLE credential_sets DROP COLUMN expert_password_ct;
    """,
    # v24: restore the "expert password" secret dropped in v23 — operator
    # reversed that call the same day; credential sets need the option to
    # store an expert-mode password again. Re-added as a fresh column (the
    # v23-dropped one is gone for good in SQLite) rather than undoing v23,
    # since migrations are append-only. Existing rows get NULL, same as any
    # other optional secret.
    """
    ALTER TABLE credential_sets ADD COLUMN expert_password_ct BLOB;
    """,
    # v25: live "what's happening now" headline text for the Jobs tab's
    # Output column while a job is running (e.g. Spark install's "waiting
    # for reboot"/"pinging"), distinct from the append-only event log.
    """
    ALTER TABLE jobs ADD COLUMN status_text TEXT;
    """,
    # v26: operator-entered free-text tags per firewall (e.g. "prod",
    # "east-region") — JSON-list-with-default-empty, same convention as
    # server_state.installable (v12). An ordinary operator-edited field, so
    # (unlike cluster_name/mds_domain) it rides through upsert_firewall's
    # normal INSERT/UPDATE, not a targeted UPDATE.
    """
    ALTER TABLE firewalls ADD COLUMN tags TEXT NOT NULL DEFAULT '[]';
    """,
    # v27: a third environment kind, orthogonal to is_mds — a management
    # server (or Multi-Domain deployment) reachable only via the Management
    # API, never SSH. See services/common.py's HostConnector.api_only for
    # the enforcement.
    """
    ALTER TABLE environments ADD COLUMN api_only INTEGER NOT NULL DEFAULT 0;
    """,
    # v28: failed-login throttling state. Keyed by an opaque scope string so the
    # same table backs both per-username and per-source-IP counters (web/auth.py
    # records one of each per failure, and the stricter of the two governs).
    # Persisted rather than in-memory so a restart isn't a way to clear a
    # lockout — this is the only brake on password guessing against a tool that
    # can reboot production firewalls.
    """
    CREATE TABLE login_attempts (
        scope         TEXT PRIMARY KEY,
        failures      INTEGER NOT NULL DEFAULT 0,
        first_failed_at TEXT NOT NULL,
        last_failed_at  TEXT NOT NULL
    );
    """,
    # v29: the Management API path segment a Smart-1 Cloud tenant is reached
    # through (https://<prefix>.maas.checkpoint.com/<tenant-uuid>/web_api).
    # NULL for every on-prem server, whose API answers on the host itself —
    # which is why this is a nullable column on env_hosts rather than a separate
    # S1C table: an S1C tenant IS the environment's management server as far as
    # discovery, packages and every other API call are concerned.
    """
    ALTER TABLE env_hosts ADD COLUMN mgmt_api_context TEXT;
    """,
    # v30: the "gateway" role value was renamed to "firewall" when the tool
    # dropped the "Security Gateway" wording estate-wide. Rewrite the stored
    # rows so the DB agrees with inventory.Role; Role._missing_ still resolves
    # the old spelling for anything this cannot reach (inventory YAML on disk).
    """
    UPDATE firewalls SET role = 'firewall' WHERE role = 'gateway';
    UPDATE env_hosts SET role = 'firewall' WHERE role = 'gateway';
    """,
    # v31: operator-chosen environment order (drag-and-drop in Manage
    # Environments), which the env picker follows too. Existing rows keep the
    # alphabetical order they were listed in until now.
    """
    ALTER TABLE environments ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0;
    UPDATE environments SET sort_order =
        (SELECT COUNT(*) FROM environments AS e WHERE e.name < environments.name);
    """,
    # v32: the resource locks a job holds (concurrency.py), as a JSON list of
    # [key, mode] pairs. Checked against every pending/running job's at submit
    # and against every running job's at claim.
    """
    ALTER TABLE jobs ADD COLUMN locks TEXT NOT NULL DEFAULT '[]';
    """,
    # v33: the Deployment Agent upgrade job kind was renamed from
    # cpuse.agent_upgrade (v1.6.0-v1.6.1) to cpuse.daupgrade; carry jobs
    # already recorded under the old name over, so filters and history agree.
    """
    UPDATE jobs SET kind = 'cpuse.daupgrade' WHERE kind = 'cpuse.agent_upgrade';
    """,
    # v34: whether each host answered ping from Convoy at its last refresh
    # (1/0); NULL until the next refresh, or when it couldn't be tested.
    """
    ALTER TABLE server_state ADD COLUMN ping_ok INTEGER;
    """,
    # v35: the last job kinds with underscores got short names, like v33's
    # cpuse.daupgrade; carry recorded jobs over so filters and history agree.
    """
    UPDATE jobs SET kind = 'cpuse.cloudimport' WHERE kind = 'cpuse.import_cloud';
    UPDATE jobs SET kind = 'pkgs.push' WHERE kind = 'pkgs.push_to_repo';
    UPDATE jobs SET kind = 'prov.bootstrap' WHERE kind = 'prov.bootstrap_mgmt';
    UPDATE jobs SET kind = 'prov.connect' WHERE kind = 'prov.connect_primary';
    UPDATE jobs SET kind = 'prov.apirepair' WHERE kind = 'prov.repair_api_access';
    UPDATE jobs SET kind = 'prov.s1c' WHERE kind = 'prov.connect_s1c';
    """,
    # v36: which pre-/post-flight checks the install dialog pre-selects in an
    # environment, as a JSON list of flightcheck.FlightCheck values.
    """
    ALTER TABLE environments ADD COLUMN flight_checks_default TEXT NOT NULL DEFAULT '[]';
    """,
    # v37: bearer tokens for the automation API (/api/v1). Hash only, as for
    # sessions: a leaked database must not grant access.
    """
    CREATE TABLE api_tokens (
        id           TEXT PRIMARY KEY,
        name         TEXT NOT NULL UNIQUE,
        token_hash   TEXT NOT NULL UNIQUE,
        scope        TEXT NOT NULL,
        created_by   TEXT NOT NULL,
        created_at   TEXT NOT NULL,
        expires_at   TEXT,
        last_used_at TEXT
    );
    """,
    # v38: the request ids of the automation API. A row is written with its job,
    # in one transaction, and goes when the job is archived.
    """
    CREATE TABLE job_requests (
        client      TEXT NOT NULL,
        request_id  TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        job_id      TEXT NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
        PRIMARY KEY (client, request_id)
    );
    CREATE INDEX idx_job_requests_job ON job_requests (job_id);
    """,
)


class Store:
    """Typed facade over the SQLite file. Connection-per-call, WAL mode, so it is
    safe to share one instance across threads (FastAPI workers + job runner)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Held for a whole change of the setup (environments, their hosts and
        # credential sets), which takes several writes. Only the web process
        # makes those, so a lock in memory will do. See revisions.py.
        self.setup_lock = threading.RLock()
        self._migrate()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            with conn:  # commit on success, rollback on error
                yield conn
        finally:
            conn.close()

    def _migrate(self) -> None:
        with self._connect() as conn:
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if version > len(_MIGRATIONS):
                raise StoreError(
                    f"database {self.path} is at schema v{version}, newer than this "
                    f"build understands (v{len(_MIGRATIONS)}) — refusing to touch it"
                )
            for i, script in enumerate(_MIGRATIONS[version:], start=version + 1):
                conn.executescript(script)
                conn.execute(f"PRAGMA user_version = {i}")

    # -- meta ----------------------------------------------------------------

    def get_meta(self, key: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row["value"])

    def set_meta(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    # -- credential sets (named login objects; ciphertext only) ----------------

    _CRED_SET_COLS = (
        "id, environment, name, ssh_username, ssh_password_ct, ssh_private_key_ct,"
        " expert_password_ct, api_key_ct, is_default, created_at, updated_at"
    )

    def upsert_credential_set(self, rec: CredentialSetRow) -> CredentialSetRow:
        """Create or replace a named credential set (keyed by environment+name).
        All secret columns are overwritten, so the caller passes the full set.
        ``is_default`` is set on INSERT only — an update keeps the current default
        flag (managed via set_default_credential_set), so editing a set can't
        accidentally clear/steal the default."""
        now = utcnow()
        with self._connect() as conn:
            conn.execute(
                f"INSERT INTO credential_sets ({self._CRED_SET_COLS})"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (environment, name) DO UPDATE SET"
                " ssh_username = excluded.ssh_username,"
                " ssh_password_ct = excluded.ssh_password_ct,"
                " ssh_private_key_ct = excluded.ssh_private_key_ct,"
                " expert_password_ct = excluded.expert_password_ct,"
                " api_key_ct = excluded.api_key_ct,"
                " updated_at = excluded.updated_at",
                (
                    rec.id,
                    rec.environment,
                    rec.name,
                    rec.ssh_username,
                    rec.ssh_password_ct,
                    rec.ssh_private_key_ct,
                    rec.expert_password_ct,
                    rec.api_key_ct,
                    int(rec.is_default),
                    rec.created_at.isoformat(),
                    now.isoformat(),
                ),
            )
        stored = self.get_credential_set_by_name(rec.environment, rec.name)
        assert stored is not None  # just written
        return stored

    def set_default_credential_set(self, environment: str, name: str) -> bool:
        """Make one set the environment's default (clearing any previous default).
        Returns False if the named set doesn't exist."""
        with self._connect() as conn:
            exists = conn.execute(
                "SELECT 1 FROM credential_sets WHERE environment = ? AND name = ?",
                (environment, name),
            ).fetchone()
            if exists is None:
                return False
            conn.execute(
                "UPDATE credential_sets SET is_default = 0 "
                "WHERE environment = ? AND is_default = 1",
                (environment,),
            )
            conn.execute(
                "UPDATE credential_sets SET is_default = 1 WHERE environment = ? AND name = ?",
                (environment, name),
            )
        return True

    def get_default_credential_set(self, environment: str) -> CredentialSetRow | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM credential_sets WHERE environment = ? AND is_default = 1",
                (environment,),
            ).fetchone()
        return None if row is None else _credential_set_from_row(row)

    def get_credential_set(self, set_id: str) -> CredentialSetRow | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM credential_sets WHERE id = ?", (set_id,)).fetchone()
        return None if row is None else _credential_set_from_row(row)

    def get_credential_set_by_name(self, environment: str, name: str) -> CredentialSetRow | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM credential_sets WHERE environment = ? AND name = ?",
                (environment, name),
            ).fetchone()
        return None if row is None else _credential_set_from_row(row)

    def list_credential_sets(self, environment: str) -> list[CredentialSetRow]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM credential_sets WHERE environment = ? ORDER BY name",
                (environment,),
            ).fetchall()
        return [_credential_set_from_row(r) for r in rows]

    def delete_credential_set(self, environment: str, name: str) -> bool:
        """Delete a set. Any env_hosts pointing at it are auto-unassigned by the
        ON DELETE SET NULL foreign key (foreign_keys pragma is on per connection)."""
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM credential_sets WHERE environment = ? AND name = ?",
                (environment, name),
            )
        return cur.rowcount > 0

    def delete_environment_credential_sets(self, environment: str) -> int:
        """Purge every credential set in an environment (servers auto-unassign via
        the FK). Works on ciphertext rows, so it runs even with the store locked."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM credential_sets WHERE environment = ?", (environment,))
        return cur.rowcount

    def assign_credential_set(self, environment: str, host_name: str, set_id: str | None) -> bool:
        """Point a management server at a credential set (or ``None`` to clear).
        Returns False if the server doesn't exist in the environment."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE env_hosts SET credential_set_id = ? WHERE environment = ? AND name = ?",
                (set_id, environment, host_name),
            )
        return cur.rowcount > 0

    # -- environments + their management servers (DB-backed inventory) ----------

    def list_environments(self) -> list[EnvironmentRow]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM environments ORDER BY sort_order, name").fetchall()
        return [_environment_from_row(r) for r in rows]

    def get_environment(self, name: str) -> EnvironmentRow | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM environments WHERE name = ?", (name,)).fetchone()
        return None if row is None else _environment_from_row(row)

    def environment_exists(self, name: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM environments WHERE name = ?", (name,)).fetchone()
        return row is not None

    def insert_environment(
        self,
        name: str,
        *,
        credential_storage_enabled: bool = False,
        is_mds: bool = False,
        api_only: bool = False,
    ) -> None:
        """Raises sqlite3.IntegrityError if the name already exists. New
        environments default to credential storage *disabled*, SMS (not MDS),
        and SSH-reachable (not API-only). It is listed last."""
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO environments"
                " (name, created_at, credential_storage_enabled, is_mds, api_only, sort_order)"
                " VALUES (?, ?, ?, ?, ?,"
                " (SELECT COALESCE(MAX(sort_order) + 1, 0) FROM environments))",
                (
                    name,
                    utcnow().isoformat(),
                    int(credential_storage_enabled),
                    int(is_mds),
                    int(api_only),
                ),
            )

    def set_environment_credential_storage(self, name: str, enabled: bool) -> bool:
        """Toggle credential storage for an environment. Returns False if unknown."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE environments SET credential_storage_enabled = ? WHERE name = ?",
                (int(enabled), name),
            )
        return cur.rowcount > 0

    def set_environment_kind(self, name: str, is_mds: bool) -> bool:
        """Declare an environment SMS (False) or Multi-Domain/MDS (True).
        Returns False if unknown."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE environments SET is_mds = ? WHERE name = ?", (int(is_mds), name)
            )
        return cur.rowcount > 0

    def set_environment_access(self, name: str, api_only: bool) -> bool:
        """Declare an environment SSH-reachable (False) or API-only (True).
        Returns False if unknown."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE environments SET api_only = ? WHERE name = ?", (int(api_only), name)
            )
        return cur.rowcount > 0

    def set_environment_skip_verify_default(self, name: str, skip: bool) -> bool:
        """Set the Management tab's default for the per-install "skip verify"
        checkbox in this environment. Returns False if unknown."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE environments SET skip_verify_by_default = ? WHERE name = ?",
                (int(skip), name),
            )
        return cur.rowcount > 0

    def set_environment_flight_checks_default(self, name: str, checks: list[str]) -> bool:
        """Set which pre-/post-flight checks the install dialog pre-selects in
        this environment. Returns False if unknown."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE environments SET flight_checks_default = ? WHERE name = ?",
                (json.dumps(checks), name),
            )
        return cur.rowcount > 0

    def reorder_environments(self, names: list[str]) -> bool:
        """Set the listing order to ``names``, which must be exactly the
        existing environments, each once. Returns False (and changes nothing)
        otherwise, so a stale list from a second browser can't drop or
        duplicate a position."""
        with self._connect() as conn:
            existing = {r["name"] for r in conn.execute("SELECT name FROM environments")}
            if len(names) != len(existing) or set(names) != existing:
                return False
            conn.executemany(
                "UPDATE environments SET sort_order = ? WHERE name = ?",
                [(i, name) for i, name in enumerate(names)],
            )
        return True

    def delete_environment(self, name: str) -> bool:
        """Deletes the environment and (via cascade) its env_hosts."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM environments WHERE name = ?", (name,))
        return cur.rowcount > 0

    def rename_environment(self, old: str, new: str) -> bool:
        """Rename an environment, moving its servers, firewalls, credential sets, and job
        history along in ONE transaction (the FK is ON DELETE CASCADE only, so
        this is insert-new / move-children / delete-old rather than a PK
        update). Server→set assignments survive because set ids are unchanged.
        Returns False if ``old`` doesn't exist; raises sqlite3.IntegrityError if
        ``new`` is already taken."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT created_at, credential_storage_enabled, is_mds, api_only,"
                " skip_verify_by_default, flight_checks_default, sort_order"
                " FROM environments WHERE name = ?",
                (old,),
            ).fetchone()
            if row is None:
                return False
            conn.execute(
                "INSERT INTO environments"
                " (name, created_at, credential_storage_enabled, is_mds, api_only,"
                " skip_verify_by_default, flight_checks_default, sort_order)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    new,
                    row["created_at"],
                    row["credential_storage_enabled"],
                    row["is_mds"],
                    row["api_only"],
                    row["skip_verify_by_default"],
                    row["flight_checks_default"],
                    row["sort_order"],  # a rename keeps its place in the list
                ),
            )
            conn.execute("UPDATE env_hosts SET environment = ? WHERE environment = ?", (new, old))
            conn.execute("UPDATE firewalls SET environment = ? WHERE environment = ?", (new, old))
            conn.execute(
                "UPDATE credential_sets SET environment = ? WHERE environment = ?", (new, old)
            )
            conn.execute("UPDATE jobs SET environment = ? WHERE environment = ?", (new, old))
            conn.execute(
                "UPDATE server_state SET environment = ? WHERE environment = ?", (new, old)
            )
            conn.execute("DELETE FROM environments WHERE name = ?", (old,))
        return True

    def list_env_hosts(self, environment: str) -> list[EnvHostRow]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM env_hosts WHERE environment = ? ORDER BY name", (environment,)
            ).fetchall()
        return [_env_host_from_row(r) for r in rows]

    def get_env_host(self, environment: str, name: str) -> EnvHostRow | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM env_hosts WHERE environment = ? AND name = ?", (environment, name)
            ).fetchone()
        return None if row is None else _env_host_from_row(row)

    def upsert_env_host(self, rec: EnvHostRow) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO env_hosts (id, environment, name, address, role, ssh_port,"
                " ssh_user, notes, mgmt_api_context) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (environment, name) DO UPDATE SET"
                " address = excluded.address, role = excluded.role,"
                " ssh_port = excluded.ssh_port, ssh_user = excluded.ssh_user,"
                " notes = excluded.notes, mgmt_api_context = excluded.mgmt_api_context",
                (
                    rec.id,
                    rec.environment,
                    rec.name,
                    rec.address,
                    rec.role,
                    rec.ssh_port,
                    rec.ssh_user,
                    rec.notes,
                    rec.mgmt_api_context,
                ),
            )

    def delete_env_host(self, environment: str, name: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM env_hosts WHERE environment = ? AND name = ?", (environment, name)
            )
            # Not an FK cascade (server_state is keyed by name, not env_hosts.id —
            # see the v11 migration note) — clean it up explicitly.
            conn.execute(
                "DELETE FROM server_state WHERE environment = ? AND host = ?", (environment, name)
            )
        return cur.rowcount > 0

    # -- firewalls (standalone/cluster members, patched directly via CPUSE) -----

    def list_firewalls(self, environment: str) -> list[FirewallRow]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM firewalls WHERE environment = ? ORDER BY name", (environment,)
            ).fetchall()
        return [_firewall_from_row(r) for r in rows]

    def get_firewall(self, environment: str, name: str) -> FirewallRow | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM firewalls WHERE environment = ? AND name = ?", (environment, name)
            ).fetchone()
        return None if row is None else _firewall_from_row(row)

    def upsert_firewall(self, rec: FirewallRow) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO firewalls (id, environment, name, address, role, ssh_port,"
                " ssh_user, notes, tags) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (environment, name) DO UPDATE SET"
                " address = excluded.address, role = excluded.role,"
                " ssh_port = excluded.ssh_port, ssh_user = excluded.ssh_user,"
                " notes = excluded.notes, tags = excluded.tags",
                (
                    rec.id,
                    rec.environment,
                    rec.name,
                    rec.address,
                    rec.role,
                    rec.ssh_port,
                    rec.ssh_user,
                    rec.notes,
                    json.dumps(rec.tags),
                ),
            )

    def delete_firewall(self, environment: str, name: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM firewalls WHERE environment = ? AND name = ?", (environment, name)
            )
            # Not an FK cascade (server_state is keyed by name, not firewalls.id —
            # same choice as env_hosts) — clean it up explicitly.
            conn.execute(
                "DELETE FROM server_state WHERE environment = ? AND host = ?", (environment, name)
            )
        return cur.rowcount > 0

    def assign_firewall_credential_set(
        self, environment: str, host_name: str, set_id: str | None
    ) -> bool:
        """Point a firewall at a credential set (or ``None`` to clear).
        Returns False if the firewall doesn't exist in the environment."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE firewalls SET credential_set_id = ? WHERE environment = ? AND name = ?",
                (set_id, environment, host_name),
            )
        return cur.rowcount > 0

    def set_firewall_cluster_name(
        self, environment: str, host_name: str, cluster_name: str | None
    ) -> bool:
        """Set (or clear, with ``None``) a firewall's real cluster object
        name — from discovery-time Management API resolution, or the
        Firewalls panel's "re-check cluster membership" button. Deliberately
        its own targeted UPDATE, like ``assign_firewall_credential_set``, so
        ``upsert_firewall`` (used by every ordinary add/edit) never touches
        this field and can't clobber a previously-detected name. Returns
        False if the firewall doesn't exist in the environment."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE firewalls SET cluster_name = ? WHERE environment = ? AND name = ?",
                (cluster_name, environment, host_name),
            )
        return cur.rowcount > 0

    def set_firewall_mds_domain(
        self, environment: str, host_name: str, mds_domain: str | None
    ) -> bool:
        """Set (or clear, with ``None``) the MDS Domain/CMA a firewall lives
        in — from discovery-time import, or the Firewalls panel's edit modal.
        Same targeted-UPDATE pattern as ``set_firewall_cluster_name``, kept
        out of ``upsert_firewall`` for the same reason. Returns False if the
        firewall doesn't exist in the environment."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE firewalls SET mds_domain = ? WHERE environment = ? AND name = ?",
                (mds_domain, environment, host_name),
            )
        return cur.rowcount > 0

    # -- cached CPUSE state (per management server, refreshed on demand) ---------

    def get_server_state(self, environment: str, host: str) -> ServerStateRow | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM server_state WHERE environment = ? AND host = ?",
                (environment, host),
            ).fetchone()
        return None if row is None else _server_state_from_row(row)

    def list_server_states(self, environment: str) -> dict[str, ServerStateRow]:
        """Cached state for every server in an environment, keyed by host name."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM server_state WHERE environment = ?", (environment,)
            ).fetchall()
        return {r["host"]: _server_state_from_row(r) for r in rows}

    def latest_state_check(self, environment: str) -> str | None:
        """The newest ``checked_at`` across every cached host state in an
        environment, as its stored ISO string, or None when nothing has been
        checked yet. A change-detection token, not a timestamp to display: the
        web UI polls it after a job (or an add) that triggers a background
        refresh, so the tables reload once the fresh state actually lands —
        see services/state_refresh.py."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT MAX(checked_at) AS newest FROM server_state WHERE environment = ?",
                (environment,),
            ).fetchone()
        newest: str | None = None if row is None else row["newest"]
        return newest

    def upsert_server_state(self, rec: ServerStateRow) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO server_state (environment, host, version, jhf, agent_build,"
                " checked_at, installable, cluster_role, installed, ping_ok)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (environment, host) DO UPDATE SET"
                " version = excluded.version, jhf = excluded.jhf,"
                " agent_build = excluded.agent_build, checked_at = excluded.checked_at,"
                " installable = excluded.installable, cluster_role = excluded.cluster_role,"
                " installed = excluded.installed, ping_ok = excluded.ping_ok",
                (
                    rec.environment,
                    rec.host,
                    rec.version,
                    rec.jhf,
                    rec.agent_build,
                    rec.checked_at.isoformat(),
                    json.dumps(rec.installable),
                    rec.cluster_role,
                    json.dumps(rec.installed),
                    None if rec.ping_ok is None else int(rec.ping_ok),
                ),
            )

    # -- packages (metadata; file content lives in packages.py's directory) ------

    def insert_package(self, rec: PackageRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO packages (id, filename, sha1, sha256, size, created_at, expires_at,"
                " direct_base_version, take_number, category, arch, compatibility_note)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    rec.id,
                    rec.filename,
                    rec.sha1,
                    rec.sha256,
                    rec.size,
                    rec.created_at.isoformat(),
                    _iso(rec.expires_at),
                    rec.direct_base_version,
                    rec.take_number,
                    rec.category,
                    rec.arch,
                    rec.compatibility_note,
                ),
            )

    def set_package_expiry(self, filename: str, expires_at: datetime | None) -> bool:
        """Set (or clear, with ``None``) a package's retention deadline.
        Returns False if no such package."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE packages SET expires_at = ? WHERE filename = ?",
                (_iso(expires_at), filename),
            )
        return cur.rowcount > 0

    def list_expired_packages(self, now: datetime) -> list[PackageRecord]:
        """Packages whose retention deadline has passed (pinned ones excluded).
        ISO-8601 UTC timestamps compare correctly as strings."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM packages WHERE expires_at IS NOT NULL AND expires_at <= ?"
                " ORDER BY expires_at",
                (now.isoformat(),),
            ).fetchall()
        return [_package_from_row(r) for r in rows]

    def get_package(self, filename: str) -> PackageRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM packages WHERE filename = ?", (filename,)).fetchone()
        return None if row is None else _package_from_row(row)

    def list_packages(self) -> list[PackageRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM packages ORDER BY filename").fetchall()
        return [_package_from_row(r) for r in rows]

    def delete_package(self, filename: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM packages WHERE filename = ?", (filename,))
        return cur.rowcount > 0

    # -- jobs ------------------------------------------------------------------

    def insert_job(self, job: JobRecord, request: RequestKey | None = None) -> None:
        """Raises RepeatedRequestError if ``request`` already has a job."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._refuse_repeated(conn, request)
            self._insert_job(conn, job, request)

    def find_requested_job(self, request: RequestKey) -> JobRecord | None:
        """The job this request already started. Raises RequestIdError if the id
        was used for something else."""
        with self._connect() as conn:
            job_id = self._requested_job_id(conn, request)
        return None if job_id is None else self.get_job(job_id)

    @staticmethod
    def _requested_job_id(conn: sqlite3.Connection, request: RequestKey) -> str | None:
        row = conn.execute(
            "SELECT job_id, fingerprint FROM job_requests WHERE client = ? AND request_id = ?",
            (request.client, request.request_id),
        ).fetchone()
        if row is None:
            return None
        if row["fingerprint"] != request.fingerprint:
            raise RequestIdError(
                f"request id {request.request_id!r} was already used for a different request"
            )
        return str(row["job_id"])

    def _refuse_repeated(self, conn: sqlite3.Connection, request: RequestKey | None) -> None:
        if request is not None and (job_id := self._requested_job_id(conn, request)) is not None:
            raise RepeatedRequestError(job_id)

    def insert_job_unless_conflict(
        self, job: JobRecord, request: RequestKey | None = None
    ) -> tuple[JobRecord, Lock] | None:
        """Insert ``job`` unless one of its locks conflicts with a pending or
        running job's; then insert nothing and return (that job, the lock of
        ``job``'s that collided). The check and the insert share one write
        transaction, so two requests racing for the same host can't both pass.

        Raises RepeatedRequestError if ``request`` already has a job. That is
        looked at first: a repeated request conflicts with its own job."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._refuse_repeated(conn, request)
            rows = conn.execute(
                "SELECT * FROM jobs WHERE status IN (?, ?) ORDER BY created_at, rowid",
                (JobStatus.PENDING.value, JobStatus.RUNNING.value),
            ).fetchall()
            for row in rows:
                active = _job_from_row(row)
                hit = find_conflict(job.locks, active.effective_locks())
                if hit is not None:
                    return active, hit[0]
            self._insert_job(conn, job, request)
        return None

    @staticmethod
    def _insert_job(
        conn: sqlite3.Connection, job: JobRecord, request: RequestKey | None = None
    ) -> None:
        conn.execute(
            "INSERT INTO jobs (id, kind, target, environment, username, params, status,"
            " created_at, started_at, finished_at, error, cancel_requested, install_log, locks)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                job.id,
                job.kind,
                job.target,
                job.environment,
                job.username,
                json.dumps(job.params),
                job.status.value,
                job.created_at.isoformat(),
                _iso(job.started_at),
                _iso(job.finished_at),
                job.error,
                int(job.cancel_requested),
                job.install_log,
                json.dumps([lock.to_json() for lock in job.locks]),
            ),
        )
        if request is not None:
            conn.execute(
                "INSERT INTO job_requests (client, request_id, fingerprint, job_id)"
                " VALUES (?, ?, ?, ?)",
                (request.client, request.request_id, request.fingerprint, job.id),
            )

    def set_status_text(self, job_id: str, text: str | None) -> None:
        """Overwrite the live headline status shown in the Jobs tab's Output
        column while running (see JobRecord.status_text) — best-effort UI
        detail, not tied to job state, same posture as set_install_log."""
        with self._connect() as conn:
            conn.execute("UPDATE jobs SET status_text = ? WHERE id = ?", (text, job_id))

    def get_job(self, job_id: str) -> JobRecord:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if row is None:
            raise StoreError(f"job not found: {job_id!r}")
        return _job_from_row(row)

    def list_jobs(
        self,
        status: JobStatus | None = None,
        limit: int = 100,
        *,
        kinds: list[str] | None = None,
        targets: list[str] | None = None,
        environments: list[str] | None = None,
        statuses: list[JobStatus] | None = None,
        usernames: list[str] | None = None,
    ) -> list[JobRecord]:
        """Most recent jobs first. ``limit <= 0`` means unlimited (the Jobs
        tab's "All" option). ``status`` is a single-value convenience kept for
        existing callers; ``kinds``/``targets``/``environments``/``statuses``/
        ``usernames`` are the general multi-value form — each is OR'd within
        itself and AND'd with the others, powering the Jobs tab's filter
        dropdowns. Both ``status`` and ``statuses`` may be given together (AND)."""
        query = "SELECT * FROM jobs"
        clauses: list[str] = []
        args: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            args.append(status.value)
        for column, values in (
            ("kind", kinds),
            ("target", targets),
            ("environment", environments),
            ("status", [s.value for s in statuses] if statuses else None),
            ("username", usernames),
        ):
            if values:
                clauses.append(f"{column} IN ({','.join('?' for _ in values)})")
                args.extend(values)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        # rowid breaks created_at ties (clock granularity) in true insertion order.
        query += " ORDER BY created_at DESC, rowid DESC"
        if limit > 0:
            query += " LIMIT ?"
            args.append(limit)
        with self._connect() as conn:
            rows = conn.execute(query, args).fetchall()
        return [_job_from_row(r) for r in rows]

    def list_job_facets(self) -> dict[str, list[str]]:
        """Distinct kind/target/environment/status/username values that exist
        *anywhere* in the jobs table, not just the currently displayed page —
        powers the Jobs tab's filter dropdowns, which must offer every real
        option regardless of the "Show N jobs" display limit."""
        with self._connect() as conn:
            kinds = conn.execute("SELECT DISTINCT kind FROM jobs ORDER BY kind").fetchall()
            # pkgs.* jobs store the package filename in `target`, but it isn't a
            # target in the usual (host) sense — it's shown in the Output column
            # instead (see app.js renderJobRow) — so it must not appear as a
            # selectable Target filter option.
            targets = conn.execute(
                "SELECT DISTINCT target FROM jobs"
                " WHERE target IS NOT NULL AND kind NOT LIKE 'pkgs.%' ORDER BY target"
            ).fetchall()
            environments = conn.execute(
                "SELECT DISTINCT environment FROM jobs ORDER BY environment"
            ).fetchall()
            statuses = conn.execute("SELECT DISTINCT status FROM jobs ORDER BY status").fetchall()
            usernames = conn.execute(
                "SELECT DISTINCT username FROM jobs WHERE username IS NOT NULL ORDER BY username"
            ).fetchall()
        return {
            "kinds": [r["kind"] for r in kinds],
            "targets": [r["target"] for r in targets],
            "environments": [r["environment"] for r in environments],
            "statuses": [r["status"] for r in statuses],
            "usernames": [r["username"] for r in usernames],
        }

    def list_archivable_jobs(self, cutoff: datetime) -> list[JobRecord]:
        """Terminal jobs created before ``cutoff`` — candidates for archival
        (see archive.py). Never includes pending/running jobs, however old;
        a job that's still active isn't finished, whatever its created_at."""
        terminal = tuple(s.value for s in JobStatus if s.is_terminal)
        placeholders = ",".join("?" for _ in terminal)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM jobs WHERE status IN ({placeholders}) AND created_at < ?"
                " ORDER BY created_at",
                (*terminal, cutoff.isoformat()),
            ).fetchall()
        return [_job_from_row(r) for r in rows]

    def delete_job(self, job_id: str) -> bool:
        """Deletes the job and (via cascade) its events. Used by archival,
        after the job's data has already been copied to the flat-file
        archive — see archive.py."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
        return cur.rowcount > 0

    def claim_next_pending(self, caps: Caps | None = None) -> JobRecord | None:
        """Atomically move the oldest PENDING job that can start now to RUNNING
        and return it, or None if none can.

        A job can't start while one of its locks conflicts with a running
        job's (only possible for a job queued before an upgrade, since submit
        refuses conflicts), or while its class is at its cap in ``caps``. Such
        a job is skipped, not waited on, so it never holds up the jobs queued
        behind it; its status text says what it is waiting for. A job already
        asked to cancel is always claimed, so the runner can finish it now."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            running = [
                _job_from_row(r)
                for r in conn.execute(
                    "SELECT * FROM jobs WHERE status = ?", (JobStatus.RUNNING.value,)
                ).fetchall()
            ]
            pending = conn.execute(
                "SELECT * FROM jobs WHERE status = ? ORDER BY created_at, rowid",
                (JobStatus.PENDING.value,),
            ).fetchall()
            held = [lock for job in running for lock in job.effective_locks()]
            for row in pending:
                job = _job_from_row(row)
                wait: str | None = None
                if not job.cancel_requested:
                    hit = find_conflict(job.effective_locks(), held)
                    if hit is not None:
                        blocker = next(r for r in running if hit[1] in r.effective_locks())
                        wait = f"queued: waiting for {blocker.kind} on {blocker.target}"
                    elif caps is not None:
                        wait = cap_reason(job.kind, (r.kind for r in running), caps)
                if wait is not None:
                    if job.status_text != wait:
                        conn.execute("UPDATE jobs SET status_text = ? WHERE id = ?", (wait, job.id))
                    continue
                claimed = conn.execute(
                    "UPDATE jobs SET status = ?, started_at = ?, status_text = NULL"
                    " WHERE id = ? RETURNING *",
                    (JobStatus.RUNNING.value, utcnow().isoformat(), job.id),
                ).fetchone()
                return _job_from_row(claimed)
        return None

    def finish_job(self, job_id: str, status: JobStatus, error: str | None = None) -> None:
        if not status.is_terminal:
            raise StoreError(f"finish_job called with non-terminal status {status}")
        with self._connect() as conn:
            conn.execute(
                "UPDATE jobs SET status = ?, finished_at = ?, error = ? WHERE id = ?",
                (status.value, utcnow().isoformat(), error, job_id),
            )

    def set_install_log(self, job_id: str, text: str, path: str) -> None:
        """Save a *copy* of CPUSE's own install log file content on the job
        record (PatchingService fetches it from the path `show installer
        package <id>` reports, once available) — the path alone is only
        useful while the file still exists on the box, so we keep the actual
        text too. ``path`` is kept alongside purely for display, so operators
        can see where the file lives on the target server. Best-effort UI
        detail, not tied to the job's terminal state."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE jobs SET install_log = ?, install_log_path = ? WHERE id = ?",
                (text, path, job_id),
            )

    def request_cancel(self, job_id: str) -> None:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE jobs SET cancel_requested = 1 WHERE id = ? AND status IN (?, ?)",
                (job_id, JobStatus.PENDING.value, JobStatus.RUNNING.value),
            )
        if cur.rowcount == 0:
            raise StoreError(f"job {job_id!r} not found or already finished")

    def is_cancel_requested(self, job_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT cancel_requested FROM jobs WHERE id = ?", (job_id,)
            ).fetchone()
        if row is None:
            raise StoreError(f"job not found: {job_id!r}")
        return bool(row["cancel_requested"])

    def mark_interrupted(self) -> list[JobRecord]:
        """Startup recovery: anything still RUNNING died with the previous process."""
        with self._connect() as conn:
            rows = conn.execute(
                "UPDATE jobs SET status = ?, finished_at = ?,"
                " error = COALESCE(error, 'process exited while job was running')"
                " WHERE status = ? RETURNING *",
                (JobStatus.INTERRUPTED.value, utcnow().isoformat(), JobStatus.RUNNING.value),
            ).fetchall()
        return [_job_from_row(r) for r in rows]

    # -- job events --------------------------------------------------------------

    def append_event(self, job_id: str, message: str, level: str = "info") -> JobEvent:
        ts = utcnow()
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO job_events (job_id, ts, level, message) VALUES (?, ?, ?, ?)",
                (job_id, ts.isoformat(), level, message),
            )
            seq = cur.lastrowid
        assert seq is not None
        return JobEvent(seq=seq, job_id=job_id, ts=ts, level=level, message=message)

    def update_event(self, job_id: str, seq: int, message: str, level: str = "info") -> JobEvent:
        """Overwrite an existing event's timestamp/level/message in place,
        rather than appending a new row — used by ``JobContext.log(...,
        replace=seq)`` so a poll loop whose only real change between
        iterations is an attempt counter (e.g. PatchingService.
        _wait_until_imported) doesn't leave one near-identical line per
        attempt in the job log; the operator still sees the latest attempt
        number and a live timestamp, just not a hundred lines of history."""
        ts = utcnow()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE job_events SET ts = ?, level = ?, message = ? WHERE seq = ? AND job_id = ?",
                (ts.isoformat(), level, message, seq, job_id),
            )
        if cur.rowcount == 0:
            raise StoreError(f"job event not found: job {job_id!r} seq {seq}")
        return JobEvent(seq=seq, job_id=job_id, ts=ts, level=level, message=message)

    def events(self, job_id: str, after_seq: int = 0) -> list[JobEvent]:
        """Events for a job, oldest first. ``after_seq`` lets pollers resume."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM job_events WHERE job_id = ? AND seq > ? ORDER BY seq",
                (job_id, after_seq),
            ).fetchall()
        return [
            JobEvent(
                seq=r["seq"],
                job_id=r["job_id"],
                ts=datetime.fromisoformat(r["ts"]),
                level=r["level"],
                message=r["message"],
            )
            for r in rows
        ]

    # -- web sessions ------------------------------------------------------------

    def create_session(self, rec: SessionRow) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, username, display_name, created_at,"
                " last_seen_at) VALUES (?, ?, ?, ?, ?)",
                (
                    rec.token_hash,
                    rec.username,
                    rec.display_name,
                    rec.created_at.isoformat(),
                    rec.last_seen_at.isoformat(),
                ),
            )

    def get_session(self, token_hash: str) -> SessionRow | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        return None if row is None else _session_from_row(row)

    def touch_session(self, token_hash: str, now: datetime | None = None) -> None:
        """Refresh a session's ``last_seen_at`` (sliding idle window)."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
                ((now or utcnow()).isoformat(), token_hash),
            )

    def delete_session(self, token_hash: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        return cur.rowcount > 0

    def delete_sessions_for_user(self, username: str) -> int:
        """Delete every session belonging to ``username``. Returns the count
        removed.

        Used on a password change: the point of changing a password is to
        revoke access someone else may already have, and a session token
        outlives the password it was issued against unless it is explicitly
        dropped. See web/auth.py's BasicAuthenticator.change_password."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        return cur.rowcount

    # -- API tokens (see web/api_tokens.py) ---------------------------------------

    def insert_api_token(self, rec: ApiTokenRow) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO api_tokens (id, name, token_hash, scope, created_by,"
                    " created_at, expires_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        rec.id,
                        rec.name,
                        rec.token_hash,
                        rec.scope,
                        rec.created_by,
                        rec.created_at.isoformat(),
                        _iso(rec.expires_at),
                        _iso(rec.last_used_at),
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise StoreError(f"an API token named {rec.name!r} already exists") from exc

    def get_api_token(self, token_hash: str) -> ApiTokenRow | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM api_tokens WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        return None if row is None else _api_token_from_row(row)

    def list_api_tokens(self) -> list[ApiTokenRow]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM api_tokens ORDER BY name").fetchall()
        return [_api_token_from_row(r) for r in rows]

    def touch_api_token(self, token_id: str, now: datetime) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE api_tokens SET last_used_at = ? WHERE id = ?", (now.isoformat(), token_id)
            )

    def delete_api_token(self, token_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM api_tokens WHERE id = ?", (token_id,))
        return cur.rowcount > 0

    # -- login throttling (see web/auth.py's LoginThrottle) ---------------------

    def get_login_attempts(self, scope: str) -> tuple[int, datetime] | None:
        """``(failures, last_failed_at)`` for ``scope``, or None if it has a
        clean record."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT failures, last_failed_at FROM login_attempts WHERE scope = ?",
                (scope,),
            ).fetchone()
        if row is None:
            return None
        return int(row["failures"]), datetime.fromisoformat(row["last_failed_at"])

    def record_login_failure(self, scope: str, now: datetime | None = None) -> int:
        """Increment ``scope``'s failure count and return the new total."""
        stamp = (now or utcnow()).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO login_attempts (scope, failures, first_failed_at, last_failed_at)
                VALUES (?, 1, ?, ?)
                ON CONFLICT(scope) DO UPDATE SET
                    failures = failures + 1,
                    last_failed_at = excluded.last_failed_at
                """,
                (scope, stamp, stamp),
            )
            row = conn.execute(
                "SELECT failures FROM login_attempts WHERE scope = ?", (scope,)
            ).fetchone()
        return int(row["failures"])

    def clear_login_attempts(self, scope: str) -> None:
        """Wipe ``scope``'s record — called on a successful login."""
        with self._connect() as conn:
            conn.execute("DELETE FROM login_attempts WHERE scope = ?", (scope,))

    def purge_login_attempts(self, cutoff: datetime) -> int:
        """Drop throttle records untouched since ``cutoff``, so the table
        doesn't accumulate one row per address seen forever."""
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM login_attempts WHERE last_failed_at < ?", (cutoff.isoformat(),)
            )
        return cur.rowcount

    def purge_idle_sessions(self, cutoff: datetime) -> int:
        """Delete sessions not seen since ``cutoff``. Returns the count removed."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM sessions WHERE last_seen_at < ?", (cutoff.isoformat(),))
        return cur.rowcount


def _iso(dt: datetime | None) -> str | None:
    return None if dt is None else dt.isoformat()


def _dt(value: str | None) -> datetime | None:
    return None if value is None else datetime.fromisoformat(value)


def _job_from_row(row: sqlite3.Row) -> JobRecord:
    return JobRecord(
        id=row["id"],
        kind=row["kind"],
        target=row["target"],
        environment=row["environment"],
        username=row["username"],
        params=json.loads(row["params"]),
        status=JobStatus(row["status"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        started_at=_dt(row["started_at"]),
        finished_at=_dt(row["finished_at"]),
        error=row["error"],
        cancel_requested=bool(row["cancel_requested"]),
        install_log=row["install_log"],
        install_log_path=row["install_log_path"],
        status_text=row["status_text"],
        locks=[Lock.from_json(pair) for pair in json.loads(row["locks"])],
    )


def _environment_from_row(row: sqlite3.Row) -> EnvironmentRow:
    return EnvironmentRow(
        name=row["name"],
        created_at=datetime.fromisoformat(row["created_at"]),
        credential_storage_enabled=bool(row["credential_storage_enabled"]),
        is_mds=bool(row["is_mds"]),
        api_only=bool(row["api_only"]),
        skip_verify_by_default=bool(row["skip_verify_by_default"]),
        flight_checks_default=json.loads(row["flight_checks_default"]),
    )


def _session_from_row(row: sqlite3.Row) -> SessionRow:
    return SessionRow(
        token_hash=row["token_hash"],
        username=row["username"],
        display_name=row["display_name"],
        created_at=datetime.fromisoformat(row["created_at"]),
        last_seen_at=datetime.fromisoformat(row["last_seen_at"]),
    )


def _api_token_from_row(row: sqlite3.Row) -> ApiTokenRow:
    return ApiTokenRow(
        id=row["id"],
        name=row["name"],
        token_hash=row["token_hash"],
        scope=row["scope"],
        created_by=row["created_by"],
        created_at=datetime.fromisoformat(row["created_at"]),
        expires_at=_dt(row["expires_at"]),
        last_used_at=_dt(row["last_used_at"]),
    )


def _env_host_from_row(row: sqlite3.Row) -> EnvHostRow:
    return EnvHostRow(
        id=row["id"],
        environment=row["environment"],
        name=row["name"],
        address=row["address"],
        role=row["role"],
        ssh_port=row["ssh_port"],
        ssh_user=row["ssh_user"],
        notes=row["notes"],
        credential_set_id=row["credential_set_id"],
        mgmt_api_context=row["mgmt_api_context"],
    )


def _firewall_from_row(row: sqlite3.Row) -> FirewallRow:
    return FirewallRow(
        id=row["id"],
        environment=row["environment"],
        name=row["name"],
        address=row["address"],
        role=row["role"],
        ssh_port=row["ssh_port"],
        ssh_user=row["ssh_user"],
        notes=row["notes"],
        credential_set_id=row["credential_set_id"],
        cluster_name=row["cluster_name"],
        mds_domain=row["mds_domain"],
        tags=json.loads(row["tags"]),
    )


def _server_state_from_row(row: sqlite3.Row) -> ServerStateRow:
    return ServerStateRow(
        environment=row["environment"],
        host=row["host"],
        version=row["version"],
        jhf=row["jhf"],
        agent_build=row["agent_build"],
        checked_at=datetime.fromisoformat(row["checked_at"]),
        installable=json.loads(row["installable"]),
        cluster_role=row["cluster_role"],
        installed=json.loads(row["installed"]),
        ping_ok=None if row["ping_ok"] is None else bool(row["ping_ok"]),
    )


def _package_from_row(row: sqlite3.Row) -> PackageRecord:
    return PackageRecord(
        id=row["id"],
        filename=row["filename"],
        sha1=row["sha1"],
        sha256=row["sha256"],
        size=row["size"],
        created_at=datetime.fromisoformat(row["created_at"]),
        expires_at=_dt(row["expires_at"]),
        direct_base_version=row["direct_base_version"],
        take_number=row["take_number"],
        category=row["category"],
        arch=row["arch"],
        compatibility_note=row["compatibility_note"],
    )


def _credential_set_from_row(row: sqlite3.Row) -> CredentialSetRow:
    return CredentialSetRow(
        id=row["id"],
        environment=row["environment"],
        name=row["name"],
        ssh_username=row["ssh_username"],
        ssh_password_ct=row["ssh_password_ct"],
        ssh_private_key_ct=row["ssh_private_key_ct"],
        expert_password_ct=row["expert_password_ct"],
        api_key_ct=row["api_key_ct"],
        is_default=bool(row["is_default"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )
