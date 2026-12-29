"""CPUSE-local patching service — one host at a time, over SSH.

Glues inventory + credential store + package store + CPUSE wrapper + job runner
into the operations the web UI exposes per host. Serves both management
servers and firewalls identically (see HostConnector.patchable_host) — the
CPUSE mechanics below don't care which kind of Gaia host they're talking to:

- **detect**        — live `show installer packages` (source of truth for the UI)
- **import**        — checks free disk space on `/var/log` (3x the package
  size) and `/` (2x) before doing anything else — `df -Pk`, fails the job
  closed with PreCheckError if either falls short (operator-specified,
  2026-07-23). A shortfall down to 1.5x the package's own size can be
  overridden by the operator — the job fails with the shortfall in its log and
  the Jobs tab offers "Retry with override", which resubmits through
  retry_import_with_override; the retried job re-verifies rather than trusting
  the flag blindly; below 1.5x there is no override, ever
  (operator-specified, 2026-07-24) — then SFTPs the package to
  a temp path on the host, verifies its
  sha1 on the host itself (catches a corrupted/truncated transfer before
  `installer import` ever touches it), `installer import local`, then remove
  the temp copy. `installer import local` returns before CPUSE has actually
  finished importing (it processes the file asynchronously — "determining
  package type" → "examining the file" → ...) — removing the temp file right
  after the command returns raced that and produced a job that reported
  success while CPUSE itself then failed with "package file is missing"
  (observed 2026-07-22). So: poll `show installer packages imported` until
  the package actually appears before cleaning up and declaring the job
  successful — matching by filename *or* by the version+Take pair read out
  of the package's own hf.config (see hfconfig.py), since CPUSE renders some
  package types (JHFs) as a human-readable string with no relation to the
  uploaded filename (e.g. "R82.10 Jumbo Hotfix Accumulator Take 24"). If it
  still hasn't shown up after `import_verify_attempts * import_verify_delay`
  (default 30 * 10s = 5 minutes — this can genuinely take a while), the job
  finishes as TIMED_OUT rather than FAILED: CPUSE may still be working, so
  this isn't a verdict. The temp copy is left in place either way. The Jobs
  tab offers a manual "Check status" recheck on a TIMED_OUT import job
  (`PatchingService.recheck_import`) — one more live look at `show installer
  packages imported`; if it now shows up, the job is resolved to SUCCEEDED,
  the temp copy is cleaned up, and detected state is refreshed, same as the
  automatic path. If not, the job stays TIMED_OUT for another try later.
- **import_cloud**  — direct the host to fetch + import a package from Check
  Point's cloud repository by identifier; no local file involved
- **install**        — optional `installer verify`, then `installer install`, then
  poll `show installer package <id>` until its Status line shows Installed —
  `installer install` returns before the install actually finishes (same
  asynchronous pattern as import), and can report success while the install
  is still running or has genuinely failed and never left "Imported"
  (observed 2026-07-22). Reboot-required packages drop the SSH session
  partway through polling — expected, not a failure — so a dropped
  connection there reconnects and keeps waiting instead of failing closed.
  Once Status shows real progress (a percentage), the attempts budget is
  dropped and polling continues unbounded until it completes. CPUSE's
  "Installation log" field, once available, names a path on the host — that
  file's actual *content* is fetched over the same connection and saved on
  the job record (`JobRecord.install_log`), since a bare path is worthless
  once CPUSE rotates or deletes the file. The Jobs tab renders it collapsed
  under the job row.

Both import paths, and install, refresh and cache detected state (version/JHF/
agent build/packages ready to install) right after succeeding — so the UI
reflects the change without a separate manual Refresh. Best-effort: a refresh
hiccup here is a warning, not a job failure, since the underlying operation
already succeeded.

Each mutating operation runs as a background job (a web click enqueues and
returns). Blocking SSH work runs in a worker thread via ``asyncio.to_thread``.
Install may reboot the host, so it additionally requires an explicit operator
confirmation flag — full HA-peer gating arrives with checks.py.
"""

from __future__ import annotations

import asyncio
import posixpath
import re
import shlex
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from .. import netcheck
from ..clusterxl import ClusterMemberState
from ..cpuse import (
    CPUSE,
    DEFAULT_STAGING_DIR,
    PackageScope,
    PackageState,
    summarize_jumbo,
)
from ..cpuse import extract_take as cpuse_extract_take
from ..cpuse import extract_version as cpuse_extract_version
from ..credentials import CredentialBundle, JobCredentialVault
from ..deployment_agent import is_da_package
from ..errors import (
    CPUSEError,
    JobError,
    OrchestratorError,
    PackageError,
    PreCheckError,
    TransportError,
)
from ..flightcheck import FlightCheck
from ..hfconfig import HfConfig, extract_hf_config
from ..inventory import Host
from ..jobs import JobCancelled, JobContext, JobRunner, JobTimedOut
from ..packages import PackageStore
from ..store import JobRecord, JobStatus, ServerStateRow, Store, utcnow
from .common import (
    ClientFactory,
    EnvironmentRegistry,
    HostConnector,
    ProgressReporter,
    Transport,
    format_bytes,
    job_run_credentials,
    ping_host,
    probe_ssh_port,
    remote_free_bytes,
    submit_host_job,
    verify_uploaded_file,
)
from .flight_ops import (
    SETTLE_POLL_INTERVAL,
    SETTLE_TIMEOUT,
    Baseline,
    checks_for_host,
    job_checks,
    post_flight,
    pre_flight,
)

__all__ = [
    "JOB_IMPORT",
    "JOB_IMPORT_CLOUD",
    "JOB_INSTALL",
    "JOB_UNINSTALL",
    "ClientFactory",
    "DiskSpaceCheck",
    "EnvironmentRegistry",
    "HostConnector",
    "PatchingService",
    "ProgressReporter",
    "Transport",
]

JOB_IMPORT = "cpuse.import"
JOB_IMPORT_CLOUD = "cpuse.cloudimport"
JOB_INSTALL = "cpuse.install"
JOB_UNINSTALL = "cpuse.uninstall"

# Generous cap on captured install-log content — CPUSE logs are normally KBs,
# this just bounds a pathological case from bloating the DB / archive file.
_INSTALL_LOG_MAX_BYTES = 2 * 1024 * 1024
# Where CPUSE writes its per-install logs (install_<product>_<name>_<n>.log).
_CPUSE_INSTALL_LOG_DIR = "/opt/CPInstLog"


_BOOT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _read_boot_id(client: Transport) -> str | None:
    """The kernel's per-boot id, which changes on every reboot — proof that a
    host rebooted, where "it stopped answering for a while" is only a hint.
    Best-effort: None when it can't be read (no expert password, odd shell
    output), and the caller falls back to having seen the host go down."""
    try:
        result = client.run_bash("cat /proc/sys/kernel/random/boot_id")
    except OrchestratorError:
        return None
    if not result.ok:
        return None
    m = _BOOT_ID_RE.search(result.stdout.lower())
    return m.group(0) if m else None


def _usable_log_path(path: str | None) -> bool:
    """An absolute path, not CPUSE's "N/A" placeholder or an empty field."""
    path = (path or "").strip()
    return bool(path) and path.upper() != "N/A" and path.startswith("/")


# Pre-import disk space requirements, as a multiple of the package's own size
# (operator-specified, 2026-07-23). /var/log is where the package stages and
# CPUSE needs headroom there for its own extraction/processing; / needs
# enough for CPUSE's bookkeeping during import.
_DISK_CHECK_PATHS = (("/var/log", 3), ("/", 2))

# Below this fraction of the package's own size, a disk-space shortfall can
# never be overridden — regardless of which path/multiplier triggered it
# (operator-specified, 2026-07-24). Above it but still short of the full
# requirement, the UI may offer the operator a way to proceed anyway.
_MIN_OVERRIDE_MULTIPLIER = 1.5

# Stable tail on the "short on space but overridable" job error. The Jobs tab
# matches it to decide whether to offer "Retry with override" (app.js's
# LOW_SPACE_OVERRIDABLE_RE — keep the two in step). A marker in the message
# rather than a field on JobRecord because the failure is already carried to
# the browser as job.error, and a job's params are fixed at submit time.
LOW_SPACE_OVERRIDABLE = "so this can be overridden if you choose to proceed anyway"


def _is_imported_now(cpuse: CPUSE, package_filename: str, hf_config: HfConfig | None) -> bool:
    """One live `show installer packages imported` look for the given
    package. A candidate matches if *either* its identifier is (or contains
    the stem of) the uploaded filename, *or* — since CPUSE renders some
    package types (JHFs) as a human-readable string unrelated to the
    filename, e.g. "R82.10 Jumbo Hotfix Accumulator Take 24" — its
    identifier's own version+Take equal the ones recorded in the package's
    hf.config. Either check alone can mismatch depending on the package
    type, so both run and either is sufficient. Shared by
    PatchingService._wait_until_imported (polling) and .recheck_import (a
    single manual check after a timeout)."""
    stem = package_filename.rsplit(".", 1)[0]
    expect_version = hf_config.direct_base_version if hf_config else None
    expect_take = hf_config.take_number if hf_config else None
    for pkg in cpuse.list_packages(PackageScope.IMPORTED):
        if pkg.identifier == package_filename or stem in pkg.identifier:
            return True
        if (
            expect_version is not None
            and expect_take is not None
            and cpuse_extract_version(pkg.identifier) == expect_version
            and cpuse_extract_take(pkg.identifier) == expect_take
        ):
            return True
    return False


def _filename_matches_display_name(filename: str, display_name: str) -> bool:
    """Does ``filename`` (a package file this tool uploaded) name the same
    package CPUSE is listing as ``display_name``? Same two tests
    ``_package_is_imported`` uses in the other direction — filename stem, then
    version+take — so both directions agree on what "the same package" means."""
    stem = filename.rsplit(".", 1)[0]
    if stem and stem in display_name:
        return True
    version = cpuse_extract_version(display_name)
    take = cpuse_extract_take(display_name)
    return (
        version is not None
        and take is not None
        and cpuse_extract_version(filename) == version
        and cpuse_extract_take(filename) == take
    )


# CPUSE keeps each imported package in its own directory under here — named
# CheckPoint#CPUpdates#...#<take> — with the real package file inside it
# (observed on live gear 2026-08-27)::
#
#   /var/log/CPda/repository/
#       CheckPoint#CPUpdates#All#6.0#5#6#BUNDLE_R82_10_JUMBO_HF_MAIN#40/
#           Check_Point_R82_10_jumbo_hf_main_Bundle_T40_FULL.tgz
#
# Those directories are mode 0700 and root-owned, so reading them needs expert.
_CPDA_REPOSITORY = "/var/log/CPda/repository"

# Anything reading a file name out of shell output has to assume it may arrive
# decorated: these sessions run under a pty, so a colourising `ls` (Gaia's
# default alias) wraps every name in SGR sequences. A stray "\x1b[0m" on the end
# of a package name is invisible in a log and fails much later, as a control-
# character rejection from _check_id (observed 2026-08-27).
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _on_box_package_files(client: object, ctx: JobContext) -> list[str]:
    """Real package file names CPUSE is holding on this host.

    This is the authoritative answer to "what is this package actually called?"
    — it comes from the box, so it holds for packages imported before this tool
    existed, imported by another operator, or whose own import record has since
    been pruned or wiped.

    Best-effort by design: a host whose repository lives elsewhere, or a job
    without expert escalation (uninstall does not require it), simply
    contributes no candidates instead of failing.
    """
    run_bash = getattr(client, "run_bash", None)
    if run_bash is None:
        return []
    # `find`, not `ls`: these sessions run under a pty, so `ls` decides it is
    # talking to a terminal and colourises — the name came back as
    # "...FULL.tgz\x1b[0m" and was then rejected for containing control
    # characters (live gear, 2026-08-27). find never colourises. _strip_ansi
    # below stays as a second line of defence rather than trusting that.
    try:
        result = run_bash(
            f"find {shlex.quote(_CPDA_REPOSITORY)} -mindepth 2 -maxdepth 2 -type f "
            r"\( -name '*.tgz' -o -name '*.tar' \) 2>/dev/null"
        )
    except OrchestratorError as exc:
        ctx.log(f"could not read the CPUSE repository: {exc}", level="warning")
        return []
    names: list[str] = []
    for line in result.stdout.splitlines():
        name = _strip_ansi(line).strip().rsplit("/", 1)[-1]
        if name and name not in names:
            names.append(name)
    return names


def _uploaded_filenames(store: Store, environment: str, host_name: str) -> list[str]:
    """Package files this tool imported onto ``host_name``, newest first, read
    back out of the import jobs' own params (recorded there since the feature
    existed — see ``submit_import``).

    A fallback behind ``_on_box_package_files``, not a substitute for it: this
    record is destroyed by ``deploy.sh --reset``, prunable by job retention,
    and absent entirely for anything imported outside this tool — while the
    package itself stays on the firewall. Observed 2026-08-27: a Jumbo this
    tool had genuinely uploaded was unresolvable from history alone because the
    dev host's database had been wiped in between.
    """
    names: list[str] = []
    for job in store.list_jobs(
        kinds=[JOB_IMPORT],
        targets=[host_name],
        environments=[environment],
        statuses=[JobStatus.SUCCEEDED],
        limit=200,
    ):
        name = job.params.get("package")
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return names


def resolve_cpuse_handle(package_id: str, candidates: Sequence[str]) -> str:
    """The identifier to put on a clish ``installer``/``show installer package``
    command line for ``package_id``, given the package file names known for
    this host.

    CPUSE lists some packages under a friendly DISPLAY NAME full of spaces —
    "R82.10 Jumbo Hotfix Accumulator Recommended Jumbo Take 40" — and others
    under their file name, with no relation to how the package got there: the
    same host shows both forms in one ``show installer packages all``. The
    friendly form is what reaches the UI's picker, and clish will not take it:
    it splits the command line on whitespace and uses the first token, so the
    box answers ``Could not find package R82.10`` even when the whole name is
    double-quoted (live gear, 2026-08-27). Its own error names what it does
    accept — the package file name, or the number from ``installer install``'s
    TAB-completion list.

    This resolves the file name. The number is only reachable through
    interactive TAB completion, and a positional index is not a thing to feed a
    command that reboots a firewall.

    An identifier with no whitespace is already usable and passes straight
    through — for those, CPUSE's display name IS the file name.
    """
    if not any(ch.isspace() for ch in package_id):
        return package_id
    for filename in candidates:
        if _filename_matches_display_name(filename, package_id):
            return filename
    first = package_id.split()[0]
    raise CPUSEError(
        f"{package_id!r} is a CPUSE display name, and clish cannot accept one as a "
        f"package argument — it splits on whitespace, so the host reports 'Could not "
        f"find package {first}'. No package file on this host matches it, so there is "
        "no usable identifier for it. Check that the package is still in CPUSE's "
        "repository on the host, and that this job could reach expert mode to read it."
    )


@dataclass
class DetectedState:
    """Live CPUSE state of one host, as the UI shows it."""

    host: str
    agent_build: str = ""
    packages: list[PackageState] = field(default_factory=list)
    cluster: ClusterMemberState | None = None
    # Whether the host answered ping from Convoy (netcheck.py); None = not tested.
    ping_ok: bool | None = None


# What every in-job refresh logs before it runs (refresh_in_job): the same
# full detect() the Refresh link runs, whichever job asks for it.
REFRESH_LOG_LINE = (
    "refreshing detected state (version, JHF, agent build, packages, cluster role, ping)"
)


@dataclass
class DiskSpaceCheck:
    """One required path's disk-space precheck result, measured against the
    package's own size. ``override_eligible`` is only meaningful when ``ok``
    is False — see _MIN_OVERRIDE_MULTIPLIER."""

    path: str
    multiplier: int
    available: int
    required: int
    ok: bool
    override_eligible: bool


class PatchingService:
    """Per-management-server CPUSE operations, across independent environments."""

    def __init__(
        self,
        *,
        registry: EnvironmentRegistry,
        packages: PackageStore,
        runner: JobRunner,
        vault: JobCredentialVault,
        store: Store,
        staging_dir: str = DEFAULT_STAGING_DIR,
        import_verify_attempts: int = 30,
        import_verify_delay: float = 10.0,
        install_verify_attempts: int = 30,
        install_verify_delay: float = 30.0,
        install_stall_seconds: float = 90.0,
        install_max_seconds: float = 14400.0,
        probe_reachable: Callable[[str, int], bool] | None = None,
        reboot_start_timeout: float = 600.0,
        reboot_poll_interval: float = 5.0,
        reboot_up_timeout: float = 1800.0,
        post_reboot_verify_timeout: float = 900.0,
        post_reboot_poll_interval: float = 15.0,
        flight_settle_timeout: float = SETTLE_TIMEOUT,
        flight_poll_interval: float = SETTLE_POLL_INTERVAL,
    ) -> None:
        self.runner = runner
        self.registry = registry
        self._packages = packages
        self._vault = vault
        self._store = store
        self._staging_dir = staging_dir
        # How long we're willing to poll `show installer packages imported`
        # for the just-uploaded package to actually show up, before giving up
        # (30 * 10s = 5 minutes) — see the module docstring for why this exists.
        self._import_verify_attempts = import_verify_attempts
        self._import_verify_delay = import_verify_delay
        # Installs commonly take several minutes, so poll less often but for
        # much longer (30 * 30s = 15 minutes) than import verification. But if
        # Status hasn't moved off "Imported" — i.e. the install never even
        # appears to have started — within install_stall_seconds, give up
        # early instead of waiting out the full 15 minutes.
        self._install_verify_attempts = install_verify_attempts
        self._install_verify_delay = install_verify_delay
        self._install_stall_seconds = install_stall_seconds
        self._install_max_seconds = install_max_seconds
        # A package whose detail says "Requires reboot: true" reads Installed
        # BEFORE CPUSE reboots the host, so Installed alone is not success:
        # _confirm_installed_after_reboot watches the host go down (within
        # reboot_start_timeout), come back (within reboot_up_timeout), then
        # logs in again and re-reads the package (within
        # post_reboot_verify_timeout — the Deployment Agent starts some time
        # after sshd does). The probe is TCP-connect to the SSH port, the
        # same "ping" the Spark install uses; injectable for tests.
        self._probe_reachable: Callable[[str, int], bool] = probe_reachable or probe_ssh_port
        self._reboot_start_timeout = reboot_start_timeout
        self._reboot_poll_interval = reboot_poll_interval
        self._reboot_up_timeout = reboot_up_timeout
        self._post_reboot_verify_timeout = post_reboot_verify_timeout
        self._post_reboot_poll_interval = post_reboot_poll_interval
        self._flight_settle_timeout = flight_settle_timeout
        self._flight_poll_interval = flight_poll_interval
        runner.register(JOB_IMPORT, self._import_job)
        runner.register(JOB_IMPORT_CLOUD, self._import_cloud_job)
        runner.register(JOB_INSTALL, self._install_job)
        runner.register(JOB_UNINSTALL, self._uninstall_job)

    # -- queries -----------------------------------------------------------------

    def management_servers(self, environment: str) -> list[Host]:
        return self.registry.get(environment).management_servers()

    def firewalls(self, environment: str) -> list[Host]:
        return self.registry.get(environment).firewalls()

    def assigned_credential(self, environment: str, host_name: str) -> str | None:
        """Name of the credential set assigned to a server, or None if unassigned."""
        return self.registry.get(environment).assigned_credential(host_name)

    def host_role(self, environment: str, host_name: str) -> str:
        """A host's inventory role, as its string value (e.g. "spark_firewall")
        — lets the web layer pick between this service's CPUSE-based detect()
        and SparkPatchingService's fw-ver-based one before committing to
        either's host-resolution/credential path."""
        return self.registry.get(environment).inventory.host(host_name).role.value

    def detect(
        self,
        environment: str,
        host_name: str,
        *,
        credentials: CredentialBundle | None = None,
    ) -> DetectedState:
        """Live-query CPUSE state. Blocking (SSH) — call via ``asyncio.to_thread``
        from async contexts. Always detected state, never assumed. Caches the
        result (see ``_cache_state``) so the servers list reflects it without
        a separate read."""
        connector = self.registry.get(environment)
        host = connector.patchable_host(host_name)
        creds = connector.require_credentials(host, credentials)
        client = connector.connect(host, creds)
        try:
            cpuse = CPUSE(client, shell=client.shell)
            agent_build = cpuse.agent_build()
            packages = cpuse.list_packages(PackageScope.ALL)
            imported_packages = cpuse.list_packages(PackageScope.IMPORTED)
            cluster = cpuse.cluster_state()
            ping_ok = self._cache_state(
                environment,
                host.name,
                agent_build,
                packages,
                cluster,
                imported_packages=imported_packages,
            )
            return DetectedState(
                host=host.name,
                agent_build=agent_build,
                packages=packages,
                cluster=cluster,
                ping_ok=ping_ok,
            )
        finally:
            client.close()

    def _cache_state(
        self,
        environment: str,
        host_name: str,
        agent_build: str,
        packages: list[PackageState],
        cluster: ClusterMemberState | None = None,
        *,
        imported_packages: list[PackageState] | None = None,
    ) -> bool | None:
        """Derive the UI's summary (version/JHF, packages ready to install)
        from detected packages and persist it — shared by ``detect()`` (an
        explicit Refresh) and both import job handlers (an automatic refresh
        right after a successful import, reusing the same open connection).

        ``installable`` identifiers come from ``imported_packages`` — a
        dedicated `show installer packages imported` query — rather than by
        filtering ``packages`` (the combined `show installer packages all`
        query used for the version summary and the installed list). CPUSE
        doesn't reliably render the same identifier for a package across the
        two scopes: some JHFs show a human-readable "R82.10 Jumbo Hotfix
        Accumulator Take 24" style name under `imported` but a bare filename
        under `all` (same quirk `_is_imported_now`/hf.config already work
        around for import confirmation — see the module docstring), and
        `installer verify`/`installer install` need the identifier exactly as
        `imported` scope renders it, since that's what those verbs actually
        recognize (operator-confirmed, 2026-07-31 — installs were issuing
        `installer verify` against the `all`-scoped identifier and failing).
        Falls back to filtering ``packages`` itself when no separate
        imported-scope list is supplied.

        Every refresh also pings the host from Convoy (``ping_host``) and
        stores the result with the rest; returned so callers can report it.
        """
        summary = summarize_jumbo(packages)
        installed = [p.identifier for p in packages if p.is_installed]
        if imported_packages is not None:
            installed_ids = set(installed)
            installable = [
                p.identifier for p in imported_packages if p.identifier not in installed_ids
            ]
        else:
            installable = [p.identifier for p in packages if p.is_imported and not p.is_installed]
        ping_ok = self._ping(environment, host_name)
        self._store.upsert_server_state(
            ServerStateRow(
                environment=environment,
                host=host_name,
                version=summary.version,
                jhf=summary.jhf,
                agent_build=agent_build,
                checked_at=utcnow(),
                installable=installable,
                cluster_role=cluster.role if cluster else None,
                installed=installed,
                ping_ok=ping_ok,
            )
        )
        return ping_ok

    def _ping(self, environment: str, host_name: str) -> bool | None:
        try:
            address = self.registry.get(environment).inventory.host(host_name).address
        except OrchestratorError:
            return None
        return ping_host(address)

    def refresh_in_job(
        self, ctx: JobContext, host_name: str, creds: CredentialBundle | None
    ) -> None:
        """The refresh every job runs on its target once it's done with it:
        the same full detect() as the Refresh link, on its own connection.
        Best-effort — a failure here is a warning, never the job's verdict."""
        ctx.log(REFRESH_LOG_LINE)
        try:
            detected = self.detect(ctx.job.environment, host_name, credentials=creds)
        except (OrchestratorError, OSError) as exc:
            ctx.log(f"could not refresh detected state: {exc}", level="warning")
            return
        ctx.log("detected state refreshed")
        ctx.log(
            netcheck.describe(detected.ping_ok),
            level="warning" if detected.ping_ok is False else "info",
        )

    # -- job submission ------------------------------------------------------------

    def submit_import(
        self,
        environment: str,
        host_name: str,
        package_filename: str,
        *,
        force_low_space: bool = False,
        credentials: CredentialBundle | None = None,
        triggered_by: str | None = None,
    ) -> JobRecord:
        """Enqueue: SFTP the stored package to the host + `installer import local`.
        ``force_low_space`` carries an operator's override past a disk-space
        shortfall a previous run of this same import already failed on and
        reported (see retry_import_with_override) — it's re-verified, not
        trusted blindly: the job's own _check_disk_space still fails closed
        below _MIN_OVERRIDE_MULTIPLIER, no override can cross that floor."""
        if is_da_package(package_filename):
            raise PackageError(
                f"{package_filename!r} is a Deployment Agent package — it isn't imported "
                "into CPUSE; use Upgrade Deployment Agent instead"
            )
        connector = self.registry.get(environment)
        host = connector.patchable_host(host_name)
        self._packages.path_for(package_filename)  # validates record + content file
        return submit_host_job(
            self.runner,
            self._vault,
            connector,
            host,
            JOB_IMPORT,
            store=self._store,
            params={"package": package_filename, "force_low_space": force_low_space},
            credentials=credentials,
            triggered_by=triggered_by,
            # disk check (df) + sha1 verify + temp-file cleanup are bash-native
            require_expert=True,
        )

    def submit_import_cloud(
        self,
        environment: str,
        host_name: str,
        package_id: str,
        *,
        credentials: CredentialBundle | None = None,
        triggered_by: str | None = None,
    ) -> JobRecord:
        """Enqueue: direct the host to fetch + `installer import` a package from
        Check Point's cloud repository by identifier. No local file or upload —
        the host needs outbound internet access."""
        connector = self.registry.get(environment)
        host = connector.patchable_host(host_name)
        return submit_host_job(
            self.runner,
            self._vault,
            connector,
            host,
            JOB_IMPORT_CLOUD,
            store=self._store,
            params={"package_id": package_id},
            credentials=credentials,
            triggered_by=triggered_by,
        )

    def submit_install(
        self,
        environment: str,
        host_name: str,
        package_id: str,
        *,
        confirmed: bool,
        verify_first: bool = True,
        flight_checks: Sequence[FlightCheck | str] = (),
        credentials: CredentialBundle | None = None,
        triggered_by: str | None = None,
    ) -> JobRecord:
        """Enqueue verify+install of an imported package. ``confirmed`` must be
        True — installs can reboot a management server; the UI collects an
        explicit operator confirmation, never a default. ``flight_checks``
        are run before and after, and compared (see flight_ops.py)."""
        if not confirmed:
            raise JobError(
                "install requires explicit confirmation — it may reboot the management server"
            )
        connector = self.registry.get(environment)
        host = connector.patchable_host(host_name)
        return submit_host_job(
            self.runner,
            self._vault,
            connector,
            host,
            JOB_INSTALL,
            store=self._store,
            params={
                "package_id": package_id,
                "verify_first": verify_first,
                "flight_checks": checks_for_host(flight_checks, host),
            },
            credentials=credentials,
            triggered_by=triggered_by,
            require_expert=True,  # install-log capture (cat) is bash-native
        )

    def submit_uninstall(
        self,
        environment: str,
        host_name: str,
        package_id: str,
        *,
        confirmed: bool,
        credentials: CredentialBundle | None = None,
        triggered_by: str | None = None,
    ) -> JobRecord:
        """Enqueue an uninstall of a currently-installed package. ``confirmed``
        must be True — uninstalling can revert the host to a prior version and
        may reboot it, the same blast radius as install; the UI collects an
        explicit operator confirmation (typing the host's name), never a
        default."""
        if not confirmed:
            raise JobError(
                "uninstall requires explicit confirmation — it may reboot the host and "
                "reverts it to a prior version"
            )
        connector = self.registry.get(environment)
        host = connector.patchable_host(host_name)
        return submit_host_job(
            self.runner,
            self._vault,
            connector,
            host,
            JOB_UNINSTALL,
            store=self._store,
            params={"package_id": package_id},
            credentials=credentials,
            triggered_by=triggered_by,
        )

    # -- job handlers (async wrappers over blocking SSH work) ----------------------

    async def _import_job(self, ctx: JobContext) -> None:
        await asyncio.to_thread(self._do_import, ctx)

    async def _import_cloud_job(self, ctx: JobContext) -> None:
        await asyncio.to_thread(self._do_import_cloud, ctx)

    async def _install_job(self, ctx: JobContext) -> None:
        await asyncio.to_thread(self._do_install, ctx)

    async def _uninstall_job(self, ctx: JobContext) -> None:
        await asyncio.to_thread(self._do_uninstall, ctx)

    def _do_import(self, ctx: JobContext) -> None:
        connector = self.registry.get(ctx.job.environment)
        host = connector.patchable_host(ctx.job.target or "")
        package = str(ctx.job.params["package"])
        force_low_space = bool(ctx.job.params.get("force_low_space", False))
        local_path = self._packages.path_for(package)
        local_size = local_path.stat().st_size
        expected_sha1 = self._packages.get(package).sha1
        hf_config = extract_hf_config(local_path)
        remote_path = posixpath.join(self._staging_dir, package)

        creds = job_run_credentials(connector, self._vault, ctx.job)
        client = connector.connect(host, creds)
        try:
            self._check_disk_space(client, local_size, ctx, override=force_low_space)

            ctx.log(f"uploading {package} ({local_size} bytes) to {host.name}:{remote_path}")
            reporter = ProgressReporter(ctx, local_size, cancellable=True)
            try:
                remote_size = client.put(str(local_path), remote_path, progress=reporter)
            except JobCancelled:
                ctx.log("cancelled during the file copy", level="warning")
                self._remove_partial_copy(client, remote_path, ctx)
                raise
            except (OrchestratorError, OSError):
                self._remove_partial_copy(client, remote_path, ctx)
                raise
            verify_uploaded_file(
                client,
                remote_path,
                remote_size=remote_size,
                expected_size=local_size,
                expected_sha1=expected_sha1,
                ctx=ctx,
            )

            ctx.raise_if_cancelled()  # last safe stop before mutating CPUSE state
            ctx.log("importing into CPUSE repository (installer import local)")
            cpuse = CPUSE(client, shell=client.shell)
            output = cpuse.import_local(remote_path)
            if output:
                ctx.log(f"installer import output:\n{output}")
            ctx.log(
                "import command returned — CPUSE processes it asynchronously, "
                "confirming via `show installer packages imported` before cleanup"
            )

            if not self._wait_until_imported(cpuse, package, hf_config, ctx):
                waited = self._import_verify_attempts * self._import_verify_delay
                raise JobTimedOut(
                    f"{package} still isn't listed by `show installer packages imported` "
                    f"after waiting {waited:.0f}s — NOT removing the temp copy at "
                    f"{remote_path}; CPUSE may still be processing it — use the Jobs tab's "
                    "Check status link to recheck, or verify CPUSE state on the host directly"
                )
            ctx.log("confirmed: package is listed as imported")

            # Best-effort: the import is confirmed, so a cleanup failure here
            # is a warning, not a job failure.
            cleanup = client.run_bash(f"rm -f {shlex.quote(remote_path)}")
            if cleanup.ok:
                ctx.log(f"removed temp copy {remote_path}")
            else:
                detail = cleanup.stderr.strip() or cleanup.stdout.strip()
                ctx.log(f"could not remove temp copy {remote_path}: {detail}", level="warning")

        finally:
            client.close()
        self.refresh_in_job(ctx, host.name, creds)

    @staticmethod
    def _remove_partial_copy(client: Transport, remote_path: str, ctx: JobContext) -> None:
        """Best-effort ``rm -f`` of an upload that didn't finish, so a cancelled
        or broken copy doesn't leave a partial package taking up space on the
        host. Never raises: the job's outcome is already decided."""
        try:
            result = client.run_bash(f"rm -f {shlex.quote(remote_path)}")
        except (OrchestratorError, OSError) as exc:
            ctx.log(f"could not remove the partial copy at {remote_path}: {exc}", level="warning")
            return
        if result.ok:
            ctx.log(f"removed the partial copy at {remote_path}")
        else:
            detail = result.stderr.strip() or result.stdout.strip()
            ctx.log(
                f"could not remove the partial copy at {remote_path}: {detail}", level="warning"
            )

    def _disk_space_report(self, client: Transport, local_size: int) -> list[DiskSpaceCheck]:
        """Measures free space on every required path against ``local_size``
        (the package's own size) — no upload, no CPUSE interaction. Feeds the
        job's fail-fast gate, _check_disk_space."""
        hard_floor = int(local_size * _MIN_OVERRIDE_MULTIPLIER)
        report = []
        for path, multiplier in _DISK_CHECK_PATHS:
            available = remote_free_bytes(client, path)
            required = local_size * multiplier
            ok = available >= required
            report.append(
                DiskSpaceCheck(
                    path=path,
                    multiplier=multiplier,
                    available=available,
                    required=required,
                    ok=ok,
                    override_eligible=(not ok) and available >= hard_floor,
                )
            )
        return report

    def _check_disk_space(
        self, client: Transport, local_size: int, ctx: JobContext, *, override: bool = False
    ) -> None:
        """Fail fast — before ever uploading — if the target doesn't have
        enough free space to import this package. A shortfall down to
        _MIN_OVERRIDE_MULTIPLIER (1.5x the package's own size) can be passed
        with ``override=True`` — the Jobs tab's "Retry with override" link,
        which resubmits this same import via retry_import_with_override.
        Below that floor there is no override — this always raises. Raises
        PreCheckError (never touches CPUSE state) whenever it fails closed.

        This runs INSIDE the import job (operator-directed, 2026-08-26) rather
        than as a synchronous pre-submit probe: the check needs SSH plus an
        expert-mode escalation, which is slow enough that doing it before the
        job existed left the operator watching a spinner with nothing on the
        Jobs tab, and surfaced failures as a browser alert instead of a job
        they could inspect."""
        # The operator is watching this on the Jobs tab now, and it is the
        # slowest thing that happens before anything visible does: an SSH
        # connect plus an expert-mode escalation before the first `df` returns.
        # Say so, rather than showing an idle job.
        ctx.set_status("checking disk space")
        ctx.log(
            f"checking free disk space for a {format_bytes(local_size)} package "
            f"({', '.join(p for p, _ in _DISK_CHECK_PATHS)})"
        )
        for check in self._disk_space_report(client, local_size):
            if check.ok:
                ctx.log(
                    f"disk space OK on {check.path}: {format_bytes(check.available)} available "
                    f"(need {format_bytes(check.required)}, {check.multiplier}x the package size)"
                )
                continue
            base = (
                f"not enough free space on {check.path} to import this package: "
                f"{format_bytes(check.available)} available, {format_bytes(check.required)} "
                f"required ({check.multiplier}x the {format_bytes(local_size)} package size)"
            )
            if not check.override_eligible:
                raise PreCheckError(
                    f"{base} — below {_MIN_OVERRIDE_MULTIPLIER}x the package size, so this "
                    "cannot be overridden — free up space and try again"
                )
            if not override:
                raise PreCheckError(
                    f"{base} — still at least {_MIN_OVERRIDE_MULTIPLIER}x the package size, "
                    f"{LOW_SPACE_OVERRIDABLE}"
                )
            ctx.log(f"{base} — proceeding anyway (operator override confirmed)", level="warning")

    def _wait_until_imported(
        self, cpuse: CPUSE, package_filename: str, hf_config: HfConfig | None, ctx: JobContext
    ) -> bool:
        """Poll `show installer packages imported` for the just-uploaded file,
        via ``_is_imported_now`` (also used by ``recheck_import`` for a single
        manual check after a timeout). The "still waiting" line is
        overwritten in place each attempt (``ctx.log(..., replace=...)``)
        rather than appended — a slow import can take dozens of attempts,
        and a hundred near-identical lines just buries the one that matters
        under scrolling; the operator still sees the current attempt count
        and a live timestamp, just as one line, not one per poll."""
        progress_seq: int | None = None
        for attempt in range(1, self._import_verify_attempts + 1):
            ctx.raise_if_cancelled()  # so Cancel works mid-poll
            if _is_imported_now(cpuse, package_filename, hf_config):
                return True
            if attempt < self._import_verify_attempts:
                event = ctx.log(
                    f"not yet listed as imported (check {attempt}/{self._import_verify_attempts}) "
                    "— waiting",
                    replace=progress_seq,
                )
                progress_seq = event.seq
                time.sleep(self._import_verify_delay)
        return False

    def retry_import_with_override(
        self,
        job_id: str,
        *,
        credentials: CredentialBundle | None = None,
        triggered_by: str | None = None,
    ) -> JobRecord:
        """Resubmit a FAILED import that fell short on disk space, carrying the
        operator's override — the Jobs tab's "Retry with override" link.

        Only offered (and only permitted) when the original failure was
        override-eligible, i.e. the host still had at least
        _MIN_OVERRIDE_MULTIPLIER x the package size free. Below that floor
        _check_disk_space raises regardless of the flag, so a forged call
        can't cross it either; this gate exists so the *link* can't be used to
        blanket-force any failed import.

        Returns a NEW job (the failed one stays as the audit record of why an
        override was needed) — unlike recheck_import, which resolves the
        original job in place because nothing was re-run there."""
        job = self._store.get_job(job_id)
        if job.kind != JOB_IMPORT:
            raise JobError(f"job {job_id!r} is not an import job (kind: {job.kind})")
        if job.status != JobStatus.FAILED:
            raise JobError(
                f"job {job_id!r} did not fail (status: {job.status.value}) — nothing to retry"
            )
        if LOW_SPACE_OVERRIDABLE not in (job.error or ""):
            raise JobError(
                f"job {job_id!r} did not fail on an overridable disk-space shortfall — "
                "there is nothing here an override would change"
            )
        return self.submit_import(
            job.environment,
            job.target or "",
            str(job.params["package"]),
            force_low_space=True,
            credentials=credentials,
            triggered_by=triggered_by,
        )

    def recheck_import(
        self, job_id: str, *, credentials: CredentialBundle | None = None
    ) -> JobRecord:
        """Manual one-shot recheck for an import job the automatic poll gave
        up on (TIMED_OUT) — the Jobs tab's "Check status" link. One more live
        `show installer packages imported` look: if the package now shows up,
        resolves the job to SUCCEEDED, removes the temp copy staged on the
        host, and refreshes cached state, matching the automatic path in
        _do_import. If it still doesn't, the job is left TIMED_OUT and the
        negative result is just logged — the operator can try again later.
        Blocking (SSH) — call via ``asyncio.to_thread`` from async contexts."""
        job = self._store.get_job(job_id)
        if job.kind != JOB_IMPORT:
            raise JobError(f"job {job_id!r} is not an import job (kind: {job.kind})")
        if job.status != JobStatus.TIMED_OUT:
            raise JobError(
                f"job {job_id!r} isn't timed out (status: {job.status.value}) — nothing to recheck"
            )

        connector = self.registry.get(job.environment)
        host = connector.patchable_host(job.target or "")
        # A confirmed import removes the staged temp copy via `rm -f` — bash-native.
        creds = connector.require_credentials(host, credentials, require_expert=True)
        package = str(job.params["package"])
        local_path = self._packages.path_for(package)
        hf_config = extract_hf_config(local_path)
        remote_path = posixpath.join(self._staging_dir, package)

        client = connector.connect(host, creds)
        try:
            cpuse = CPUSE(client, shell=client.shell)
            if not _is_imported_now(cpuse, package, hf_config):
                self._store.append_event(job_id, "manual check: still not listed as imported")
                return self._store.get_job(job_id)

            self._store.append_event(
                job_id, "manual check: confirmed package is listed as imported"
            )
            cleanup = client.run_bash(f"rm -f {shlex.quote(remote_path)}")
            if cleanup.ok:
                self._store.append_event(job_id, f"removed temp copy {remote_path}")
            else:
                detail = cleanup.stderr.strip() or cleanup.stdout.strip()
                self._store.append_event(
                    job_id, f"could not remove temp copy {remote_path}: {detail}", level="warning"
                )
            self._store.append_event(job_id, REFRESH_LOG_LINE)
            try:
                detected = self.detect(job.environment, host.name, credentials=creds)
            except (OrchestratorError, OSError) as exc:
                self._store.append_event(
                    job_id, f"could not refresh detected state: {exc}", level="warning"
                )
            else:
                self._store.append_event(job_id, "detected state refreshed")
                self._store.append_event(
                    job_id,
                    netcheck.describe(detected.ping_ok),
                    level="warning" if detected.ping_ok is False else "info",
                )
            self._store.finish_job(job_id, JobStatus.SUCCEEDED)
            return self._store.get_job(job_id)
        finally:
            client.close()

    def _do_import_cloud(self, ctx: JobContext) -> None:
        connector = self.registry.get(ctx.job.environment)
        host = connector.patchable_host(ctx.job.target or "")
        package_id = str(ctx.job.params["package_id"])

        creds = job_run_credentials(connector, self._vault, ctx.job)
        client = connector.connect(host, creds)
        try:
            ctx.log(f"importing {package_id} from Check Point's cloud (installer import)")
            cpuse = CPUSE(client, shell=client.shell)
            cpuse.import_cloud(package_id)
            ctx.log("import finished")
        finally:
            client.close()
        self.refresh_in_job(ctx, host.name, creds)

    def _do_install(self, ctx: JobContext) -> None:
        connector = self.registry.get(ctx.job.environment)
        host = connector.patchable_host(ctx.job.target or "")
        package_id = str(ctx.job.params["package_id"])
        verify_first = bool(ctx.job.params.get("verify_first", True))

        creds = job_run_credentials(connector, self._vault, ctx.job)
        client = connector.connect(host, creds)
        try:
            cpuse = CPUSE(client, shell=client.shell)
            # Resolved before anything runs: a display name reaches clish as
            # several arguments and is rejected, so failing here beats failing
            # after the verify has already gone through (resolve_cpuse_handle).
            package_id = self._cpuse_handle(ctx, package_id, client)
            if verify_first:
                ctx.log(f"verifying {package_id} (installer verify)")
                ctx.set_status("verifying")
                output = cpuse.verify(package_id)
                if output:
                    ctx.log(f"installer verify output:\n{output}")
                ctx.log("verify passed")
            baseline = pre_flight(client, job_checks(ctx.job), ctx)
            # Read before installing so a reboot afterwards can be proven, not
            # inferred from the host dropping off the network for a moment.
            boot_id_before = _read_boot_id(client)
            ctx.raise_if_cancelled()  # last safe stop; install may reboot the host
            ctx.log(f"installing {package_id} — host may reboot when this completes")
            # Covers the gap before CPUSE reports a percentage of its own: the
            # install command itself can sit for a while, and a blank Output
            # column there reads as nothing happening.
            ctx.set_status("installing")
            install_started = time.monotonic()
            output = cpuse.install(package_id)
            if output:
                ctx.log(f"installer install output:\n{output}")
            ctx.log(
                "install command returned — CPUSE installs asynchronously, confirming "
                "via `show installer package` before declaring success"
            )
        finally:
            client.close()

        installed, last_detail = self._wait_until_installed(connector, host, creds, package_id, ctx)
        log_path: str | None = last_detail.installation_log
        if not installed and not _usable_log_path(log_path):
            # A rolled-back install is when the log matters most, and the
            # package detail may not name it then. Find the one CPUSE wrote
            # during this job instead.
            log_path = self._find_recent_install_log(
                connector, host, creds, time.monotonic() - install_started, ctx
            )
        if not installed:
            if log_path:
                self._capture_install_log(connector, host, creds, log_path, ctx)
            raise CPUSEError(
                f"{package_id} does not show as Installed via `show installer package "
                f"{package_id}` after waiting (last status: {last_detail.status!r}) — check "
                "CPUSE state on the host; the install may have failed, still be in progress, "
                f"or be waiting on a reboot. Last known detail:\n{last_detail.raw}"
            )
        ctx.log(f"package reports installed (status: {last_detail.status!r})")

        if last_detail.requires_reboot is not True:
            if last_detail.requires_reboot is None:
                ctx.log(
                    "the package detail does not say whether it requires a reboot — "
                    "not waiting for one",
                    level="warning",
                )
            if log_path:
                self._capture_install_log(connector, host, creds, log_path, ctx)
            ctx.log("confirmed: package is installed")
            self.refresh_in_job(ctx, host.name, creds)
            self._post_flight(connector, host, creds, baseline, ctx)
            return

        # Installed is reported BEFORE CPUSE reboots the host, so it is not
        # success yet: a host that pings back right then has simply not gone
        # down. Watch the reboot happen, log in again and check once more.
        ctx.log(
            "the package requires a reboot — waiting for the host to reboot, then "
            "logging in again to confirm it still shows as installed"
        )
        try:
            self._confirm_installed_after_reboot(
                connector, host, creds, package_id, boot_id_before, ctx
            )
        finally:
            # After the wait, not before: the log is still on disk after the
            # reboot, and reading it first raced the host going down.
            if log_path:
                self._capture_install_log(connector, host, creds, log_path, ctx)

        self.refresh_in_job(ctx, host.name, creds)
        self._post_flight(connector, host, creds, baseline, ctx)

    def _post_flight(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        baseline: Baseline,
        ctx: JobContext,
    ) -> None:
        post_flight(
            lambda: connector.connect(host, creds),
            baseline,
            ctx,
            settle_timeout=self._flight_settle_timeout,
            poll_interval=self._flight_poll_interval,
        )

    def _confirm_installed_after_reboot(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        package_id: str,
        boot_id_before: str | None,
        ctx: JobContext,
    ) -> PackageState:
        """Wait for the reboot a reboot-required package triggers, log in
        again once the host is back, and re-read `show installer package`:
        only Installed AFTER a reboot is success. A reboot counts when the
        kernel boot id changed (read before install), or, when either boot id
        could not be read, when the host was seen going down. Not seeing one
        is JobTimedOut, not a failure verdict: CPUSE may reboot later, and the
        package is not active until it does."""
        try:
            ctx.set_status("waiting for reboot")
            if self._already_rebooted(connector, host, creds, boot_id_before):
                # The install poll can lose contact mid-reboot and read
                # Installed once the host is back; waiting for it to go down
                # again would only run out the clock.
                ctx.log(f"{host.name} has already rebooted since the install (boot id changed)")
                went_down = True
            else:
                went_down = self._wait_until_down(host, ctx)
            if went_down:
                ctx.set_status("waiting for host to respond")
                self._wait_until_up(host, ctx)
            ctx.set_status("logging in again")
            return self._verify_after_reboot(
                connector, host, creds, package_id, boot_id_before, went_down, ctx
            )
        finally:
            ctx.set_status(None)

    def _already_rebooted(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        boot_id_before: str | None,
    ) -> bool:
        """True only when a fresh login reads a boot id different from the
        pre-install one. Any failure (host going down right now, no boot id)
        is False: _wait_until_down then sees it go down or times out."""
        if boot_id_before is None:
            return False
        try:
            client = connector.connect(host, creds)
        except OrchestratorError:
            return False
        try:
            boot_id = _read_boot_id(client)
        finally:
            client.close()
        return boot_id is not None and boot_id != boot_id_before

    def _wait_until_down(self, host: Host, ctx: JobContext) -> bool:
        """True once the host stops answering on its SSH port, False if it is
        still answering after reboot_start_timeout."""
        deadline = time.monotonic() + self._reboot_start_timeout
        progress_seq: int | None = None
        while True:
            if not self._probe_reachable(host.address, host.ssh_port):
                ctx.log(f"{host.name} stopped responding — rebooting")
                return True
            if time.monotonic() >= deadline:
                ctx.log(
                    f"{host.name} was still responding {self._reboot_start_timeout:.0f}s "
                    "after the package reported installed — checking whether it rebooted "
                    "without being seen going down",
                    level="warning",
                )
                return False
            ctx.raise_if_cancelled()
            event = ctx.log(f"waiting for {host.name} to reboot", replace=progress_seq)
            progress_seq = event.seq
            time.sleep(self._reboot_poll_interval)

    def _wait_until_up(self, host: Host, ctx: JobContext) -> None:
        deadline = time.monotonic() + self._reboot_up_timeout
        attempt = 0
        progress_seq: int | None = None
        while True:
            attempt += 1
            if self._probe_reachable(host.address, host.ssh_port):
                ctx.log(f"{host.name} is responding again (attempt {attempt})")
                return
            if time.monotonic() >= deadline:
                raise JobTimedOut(
                    f"{host.name} did not respond within {self._reboot_up_timeout:.0f}s of "
                    "going down for the post-install reboot — it may still be booting, or "
                    "may have failed to come back up; check it directly"
                )
            ctx.raise_if_cancelled()
            event = ctx.log(
                f"waiting for {host.name} to respond (attempt {attempt})", replace=progress_seq
            )
            progress_seq = event.seq
            time.sleep(self._reboot_poll_interval)

    def _verify_after_reboot(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        package_id: str,
        boot_id_before: str | None,
        went_down: bool,
        ctx: JobContext,
    ) -> PackageState:
        """Log in again (sshd, then the Deployment Agent, come up some time
        after the host answers on its port, so both are retried until
        post_reboot_verify_timeout), prove the reboot happened, then require
        Installed from `show installer package`."""
        deadline = time.monotonic() + self._post_reboot_verify_timeout
        progress_seq: int | None = None
        reboot_confirmed = False
        detail: PackageState | None = None
        last_error: Exception | None = None
        while True:
            client: Transport | None = None
            try:
                client = connector.connect(host, creds)
                if not reboot_confirmed:
                    boot_id_after = _read_boot_id(client)
                    if boot_id_before is not None and boot_id_after is not None:
                        rebooted = boot_id_after != boot_id_before
                        how = "its boot id changed"
                    else:
                        rebooted = went_down
                        how = "it went down and came back (boot id unreadable)"
                    if not rebooted:
                        raise JobTimedOut(
                            f"{package_id} requires a reboot, but {host.name} has not "
                            "rebooted since the install — the package is not active until "
                            "it does. Check the host: CPUSE may still reboot it, or it may "
                            "need a manual reboot."
                        )
                    ctx.log(f"logged in to {host.name} again: it rebooted ({how})")
                    reboot_confirmed = True
                    ctx.set_status("verifying after reboot")
                detail = CPUSE(client, shell=client.shell).package_detail(package_id)
                if detail.is_installed:
                    ctx.log(
                        f"confirmed after reboot: {package_id} is installed "
                        f"(status: {detail.status!r})"
                    )
                    return detail
                last_error = None
            except (TransportError, CPUSEError) as exc:
                last_error = exc
            finally:
                if client is not None:
                    client.close()
            if time.monotonic() >= deadline:
                if not reboot_confirmed:
                    raise JobTimedOut(
                        f"could not log in to {host.name} within "
                        f"{self._post_reboot_verify_timeout:.0f}s of it responding after "
                        f"the reboot — last error: {last_error}"
                    )
                status = detail.status if detail is not None else "unreadable"
                raise CPUSEError(
                    f"after the reboot, {package_id} does not show as Installed via `show "
                    f"installer package {package_id}` (last status: {status!r}"
                    + (f", last error: {last_error}" if last_error else "")
                    + ") — the install may have been rolled back during boot; check "
                    "CPUSE state and the installation log on the host"
                    + (f". Last known detail:\n{detail.raw}" if detail is not None else "")
                )
            ctx.raise_if_cancelled()
            waiting = (
                f"not readable yet: {last_error}"
                if last_error is not None
                else f"status {detail.status!r}"
                if detail is not None
                else "waiting"
            )
            event = ctx.log(
                f"after the reboot, {package_id} — {waiting}; retrying",
                replace=progress_seq,
            )
            progress_seq = event.seq
            time.sleep(self._post_reboot_poll_interval)

    def _cpuse_handle(self, ctx: JobContext, package_id: str, client: object) -> str:
        """resolve_cpuse_handle for a running job, saying so in the job log when
        the operator's chosen display name had to be swapped for a file name —
        the two look nothing alike, and every later log line names the handle.

        Candidates come from the host first and this tool's own import history
        second: the box knows about packages our records never saw or no longer
        remember."""
        if not any(ch.isspace() for ch in package_id):
            return package_id  # already usable — don't pay for a repository read
        candidates = _on_box_package_files(client, ctx) + _uploaded_filenames(
            self._store, ctx.job.environment, ctx.job.target or ""
        )
        handle = resolve_cpuse_handle(package_id, candidates)
        if handle != package_id:
            ctx.log(
                f"{package_id!r} is a CPUSE display name, which clish will not accept — "
                f"using the file name this tool imported for it: {handle!r}"
            )
        return handle

    def _do_uninstall(self, ctx: JobContext) -> None:
        connector = self.registry.get(ctx.job.environment)
        host = connector.patchable_host(ctx.job.target or "")
        package_id = str(ctx.job.params["package_id"])

        creds = job_run_credentials(connector, self._vault, ctx.job)
        client = connector.connect(host, creds)
        try:
            cpuse = CPUSE(client, shell=client.shell)
            package_id = self._cpuse_handle(ctx, package_id, client)
            ctx.raise_if_cancelled()  # last safe stop; uninstall may reboot the host
            ctx.log(f"uninstalling {package_id} — host may reboot when this completes")
            ctx.set_status("uninstalling")
            output = cpuse.uninstall(package_id)
            if output:
                ctx.log(f"installer uninstall output:\n{output}")
            ctx.log(
                "uninstall command returned — CPUSE processes it asynchronously, "
                "confirming via `show installer packages` before declaring success"
            )
        finally:
            client.close()

        uninstalled, last_detail = self._wait_until_uninstalled(
            connector, host, creds, package_id, ctx
        )
        if not uninstalled:
            status = last_detail.status if last_detail else "unknown"
            raise CPUSEError(
                f"{package_id} still shows as Installed via `show installer packages` "
                f"after waiting (last status: {status!r}) — check CPUSE state on the "
                "host; the uninstall may have failed, still be in progress, or be "
                "waiting on a reboot"
            )
        ctx.log(f"confirmed: {package_id} is no longer installed")

        self.refresh_in_job(ctx, host.name, creds)

    def _wait_until_uninstalled(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        package_id: str,
        ctx: JobContext,
    ) -> tuple[bool, PackageState | None]:
        """Poll `show installer packages all` until package_id no longer shows
        as Installed — absent from the list entirely counts too, since some
        package types drop out of it once uninstalled rather than reverting
        to Imported. Uses the list query (like _wait_until_imported) rather
        than the single-package detail view (`show installer package <id>`,
        as _wait_until_installed uses), since that command's own failure mode
        for an unknown identifier is unconfirmed and this needs to tolerate
        the id disappearing outright. Same reboot-tolerant reconnect behavior
        as _wait_until_installed — a package whose install required a reboot
        commonly needs one to revert too, so a dropped connection mid-poll
        reconnects and keeps waiting instead of failing closed."""
        client: Transport | None = None
        last_detail: PackageState | None = None
        last_logged_status: str | None = None
        try:
            for attempt in range(1, self._install_verify_attempts + 1):
                ctx.raise_if_cancelled()  # so Cancel works mid-poll
                will_continue = attempt < self._install_verify_attempts
                try:
                    if client is None:
                        client = connector.connect(host, creds)
                    packages = CPUSE(client, shell=client.shell).list_packages(PackageScope.ALL)
                except TransportError as exc:
                    ctx.log(
                        f"lost contact checking uninstall status (expected mid-reboot): {exc}",
                        level="warning",
                    )
                    client = None
                    if will_continue:
                        time.sleep(self._install_verify_delay)
                    continue
                except CPUSEError as exc:
                    ctx.log(f"could not read uninstall status yet: {exc}", level="warning")
                    if will_continue:
                        time.sleep(self._install_verify_delay)
                    continue

                if not packages:
                    # An EMPTY list is "we could not read the state", not "the
                    # package is gone". Treating absence-from-nothing as proof
                    # of a successful uninstall is how a parse failure, or a
                    # CPUSE that answered with nothing useful, got reported to
                    # the operator as a completed uninstall. Absence only means
                    # anything once we have a list we actually parsed.
                    ctx.log(
                        "`show installer packages` returned no packages at all — "
                        "treating as unreadable state, not as proof of uninstall",
                        level="warning",
                    )
                    if will_continue:
                        time.sleep(self._install_verify_delay)
                    continue

                match = next((p for p in packages if p.identifier == package_id), None)
                last_detail = match
                if match is None or not match.is_installed:
                    ctx.log(
                        f"uninstall complete: {package_id!r} is now "
                        f"{match.status if match else 'no longer listed'}"
                    )
                    return True, last_detail

                if match.status != last_logged_status:
                    ctx.log(f"status: {match.status}")
                    ctx.set_status(match.status)
                    last_logged_status = match.status
                if will_continue:
                    time.sleep(self._install_verify_delay)
            return False, last_detail
        finally:
            ctx.set_status(None)
            if client is not None:
                client.close()

    def _wait_until_installed(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        package_id: str,
        ctx: JobContext,
    ) -> tuple[bool, PackageState]:
        """Poll `show installer package <id>` until Status shows Installed.
        Manages its own connection independently of the caller's, since a
        reboot-required install drops the SSH session partway through —
        expected, not a failure, so a dropped connection reconnects and keeps
        waiting rather than failing closed. A CPUSE-level read failure (the
        connection is fine, the command just didn't succeed) retries without
        reconnecting.

        Gives up early — before the full attempts budget — if Status is still
        "Imported" (i.e. the install doesn't appear to have started at all)
        after ``install_stall_seconds``; a genuinely running install moves off
        "Imported" well before then, so there's no reason to wait out the
        full 15 minutes for one that never started. But once Status carries a
        percentage (real install progress, e.g. "Installing 45%"), the
        attempts budget is dropped entirely — operator-directed: a real
        install can legitimately run well past 15 minutes, so from that point
        on this polls every ``install_verify_delay`` seconds indefinitely,
        until it completes (or the connection drops for a reboot and
        reconnects, above).

        Logs just the Status line — with its own timestamp, like every job
        log line — on each check; the full `show installer package <id>`
        block is only logged once, at the end, when Status finally shows
        Installed (or in the raised error if it never does), rather than
        repeating it on every poll. A status line is only logged when it
        actually changed from the last one (operator-directed, 2026-07-23) —
        otherwise a long install sitting at the same percentage for many
        checks in a row would print that same line every 30s for no reason."""
        client: Transport | None = None
        last_detail = PackageState(package_id, "")
        last_logged_status: str | None = None
        started = time.monotonic()
        uncapped = False
        attempt = 0
        try:
            while uncapped or attempt < self._install_verify_attempts:
                # Cancel has to work here. Without this the loop never checks,
                # so a stuck install held a bounded JobRunner slot forever and
                # the operator's Cancel did nothing at all.
                ctx.raise_if_cancelled()
                # The uncapped branch deliberately drops the attempt budget so a
                # genuinely long install isn't cut off — but "no budget" must
                # not mean "no limit", or one wedged install pins a runner slot
                # indefinitely. TIMED_OUT is the right status: giving up is not
                # a verdict, CPUSE may still be working (see JobStatus.TIMED_OUT).
                if uncapped and time.monotonic() - started >= self._install_max_seconds:
                    raise JobTimedOut(
                        f"{package_id} was still installing after "
                        f"{self._install_max_seconds / 3600:.1f}h (last status: "
                        f"{last_detail.status!r}) — giving up watching; the install may "
                        "still be running on the host"
                    )
                attempt += 1
                will_continue = uncapped or attempt < self._install_verify_attempts
                try:
                    if client is None:
                        client = connector.connect(host, creds)
                    detail = CPUSE(client, shell=client.shell).package_detail(package_id)
                except TransportError as exc:
                    ctx.log(
                        f"lost contact checking install status (expected mid-reboot): {exc}",
                        level="warning",
                    )
                    client = None
                    if will_continue:
                        time.sleep(self._install_verify_delay)
                    continue
                except CPUSEError as exc:
                    ctx.log(f"could not read install status yet: {exc}", level="warning")
                    if will_continue:
                        time.sleep(self._install_verify_delay)
                    continue

                last_detail = detail
                if detail.is_installed:
                    ctx.log(f"install complete:\n{detail.raw}")
                    return True, last_detail

                if uncapped and detail.status.strip().lower().startswith("imported"):
                    # Back to Imported after real progress: CPUSE hit a failure
                    # partway (a component install returned non-zero) and rolled
                    # the bundle back. Without this the uncapped wait below kept
                    # polling an unchanging "Imported" for install_max_seconds,
                    # so a failed install sat RUNNING for hours.
                    ctx.log(f"status: {detail.status}")
                    ctx.log(
                        f"{package_id} went back to {detail.status!r} after installing had "
                        "started — CPUSE rolled the install back. Its installation log on the "
                        "host says which component failed; the rollback may still be "
                        "finishing, so check it before retrying.",
                        level="error",
                    )
                    return False, last_detail

                if detail.status != last_logged_status:
                    ctx.log(f"status: {detail.status}")
                    # Same headline mechanism the SCP/upload reporters and Spark
                    # install use: CPUSE's own "Installing 45%" becomes the Jobs
                    # tab's Output column, so watching an install doesn't mean
                    # expanding the log. Set on change only, like the log line
                    # above — a long install sitting at one percentage would
                    # otherwise rewrite the same value every poll.
                    ctx.set_status(detail.status)
                    last_logged_status = detail.status
                if "%" in detail.status:
                    uncapped = True

                if not uncapped:
                    elapsed = time.monotonic() - started
                    stalled = detail.status.strip().lower().startswith("imported")
                    if stalled and elapsed >= self._install_stall_seconds:
                        ctx.log(
                            f"status is still {detail.status!r} after {elapsed:.0f}s — the "
                            "install doesn't appear to have started; giving up rather than "
                            "waiting out the full timeout",
                            level="warning",
                        )
                        return False, last_detail

                if uncapped or attempt < self._install_verify_attempts:
                    time.sleep(self._install_verify_delay)
            return False, last_detail
        finally:
            # The headline describes work in progress; it must not outlive the
            # job whatever way this exits (installed, gave up, cancelled, raised).
            ctx.set_status(None)
            if client is not None:
                client.close()

    def _capture_install_log(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        path: str,
        ctx: JobContext,
    ) -> None:
        """Copy CPUSE's own install log file into our DB (JobRecord.install_log)
        instead of just noting its path — the path is only useful while the
        file still exists on the box; once CPUSE rotates or deletes it, a bare
        path is worthless for later troubleshooting. Best-effort: a failure
        here is a warning, not a job failure, since the install itself has
        already succeeded or failed independently of this."""
        if not _usable_log_path(path):
            return
        path = path.strip()
        try:
            client = connector.connect(host, creds)
        except OrchestratorError as exc:
            ctx.log(f"could not connect to capture installation log: {exc}", level="warning")
            return
        try:
            # Bound the read AT THE SOURCE. `cat` pulled the whole file into
            # memory and only then applied the size cap, so a large or
            # runaway CPUSE log was already resident before being truncated.
            # head -c fetches one byte more than the cap so we can still tell
            # whether truncation happened.
            result = client.run_bash(f"head -c {_INSTALL_LOG_MAX_BYTES + 1} {shlex.quote(path)}")
        except OrchestratorError as exc:
            # The connect above can succeed moments before a reboot-required
            # install takes the host down, so the session (typically while
            # escalating to expert mode) drops here. That failed an install
            # that had already completed; it is as best-effort as the connect.
            ctx.log(
                f"could not read installation log at {path} (the host may be rebooting): {exc}",
                level="warning",
            )
            return
        finally:
            client.close()
        if not result.ok:
            detail = result.stderr.strip() or result.stdout.strip()
            ctx.log(f"could not read installation log at {path}: {detail}", level="warning")
            return
        text = result.stdout
        if len(text) > _INSTALL_LOG_MAX_BYTES:  # head fetched the extra byte
            text = text[:_INSTALL_LOG_MAX_BYTES] + (
                f"\n... truncated at {_INSTALL_LOG_MAX_BYTES} bytes"
            )
        self._store.set_install_log(ctx.job.id, text, path)
        ctx.log(f"captured installation log from {path} ({len(text)} bytes)")

    def _find_recent_install_log(
        self,
        connector: HostConnector,
        host: Host,
        creds: CredentialBundle | None,
        elapsed_seconds: float,
        ctx: JobContext,
    ) -> str | None:
        """The newest CPUSE install log modified since this job's install
        started, for when `show installer package` doesn't name one (as after
        a rollback to Imported). The window is relative (find -mmin), so the
        host's clock needn't match ours. Best-effort like the capture itself:
        returns None, with a warning, rather than failing anything."""
        minutes = int(elapsed_seconds // 60) + 2  # whole minutes, plus slack
        command = (
            f"find {_CPUSE_INSTALL_LOG_DIR} -maxdepth 1 -type f -name 'install_*.log' "
            f"-mmin -{minutes} -printf '%T@ %p\\n' 2>/dev/null "
            "| sort -rn | head -1 | cut -d' ' -f2-"
        )
        try:
            client = connector.connect(host, creds)
            try:
                result = client.run_bash(command)
            finally:
                client.close()
        except OrchestratorError as exc:
            ctx.log(f"could not look for the installation log: {exc}", level="warning")
            return None
        path = result.stdout.strip() if result.ok else ""
        if not path.startswith(f"{_CPUSE_INSTALL_LOG_DIR}/"):
            ctx.log(
                f"no installation log written during this install found in "
                f"{_CPUSE_INSTALL_LOG_DIR}",
                level="warning",
            )
            return None
        ctx.log(f"installation log not named by CPUSE; using the newest one, {path}")
        return path
