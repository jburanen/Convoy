"""Typed exceptions for the orchestrator.

Keeping these distinct lets the CLI and orchestrator fail *closed* with clear,
actionable messages instead of leaking raw SSH/API tracebacks into audit logs.
"""

from __future__ import annotations


class OrchestratorError(Exception):
    """Base class for all Convoy errors."""


class ConfigError(OrchestratorError):
    """Invalid or missing tool configuration."""


class InventoryError(OrchestratorError):
    """Invalid or missing inventory (sites, servers, firewalls)."""


class TransportError(OrchestratorError):
    """SSH / REST transport failure reaching a target host."""


class ManagementAPIForbidden(TransportError):
    """The Management API responded HTTP 403. Almost always means the API
    process isn't started, or its `accessibility` setting doesn't permit
    connections from this host — not a bad credential. See
    services/api_access.py for the SSH-based diagnose/repair flow this
    triggers in the discovery UI."""


class ExpertModeError(TransportError):
    """Gaia `expert` escalation failed: wrong expert password, or an
    unexpected prompt/output. Distinct from a bare timeout so callers (the
    Spark test-credentials/transfer jobs) can report "expert password
    rejected" rather than a generic connectivity failure."""


class GaiaShellRestoreError(TransportError):
    """A file transfer temporarily flipped a clish-default account's login
    shell to ``/bin/bash`` (Gaia's SFTP/SCP needs a genuinely bash-shell
    session) and failed to flip it back to ``/etc/cli.sh`` afterward. This
    must never be swallowed as a routine transfer failure: it means a
    production box was left with a standing bash-shell admin account,
    defeating the whole clish-login-plus-on-demand-expert posture. Surface it
    loudly and tell the operator to fix the account's shell by hand."""


class HostKeyChangedError(TransportError):
    """The SSH host key presented by a Gaia host no longer matches the one
    pinned for it in this tool's known_hosts file.

    This tool authenticates to every Gaia host with a stored password and, for
    anything patch-related, the expert-mode password — both root-equivalent.
    A changed host key means either the host was legitimately rebuilt/upgraded
    or something is impersonating it, and there is no way to tell the two
    apart from here. Fail closed and make the operator re-accept the new key
    explicitly rather than handing root credentials to whatever answered.
    See transport/ssh.py and the accept-host-key route in web/app.py."""


class TransportTimeoutError(TransportError):
    """An expected pattern never appeared before the deadline, but the SSH
    channel never reported closed — distinct from the channel actually
    closing (plain TransportError), which callers may be able to treat as a
    remote-initiated disconnect (e.g. a device rebooting). A timeout with the
    channel still open is not evidence of anything on the remote end; in
    particular, callers must not treat it as a signal to force-close the
    connection — the remote command may still be legitimately running, and
    closing a pty-backed channel out from under it can deliver a hangup that
    kills it."""


class CDTError(OrchestratorError):
    """The Central Deployment Tool reported a failure."""


class CPUSEError(OrchestratorError):
    """A CPUSE / Deployment Agent operation failed on a Gaia host."""


class StoreError(OrchestratorError):
    """Local persistence (SQLite on the data volume) failed or is inconsistent."""


class CredentialError(OrchestratorError):
    """Credential store failure: missing credential, bad master key, or bad input."""


class AuthError(OrchestratorError):
    """Web authentication failed: bad LDAP credentials, missing group membership,
    or a directory that could not be reached. The message is deliberately generic
    at the HTTP boundary — never leak which check failed to the client."""


class JobError(OrchestratorError):
    """A background job could not be submitted or managed."""


class JobConflictError(JobError):
    """A job was refused because it conflicts with one already pending or
    running (same host, same cluster, the primary's Management API...)."""


class RequestIdError(JobConflictError):
    """A request id was sent again for something other than what it stands for."""


class RepeatedRequestError(JobError):
    """The request id already has a job. Carries its id: the caller's answer is
    that job, not an error."""

    def __init__(self, job_id: str) -> None:
        super().__init__(f"this request already started job {job_id!r}")
        self.job_id = job_id


class ItemChangedError(OrchestratorError):
    """Something of the setup was changed or deleted since the caller read it
    (revisions.py). Nothing was changed."""


class PackageError(OrchestratorError):
    """Package store failure: bad upload, checksum mismatch, or missing file."""


class ProvisioningError(OrchestratorError):
    """Invalid input for generating Gaia user-provisioning commands."""


class PreCheckError(OrchestratorError):
    """A pre-deployment health check failed; the run must not proceed."""


class SafetyViolation(OrchestratorError):
    """An action would violate an operational safety constraint (e.g. patching

    both cluster members at once, or running outside the maintenance window).
    """
