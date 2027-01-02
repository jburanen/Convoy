# Security

Convoy logs in to your Check Point management servers and firewalls as an
administrator, and it can patch, upgrade and reboot them. A Convoy deployment
is effectively a privileged path into your security infrastructure. Treat it
with the same care as the firewalls themselves.

This document covers two things: what is sensitive in a Convoy deployment, and
what you should do to run it responsibly. It also explains how to report a
vulnerability.

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Report it privately
through GitHub's **Security → Report a vulnerability** form on this repository.
Include what you found, the affected version (shown in the UI footer and at
`/health`), and the steps to reproduce it.

Never include real hostnames, IP addresses, credentials or inventory data in a
report. Use placeholders.

Only the latest release is supported. Fixes are not backported.

## The credential store

Convoy can store a set of administrator credentials for each environment: SSH
username, SSH password or private key, expert password and Management API key.
**This store is the most sensitive thing Convoy holds.** Anyone who can decrypt
it can log in to every firewall and management server it covers, with full
administrative rights.

### How the store is protected

- Each secret is encrypted with Fernet before it is written to the SQLite
  database on the data volume. No plaintext secret is written to disk.
- The encryption key is derived with Argon2id (64 MiB, 3 iterations) from a
  master passphrase, `CONVOY_MASTER_KEY`. Convoy reads it at startup and keeps
  it in memory only. A wrong key is rejected at startup.
- If `CONVOY_MASTER_KEY` is unset, the credential and patching endpoints are
  disabled, and everything else still works.
- Credentials cannot be stored for any environment while authentication is
  turned off.
- Secrets are never sent back to the browser. The UI shows which kinds of
  secret a credential set holds, never the values.

### What this protection does not cover

The encryption protects a database file that has been **copied away from its
key**, for example from a stolen backup or a leaked volume snapshot. It does
not protect against:

- **Someone who controls the Convoy host.** In the standard deployment, the
  master key sits in `.env` next to `docker-compose.yml`. Root on that host, or
  membership in its `docker` group, gives access to both the key and the
  database.
- **Anyone who can sign in to the web UI.** Convoy has no roles. Every
  authenticated user can run jobs that use the stored credentials against every
  environment, and can push new administrator accounts onto firewalls.
- **A process with access to the running container's memory.** The decrypted
  key and in-use secrets live there.

### Environments that never store credentials

You can turn off **Enable encrypted credential storage** for any environment.
Operators then type credentials when they start each action. Convoy keeps them
in memory for that one job and discards them when the job ends. The browser can
optionally remember them for 15 minutes, in that tab only, and never in
`localStorage`. For your most sensitive estates, this is the safest option.

## Running Convoy responsibly

### Protect the master key

- Generate the key randomly. The README's `openssl rand -base64 48` is fine.
  Never use a memorable passphrase.
- Restrict `.env` to the account that runs Compose (`chmod 600`). Better still,
  supply the key as a Docker secret through `CONVOY_MASTER_KEY_FILE`.
- **Back up the key separately from the data volume**, for example in your
  organization's password vault. Without it, the store cannot be recovered.
  Stored alongside the data, it defeats the encryption.
- Never commit `.env`, the key or the data volume to source control, a ticket
  or a chat channel.

### Protect the data volume and its backups

The data volume holds the credential database, pinned SSH host keys, job
history with device output, uploaded Check Point packages, and your
environment and inventory definitions. Even without the master key, it maps
your security estate.

- Encrypt backups and restrict who can read them.
- Don't share the volume with other containers or services.
- When you decommission Convoy, destroy the volume and its backups. Rotate the
  credentials that were stored in it.

### Lock down access to the web UI

- **Change the default `admin`/`admin` password immediately**, or configure
  LDAP, which then takes priority.
- Prefer LDAP. Keep `CONVOY_LDAP_REQUIRED_GROUP` small: every member gets full
  destructive authority over every environment.
- Use `ldaps://` or StartTLS for LDAP, and leave `CONVOY_LDAP_TLS_VERIFY` on.
- **Serve the UI over HTTPS only.** Use the container's native TLS or a reverse
  proxy. Behind a proxy, set `CONVOY_SESSION_COOKIE_SECURE=true`.
- Never set `CONVOY_ALLOW_NO_AUTH`, except on an isolated lab network.
- If nobody uses the web UI, turn it off with `CONVOY_UI=off`. Only the API is left
  then, and it needs a token. Don't turn off signing in for that: it leaves every page
  open to anyone. See [docs/headless.md](docs/headless.md).
- Don't expose port 8080 to the internet or to general user networks. Limit it
  with host firewall rules or network policy to the administrators who need it.
- Keep the idle timeout (`CONVOY_SESSION_IDLE_MINUTES`) short.

### Treat API tokens like passwords

- A **Deploy** token can install and uninstall on, and so reboot, every host in
  every environment that stores credentials. It can also upload and delete
  packages. Use **Read** where that is enough.
- A **Manage** token can also change environments, hosts and stored credentials, and
  so point Convoy at another address. It can't read a stored secret, but treat it
  like an administrator's login. Make one only for a tool that sets up Convoy, and
  replace it with a Deploy token when that is done.
- Make one token per tool, and give it an expiry. Anyone who can sign in can
  create and revoke tokens.
- Tokens don't depend on the account that made them. Revoke them yourself when
  that person leaves; a password change or LDAP removal does not.
- Convoy stores only a hash, so a lost token can't be shown again. Revoke it and
  make a new one.
- Use HTTPS. Over HTTP, anyone on the network path can read the token.
- Anyone who can run `docker exec` on the host can create tokens too.
- The user name in "alice via majakka" is what the other system says. Convoy
  can't check it. Trust it as far as you trust that system.
- Set `CONVOY_MAJAKKA_URL` only if you use Majakka. Its pages may then send
  package uploads to Convoy. Each needs a ticket for that one file, which works
  once and within five minutes.

### Scope the device accounts Convoy uses

- Give Convoy **dedicated** administrator accounts on your Gaia devices. Don't
  reuse a person's account or a shared break-glass account. That keeps
  Convoy's activity visible in device logs and lets you revoke it alone.
- Prefer SSH keys over passwords where your devices support them.
- Use separate credential sets per environment, and avoid one password across
  the whole fleet. One leaked set should not open everything.
- Rotate the stored credentials on your normal schedule, and immediately when
  someone with Convoy access leaves or the host may have been exposed.

### Respect the host-key pinning

Convoy pins each device's SSH host key the first time it connects. If a key
changes later, jobs for that host stop before any credential is sent. Re-accept
a key only after you confirm the change was expected, for example after a
rebuild or RMA. An unexplained key change is a reason to investigate, not to
click through.

### Run the container as shipped

The provided `docker-compose.yml` drops all Linux capabilities, sets
`no-new-privileges`, runs as an unprivileged user and caps memory and process
counts. Don't loosen these settings. Don't run the container with
`--privileged` or with the Docker socket mounted.

### Keep it patched

- Pin a release with `CONVOY_TAG` rather than `latest`. Read the
  [CHANGELOG](CHANGELOG.md) before you upgrade.
- Upgrade promptly when a release mentions a security fix. The UI footer shows
  when a newer release is available.
- Keep the Docker host itself patched and hardened.

### Review what it does

Every action Convoy takes is recorded as a job, with its output, on the Jobs
tab. Review job history regularly, and alongside your device logs. Anything you
can't account for may mean a credential or a UI session has been misused.

## Scope and limits

Convoy is an operational tool for authorized maintenance of infrastructure you
own. It does not provide per-environment roles, approval workflows,
maintenance-window enforcement or rollback snapshots. Run it under your
organization's change-management process. Read the **Safety model** section of
the [README](README.md) before you point it at production.
