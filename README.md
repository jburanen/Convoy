Convoy is an orchestration layer for Check Point's **Central Deployment Tool (CDT)** and **CPUSE**. It coordinates deployment of patches and upgrades — hotfixes, Jumbo Hotfix Accumulators, and major-version upgrades — across fleets of Security Management Servers and firewalls, through a web interface.  

> This is an internal operations tool for authorized maintenance on infrastructure you own. It *drives* Check Point's own CDT/CPUSE agents; it does not replace them.

## Scope

CPUSE operates one host at a time and lacks fleet-level orchestration. CDT is integrated into SmartConsole for limited use cases including single firewalls and ClusterXL, but the more sophisticated operations lack a UI. This tool provides a UI for patching on-premise Smart-1 servers and their managed firewalls.

### Supported
Patching is supported for:  
✅ On-Premise Smart Center (SMS) servers  
✅ On-Premise Multi-Domain Management (MDM/MDSM) servers  
✅ Quantum Force and Spark firewalls managed by on-prem environments  
✅ Quantum Force and Spark firewalls managed by Smart-1 Cloud  

#### Tested Versions:  
Management: R82.10  
Force/Maintrain: R82.10  
Spark/Embedded: R81.10.XX, R82.00.XX  

### NOT Supported
By design, this tool does NOT support patching:  
❌ Smart-1 Cloud Management *(patched by Check Point)*  
❌ Spark Management Portal *(patched by Check Point)*  
❌ Gaia Standalone (self-managed) deployments  *(uncommon)*  
❌ Firewalls defined as dynamic IP (DAIP)  *(code limitations)*  

This tool does not CURRENTLY support but may one day support:  
⏳ Maestro  
⏳ ElasticXL  

## What it does

Two patching subsystems over one shared core:

- **Direct Individual Patching — CPUSE.** CDT does *not* patch management servers (beginning in R82.10 this gap begins to close), so the tool does it directly: upload a package, `installer import local`, then `installer verify` / `installer install`. Live `show installer package` live status is shown in the job log; install is verified after reboot.  

> **FUTURE**  
> **Bulk Patching — CDT.** Runs CDT *on* a management server: stage the package,
  generate the candidates list, reorder/trim it, add optional pre-flight and post-flight scripts, then execute with live status in the job log.

Supporting features, all in the UI:

- **Bootstrapping.** Generates the clish commands to create the tool's service account on a primary management server, then discovery the remaining management servers and firewalls.
- **Multiple environments.** Separate management estates, each with its own inventory and its own credential namespace; package repo is shared.
- **Authentication and TLS.** On by default: a local admin/admin login (change the password from the Web UI), or LDAP/Active Directory when configured (LDAP always takes priority). See `.env.example` to configure LDAP or disable auth altogether or to configure optional TLS encryption.
- **Encrypted credential store.** Optional credential store, encrypted at rest with argon2id; the master key is supplied at startup and never persisted. Storing credentials for *any* environment additionally requires authentication to be configured (basic auth or LDAP).
- **Package store.** Upload CPUSE and Spark packages to a staging repo; upload once, distribute to many.
- **Deployment Agent upgrade.** Update the CPUSE Deployment Agent on a Gaia host from a stored `DeploymentAgent_*.tgz` (sk92449's offline procedure), or have it update itself from Check Point's cloud. Downgrades are refused and the new build is confirmed; Spark is not applicable.
- **Host state and reachability.** Each host's version, JHF, agent build, packages and cluster role are cached and refreshed on demand and after every job that touches the host. Every refresh also pings the host from Convoy and flags a host that answers SSH but not ping.
- **Pre- and post-flight checks.** Optionally run the health commands that suit the host (`fw stat`, `show bgp peers`, `vpn tu tlist`, `show route`, and for management servers `mdsstat`, `cpstat mg` or `cpstat cpsemd`) before and after a CPUSE or Spark install. If the results differ, the job ends as "succeeded (!)" with both outputs in its log. The selection can be saved as each environment's default.
- **Background jobs.** Every import/install/CDT action runs as a persisted job with a live progress log, cancellation (a package import, Spark transfer or Upload to Mgmt can be cancelled mid-copy, and the partial file is removed), and restart recovery. Job logs can be copied or downloaded.

## 🚀 Run it (Docker Compose)

First run seeds a default environment; use the default env or manage your environments using the Env picker.

### Best Practice Deployment w/Basic Auth

Create a folder to contain the project. Then from inside that folder use these commands to download the compose file and example .env file, create and add a randomly generated master key to the .env file, set appropriate permissions and start the container. The default docker compose pulls `ghcr.io/jburanen/convoy:latest` and serves the UI on **http://localhost:8080**, with a default login of `admin` / `admin` that you should change immediately. Edit settings in `docker-compose.yml` if needed before bringing up the container. See the next section for information about enabling TLS encryption and LDAP authentication.

```bash
curl -O https://raw.githubusercontent.com/jburanen/Convoy/main/docker-compose.yml
curl -O https://raw.githubusercontent.com/jburanen/Convoy/main/.env.example
cp .env.example .env
sed -i "s|^# CONVOY_MASTER_KEY=.*|CONVOY_MASTER_KEY=$(openssl rand -base64 48 | tr -d '[:space:]')|" .env
chmod 600 .env
docker compose up -d
```

**Back that key up somewhere else, now.** It is the only thing that can decrypt the credential store — lose it and every stored credential is unrecoverable. `.env` now holds it, so treat that file as a secret (the `chmod` above is why it is there) and do **not** re-run these commands — the `cp` would overwrite `.env`, taking the key with it. Every other setting stays commented out in `.env` at its default; uncomment what you need.  

### Configuring LDAP Auth and TLS Encryption

Your `CONVOY_MASTER_KEY` already lives in `.env` from the step above; add **`CONVOY_LDAP_*`** settings (see [.env.example](.env.example) for the full list of vars) to authenticate against your directory instead of the single built-in account. Note that every member of `CONVOY_LDAP_REQUIRED_GROUP` gets full destructive authority over every environment — there are no roles — so scope that group accordingly.

To serve HTTPS directly from the container (skip this if a reverse proxy terminates TLS, and set `CONVOY_SESSION_COOKIE_SECURE=true` in `.env` instead), put a PEM certificate chain and its unencrypted private key in a `certs` folder next to `docker-compose.yml`, readable by the container's user (uid 1001):

```bash
mkdir certs && cp /path/to/fullchain.pem /path/to/privkey.pem certs/
sudo chown 1001:1001 certs/*.pem && sudo chmod 600 certs/privkey.pem
```

Mount the folder by adding `- ./certs:/certs:ro` under `volumes:` in `docker-compose.yml`, then set both paths in `.env` and run `docker compose up -d`:

```bash
CONVOY_SSL_CERTFILE=/certs/fullchain.pem
CONVOY_SSL_KEYFILE=/certs/privkey.pem
```

The UI is then served on **https://your-host:8080**; the session cookie is marked `Secure` automatically.

### Automating with the API

Other tools can do Convoy's daily work through `/api/v1`: see **[the API reference](docs/api.md)**. Create a token with the **API tokens** button, or without the web UI:

```bash
docker exec convoy convoy token create majakka --scope deploy
docker exec convoy convoy token list
docker exec convoy convoy token revoke majakka
```

The token is shown once. Send it as `Authorization: Bearer <token>`. A **Read** token lists hosts, packages and jobs. A **Deploy** token can also refresh, import, install, uninstall, update the Deployment Agent, and upload, keep and delete packages, in every environment that stores credentials. A **Manage** token can also set up Convoy: environments, hosts and credentials.

```bash
curl -H "Authorization: Bearer $CONVOY_TOKEN" https://convoy.example.lan:8080/api/v1/hosts

# A dry run: reports blockers and warnings, and changes nothing.
curl -H "Authorization: Bearer $CONVOY_TOKEN" -H "Content-Type: application/json" \
  -d '{"package": "jhf.tgz"}' \
  https://convoy.example.lan:8080/api/v1/environments/HQ/hosts/fw-01/install
```

Add `"dry_run": false` to install. **There is no further confirmation, and the host may reboot.** The answer has a job ID to follow at `/api/v1/jobs/<id>`.

For [Majakka](https://github.com/jburanen/majakka) there is a ready-made plugin: see [its README](integrations/majakka/majakka_convoy/README.md).

### Running without the Web UI

Set `CONVOY_UI=off` if everything goes through the API or Majakka. Only `/health` and `/api/v1` are left then. Check that no job is running before you switch: see **[how to switch](docs/headless.md)**, also for seeing and cancelling jobs without a UI.

### Hosting Behind a Reverse Proxy

Hotfix and upgrade packages are often 2 GB or larger. nginx rejects request bodies over 1 MB by default (`413 Request Entity Too Large`), so raise that limit in the server/location block that proxies to Convoy:

```nginx
client_max_body_size 5g;       # match Convoy's CONVOY_MAX_UPLOAD_BYTES (5 GiB default)
proxy_request_buffering off;   # stream uploads to Convoy instead of spooling them to nginx's disk
proxy_http_version 1.1;
client_body_timeout 600s;      # Convoy hashes the package before it responds
proxy_send_timeout  600s;
proxy_read_timeout  600s;
```

Other proxies and load balancers have equivalent body-size and timeout limits.

> **FOR DEVELOPMENT DEPLOYMENTS**  
> To run from a checkout instead, `./scripts/deploy.sh` builds the image from source via `docker-compose.dev.yml` (bind-mounting `./data`), sets `DEPLOY_UID`/`DEPLOY_GID` for you, then pulls, rebuilds and health-checks. `./scripts/deploy.sh --reset` (dev only) wipes `./data` and `.env` first — every environment, server, firewall, credential, package, and job history entry, plus every runtime setting back to its built-in default — then deploys clean. Prompts for confirmation unless you also pass `-y`/`--yes`.

## 🛡️ Safety model

This tool has the capability to alter or negatively impact your management servers and firewalls, therefore there are project guidelines designed to limit your risk. These concepts are applied by both human and AI developers:  

- **Confirmation-gates** — installs (which can reboot) and CDT fleet execute require an explicit operator confirmation. Delete actions require explicit operator confirmation. Over the API there is nobody to ask, so an install or uninstall is a dry run unless the request says otherwise, and is refused when it finds a blocker.
- **Conflicting jobs are refused** — a job is refused, not queued, while another pending or running job holds the same host; while another member of its cluster (or, for management servers, any other management server in the environment) is installing or uninstalling; while it would restart or reboot the primary's Management API as another job uses it; or while the host is a candidate in a queued or running CDT prepare/execute. Unrelated jobs run in parallel: up to 8 at once, at most 3 package transfers, and at most `max_concurrent_firewalls` installs. A job over a limit waits as pending and says what it is waiting for.
- **Cluster-aware ordering within a CDT run is operator-supplied, not tool-enforced** — the CDT candidates order *is* the rollout order, and standby-first sequencing is whatever you put in that list. The tool does **not** currently detect that two candidates are members of the same cluster, and does not stagger or health-gate between them. Order the list yourself.
- **Detected state, not assumed** — the UI reflects live `show installer packages`, uploads are checksum-verified, and free space is checked before import.
- **Host-key pinning** — a Gaia host's SSH key is pinned on first connect and stored on the data volume. If it later changes, jobs for that host fail closed before any credential is sent; re-accepting is an explicit operator action. Rebuild or upgrade a box and you will need to re-accept it.
- **No snapshots, no maintenance windows** — the tool does not take rollback snapshots and does not gate runs to an approved window. 
- **Auditable** — tool actions and job results are tracked on the Jobs tab.

> **Authorization model:** every authenticated user has full destructive authority over every environment — there are no roles or per-environment permissions. Under LDAP, that means **every member of `CONVOY_LDAP_REQUIRED_GROUP`** can patch, reboot, bootstrap admin accounts onto firewalls, and delete environments. Scope that group accordingly. API tokens have the scope Read, Deploy or Manage, and cover every environment too. Per-environment RBAC is a v2 item.

> Prior to the v1 initial release a policy will be implemented to require code security review by an independent agentic analyst prior to release publication.

## 🎯 Status and Milestones

These gates define the major version releases - the milestones may change in the future but they will remain documented here. A milestone is not marked complete until it is tested and confirmed working by a human.  

### Milestones to reach v2

◻️ CDT deployment to Gaia/Force firewalls  
◻️ Export report of current patching state of full env state  
◻️ Export report of job history (with filtering)  

### Roadmap / Punch List
🪲 Functional bugfix ⏫ v2 Release gate 🤞 Non-blocking nice-to-have ✨ Cosmetic only  

#### General Features

🤞 RADIUS auth option  
🤞 Timed/scheduled install actions  
🤞 Separate AD group auth per environment?  

#### Provisioning
🤞 Generate password option on bootstrapping  

#### Packages
🤞 If disk space check fails, parse for large folders, suggest things to clean  

#### Manual Patching (CPUSE)
⏫ During firewall discovery, collect all IPs from object topology and offer each as an option for the address to use for patching actions, or manually entered  
🤞 Some kind of sledgehammer to swing to release config/job lock from management server and firewalls if a job gets stranded/stuck  
✨ Separate firewalls into two panels? Spark and non-Spark  
🤞 Leverage the firewall family identifier built into Spark filenames to limit choices  
🤞 During or after the major version upgrade process (Spark and Force), update firewall object version using Mgmt API - this must be handled on the cluster object where applicable  

#### CDT Patching
⏫ Plan to be developed for v2 release    

#### Jobs
🤞 Add syslog output  
🤞 Use ICMP ping for job status monitoring where the host answers it (e.g. the Spark and reboot-required CPUSE install reboot waits, which currently probe the SSH port over TCP), now that each refresh records whether ping works  
⏫ Job status notification - method(s) tbd  

Shipped fixes are documented in [CHANGELOG.md](CHANGELOG.md) — an item closed here moves into that file under the version that resolves it.  

> Not affiliated with or endorsed by Check Point Software Technologies. "Check Point", "CDT", and "CPUSE" refer to their products. Use only on infrastructure you are authorized to maintain.  
>  
> Written by Claude under the direction of humans. Deploy, <u>test</u>, and use this tool with appropriate caution. No guarantees or assurance of safety is made by the developers. Even with a whole bunch of robots doing the work, we still manage to introduce human error. 🤖  
