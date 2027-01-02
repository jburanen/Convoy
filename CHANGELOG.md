# Changelog

Shipped changes and fixed bugs, newest first. Each entry is labelled with the
version it shipped as — the same `vX.Y.Z` that goes in `src/convoy/__init__.py`
and the commit subject, so an entry here, the running version shown in the UI
footer and `/health`, and the commit that produced it all name the same thing.

Known issues and planned work live under Roadmap / Punch List in
[README.md](README.md); a fix that closes an item there moves it into this file
in the same commit as the fix and the version bump.

## v1.13.0

**Bootstrapping makes up a strong password, and can take over an account that is
already there**, in the web UI, the API and the Majakka plugin. The database stays
at schema v38.

- **Generated password:** leave the password empty, and Convoy makes up one of 24
  characters and stores it in the credential set. It is never shown in Majakka or
  the API.
- **Accounts that exist:** Convoy looks for the account first, which changes nothing.
  If it is there, or Convoy can't tell, you are warned and asked. Only then does it
  reset the password, unlock the account and give it the admin role. Its user id,
  home folder and shell stay. Before, the bootstrap of such an account failed.
- Convoy refuses to take over the account that it signs in with.
- API: `bootstrap-server` takes `claim`, and `bootstrap-server/check` tells whether
  the account is there. Without `claim`, an existing account is left alone, and the
  job fails.
- **Majakka plugin 0.6.0:** to discover firewalls in a Multi-Domain environment, you
  now choose the domain from a list, as in the web UI. The domain is no longer asked
  for when you look for management servers.

Bootstrapping with the plugin 0.6.0 needs Convoy 1.13.0, so update Convoy first.

## v1.12.0

**Bootstrapping through the API or Majakka now works like in Convoy's web UI**: the
new account is stored as a credential set by itself, and each step leads to the
next. The database stays at schema v38.

- API: `bootstrap-server` takes an `expert_password`, and then stores the account
  as a credential set. It can also make the account of a set that is already there.
  Requests without the new fields do the same as before.
- **The Majakka plugin (0.5.0) goes through the steps in order**: bootstrap the
  primary, connect to it, discover the other servers and the firewalls. What you
  entered is filled in for the next step.
- Servers that were found can be bootstrapped while adding them. Convoy then tries
  to sign in to what was added, and offers to bootstrap firewalls that refuse the
  login.
- If Convoy already has a credential set with that username or name, the plugin
  asks whether to overwrite it or store another one.

Bootstrapping with the plugin 0.5.0 needs Convoy 1.12.0, so update Convoy first.

## v1.11.0

**Convoy can run without its web UI.** With the new setting `CONVOY_UI=off`, only
`/health` and the API are left, and every request to the API needs a token or an
upload ticket. Without the setting, nothing changes. The database stays at schema
v38.

- Credentials can still be stored, as nobody gets in without a token.
- The log says at the start that Convoy is headless, and how to create a token if
  there is none.
- **Once it has been headless, Convoy refuses to start with the web UI and the
  default password** (admin/admin). Set `BASIC_AUTH_PASSWORD` first.

See [how to switch](docs/headless.md), and how to see and cancel jobs without a UI.
**Check that no job is running first**: a restart interrupts running jobs.

## v1.10.0

**Convoy can be set up through the API**, from an empty one to the first dry run
of an install. The database stays at schema v38.

- **New token scope: Manage**, above Deploy. It covers environments, servers and
  firewalls, discovery, credential sets, connecting the primary server, accounts on
  hosts, Smart-1 Cloud, and accepting a changed host key. Existing tokens don't get
  it: make a new one. See [the API reference](docs/api.md#setting-up-convoy).
- Secrets only go in. No answer, error or job log has one.
- **Nobody's change is lost unseen.** If someone else changed an environment, host
  or credential set since you opened it, saving is refused, in the API and in the
  web UI. Reload, and change it again.
- **The Majakka plugin (0.4.0) has pages for all of this**, for administrators of
  Majakka and only with a Manage token. It needs Convoy 1.10.0 for them, and still
  works with 1.9 for the rest. Update it before you give it a Manage token: 0.3.0
  takes that for a Read token.

Fixed: **renaming an environment removed all its firewalls from Convoy.** They now
move along.

## v1.9.1

**The Majakka plugin (0.3.0) covers everyday patching.** It needs
Convoy 1.9.0 or later, and Majakka with plugin API 9.18.

- It matches Majakka's hosts to Convoy's by address, and takes part in Majakka's
  own update jobs.
- **It only installs a package that someone chose.** An update job without one
  installs nothing, and names the packages that are ready.
- New: uninstall, Deployment Agent updates, import from Check Point's cloud, and a
  page to upload, keep and delete packages. Uploads go from the browser straight
  to Convoy, and need the new setting **Address for browsers**.
- A lost answer or a restart of Majakka can't start anything twice.
- Convoy's own jobs are shown live with their log, and with the name of who
  started them.

See [its README](integrations/majakka/majakka_convoy/README.md).

**The upload limit is now 5 GB, where it was 16 GB.** That goes for uploads in
Convoy's own UI too. For larger packages, set `CONVOY_MAX_UPLOAD_BYTES` in `.env`.
Packages that are already stored stay.

## v1.9.0

**Back up the data volume before you update.** The database moves to schema v38,
and older versions refuse to open it. The only way back is a backup from before
the update.

**If your folder isn't called `convoy`, set the project name before you update.**
Both compose files now name the project `convoy`, where Compose used the name of
the folder. The data volume has that name in it, so with the new
`docker-compose.yml` another folder would get a new, empty volume. Add
`COMPOSE_PROJECT_NAME=<name of the folder, in lowercase>` to `.env` to keep
yours. `docker compose ls` shows the current name. `scripts/deploy.sh` needs
nothing: it replaces the old container itself, and its data is in `./data`.

**New: an API for other systems.** Through `/api/v1`, other tools can do Convoy's
daily work: list hosts, packages and jobs, refresh a host, import from Convoy or
from Check Point's cloud, install, uninstall, update the Deployment Agent, keep
and delete packages, and cancel jobs. CDT is not part of it. See
[the API reference](docs/api.md).

- Installing and uninstalling are a dry run unless the request says
  `"dry_run": false`. They are refused when the host is busy, the package isn't
  there, or a cluster peer is down.
- A request can name the person behind it. Jobs then show "alice via majakka".
  The name permits nothing.
- A request can have an id. Sent again, it returns the job that is already there,
  so a lost answer can't start an install twice.

**New: API tokens.** Create and revoke them with the **API tokens** button, or with
`docker exec convoy convoy token create`, `list` and `revoke`, which needs no web
UI. A token has the scope Read or Deploy and an optional expiry, and works only
on `/api/v1`. It is shown once and stored as a hash.

**New: uploads from Majakka's pages.** With `CONVOY_MAJAKKA_URL` set, a browser can
send a package straight to Convoy, with a ticket that works once, for one file,
within five minutes. No other site is answered.

**New: a Majakka plugin.** `integrations/majakka` has a plugin for
[Majakka](https://github.com/jburanen/majakka) that imports and installs
through the API, from a panel or in a workflow.

## v1.7.3

**Fixed: odd Spark upgrade output could hang its job.** The pattern that tidies
progress counters in the job log could take practically forever on a long run of
digits and slashes. It now takes time in proportion to the output.

## v1.7.2

**Fixed: `show route` checks reported a mismatch when only route timers changed.**
Some gateways print `active age` rather than `age`, which was compared as part
of the route. It is now ignored, as cost and age already were.

## v1.7.1

**Patching panel instructions are in one place.** On the Management Servers and
Firewalls panels, the note on adding and selecting hosts moved from above the
table into the panel's top paragraph.

**Spark transfers and Upload to Mgmt can be cancelled during the file copy.**
As with CPUSE imports, the copy now stops within about a second of a cancel
request, and the partial file is removed from the host. The same cleanup runs
if a Spark copy fails.

**Fixed: a Spark transfer that failed left `bashUser` on.** If the job turned it
on, it now turns it back off when the transfer fails or is cancelled, too.

## v1.7.0

**New: pre- and post-flight checks on installs.** The install confirmation for
CPUSE and Spark now offers commands to run before and after the patch, showing
only those that suit the host. "Save as environment default" there keeps the
selection for next time.

| Host | Commands |
|---|---|
| Firewalls, cluster members, Spark | `fw stat`, `show bgp peers`, `vpn tu tlist`, `show route` |
| SMS | `show route`, `cpstat mg` |
| MDS and MLM | `show route`, `mdsstat` |
| SmartEvent | `show route`, `cpstat cpsemd` |
| Log server | `show route` |

- If everything matches, the job succeeds and its log includes the post-flight
  output of each command.
- If anything differs, the job ends as **succeeded (!)** in orange, with the
  differences and both outputs in its log and a note to review them.
- Values that change on their own (policy install date, BGP uptime and update
  counts, route cost and age, `mdsstat` process IDs) and the order of entries are ignored.
- BGP sessions and VPN tunnels take time to return after a reboot, so a check
  that differs is repeated for up to five minutes (15 for
  `mdsstat` and `cpstat`) before it counts.
- For a cluster member, the dialog notes that a failover can cause harmless
  differences.
- If a selected command can't be run before the install, the job fails without
  installing anything.

## v1.6.15

**Spark upgrade output is trimmed to the lines that matter.** The job log now
shows only the steps the upgrade script reports as `done` and its file-copy
results or errors, without the script's shell warnings and filesystem details.
If the output has none of those lines, it is shown in full, since it probably
explains why the upgrade didn't start.

## v1.6.14

**CPUSE installs that need a reboot are confirmed after it.** CPUSE reports a
reboot-required package (its detail says `Requires reboot: true`, as for a
Jumbo Hotfix) as Installed *before* it reboots the host, and the job used to
succeed right then, because the host still answered. The job now waits for
the host to go down and come back, logs in again, checks that the kernel boot
id changed, and succeeds only if `show installer package` still shows the
package as Installed. If no reboot happens, or the host doesn't come back, the
job times out; if the package is no longer installed after the reboot, it
fails. The installation log is captured after the reboot. The TCP "ping" the
Spark install uses is now a shared helper.

## v1.6.13

**Even spacing for the job log icons.** The copy and download icons now sit
as far from the log's scrollbar (or right edge, when the log doesn't scroll)
as from its top.

## v1.6.12

**Job log Copy and Download are icons inside the log box.** The text links
above each job's progress log and installation log are now a copy icon and a
download icon in the log's top-right corner. They stay in place while the log
scrolls, and the copy icon briefly highlights when the log is copied, like
the other copy buttons.

## v1.6.11

**Short job type names, with no underscores.** The last six job types with
long names were renamed. Jobs already recorded are renamed too (store
migration v35), so the Jobs tab's filters and history stay consistent.

| Old | New |
|---|---|
| `cpuse.import_cloud` | `cpuse.cloudimport` |
| `pkgs.push_to_repo` | `pkgs.push` |
| `prov.bootstrap_mgmt` | `prov.bootstrap` |
| `prov.connect_primary` | `prov.connect` |
| `prov.repair_api_access` | `prov.apirepair` |
| `prov.connect_s1c` | `prov.s1c` |

A test now fails if any new job type has an underscore in its name.

## v1.6.10

**Readable rpm output in the CPUSE agent update log.** rpm redraws its
hash-mark progress bars in place dozens of times per line, which the job log
captured as one long run of "( 2%)# ( 4%)## …". Each bar now appears once, in
its final state, for example `1:CPda-00-00 ################################# [100%]`.
Other rpm output is unchanged.

## v1.6.9

**Every refresh is the same full refresh, and it now pings the host.** The
Refresh link, the automatic refresh after a job, and the refresh each import,
install, uninstall and CPUSE agent job runs on its target all run one full
detect: version, JHF, agent build, packages, cluster role and ping. Before,
the import jobs reused their own connection for a narrower query, and the
manual import recheck skipped the imported-packages list.

The ping is an ICMP echo sent from Convoy over an unprivileged ICMP socket, so
the container needs no `ping` binary or extra capabilities. The result is
stored with the host's other details (store migration v34). When the host was
reachable for the refresh but didn't answer ping, a red **Ping blocked** link
appears next to Refresh. It opens a dialog explaining that a firewall rule
probably blocks ping from Convoy, and suggests permitting it. If Convoy can't
send ICMP at all, the ping counts as not tested and no link appears. Job logs
note the ping result after each refresh, as a warning when there's no reply.

**Import jobs can be cancelled during the file copy.** Cancel used to wait
until the whole package had been copied to the host. The copy now checks for a
cancel request about once a second and stops part-way. The partial file is
then deleted from the host's staging folder, and the same happens if the copy
itself fails, so neither leaves a half-written package taking up disk space.

**Copy and Download for job logs.** On the Jobs tab, a job's progress log and
any install log collected from the host now have Copy and Download links
above them. Both take the log exactly as shown. Downloads are named after the
job's kind, target and ID (for example
`convoy-cpuse.install-fw-01-1a2b3c4d-events.log`). A progress log that has
loaded stays on screen if a later refresh fails, rather than being replaced
by the error.

## v1.6.8

**Space below the filename box in confirm dialogs.** Confirm dialogs that show
a package or host in a box (Install on a host, and others built on the same
confirm dialog) now leave a gap below it, as the Update CPUSE Agent dialog
already did, instead of running the message straight into it.

## v1.6.7

**Delete comes first in the Packages tab's actions.** Every package has a
Delete button, but CPUSE agent packages have no Upload to Mgmt, so Delete now
sits on the left and lines up down the column for every package type.

## v1.6.6

**Fixed: a successful CPUSE agent update could be marked failed.** On a
clish-login account, the sk92449 `killall -v clish clishd` step can close the
job's own SSH session while the post-install steps are still launching. The
transport let that out as a raw `OSError: Socket is closed` rather than its
usual transport error. So the job skipped the check of the post-install log
and failed, even though the detached steps went on to finish the update. The
interactive shell now reports a torn-down socket as a transport error, and the
agent update's retry and warning paths also catch `OSError`. Confirmed on a live
clish-login host: the job now ends as succeeded.

**No Upload to Mgmt for CPUSE agent packages.** The management server's
Package Repository doesn't accept Deployment Agent packages, so the Packages
tab no longer offers Upload to Mgmt for them, and the server refuses the
request if it is sent anyway. Install them per host with Update CPUSE Agent.

**Jumbo packages read "JHF Take <n> for <version>".** The Packages tab's
Package Info column shows a Jumbo Hotfix as, for example, "JHF Take 17 for
R82.20" instead of "R82.20 · Take 17 · JUMBO".

**Radio buttons stay round.** Option radios beside long, wrapping labels no
longer shrink into ovals.

## v1.6.5

**Plainer wording in the Update CPUSE Agent dialog.** The options now read
"Install CPUSE Agent <build> from the package repo" and "Update from Check
Point cloud", in the normal font rather than a filename and the raw clish
command. The cloud option's note now says it doesn't end open clish sessions.
The top box shows only the host's current agent build.

## v1.6.4

**More space in the Update CPUSE Agent dialog.** The update options no longer
sit right against the "Currently running" box.

## v1.6.3

**Fixed: the CPUSE agent update never ran its post-install steps.** After
`rpm -Uhv --force`, the update starts sk92449's remaining steps (killall clish,
the confd restart and `dastart`) as one detached script. On a host where the
job reaches expert mode from clish, the command that launched that script
failed with a bash syntax error, so none of those steps ran. The job also
waited 3 minutes for the script's log before failing. The launch command is
fixed. If the script still doesn't start, the job now fails at its first check
and reports why.

**The agent RPM keeps its shipped name on the host.** It is transferred as
`/var/log/upload/CPda-00-00.x86_64.rpm` (whatever name it has in the package)
instead of a job-prefixed name, and removed after the update.

**New: update the CPUSE agent from Check Point's cloud.** The Update CPUSE
Agent dialog now offers two choices: install the newest stored agent package,
or run `installer agent update not-interactive` so the agent updates itself
from Check Point's cloud. The cloud option needs internet access on the host,
but no package and no expert password. It runs as a `cpuse.dacloud` job and
records the agent build before and after. It succeeds when the command does,
and a build that stays the same is reported as a warning. If no stored package
is newer than the host's agent, the package option is disabled and only the
cloud update is offered.

**Update CPUSE Agent shows wherever a host is behind.** All Gaia versions share
one CPUSE agent, so the link now shows when a host's agent is older than the
newest stored agent package, or older than the agent on any other management
server or firewall in the environment. Before, it showed only when a newer
package was stored.

## v1.6.2

**Fixed: the CPUSE agent update refused current agent packages.** It required
the RPM name `CPda-00-00.i386.rpm` that sk92449 gives, but current packages
contain `CPda-00-00.x86_64.rpm`. Any single `CPda-*.rpm` in the package is now
accepted and installed under its own name. A package with none, or with more
than one, is still refused before anything is transferred.

**The agent update job type is now `cpuse.daupgrade`** (it was
`cpuse.agent_upgrade`). Jobs already recorded under the old name are renamed
when the database is upgraded, so the Jobs tab's filters cover them too.

## v1.6.1

**The CPUSE agent update is now a per-host link.** The "Upgrade the CPUSE
Deployment Agent" picker and button are gone from the Management and Firewalls
panels. Instead, a host's status line shows an **Update CPUSE Agent** link next
to Refresh, but only when the Packages tab holds a Deployment Agent build newer
than the one the host last reported. The link installs the newest such build.
When the job ends, whether it succeeded or failed, it refreshes that host's
details with the job's own credentials, so the list is current even in
environments that don't store credentials. Agent packages are listed on the
Packages tab as "CPUSE Agent <build>".

**Fixed: the agent update now follows sk92449's full offline procedure.**
v1.6.0 installed the RPM and then only waited for the agent to report its new
build. Each update now does the following:

1. Unpacks `CPda-00-00.i386.rpm` from the package (it must be the only one)
   and transfers just that file.
2. Runs `rpm -Uhv --force` on it.
3. Kills the clish daemons with `killall -v clish clishd`.
4. Restarts confd with `tellpm process:confd` and `tellpm process:confd t`.
5. Starts the agent with `$DADIR/bin/dastart`.

Killing clish can end the job's own SSH session, so steps 3 to 5 run as one
detached script that writes a log on the host. The job then reconnects, reads
that log to record each step's exit status, and confirms the new build. The
host's other clish sessions also restart, as sk92449 expects.

**Fixed: agent packages were hidden from the CDT package picker.** In v1.6.0
they were left out of every package picker. They're now left out only of the
CPUSE import pickers.

## v1.6.0

**Upgrade the CPUSE Deployment Agent from a stored package.** Upload a
Deployment Agent package (for example `DeploymentAgent_000002885_1.tgz`) to
the Packages tab. Its Package Info column shows the agent build taken from the
filename (here, "CPUSE Agent 2885"). The Management and Firewalls
panels now have an **Upgrade the CPUSE Deployment Agent** row. It upgrades the
agent on each selected Gaia host as a tracked job, using the offline procedure
in sk92449:

1. Check the running build and refuse a downgrade. If the host already runs
   that build, the job ends without changing anything.
2. Upload the package and verify its sha1 on the host.
3. Extract the RPM and install it with `rpm -Uhv --force`.
4. Wait until the agent reports the new build.

The job doesn't reboot the host. Spark firewalls have no Deployment Agent, so
they are skipped. Agent packages are kept out of the CPUSE import pickers, and
an attempt to import one into CPUSE is refused.

## v1.5.1

**Small screens get a warning.** Convoy's UI is built for a desktop-sized
display and deliberately doesn't scale down. Below 900 px wide (phones, small
windows) a banner above the header now says so and suggests a larger screen.
Dismissing it hides it for the rest of that browser tab's session.

**Fixed: a completed install could be marked failed by the host's reboot.**
After CPUSE reports a package Installed, Convoy reconnects to copy CPUSE's
install log into the job. When the host began its post-install reboot
between that connect and the read (typically while entering expert mode),
the dropped session failed the whole job, though the install had succeeded.
The log capture is best-effort: a drop there is now a warning, and the job
succeeds.

**Fixed: an install CPUSE rolled back stayed "running" for hours.** When a
component of a bundle fails mid-install, CPUSE undoes it and the package
goes from "Installing (NN%)" back to "Imported". Once an install has shown
a percentage Convoy waits without a stall limit, so it kept polling that
unchanging "Imported" until the 4-hour ceiling, holding the host's lock
the whole time. A return to "Imported" after progress now fails the job
at once, saying CPUSE rolled the install back and to check its
installation log before retrying. That log is captured into the job too:
when `show installer package` doesn't name one, Convoy takes the newest
`install_*.log` in `/opt/CPInstLog` written since the install started.

## v1.5.0

**Jobs that can safely overlap now run together, and the rest are refused.**
The runner ran at most two jobs at once, whatever they were, and the only
rule about what could overlap was one job per host. Each job now declares
what it holds until it finishes, and a new job that collides with a pending
or running one is refused when submitted, naming the job in the way and why:

- **Same host**, as before, now for every host job. Credential bootstrap,
  Connect to Primary and the Management API repair used to skip the check.
- **CDT candidates.** A queued or running CDT prepare or execute holds every
  firewall its candidates file names (a cluster's name covers its members),
  so no other job can start on them. Candidates can't be edited while
  either job is queued or running.
- **One reboot per cluster.** Installs and uninstalls on two members of the
  same cluster are refused, as are two on management servers in the same
  environment, so an HA pair never goes down together. A CDT execute counts
  as a reboot for its candidates' clusters. Members whose cluster discovery
  hasn't named yet are treated as one cluster.
- **The primary's Management API.** Package pushes to the repository,
  Connect to Primary and credential bootstrap can share it; the API repair
  (which restarts it) and an install or uninstall on the primary need it to
  themselves.

These refuse rather than queue because nothing yet checks that a cluster
peer came back healthy before the next one goes down. Jobs that don't
conflict run in parallel, up to 8 at once, with at most 3 package transfers
(imports, Spark image transfers, CDT stage, repository pushes) and at most
`max_concurrent_firewalls` installs. A job over a limit stays pending, its
Jobs-tab output saying what it is waiting for, and doesn't hold up the jobs
queued behind it. The check and the insert are one transaction, so two
requests racing for the same host can no longer both be accepted. Refusals
return HTTP 409 instead of 400. Schema migration v32 adds the jobs table's
`locks` column; a job queued before the upgrade keeps blocking its host.

**Fixed: a finished job could stay "running" in the Jobs tab.** The table was
only re-rendered while a job was pending or running, so when the last active
job finished, the tick that saw it finish skipped the reload and its row kept
the old status until something else (such as opening its log) reloaded it.
The table now also reloads on any tick where a job's status changed.

**Fixed: a long package filename overflowed the install confirmation.** The
filename was part of the dialog's title, so a typical Jumbo bundle name ran
past the card and pushed the close button out. The install and package-delete
confirmations now say "Install on *host*?" / "Delete package?" and show the
filename in its own box that wraps at any character, and every modal title
now wraps instead of overflowing.

## v1.4.3

**A queued job starts as soon as a slot is free.** The runner allows two jobs
at once, but it only looked for new work when a running job finished. A job
submitted while another was running sat in PENDING for the whole length of
that job, even with the second slot free: an install on one host waited out a
multi-GB import on another. The runner now wakes as soon as a job is
submitted, including from the web app's worker threads, and still re-polls
every second as a backstop. Which jobs may run together is unchanged.

## v1.4.2

**A package upload refused by a reverse proxy now says so.** nginx rejects
request bodies over 1 MB by default, so a Jumbo or upgrade package uploaded
through it failed with a bare "Request Entity Too Large". The upload error now
names the proxy's request-size limit (nginx: `client_max_body_size`) as the
cause, and the README gains a Hosting Behind a Reverse Proxy section with the
nginx settings for multi-GB uploads. Convoy's own 413 for an upload over
`CONVOY_MAX_UPLOAD_BYTES` keeps its message. Other upload errors over HTTP/2 no
longer show an empty message when the server sends no detail.

## v1.4.1

**Repaired `main` and removed internal notes from the repo.** A merge on
2026-11-06 committed unresolved conflict markers in 21 files, so `main` did not
import; it is rebuilt on v1.4.0, with the later README roadmap edits carried
over. The `.claude/` folder of internal development notes is no longer
published, and code comments, the README and this changelog no longer point
into it. The Spark expert-login error message drops its pointer to those notes.
No behaviour change.

## v1.4.0

**Bootstrap can log in and run the commands for you.** Closes the punch-list
item for a one-time login in place of pasting the bootstrap commands on each
management server. The Bootstrap initial management access panel gains **Log in
and run for me**: give the primary's address and an existing Gaia login (for
example the box's own admin), and Convoy SSHes in with it and runs the same
commands the panel shows. It then carries straight on to Connect to Primary,
pre-filled with that server and the new account, and on to Discover servers,
where importing offers to create the account on the discovered servers with the
same login. You still confirm each step in its own dialog, and cancelling any of
them stops the flow there. The existing login is used only for bootstrapping
and is never saved: not to the credential store, the job record, or any log or
error message, which also redact the new account's password hash. Both the
browser and the server hold it in memory only until the setup finishes or is
cancelled. If another session holds the server's clish configuration lock (an
open WebUI session, say), the run takes it with `lock database override` and
retries the command, noting that in the job log. In an environment that stores
credentials, the expert password is required up front, because Connect to
Primary logs in with the saved set.

**Connect to Primary now works in environments that don't store credentials.**
Its Run button never sent the one-off SSH and expert passwords such an
environment needs, so the job was refused. It now prompts for them, as every
other job there does.

## v1.3.2

**The Credentials table shows the default pill where Make default would be.**
The default credential set's pill sat beside its name, while every other set's
Make default button sat in the actions column, so the one piece of state moved
between two columns depending on the row. The pill now takes the button's
place in the actions column, and the Name column holds just the name.

## v1.3.1

**Manage Environments settings toggle only from the checkbox itself.** Each
row (encrypted credential storage, skip verify by default) used to span the
whole modal, so a click anywhere on it, blank space included, flipped the
setting. That was easy to do by accident, especially credential storage, whose
disable path deletes stored credentials after a confirmation. Now only a click
on the checkbox changes anything.

## v1.3.0

**Manage Environments is now a collapsible, reorderable list.** Only one
environment is expanded at a time. Opening the modal expands the one the picker
has selected, and expanding another collapses it. A collapsed row shows just the
name and type. The name and type are now plain text rather than an always-live
input box and dropdown, because both are set once and rarely changed. Rename and
Change type (shown only on the expanded row) open an editor with Save and
Cancel, and Change type previews the chosen type's description before you save
it. Environments can be reordered by dragging the handle beside each name, or
by focusing the handle and pressing the arrow keys. The Env picker follows the
same order. The order is stored server-side, so it is shared by everyone and
survives restarts. Existing environments keep their alphabetical order until
moved, new ones are added at the end, and a renamed environment keeps its
place.

## v1.2.0

**Every confirmation and message now uses the app's own UI, not the
browser's.** Twelve yes/no gates still used the browser's native confirm
dialog, among them deleting an environment, accepting a changed SSH host key,
installs that can reboot a host, and CDT execute. Every toast message was a
native alert. Besides looking out of place next to the coded modals, the native
dialogs froze the page, so job polling and live status stopped while one was
open. Browsers also let you suppress them after a few in a row, which silently
threw away error messages. Confirmations now open a shared modal that sits above
any dialog it is opened from. Destructive ones get a red action button and start
with focus on Cancel, so a reflexive Enter never confirms one. Escape cancels
only the confirmation, not the dialog behind it. Messages are now non-blocking
toasts in the bottom-right corner. Informational ones fade on their own, while
failures and warnings stay until dismissed so none is missed. The purpose-built
gates, such as typed-name uninstall and the command previews, are unchanged.

## v1.1.2

**Connect to Primary only offers the primary that fits the environment.** An
environment is entirely SMS or entirely Multi-Domain, yet the Provisioning tab's
Connect to Primary panel offered both Primary SMS and Primary MDS as its Role,
so an operator could record an SMS primary in an MDS estate or the reverse. The
Role now lists only Primary MDS for a Multi-Domain environment and only Primary
SMS otherwise, and it follows the environment when you switch environments or
change one's type. The server refuses a mismatched role from any caller too, so
the API cannot be used to slip the wrong kind of primary in.

## v1.1.1

**Refreshing one cluster member now refreshes the rest of its cluster.** A
ClusterXL member never changes state alone — patching one moves the cluster's
live roles, so the peer that was Active before an install is Standby after it.
The automatic, out-of-band refresh (after a package or install job, and after a
firewall is added or discovered) only ever queried the one host it was triggered
for, which left every other member of that cluster showing an Active/Standby
role that was no longer true until someone clicked Refresh on each of them by
hand. The refresh now fans out to the peers sharing the host's cluster name.
Members whose cluster object name has not been discovered yet still refresh
alone — without a name there is nothing to group by, and "every cluster member
in the environment" would be far too wide a net.

## v1.1.0

**"Gateway" is gone; the tool says "firewall" everywhere.** Closes the standardise-
nomenclature punch-list item. The estate had two words for the same box — Check
Point's "Security Gateway" in the older code and UI copy, "firewall" in everything
written since — and the seam ran through the role picker, the CDT tab, panel help,
the config file and the database. There is one vocabulary now: the `gateway` role
is `firewall`, the "Gateway deployment (CDT)" panel is "Firewall deployment (CDT)",
`services/gateway_bootstrap.py` is `services/firewall_bootstrap.py`, and the prose
in every docstring, comment, README line and help panel follows.

Nothing an operator already has stops working. A stored `gateway` role is rewritten
to `firewall` by a new v30 schema migration; an inventory YAML on disk — out of that
migration's reach — is resolved by `Role._missing_`, so the retired spelling still
loads. `defaults.max_concurrent_gateways` in an existing `config.yaml` keeps
applying under its new name, `max_concurrent_firewalls`, through a validation alias
rather than silently reverting to the default of 2 — it caps blast radius, so a
value quietly disappearing is exactly the wrong way to fail. Each of those three
paths has its own test.

Check Point's own wire vocabulary is deliberately untouched: the Management API
command is still `show-gateways-and-servers`, the object types discovery matches on
are still `simple-gateway` / `CpmiGatewayCluster`, and `run-script`'s task detail
field is still `gatewayName`. Those are the vendor's names for their protocol, not
ours, and renaming them would have broken discovery.

**The Jobs table's Cancel button stays inside the panel.** When the columns did not
fit — a long target name, a narrow window — the table scrolled sideways inside its
own box, as intended, but the Cancel button on a running job sat at the *table's*
right edge rather than the visible one, so it was drawn past the panel border and
clipped. The actions column is now pinned to the right edge of the scrolling box,
so the button stays whole and clickable at any width.


## v1.0.0

**First stable release.** No new subsystem since rc.2 — the version number
promotes the release-candidate series, which has been deployed from the published
image and driven against real gear. What follows is what changed on top of rc.2.

**Hosts refresh themselves when they should.** Detected state (version, JHF,
CPUSE agent build, packages ready to install) was refreshed by the operator's
own Refresh link and, on the way out, by a *successful* import or install. That
left two blind spots: a host just added or discovered read "Not yet checked."
until someone clicked Refresh, and a job that failed, timed out or was cancelled
— exactly the case where the host is most likely to have changed under you —
never refreshed at all, because the in-job refresh cannot run when the failure
IS the connection. A new `services/state_refresh.py` covers both, out of band:
one background query per host after it is added, and after any
import/install/uninstall/transfer/push job on it, whatever the outcome. Every
refresh is read-only, never blocks the job or the request that triggered it, and
stays silent where there is nothing to connect with (credential storage disabled,
or a Smart-1 Cloud management server with no SSH account). The UI notices one
landing through a new `state-version` token rather than by polling the tables.

**The footer says when a newer build is published.** It now reads
"Build x.y.z is available" beside the running version, linked to that release's
notes, when GitHub has a higher tagged release. Cached for hours, 5s timeout,
every failure swallowed — an instance with no route to github.com simply shows
the version it always did. `CONVOY_DISABLE_UPDATE_CHECK` turns the outbound call
off entirely.

**The Jobs table stays inside its panel.** A long target — a Smart-1 Cloud
tenant's `<tenant>.maas.checkpoint.com` is 40-plus characters — widened the whole
table until the Output column was drawn past the panel's right edge. The Target
column now ellipses like Output (full value on hover), and the table scrolls
inside its own box rather than over the border if the columns still do not fit.
A Smart-1 Cloud connect job also shows its environment name there instead of the
tenant hostname: there is exactly one tenant per environment, so the name
identifies it just as precisely and in a fraction of the width.

**Smaller UI corrections.** Editing a credential set showed its name — which
cannot be changed, it is what identifies the set being updated — in a read-only
text field that still looked typeable; it is plain text now. The Packages table's
expandable "Compatibility note" row is gone: it restated what the Package Info
column already shows. The Management Servers and Firewalls panels each gained one
line between the package-import controls and the host table, saying that the
controls act on whatever is selected below — which was not obvious from either
half on its own.

**Documentation.** The comments in `docker-compose.yml` and `.env.example` are
roughly half their previous length, and `.env.example` is now grouped in the
order a deployment needs it: core, authentication, LDAP, sessions, HTTPS,
packages, logging.

## v1.0.0-rc.2

The image now carries `CONVOY_CONFIG=/data/config.yaml` itself. rc.1 seeded a config into the data volume and then only read it if the *caller* pointed at it — which `docker-compose.yml` does, so the documented path worked, but a bare `docker run ghcr.io/jburanen/convoy` (the most natural first thing anyone tries) fell back to built-in defaults whose relative paths resolve against `WORKDIR`. That is root-owned, so the container died as uid 1001 with `PermissionError: [Errno 13] Permission denied: 'state'` while a perfectly good config.yaml sat in /data, unread. Found by smoke-testing the published rc.1 image before releasing it, which is what that step is for. The path is now one fact in the image, used by both the entrypoint that seeds it and the app that reads it; compose still sets it explicitly, where it now agrees with the image rather than rescuing it.

rc.1 is left published and unreleased rather than being silently rebuilt under the same tag: a published image tag that changes content underneath its consumers is precisely the habit worth not starting on the first release

## v1.0.0-rc.1

**First release candidate, and the first release that is a container rather than a checkout.** `docker-compose.yml` now pulls `ghcr.io/jburanen/convoy` instead of building: an operator takes that one file and runs `docker compose up -d`. No clone, no `--build`, no toolchain.

Three things had to change for that to actually work on a host that has never seen this repository:

**The image carries its own config.** `Config.load()` treats a missing config file as fatal, and v0.79.5 fixed that for a clone by seeding `data/config.yaml` in `scripts/deploy.sh` — which only ever helps a deployment made from a checkout. The image now ships `examples/config.example.yaml` and seeds the data volume from it on first start (`docker-entrypoint.sh`), so the seeding lives in one place that covers both paths, and `deploy.sh`'s copy is gone. The entrypoint also reports an unwritable volume as itself rather than letting it surface as an unexplained health-check timeout — the same first-run trap, one layer down.

**Data lives in a named volume.** `/data` in the image is owned by uid 1001, the account the container runs as, and Docker initializes a fresh named volume with the image's ownership — so a bare `docker compose up -d` works on any host. A bind-mounted host directory cannot do that: it arrives owned by whoever ran compose, and the container gets `Permission denied`. That is why the dev-host deployment has always needed `DEPLOY_UID`/`DEPLOY_GID` from `scripts/deploy.sh`. The compose file documents the bind-mount alternative, and how to back the volume up, for anyone who wants a directory they can tar.

**Building from source is now its own file.** `docker-compose.dev.yml` keeps the `build: .` and the `./data` bind mount the test host uses; `scripts/deploy.sh` passes `-f` on every compose call. Nothing about the dev workflow changes — the split just means the file end users run has no build stanza to ignore.

`.github/workflows/release.yml` publishes on any `vX.Y.Z` tag: pytest, ruff and mypy first, then build and push `:<version>` and `:latest`. A tag whose code fails the suite never becomes an image anyone can pull. The GitHub Release itself is created by hand afterwards, deliberately — a release pointing at an image nobody has run is a claim, not a result

## v0.82.1

No API key field in the credential-set editor on a Smart-1 Cloud environment (operator-specified 2026-08-27). The one API key such an environment has is the tenant's, captured and stored by Connect to Smart-1 Cloud in v0.82.0 — offering the field here only invited a second, unused copy of a management credential inside a set that exists to log in to *firewalls* over SSH, where it is never used. The field is hidden, `api_key` is never sent from the hidden input, a new set now requires an SSH password or private key (an API-key-only set is no longer something this form can create), and the hint says where the Management API key actually lives. The SSH username label drops its "or the API user" wording, which no longer describes anything.

Blank still means *unchanged* on an edit, and the payload sends null rather than an empty string, so opening the tenant's own `smart-1-cloud` set in this editor and saving cannot wipe the key that reaches the tenant. The Credentials table keeps its API column: on these environments it ticks exactly one row — the tenant's set — which is a true statement about a secret that is stored, and hiding it would make that invisible

## v0.82.0

**Smart-1 Cloud environments get their own Provisioning panel**, replacing Management Servers there entirely (operator-specified 2026-08-27). Check Point hosts the management server for these estates, so there is nothing to bootstrap, no Connect to Primary, no SSH user, port or credential set to assign, and no estate behind it to discover — the Management Servers table describes servers the operator owns and reaches over SSH, none of which is true of a hosted tenant. Connect to Smart-1 Cloud collects the three facts printed on one screen in Smart-1 Cloud (Settings → API & SmartConsole), which shows the login request verbatim: the maas URL prefix, the tenant UUID, and the Management API key. The prefix field accepts the bare prefix, the full hostname, or that whole URL pasted. Auth is the classic `{"api-key": ...}` → `X-chkp-sid` flow — deliberately not the Infinity Portal `clientId`/`accessKey` → bearer-token flow, which is a different key for different services and which Check Point's own documentation does not establish as accepted at `web_api`.

A tenant is **not** a new kind of object: it is stored as the environment's one management server (`env_hosts`, migration v29 adding `mgmt_api_context` for the tenant UUID) with the key held in an ordinary credential set assigned to it. Discovery, package-repository pushes and every other Management API caller are unchanged, because a `Host` plus an API key is exactly what they already need — the only code that learned about Smart-1 Cloud is the URL builder, which inserts the tenant path segment, and the new service. `Host` validates that segment to a bare identifier: it is interpolated into the URL the environment's API key is sent to, so a value carrying a slash or a scheme could redirect that key. TLS verification now defaults **on** when a tenant path is present — a public Check Point host with a real certificate, unlike the self-signed on-prem server the old blanket default was written for. Connecting proves the credentials by logging in *before* storing anything, so a mistyped UUID or a revoked key leaves no half-configured server row for the next job to trip over, and it runs synchronously with an audit record, like credential CRUD. Firewalls in these environments are untouched: still reached over SSH, still patched the same way. Closes two Punch List items — the S1C API endpoint URL, and a separate bootstrapping flow for API-only scenarios

**First-run configuration reaches a redeployed instance again.** Since v0.80.0 first run has opened the full Manage Environments modal — every option for the environment present while it is being named, not just a rename. Whether it opened at all was gated on a flag in `localStorage`, which lives in the browser while a clean install returns the *deployment* to exactly the first-run state: once dismissed, no later `deploy.sh --reset` on that machine ever showed the guidance again, which is the one case it exists for. The gate is now the deployment's own state — one environment, still named `default`, no servers, packages or credential sets, and every setting still at its default. Configuring anything (a rename, a type, credential storage, skip-verify) makes it false on the next load, so it retires itself without remembering anything, and all four controls now also hide the note the moment they are used

## v0.81.0

Two Spark fixes, related more closely than they look.

**A transfer leaves `bashUser` the way it found it.** `spark.scp` turned it on before the upload and off afterwards unconditionally, so a device the operator had deliberately left with shell access came out of an unrelated upload with it silently revoked. It now detects the existing state and skips both halves when it was already on (operator-specified 2026-08-27). No probe command was needed: `bashUser on` is what makes the account's login shell bash, so such a device drops an SSH login straight into expert with no clish prompt — exactly what `enter_expert()` already reports by returning False. The session's own landing prompt is the evidence. Skipping the redundant enable just saves a command; skipping the disable is the half that matters.

**`fw ver` runs in a shell that can find it.** The post-install verification failed `bash: line 1: fw: command not found` (rc 127) on a firewall whose upgrade had genuinely succeeded — the device was on the new build, only the step confirming it could not read the version back, so the job was reported as failed. The shell is not the variable: `fw ver` is valid in clish and expert alike (operator-confirmed, by hand, in both). What matters is Check Point's PATH, which the profile an interactive *login* shell sources sets up — and `exec_command` gets neither interactive nor login. The operator running it at that same moment worked for precisely that reason. It now goes through `bash -lc` when the login shell is bash, stays bare when it is clish, and falls back to `clish -c` once if that fails, since one call decides whether a completed upgrade is called a success. Both call sites use it — the post-install check and the Firewalls-tab Refresh, which would have failed identically. And the first fix above makes this far more reachable: a device that keeps `bashUser` on now hands every later job a bash login shell

## v0.80.0

The Manage Environments modal's two checkboxes (Multi-Domain, API-only) become one **type** picker inline with the environment name: SmartCenter (SMS), Multi-Domain (MDS) or Smart-1 Cloud, with a note under the row explaining whichever is selected. The two flags were never really independent - the three combinations an operator actually deploys are exactly these, while a checkbox pair also offered "MDS + API-only", which nothing here is built to drive. Applied through a new `POST /api/environments/{env}/type` that sets both flags in one call: driving a single picker through the two existing endpoints in sequence could leave an environment in precisely the combination the picker exists to prevent, permanently if the second call failed. `api_only` wins on read, so a legacy row carrying both flags shows as Smart-1 Cloud and is normalized the next time the picker is touched. First run opens this same modal too, with an added note carrying the guidance the old rename-only welcome dialog held (one environment per management system; one for the whole MDS, not per domain) - so every option for the environment is in front of the operator while they are naming it, instead of the name being settled first and type and credential storage discovered later. That dialog is gone. Its subtlest rule is kept: only an explicit choice (renaming, or setting the type) is remembered per browser, so a stray Escape or backdrop click cannot suppress first-run guidance forever

## v0.79.6

Says which account it is logging in as. A credential set with no `ssh_username` authenticates as whatever stale value sits in the host's own `Host.ssh_user`, and the only evidence was a rejected login in the *device's* auth log naming an account the operator never chose - real report 2026-08-27, an SG1800 refusing `admin` while its assigned set named a different user. v0.79.3 made a username mandatory on new saves, but rows predating that rule still carry none, and nothing in the tool ever said which name it had resolved. `spark.testcred` now logs `connecting over SSH to <host> as '<user>' (credential set)` before connecting, or a warning naming the fallback and where it came from when the set is silent; every connection also logs the resolved username and its source to the server log, so this is answerable for any job. The resolution itself is unchanged and was verified end-to-end against the real factory: the credential set wins whenever it names anyone

## v0.79.5

`scripts/deploy.sh` now seeds `data/config.yaml` from `examples/config.example.yaml` when it is missing. `Config.load()` treats a missing `/data/config.yaml` as fatal, so a first deploy from a fresh checkout built and started a container that then died on boot - surfacing as an unexplained health-check timeout rather than as "you have no config". The seed only ever creates what is absent; an existing config.yaml is operator-edited state and is never overwritten, which is what makes it safe on every deploy. The `--reset` branch's own copy of that step is gone: it ran *before* `git pull`, so a reset restored the example as it stood before the pull, and reset deletes config.yaml anyway - so the seed picks it up like any other first deploy. One code path instead of two

## v0.79.4

Password fields in the credential-set modal (SSH password, expert password, API key) now carry an eye button inside the field, so a long secret can be checked while it is typed instead of pasted blind. Wired generically - the form is scanned for `input[type="password"]`, so a field added later gets one for free - with inline SVG icons, since the page loads no external assets. `type="button"` on the toggle matters: a bare `<button>` in a form defaults to submit, which would have saved the set on the first peek. The revealed state is never sticky either: `form.reset()` clears values but leaves the input's `type` alone, so a field revealed before saving would still be readable the next time the modal opened - it is put back to masked on both open and close. The eye is skipped in the tab order (it is still reachable by mouse, and carries `aria-pressed`/`aria-label`). Also carries the JS half of v0.79.3, which shares this file: the credential form now requires an SSH username alongside any SSH secret

## v0.79.3

Storage-enabled environments still showed the per-host "SSH user" field in Add/Edit Server and Add/Edit Firewall, and a Spark gateway kept logging in as `admin` even though its assigned credential set named a different account. Two causes. First, a CSS specificity bug: `.stacked label` (class + type) outranks the generic `.hidden` (class alone), so *every* label in a stacked form threw the class away regardless of source order - the JS had been toggling it correctly the whole time. The same bug ran the other way too, showing the Credential set picker on storage-disabled environments. `#cp-user-label` already carried a one-off fix for this; `.stacked label.hidden` now covers the class of bug rather than the next instance of it. Second, `ssh_username` was optional on a credential set, so a set carrying an SSH secret without one silently fell back to the host's own `Host.ssh_user` - a field the UI hides and stops maintaining the moment storage is enabled, so it holds whatever stale value was last there. That is the same drift the v0.79.3 fix addressed, through the hole that fix left open: it made the set authoritative but left the set free to say nothing. A username is now required on any set carrying an SSH secret, on edit too, so an older set without one has to gain a username rather than carry the gap forward. Keying it off the set's contents rather than a host's role lands the rule exactly where it belongs: firewalls always use SSH sets and always require it, while an API-only environment's management sets carry only an API key and don't. Also fixes the transfer path, which checked the resolved username directly and raised instead of falling back - so a session that had connected perfectly well refused to transfer, while naming the account it was already logged in as

## v0.79.2

Punch List bookkeeping: drops the three items v0.79.0 and v0.79.1 closed - the modal-dismissal-on-drag bug, partial credential-set updates, and the optional API key on API-only environments - which arrived in the list while those fixes were already being written, so they were never removed when the work shipped

## v0.79.1

Click-dragging to select text in a modal's field and releasing the button outside the dialog closed the modal, discarding whatever had been typed - reported against the credential-set editor, but every modal in the app had the same shape. The backdrop check was `ev.target.id === "<modal>"` inside a click handler, which is true both when you click the backdrop and when you merely *release* on it after pressing inside: the browser reports such a click against the nearest common ancestor of press and release, which is the modal container itself. All 20 handlers now share one `onBackdropClick()` helper that requires the press to have landed on the backdrop too, clearing the flag on every click so a press inside can't leave it armed for a later one. Carries the UI half of v0.79.0 as well: the credential modal's SSH fields are no longer hidden on API-only environments, and its form-level checks mirror put_set's new content-based rules

## v0.79.0

Credential-set validation keyed off the environment's access mode rather than the set's own contents: an API-only environment *required* an API key, everything else *required* an SSH secret. That was wrong in both directions. `api_only` only ever governed management-plane hosts (`HostConnector._check_ssh_reachable` exempts firewalls, which such an environment still patches over SSH), yet the credential modal hid the SSH fields whenever the environment was API-only - leaving no way to store the very credentials its firewall jobs need. And an API-key-only set became un-editable the moment its environment was toggled off API-only, since every save then demanded an SSH secret the set was never meant to have. The `api_only` parameter is gone from `put_set`; a set now needs an SSH secret **or** an API key, and one carrying an SSH secret needs exactly one of password/key plus an expert password. An API-key-only set needs neither. The SSH fields stay on offer in every environment - only the hint text changes with the mode. Also fixes the one edit that was genuinely impossible: switching a set from an SSH password to a private key, where the merge kept the stored password, the new key arrived alongside it, and the not-both check rejected the pair with nothing the operator could type to resolve it. Supplying either SSH secret now displaces the other; omitting both still keeps whichever is stored

## v0.78.6

A Spark gateway whose user is configured `bashUser on` lands you directly in expert at login, with no clish prompt in between - but `enter_expert()` sent `expert` regardless, asking for a password the session doesn't need and leaving either a not-found error or a pointless nested shell behind in the device's own history. It now reads the greeting the device sends at login first, and returns without sending anything at all when that greeting is already an expert prompt. A device that greets with silence still gets `expert` sent, exactly as before - no greeting is not evidence of being elevated. `spark.testcred` says so plainly in the job log rather than reporting a plain pass, because a run that never escalated never exercised the credential set's expert password. The test fakes were modelling a device that prints no prompt at login, which no real device does; they now open with one, and carry an `already_expert` flag for the bashUser-on case

## v0.78.5

`spark.testcred` failed against a real SG1800 *after* proving exactly what it set out to prove - the job log read `SSH login succeeded` then `expert mode entered successfully`, and only then `TransportError: SSH channel closed while waiting for '[>#]\s*$'`. The failure was in teardown: `GaiaExpertSession.exit_expert()` sends `exit` and waits for the clish prompt to come back, but that device doesn't treat expert as a nested shell to pop out of - it answered `exit` / `logout` and hung up, which is not what a 2026-08-19 probe saw on a different live Spark, where `_LOGIN_PROMPT` matched cleanly - so this is device- or build-dependent behaviour, not a regex that was simply wrong everywhere. A closed channel now counts as a successful exit, since all three callers (`_do_test_credentials`, `_enable_bash_user`, `_disable_bash_user`) close the shell on the very next line, so the device closing it first is the same destination reached sooner. `TransportTimeoutError` is deliberately re-raised ahead of that: it subclasses `TransportError`, so a bare catch would have swallowed it too - and a channel that stays open without ever returning a prompt is a stuck session, not a finished one, and still fails the job

## v0.78.4

Switching tabs kept the page's scroll position, so going from a long tab to a short one (CPUSE to Jobs, say) landed you partway down the new tab - or past its end, staring at whitespace - instead of at the top of what you'd just opened. The panels swap in place and nothing ever touched `window.scrollY`. `selectTab` now resets the scroll on an actual tab change, reading the outgoing tab from the DOM rather than tracking it separately so the two can't drift; clicking the tab you're already on still leaves your position alone. The reset is instant rather than smooth - the content has already been swapped by then, so an animated scroll would only blur through a tab you never asked to look at - and it nudges the header's scroll state directly, because `scrollTo(0, 0)` fires no scroll event when you were already at the top and the fade strip would otherwise linger on an unscrolled tab

## v0.78.2

`cpuse.install` and `cpuse.uninstall` left the Jobs tab's Output column empty for the whole run, so the only way to see how far an install had got was to expand the row and read the log - despite CPUSE reporting its own progress (`Installing 45%`) on every poll, which was already being written to that log. Those jobs now set the same Output-column headline the SCP/upload reporters and Spark install already used: `verifying`, then `installing` while the install command itself is running (which can sit for a while before CPUSE reports anything), then CPUSE's own status line verbatim once percentages start arriving. Written only when the value actually changes, matching the existing log-on-change rule - a long install parked at one percentage would otherwise rewrite the same value every poll - and cleared however the job ends, so a stale `Installing 45%` can't outlive it

## v0.69.1

v0.69.0's `color-scheme: light dark` fix wasn't actually enough - `#env-picker`'s dropdown popup still rendered with a light background in dark mode. The real cause: Chromium bases the popup listbox's own colors on the select's own resolved `background-color`, and `transparent` (set in v0.68.0 to make the closed control look borderless) gave it nothing usable to theme from, so it fell back to a plain light popup regardless of `color-scheme`. Fixed by setting `background: var(--bg)` instead - identical to the surrounding header, so still invisible as a "box" - plus explicit `#env-picker option` colors as a second guard

## v0.69.0

Four fixes/improvements bundled together. `#env-picker`'s dropdown popup rendered with a light background (unreadable against the dark theme) after v0.68.0 made it borderless - Chromium infers native-control theming from an explicit `color-scheme`, and a transparent/borderless `<select>` gave it nothing to go on; added `color-scheme: light dark` to `:root` so it (and other native chrome) follows the OS preference like the rest of the page already does. Uploading a package on the Packages tab no longer requires a browser refresh before it shows up in the CPUSE/Firewalls panels' "Import a stored package" pickers - those pickers were only ever repopulated by their own panel's full reload, not by `loadPackages()`, so switching tabs alone (which doesn't re-fetch anything) left them stale; a shared `populatePackageSelect()` helper now keeps all of them (plus the CDT tab's own, already-synced picker) in sync from one place. Any job that uploads a file over SSH/SCP (`spark.scp`, CPUSE import, push-to-repo, CDT staging) now surfaces its live "upload progress: NN%" as the Jobs tab's Output-column headline (`ProgressReporter` now calls `ctx.set_status()` too, the same mechanism Spark install's "waiting for reboot"/"pinging" text already used) instead of only being visible by opening the row's raw log. And the Packages tab's own upload field now shows a live percentage too - it switched from `fetch()` to `XMLHttpRequest` (`xhr.upload.onprogress`) for just this one request, since `fetch()` has no upload-progress hook and the browser already knows the file's size upfront from the local `File` object

## v0.68.0

Three header/tab-bar polish items bundled together. The title and tagline now stack in their own column (`#header-titles`) next to a slightly bigger logo (40px -> 46px); `header.condensed` (the same scroll-triggered class from v0.67.0) fades the tagline out (`max-height`/`opacity`, not `display`, so it stays smoothly transitioned) and shrinks the logo back down, leaving just the title on one line once scrolled. The environment picker (`#env-picker`) no longer inherits the shared `input, select, button` box styling (border/background/padding) - it now reads as plain bold text next to the "Env:" label rather than a boxed form control. And a `header::after` gradient strip (28px, background color fading to transparent) now sits just below the pinned tab bar, visible only in the condensed state, so table content scrolling underneath eases out instead of butting flush against the tabs

## v0.67.0

Rebuilt the top header: the subtitle now reads "Patching orchestration for Check Point systems" (was "CPUSE and CDT patch orchestration for on-prem SMS and MDS deployments"), and the logo, "Convoy", subtitle, and signed-in-user/logout controls all sit on one line instead of the title/subtitle stacking separately from a right-column session block. That whole identity row now stays visible while scrolling instead of disappearing with the rest of `<header>` - `<header>` itself (not just `#tabs`) is the sticky element, wrapping both the identity row and the tab bar as one pinned unit, since its containing block is `<body>` (as tall as the whole page) rather than something short it could run out of room inside - the same reasoning that already justified making `#tabs` sticky on its own. `#status-chips`/`#cred-cache-note` deliberately moved outside the sticky header, in normal flow, so they still scroll away like any other contextual content. A new `updateHeaderCondensed()` shrinks the header's vertical padding and logo size a few pixels into any scroll (CSS-transitioned, nothing hides or reflows) so the pinned bar doesn't keep eating a full header's worth of whitespace for the rest of the page

## v0.66.2

`toggleTagInFirewallFilter` (added in v0.66.1) correctly toggled off a single-word tag but re-added a multi-word one instead of removing it - it pushed a multi-word tag onto the token array as ONE element holding an embedded space, which displayed correctly at first but broke the instant that value round-tripped through the input and got re-split on whitespace (the standard way `#fw-filter`'s value is always read back), since a plain `indexOf` could then never match a multi-word tag as a single token again. It now looks for the tag's own words as a contiguous run within the split token array both to add and to remove, so a multi-word tag toggles as one unit correctly regardless of what else is already in the filter

## v0.66.1

Two small Firewalls-table filter follow-ups from last version. The filter box now has an "×" clear button (shown only while it has text, at the input's right edge) instead of requiring a manual select-all-and-delete. And clicking a tag badge already present in the filter now removes it instead of doing nothing - `addTagToFirewallFilter` became `toggleTagInFirewallFilter`, since a click is now genuinely a toggle rather than an add-only action

## v0.66.0

Closes the "warn on a different major version" Spark punch-list item, plus two Firewalls-table filter improvements bundled in the same batch. Installing on a Spark gateway now compares the picked `.img`'s major version against the firewall's currently detected one (first two dot/underscore-separated numeric groups - `R80.10.00` and `R80.10.10` are the same major version, `R80.10.x` vs `R81.10.x` isn't) and, on a mismatch, shows a dedicated confirm modal naming both versions before falling through to the existing reboot confirmation - skipped (not blocked) when either version can't be parsed, e.g. a never-refreshed row or an unusually-named file. Also: each tag badge on the Firewalls table is now clickable (mouse or keyboard) to add it as a token to the filter box and re-apply the filter, narrowing further on each additional click; and the filter itself now matches against the whole detected-state line - version, JHF, CPUSE Agent build, cluster membership - not just name/address/role/credential-set/tags, so a typed or clicked word can hit build numbers too

## v0.65.1

The environment picker lived in `<header>`, which scrolls away, while the tab bar below it is pinned to the top of the viewport (`position: sticky`) - so on any page long enough to scroll, the picker disappeared exactly when you'd want to switch environments mid-task. Moved into the `#tabs` nav itself (pushed to the row's right edge via `margin-left: auto`), so it now stays visible alongside the pinned tabs. Label shortened from "Environment:" to "Env:", and a new `resizeEnvPicker()` (canvas-measured, no layout reflow) narrows the closed `<select>` to fit just the *selected* environment's name - a bare `<select>` otherwise sizes its closed box to the widest option in the whole list, not the current one; the opened dropdown's own item widths are untouched, that's native popup behavior independent of the closed control's width

## v0.65.0

Closes the "built-in help docs" punch-list item, plus a few small UI cleanups bundled in the same batch. Every panel's long-form descriptive paragraph is now a one-clause summary inline, with the full explanation moved behind a new "?" button (always the right-most button in the panel's header row) opening a shared help modal - all 9 panels' brief/full text now lives in one new content file, `web/static/js/panel-help.js`, so wording changes never need to touch `index.html` or `app.js`. Also removed the sliding descriptive-text bar that used to run under the tab row (and its now-dead `CHKP_CPUSE_SHOW_TAB_HINTS` env var/setting) - it duplicated the same information the new per-panel help modals now carry, permanently, for content only useful once. On the Firewalls table, tags now render before (not after) the cluster-membership text on their shared line, and that text drops the redundant word "cluster" (`Active member in <name>` instead of `Active cluster member in <name>`). The Manage Environments modal's API-only toggle label is now `API-only (ie: Smart-1 Cloud)`, naming the motivating use case

## v0.64.0

Added a third environment access mode alongside SMS/MDS: **API-only** management, for estates (e.g. Smart-1 Cloud, or any management server the operator only has a Management API key for) reachable exclusively via the Management API - no SSH/SCP at all. New `api_only` flag on the environment (orthogonal to `is_mds`, same DB-column/`HostConnector`-attribute/manage-modal-toggle pattern already used for MDS-kind and credential storage) is enforced in one place - `HostConnector`'s two SSH chokepoints (`require_credentials`/`connect`) refuse SSH to any management-plane host in such an environment, which transparently covers CPUSE-patching the management server itself, CDT, Connect to Primary, the API-accessibility repair job, and Upload to Mgmt's SCP step - firewalls are untouched, since patching them was never dependent on how the management server itself is reached. Credential sets for such an environment need only an API key (`CredentialStore.put_set`'s new `api_only` parameter skips the SSH-secret/expert-password requirement added in v0.60.0). The UI hides Bootstrap and Connect to Primary on the Provisioning tab, the CPUSE tab's whole Management Servers panel, and the Packages tab's Upload to Mgmt button, and simplifies the Add Server / Add Credential modals down to the fields that still apply. Firewall discovery, gateway SIC-credential bootstrap, and estate discovery's SMS path already ran entirely over the Management API with no SSH involved, so they work unmodified; MDS peer discovery's SSH step already degraded to a warning rather than a hard failure on a missing SSH credential, so an MDS + API-only combination (fully orthogonal - Multi-Domain-ness and access mode are independent) just loses that one piece of best-effort enumeration instead of breaking

## v0.63.0

Spark firmware transfer (`spark.scp`) never checked whether `/storage` actually had room for the image before copying it - unlike the CPUSE-local import path, which has checked `/var/log`/`/` since v0.23-ish. Added a pre-check (fails closed with `PreCheckError`, no override) requiring the image's own size plus 10% headroom - simpler than CPUSE's per-path multiplier scheme since Spark's transfer is a plain file copy with no separate extraction/bookkeeping filesystem to size for. Runs before `bashUser` is even enabled, so a shortfall never touches device state at all. `_free_bytes`/`_fmt_bytes` (the `df -Pk` reader and byte-formatter `PatchingService` already had) moved to `services/common.py` as `remote_free_bytes`/`format_bytes` so both patching paths share one implementation

## v0.62.0

Firewalls had no way to attach operator-defined labels (e.g. "prod", "east-region") - added a `tags` property (JSON list, new `firewalls.tags` column) alongside the existing notes-style fields, edited via a chip-list widget in the Add/Edit Firewall modal (type a tag and press Enter/Add, or pick one already used elsewhere in the environment from the datalist suggestions - free text either way, nothing enforced). Unlike cluster_name/mds_domain, tags are ordinary operator data like notes - every add or edit replaces the full list, never kind-gated to creation only. Displayed on the firewalls table's detected-state row in the same spot cluster membership already occupies, as small badges, and shown even before a firewall's first Refresh (cluster membership itself still needs one, since it's genuinely live-refreshed data - tags aren't). Also wired into last version's free-text table filter, so a tag is now one more thing a typed word can match

## v0.61.0

The Firewalls panel had no way to narrow a long table down to a specific host, subnet, role, or credential set - added a single free-text filter box spanning the table width, above the header row. Space-separated words are ANDed together (each one narrows further), matched case-insensitively against name/role/credential-set as substrings; a word shaped like a full IPv4 address or a CIDR block (e.g. `192.0.2.10` or `192.0.2.0/24`) is instead matched against the address column with real IP semantics - exact equality or subnet containment - rather than as a substring, since naive substring matching on an IP (e.g. "10" hitting any address with a "10" in any octet) would be actively misleading; a partially-typed address that isn't a complete valid IPv4 just falls through to substring matching like everything else. Client-side only (no API round trip), re-applied after every table refresh/add/edit and cleared on environment switch

## v0.60.0

Every non-Spark Gaia host (management servers, CPUSE-patched firewalls, CDT-driven gateways) was provisioned with `/bin/bash` as its service account's login shell - a standing root-equivalent SSH session on every connect, with no elevation step, the opposite of the clish-login-then-`expert`-as-needed posture Spark firewalls already used. Provisioning no longer sets a shell at all (Gaia's own default is clish); a new `GaiaSession` transport detects live per connection whether an account lands in clish or (for an operator's own pre-existing bash-shell account) bash, and only escalates to `expert` the first time a job actually needs a bash-native command (CDT, disk-space checks, sha1 verification, install-log capture, `mgmt_cli`, ...) - clish-only operations like a plain Refresh never elevate at all. File transfer (SFTP/SCP) needs a genuinely bash-shell session, which a clish login can't serve, so it's handled by briefly flipping the account's own shell to `/bin/bash`, reconnecting, transferring, and flipping it back - always, even on failure, since leaving the account on a standing bash shell would defeat the whole point. Every stored credential set now requires an expert-mode password (previously optional except for Spark's own opt-in flag), and a storage-disabled environment's job-time credential prompt now asks for one too, but only for operations that actually escalate

## v0.59.0

Spark install used to guess at its own outcome from whatever its SSH session happened to observe issuing `upgrade_revert_image.sh` - real-hardware testing showed that observation is unreliable in both directions (see v0.58.2/v0.58.3), so it no longer tries. It now leaves that session alone, waits for the device's scheduled reboot to close it, pings the firewall until it responds again, reconnects over SSH, and compares `fw ver`'s reported build number against the installed package's own filename before declaring success - a confirmed mismatch fails the job, and giving up at the ping/reconnect stage without ever finding out is a distinct "timed out, go check" outcome rather than a false failure. The Jobs tab's Output column also now shows live status text ("installing", "waiting for reboot", "pinging", etc.) while an install runs, instead of staying blank until it finishes

## v0.58.2

A Spark install could report "succeeded" against a firewall that was never actually reformatted with the new firmware - real hardware confirmed `upgrade_revert_image.sh`'s own `mount_pfrm_inactive_part()` checks the exit status of the `mount` command that runs *after* `mke2fs`, not `mke2fs`'s own status, so `mke2fs` refusing to format an already-mounted inactive partition (likely a stale mount left by an earlier, incomplete attempt) doesn't necessarily abort the script - it can silently extract the new image onto unformatted, stale storage. The install job now scans for `mke2fs`'s own refusal text and fails the job instead of reporting success, telling the operator to reboot the firewall to clear the stale mount first. Also corrected a misleading log message that framed the SSH session returning control as the job "giving up" before a reboot - the script itself returns control on success too, well before the reboot it schedules for ~1 minute later; removed a redundant `bashUser off` at the start of install (that's transfer's job, at the end of `spark.scp`, not install's to repeat)

## v0.58.1

The Install confirmation dialog for a Spark firewall could say "Skipping `installer verify` — installing directly" - `installFirewallPackage`'s confirm() text was built purely from the (now-hidden, but still present and defaulted) skip-verify checkbox with no regard for host role, and `installer verify` isn't a CPUSE concept Spark has at all (Gaia Embedded has no CPUSE agent). The line is now only added for non-Spark rows

## v0.58.1

Radio buttons (e.g. the Spark firewall credential-scenario modal) rendered as huge, badly-misaligned blobs instead of a normal-sized dot next to its label - the generic `input, select, button` rule (padding/border/background meant for text fields) was being applied to `type="radio"`/`type="checkbox"` inputs too, and a `.stacked input { width: 100% }` rule (same specificity, later in the stylesheet) stretched the box to the full form width on top of that. Checkboxes/radios now get their own reset (native size, no border/background/padding) that out-ranks both

## v0.58.0

The Firewalls panel's "Upload and import to selected" button, for a Spark (Gaia Embedded) `.img` package, also ran the upgrade - a single `spark.scp` job did the whole sequence (SCP the image to `/storage`, then immediately `upgrade_revert_image.sh ... upgrade safe`, rebooting the device) with no way to just stage the file. Split into two independent jobs: `spark.scp` now only transfers and stores the image (no confirmation needed, doesn't reboot anything), and a new `spark.install` job runs the actual upgrade, wired to the same row-level Install button/picker CPUSE-patched firewalls already use (`POST .../install` now dispatches on host role). A transferred image shows up in that picker via the same `installable` cache CPUSE populates from live device state, since Spark has no equivalent query - this tool's own record of what it staged instead; fixed a latent bug found along the way where Refresh silently wiped that list on every check

## v0.57.1

Spark (Gaia Embedded) firmware transfer failed with `TransportError: SFTP upload to <host>:<path> failed: Channel closed` - the transfer reused `Transport.put()` (Paramiko's SFTP subsystem, same call used by the Gaia CPUSE import path) on the unvalidated assumption Spark's SSH server exposed it once `bashUser on` was run, but real hardware confirmed it doesn't - `bashUser on`'s own banner only ever advertised "SCP access enabled", never SFTP. The transfer now goes over a new `SSHClient.put_scp()` (classic SCP protocol, spoken directly over `exec_command("scp -t ...")`); the Gaia CPUSE path is untouched and still uses SFTP

## v0.57.0

Firewalls panel Refresh on Spark (Gaia Embedded) rows ran CPUSE's `show installer status`/packages/cluster-state against a host that has no CPUSE agent to query, and either failed outright or showed a meaningless summary line - `detect()` now branches on host role: Spark runs a plain `fw ver` and truncates the banner down to just the version/build (`This is Check Point's 1550 Appliance R81.10.17 - Build 892` -> `1550 Appliance R81.10.17 - Build 892`), everything else keeps the existing CPUSE path; also fixed the status line's orange "needs attention" highlight wrapping the agent build number along with the parenthetical update-status text it's meant for

## v0.56.2

Installing/verifying/importing/uninstalling a CPUSE package whose display name contains a space (e.g. `R82.10 Jumbo Hotfix Accumulator Recommended Jumbo Take 40`, exactly what CPUSE itself reports on some Gaia versions) failed with `CPUSEError: suspicious package identifier` - the shell-safety check on package IDs before they hit a clish command line (`cpuse.py`'s `_check_id`) allowlisted only `[A-Za-z0-9._-]+`, which was never actually the safety boundary (the whole command is `shlex.quote()`-wrapped as one unit in expert mode, or sent straight to a clish-only session in clish mode - spaces reach clish safely either way) and just rejected legitimate real-world names. Now blocklists actual shell metacharacters (`;&|` backtick `$<>\"'` and newlines) instead

## v0.56.1

A firewall's or management server's SSH login could silently use the wrong username once a credential set was assigned - `SSHClient.connect()` always used the entity's own stored `ssh_user` field, never the assigned credential set's `ssh_username`, and the two only stayed in sync via one-time UI copies (Add/Edit submit, Discover import) that went stale the moment a credential set was edited, reassigned, or - the actual case that surfaced this - a Discover Firewalls import stamped every row with the primary's own username regardless of which credential set ended up assigned to it. Right password, wrong account, generic "Authentication failed". The SSH username now resolves live from the assigned credential set at connect time for every host-touching job; `ssh_user` still exists but only matters for storage-disabled environments, which have no credential set to source it from

## v0.56.0

Added Spark (Gaia Embedded) firmware patching: a "Test Credentials" link on Spark rows proves SSH login and `expert`-mode escalation work before you rely on them, and the Firewalls panel's bulk package selector now enforces compatibility - picking a `.tgz`/`.tar` package only allows selecting Gaia firewalls and vice versa for `.img`, picking a firewall of one kind first locks the package picker and the remaining rows to match (Management Servers panel unchanged). The transfer job follows the documented sequence (SSH, expert, `bashUser on`, log out, SCP the image to `/storage`, verify, SSH back in, expert, `bashUser off`, `upgrade_revert_image.sh ... upgrade safe`) and can't confirm the upgrade actually completes since Spark has nothing like CPUSE's `show installer package` to poll - only that the command was issued, same "not yet validated against live hardware" posture as the rest of this project's CPUSE/CDT parsers, with the two riskiest guesses (whether SFTP works over Spark's SSH server, and the `expert` password-prompt's exact text) isolated behind narrow interfaces so a wrong guess is a contained fix, not a rewrite

## v0.55.1

Removing a firewall (or any other action that reloads the Firewalls/Management-Servers tables while a background poll lands at the same moment) could duplicate every row in the table until a manual page refresh - `loadFirewalls()`/`loadServers()` each cleared and rebuilt their table on every call with no guard against two overlapping calls racing each other; v0.35.1 fixed one specific instance of this (a redundant reload inside `pollJobs()` itself) but left every other caller vulnerable to the same race, so it kept resurfacing - both functions now bail out of a stale call instead of rendering on top of a newer one

## v0.51.0

Manual Patching (CPUSE) Firewalls panel now offers a "Bootstrap Credentials" text link next to Refresh, shown when a status check fails with an authentication error - pushes the firewall's assigned credential set onto the gateway via the Management API's `run-script` (CPRID-backed, no SSH access needed to recover), reusing the same clish commands as the Provisioning tab's bootstrap panel

## v0.49.5

Packages tab now extracts and displays compatible major version, Take number, category, arch, and a free-text compatibility/prerequisite note from the package file itself (`hf.config` + `conditions_set.json`) at upload time - also fixed a latent bug where BUNDLE-type packages' per-component `hf.config` files (missing Take/category) could be picked up instead of the authoritative bundle-level one

## v0.49.4

Package verify command was invoked with the identifier from `show installer packages all` instead of the display name from `show installer packages imported` - `installer verify`/`installer install` need the latter, and CPUSE doesn't always render the same identifier across the two scopes

## v0.49.4

Install button on the Direct Patching (CPUSE) tab failed to register the first click - a background poll could land between picking a package and clicking Install, silently resetting the row's selection and re-disabling the button (disabled buttons don't dispatch click at all)

## v0.49.3

Jobs tab Target column was blank for push_to_repo jobs (grouped with the other filename-only pkgs.* jobs) - now shows the management server being pushed to

## v0.49.2

If a package import or upload-to-repo job fails we attempt to remove the file from the temp storage and alert in the job log if this was successful

## v0.49.1

Added percentage display for package uploads

## v0.48.2

Connect to Primary now auto-selects the credential set flagged "default" (if any) in the Credential set picker, instead of leaving it on "none — assign later"

## v0.48.2

In storage-disabled environments, the SSH user field/label in Connect to Primary rendered inline (browser-default) instead of aligned with Name/Address/Role/SSH port above it - also fixes an ID-vs-class CSS specificity bug where the fix itself broke hiding that field in storage-enabled environments

## v0.48.1

The Connect to Primary API-access repair used a fabricated `set-api-settings accessibility "minimize"` mgmt_cli command - corrected to the real `set api-settings accepted-api-calls-from "All IP addresses that can be used for GUI clients"`, with the `--domain "System Data"` flag it also needs on a standalone SMS

## v0.48.1

The "heads up" API-accessibility warning under Connect to Primary rendered as plain muted text instead of orange - `hint warn` had no matching CSS rule; now uses the same prov-note-warn/-err/-ok convention as the rest of that panel

## v0.48.0

No error checking for lack of API access - Connect to Primary now proactively checks the API's accessibility over SSH right after provisioning it, and offers to repair a require-local restriction; a 403 during discovery also explains the likely cause

## v0.47.3

Multi-select management servers for import - only starts first server, doesn't queue second

## v0.46.0

Provide a way to clean up the temp file storage after a timed out or failed package import job

## v0.46.0

Make timeout and check intervals longer during package import process to account for slower imports, improve how they are displayed in job log

## v0.45.3

Upload package to management repo fails with path formatting error
