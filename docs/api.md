# The API: `/api/v1`

For systems that do Convoy's daily work, or set it up. Everything runs through the same jobs,
locks and limits as in the web UI, whoever starts it.

## Tokens

Create one with the **API tokens** button, or on the host:

```bash
docker exec convoy convoy token create majakka --scope deploy --expires-days 365
```

Send it as `Authorization: Bearer <token>`. Web sessions don't work here, and tokens
work nowhere else. Each scope includes the one above it:

| Scope | |
|---|---|
| `read` | Every GET, except those of the setup |
| `deploy` | Also everything that changes a host or a package |
| `manage` | Also [the setup](#setting-up-convoy): environments, hosts and credentials |

A token keeps the scope that it was made with. For another one, make a new token.

## What stays the same

Within `/api/v1`, nothing is removed and no meaning, default or status code
changes. New routes, optional request fields, response fields and values (such as
a job `kind`) may be added at any time, so **ignore what you don't know** in an
answer. A request with a field that Convoy doesn't know is refused (422).

## Routes

| | |
|---|---|
| `GET /status` | Version, and the name and scope of the token |
| `GET /hosts` | All hosts as Convoy last saw them. `?environment=` |
| `GET /packages` | The packages stored in Convoy |
| `GET /jobs` | The newest jobs first. `?limit=` (50, at most 200), `?environment=`, `?host=`, `?active=true` |
| `GET /jobs/{id}` | One job |
| `GET /jobs/{id}/events` | Its log. `?after=<seq>` for the lines after that one |
| `POST /jobs/{id}/cancel` | Stop at the next safe point |
| `POST /packages/{filename}/keep` | `{"keep": true}` keeps it; `false` starts the retention time again |
| `POST /packages/{filename}/delete` | Delete it from Convoy |
| `POST /uploads` | Get a ticket to upload a package (see below) |

These are below `/environments/{environment}/hosts/{name}`:

| | |
|---|---|
| `POST …/refresh` | Look at the host now. Answers when that is done |
| `POST …/import` | `{"package": "<file name>"}` copies a stored package to the host |
| `POST …/import-cloud` | `{"package": "<name>"}` lets the host get it from Check Point's cloud |
| `POST …/install` | `{"package": …, "dry_run": false}`. **May restart the host** |
| `POST …/uninstall` | The same, for one of the host's `installed` packages |
| `POST …/agent-upgrade` | `{"package": "<file name>"}` upgrades the Deployment Agent |
| `POST …/agent-cloud-update` | Lets the Deployment Agent update itself |

Spark firewalls have no `import-cloud`, `uninstall` or Deployment Agent.

Keeping and deleting a package answer with a finished job (200). What starts a job
on a host answers 202 with the job. Follow it at `GET /jobs/{id}` until
`finished` is true, then look at `status`: only `succeeded` is a clean success.
`succeeded_warn` means it worked, but something needs a look.

## Installing and uninstalling

Both are a **dry run unless the request says `"dry_run": false`**. The answer has
`ok`, `blockers` and `warnings`. A real run with a blocker is refused (409), with
the same two lists beside `detail`.

`install` also takes `verify_first` (default true) and `flight_checks`, a list
from the host's own `flight_checks`, to compare before and after.

## Optional in every POST

- `user`: the person behind the request, up to 64 characters. The job shows
  "alice via majakka". It is for the log only and permits nothing.
- `request_id`: up to 100 letters, digits and `. _ : -`, on everything that starts
  a job. **Send the same id again if you got no answer.** You get the job that is
  already there, however it ended, and nothing starts twice. A new attempt needs a
  new id, and so does a different request (409). A refused request, or a dry run,
  doesn't use up its id. Ids belong to the token's name and are kept as long as
  the job.

## Setting up Convoy

With the scope `manage`, and only with that, also for a GET. All of these are below
`/setup/environments`:

| | |
|---|---|
| `GET`, `POST` | List the environments, or add one: `{"name", "type", "store_credentials"}`. Types: `sms`, `mds`, `smart1cloud` |
| `GET /{environment}` | All of it: its servers, firewalls, credential sets and who uses them, and Smart-1 Cloud |
| `POST …/rename`, `…/type` | `{"name"}`, `{"type"}` |
| `POST …/credential-storage` | `{"enabled"}`. **`false` deletes its credential sets** |
| `POST …/delete` | With everything in it |
| `POST …/servers`, `…/firewalls` | Add or change one: `{"name", "address", "role", …}`. What you leave out of an existing one stays |
| `POST …/servers/{name}/delete`, `…/firewalls/{name}/delete` | Remove it from Convoy |
| `POST …/hosts/{name}/accept-host-key` | `{"confirmed": true}` forgets the SSH key of a host that was rebuilt. The next key it shows is accepted |
| `POST …/credential-sets` | Add or change one: `{"name", "ssh_username", "ssh_password" or "ssh_private_key", "expert_password", "api_key"}`. A secret you leave out stays |
| `POST …/credential-sets/{name}/default`, `…/delete` | New hosts get the default one |
| `POST …/bootstrap-server` | Make Convoy's account on a management server, [and store it](#bootstrapping-a-server) |
| `POST …/bootstrap-server/check` | `{"exists"}`: whether the account is on the server already, or `null` if Convoy can't tell. Changes nothing |
| `POST …/connect-primary` | Make a Management API key on the primary, and store it in a credential set |
| `GET …/api-access` | Whether the Management API can be reached |
| `POST …/api-access/repair` | `{"confirmed": true}` lets it answer others than the server itself. **Restarts that API** |
| `POST …/smart1cloud` | `{"maas_prefix", "tenant_uuid", "api_key"}` |
| `POST …/discover` | Other management servers that the primary knows. Adds nothing |
| `GET …/domains` | The domains of a Multi-Domain server |
| `POST …/discover-firewalls` | The firewalls it knows. Multi-Domain needs a `domain`. Adds nothing |
| `POST …/firewalls/{name}/bootstrap` | `{"confirmed": true}` makes the account of its credential set, through the Management API |

**Secrets only go in.** No answer has one, only whether it is set. That goes for
errors and job logs too.

**Send back the `revision` of what you change**, as you read it. If someone changed
it since, in the API or in the web UI, the answer is 409 and nothing is saved: read
it again. Without a `revision`, a server, firewall or credential set can only be
added. The revision of an environment also changes when something in it comes or
goes.

**What answers with a job can still have failed.** Servers, firewalls, credential
sets and Smart-1 Cloud answer 200 with a finished job: look at its `status`. The
ones with an account, `connect-primary` and `repair` answer 202, and go on.

A repeated `request_id` returns the earlier job, also if the secrets in the request
are others. Convoy can't compare them, as it doesn't keep them with the job.

In an environment that doesn't store credentials, hosts can be managed but not
deployed to from the API.

Jobs of the setup are only shown to tokens with `manage`.

### Bootstrapping a server

`POST …/bootstrap-server` takes `{"address", "ssh_port", "login_username",
"login_password"}`, a login that the server already has, which isn't stored, and one of:

- `{"account_username", "account_password", "expert_password"}`: a new account. It is
  stored as a credential set before the job starts, and becomes the default if there
  is none. The set is called like the account, or `credential_set` if you give that.
  If there is one by that name, the answer is 409, unless you send its revision as
  `credential_revision`: then it is overwritten. Leave out `account_password`, and
  Convoy makes up a strong one. No answer has it.
- `{"account_username", "account_password"}`: a new account that isn't stored.
- `{"credential_set"}`: the account of a set that is already there, such as for the
  other servers that `discover` finds. The set needs a password, not a key.

If the job fails, the credential set stays.

**If the account is already on the server**, the job fails and changes nothing there.
With `"claim": true`, Convoy takes it over: it resets the password, unlocks the
account and gives it the admin role. Whoever uses that account can't sign in with the
old password any more, so ask first. `POST …/bootstrap-server/check` tells whether it
is there. It takes the address and login as above, with `account_username` or
`credential_set`. The account of the login itself can't be taken over.

## Uploading a package

A browser can send the file straight to Convoy, without seeing a token.

1. Your server asks for a ticket, with a Deploy token:
   `POST /uploads` with `{"filename": "jhf.tgz", "size": 2147483648, "user": "alice"}`.
   It answers `{"ticket": "…", "expires_at": "…", "job": null}`.
   If the `request_id` already made an upload, `job` has it and `ticket` is null.
2. The browser sends the raw file: `PUT /uploads/jhf.tgz` with
   `Authorization: Bearer <ticket>`. It answers with the finished job. Look at its
   `status`: a file with the same name but other content fails there.

A ticket works once, even if the upload fails, and must be used within 5 minutes.
The upload itself may take longer, but is dropped if nothing arrives for 5 minutes.

A page may only do this from the address in `CONVOY_MAJAKKA_URL` (or `majakka_url`
in the config file). Cookies are not looked at. Convoy must have HTTPS if that
page does, with a certificate the browser trusts.

## Errors

`{"detail": "…"}`, with a text for people. For 422, `detail` is a list.

| | |
|---|---|
| 400 | The request can't be done, or the file isn't the one the ticket is for |
| 401 | No valid token, or no valid ticket |
| 403 | The scope of the token is too low, or uploads from that page aren't allowed |
| 404 | No such environment, host, package or job |
| 408 | The upload stood still |
| 409 | Refused now: changed by someone else since you read it, a blocker, a busy host, no stored login, a finished job, or an id already used |
| 413, 507 | The package is too large, or the disk is too full |
| 502 | The host could not be reached |
| 503 | The credential store is locked |
