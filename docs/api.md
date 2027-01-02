# The API: `/api/v1`

For systems that do Convoy's daily work. Everything runs through the same jobs,
locks and limits as in the web UI, whoever starts it.

## Tokens

Create one with the **API tokens** button, or on the host:

```bash
docker exec convoy convoy token create majakka --scope deploy --expires-days 365
```

Send it as `Authorization: Bearer <token>`. A GET needs the scope `read`. Everything
else needs `deploy`. Web sessions don't work here, and tokens work nowhere else.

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
| 403 | The token is Read only, or uploads from that page aren't allowed |
| 404 | No such environment, host, package or job |
| 408 | The upload stood still |
| 409 | Refused now: a blocker, a busy host, no stored login, a finished job, or an id already used |
| 413, 507 | The package is too large, or the disk is too full |
| 502 | The host could not be reached |
| 503 | The credential store is locked |
