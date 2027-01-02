# Running without the web UI

With `CONVOY_UI=off`, Convoy has no web UI. Only `/health`, [`/api/v1`](api.md) and
its upload path are left, and nobody can sign in. Every request except `/health`
needs an API token or an upload ticket. It is the same image, container and data.

Use this if everything goes through another tool, such as
[Majakka](../integrations/majakka/majakka_convoy/README.md).

**Not possible while headless:** CDT, deploying to environments that don't store
credentials, and making the account on a Spark firewall. Switch back for those.

## Switch to headless

1. **Create a token**, if you have none. With `manage` it can do everything:

   ```bash
   docker exec convoy convoy token create ops --scope manage
   ```

2. **Check that no job is running.** A restart interrupts running jobs, and an
   install that was interrupted may go on at the host. Look at the Jobs tab, or:

   ```bash
   export CONVOY_TOKEN=…   # the token
   curl -H "Authorization: Bearer $CONVOY_TOKEN" "http://localhost:8080/api/v1/jobs?active=true"
   ```

   `[]` means that none is. Use a `manage` token: others don't see jobs of the setup.
3. **Change the setting** in `.env`: `CONVOY_UI=off`
4. **Recreate the container**, in the folder with `docker-compose.yml`.
   `docker compose restart` is not enough, as it doesn't read `.env` again.

   ```bash
   docker compose up -d
   docker logs convoy
   ```

   The log says `running headless`. If there is no token that works, it also says
   how to create one. That still works: `docker exec` needs no web UI.

## Switch back

The same, with `CONVOY_UI=on`. Check for running jobs first here too.

**Convoy refuses to start with the default password** (admin/admin) once it has been
headless. Set `BASIC_AUTH_PASSWORD` in `.env` to another one first, or set up LDAP. A
password that you changed in the web UI earlier still counts.

## See and cancel a job

Without Majakka, on the host itself or from anywhere that reaches Convoy. Seeing
needs a token with any scope, cancelling needs `deploy` or `manage`:

```bash
export CONVOY_TOKEN=…
AUTH="Authorization: Bearer $CONVOY_TOKEN"
API=http://localhost:8080/api/v1    # https:// if Convoy has a certificate

curl -H "$AUTH" "$API/jobs?active=true"            # running and waiting jobs, with their id
curl -H "$AUTH" "$API/jobs/<id>/events"            # the log of one
curl -H "$AUTH" -X POST "$API/jobs/<id>/cancel"    # stop it at its next safe point
```

An install that has started on a host can't be stopped this way, as in the web UI.
