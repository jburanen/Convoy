#!/usr/bin/env bash
# Start the image with and without the web UI, and switch one installation there and
# back with its data. For CI (.github/workflows/image.yml):
#
#   docker build -t convoy:ci . && ./scripts/test-image-modes.sh convoy:ci
#
# It uses docker-compose.yml as people do, so the container is called "convoy". It
# refuses to run where there is one already.
set -euo pipefail

IMAGE="${1:?usage: $0 <image>}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
URL=http://localhost:8080
WORK="$(mktemp -d)"
export COMPOSE_PROJECT_NAME=convoy-mode-test  # so the volume is not anyone's real one

if docker container inspect convoy >/dev/null 2>&1; then
  echo "there is a container called convoy here already: not touching it" >&2
  exit 1
fi

cp "$HERE/docker-compose.yml" "$WORK/"
cd "$WORK"
printf 'services:\n  web:\n    image: %s\n    pull_policy: never\n' "$IMAGE" > docker-compose.override.yml
touch .env

finish() {
  status=$?
  if [ "$status" -ne 0 ]; then docker logs --tail 40 convoy 2>&1 || true; fi
  docker compose down -v >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$status"
}
trap finish EXIT

fail() { echo "FAILED: $*" >&2; exit 1; }

# The settings, and then the one command that the instructions have for applying them.
start() {
  { echo "CONVOY_MASTER_KEY=image-test-key-0123456789"; printf '%s\n' "$@"; } > .env
  docker compose up -d
}

healthy() {
  for _ in $(seq 60); do
    [ "$(docker inspect --format '{{ .State.Health.Status }}' convoy)" = healthy ] && return
    sleep 1
  done
  fail "not healthy: $1"
}

code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

expect() {  # the status, then what to ask curl
  local want="$1" got; shift
  got="$(code "$@")"
  [ "$got" = "$want" ] || fail "$* answered $got, not $want"
}

# Not "... | grep -q": that stops reading at the first match, and with pipefail the
# writer's broken pipe then counts as a failure.
logged() { [[ "$(docker logs convoy 2>&1)" == *"$1"* ]]; }
succeeded() { [[ "$1" == *'"succeeded"'* ]]; }

post() { curl -fsS -H "$AUTH" -H 'Content-Type: application/json' -d "$2" "$URL/api/v1$1"; }
setup() { curl -fsS -H "$AUTH" "$URL/api/v1/setup/environments/HQ"; }

echo ">> new, without the web UI"
start CONVOY_UI=off
healthy "new and headless"
logged "convoy token create" || fail "the log does not say how to get in"
docker compose down -v >/dev/null 2>&1

echo ">> new, with the web UI"
start
healthy "new, with the UI"
expect 200 "$URL/login.html"
expect 302 "$URL/"
AUTH="Authorization: Bearer $(docker exec convoy convoy token create ci --scope manage 2>/dev/null)"
post /setup/environments '{"name": "HQ", "store_credentials": true}' >/dev/null
answer="$(post /setup/environments/HQ/credential-sets \
  '{"name": "svc", "ssh_username": "svc", "ssh_password": "x1", "expert_password": "x2"}')"
succeeded "$answer" || fail "the credentials were not stored"
answer="$(post /setup/environments/HQ/firewalls \
  '{"name": "fw-01", "address": "192.0.2.20", "role": "firewall", "credential_set": "svc"}')"
succeeded "$answer" || fail "the firewall was not stored"
before="$(setup)"

echo ">> the same one, headless"
[ "$(curl -fsS -H "$AUTH" "$URL/api/v1/jobs?active=true")" = "[]" ] || fail "a job is running"
start CONVOY_UI=off
healthy "switched to headless"
for path in / /login.html /docs /openapi.json /api/environments /api/auth/config; do
  expect 404 "$URL$path"
done
expect 401 "$URL/api/v1/hosts"
[ "$(setup)" = "$before" ] || fail "the data changed on the way to headless"

echo ">> back, with the default password"
start CONVOY_UI=on
for _ in $(seq 30); do
  logged BASIC_AUTH_PASSWORD && break
  sleep 1
done
logged BASIC_AUTH_PASSWORD || fail "it does not name the setting"
[ "$(code "$URL/login.html" || true)" = 000 ] || fail "it started with the default password"

echo ">> back, with another password"
start CONVOY_UI=on BASIC_AUTH_PASSWORD=image-test-password
healthy "switched back"
login() { code -H 'Content-Type: application/json' -d "{\"username\": \"admin\", \"password\": \"$1\"}" "$URL/api/auth/login"; }
[ "$(login admin)" = 401 ] || fail "the default password still works"
[ "$(login image-test-password)" = 200 ] || fail "the new password does not work"
[ "$(setup)" = "$before" ] || fail "the data changed on the way back"

echo "OK"
