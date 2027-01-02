/*
  Convoy — UI logic.
  Plain JS on purpose: no framework, no build step. All markup lives in
  index.html <template> elements; this file only fills in data and wires events.

  Layout of this file:
    1. tiny fetch helper
    2. status chips
    3. servers section (list, live CPUSE state, import/install actions)
    4. packages section (upload, list, delete)
    5. credentials section (save, list, delete)
    6. jobs section (list, expandable progress log, cancel, polling)
*/

"use strict";

/* ---------- 0. modal backdrop dismissal ---------- */

// Close `modalId` when its backdrop is clicked — but only when the click both
// STARTED and ended out there.
//
// The obvious version (a click handler testing `ev.target === modal`) also
// fires at the end of a drag that began inside the dialog: press inside a text
// field, drag past the dialog's edge to extend the selection, release on the
// backdrop, and the browser reports the click against the nearest common
// ancestor of press and release — which is the modal container itself. So
// selecting text in a field could dismiss the dialog and discard what was
// typed (reported against the credential-set editor, 2026-08-27; every modal
// here had the same shape).
//
// Tracking where the press landed separates "clicked the backdrop" from
// "finished a drag out there". Cleared after every click so a press inside
// can never leave the flag armed for a later one.
function onBackdropClick(modalId, close) {
  const modal = document.getElementById(modalId);
  let pressedOnBackdrop = false;
  modal.addEventListener("mousedown", (ev) => {
    pressedOnBackdrop = ev.target === modal;
  });
  modal.addEventListener("click", (ev) => {
    const dismiss = pressedOnBackdrop && ev.target === modal;
    pressedOnBackdrop = false;
    if (dismiss) close();
  });
}

/* ---------- 0b. password reveal ---------- */

// Eye / eye-with-a-slash, drawn inline rather than pulled from an icon font:
// the page loads no external assets (see the CSP note in web/app.py) and two
// paths are cheaper than either.
const EYE_OPEN_SVG =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
  'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M1.5 12S5 5.5 12 5.5 22.5 12 22.5 12 19 18.5 12 18.5 1.5 12 1.5 12Z"/>' +
  '<circle cx="12" cy="12" r="3.2"/></svg>';
const EYE_CLOSED_SVG =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
  'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M1.5 12S5 5.5 12 5.5 22.5 12 22.5 12 19 18.5 12 18.5 1.5 12 1.5 12Z"/>' +
  '<circle cx="12" cy="12" r="3.2"/><path d="M3 3l18 18"/></svg>';

// Put a show/hide toggle inside a password field, so a long secret can be
// checked while it is being typed instead of pasted blind.
//
// Deliberately not a checkbox beside the field: the whole point is to keep it
// within the input's own bounds. type="button" matters — a bare <button> in a
// form defaults to submit, which here would save the set on the first peek.
//
// The revealed state is per-field and never sticky: resetPasswordReveals()
// puts every field back to masked when its dialog opens or closes, so a
// secret can't be left on screen for whoever walks past next.
function addPasswordReveal(input) {
  if (input.dataset.revealWired) return;
  input.dataset.revealWired = "1";

  const wrap = document.createElement("span");
  wrap.className = "pw-field";
  input.parentNode.insertBefore(wrap, input);
  wrap.appendChild(input);

  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "pw-reveal";
  btn.tabIndex = -1; // tabbing through a form shouldn't stop on every eye
  const paint = () => {
    const shown = input.type === "text";
    btn.innerHTML = shown ? EYE_CLOSED_SVG : EYE_OPEN_SVG;
    btn.title = shown ? "Hide" : "Show";
    btn.setAttribute("aria-label", shown ? "Hide password" : "Show password");
    btn.setAttribute("aria-pressed", String(shown));
  };
  btn.addEventListener("click", () => {
    input.type = input.type === "password" ? "text" : "password";
    paint();
    input.focus();
  });
  paint();
  wrap.appendChild(btn);
}

// Wire every password field in `root` (a form or dialog) for reveal. Safe to
// call repeatedly — addPasswordReveal() no-ops on a field it already wrapped.
function addPasswordReveals(root) {
  for (const input of root.querySelectorAll('input[type="password"]')) addPasswordReveal(input);
}

// Back to masked. form.reset() does NOT do this: it clears values but leaves
// the input's type alone, so a field revealed before a save would still be
// readable the next time the dialog opened.
function resetPasswordReveals(root) {
  for (const input of root.querySelectorAll(".pw-field input")) {
    input.type = "password";
    const btn = input.parentNode.querySelector(".pw-reveal");
    if (btn) {
      btn.innerHTML = EYE_OPEN_SVG;
      btn.title = "Show";
      btn.setAttribute("aria-label", "Show password");
      btn.setAttribute("aria-pressed", "false");
    }
  }
}

/* ---------- 1. fetch helper ---------- */

async function api(path, options = {}) {
  const resp = await fetch(path, options);
  if (resp.status === 401) {
    // Session expired (server enforces the idle window). Clear cached creds and
    // bounce to the login page rather than surfacing a confusing error.
    handleSessionExpired();
    throw new Error("session expired");
  }
  if (!resp.ok) {
    let detail = resp.statusText;
    try { detail = (await resp.json()).detail ?? detail; } catch { /* not json */ }
    throw new Error(detail);
  }
  return resp.status === 204 ? null : resp.json();
}

// Every item of the setup (environment, server, firewall, credential set) comes
// with a `revision`, and each change sends back the one that was on screen, or
// null for a new item. The server refuses it (409) if someone else changed the
// item meanwhile, so nobody's change is lost unseen. Always the revision of what
// the operator was looking at, never one fetched just before sending.
function atRevision(url, revision) {
  return `${url}?revision=${encodeURIComponent(revision)}`;
}

// Same contract as api() (401 -> session expiry, non-2xx -> Error from the
// response's `.detail`, JSON body otherwise) but via XMLHttpRequest instead
// of fetch() — only XHR exposes upload-progress events (xhr.upload's
// `progress`), which fetch() has no equivalent for. Used solely by package
// upload, the one request here large/slow enough for that to matter; every
// other call goes through the plain api() helper above.
function apiUpload(path, formData, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", path);
    xhr.upload.addEventListener("progress", (ev) => {
      if (ev.lengthComputable) onProgress(Math.round((ev.loaded / ev.total) * 100));
    });
    xhr.addEventListener("load", () => {
      if (xhr.status === 401) {
        handleSessionExpired();
        reject(new Error("session expired"));
        return;
      }
      let body = null;
      try { body = xhr.responseText ? JSON.parse(xhr.responseText) : null; } catch { /* not json */ }
      if (xhr.status >= 200 && xhr.status < 300) resolve(xhr.status === 204 ? null : body);
      else if (xhr.status === 413 && !body?.detail) {
        // Convoy's own 413 always carries a JSON detail, so a bare one came
        // from a reverse proxy in front of it (nginx defaults to a 1 MB cap).
        reject(new Error(
          "rejected by a reverse proxy in front of Convoy (HTTP 413): the file is over its " +
          "request-size limit. Raise it (nginx: client_max_body_size) — see the README's " +
          "\"Hosting Behind a Reverse Proxy\" section."
        ));
      }
      // statusText is "" (not null) over HTTP/2, so || rather than ??.
      else reject(new Error(body?.detail || xhr.statusText || `HTTP ${xhr.status}`));
    });
    xhr.addEventListener("error", () => reject(new Error("network error")));
    xhr.send(formData);
  });
}

function el(tplId) {
  // Clone the first element of a <template> from index.html.
  return document.getElementById(tplId).content.firstElementChild.cloneNode(true);
}

/* ---------- 0a. toasts + confirmation modal ----------
   The UI never uses the browser's native alert()/confirm(). Those freeze the
   page (job polling and live status stop while one is open), can't carry the
   danger styling a destructive gate needs, and browsers let the operator
   suppress them after a few in a row, so a suppressed alert() silently loses
   an error message. */

// How long an info toast stays up. Warnings and errors never auto-dismiss: a
// failure must be acknowledged, not missed while looking elsewhere.
const TOAST_INFO_MS = 6000;

// Non-blocking message, stacked bottom-right. kind: "info" (default, fades on
// its own), "warn" or "error" (both stay until dismissed). Hovering an info
// toast holds it so a long message can be finished.
function toast(message, kind = "info") {
  const item = document.createElement("div");
  item.className = `toast ${kind}`;
  item.setAttribute("role", kind === "info" ? "status" : "alert");
  const text = document.createElement("span");
  text.className = "toast-text";
  text.textContent = message;
  const close = document.createElement("button");
  close.type = "button";
  close.className = "toast-close";
  close.title = "Dismiss";
  close.setAttribute("aria-label", "Dismiss");
  close.textContent = "\u2715";
  item.append(text, close);

  let timer = null;
  const dismiss = () => {
    clearTimeout(timer);
    item.classList.add("leaving");
    setTimeout(() => item.remove(), 250);
  };
  close.addEventListener("click", dismiss);
  if (kind === "info") {
    const arm = () => { timer = setTimeout(dismiss, TOAST_INFO_MS); };
    item.addEventListener("mouseenter", () => clearTimeout(timer));
    item.addEventListener("mouseleave", arm);
    arm();
  }
  document.getElementById("toast-stack").appendChild(item);
}

// The app's one yes/no gate (replaces confirm()). Resolves true only on the
// action button; Cancel, the close button, Escape and a backdrop click all
// resolve false. `danger` styles the action button as destructive and puts
// initial focus on Cancel, so a reflexive Enter never confirms one.
let _confirmResolve = null;
let _confirmReturnFocus = null;

// `subject` is the thing being acted on (e.g. a package filename): shown in
// its own wrapping monospace box under the title, so the title stays short
// however long the name is.
function confirmDialog({ title, subject = "", message, confirmLabel = "Confirm", cancelLabel = "Cancel", danger = false, flightChecks = false }) {
  // A second request while one is open (shouldn't happen, the modal blocks
  // the page) cancels the first rather than leaving its caller hanging.
  if (_confirmResolve) closeConfirmDialog(false);
  const modal = document.getElementById("confirm-modal");
  const ok = document.getElementById("confirm-modal-ok");
  document.getElementById("confirm-modal-title").textContent = title;
  const subjectEl = document.getElementById("confirm-modal-subject");
  subjectEl.textContent = subject;
  subjectEl.classList.toggle("hidden", !subject);
  document.getElementById("confirm-modal-message").textContent = message;
  document.getElementById("confirm-modal-flight").classList.toggle("hidden", !flightChecks);
  ok.textContent = confirmLabel;
  document.getElementById("confirm-modal-cancel").textContent = cancelLabel;
  ok.classList.toggle("danger", danger);
  modal.classList.toggle("danger", danger);
  _confirmReturnFocus = document.activeElement;
  modal.classList.remove("hidden");
  // Open at the top: focusing a button below the fold would scroll past the title.
  modal.scrollTop = 0;
  (danger ? document.getElementById("confirm-modal-cancel") : ok).focus({ preventScroll: true });
  return new Promise((resolve) => { _confirmResolve = resolve; });
}

function closeConfirmDialog(result) {
  const resolve = _confirmResolve;
  if (!resolve) return;
  _confirmResolve = null;
  document.getElementById("confirm-modal").classList.add("hidden");
  if (_confirmReturnFocus && document.contains(_confirmReturnFocus)) _confirmReturnFocus.focus();
  _confirmReturnFocus = null;
  resolve(result);
}

document.getElementById("confirm-modal-ok").addEventListener("click", () => closeConfirmDialog(true));
document.getElementById("confirm-modal-cancel").addEventListener("click", () => closeConfirmDialog(false));
document.getElementById("confirm-modal-close").addEventListener("click", () => closeConfirmDialog(false));
onBackdropClick("confirm-modal", () => closeConfirmDialog(false)); // backdrop click cancels
// Escape while the confirmation is open cancels only the confirmation, not
// the modal it was opened from, which the app-wide Escape handler further
// down would otherwise close too. Capture phase, so this runs first.
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape" || !_confirmResolve) return;
  ev.stopImmediatePropagation();
  closeConfirmDialog(false);
}, true);

// The install confirmation: confirmDialog plus the pre-/post-flight checks,
// pre-selected from the environment's saved default. Only the checks that suit
// the host are shown (`row`, see markFlightChecks). Resolves the selected
// check ids ([] = none), or null when cancelled.
async function confirmInstall({ env, row, ...options }) {
  const offered = (row.dataset.flightChecks || "").split(" ").filter(Boolean);
  const defaults = envFlightDefault[env] ?? [];
  for (const box of flightCheckBoxes()) {
    const shown = offered.includes(box.value);
    box.closest("label").classList.toggle("hidden", !shown);
    box.disabled = !shown;
    box.checked = shown && defaults.includes(box.value);
  }
  document.getElementById("confirm-modal-flight-cluster")
    .classList.toggle("hidden", row.dataset.clusterMember !== "1");
  flightChecksEnv = env;
  syncFlightSaveButton();
  const sure = await confirmDialog({ ...options, confirmLabel: "Install", danger: true, flightChecks: true });
  return sure ? selectedFlightChecks() : null;
}

let flightChecksEnv = null;

function flightCheckBoxes() {
  return [...document.querySelectorAll("#confirm-modal-flight input")];
}

// Records on a server/firewall table row what confirmInstall needs to know.
function markFlightChecks(row, state) {
  row.dataset.flightChecks = (state?.flight_checks ?? []).join(" ");
  row.dataset.clusterMember =
    state?.role === "cluster_member" || state?.cluster_name ? "1" : "";
}

function selectedFlightChecks() {
  return flightCheckBoxes().filter((box) => box.checked).map((box) => box.value);
}

// The environment's default with this host's selection applied. Checks not
// shown for this host keep their saved setting, so saving from a firewall
// doesn't clear what was saved from a management server.
function mergedFlightDefault() {
  const boxes = flightCheckBoxes();
  const saved = envFlightDefault[flightChecksEnv] ?? [];
  return boxes
    .filter((box) => (box.disabled ? saved.includes(box.value) : box.checked))
    .map((box) => box.value);
}

// Doubles as the saved/unsaved indicator: disabled while the selection
// already is the environment's default.
function syncFlightSaveButton() {
  const btn = document.getElementById("confirm-modal-flight-save");
  const saved = envFlightDefault[flightChecksEnv] ?? [];
  const isDefault = mergedFlightDefault().join() === saved.join();
  btn.disabled = isDefault;
  btn.textContent = isDefault
    ? "Saved as environment default"
    : "Save as environment default";
}

document.getElementById("confirm-modal-flight").addEventListener("change", syncFlightSaveButton);
document.getElementById("confirm-modal-flight-save").addEventListener("click", async (ev) => {
  const env = flightChecksEnv;
  ev.currentTarget.disabled = true;
  try {
    const saved = await api(`/api/environments/${encodeURIComponent(env)}/flight-checks-default`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ flight_checks: mergedFlightDefault() }),
    });
    envFlightDefault[env] = saved.flight_checks;
  } catch (e) {
    toast("Could not save the default checks: " + e.message, "error");
  }
  syncFlightSaveButton();
});

// Fills a "pick a stored package" <select> (the bulk-import pickers on the
// CPUSE/Firewalls panels, and the CDT tab's own). Called both by each of
// those panels' own load functions AND by loadPackages() itself, so a
// package uploaded/deleted on the Packages tab is reflected everywhere
// immediately instead of only after that other panel's next full reload.
// `skipAgents` (the CPUSE import pickers) leaves out Deployment Agent
// packages: they aren't imported into CPUSE but installed by their own job,
// offered per host as "Update CPUSE Agent" (see renderAgentLink).
function populatePackageSelect(select, packages, { skipAgents = false } = {}) {
  select.replaceChildren(new Option("— package —", ""));
  for (const pkg of packages) {
    if (skipAgents && pkg.da_build != null) continue;
    select.appendChild(new Option(pkg.filename, pkg.filename));
  }
}


function fmtTime(iso) {
  return iso ? new Date(iso).toLocaleString() : "";
}

function fmtDate(iso) {
  return iso ? new Date(iso).toLocaleDateString() : "";
}

/* ---------- 1b. authentication / session ---------- */

// Whether LDAP auth is active (from /api/auth/config). When false the tool runs
// open and credential storage is not permitted (server-enforced too).
let authEnabled = false;
let _redirectingToLogin = false;
let _idleTimer = null;
let _idleMs = 30 * 60 * 1000; // overridden by the server's configured window

// End the session locally: wipe any credentials cached in this tab, then go to
// the login page. Used on explicit logout, idle timeout, and 401 from the API.
function handleSessionExpired() {
  if (_redirectingToLogin) return;
  _redirectingToLogin = true;
  cacheClearCreds();
  window.location.replace("/login.html");
}

async function logout() {
  cacheClearCreds(); // clear temporarily cached credentials before leaving
  try {
    await fetch("/api/auth/logout", { method: "POST" });
  } catch { /* best effort — the local redirect still ends the session here */ }
  handleSessionExpired();
}

function resetIdleTimer() {
  if (!authEnabled) return;
  if (_idleTimer) clearTimeout(_idleTimer);
  _idleTimer = setTimeout(logout, _idleMs);
}

async function initAuth() {
  let cfg;
  try { cfg = await api("/api/auth/config"); } catch { return; }
  authEnabled = !!cfg.auth_enabled;
  if (!authEnabled) return;
  if (cfg.idle_minutes > 0) _idleMs = cfg.idle_minutes * 60 * 1000;

  const sessionUserBtn = document.getElementById("session-user");
  try {
    const me = await api("/api/auth/me");
    if (me.username) {
      sessionUserBtn.textContent = `Signed in as ${me.username}`;
    }
    // Only basic-auth passwords are ours to change — LDAP is directory-managed.
    // The username reads as plain text (see .static in app.css) unless clickable.
    if (me.backend === "basic") {
      sessionUserBtn.addEventListener("click", openUserSettingsModal);
    } else {
      sessionUserBtn.classList.add("static");
    }
  } catch { /* header label is best-effort */ }
  document.getElementById("session-row").classList.remove("hidden");
  document.getElementById("logout-btn").addEventListener("click", logout);
  document.getElementById("api-tokens-btn").addEventListener("click", openApiTokensModal);

  // Any of these gestures counts as activity and restarts the idle countdown.
  for (const evName of ["mousemove", "keydown", "click", "scroll", "touchstart"]) {
    document.addEventListener(evName, resetIdleTimer, { passive: true });
  }
  resetIdleTimer();
}

// User Settings modal (basic-auth only): change the signed-in user's password.
function openUserSettingsModal() {
  const modal = document.getElementById("user-settings-modal");
  document.getElementById("user-settings-form").reset();
  document.getElementById("user-settings-error").classList.add("hidden");
  modal.classList.remove("hidden");
  document.getElementById("us-current-password").focus();
}

function closeUserSettingsModal() {
  document.getElementById("user-settings-modal").classList.add("hidden");
  document.getElementById("user-settings-form").reset(); // plaintext leaves the DOM
}

document.getElementById("user-settings-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const errorBox = document.getElementById("user-settings-error");
  errorBox.classList.add("hidden");
  const current = document.getElementById("us-current-password").value;
  const next = document.getElementById("us-new-password").value;
  const confirm = document.getElementById("us-confirm-password").value;
  if (next !== confirm) {
    errorBox.textContent = "New password and confirmation don't match.";
    errorBox.classList.remove("hidden");
    return;
  }
  try {
    await api("/api/auth/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current_password: current, new_password: next }),
    });
    closeUserSettingsModal();
    toast("Password changed.");
  } catch (e) {
    errorBox.textContent = e.message;
    errorBox.classList.remove("hidden");
  }
});
document.getElementById("user-settings-cancel").addEventListener("click", closeUserSettingsModal);
document.getElementById("user-settings-close").addEventListener("click", closeUserSettingsModal);
onBackdropClick("user-settings-modal", () => closeUserSettingsModal()); // backdrop click cancels

// API tokens modal: create and revoke tokens for the automation API (/api/v1).
async function openApiTokensModal() {
  document.getElementById("api-tokens-modal").classList.remove("hidden");
  document.getElementById("api-token-name").focus();
  try { await renderApiTokens(); } catch (e) { apiTokensError(e.message); }
}

function closeApiTokensModal() {
  document.getElementById("api-tokens-modal").classList.add("hidden");
  document.getElementById("api-token-form").reset();
  document.getElementById("api-token-value").value = ""; // the token leaves the DOM
  document.getElementById("api-token-new").classList.add("hidden");
  apiTokensError("");
}

function apiTokensError(message) {
  const box = document.getElementById("api-tokens-error");
  box.textContent = message;
  box.classList.toggle("hidden", !message);
}

async function renderApiTokens() {
  const tokens = await api("/api/tokens");
  document.querySelector("#api-tokens-table tbody").replaceChildren(...tokens.map((t) => {
    const row = el("tpl-api-token-row");
    const expired = t.expires_at && new Date(t.expires_at) <= new Date();
    row.querySelector(".tok-name").textContent = t.name;
    row.querySelector(".tok-scope").textContent = t.scope;
    row.querySelector(".tok-created").textContent = `${fmtDate(t.created_at)} by ${t.created_by}`;
    row.querySelector(".tok-expires").textContent =
      !t.expires_at ? "never" : expired ? "expired" : fmtDate(t.expires_at);
    row.querySelector(".tok-used").textContent = t.last_used_at ? fmtTime(t.last_used_at) : "never";
    row.querySelector(".tok-revoke").addEventListener("click", async () => {
      const ok = await confirmDialog({
        title: "Revoke API token",
        subject: t.name,
        message: "Whatever uses this token loses access at once. Jobs it already started keep running.",
        confirmLabel: "Revoke",
        danger: true,
      });
      if (!ok) return;
      try {
        await api(`/api/tokens/${encodeURIComponent(t.id)}`, { method: "DELETE" });
        await renderApiTokens();
      } catch (e) { apiTokensError(e.message); }
    });
    return row;
  }));
}

document.getElementById("api-token-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  apiTokensError("");
  const days = document.getElementById("api-token-expires").value;
  try {
    const made = await api("/api/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: document.getElementById("api-token-name").value,
        scope: document.getElementById("api-token-scope").value,
        expires_days: days ? Number(days) : null,
      }),
    });
    ev.target.reset();
    const value = document.getElementById("api-token-value");
    value.value = made.token;
    document.getElementById("api-token-new").classList.remove("hidden");
    value.select();
    await renderApiTokens();
  } catch (e) { apiTokensError(e.message); }
});
document.getElementById("api-tokens-close").addEventListener("click", closeApiTokensModal);
onBackdropClick("api-tokens-modal", closeApiTokensModal);

/* ---------- 1a. environments ---------- */

// Independent management environments (own inventory + credentials each).
// The picker in the header scopes servers, credentials, and CDT; packages
// and the underlying storage are shared. Selection sticks via localStorage.
let currentEnv = localStorage.getItem("currentEnv") || null;

// Per-environment "stores credentials?" flag, refreshed by loadEnvironments.
// When false, SSH actions prompt for credentials (kept in memory only).
let envStorage = {}; // name -> boolean

// Per-environment MDS-vs-SMS kind, refreshed by loadEnvironments — used to
// show/hide the Domain picker in the discover-firewalls modal.
let envIsMds = {}; // name -> boolean
// The Bootstrap panel's "Log in and run for me" setup flow (section 2c).
let bootstrapFlow = null;

// Per-environment access mode, refreshed by loadEnvironments — true means the
// management server(s) are reachable ONLY via the Management API, no SSH at
// all. Gates every SSH/SCP-to-management UI surface (Bootstrap, Connect to
// Primary, the CPUSE tab's Management Servers panel, Upload to Mgmt); never
// affects firewalls, which are patched independently of mgmt reachability.
let envApiOnly = {}; // name -> boolean

function apiOnly(name = currentEnv) {
  return !!envApiOnly[name];
}

function storageEnabled(name = currentEnv) {
  return envStorage[name] !== false; // unknown → assume enabled (safe default)
}

// Per-environment default for the Management tab's "skip verify" install
// checkbox, refreshed by loadEnvironments — see loadServers().
let envSkipVerifyDefault = {}; // name -> boolean
// Pre-/post-flight checks the install dialog pre-selects (confirmInstall).
let envFlightDefault = {}; // name -> [check id]

// Sentinel picker value that opens the new-environment modal instead of
// selecting an environment.
const ENV_MANAGE = "__manage__";

function envUrl(path) {
  return `/api/env/${encodeURIComponent(currentEnv)}${path}`;
}

/* ---------- 1a-cred-prompt. inline credentials (storage-disabled envs) ---------- */

// When the current environment doesn't store credentials, every SSH-backed
// action first collects them here. They ride along with that one request and
// live only in memory server-side until the operation finishes.
let _credResolve = null;

// Optional per-tab credential cache (opt-in "Remember" in the prompt). It lives
// ONLY in this JS variable — never localStorage/sessionStorage, never the
// server — so it dies on tab close or reload. Purely a convenience so the
// operator isn't re-typing on every action; the server still holds credentials
// in memory only for the life of each job. Entries are short-lived and keyed by
// environment + host, and are evicted when an action using them fails.
const CRED_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const credCache = new Map(); // key: JSON.stringify([env, host]) -> { creds, expires }

function _cacheKey(host) { return JSON.stringify([currentEnv, host]); }

function cacheGetCreds(host) {
  const hit = credCache.get(_cacheKey(host));
  if (!hit) return null;
  if (Date.now() > hit.expires) { credCache.delete(_cacheKey(host)); updateCredCacheNote(); return null; }
  return hit.creds;
}
function cachePutCreds(host, creds) {
  credCache.set(_cacheKey(host), { creds, expires: Date.now() + CRED_CACHE_TTL_MS });
  updateCredCacheNote();
}
function cacheEvictCreds(host) {
  if (credCache.delete(_cacheKey(host))) updateCredCacheNote();
}
function cacheClearCreds() {
  if (credCache.size) { credCache.clear(); updateCredCacheNote(); }
}

// Prune expired entries, then show/hide the header note with the live count.
function updateCredCacheNote() {
  for (const [k, v] of credCache) if (Date.now() > v.expires) credCache.delete(k);
  const note = document.getElementById("cred-cache-note");
  const n = credCache.size;
  note.classList.toggle("hidden", n === 0);
  if (n) {
    document.getElementById("cred-cache-text").textContent =
      `🔑 ${n} credential${n === 1 ? "" : "s"} cached in this tab (session only)`;
  }
}

// Set by promptCredentials for the submit handler below to validate against —
// only operations that actually escalate to expert mode (see NEEDS_EXPERT_JOB_KINDS
// and operationCredentials' needsExpert param) require the field to be filled.
let _credNeedsExpert = false;

function promptCredentials(host, purpose, needsExpert = false) {
  const modal = document.getElementById("cred-modal");
  document.getElementById("cred-modal-title").textContent = `Credentials for ${host}`;
  document.getElementById("cred-modal-hint").textContent =
    `This environment doesn't store credentials. Enter them to ${purpose} on ${host} — ` +
    "kept in memory only until the operation finishes, never written to disk." +
    (needsExpert ? " This operation needs the expert-mode password too." : "");
  for (const id of ["cm-password", "cm-key", "cm-expert"]) document.getElementById(id).value = "";
  document.getElementById("cm-remember").checked = false;
  _credNeedsExpert = needsExpert;
  // Auto-expand so the (now required) expert-password field isn't hidden
  // behind the collapsed <details> — otherwise this reads as a silent block.
  document.getElementById("cm-more").open = needsExpert;
  modal.classList.remove("hidden");
  document.getElementById("cm-password").focus();
  return new Promise((resolve) => { _credResolve = resolve; });
}

function closeCredModal(result) {
  document.getElementById("cred-modal").classList.add("hidden");
  const resolve = _credResolve;
  _credResolve = null;
  if (resolve) resolve(result);
}

// Returns a body fragment to spread into the request: {} for a storage-enabled
// environment, { credentials: [...] } once collected (from cache or a prompt),
// or null if the operator cancelled. On failure, callers evict via
// cacheEvictCreds(host) so a stale cached password re-prompts next time.
async function operationCredentials(host, purpose, env = currentEnv, needsExpert = false) {
  if (storageEnabled(env)) return {};
  const cached = cacheGetCreds(host);
  // A cached credential from an earlier, non-expert prompt on the same host
  // may not carry an expert password — re-prompt rather than silently
  // proceeding without one.
  if (cached && (!needsExpert || cached.some((c) => c.kind === "expert_password"))) {
    return { credentials: cached };
  }
  const result = await promptCredentials(host, purpose, needsExpert);
  if (result === null) return null;
  if (result.remember) cachePutCreds(host, result.creds);
  return { credentials: result.creds };
}

document.getElementById("cred-modal-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const fields = [
    ["ssh_password", document.getElementById("cm-password").value],
    ["ssh_private_key", document.getElementById("cm-key").value],
    ["expert_password", document.getElementById("cm-expert").value],
  ];
  const creds = fields.filter(([, s]) => s).map(([kind, secret]) => ({ kind, secret }));
  if (!creds.some((c) => c.kind === "ssh_password" || c.kind === "ssh_private_key")) {
    toast("Enter an SSH password or a private key.");
    return;
  }
  if (_credNeedsExpert && !creds.some((c) => c.kind === "expert_password")) {
    toast("This operation needs the expert-mode password too.");
    return;
  }
  closeCredModal({ creds, remember: document.getElementById("cm-remember").checked });
});
document.getElementById("cred-modal-cancel").addEventListener("click", () => closeCredModal(null));
document.getElementById("cred-modal-close").addEventListener("click", () => closeCredModal(null));
onBackdropClick("cred-modal", () => closeCredModal(null)); // backdrop click cancels
document.getElementById("cred-cache-forget").addEventListener("click", () => {
  cacheClearCreds();
  toast("Session credentials cleared from this tab.");
});

// Narrows #env-picker to fit only the currently selected environment's name.
// A plain <select> with no explicit width sizes its closed box to the
// WIDEST option among all of them, not the selected one — this measures the
// selected option's text with a scratch <canvas> (cheap, no layout
// reflow) and sets an inline width instead. The opened dropdown's own item
// widths are untouched by this — that's native <select> popup rendering,
// independent of the closed control's width.
let _measureCanvas = null;
function _measureTextWidth(text, font) {
  if (!_measureCanvas) _measureCanvas = document.createElement("canvas");
  const ctx = _measureCanvas.getContext("2d");
  ctx.font = font;
  return ctx.measureText(text).width;
}
// Extra px beyond the measured text for the select's own border/padding and
// the browser-drawn dropdown arrow (not measurable — none of those are part
// of the text itself). A little generous on purpose: better to leave a few
// spare px than clip the name.
const ENV_PICKER_CHROME_PX = 44;
function resizeEnvPicker() {
  const picker = document.getElementById("env-picker");
  const selected = picker.options[picker.selectedIndex];
  const text = selected ? selected.textContent : "";
  const style = getComputedStyle(picker);
  const font = `${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
  picker.style.width = `${Math.ceil(_measureTextWidth(text, font)) + ENV_PICKER_CHROME_PX}px`;
}

async function loadEnvironments() {
  const picker = document.getElementById("env-picker");
  const envs = await api("/api/environments");
  envStorage = Object.fromEntries(envs.map((e) => [e.name, e.credential_storage_enabled]));
  envSkipVerifyDefault = Object.fromEntries(envs.map((e) => [e.name, e.skip_verify_by_default]));
  envFlightDefault = Object.fromEntries(envs.map((e) => [e.name, e.flight_checks_default ?? []]));
  envIsMds = Object.fromEntries(envs.map((e) => [e.name, e.is_mds]));
  envApiOnly = Object.fromEntries(envs.map((e) => [e.name, e.api_only]));
  picker.replaceChildren();
  if (!envs.length) {
    // Placeholder so the manage entry is never the pre-selected option — a
    // <select> fires no change event when its current option is re-chosen,
    // which would make "New Environment…" dead with zero environments.
    const placeholder = new Option("— no environments —", "");
    placeholder.disabled = true;
    picker.appendChild(placeholder);
  }
  for (const env of envs) {
    picker.appendChild(new Option(env.name, env.name));
  }
  // Always-present entry opening the manage modal (create + rename; servers
  // and deletion are managed on the Provisioning tab).
  const manage = new Option("Manage Environments…", ENV_MANAGE);
  picker.appendChild(manage);

  if (!envs.some((e) => e.name === currentEnv)) {
    currentEnv = envs.length ? envs[0].name : null;
  }
  picker.value = currentEnv ?? "";
  resizeEnvPicker();
  // Picker is always shown now (it hosts the manage entry even with one env).
  document.getElementById("env-row").classList.remove("hidden");
  return envs;
}

async function selectEnvironment(name) {
  endBootstrapFlow(); // a setup flow belongs to the environment it started in
  currentEnv = name;
  localStorage.setItem("currentEnv", currentEnv);
  document.getElementById("env-picker").value = name;
  resizeEnvPicker();
  // Reload everything env-scoped; clear CDT state and the firewalls-table
  // filter (both are per-environment context) from the previous env.
  cdtCandidates = null;
  renderCdtCandidates();
  document.getElementById("cdt-status").textContent = "";
  document.getElementById("fw-filter").value = "";
  await Promise.all([loadServers(), loadPackages(), loadCredentialSets(), refreshStatus()]);
  updateProvisionCollapse();
}

document.getElementById("env-picker").addEventListener("change", async (ev) => {
  if (ev.target.value === ENV_MANAGE) {
    ev.target.value = currentEnv ?? ""; // back to placeholder / current env
    openEnvModal();
    return;
  }
  if (!ev.target.value) return; // the disabled placeholder can't select anything
  await selectEnvironment(ev.target.value);
});

/* ---------- 1a-welcome. first run ---------- */

// On a brand-new deployment — one environment, still named "default", still on
// every default setting, with no servers, packages or credentials anywhere —
// open the Manage Environments modal with an extra first-run note.
//
// This used to be its own dialog offering only a rename, which meant the very
// first thing an operator configured was the one environment setting presented
// out of context, with type and credential storage discovered later. Same modal
// now (operator-directed 2026-08-27), so every option for the environment is in
// front of them while they are naming it.
//
// The condition is the deployment's own state, not a "seen" flag in
// localStorage. That flag lived in the browser, and a clean install goes back
// to exactly this state — so once it had been set, a later `deploy.sh --reset`
// on the same machine never showed the guidance again, which is the one case it
// exists for. Configuring anything — a rename, a type, credential storage —
// makes this false on the next load, so it stops on its own without any flag.
const LEGACY_WELCOME_KEYS = ["welcomeChoiceMade", "welcomeDismissed"];
let envModalIsFirstRun = false;

// Untouched: still the seeded name, still every default setting. Deliberately
// checks the settings and not just the name, so an operator who configures the
// environment but keeps calling it "default" isn't shown the note forever.
function environmentIsPristine(env) {
  return env.name === "default" &&
    env.management_servers === 0 &&
    !env.is_mds &&
    !env.api_only &&
    !env.credential_storage_enabled &&
    !env.skip_verify_by_default &&
    !env.flight_checks_default?.length;
}

async function maybeShowWelcome(envs) {
  for (const key of LEGACY_WELCOME_KEYS) localStorage.removeItem(key); // superseded
  if (envs.length !== 1 || !environmentIsPristine(envs[0])) return;
  try {
    if ((await api("/api/packages")).length) return;
    if ((await api("/api/env/default/credentials")).length) return;
  } catch { /* locked credential store — still clearly a fresh deployment */ }
  envModalIsFirstRun = true;
  await openEnvModal();
}

/* ---------- 1a-modal. manage environments (create + rename) ---------- */

// The three estate types, as the flags the API stores. is_mds decides which
// command variants run (discovery, and anything else SMS-vs-MDS specific);
// api_only decides whether SSH to management-plane hosts is allowed at all.
// Smart-1 Cloud is the API-only one: Check Point runs the management server,
// so there is no SSH service account on it to reach.
const ENV_TYPE_FLAGS = {
  sms: { is_mds: false, api_only: false },
  mds: { is_mds: true, api_only: false },
  s1c: { is_mds: false, api_only: true },
};
const ENV_TYPE_NOTES = {
  sms: "A single Security Management Server estate, reached over SSH and the Management API.",
  mds: "One environment for the whole Multi-Domain system — not one per domain. Discovery and " +
    "other commands use their MDS variants against every server in it.",
  s1c: "Check Point hosts the management server, so there is no SSH or SCP to it at all — " +
    "only a Management API key. The Provisioning tab shows a Smart-1 Cloud panel in place of " +
    "Management Servers, and Bootstrap, Connect to Primary, CPUSE patching of management " +
    "servers and Upload to Mgmt all disappear. Firewall patching is unaffected: those are " +
    "still reached over SSH.",
};


// The modal creates and renames environments; servers and deletion are managed
// on the Provisioning tab (section 1a-prov below), scoped to the picker's
// selection. A rename moves servers, credentials, and job history atomically.

// Which row of the accordion is open (by name); null = all collapsed. Opening
// the modal starts on the environment the picker has selected.
let envManageExpanded = null;
// Names in the order last rendered/saved, so a drag that ends where it began
// doesn't post an order change.
let envManageOrder = [];

async function openEnvModal() {
  document.getElementById("env-first-run-hint").classList.toggle("hidden", !envModalIsFirstRun);
  document.getElementById("env-modal").classList.remove("hidden");
  envManageExpanded = currentEnv;
  await renderEnvManageList();
}
function closeEnvModal() {
  // Soft close: the first-run note returns on the next load while the
  // deployment is still untouched, so a stray Escape or backdrop click can't
  // skip past the one prompt to configure the environment before servers and
  // credentials are attached to it.
  document.getElementById("env-modal").classList.add("hidden");
}

// Configuring anything retires the note immediately, rather than leaving it up
// while the operator works down the rest of the row. The next load won't show
// it either — the deployment is no longer pristine.
function noteFirstRunChoice() {
  if (!envModalIsFirstRun) return;
  envModalIsFirstRun = false;
  document.getElementById("env-first-run-hint").classList.add("hidden");
}

// Expand one row and collapse every other (the list is an accordion), or
// collapse them all with name=null.
function setEnvManageExpanded(name) {
  envManageExpanded = name;
  for (const row of document.querySelectorAll("#env-manage-list .env-manage-row")) {
    const open = row.dataset.env === name;
    row.classList.toggle("expanded", open);
    row.querySelector(".env-expand-btn").setAttribute("aria-expanded", String(open));
  }
}

// Persist the list's current DOM order (after a drag or an arrow-key move).
// The picker is reloaded so it follows the same order.
async function saveEnvManageOrder() {
  const names = [...document.querySelectorAll("#env-manage-list .env-manage-row")]
    .map((row) => row.dataset.env);
  if (names.join("\n") === envManageOrder.join("\n")) return;
  try {
    await api("/api/environments/order", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ names }),
    });
    envManageOrder = names;
    await loadEnvironments();
  } catch (e) {
    toast("Could not reorder environments: " + e.message, "error");
    await renderEnvManageList(); // put the rows back where the server has them
  }
}

async function renderEnvManageList() {
  const list = document.getElementById("env-manage-list");
  const envs = await api("/api/environments");
  envManageOrder = envs.map((env) => env.name);
  if (!envManageOrder.includes(envManageExpanded)) envManageExpanded = null;
  // A lone environment has nothing to collapse against, so it starts open.
  if (envs.length === 1) envManageExpanded = envs[0].name;
  list.replaceChildren();
  for (const env of envs) {
    const row = el("tpl-env-manage-row");
    row.dataset.env = env.name;
    row.querySelector(".env-manage-title").textContent = env.name;
    row.querySelector(".env-expand-btn").addEventListener("click", () => {
      setEnvManageExpanded(envManageExpanded === env.name ? null : env.name);
    });
    wireEnvManageDrag(row);

    // Name and type are plain text until Rename / Change type opens the
    // matching editor: both are set once and rarely changed, so they
    // shouldn't sit there as live inputs inviting an accidental edit.
    const renameForm = row.querySelector(".env-rename-form");
    const typeForm = row.querySelector(".env-type-form");
    const typeSelect = row.querySelector(".env-type-select");
    const typeNote = row.querySelector(".env-type-note");
    // api_only wins on read: it is what actually changes behaviour, so a legacy
    // row carrying both flags reads as Smart-1 Cloud and is normalized to that
    // pair the next time the type is changed.
    const currentType = env.api_only ? "s1c" : env.is_mds ? "mds" : "sms";
    row.querySelector(".env-type-label").textContent =
      typeSelect.querySelector(`option[value="${currentType}"]`).textContent;
    typeNote.textContent = ENV_TYPE_NOTES[currentType];

    const input = row.querySelector(".env-rename-input");
    const closeEditors = () => {
      renameForm.classList.add("hidden");
      typeForm.classList.add("hidden");
      typeSelect.value = currentType;
      typeNote.textContent = ENV_TYPE_NOTES[currentType];
    };
    for (const cancel of row.querySelectorAll(".env-edit-cancel")) {
      cancel.addEventListener("click", closeEditors);
    }
    // Escape in an editor cancels just that edit, not the whole modal.
    for (const form of [renameForm, typeForm]) {
      form.addEventListener("keydown", (ev) => {
        if (ev.key !== "Escape") return;
        ev.stopPropagation();
        closeEditors();
      });
    }

    row.querySelector(".env-rename-btn").addEventListener("click", () => {
      closeEditors();
      input.value = env.name;
      renameForm.classList.remove("hidden");
      input.focus();
      input.select();
    });
    renameForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const newName = input.value.trim();
      if (!newName || newName === env.name) { closeEditors(); return; }
      try {
        const resp = await api(`/api/environments/${encodeURIComponent(env.name)}/rename`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: newName, revision: env.revision }),
        });
        cacheClearCreds(); // env name changed — cached keys are now stale
        noteFirstRunChoice();
        const wasCurrent = currentEnv === env.name;
        await loadEnvironments();
        if (wasCurrent) await selectEnvironment(resp.name); // refresh env-scoped views
        envManageExpanded = resp.name;
        await renderEnvManageList();
      } catch (e) {
        toast("Rename failed: " + e.message, "error");
        await renderEnvManageList(); // as it is now, if someone else changed it
      }
    });

    // Environment type. One picker over what used to be two independent
    // checkboxes (MDS, API-only), because they were never really independent:
    // the three combinations an operator actually deploys are SMS, MDS and
    // Smart-1 Cloud, and a checkbox pair also offers "MDS + API-only", which
    // nothing here is built to drive. Applied through /type so both flags move
    // together — two sequential calls could leave an environment in exactly the
    // combination the picker exists to prevent.
    row.querySelector(".env-type-btn").addEventListener("click", () => {
      closeEditors();
      typeForm.classList.remove("hidden");
      typeSelect.focus();
    });
    // Preview the picked type's note before it is saved.
    typeSelect.addEventListener("change", () => {
      typeNote.textContent = ENV_TYPE_NOTES[typeSelect.value];
    });
    typeForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const chosen = typeSelect.value;
      if (chosen === currentType) { closeEditors(); return; }
      try {
        await api(`/api/environments/${encodeURIComponent(env.name)}/type`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...ENV_TYPE_FLAGS[chosen], revision: env.revision }),
        });
        noteFirstRunChoice();
        await loadEnvironments();
        if (env.name === currentEnv) {
          updateProvisionCollapse();
          await loadServers();
        }
        await renderEnvManageList();
      } catch (e) {
        toast("Could not change environment type: " + e.message, "error");
        await renderEnvManageList();
      }
    });

    // Per-row delete: removes this environment (its servers AND stored credentials).
    row.querySelector(".env-delete-btn").addEventListener("click", async () => {
      if (!await confirmDialog({
        title: `Delete environment "${env.name}"?`,
        message:
          "Its management-server list and all stored credentials for it are " +
          "permanently removed. This cannot be undone.\n\n" +
          "Job logs are not deleted. They're kept for audit purposes.",
        confirmLabel: "Delete environment",
        danger: true,
      })) return;
      try {
        await api(
          atRevision(`/api/environments/${encodeURIComponent(env.name)}`, env.revision),
          { method: "DELETE" },
        );
        const wasCurrent = currentEnv === env.name;
        if (wasCurrent) {
          cacheClearCreds(); // deleted the active env — nothing cached should linger
          currentEnv = null;
          localStorage.removeItem("currentEnv");
        }
        await loadEnvironments(); // falls back to the first remaining environment
        if (currentEnv) {
          await selectEnvironment(currentEnv);
        } else {
          await Promise.all([loadServers(), loadCredentialSets(), refreshStatus()]);
        }
        await renderEnvManageList();
      } catch (e) {
        toast("Delete failed: " + e.message, "error");
        await renderEnvManageList();
      }
    });

    // Credential-storage toggle. Disabling purges any stored credentials, so we
    // confirm first; the note reminds the operator what each mode means.
    const toggle = row.querySelector(".env-storage-input");
    const note = row.querySelector(".env-storage-note");
    toggle.checked = env.credential_storage_enabled;
    if (!authEnabled && !env.credential_storage_enabled) {
      // Storing secrets requires an auth gate — enabling is blocked server-side.
      toggle.disabled = true;
      note.textContent = "Configure LDAP authentication to allow credential storage";
    } else {
      note.textContent = env.credential_storage_enabled
        ? "Credentials stored encrypted at rest"
        : "Credentials entered and cached for duration of session";
    }
    toggle.addEventListener("change", async () => {
      const enable = toggle.checked;
      if (!enable && !await confirmDialog({
        title: `Disable credential storage for "${env.name}"?`,
        message:
          "Any credentials already stored for this environment are permanently " +
          "deleted, and future actions will prompt for credentials each time.",
        confirmLabel: "Disable storage",
        danger: true,
      })) { toggle.checked = true; return; }
      try {
        await api(`/api/environments/${encodeURIComponent(env.name)}/credential-storage`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled: enable, revision: env.revision }),
        });
        noteFirstRunChoice();
        cacheClearCreds(); // storage mode changed — drop any cached session creds
        await loadEnvironments();
        if (env.name === currentEnv) await selectEnvironment(currentEnv); // refresh views
        await renderEnvManageList();
      } catch (e) {
        toggle.checked = !enable; // revert on failure
        toast("Could not change credential storage: " + e.message, "error");
        await renderEnvManageList();
      }
    });

    // "Skip verify" default. Purely a UI convenience for environments where
    // `installer verify` chronically fails for reasons unrelated to whether
    // the install itself would succeed — no confirm needed, it never skips
    // verify on its own.
    const skipVerifyToggle = row.querySelector(".env-skip-verify-input");
    skipVerifyToggle.checked = env.skip_verify_by_default;
    skipVerifyToggle.addEventListener("change", async () => {
      const skip = skipVerifyToggle.checked;
      try {
        await api(`/api/environments/${encodeURIComponent(env.name)}/skip-verify-default`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ skip_verify_by_default: skip, revision: env.revision }),
        });
        noteFirstRunChoice();
        await loadEnvironments();
        if (env.name === currentEnv) await loadServers(); // re-check existing rows' boxes
        await renderEnvManageList(); // the environment has another revision now
      } catch (e) {
        skipVerifyToggle.checked = !skip; // revert on failure
        toast("Could not change skip-verify default: " + e.message, "error");
        await renderEnvManageList();
      }
    });
    list.appendChild(row);
  }
  setEnvManageExpanded(envManageExpanded);
  if (!envs.length) {
    document.getElementById("env-add-name").focus();
  }
}

// Drag-and-drop reordering. A row is only draggable while its handle is held,
// so text in the expanded settings can still be selected normally. The row
// moves live under the pointer; the new order is saved once on drop.
let envManageDragRow = null;
function wireEnvManageDrag(row) {
  const handle = row.querySelector(".env-drag-handle");
  handle.addEventListener("pointerdown", () => { row.draggable = true; });
  handle.addEventListener("pointerup", () => { row.draggable = false; });
  row.addEventListener("dragstart", (ev) => {
    if (!row.draggable) return;
    envManageDragRow = row;
    row.classList.add("dragging");
    ev.dataTransfer.effectAllowed = "move";
    ev.dataTransfer.setData("text/plain", row.dataset.env); // Firefox needs data set
  });
  row.addEventListener("dragend", async () => {
    row.draggable = false;
    row.classList.remove("dragging");
    envManageDragRow = null;
    await saveEnvManageOrder();
  });
  // Keyboard alternative: arrow keys on the focused handle move the row.
  handle.addEventListener("keydown", async (ev) => {
    if (ev.key !== "ArrowUp" && ev.key !== "ArrowDown") return;
    ev.preventDefault();
    const sibling = ev.key === "ArrowUp" ? row.previousElementSibling : row.nextElementSibling;
    if (!sibling) return;
    sibling.insertAdjacentElement(ev.key === "ArrowUp" ? "beforebegin" : "afterend", row);
    handle.focus();
    await saveEnvManageOrder();
  });
}

{
  const list = document.getElementById("env-manage-list");
  list.addEventListener("dragover", (ev) => {
    if (!envManageDragRow) return;
    ev.preventDefault(); // allow the drop
    const target = ev.target.closest(".env-manage-row");
    if (!target || target === envManageDragRow) return;
    const rect = target.getBoundingClientRect();
    const after = ev.clientY > rect.top + rect.height / 2;
    target.insertAdjacentElement(after ? "afterend" : "beforebegin", envManageDragRow);
  });
  list.addEventListener("drop", (ev) => { if (envManageDragRow) ev.preventDefault(); });
}

document.getElementById("env-modal-close").addEventListener("click", closeEnvModal);
onBackdropClick("env-modal", () => closeEnvModal()); // click on backdrop closes
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  closeCredModal(null); // cancels a pending credential prompt (no-op otherwise)
  closeHelpModal();
  closeEnvModal();
  closeCredAddModal();
  cancelDiscoverModal();
  cancelConnectPrimaryConfirm();
  cancelProvRunModal();
  closeApiKeyRevealModal();
  closeServerModal();
  closeUninstallModal();
  closeSparkMajorVersionModal(false);
  closeAgentUpdateModal(null);
  closePingBlockedModal();
  closeApiTokensModal();
});

document.getElementById("env-add-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const input = document.getElementById("env-add-name");
  try {
    const created = await api("/api/environments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: input.value }),
    });
    input.value = "";
    closeEnvModal();
    await loadEnvironments();
    await selectEnvironment(created.name); // server-normalized (trimmed) name
    // Land where the new environment's servers are added.
    selectTab("provisioning");
    history.replaceState(null, "", "#tab-provisioning");
  } catch (e) { toast("Create failed: " + e.message, "error"); }
});

/* ---------- 1a-prov. environment management (Provisioning tab) ---------- */

// Shared add/update path for the Connect-to-Primary modal and the Add/Edit
// server modal below.
// `credential_set` (string, null, or omitted/undefined) rides in the same
// prov.add/prov.edit job the server (add or edit) itself now runs as — see
// services/prov_ops.py. Undefined serializes to an absent JSON key (leave any
// existing/default-on-create assignment alone); null explicitly clears it.
// Executes immediately (services/prov_ops.py) — returns the already-finished
// JobRecord; callers still prime lastJobStatus with it so pollJobs() (and any
// other tab/session polling) picks up the real outcome without a re-fetch.
async function addServer({ name, address, role, ssh_user, ssh_port, notes, credential_set, revision }) {
  return await api(`/api/environments/${encodeURIComponent(currentEnv)}/servers`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, address, role, ssh_user, ssh_port, notes, credential_set, revision }),
  });
}

/* ---------- 1b. add/edit server (modal) ---------- */

// One modal handles both: "Manually add a server" opens it empty with Name
// editable; each row's Edit button opens it prefilled with Name locked (add/
// update is upsert-by-name, so changing it would create a new server rather
// than rename this one).
// Storage-enabled environments pick an SSH identity from a stored credential
// set (no free-text username — the set's ssh_username drives it); storage-
// disabled environments have no sets to pick from, so they type a username.
async function populateServerCredSelect(assignedSetName) {
  const enabled = storageEnabled();
  // API-only: there's no SSH service account on this server at all, so
  // neither a typed username nor a port means anything — only the
  // credential-set picker (for the API-key set) is relevant.
  document.getElementById("sm-user-label").classList.toggle("hidden", enabled || apiOnly());
  document.getElementById("sm-port-label").classList.toggle("hidden", apiOnly());
  document.getElementById("sm-cred-label").classList.toggle("hidden", !enabled);
  if (!enabled) return;
  const select = document.getElementById("sm-cred-select");
  select.querySelectorAll("option:not(:first-child)").forEach((o) => o.remove());
  const sets = await fetchCredentialSets();
  for (const set of sets) {
    const opt = document.createElement("option");
    opt.value = set.name;
    opt.textContent = set.name;
    select.appendChild(opt);
  }
  select.value = assignedSetName || "";
}

// The server in the modal, as it was read; null while adding one.
let editingServer = null;

async function openAddServerModal() {
  if (!currentEnv) { toast("Create an environment first (picker → New Environment…)."); return; }
  editingServer = null;
  document.getElementById("server-form").reset();
  document.getElementById("sm-name").disabled = false;
  document.getElementById("server-modal-title").textContent = "Add server";
  document.getElementById("server-modal-submit").textContent = "Add server";
  populateRoleSelect(document.getElementById("sm-role"), !!envIsMds[currentEnv]);
  await populateServerCredSelect();
  document.getElementById("server-modal").classList.remove("hidden");
  document.getElementById("sm-name").focus();
}
async function openEditServerModal(srv, assignedSetName) {
  editingServer = srv;
  document.getElementById("sm-name").value = srv.name;
  document.getElementById("sm-name").disabled = true;
  document.getElementById("sm-address").value = srv.address;
  populateRoleSelect(document.getElementById("sm-role"), !!envIsMds[currentEnv], srv.role);
  document.getElementById("sm-user").value = srv.ssh_user;
  document.getElementById("sm-port").value = srv.ssh_port;
  document.getElementById("server-modal-title").textContent = `Edit ${srv.name}`;
  document.getElementById("server-modal-submit").textContent = "Save changes";
  await populateServerCredSelect(assignedSetName);
  document.getElementById("server-modal").classList.remove("hidden");
  document.getElementById("sm-address").focus();
}
function closeServerModal() {
  document.getElementById("server-modal").classList.add("hidden");
}

document.getElementById("add-server-btn").addEventListener("click", openAddServerModal);
document.getElementById("server-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!currentEnv) return;
  const name = document.getElementById("sm-name").value.trim();
  const credSelect = document.getElementById("sm-cred-select");
  const credSet = storageEnabled() ? credSelect.value : null;
  // Storage-enabled: the assigned credential set's own ssh_username is what
  // actually gets used to connect (see services/common.py's
  // default_client_factory) — sending a derived ssh_user here would just be
  // stale data nobody reads, and the field can't be edited independently of
  // the credential set anyway. Storage-disabled: no credential set exists,
  // so this free-text field is still the only username source.
  const sshUser = storageEnabled()
    ? undefined
    : document.getElementById("sm-user").value.trim() || "admin";
  try {
    // Executes immediately as a tracked prov.add/prov.edit job
    // (services/prov_ops.py) — the response is already the finished job, so
    // a validation failure (e.g. bad role, name collision) is known right
    // here, not just on a later Jobs-tab poll.
    const job = await addServer({
      name,
      address: document.getElementById("sm-address").value.trim(),
      role: document.getElementById("sm-role").value,
      ssh_user: sshUser,
      ssh_port: Number(document.getElementById("sm-port").value) || 22,
      // Storage-enabled: always explicit (clears to null if left at "none"),
      // matching this modal's previous always-fires-the-assignment behavior.
      credential_set: storageEnabled() ? (credSet || null) : undefined,
      notes: editingServer?.notes, // not in this form, so passed on as they are
      revision: editingServer?.revision ?? null,
    });
    lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if another tab is watching
    if (job.status !== "succeeded") {
      toast("Save failed: " + (job.error || "unknown error"), "error");
      await loadJobs();
      return;
    }
    closeServerModal();
    // A brand-new server has never been queried — the server kicks off one
    // background refresh for it (services/state_refresh.py); this is what
    // notices it landing and redraws the row with real state instead of
    // "Not yet checked." An edit changes nothing on the host, so no watch.
    if (job.kind === "prov.add") await watchForStateRefresh();
    await Promise.all([loadJobs(), loadServers(), refreshStatus()]);
  } catch (e) {
    toast("Save failed: " + e.message, "error");
    await loadServers(); // the table then shows it as it is now
  }
});
document.getElementById("server-modal-close").addEventListener("click", closeServerModal);
document.getElementById("server-modal-cancel").addEventListener("click", closeServerModal);
onBackdropClick("server-modal", () => closeServerModal()); // backdrop closes

/* ---------- 1c-primary. connect to primary (inline panel + confirm/reveal modals) ---------- */

// Storage-enabled environments pick an SSH identity from a stored credential
// set (no free-text username — the set's ssh_username drives it); storage-
// disabled environments have no sets to pick from, so they type a username.
// Called from loadCredentialSets() so the select stays in sync with the
// Credentials table (this panel is always inline, never opened on demand).
function populateConnectPrimaryCredSelect() {
  const enabled = storageEnabled();
  document.getElementById("cp-user-label").classList.toggle("hidden", enabled);
  document.getElementById("cp-cred-label").classList.toggle("hidden", !enabled);
  if (!enabled) return;
  const select = document.getElementById("cp-cred-select");
  const previous = select.value;
  select.querySelectorAll("option:not(:first-child)").forEach((o) => o.remove());
  let defaultName = "";
  for (const set of credentialSets) {
    const opt = document.createElement("option");
    opt.value = set.name;
    opt.textContent = set.name;
    opt.dataset.sshUser = set.ssh_username || "";
    select.appendChild(opt);
    if (set.is_default) defaultName = set.name;
  }
  // Keep an already-chosen set across reloads (e.g. after a job finishes);
  // otherwise auto-pick the one marked "default" instead of leaving this on
  // the "none — assign later" placeholder.
  const stillExists = credentialSets.some((s) => s.name === previous);
  select.value = stillExists ? previous : defaultName;
}

function connectPrimaryStatus(message, cls) {
  const box = document.getElementById("cp-status");
  box.textContent = message;
  box.classList.remove("prov-note-warn", "prov-note-err", "prov-note-ok");
  if (cls) box.classList.add(`prov-note-${cls}`);
  box.classList.toggle("hidden", !message);
}

// Set by the form submit (after a successful preview fetch), read by the
// confirm modal's Run button — the two-step "preview then confirm" flow this
// repo's dry-run-first convention calls for before mutating a management
// server over SSH.
let _connectPrimaryPayload = null;

// name → revision of each server in the table, refreshed by loadServers().
let serverRevisions = new Map();

document.getElementById("connect-primary-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!currentEnv) { toast("Create an environment first (picker → New Environment…)."); return; }
  const name = document.getElementById("cp-name").value.trim();
  const address = document.getElementById("cp-address").value.trim();
  if (!name || !address) { toast("Name and address are required."); return; }
  const credSelect = document.getElementById("cp-cred-select");
  const credSet = storageEnabled() ? credSelect.value || null : null;
  const sshUser = storageEnabled()
    ? credSelect.selectedOptions[0]?.dataset.sshUser || "admin"
    : document.getElementById("cp-user").value.trim() || "admin";
  _connectPrimaryPayload = {
    name,
    address,
    role: document.getElementById("cp-role").value,
    ssh_user: sshUser,
    ssh_port: Number(document.getElementById("cp-port").value) || 22,
    credential_set: credSet,
    revision: serverRevisions.get(name) ?? null,
  };
  try {
    const preview = await api(
      `/api/environments/${encodeURIComponent(currentEnv)}/connect-primary/preview` +
        `?username=${encodeURIComponent(sshUser)}`,
    );
    document.getElementById("connect-primary-confirm-target").textContent = `${name} (${address})`;
    document.getElementById("connect-primary-confirm-output").textContent = preview.commands.join("\n");
    const notesBox = document.getElementById("connect-primary-confirm-notes");
    notesBox.replaceChildren();
    for (const n of preview.notes || []) {
      const p = document.createElement("p");
      const warn = n.startsWith(PROV_NOTE_EMPHASIS);
      p.textContent = warn ? n.slice(PROV_NOTE_EMPHASIS.length) : n;
      if (warn) p.classList.add("prov-note-warn");
      notesBox.appendChild(p);
    }
    notesBox.classList.toggle("hidden", !notesBox.childElementCount);
    document.getElementById("connect-primary-confirm-modal").classList.remove("hidden");
  } catch (e) {
    toast("Could not render command preview: " + e.message, "error");
    endBootstrapFlow();
  }
});

function closeConnectPrimaryConfirmModal() {
  document.getElementById("connect-primary-confirm-modal").classList.add("hidden");
}
// Cancel/close/Escape/backdrop, as opposed to Run closing it to proceed. Ends a
// bootstrap setup flow, but only when the modal was actually open: the
// app-wide Escape handler calls this whatever is on screen.
function cancelConnectPrimaryConfirm() {
  const modal = document.getElementById("connect-primary-confirm-modal");
  if (modal.classList.contains("hidden")) return;
  closeConnectPrimaryConfirmModal();
  if (bootstrapFlow) {
    endBootstrapFlow();
    bootstrapRunStatus(
      "Stopped before Connect to Primary. The account was created; run Connect to " +
        "Primary below when you're ready.",
      "warn",
    );
  }
}
document.getElementById("connect-primary-confirm-close").addEventListener("click", cancelConnectPrimaryConfirm);
document.getElementById("connect-primary-confirm-cancel").addEventListener("click", cancelConnectPrimaryConfirm);
onBackdropClick("connect-primary-confirm-modal", () => cancelConnectPrimaryConfirm());

document.getElementById("connect-primary-confirm-run").addEventListener("click", async () => {
  if (!_connectPrimaryPayload || !currentEnv) return;
  const payload = _connectPrimaryPayload;
  _connectPrimaryPayload = null;
  closeConnectPrimaryConfirmModal();
  // A storage-disabled environment has no credential set to log in with, so
  // the job needs this one-off login (and the expert password: mgmt_cli is
  // bash-native). Storage-enabled returns {} and uses the chosen set.
  const inline = await operationCredentials(payload.name, "Connect to Primary", currentEnv, true);
  if (inline === null) {
    connectPrimaryStatus("Connect to Primary cancelled.", "warn");
    endBootstrapFlow();
    return;
  }
  const btn = document.getElementById("connect-primary-btn");
  btn.disabled = true;
  connectPrimaryStatus(`Connecting to ${payload.name}…`);
  try {
    const job = await api(`/api/environments/${encodeURIComponent(currentEnv)}/connect-primary`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...payload, ...inline }),
    });
    lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if it finishes fast
    await Promise.all([loadJobs(), loadServers(), refreshStatus()]);
    // A real correctness dependency (not just cosmetic), same rationale as
    // discovery's own waitForJobDone use: the reveal-key fetch right below
    // only makes sense once the job has actually finished. SSH + several
    // mgmt_cli round-trips can take a while, so this gets a longer budget
    // than the 5s default.
    const finished = await waitForJobDone(job.id, { timeoutMs: 30000 });
    if (!finished) {
      connectPrimaryStatus("Still running — check the Jobs tab for progress.", "warn");
      return;
    }
    await Promise.all([loadJobs(), loadServers(), loadCredentialSets(), refreshStatus()]);
    if (finished.status !== "succeeded") {
      connectPrimaryStatus(
        `Connect to Primary failed: ${finished.error || "see the Jobs tab for details"}`,
        "err",
      );
      cacheEvictCreds(payload.name); // a stale typed password re-prompts next time
      endBootstrapFlow();
      return;
    }
    connectPrimaryStatus("Connected — Management API access provisioned.", "ok");
    // POST: this consumes the key (pop-once), so it is a state change, and a
    // GET could be followed or prefetched.
    const reveal = await api(`/api/jobs/${encodeURIComponent(job.id)}/reveal-api-key`, {
      method: "POST",
    });
    if (reveal.api_key) openApiKeyRevealModal(reveal.api_key, payload.credential_set);
    // Explicit collapse right at the success moment this workflow step asks
    // for — updateProvisionCollapse() itself only runs on env load/switch, by
    // design, so it wouldn't otherwise react to finishing this just now.
    if (hasProvisionedPrimary) {
      document.getElementById("provision-details").open = false;
      document.getElementById("connect-primary-details").open = false;
    }
    // Proactively confirm the Management API is actually reachable right where
    // it was just provisioned, rather than leaving an accessibility problem to
    // surface later as a confusing 403 during discovery.
    checkApiAccessAfterConnect();
    // Bootstrap setup flow: discovery is next, once the one-time API key (if
    // one was shown) has been dealt with, so the two modals never stack.
    if (bootstrapFlow) {
      bootstrapRunStatus("Connected to the primary. Next: discover the other servers.", "ok");
      const next = () => openDiscoverModal(payload.name);
      if (document.getElementById("api-key-reveal-modal").classList.contains("hidden")) next();
      else bootstrapFlow.afterReveal = next;
    }
  } catch (e) {
    connectPrimaryStatus("Connect to Primary failed: " + e.message, "err");
    endBootstrapFlow();
  } finally {
    btn.disabled = false;
  }
});

/* ---------- api accessibility check — proactive follow-up to Connect to --- */
/* ---------- Primary above, over SSH (see services/api_access.py) ---------- */

// Same orange/red/green convention as connectPrimaryStatus (prov-note-warn/
// -err/-ok) — used here so a functionality-blocking accessibility problem
// (restricted to localhost, or the API not started at all) reads as an
// unmissable orange call-out instead of blending into the muted hint text.
function setApiAccessMessage(text, cls) {
  const msg = document.getElementById("cp-api-access-message");
  msg.textContent = text;
  msg.classList.remove("prov-note-warn", "prov-note-err", "prov-note-ok");
  if (cls) msg.classList.add(`prov-note-${cls}`);
}

async function checkApiAccessAfterConnect() {
  if (!currentEnv) return;
  const box = document.getElementById("cp-api-access");
  const repairBtn = document.getElementById("cp-api-access-repair");
  box.classList.remove("hidden");
  repairBtn.classList.add("hidden");
  setApiAccessMessage("Checking API accessibility over SSH…");
  try {
    const diag = await api(
      `/api/environments/${encodeURIComponent(currentEnv)}/api-access/diagnose`,
      { method: "POST" },
    );
    if (diag.error) {
      setApiAccessMessage("Could not check API accessibility: " + diag.error, "err");
    } else if (diag.restricted_to_local) {
      setApiAccessMessage(
        "Heads up: the Management API only accepts connections from the management " +
          "server itself (accessibility: require local) — this app won't be able to reach " +
          "it for discovery or package-repo pushes until that's widened.",
        "warn",
      );
      repairBtn.classList.remove("hidden");
    } else if (!diag.overall_started) {
      setApiAccessMessage(
        "Heads up: the API service does not appear to be started on this server — " +
          "check `api status` on it directly, or start it with `api start`.",
        "warn",
      );
    } else {
      box.classList.add("hidden"); // reachable and unrestricted — nothing to show
    }
  } catch (e) {
    setApiAccessMessage("Could not check API accessibility: " + e.message, "err");
  }
}

document.getElementById("cp-api-access-repair").addEventListener("click", async () => {
  if (!currentEnv) return;
  try {
    const preview = await api(
      `/api/environments/${encodeURIComponent(currentEnv)}/api-access/repair-preview`,
    );
    document.getElementById("api-access-repair-confirm-output").textContent =
      preview.commands.join("\n");
    document.getElementById("api-access-repair-confirm-modal").classList.remove("hidden");
  } catch (e) {
    toast("Could not render command preview: " + e.message, "error");
  }
});

function closeApiAccessRepairConfirmModal() {
  document.getElementById("api-access-repair-confirm-modal").classList.add("hidden");
}
document.getElementById("api-access-repair-confirm-close").addEventListener(
  "click", closeApiAccessRepairConfirmModal,
);
document.getElementById("api-access-repair-confirm-cancel").addEventListener(
  "click", closeApiAccessRepairConfirmModal,
);
onBackdropClick("api-access-repair-confirm-modal", () => closeApiAccessRepairConfirmModal());

document.getElementById("api-access-repair-confirm-run").addEventListener("click", async () => {
  if (!currentEnv) return;
  closeApiAccessRepairConfirmModal();
  setApiAccessMessage("Repairing API access over SSH…");
  try {
    const job = await api(`/api/environments/${encodeURIComponent(currentEnv)}/api-access/repair`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // The confirm modal above is the operator's yes; the server re-checks it.
      body: JSON.stringify({ confirmed: true }),
    });
    lastJobStatus.set(job.id, job.status);
    await loadJobs();
    // api restart plus several mgmt_cli round-trips can take a while — same
    // longer budget as connect-primary's own waitForJobDone use.
    const finished = await waitForJobDone(job.id, { timeoutMs: 30000 });
    if (!finished) {
      setApiAccessMessage("Still running — check the Jobs tab for progress.", "warn");
      return;
    }
    await loadJobs();
    if (finished.status !== "succeeded") {
      setApiAccessMessage(
        `Repair failed: ${finished.error || "see the Jobs tab for details"}`,
        "err",
      );
      return;
    }
    setApiAccessMessage("Repaired — the API now accepts connections from this server.", "ok");
    document.getElementById("cp-api-access-repair").classList.add("hidden");
  } catch (e) {
    setApiAccessMessage("Repair failed: " + e.message, "err");
  }
});

function openApiKeyRevealModal(apiKey, credentialSetName) {
  document.getElementById("api-key-reveal-output").textContent = apiKey;
  const saved = document.getElementById("api-key-reveal-saved");
  if (credentialSetName) {
    saved.textContent = `Also saved to credential set "${credentialSetName}".`;
    saved.classList.remove("hidden");
  } else {
    saved.classList.add("hidden");
  }
  document.getElementById("api-key-reveal-modal").classList.remove("hidden");
}
function closeApiKeyRevealModal() {
  document.getElementById("api-key-reveal-modal").classList.add("hidden");
  document.getElementById("api-key-reveal-output").textContent = ""; // don't linger in the DOM
  const next = bootstrapFlow?.afterReveal;
  if (next) {
    delete bootstrapFlow.afterReveal;
    next();
  }
}
document.getElementById("api-key-reveal-close").addEventListener("click", closeApiKeyRevealModal);
document.getElementById("api-key-reveal-done").addEventListener("click", closeApiKeyRevealModal);
onBackdropClick("api-key-reveal-modal", () => closeApiKeyRevealModal());

/* ---------- 1c-s1c. smart-1 cloud ---------- */

// Check Point hosts the management server for a Smart-1 Cloud environment, so
// this panel stands in for Management Servers there — updateApiOnlyVisibility
// shows exactly one of the two, never both. There is no SSH to a hosted
// management server: nothing to bootstrap, no Connect to Primary, and no estate
// to discover behind it. One tenant reached by Management API key is the whole
// management plane, and once connected it is stored as an ordinary management
// server row carrying the tenant UUID, so discovery and package pushes need to
// know nothing about Smart-1 Cloud. See services/s1c.py.

function s1cUrl(path = "") {
  return `/api/environments/${encodeURIComponent(currentEnv)}/smart1cloud${path}`;
}

function s1cLine(label, value) {
  const p = document.createElement("p");
  const strong = document.createElement("strong");
  strong.textContent = `${label}: `;
  p.appendChild(strong);
  p.appendChild(document.createTextNode(value)); // never innerHTML — tenant-supplied
  return p;
}

async function loadSmart1Cloud() {
  if (!currentEnv || !apiOnly()) return;
  const status = document.getElementById("s1c-status");
  const btn = document.getElementById("s1c-connect-btn");
  let conn = null;
  try {
    conn = await api(s1cUrl());
  } catch (e) {
    status.replaceChildren(s1cLine("Could not read the connection", e.message));
    return;
  }
  if (!conn) {
    btn.textContent = "Connect to Smart-1 Cloud";
    status.replaceChildren(s1cLine(
      "Not connected",
      "nothing in this environment can reach its management server until you connect. " +
      "Firewalls are unaffected — they are reached over SSH either way.",
    ));
    return;
  }
  btn.textContent = "Reconnect or replace key";
  status.replaceChildren(
    s1cLine("Tenant", conn.maas_host),
    s1cLine("Login URL", conn.login_url),
    s1cLine("Credential set", conn.credential_set ?? "none assigned"),
    s1cLine(
      "Management API key",
      conn.has_api_key ? "stored, encrypted at rest" : "missing — reconnect to store one",
    ),
  );
}

// Of the connection that the modal shows; null before there is one.
let s1cRevision = null;

async function openS1cModal() {
  s1cRevision = null;
  const form = document.getElementById("s1c-form");
  form.reset();
  addPasswordReveals(form);
  resetPasswordReveals(form); // never inherit the last visit's revealed state
  const status = document.getElementById("s1c-modal-status");
  status.textContent = "";
  status.classList.add("hidden");
  document.getElementById("s1c-modal").classList.remove("hidden");
  // Prefill the two non-secret fields from the stored connection, so rotating
  // a key is one field rather than three retyped identifiers.
  try {
    const conn = await api(s1cUrl());
    if (conn) {
      document.getElementById("s1c-prefix").value = conn.maas_host;
      document.getElementById("s1c-tenant").value = conn.tenant_uuid;
      s1cRevision = conn.revision;
    }
  } catch { /* first-time connect, or a read that failed — leave it blank */ }
}

function closeS1cModal() {
  document.getElementById("s1c-modal").classList.add("hidden");
  document.getElementById("s1c-form").reset(); // no API key left sitting in the DOM
}

document.getElementById("s1c-connect-btn").addEventListener("click", openS1cModal);
document.getElementById("s1c-modal-close").addEventListener("click", closeS1cModal);
document.getElementById("s1c-cancel").addEventListener("click", closeS1cModal);
onBackdropClick("s1c-modal", closeS1cModal);

document.getElementById("s1c-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const submit = document.getElementById("s1c-submit");
  const status = document.getElementById("s1c-modal-status");
  status.classList.remove("hidden");
  status.textContent = "Logging in to the tenant…";
  submit.disabled = true;
  try {
    const job = await api(s1cUrl("/connect"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        maas_prefix: document.getElementById("s1c-prefix").value.trim(),
        tenant_uuid: document.getElementById("s1c-tenant").value.trim(),
        api_key: document.getElementById("s1c-key").value,
        revision: s1cRevision,
      }),
    });
    lastJobStatus.set(job.id, job.status);
    // Executes synchronously (services/s1c.py), so the job that comes back is
    // already finished and its own status IS the result — nothing to poll. A
    // failure keeps the modal open with the reason, since the fix is almost
    // always one of the three fields still on screen.
    if (job.status !== "succeeded") {
      status.textContent = job.error || "Could not connect — see the Jobs tab.";
      await loadJobs();
      return;
    }
    closeS1cModal();
    await Promise.all([loadJobs(), loadServers(), loadCredentialSets(), loadSmart1Cloud()]);
  } catch (e) {
    status.textContent = "Connect failed: " + e.message;
  } finally {
    submit.disabled = false;
  }
});

/* ---------- 1c. discover servers ---------- */

// The discover-from primary's SSH identity, captured when a scan runs so
// imported servers can inherit it (same credential set, or same typed
// username in a storage-disabled environment) instead of defaulting to admin.
let discoverPrimarySshUser = "admin";
let discoverPrimaryCredSet = null;

// Open the Discover modal, populating the "Discover from" picker with the
// environment's Primary SMS/MDS servers only — discovery needs a primary,
// not a secondary or dedicated Log/SmartEvent server. `preselectName`
// pre-picks the just-added primary.
async function openDiscoverModal(preselectName) {
  if (!currentEnv) { toast("Create an environment and add a primary server first."); return; }
  let servers = [];
  try {
    servers = await api(`/api/environments/${encodeURIComponent(currentEnv)}/servers`);
  } catch (e) { toast("Could not load servers: " + e.message, "error"); return; }
  const primaries = servers.filter((s) => s.role === "primary_sms" || s.role === "primary_mds");
  if (!primaries.length) {
    toast("Add a Primary SMS or Primary MDS server before discovering the rest.");
    return;
  }
  const select = document.getElementById("discover-primary");
  select.replaceChildren();
  for (const s of primaries) {
    const opt = document.createElement("option");
    opt.value = s.name;
    opt.textContent = `${s.name} (${roleLabel(s.role)})`;
    select.appendChild(opt);
  }
  if (preselectName) select.value = preselectName;
  resetDiscoverResults();
  document.getElementById("discover-modal").classList.remove("hidden");
}

function resetDiscoverResults() {
  document.getElementById("discover-status").textContent = "";
  const warn = document.getElementById("discover-warnings");
  warn.classList.add("hidden");
  warn.replaceChildren();
  const table = document.getElementById("discover-table");
  table.classList.add("hidden");
  table.querySelector("tbody").replaceChildren();
  document.getElementById("discover-import").disabled = true;
}

function closeDiscoverModal() {
  document.getElementById("discover-modal").classList.add("hidden");
}
// Close/cancel/Escape/backdrop without importing. Ends a bootstrap setup flow
// if the modal was actually open (the app-wide Escape handler calls this
// regardless).
function cancelDiscoverModal() {
  if (document.getElementById("discover-modal").classList.contains("hidden")) return;
  closeDiscoverModal();
  if (bootstrapFlow) {
    endBootstrapFlow();
    bootstrapRunStatus(
      "Setup finished at Connect to Primary. Discover servers whenever you're ready.",
      "ok",
    );
  }
}

document.getElementById("discover-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const primary = document.getElementById("discover-primary").value;
  if (!primary || !currentEnv) return;
  resetDiscoverResults();
  const status = document.getElementById("discover-status");
  status.textContent = `Scanning from ${primary}…`;
  const runBtn = document.getElementById("discover-run");
  runBtn.disabled = true;
  try {
    // Capture the primary's own SSH identity so imported servers can inherit
    // it below, instead of silently defaulting to admin.
    const editableServers = await api(`/api/environments/${encodeURIComponent(currentEnv)}/servers`);
    const primarySrv = editableServers.find((s) => s.name === primary);
    discoverPrimarySshUser = primarySrv ? primarySrv.ssh_user : "admin";
    discoverPrimaryCredSet = null;
    if (storageEnabled()) {
      const servers = await api(envUrl("/servers"));
      const match = servers.find((s) => s.name === primary);
      discoverPrimaryCredSet = match ? match.credential_set : null;
    }
    const result = await api(`/api/environments/${encodeURIComponent(currentEnv)}/discover`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ primary }),
    });
    renderDiscoverResults(result);
  } catch (e) {
    status.textContent = "Discovery failed: " + e.message;
  } finally {
    runBtn.disabled = false;
  }
});

function renderDiscoverResults(result) {
  const status = document.getElementById("discover-status");
  const warn = document.getElementById("discover-warnings");
  for (const w of result.warnings || []) {
    warn.classList.remove("hidden");
    const line = document.createElement("div");
    line.textContent = "⚠ " + w;
    warn.appendChild(line);
  }
  const servers = result.servers || [];
  if (!servers.length) {
    status.textContent = "No additional servers found.";
    return;
  }
  const already = servers.filter((s) => s.already_in_inventory).length;
  status.textContent =
    `Found ${servers.length} server${servers.length === 1 ? "" : "s"}` +
    (already ? ` (${already} already in inventory)` : "") +
    ". Review roles, then import the ones you want.";
  const table = document.getElementById("discover-table");
  const tbody = table.querySelector("tbody");
  tbody.replaceChildren();
  for (const s of servers) {
    const row = el("tpl-discovered-row");
    const pick = row.querySelector(".disc-pick");
    const name = row.querySelector(".disc-name");
    const address = row.querySelector(".disc-address");
    const roleSel = row.querySelector(".disc-role");
    const note = row.querySelector(".disc-note");
    name.value = s.name;
    address.value = s.address;
    populateRoleSelect(roleSel, !!envIsMds[currentEnv], s.role);
    let noteText = s.note || "";
    if (s.already_in_inventory) {
      noteText = "already in inventory";
      pick.checked = false;
      pick.disabled = name.disabled = address.disabled = roleSel.disabled = true;
      row.classList.add("disc-existing");
    } else {
      pick.checked = true;
      if (s.needs_review) {
        noteText = noteText ? noteText + " — review" : "review the detected role";
        row.classList.add("disc-review");
      }
    }
    note.textContent = noteText;
    tbody.appendChild(row);
  }
  table.classList.remove("hidden");
  document.getElementById("discover-import").disabled =
    servers.length === already; // nothing new to import
}

document.getElementById("discover-import").addEventListener("click", async () => {
  const rows = [...document.querySelectorAll("#discover-table tbody tr")];
  const picks = rows.filter((r) => {
    const pick = r.querySelector(".disc-pick");
    return pick.checked && !pick.disabled;
  });
  if (!picks.length) { toast("Nothing selected to import."); return; }
  const importBtn = document.getElementById("discover-import");
  importBtn.disabled = true;
  // Bootstrap setup flow: offer to create the service account on these
  // servers first, with the same temporary login, so they can be reached the
  // moment they're imported. The flow ends here either way.
  const bootFailed = bootstrapFlow ? await bootstrapDiscoveredServers(picks) : [];
  let ok = 0;
  const failed = [];
  for (const r of picks) {
    const name = r.querySelector(".disc-name").value.trim();
    const address = r.querySelector(".disc-address").value.trim();
    const role = r.querySelector(".disc-role").value;
    if (!name || !address) { failed.push(name || address || "(unnamed)"); continue; }
    try {
      // Inherit the discover-from primary's SSH identity: in a storage-
      // enabled environment that means the same credential set — its own
      // ssh_username is what's actually used to connect (see
      // services/common.py's default_client_factory), so ssh_user is left
      // unset rather than stamped from the primary's (possibly unrelated)
      // stored value. Storage-disabled has no credential set to inherit, so
      // the primary's typed username is still the only thing to carry over.
      // Add executes immediately as a prov.add job (services/prov_ops.py), so
      // the response already carries the real outcome (e.g. a name collision
      // fails the job right here, not just on a later Jobs-tab poll).
      const job = await api(`/api/environments/${encodeURIComponent(currentEnv)}/servers`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name, address, role,
          ssh_user: storageEnabled() ? undefined : discoverPrimarySshUser,
          credential_set: (storageEnabled() && discoverPrimaryCredSet) || undefined,
          revision: null, // never over one that is there by now
        }),
      });
      lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if another tab is watching
      if (job.status === "succeeded") ok++;
      else failed.push(`${name}: ${job.error || "unknown error"}`);
    } catch (e) { failed.push(`${name}: ${e.message}`); }
  }
  if (ok) await watchForStateRefresh(); // each import is queried once — see saveServer
  await Promise.all([loadJobs(), loadServers(), refreshStatus()]);
  if (bootFailed.length) {
    toast(
      `Imported, but the service account could not be created on: ${bootFailed.join("; ")}. ` +
        "Paste the bootstrap commands on those servers yourself.",
      "error",
    );
  }
  if (failed.length) {
    toast(`Imported ${ok}. Failed: ${failed.join("; ")}`, "error");
    importBtn.disabled = false;
  } else {
    closeDiscoverModal();
  }
});

// Hidden until hasProvisionedPrimary (see updateServersInfoControls) — the
// primary itself is now added via the Connect to Primary panel above, not a
// modal reached from here.
document.getElementById("discover-btn").addEventListener("click", () => openDiscoverModal());
document.getElementById("discover-close").addEventListener("click", cancelDiscoverModal);
document.getElementById("discover-cancel").addEventListener("click", cancelDiscoverModal);
onBackdropClick("discover-modal", () => cancelDiscoverModal()); // backdrop click closes

/* ---------- 1a-header. sticky header scroll state ---------- */

// <header> (identity row + tabs) is pinned via CSS position:sticky and keeps
// its full size for the whole scroll — the tagline, logo and padding no
// longer shrink or hide (operator-directed; the header used to "condense" a
// few px into any scroll). All this class still drives is the fade strip
// under the tab bar (header.scrolled::after in app.css), which stays
// scroll-gated because at the top of the page there is nothing passing
// beneath it to soften. Threshold is deliberately tiny — the header is stuck
// to the top the instant you start scrolling, not just once you're deep into
// the page.
const HEADER_SCROLLED_THRESHOLD_PX = 8;
function updateHeaderScrolled() {
  document.querySelector("header").classList.toggle(
    "scrolled", window.scrollY > HEADER_SCROLLED_THRESHOLD_PX
  );
}
window.addEventListener("scroll", updateHeaderScrolled, { passive: true });

/* ---------- 1b. tabs ---------- */

// Default tab: Provisioning when the inventory has no management servers yet,
// Management otherwise. Decided once at load (chooseDefaultTab); after that the
// user's clicks rule. Deep-linking works too: open /#tab-firewalls etc.
let tabChosen = false;

function selectTab(name) {
  // Disabled/WIP tabs can't be opened — including via a #tab- deep link.
  const target = document.querySelector(`#tabs .tab-btn[data-tab="${name}"]`);
  if (target && target.disabled) return;
  // Panels swap in place, so the window keeps whatever scroll offset the tab
  // you came from had — landing you partway down the new tab, or past its end.
  // Read the outgoing tab from the DOM rather than tracking it separately so
  // the two can't drift; only an actual change resets the scroll, so clicking
  // the tab you're already on doesn't yank you away from what you're reading.
  const current = document.querySelector("#tabs .tab-btn.active");
  const changed = !current || current.dataset.tab !== name;
  for (const btn of document.querySelectorAll("#tabs .tab-btn")) {
    btn.classList.toggle("active", btn.dataset.tab === name);
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.classList.toggle("active", panel.id === "tab-" + name);
  }
  if (changed) {
    // Instant, not smooth: the panel content has already been swapped, so an
    // animated scroll would just be a blur through content you never asked for.
    window.scrollTo(0, 0);
    updateHeaderScrolled(); // scrollTo doesn't fire a scroll event when already at 0
  }
  tabChosen = true;
}

function chooseDefaultTab(serverCount) {
  if (tabChosen) return; // user (or a #tab- link) already picked one
  selectTab(serverCount > 0 ? "management" : "provisioning");
}

function initTabs() {
  for (const btn of document.querySelectorAll("#tabs .tab-btn")) {
    btn.addEventListener("click", () => {
      selectTab(btn.dataset.tab);
      history.replaceState(null, "", "#tab-" + btn.dataset.tab);
    });
  }
  const fromHash = location.hash.match(/^#tab-(\w+)$/);
  if (fromHash && document.getElementById("tab-" + fromHash[1])) {
    selectTab(fromHash[1]);
  }
}

/* ---------- 1c. panel help (see panel-help.js for the actual text) ---------- */

// Live value substituted into PANEL_HELP.jobs.full's {{archivePath}} token —
// set by refreshStatus() below. Defaults to the same fallback text the old
// static markup used, in case the modal is opened before the first status
// fetch resolves.
let jobArchivePath = "a flat file on the server";

function substituteHelp(html) {
  return html.replace(/\{\{archivePath\}\}/g, jobArchivePath);
}

// Fills each panel's brief <p class="hint" id="hint-<key>"> from PANEL_HELP.
// Run once at startup — brief text is static content, not re-rendered on
// every status poll (unlike the help modal, which always renders fresh from
// the current jobArchivePath at open time — see openHelpModal below).
function renderPanelHelp() {
  for (const [key, info] of Object.entries(PANEL_HELP)) {
    const hint = document.getElementById(`hint-${key}`);
    if (hint) hint.innerHTML = substituteHelp(info.brief);
  }
}

function openHelpModal(key) {
  const info = PANEL_HELP[key];
  if (!info) return;
  document.getElementById("help-modal-title").textContent = info.title;
  const paragraphs = Array.isArray(info.full) ? info.full : [info.full];
  document.getElementById("help-modal-body").replaceChildren(
    ...paragraphs.map((html) => {
      const p = document.createElement("p");
      p.className = "hint";
      p.innerHTML = substituteHelp(html);
      return p;
    }),
  );
  document.getElementById("help-modal").classList.remove("hidden");
}
function closeHelpModal() {
  document.getElementById("help-modal").classList.add("hidden");
}
document.getElementById("help-modal-close").addEventListener("click", closeHelpModal);
onBackdropClick("help-modal", () => closeHelpModal()); // backdrop click closes
// Delegated: covers every panel's help button (and any added later) with one
// listener instead of wiring each individually.
document.addEventListener("click", (ev) => {
  const btn = ev.target.closest(".help-btn");
  if (btn) openHelpModal(btn.dataset.help);
});

/* ---------- 2. status chips ---------- */

async function refreshStatus() {
  const box = document.getElementById("status-chips");
  box.replaceChildren();
  try {
    const s = await api("/api/status");
    document.getElementById("footer-version").textContent = "v" + s.version;
    jobArchivePath = s.job_archive_path;
    // Chips are for warnings only (counts live on their own tabs).
    if (!s.credentials_unlocked) {
      addChip(box, "credential store LOCKED — set CONVOY_MASTER_KEY and restart", "warn");
    }
  } catch (e) {
    addChip(box, "API unreachable: " + e.message, "warn");
  }
}

// Footer: "Build x.y.z is available", linked to that release's notes, when
// GitHub has a newer tagged release than the running version. The server does
// the (cached, best-effort) check — see release_check.py — and answers
// update_available:false for offline/blocked/rate-limited/disabled alike, so
// there is nothing to distinguish here: no notice is the normal state.
async function refreshUpdateNotice() {
  const box = document.getElementById("footer-update");
  try {
    const info = await api("/api/update");
    if (!info.update_available || !info.url) { box.classList.add("hidden"); return; }
    const link = document.getElementById("footer-update-link");
    link.href = info.url;
    link.textContent = `Build ${info.version} is available`;
    box.classList.remove("hidden");
  } catch {
    box.classList.add("hidden"); // same as "no update" — never a visible error
  }
}

function addChip(box, text, cls) {
  const chip = document.createElement("span");
  chip.className = "chip" + (cls ? " " + cls : "");
  chip.textContent = text;
  box.appendChild(chip);
}

/* ---------- 2b. service-account provisioning ---------- */

// Notes prefixed with this marker (from the backend) render emphasized (orange).
const PROV_NOTE_EMPHASIS = "[!] ";

// Render the explanatory notes as normal text (not comments in the code output),
// into the notes box that sits directly above the clish command block.
// `credStatus` reports how saving the bootstrap credential set went.
function renderProvNotes(resp, credStatus) {
  const clishBox = document.getElementById("prov-clish-notes");
  const credBox = document.getElementById("prov-cred-status");
  clishBox.replaceChildren();
  credBox.replaceChildren();
  const group = (box, title, notes) => {
    if (!notes || !notes.length) return;
    const h = document.createElement("p");
    h.className = "prov-note-title";
    h.textContent = title;
    box.appendChild(h);
    const ul = document.createElement("ul");
    ul.className = "prov-note-list";
    for (const n of notes) {
      const li = document.createElement("li");
      if (n.startsWith(PROV_NOTE_EMPHASIS)) {
        li.textContent = n.slice(PROV_NOTE_EMPHASIS.length);
        li.classList.add("prov-note-warn");
      } else {
        li.textContent = n;
      }
      ul.appendChild(li);
    }
    box.appendChild(ul);
  };
  group(clishBox, "SSH / Gaia access — run in clish on each management server", resp.notes);
  // The saved-credential status is a panel-wide outcome, so it goes at the very
  // bottom, below the output box.
  if (credStatus) {
    if (credStatus.ok) {
      group(credBox, "Credentials", [
        `Saved credential set “${credStatus.name}” to the Credentials table below — ` +
          "pick it in step 2 (Connect to Primary) once you've applied these commands.",
      ]);
    } else {
      group(credBox, "Credentials", [PROV_NOTE_EMPHASIS +
        `Credentials not saved (${credStatus.reason}). Add them in the Credentials table.`]);
    }
  }
  clishBox.classList.toggle("hidden", !clishBox.childElementCount);
  credBox.classList.toggle("hidden", !credBox.childElementCount);
}

async function copyText(text) {
  // Preferred path (secure contexts: HTTPS / localhost).
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  // Fallback for plain HTTP, where the async Clipboard API is unavailable.
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    if (!document.execCommand("copy")) throw new Error("copy rejected");
  } finally {
    ta.remove();
  }
}

function flashCopied(btn) {
  btn.classList.add("copied");
  setTimeout(() => btn.classList.remove("copied"), 1500);
}

// Generate a credential-set name that doesn't collide with any set already in
// the current environment, by appending "-2", "-3", ... to the base name.
function uniqueCredentialName(base) {
  const taken = new Set(credentialSets.map((s) => s.name));
  if (!taken.has(base)) return base;
  let n = 2;
  while (taken.has(`${base}-${n}`)) n++;
  return `${base}-${n}`;
}

// Resolves once the operator picks an outcome in the overwrite-gate modal:
// "overwrite" | "new" | "skip" (also returned on close/backdrop click).
let _provOverwriteResolve = null;

function promptOverwriteChoice(username, existingName) {
  document.getElementById("prov-overwrite-hint").textContent =
    `The SSH username "${username}" is already stored in credential set "${existingName}". ` +
    "Overwrite that set with the new password, save these as a separate new entry, " +
    "or skip saving entirely? If you overwrite it, Convoy uses the new password for every " +
    "host with that set, so bootstrap those again too.";
  document.getElementById("prov-overwrite-modal").classList.remove("hidden");
  return new Promise((resolve) => { _provOverwriteResolve = resolve; });
}

function closeProvOverwriteModal(result) {
  document.getElementById("prov-overwrite-modal").classList.add("hidden");
  const resolve = _provOverwriteResolve;
  _provOverwriteResolve = null;
  if (resolve) resolve(result);
}

document.getElementById("prov-overwrite-new").addEventListener("click", () => closeProvOverwriteModal("new"));
document.getElementById("prov-overwrite-overwrite").addEventListener("click", () => closeProvOverwriteModal("overwrite"));
document.getElementById("prov-overwrite-skip").addEventListener("click", () => closeProvOverwriteModal("skip"));
document.getElementById("prov-overwrite-close").addEventListener("click", () => closeProvOverwriteModal("skip"));
onBackdropClick("prov-overwrite-modal", () => closeProvOverwriteModal("skip")); // backdrop click cancels

// Save the bootstrap username/password as a named credential set so the operator
// doesn't re-enter them. Best-effort: needs a current environment with credential
// storage enabled. If the username already backs another stored set, the operator
// is asked to overwrite it, save these as a new (auto-uniquified) entry, or skip
// saving altogether. Returns a status for the notes area.
async function saveBootstrapCredential(setName, username, password, expertPassword) {
  if (!currentEnv) return { ok: false, reason: "no environment selected" };
  if (!storageEnabled()) return { ok: false, reason: "credential storage is disabled for this environment" };
  // put_set refuses a set with no expert-mode password (credentials.py), so
  // without one this request cannot succeed — bail here rather than firing it
  // and leaving a failed cred.add in the Jobs tab. The field is optional
  // because the box's expert password isn't always to hand at bootstrap time.
  if (!expertPassword) {
    return { ok: false, reason: "no expert password given — a credential set can't be stored without one" };
  }
  await loadCredentialSets(); // refresh before checking for a username collision
  const existing = credentialSets.find((s) => s.ssh_username === username);
  let name = setName;
  if (existing) {
    const choice = await promptOverwriteChoice(username, existing.name);
    if (choice === "skip") return { ok: false, reason: "you chose not to save them" };
    name = choice === "overwrite" ? existing.name : uniqueCredentialName(setName);
  }
  try {
    // Executes immediately (services/cred_ops.py); "ok: true" means "stored",
    // not "queued" — tracked as a finished cred.add/cred.edit job for the
    // Jobs tab only.
    const job = await api(envUrl("/credentials"), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        ssh_username: username,
        ssh_password: password,
        expert_password: expertPassword,
        default_if_none: true, // first credentials become the environment default
        revision: credentialSets.find((s) => s.name === name)?.revision ?? null,
      }),
    });
    lastJobStatus.set(job.id, job.status);
    await Promise.all([loadJobs(), loadCredentialSets(), loadServers()]);
    return { ok: true, name };
  } catch (e) {
    return { ok: false, reason: e.message };
  }
}

// Clear the bootstrap form and collapse the generated output, returning the
// button to its "Generate commands" state.
function resetProvForm() {
  document.getElementById("provision-form").reset();
  endBootstrapFlow();
  for (const id of ["prov-clish-notes", "prov-clish-wrap", "prov-cred-status", "prov-run-status"]) {
    document.getElementById(id).classList.add("hidden");
  }
  const btn = document.getElementById("prov-generate");
  btn.textContent = "Generate commands";
  btn.classList.remove("danger");
  delete btn.dataset.mode;
}

// Once commands are on screen, the button becomes a red Reset control (clears the
// form + collapses the output) instead of re-generating.
document.getElementById("prov-generate").addEventListener("click", (ev) => {
  if (ev.currentTarget.dataset.mode === "reset") {
    ev.preventDefault(); // a click in reset mode must not submit the form
    resetProvForm();
  }
});

// A strong password for an account whose password nobody has to know, as Convoy
// stores it. The same rules as generate_password in services/provisioning.py.
function generatePassword(length = 24) {
  const letters = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";
  const chars = letters + "23456789" + "-_.+";
  const pick = () => {
    const limit = 256 - (256 % chars.length); // so that each is as likely
    for (;;) {
      const [n] = crypto.getRandomValues(new Uint8Array(1));
      if (n < limit) return chars[n % chars.length];
    }
  };
  for (;;) {
    const made = Array.from({ length }, pick).join("");
    if (letters.includes(made[0]) && /[a-z]/.test(made) && /[A-Z]/.test(made) &&
        /[0-9]/.test(made) && /[-_.+]/.test(made)) return made;
  }
}

// Render the commands, save the new account as a credential set when it can,
// and show both in the panel. Returns { username, password, credStatus } for
// the "Log in and run for me" option, which needs the password to run them;
// null if rendering failed.
async function generateBootstrapCommands() {
  const passwordInput = document.getElementById("prov-password");
  const expertInput = document.getElementById("prov-expert");
  const username = document.getElementById("prov-username").value.trim();
  const expertPassword = expertInput.value;
  const generated = !passwordInput.value;
  // Nobody sees a generated password, so it is only of use if Convoy stores it.
  if (generated && !(currentEnv && storageEnabled() && expertPassword)) {
    toast(
      storageEnabled()
        ? "Enter a password, or the expert password so that Convoy can store a generated one."
        : "Enter a password: this environment doesn't store credentials, so Convoy can't " +
          "generate one.",
    );
    (storageEnabled() ? document.getElementById("prov-expert") : passwordInput).focus();
    return null;
  }
  const password = generated ? generatePassword() : passwordInput.value;
  // Credential-set label; defaults to the username when left blank.
  const credName = document.getElementById("prov-cred-name").value.trim() || username;
  try {
    const resp = await api("/api/provision", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // No uid field — this tool always provisions uid 0 (matching the
      // built-in adminRole accounts it mirrors), so the backend's default
      // applies unconditionally; there's nothing here for the operator to change.
      body: JSON.stringify({ username, password }),
    });
    // Save the same credentials to the table so the operator needn't re-enter them.
    const credStatus = await saveBootstrapCredential(
      credName, username, password, expertPassword,
    );
    if (generated && !credStatus.ok) {
      toast(`No commands: the generated password was not stored (${credStatus.reason}).`, "error");
      return null;
    }
    passwordInput.value = ""; // plaintext leaves the page as soon as possible
    expertInput.value = "";
    renderProvNotes(resp, credStatus);
    // Commands only (no comment lines).
    document.getElementById("prov-clish-output").textContent = resp.commands.join("\n");
    document.getElementById("prov-clish-wrap").classList.remove("hidden");
    const btn = document.getElementById("prov-generate");
    btn.textContent = "Reset";
    btn.classList.add("danger");
    btn.dataset.mode = "reset";
    return { username, password, credStatus };
  } catch (e) {
    toast("Generate failed: " + e.message, "error");
    return null;
  }
}

document.getElementById("provision-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  await generateBootstrapCommands();
});

/* ---------- 2c. bootstrap: log in and run for me ---------- */

// The alternative to pasting: the operator gives an EXISTING Gaia login once,
// Convoy runs the commands with it (services/mgmt_bootstrap.py), then walks
// on through Connect to Primary and Discover servers, each still confirmed in
// its own modal. Holds that temporary login and the new account's password
// for the length of the flow only. It is never stored: not in localStorage,
// not in the credential cache, and the server keeps it in memory for each job.
// Cleared by endBootstrapFlow() when the flow finishes, fails, or is
// cancelled at any step, and on Reset or an environment switch. The state
// itself (bootstrapFlow) is declared with the page-level state near the top.

function endBootstrapFlow() {
  bootstrapFlow = null;
}

function bootstrapRunStatus(message, cls) {
  const box = document.getElementById("prov-run-status");
  box.textContent = message;
  box.classList.remove("prov-note-warn", "prov-note-err", "prov-note-ok");
  if (cls) box.classList.add(`prov-note-${cls}`);
  box.classList.toggle("hidden", !message);
}

// One bootstrap job against one address with the flow's temporary login.
// Resolves { ok, error }; never throws.
async function runBootstrapJob(address, sshPort, claim = false) {
  const flow = bootstrapFlow;
  if (!flow || !currentEnv) return { ok: false, error: "setup was cancelled" };
  try {
    const job = await api(`/api/environments/${encodeURIComponent(currentEnv)}/bootstrap-mgmt`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        address,
        ssh_port: sshPort,
        login_username: flow.loginUsername,
        login_password: flow.loginPassword,
        account_username: flow.accountUsername,
        account_password: flow.accountPassword,
        claim,
      }),
    });
    lastJobStatus.set(job.id, job.status); // so pollJobs() reports it too
    loadJobs();
    const finished = await waitForJobDone(job.id, { timeoutMs: 120000, intervalMs: 500 });
    if (!finished) return { ok: false, error: "still running, check the Jobs tab" };
    if (finished.status === "succeeded") return { ok: true };
    return { ok: false, error: finished.error || "see the Jobs tab for details" };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

// Whether the account is on the server already: true, false, or null if the
// server's answer doesn't say. Throws if Convoy can't sign in there.
async function checkBootstrapAccount(address, sshPort) {
  const flow = bootstrapFlow;
  const found = await api(
    `/api/environments/${encodeURIComponent(currentEnv)}/bootstrap-mgmt/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        address,
        ssh_port: sshPort,
        login_username: flow.loginUsername,
        login_password: flow.loginPassword,
        account_username: flow.accountUsername,
      }),
    },
  );
  return found.exists;
}

const CLAIM_WARNING =
  "Convoy resets its password and gives it the admin role. Whoever or whatever uses it now " +
  "can't sign in with the old password any more.";

document.getElementById("prov-run").addEventListener("click", async () => {
  if (!currentEnv) { toast("Create an environment first (picker → New Environment…)."); return; }
  const form = document.getElementById("provision-form");
  if (!form.reportValidity()) return;
  // Connect to Primary logs in as the new account, from its saved credential
  // set, and needs the box's expert password for mgmt_cli. Without one the
  // set can't be saved (credentials.py's put_set), so the chain would stall.
  if (storageEnabled() && !document.getElementById("prov-expert").value) {
    toast(
      "Enter the box's expert password too: Connect to Primary needs it saved " +
        "with the new account's credentials.",
    );
    document.getElementById("prov-expert").focus();
    return;
  }
  endBootstrapFlow();
  bootstrapRunStatus("");
  const gen = await generateBootstrapCommands();
  if (!gen) return;
  if (storageEnabled() && !gen.credStatus?.ok) {
    bootstrapRunStatus(
      "Not continuing: Connect to Primary needs the new account saved as a credential " +
        `set (${gen.credStatus?.reason || "not saved"}). Paste the commands instead, ` +
        "or save the set and try again.",
      "err",
    );
    return;
  }
  bootstrapFlow = {
    accountUsername: gen.username,
    accountPassword: gen.password,
    credSet: gen.credStatus?.ok ? gen.credStatus.name : null,
  };
  document.getElementById("prov-run-account").textContent = gen.username;
  document.getElementById("prov-run-name").value = document.getElementById("cp-name").value;
  document.getElementById("prov-run-address").value = document.getElementById("cp-address").value;
  document.getElementById("prov-run-port").value = document.getElementById("cp-port").value || 22;
  document.getElementById("prov-run-login-user").value = "";
  document.getElementById("prov-run-login-password").value = "";
  document.getElementById("prov-run-modal").classList.remove("hidden");
  const firstEmpty = ["prov-run-name", "prov-run-address", "prov-run-login-user"]
    .map((id) => document.getElementById(id))
    .find((input) => !input.value);
  (firstEmpty || document.getElementById("prov-run-login-password")).focus();
});

function closeProvRunModal() {
  document.getElementById("prov-run-modal").classList.add("hidden");
  document.getElementById("prov-run-login-password").value = "";
}
// Cancel before anything ran: drop the flow. Only acts when the modal is
// open, since the app-wide Escape handler calls it regardless.
function cancelProvRunModal() {
  if (document.getElementById("prov-run-modal").classList.contains("hidden")) return;
  closeProvRunModal();
  endBootstrapFlow();
}
document.getElementById("prov-run-close").addEventListener("click", cancelProvRunModal);
document.getElementById("prov-run-cancel").addEventListener("click", cancelProvRunModal);
onBackdropClick("prov-run-modal", () => cancelProvRunModal());

document.getElementById("prov-run-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const flow = bootstrapFlow;
  if (!flow) { closeProvRunModal(); return; }
  const name = document.getElementById("prov-run-name").value.trim();
  const address = document.getElementById("prov-run-address").value.trim();
  const port = Number(document.getElementById("prov-run-port").value) || 22;
  flow.loginUsername = document.getElementById("prov-run-login-user").value.trim();
  flow.loginPassword = document.getElementById("prov-run-login-password").value;
  closeProvRunModal();
  bootstrapRunStatus(`Looking for ${flow.accountUsername} on ${address}…`);
  let exists;
  try {
    exists = await checkBootstrapAccount(address, port);
  } catch (e) {
    if (bootstrapFlow !== flow) return;
    bootstrapRunStatus(`Nothing was changed on ${address}: ${e.message}`, "err");
    endBootstrapFlow();
    return;
  }
  if (bootstrapFlow !== flow) return; // cancelled or replaced meanwhile
  const claim = exists !== false;
  if (claim) {
    const yes = await confirmDialog({
      title: exists
        ? `Take over the account ${flow.accountUsername}?`
        : `Take over ${flow.accountUsername} if it exists?`,
      subject: address,
      message:
        (exists
          ? "It already exists on this server. "
          : "Convoy can't tell whether it already exists on this server. If it does: ") +
        CLAIM_WARNING,
      confirmLabel: "Take over and reset password",
      danger: true,
    });
    if (bootstrapFlow !== flow) return;
    if (!yes) {
      bootstrapRunStatus(
        `Nothing was changed on ${address}. The credential set was saved, but its account ` +
          "isn't set up there: use another username, or delete the set.",
        "warn",
      );
      endBootstrapFlow();
      return;
    }
  }
  bootstrapRunStatus(`Setting up ${flow.accountUsername} on ${address}…`);
  const result = await runBootstrapJob(address, port, claim);
  if (bootstrapFlow !== flow) return; // cancelled or replaced meanwhile
  if (!result.ok) {
    bootstrapRunStatus(`Bootstrap failed on ${address}: ${result.error}`, "err");
    endBootstrapFlow();
    return;
  }
  bootstrapRunStatus(
    `${flow.accountUsername} is set up on ${address}. Next: confirm Connect to Primary.`,
    "ok",
  );
  // Hand straight on to Connect to Primary, pre-filled with the same server
  // and the new account; its own preview modal is the next confirmation.
  document.getElementById("cp-name").value = name;
  document.getElementById("cp-address").value = address;
  document.getElementById("cp-port").value = port;
  if (storageEnabled()) {
    document.getElementById("cp-cred-select").value = flow.credSet || "";
  } else {
    document.getElementById("cp-user").value = flow.accountUsername;
  }
  document.getElementById("connect-primary-details").open = true;
  document.getElementById("connect-primary-form").requestSubmit();
});

// Discover-import step of the flow: offer to run the same bootstrap on the
// servers about to be imported. Returns "address: reason" strings for the
// ones that failed. Always ends the flow.
async function bootstrapDiscoveredServers(rows) {
  const flow = bootstrapFlow;
  const targets = rows
    .map((r) => r.querySelector(".disc-address").value.trim())
    .filter(Boolean);
  try {
    if (!targets.length) return [];
    const status = document.getElementById("discover-status");
    status.textContent = `Looking for ${flow.accountUsername} on ${targets.length} server(s)…`;
    // One that can't be asked isn't claimed: its job then says what is wrong.
    const exists = await Promise.all(
      targets.map((address) => checkBootstrapAccount(address, 22).catch(() => false)),
    );
    const claims = targets.filter((_, i) => exists[i] !== false);
    const yes = await confirmDialog({
      title: `Create ${flow.accountUsername} on ${targets.length} server${targets.length === 1 ? "" : "s"}?`,
      message:
        `Logs in to ${targets.join(", ")} with your temporary login and runs the same ` +
        "bootstrap commands before importing them, so Convoy can reach them straight " +
        "away. Choose Skip to import them without it and paste the commands yourself." +
        (claims.length
          ? ` The account exists, or may exist, on ${claims.join(", ")}. ${CLAIM_WARNING}`
          : ""),
      danger: claims.length > 0,
      confirmLabel: claims.length ? "Create or take over" : "Create account",
      cancelLabel: "Skip",
    });
    if (!yes) return [];
    status.textContent = `Creating ${flow.accountUsername} on ${targets.length} server(s)…`;
    // Discovered servers listen on SSH's default port, which is also what the
    // import below records for them.
    const results = await Promise.all(
      targets.map((address) => runBootstrapJob(address, 22, claims.includes(address))),
    );
    return targets
      .map((address, i) => (results[i].ok ? null : `${address}: ${results[i].error}`))
      .filter(Boolean);
  } finally {
    endBootstrapFlow();
    bootstrapRunStatus("Setup complete.", "ok");
  }
}

// Copy icons: each carries data-copy = the id of the <pre> it copies. Manual only.
for (const btn of document.querySelectorAll(".copy-icon[data-copy]")) {
  btn.addEventListener("click", async () => {
    try {
      await copyText(document.getElementById(btn.dataset.copy).textContent);
      flashCopied(btn);
    } catch {
      toast("Clipboard unavailable — select and copy manually.", "error");
    }
  });
}

/* ---------- 3. servers ---------- */

// Pretty labels for the role values the API stores. Legacy management/mds rows
// (pre-dating the granular roles) still render sensibly.
const ROLE_LABELS = {
  primary_sms: "Primary SMS",
  secondary_sms: "Secondary SMS",
  log_server: "Log Server",
  primary_mds: "Primary MDS",
  secondary_mds: "Secondary MDS",
  mlm: "MLM",
  smartevent: "SmartEvent",
  management: "Management (legacy)",
  mds: "MDS (legacy)",
  firewall: "Firewall",
  cluster_member: "Cluster Member",
  spark_firewall: "Spark Firewall",
};
const roleLabel = (role) => ROLE_LABELS[role] ?? role;

// Role choices offered when adding/editing a management server, filtered by
// the environment's SMS-vs-MDS kind (an environment is always entirely one
// or the other — see envIsMds/loadEnvironments). SmartEvent applies to both.
const SMS_SERVER_ROLES = ["primary_sms", "secondary_sms", "log_server", "smartevent"];
const MDS_SERVER_ROLES = ["primary_mds", "secondary_mds", "mlm", "smartevent"];

// Rebuilds a role <select>'s options for the given SMS/MDS kind. If `selected`
// isn't one of that kind's roles (e.g. a legacy management/mds row being
// edited), it's kept as an extra leading option so saving doesn't silently
// change it.
function populateRoleSelect(select, isMds, selected) {
  const roles = isMds ? MDS_SERVER_ROLES : SMS_SERVER_ROLES;
  const values = selected && !roles.includes(selected) ? [selected, ...roles] : roles;
  select.replaceChildren(...values.map((role) => {
    const opt = document.createElement("option");
    opt.value = role;
    opt.textContent = roleLabel(role);
    return opt;
  }));
  select.value = selected ?? roles[0];
}

// Management tab's server ordering: primaries first, then secondaries, then
// log-plane roles, then SmartEvent last. Legacy management/mds rows are
// equivalent to a primary (see ROLE_LABELS) so they sort into that tier too.
const ROLE_SORT_RANK = {
  primary_sms: 1,
  primary_mds: 1,
  management: 1,
  mds: 1,
  secondary_sms: 2,
  secondary_mds: 2,
  log_server: 3,
  mlm: 3,
  smartevent: 4,
};
function sortByRole(servers) {
  return [...servers].sort((a, b) => {
    const rank = (ROLE_SORT_RANK[a.role] ?? 99) - (ROLE_SORT_RANK[b.role] ?? 99);
    return rank || a.name.localeCompare(b.name);
  });
}

// Whether the environment's primary management server is fully provisioned:
// present in inventory AND (storage-enabled environments only — see
// loadServers) its assigned credential set already has a working API key.
// Drives whether "Discover servers"/"Manually add a server" are shown, and
// (via updateProvisionCollapse) the Bootstrap/Connect-to-Primary panels'
// default collapse state.
let hasProvisionedPrimary = false;

function updateServersInfoControls(provisioned) {
  hasProvisionedPrimary = provisioned;
  document.getElementById("discover-btn").classList.toggle("hidden", !provisioned);
  // API-only environments have no Connect to Primary step to seed the first
  // (primary) server, so this can't wait on a primary that will never
  // otherwise appear. Moot for Smart-1 Cloud, whose own panel replaces this
  // whole one (updateApiOnlyVisibility) — kept for any other API-only estate.
  document.getElementById("add-server-btn").classList.toggle("hidden", !provisioned && !apiOnly());
}

// host name -> "pending" | "running", for hosts (management servers and
// firewalls alike) with a job already in flight. The server also rejects any
// new job for a busy host (see concurrency.py's host locks) — this is the UI
// side: swap that row's selection checkbox for a status glyph and disable its
// Install control so the operator isn't invited to start a second job that
// would just fail.
let activeJobTargets = new Map();
// JSON fingerprint of the map above, so pollJobs() only pays for a table
// reload when the active set actually changed, not on every 2.5s tick.
let activeJobTargetsSnapshot = "";

async function refreshActiveJobTargets() {
  if (!currentEnv) { activeJobTargets = new Map(); return false; }
  try {
    const jobs = await api(
      `/api/jobs?status=pending&status=running&environment=${encodeURIComponent(currentEnv)}&limit=0`,
    );
    const next = new Map();
    for (const job of jobs) {
      if (!job.target) continue; // pkgs.* jobs: target is a filename, not a host
      if (job.status === "running" || !next.has(job.target)) next.set(job.target, job.status);
    }
    activeJobTargets = next;
    const snapshot = JSON.stringify([...next.entries()].sort());
    const changed = snapshot !== activeJobTargetsSnapshot;
    activeJobTargetsSnapshot = snapshot;
    return changed;
  } catch {
    return false; // transient — keep the previous snapshot, retry next call
  }
}

const JOB_ACTIVE_GLYPH = { pending: "⏳", running: "⚙" };
const JOB_ACTIVE_GLYPH_TITLE = {
  pending: "A job is queued for this host — new jobs are blocked until it finishes",
  running: "A job is running on this host — new jobs are blocked until it finishes",
};

// Called right after a freshly-built row's checkbox is wired up. Returns
// whether the host is busy, so callers can skip other per-row wiring if
// they want (none currently do — the row still renders normally otherwise).
function markRowIfJobActive(selectCb, hostName) {
  const status = activeJobTargets.get(hostName);
  if (!status) return false;
  selectCb.classList.add("hidden");
  selectCb.disabled = true;
  const glyph = document.createElement("span");
  glyph.className = "job-active-glyph";
  glyph.textContent = JOB_ACTIVE_GLYPH[status];
  glyph.title = JOB_ACTIVE_GLYPH_TITLE[status];
  selectCb.after(glyph);
  return true;
}

// loadServers()/loadFirewalls() tear down and rebuild every row from scratch
// on each call — including background polls the operator never asked for
// (pollJobs() reloads the whole table on ANY job's active-set change in the
// environment, not just the row in question — see refreshActiveJobTargets).
// Without this, a poll landing between "pick a package" and "click Install"
// silently resets the row's <select> to its blank placeholder and disables
// the Install button out from under the operator — a disabled button doesn't
// even dispatch a click, so it looked like the first click "did nothing" and
// a second one (after unknowingly re-picking the package) was needed
// (operator-reported, 2026-07-31). Capture each row's in-flight choice before
// the rebuild and reapply it by host name afterward.
function captureRowSelections(tbody, nameSelector) {
  const saved = new Map();
  for (const row of tbody.querySelectorAll("tr.srv-row")) {
    const name = row.querySelector(nameSelector)?.textContent;
    if (!name) continue;
    saved.set(name, {
      value: row.querySelector(".install-select").value,
      skipVerify: row.querySelector(".skip-verify").checked,
    });
  }
  return saved;
}

function restoreRowSelection(row, hostName, saved) {
  const prior = saved.get(hostName);
  if (!prior || !prior.value) return;
  const select = row.querySelector(".install-select");
  if (!select.querySelector(`option[value="${CSS.escape(prior.value)}"]`)) return; // no longer offered
  select.value = prior.value;
  row.querySelector(".skip-verify").checked = prior.skipVerify;
  syncActionButtons(row);
}

// See loadFirewalls()'s matching guard/comment — same race, same fix: bail
// out of a stale call rather than let two concurrent loads each clear-then-
// append and double every row.
let _serversLoadToken = 0;

async function loadServers() {
  const token = ++_serversLoadToken;
  const tbody = document.querySelector("#servers-table tbody");
  const infoTbody = document.querySelector("#servers-info-table tbody");

  if (!currentEnv) {
    // No environments defined yet — prompt the operator toward the create dialog.
    tbody.replaceChildren();
    infoTbody.replaceChildren();
    const msg = "No environments. Use the Environment picker → New Environment…";
    emptyRow(infoTbody, 7, msg);
    emptyRow(tbody, 5, msg);
    updateServersInfoControls(false);
    return;
  }

  // Patching view (assigned set per server) + editable inventory + the
  // package catalog (for the bulk-import picker above the table) + credential
  // sets (to check the primary's API-key status) + which hosts already have a
  // job in flight (blocks starting another). Fetched here directly (not read
  // off the shared `credentialSets` global) since this can run concurrently
  // with loadCredentialSets() (see selectEnvironment) and a stale read would
  // wrongly gate the Discover/Add-a-server buttons.
  const [servers, editable, packages, sets] = await Promise.all([
    api(envUrl("/servers")),
    api(`/api/environments/${encodeURIComponent(currentEnv)}/servers`),
    api("/api/packages"),
    fetchCredentialSets(),
  ]);
  await refreshActiveJobTargets();
  if (token !== _serversLoadToken) return; // a newer call started — let it render instead

  const savedSelections = captureRowSelections(tbody, ".srv-name-link");
  tbody.replaceChildren();
  infoTbody.replaceChildren();
  const assignedByName = new Map(servers.map((s) => [s.name, s.credential_set]));
  const stateByName = new Map(servers.map((s) => [s.name, s]));
  const credSetByName = new Map(sets.map((s) => [s.name, s]));
  serverRevisions = new Map(editable.map((s) => [s.name, s.revision]));

  populatePackageSelect(document.getElementById("bulk-import-package"), packages, { skipAgents: true });
  setAgentPackages(packages);

  for (const srv of sortByRole(editable)) {
    // Provisioning tab: inventory row with a Remove action (env management —
    // patching actions stay on the Management tab). Same ordering as the
    // CPUSE tab's table below (sortByRole) for consistency between the two.
    const info = el("tpl-server-info-row");
    info.querySelector(".srv-name").textContent = srv.name;
    info.querySelector(".srv-address").textContent = srv.address;
    info.querySelector(".srv-role").textContent = roleLabel(srv.role);
    // Once a credential set is assigned, ITS ssh_username is what's actually
    // used to connect (see services/common.py's default_client_factory) —
    // show that live value, not the stored (and now potentially stale)
    // srv.ssh_user, which only still matters when nothing is assigned
    // (storage-disabled environments, or an unassigned host).
    const assignedSet = credSetByName.get(assignedByName.get(srv.name));
    info.querySelector(".srv-user").textContent = assignedSet?.ssh_username || srv.ssh_user;
    info.querySelector(".srv-port").textContent = srv.ssh_port;
    info.querySelector(".srv-creds").textContent =
      assignedByName.get(srv.name) || "none — not assigned";
    info.querySelector(".btn-edit").addEventListener("click", () => {
      openEditServerModal(srv, assignedByName.get(srv.name));
    });
    info.querySelector(".btn-remove").addEventListener("click", async () => {
      if (!await confirmDialog({
        title: `Remove server ${srv.name}?`,
        message:
          `This removes it from ${currentEnv} in this tool's inventory. ` +
          "The server itself is not changed.",
        confirmLabel: "Remove server",
        danger: true,
      })) return;
      try {
        // Executes immediately as a tracked prov.delete job — see the server
        // form submit handler above for the same immediate-outcome model.
        const job = await api(
          atRevision(
            `/api/environments/${encodeURIComponent(currentEnv)}/servers/${encodeURIComponent(srv.name)}`,
            srv.revision,
          ),
          { method: "DELETE" },
        );
        lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if another tab is watching
        if (job.status !== "succeeded") toast("Remove failed: " + (job.error || "unknown error"), "error");
        await Promise.all([loadJobs(), loadServers(), refreshStatus()]);
      } catch (e) { toast("Remove failed: " + e.message, "error"); await loadServers(); }
    });
    infoTbody.appendChild(info);
  }

  for (const srv of sortByRole(editable)) {
    // Management tab: the action row. Credential assignment is display-only
    // here — change it via Edit on the Provisioning tab. Iterates `editable`
    // (full CRUD fields, including ssh_port) rather than the patching-view
    // `servers` list, cross-referenced via stateByName for the cached CPUSE
    // state — same split loadFirewalls() uses, needed here too now that the
    // name doubles as the row's Edit trigger (openEditServerModal wants
    // ssh_port, which the patching view doesn't carry).
    const state = stateByName.get(srv.name);
    const row = el("tpl-server-row");
    const selectCb = row.querySelector(".srv-select");
    selectCb.dataset.server = srv.name; // read by the bulk-import buttons
    selectCb.addEventListener("change", updateSelectAllState);
    markRowIfJobActive(selectCb, srv.name);
    row.querySelector(".srv-name-link").textContent = srv.name;
    row.querySelector(".srv-address").textContent = srv.address;
    row.querySelector(".srv-role").textContent = roleLabel(srv.role);
    renderInstallSelect(row, state?.installable ?? [], state?.installed ?? [], srv.name);
    row.querySelector(".skip-verify").checked = !!envSkipVerifyDefault[currentEnv];
    restoreRowSelection(row, srv.name, savedSelections);

    const stateRow = el("tpl-server-state-row");
    stateRow.dataset.server = srv.name; // looked up by the "Refresh all" button
    renderStateRow(stateRow, state && state.checked_at ? state : null);
    stateRow
      .querySelector(".srv-refresh-link")
      .addEventListener("click", () => refreshState(srv.name, row, stateRow));
    stateRow
      .querySelector(".srv-agent-upgrade-link")
      .addEventListener("click", () => upgradeAgent("servers", srv.name, stateRow));
    stateRow
      .querySelector(".srv-ping-blocked-link")
      .addEventListener("click", () => openPingBlockedModal(srv.name, srv.address));
    stateRow
      .querySelector(".srv-accept-hostkey-link")
      .addEventListener("click", async () => {
        if (await acceptHostKey(srv.name)) {
          await refreshState(srv.name, row, stateRow);
        }
      });
    markFlightChecks(row, stateByName.get(srv.name));
    row.querySelector(".btn-install").addEventListener("click", () => installPackage(srv.name, row));
    row.querySelector(".btn-uninstall").addEventListener("click", () => openUninstallModal("server", srv.name, row));
    // The name itself is a second Edit trigger, mirroring the Firewalls
    // table below — the Provisioning tab's own Edit button (above) still
    // works the same way.
    row.querySelector(".srv-name-link").addEventListener("click", () => {
      openEditServerModal(srv, assignedByName.get(srv.name));
    });
    tbody.appendChild(row);
    tbody.appendChild(stateRow);
  }

  if (!editable.length) {
    emptyRow(infoTbody, 7, "No management servers yet — complete Connect to Primary above.");
    emptyRow(tbody, 5, "No management servers yet — add them on the Provisioning tab.");
  }
  // Primary must both exist and (storage-enabled environments only — there's
  // no durable "already provisioned" signal without a stored credential set)
  // have a working API key on its assigned credential set.
  const primary = editable.find((s) => s.role === "primary_sms" || s.role === "primary_mds");
  let provisioned = !!primary;
  if (primary && storageEnabled()) {
    const setName = assignedByName.get(primary.name);
    const set = setName ? sets.find((s) => s.name === setName) : null;
    provisioned = !!set?.has_api;
  }
  updateServersInfoControls(provisioned);
  updateSelectAllState(); // rows were just rebuilt — reset to "none selected"

  chooseDefaultTab(servers.length);
  await loadFirewalls();
}

function emptyRow(target, colSpan, text) {
  const tr = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = colSpan;
  td.className = "muted";
  td.textContent = text;
  tr.appendChild(td);
  target.appendChild(tr);
}

// `show installer status build` returns something like "Build number: 994000123
// (Agent build is up to date)" — drop the "Build number:" label, keep the
// numeric build and the trailing status string.
// Deployment Agent packages in the store (PackageRecord.da_build set), kept
// current by every loader that fetches /api/packages — read by
// renderAgentLink to decide whether a host has an upgrade available.
let agentPackages = [];

function setAgentPackages(packages) {
  agentPackages = packages.filter((p) => p.da_build != null);
}

// The build number out of a cached `show installer status build` string, or
// null if there isn't exactly one candidate — mirrors deployment_agent.py's
// parse_agent_build, so the link and the job's downgrade guard agree.
function agentBuildNumber(raw) {
  const found = new Set((String(raw || "").match(/\b\d{3,}\b/g) || []).map(Number));
  return found.size === 1 ? [...found][0] : null;
}

// A state row's last-detected agent build, or null: never for Spark (no
// CPUSE) or a never-checked host.
function rowAgentBuild(stateRow) {
  const data = stateRow._agentData;
  return data && data.checked_at && !stateRow._agentIsSpark
    ? agentBuildNumber(data.agent_build) : null;
}

// Newest agent build any host in the current environment reports —
// management servers and firewalls alike, read off both tables' rows.
function envNewestAgentBuild() {
  let newest = null;
  for (const row of document.querySelectorAll("tr.srv-state-row")) {
    const build = rowAgentBuild(row);
    if (build != null && (newest == null || build > newest)) newest = build;
  }
  return newest;
}

// Newest stored Deployment Agent package, or null.
function newestAgentPackage() {
  let best = null;
  for (const pkg of agentPackages) if (!best || pkg.da_build > best.da_build) best = pkg;
  return best;
}

// Shows "Update CPUSE Agent" on a state row when the host's agent is older
// than either the newest stored agent package or the newest agent on any
// other host in this environment: Gaia versions all share one agent, so a
// build one host runs should reach them all (from the repo if stored there,
// else from Check Point's cloud). Hidden while the host has a job running.
function renderAgentLink(stateRow, envNewest = envNewestAgentBuild(), pkg = newestAgentPackage()) {
  const link = stateRow.querySelector(".srv-agent-upgrade-link");
  if (!link) return;
  const name = stateRow.dataset.server || stateRow.dataset.firewall;
  const current = rowAgentBuild(stateRow);
  const repoNewer = current != null && pkg != null && pkg.da_build > current;
  const envNewer = current != null && envNewest != null && envNewest > current;
  const busy = !!(name && activeJobTargets.has(name));
  link.classList.toggle("hidden", !(repoNewer || envNewer) || busy);
  const reasons = [];
  if (repoNewer) reasons.push(`CPUSE Agent ${pkg.da_build} is in the package repo`);
  if (envNewer) reasons.push(`another host here runs CPUSE Agent ${envNewest}`);
  link.title = reasons.length ? `Currently ${current}; ${reasons.join(", and ")}` : "";
}

// Every row's link depends on every other row (the environment's newest
// build), so any state change re-evaluates them all.
function rerenderAgentLinks() {
  const envNewest = envNewestAgentBuild(); // once per pass, not once per row
  const pkg = newestAgentPackage();
  for (const row of document.querySelectorAll("tr.srv-state-row")) renderAgentLink(row, envNewest, pkg);
}

// The Update CPUSE Agent dialog: which way to update. Resolves "package"
// (install the newest stored agent package, sk92449's offline procedure) or
// "cloud" (`installer agent update not-interactive`), or null if cancelled.
let _agentUpdateResolve = null;

// `pkg` is the newest stored agent package (or null). Installing it is only
// offered when it's newer than the host's agent; otherwise the option is
// disabled and the cloud update is the only choice.
function openAgentUpdateModal({ name, current, pkg }) {
  if (_agentUpdateResolve) closeAgentUpdateModal(null);
  document.getElementById("agent-update-title").textContent = `Update CPUSE Agent on ${name}?`;
  document.getElementById("agent-update-subject").textContent =
    `Currently running CPUSE Agent ${current ?? "?"}`;
  const repoNewer = pkg != null && current != null && pkg.da_build > current;
  const pkgRadio = document.getElementById("agent-update-source-package");
  pkgRadio.disabled = !repoNewer;
  pkgRadio.closest(".radio-option").classList.toggle("disabled", !repoNewer);
  document.getElementById("agent-update-package").textContent = !pkg
    ? "Install from the package repo (no agent package is stored)"
    : repoNewer
      ? `Install CPUSE Agent ${pkg.da_build} from the package repo`
      : `Install from the package repo (the newest stored, CPUSE Agent ${pkg.da_build}, ` +
        "isn't newer than this host's)";
  document.getElementById(repoNewer ? "agent-update-source-package" : "agent-update-source-cloud")
    .checked = true;
  document.getElementById("agent-update-modal").classList.remove("hidden");
  document.getElementById("agent-update-ok").focus();
  return new Promise((resolve) => { _agentUpdateResolve = resolve; });
}

function openPingBlockedModal(name, address) {
  document.getElementById("ping-blocked-subject").textContent =
    address && address !== name ? `${name} (${address})` : name;
  document.getElementById("ping-blocked-modal").classList.remove("hidden");
  document.getElementById("ping-blocked-ok").focus();
}

function closePingBlockedModal() {
  document.getElementById("ping-blocked-modal").classList.add("hidden");
}

document.getElementById("ping-blocked-ok").addEventListener("click", closePingBlockedModal);
document.getElementById("ping-blocked-close").addEventListener("click", closePingBlockedModal);
onBackdropClick("ping-blocked-modal", closePingBlockedModal);

function closeAgentUpdateModal(result) {
  const resolve = _agentUpdateResolve;
  if (!resolve) return;
  _agentUpdateResolve = null;
  document.getElementById("agent-update-modal").classList.add("hidden");
  resolve(result);
}

document.getElementById("agent-update-ok").addEventListener("click", () => {
  const cloud = document.getElementById("agent-update-source-cloud").checked
    || document.getElementById("agent-update-source-package").disabled;
  closeAgentUpdateModal(cloud ? "cloud" : "package");
});
document.getElementById("agent-update-cancel").addEventListener("click", () => closeAgentUpdateModal(null));
document.getElementById("agent-update-close").addEventListener("click", () => closeAgentUpdateModal(null));
onBackdropClick("agent-update-modal", () => closeAgentUpdateModal(null));

// `kind` is the API path segment: "servers" or "firewalls". Either job
// refreshes the host's detected state itself on every outcome
// (services/da_upgrade.py); pollJobs() reloads the tables when it finishes
// (STATE_REFRESH_JOB_KINDS).
async function upgradeAgent(kind, name, stateRow) {
  const link = stateRow.querySelector(".srv-agent-upgrade-link");
  const pkg = newestAgentPackage();
  const current = rowAgentBuild(stateRow);
  const source = await openAgentUpdateModal({ name, current, pkg });
  if (source === null) return;
  const cloud = source === "cloud";
  // The package install's sk92449 steps are expert-mode commands; the cloud
  // update is a single clish command.
  const extra = await operationCredentials(name, "update the CPUSE agent", currentEnv, !cloud);
  if (extra === null) return;
  link.classList.add("hidden"); // the job holds the host now; reload re-evaluates
  try {
    const path = cloud ? "agent-cloud-update" : "agent-upgrade";
    const job = await api(envUrl(`/${kind}/${encodeURIComponent(name)}/${path}`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(cloud ? { ...extra } : { package: pkg.filename, ...extra }),
    });
    lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if it finishes fast
    await loadJobs();
  } catch (e) {
    cacheEvictCreds(name);
    renderAgentLink(stateRow);
    toast("CPUSE agent update failed to start: " + e.message, "error");
  }
}

function formatAgentBuild(raw) {
  if (!raw) return "—";
  return raw.replace(/^\s*build\s*number\s*:\s*/i, "").replace(/\s+/g, " ").trim();
}

// Toggles `tag` as a run of tokens in #fw-filter — adds it if it isn't
// already there (clicking a second tag badge narrows further, AND, same as
// typing a second word would), or removes it if it is (clicking the same
// tag again undoes that narrowing) — then re-applies the filter.
//
// #fw-filter has no quoting syntax (see applyFirewallTableFilter): its
// value is always just whitespace-separated tokens, so a multi-word tag is
// pushed as SEVERAL tokens (its own words), not one array element holding a
// space — an earlier version pushed it as one element, which looked right
// immediately but broke the moment the value round-tripped through the
// input and got re-split on whitespace, since a plain indexOf could then
// never find a multi-word tag as a single token again (it'd just get
// re-added instead of removed). Matching/removal here instead looks for the
// tag's own words as a contiguous run, so multi-word tags toggle as one
// unit correctly.
function toggleTagInFirewallFilter(tag) {
  const input = document.getElementById("fw-filter");
  const tagWords = tag.trim().split(/\s+/).filter(Boolean);
  if (!tagWords.length) return;
  const tokens = input.value.trim().split(/\s+/).filter(Boolean);
  let start = -1;
  for (let i = 0; i + tagWords.length <= tokens.length; i++) {
    if (tagWords.every((w, j) => tokens[i + j] === w)) { start = i; break; }
  }
  if (start === -1) tokens.push(...tagWords); else tokens.splice(start, tagWords.length);
  input.value = tokens.join(" ");
  applyFirewallTableFilter();
}

// Firewall tags (see services/firewalls.py) rendered as .badge chips, one
// line — null when there's nothing to show so callers can skip the <br>
// too. Servers never carry a `tags` field on their state object, so this is
// always a no-op there. Each chip is clickable (mouse or keyboard) to
// toggle that tag in the table filter — see toggleTagInFirewallFilter above.
function buildFirewallTagsLine(tags) {
  if (!tags || !tags.length) return null;
  const line = document.createElement("span");
  line.className = "fw-tags-line";
  for (const tag of tags) {
    const badge = document.createElement("span");
    badge.className = "badge fw-tag-badge";
    badge.textContent = tag;
    badge.setAttribute("role", "button");
    badge.tabIndex = 0;
    badge.title = `Toggle filtering the table to tag "${tag}"`;
    badge.addEventListener("click", () => toggleTagInFirewallFilter(tag));
    badge.addEventListener("keydown", (ev) => {
      if (ev.key !== "Enter" && ev.key !== " ") return;
      ev.preventDefault(); // Space shouldn't also scroll the page
      toggleTagInFirewallFilter(tag);
    });
    line.appendChild(badge);
  }
  return line;
}

// Detected-state summary row: version/JHF/agent build are derived server-side
// (cpuse.summarize_jumbo) and cached in the DB, so `data` here is either a
// server/firewall record (from GET /servers or /firewalls, or a fresh
// /state response) or null when there's no cached row at all. `isSpark` is
// only ever true for a Firewalls-panel row (Servers are never Spark) — Spark
// has no CPUSE agent, so none of version/JHF/CPUSE-Agent/cluster-role apply
// the way they do for a Gaia host; the summary is just the truncated `fw
// ver` banner text SparkPatchingService.detect() cached (see spark-
// patching's module docstring).
// Tags (firewalls only) render regardless of whether the host has ever been
// refreshed — unlike everything else here, they're plain operator metadata
// with no CPUSE/SSH dependency, so there's no reason to hide them behind a
// "Refresh" click the way cluster membership genuinely has to be. When a
// cluster-membership line is also showing, tags share that same line
// (prepended before it) rather than getting a line of their own — that's the
// one case there's another line worth sharing with; every other case (not
// yet checked, Spark, not a cluster member) puts tags on their own first
// line since there's nothing else to attach them to.
function renderStateRow(stateRow, data, isSpark) {
  stateRow._agentData = data;
  stateRow._agentIsSpark = !!isSpark;
  renderAgentLink(stateRow);
  rerenderAgentLinks(); // this host's build may change the environment's newest
  // Only an explicit "no reply" — not "not tested" (null), and not a host
  // that has never been refreshed.
  stateRow.querySelector(".srv-ping-blocked-link").classList.toggle(
    "hidden", !(data && data.checked_at && data.ping_ok === false));
  const summary = stateRow.querySelector(".srv-summary");
  const checked = stateRow.querySelector(".srv-checked");
  summary.replaceChildren();
  if (data == null) {
    summary.textContent = "Not yet checked.";
    checked.textContent = "";
    return false;
  }
  const tagsLine = buildFirewallTagsLine(data.tags);
  if (!data.checked_at) {
    if (tagsLine) {
      summary.appendChild(tagsLine);
      summary.appendChild(document.createElement("br"));
    }
    summary.appendChild(document.createTextNode("Not yet checked."));
    checked.textContent = "";
    return false;
  }
  if (isSpark) {
    if (tagsLine) {
      summary.appendChild(tagsLine);
      summary.appendChild(document.createElement("br"));
    }
    summary.appendChild(document.createTextNode(data.version || "—"));
    checked.textContent = ` | Refreshed ${fmtTime(data.checked_at)}`;
    return false;
  }
  // ClusterXL role, when this host is a live cluster member. cluster_role is
  // refreshed every check (live `cphaprob`); cluster_name is the firewall's
  // stored real cluster object name (set at discovery time, or via the edit
  // modal's "Re-check cluster membership") — see clusterxl-live-state memory.
  // Only shown once both are known; a role with no stored name yet (e.g. a
  // manually-added firewall never re-checked) omits this first line entirely
  // rather than showing a misleading blank. cluster_name is only ever present
  // on firewall records (never management servers — see /api/env/{env}/servers
  // in app.py), so this branch never fires for the Servers table's shared
  // renderStateRow call.
  const hasClusterLine = !!(data.cluster_role && data.cluster_name);
  if (hasClusterLine) {
    const role = data.cluster_role.toUpperCase();
    const label = role.startsWith("ACTIVE") ? "Active"
      : role.startsWith("STANDBY") ? "Standby"
      : data.cluster_role;
    const cluster = document.createElement("span");
    cluster.className = role.startsWith("ACTIVE") ? "cluster-active"
      : role.startsWith("STANDBY") ? "cluster-standby"
      : "cluster-other";
    cluster.textContent = `${label} member in ${data.cluster_name}`;
    if (tagsLine) {
      summary.appendChild(tagsLine);
      summary.appendChild(document.createTextNode(" "));
    }
    summary.appendChild(cluster);
    summary.appendChild(document.createElement("br"));
  } else if (tagsLine) {
    summary.appendChild(tagsLine);
    summary.appendChild(document.createElement("br"));
  }
  // The DA build normally reports "Build NNNN (Agent build is up to date)" —
  // the parenthetical update-status text is dropped here (operator-directed),
  // keeping just the build number itself.
  const agentBuild = formatAgentBuild(data.agent_build);
  const parenIdx = agentBuild.indexOf("(");
  const agentBuildNumber = parenIdx === -1 ? agentBuild : agentBuild.slice(0, parenIdx).trim();
  summary.appendChild(document.createTextNode(
    `Running ${data.version ?? "—"} w/JHF ${data.jhf ?? "—"} | CPUSE Agent ${agentBuildNumber}`
  ));
  checked.textContent = data.checked_at ? ` | Refreshed ${fmtTime(data.checked_at)}` : "";
  return hasClusterLine;
}

// Options are the server's cached `installable` (imported, not yet installed)
// and `installed` lists — refreshed alongside the summary row, never the
// full package catalog, since importing something not yet on the host is
// Import's job (not exposed on this page; see the Provisioning tab's Edit
// modal for credential assignment). Grouped into optgroups so an operator can tell
// at a glance which action a given identifier will trigger — selecting one
// from "Installed" swaps the Install button for a red Uninstall button (see
// syncActionButtons) rather than exposing separate pickers per action.
function renderInstallSelect(row, installable, installedPkgs, hostName) {
  const select = row.querySelector(".install-select");
  const blocked = !!(hostName && activeJobTargets.has(hostName));
  const hasAny = installable.length > 0 || installedPkgs.length > 0;
  select.replaceChildren(new Option(hasAny ? "— package —" : "— none ready —", ""));
  if (installable.length) {
    const group = document.createElement("optgroup");
    group.label = "Imported — ready to install";
    for (const id of installable) {
      const opt = new Option(id, id);
      opt.dataset.kind = "installable";
      group.appendChild(opt);
    }
    select.appendChild(group);
  }
  if (installedPkgs.length) {
    const group = document.createElement("optgroup");
    group.label = "Installed";
    for (const id of installedPkgs) {
      const opt = new Option(id, id);
      opt.dataset.kind = "installed";
      group.appendChild(opt);
    }
    select.appendChild(group);
  }
  select.disabled = !hasAny || blocked;
  // Reassigning .onchange (rather than addEventListener) is safe to call
  // repeatedly — renderInstallSelect re-runs on the same row element every
  // Refresh, and this avoids piling up duplicate listeners.
  select.onchange = () => syncActionButtons(row);
  syncActionButtons(row);
}

// Toggles which action button is visible/enabled for the row's currently
// selected package: Install (green) for an "installable" pick, Uninstall
// (red) for an "installed" one. "skip verify" only applies to installs, and
// only where `installer verify` is a concept at all — Spark (Gaia Embedded)
// has no CPUSE agent, so upgrade_revert_image.sh has no verify step to skip
// (see services/spark_patching.py's submit_install, which ignores it).
function syncActionButtons(row) {
  const select = row.querySelector(".install-select");
  const installBtn = row.querySelector(".btn-install");
  const uninstallBtn = row.querySelector(".btn-uninstall");
  const skipVerifyLabel = row.querySelector(".skip-verify-label");
  const selected = select.selectedOptions[0];
  const isUninstall = !!(selected && selected.dataset.kind === "installed");
  const isSpark = row.dataset.role === "spark_firewall";
  installBtn.classList.toggle("hidden", isUninstall);
  uninstallBtn.classList.toggle("hidden", !isUninstall);
  if (skipVerifyLabel) skipVerifyLabel.classList.toggle("hidden", isUninstall || isSpark);
  const hasSelection = !!select.value;
  installBtn.disabled = select.disabled || !hasSelection || isUninstall;
  uninstallBtn.disabled = select.disabled || !hasSelection || !isUninstall;
}

// A pinned SSH host key that no longer matches fails the connection BEFORE any
// credential is sent (see transport/ssh.py). That's a legitimate rebuild/upgrade
// about as often as it's an interception, so the recovery is an explicit,
// confirmed operator action rather than anything automatic.
// Mirrors LOW_SPACE_OVERRIDABLE in services/patching.py -- keep the two in
// step. Marks an import failure the operator is allowed to override, i.e. the
// host was short on space but still had at least 1.5x the package size free.
const LOW_SPACE_OVERRIDABLE_RE = /can be overridden if you choose to proceed anyway/;

const HOST_KEY_CHANGED_RE = /host key .* has changed|host key changed/i;

async function acceptHostKey(name) {
  const sure = await confirmDialog({
    title: `Accept a new SSH host key for "${name}"?`,
    message:
      "Only do this if you know the host was rebuilt, reimaged, or upgraded.\n\n" +
      "If it wasn't, a changed host key can mean the connection is being " +
      "intercepted. Accepting it will send this host's stored SSH and " +
      "expert-mode passwords to whatever is answering.",
    confirmLabel: "Accept new key",
    danger: true,
  });
  if (!sure) return false;
  try {
    await api(`/api/environments/${encodeURIComponent(currentEnv)}/hosts/${encodeURIComponent(name)}/accept-host-key`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirmed: true }),
    });
    toast(`Cleared the pinned host key for ${name} — the next connection will pin the new one.`);
    return true;
  } catch (e) {
    toast("Could not clear the host key: " + e.message, "error");
    return false;
  }
}

async function refreshState(name, row, stateRow) {
  const link = stateRow.querySelector(".srv-refresh-link");
  const hostKeyLink = stateRow.querySelector(".srv-accept-hostkey-link");
  const summary = stateRow.querySelector(".srv-summary");
  const extra = await operationCredentials(name, "query live state");
  if (extra === null) return; // credential prompt cancelled
  link.disabled = true;
  hostKeyLink.classList.add("hidden"); // re-evaluated fresh on every attempt
  summary.textContent = "querying…";
  stateRow.querySelector(".srv-checked").textContent = "";
  try {
    const state = await api(envUrl(`/servers/${encodeURIComponent(name)}/state`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(extra),
    });
    renderStateRow(stateRow, state);
    renderInstallSelect(row, state.installable ?? [], state.installed ?? [], name);
  } catch (e) {
    cacheEvictCreds(name); // a cached wrong/stale password re-prompts next time
    summary.textContent = "detect failed: " + e.message;
    if (HOST_KEY_CHANGED_RE.test(e.message)) {
      hostKeyLink.classList.remove("hidden");
    }
  } finally {
    link.disabled = false;
  }
}

document.getElementById("refresh-all-btn").addEventListener("click", async () => {
  const btn = document.getElementById("refresh-all-btn");
  btn.disabled = true;
  try {
    const stateRows = [...document.querySelectorAll("#servers-table tr.srv-state-row")];
    for (const stateRow of stateRows) {
      await refreshState(stateRow.dataset.server, stateRow.previousElementSibling, stateRow);
    }
  } finally {
    btn.disabled = false;
  }
});

async function installPackage(name, row) {
  const select = row.querySelector(".install-select");
  if (!select.value) { toast("Choose a package first."); return; }
  const packageId = select.value;
  const verifyFirst = !row.querySelector(".skip-verify").checked;
  // Installs can REBOOT the management server — always confirm explicitly.
  const flightChecks = await confirmInstall({
    env: currentEnv,
    row,
    title: `Install on ${name}?`,
    subject: packageId,
    message:
      (verifyFirst ? "" : "Skipping `installer verify`, installing directly.\n\n") +
      "This may reboot the management server when it completes. " +
      "Make sure this is inside a maintenance window and any HA peer is healthy.",
  });
  if (flightChecks === null) return;
  const extra = await operationCredentials(name, "install a package", currentEnv, true);
  if (extra === null) return;
  try {
    await api(envUrl(`/servers/${encodeURIComponent(name)}/install`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        package_id: packageId,
        confirmed: true,
        verify_first: verifyFirst,
        flight_checks: flightChecks,
        ...extra,
      }),
    });
    await loadJobs();
  } catch (e) {
    cacheEvictCreds(name);
    toast("Install failed to start: " + e.message, "error");
  }
}

/* ---------- 3a-uninstall. uninstall confirmation modal (servers + firewalls) --- */

// Uninstall is destructive (reverts the host to a prior version, may reboot
// it) so it gets its own modal requiring the operator to type the exact
// target host name, rather than installPackage's plain confirmation modal.
// Shared by both the Management tab's server rows and the Firewalls panel —
// `kind` ("server" | "firewall") picks the API path.
let uninstallModalCtx = null;

function openUninstallModal(kind, name, row) {
  const select = row.querySelector(".install-select");
  const packageId = select.value;
  if (!packageId) { toast("Choose a package first."); return; }
  uninstallModalCtx = { kind, name, packageId };
  document.getElementById("uninstall-modal-package").textContent = packageId;
  document.getElementById("uninstall-modal-host").textContent = name;
  document.getElementById("uninstall-modal-host-echo").textContent = name;
  const input = document.getElementById("uninstall-modal-confirm-name");
  input.value = "";
  document.getElementById("uninstall-modal-submit").disabled = true;
  document.getElementById("uninstall-modal").classList.remove("hidden");
  input.focus();
}

function closeUninstallModal() {
  document.getElementById("uninstall-modal").classList.add("hidden");
  uninstallModalCtx = null;
}

document.getElementById("uninstall-modal-confirm-name").addEventListener("input", (ev) => {
  document.getElementById("uninstall-modal-submit").disabled =
    !(uninstallModalCtx && ev.target.value === uninstallModalCtx.name);
});

document.getElementById("uninstall-modal-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!uninstallModalCtx) return;
  const { kind, name, packageId } = uninstallModalCtx;
  const submit = document.getElementById("uninstall-modal-submit");
  submit.disabled = true;
  const base = kind === "firewall" ? "firewalls" : "servers";
  const extra = await operationCredentials(name, "uninstall a package");
  if (extra === null) { submit.disabled = false; return; } // credential prompt cancelled
  try {
    await api(envUrl(`/${base}/${encodeURIComponent(name)}/uninstall`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package_id: packageId, confirmed: true, ...extra }),
    });
    await loadJobs();
    closeUninstallModal();
  } catch (e) {
    cacheEvictCreds(name);
    toast("Uninstall failed to start: " + e.message, "error");
    submit.disabled = false;
  }
});

document.getElementById("uninstall-modal-close").addEventListener("click", closeUninstallModal);
document.getElementById("uninstall-modal-cancel").addEventListener("click", closeUninstallModal);
onBackdropClick("uninstall-modal", () => closeUninstallModal()); // backdrop click cancels

/* ---------- 3a. bulk import (above the servers table) ---------- */

function selectedServerNames() {
  return [...document.querySelectorAll("#servers-table .srv-select:checked")]
    .map((cb) => cb.dataset.server);
}

// Keeps the header checkbox in sync with the per-row ones: checked when
// every row is checked, indeterminate when only some are. Rows with a job
// already in flight are disabled (see markRowIfJobActive) and excluded —
// "select all" only ever means "all available rows".
function updateSelectAllState() {
  const boxes = [...document.querySelectorAll("#servers-table .srv-select:not(:disabled)")];
  const selectAll = document.getElementById("srv-select-all");
  const checkedCount = boxes.filter((cb) => cb.checked).length;
  selectAll.checked = boxes.length > 0 && checkedCount === boxes.length;
  selectAll.indeterminate = checkedCount > 0 && checkedCount < boxes.length;
}

document.getElementById("srv-select-all").addEventListener("change", (ev) => {
  for (const cb of document.querySelectorAll("#servers-table .srv-select:not(:disabled)")) {
    cb.checked = ev.target.checked;
  }
  updateSelectAllState();
});

// Shared by every bulk-import button (management servers and firewalls alike):
// runs `perServer(name)` for each checked row in turn (not in parallel —
// mirrors "Refresh all"), refreshes the Jobs tab once done, and re-enables
// `btn` even if a target's import failed to start (so one bad target doesn't
// stop the rest). `getTargets` supplies the checked row names for whichever
// table `btn` belongs to.
async function bulkImport(btn, getTargets, perServer) {
  const targets = getTargets();
  if (!targets.length) {
    toast("Select at least one row below (checkbox in the first column) first.");
    return;
  }
  btn.disabled = true;
  // An import job's FIRST step is the disk-space check, which needs SSH plus an
  // expert-mode escalation and so takes a noticeable moment. Send the operator
  // to the Jobs tab so that wait is visible work on a real job rather than a
  // silent pause (operator-directed, 2026-08-26). The row is NOT auto-expanded
  // (operator-directed) — switching tabs is the useful part; opening the log is
  // the operator's call, and every open log is re-fetched on each poll.
  const submitted = [];
  try {
    for (const name of targets) {
      try {
        const job = await perServer(name);
        if (job && job.id) submitted.push(job.id);
      } catch (e) {
        cacheEvictCreds(name);
        toast(`Import to ${name} failed to start: ${e.message}`, "error");
      }
    }
    if (submitted.length) selectTab("jobs");
    await loadJobs();
  } finally {
    btn.disabled = false;
  }
}

// Human-readable byte count in KB/MB/GB (binary units), matching the backend's
// _fmt_bytes style. This used to be one of TWO fmtBytes() definitions — an
// earlier decimal-units one (kB/MB/GB) sat near the top of the file and was
// silently shadowed by this one, so callers already got these units whatever
// the other claimed. Collapsed to this single definition (operator-directed,
// 2026-08-26): KB/MB/GB everywhere.
function fmtBytes(n) {
  let size = n;
  for (const unit of ["B", "KB", "MB", "GB"]) {
    if (size < 1024) return unit === "B" ? `${size.toFixed(0)} B` : `${size.toFixed(1)} ${unit}`;
    size /= 1024;
  }
  return `${size.toFixed(1)} TB`;
}

// The disk-space check is part of the import job now (operator-directed,
// 2026-08-26), not a pre-submit probe: it needs SSH plus an expert-mode
// escalation, which is slow enough that doing it before the job existed left
// the operator on a spinner with nothing on the Jobs tab, and surfaced a
// shortfall as a browser alert rather than a job they could inspect. A
// shortfall now fails the import job itself, and an override-eligible one
// offers "Retry with override" on the job row -- see LOW_SPACE_OVERRIDABLE_RE.

document.getElementById("bulk-import-btn").addEventListener("click", () => {
  const btn = document.getElementById("bulk-import-btn");
  const pkg = document.getElementById("bulk-import-package").value;
  if (!pkg) { toast("Choose a package first."); return; }
  bulkImport(btn, selectedServerNames, async (name) => {
    const extra = await operationCredentials(name, "import a package", currentEnv, true);
    if (extra === null) { toast(`Skipped ${name}: credentials not provided.`); return; }
    const job = await api(envUrl(`/servers/${encodeURIComponent(name)}/import`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package: pkg, force_low_space: false, ...extra }),
    });
    lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if it finishes fast
    return job;
  });
});

document.getElementById("bulk-import-cloud-btn").addEventListener("click", () => {
  const btn = document.getElementById("bulk-import-cloud-btn");
  const packageId = document.getElementById("bulk-import-cloud-id").value.trim();
  if (!packageId) { toast("Enter a CPUSE package identifier first."); return; }
  bulkImport(btn, selectedServerNames, async (name) => {
    const extra = await operationCredentials(name, "import a package from Check Point's cloud");
    if (extra === null) { toast(`Skipped ${name}: credentials not provided.`); return; }
    const job = await api(envUrl(`/servers/${encodeURIComponent(name)}/import-cloud`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package_id: packageId, ...extra }),
    });
    lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if it finishes fast
    return job;
  });
});

/* ---------- 3b. firewalls (CPUSE tab; single combined CRUD+action table) ---------- */

// Firewalls patched directly via CPUSE, one host at a time — distinct from the
// CDT bulk firewall-fleet push below. Reuses renderStateRow/renderInstallSelect
// (already generic over row/data shape) and the shared bulkImport() helper.

// Mirrors packages.py's package_kind() — same three-line extension check,
// kept in sync by hand (packages.py can't import this, and this can't
// import Python). Drives the
// Firewalls-panel package/firewall mutual filtering below — the Management
// Servers panel's equivalent selectors are untouched.
function packageKind(filename) {
  const lower = filename.toLowerCase();
  if (lower.endsWith(".img")) return "spark_image";
  if (/^deploymentagent_\d+(_\d+)?\.tgz$/.test(lower)) return "deployment_agent";
  if (lower.endsWith(".tar") || lower.endsWith(".tgz") || lower.endsWith(".tar.gz")) return "archive";
  return "unknown";
}

function firewallRowKind(role) {
  return role === "spark_firewall" ? "spark_image" : "archive";
}

// Disables (never removes) any firewall row whose kind doesn't match `kind`
// (null = no lock, nothing disabled by kind) and unchecks it if it was
// checked — a row already job-active (markRowIfJobActive hid its checkbox)
// is left alone, that disable reason is independent of this one. Shared by
// both filtering directions below so there's one source of truth for what
// "locked" means on a row.
function setFirewallRowLock(kind) {
  for (const cb of document.querySelectorAll("#firewalls-table .fw-select")) {
    if (cb.classList.contains("hidden")) continue; // job-active — not ours to touch
    const row = cb.closest("tr");
    const mismatched = kind !== null && firewallRowKind(row.dataset.role) !== kind;
    cb.disabled = mismatched;
    if (mismatched && cb.checked) cb.checked = false;
  }
  updateFirewallSelectAllState();
}

function checkedFirewallRowKind() {
  const cb = document.querySelector("#firewalls-table .fw-select:checked");
  return cb ? firewallRowKind(cb.closest("tr").dataset.role) : null;
}

// Row-driven direction: called on loadFirewalls() rebuild and on every row
// checkbox change. Derives the locked kind from whichever rows are already
// checked, then filters the bulk-import package <select> to match (clearing
// the current pick if it no longer qualifies) and locks the remaining rows.
function applyFirewallPackageFilter() {
  const kind = checkedFirewallRowKind();
  const select = document.getElementById("fw-bulk-import-package");
  let selectionStillMatches = !select.value;
  for (const opt of select.options) {
    if (!opt.value) continue; // the "— package —" placeholder
    const mismatched = kind !== null && packageKind(opt.value) !== kind;
    opt.disabled = mismatched;
    if (opt.value === select.value) selectionStillMatches = !mismatched;
  }
  if (!selectionStillMatches) {
    select.value = "";
    toast("Cleared the package selection — it no longer matches the firewalls you've selected.");
  }
  setFirewallRowLock(kind);
}

// Package-driven direction: called on #fw-bulk-import-package's own change.
function applyFirewallRowLockFromPackage() {
  const value = document.getElementById("fw-bulk-import-package").value;
  setFirewallRowLock(value ? packageKind(value) : null);
}

// -- firewalls-table filter (name / address / role / credential set / status) ----
//
// A single free-text box, space-separated tokens ANDed together (typing a
// second word narrows further) — each token OR-matched against name/address/
// role/credential-set/detected-state-line as a case-insensitive substring,
// EXCEPT a token shaped like a full IPv4 address or a CIDR block, which is
// matched only against the address column using real IP semantics (exact
// equality, or subnet containment for a CIDR) instead of substring — a plain
// substring match on an IP would be actively misleading (e.g. "10" would hit
// any address with a "10" in any octet). A partially-typed address (not a
// complete valid IPv4) simply isn't IP-shaped, so it falls through to the
// substring path like everything else — search-as-you-type on an address
// prefix still works. The detected-state line (.srv-summary, renderStateRow)
// covers version, JHF, CPUSE Agent build, cluster membership, and tags all
// at once — read from the rendered DOM rather than the raw state object
// since that's the one place all of it is already resolved into plain text
// (e.g. the agent build's parenthetical status text already stripped).

function _parseIpv4(text) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!m) return null;
  const octets = m.slice(1, 5).map(Number);
  if (octets.some((o) => o > 255)) return null;
  return octets.reduce((acc, o) => acc * 256 + o, 0);
}

// Returns true/false when `token` is IP-shaped (address should be judged by
// this verdict alone), or null when it isn't (caller falls back to substring
// matching across every field, address included).
function _matchFirewallIpToken(address, token) {
  const slash = token.indexOf("/");
  if (slash !== -1) {
    const prefixText = token.slice(slash + 1);
    const prefix = Number(prefixText);
    if (!/^\d{1,2}$/.test(prefixText) || prefix < 0 || prefix > 32) return null;
    const network = _parseIpv4(token.slice(0, slash));
    if (network === null) return null;
    const addr = _parseIpv4(address);
    if (addr === null) return false; // a CIDR token against a non-IP address never matches
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return ((addr & mask) >>> 0) === ((network & mask) >>> 0);
  }
  const asIp = _parseIpv4(token);
  if (asIp === null) return null;
  return _parseIpv4(address) === asIp;
}

function _firewallRowMatchesToken(fields, token) {
  const ipVerdict = _matchFirewallIpToken(fields.address, token);
  if (ipVerdict !== null) return ipVerdict;
  const needle = token.toLowerCase();
  return (
    fields.name.toLowerCase().includes(needle) ||
    fields.address.toLowerCase().includes(needle) ||
    fields.role.toLowerCase().includes(needle) ||
    fields.creds.toLowerCase().includes(needle) ||
    fields.status.toLowerCase().includes(needle)
  );
}

// Applied client-side over the already-rendered rows (no API round trip) —
// re-run after every loadFirewalls() rebuild so the filter survives a
// refresh/add/edit, and on every keystroke in #fw-filter.
function applyFirewallTableFilter() {
  const filterInput = document.getElementById("fw-filter");
  const tokens = filterInput.value.trim().split(/\s+/).filter(Boolean);
  document.getElementById("fw-filter-clear").classList.toggle("hidden", !filterInput.value);
  const tbody = document.querySelector("#firewalls-table tbody");
  let anyRow = false;
  let anyVisible = false;
  for (const row of tbody.querySelectorAll("tr.srv-row")) {
    anyRow = true;
    const stateRow = row.nextElementSibling;
    const fields = {
      name: row.querySelector(".fw-name-link")?.textContent || "",
      address: row.querySelector(".fw-address")?.textContent || "",
      role: row.querySelector(".fw-role")?.textContent || "",
      creds: row.querySelector(".fw-creds")?.textContent || "",
      // The whole detected-state line: version, JHF, CPUSE Agent build,
      // cluster membership, and tags (.fw-tags-line is itself a child of
      // .srv-summary, so this already covers what the old tags-only field
      // did too) — lets version/build numbers be filtered on, not just
      // inventory fields.
      status: stateRow?.querySelector(".srv-summary")?.textContent || "",
    };
    const matches = tokens.every((t) => _firewallRowMatchesToken(fields, t));
    row.classList.toggle("hidden", !matches);
    if (stateRow?.classList.contains("srv-state-row")) {
      stateRow.classList.toggle("hidden", !matches);
    }
    if (matches) anyVisible = true;
  }
  document.getElementById("fw-filter-empty")?.remove();
  if (anyRow && tokens.length && !anyVisible) {
    const tr = document.createElement("tr");
    tr.id = "fw-filter-empty";
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "muted";
    td.textContent = "No firewalls match this filter.";
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

document.getElementById("fw-filter").addEventListener("input", applyFirewallTableFilter);
document.getElementById("fw-filter-clear").addEventListener("click", () => {
  const input = document.getElementById("fw-filter");
  input.value = "";
  applyFirewallTableFilter();
  input.focus();
});

// Bumped on every call, checked after the awaits below — any two callers
// racing loadFirewalls() (e.g. the firewall-remove handler's own reload
// landing mid-flight with a pollJobs()-triggered loadServers()->loadFirewalls()
// tail call, or with each other) used to each clear the tbody and then each
// append their own full row set, doubling every row (operator-reported,
// 2026-07-23 and again 2026-08-18 — see loadServers()'s matching guard and
// pollJobs()'s reloadProv comment, which only fixed one specific instance of
// this). A stale call now bails out before touching the DOM instead.
let _firewallsLoadToken = 0;

// name → revision of each firewall in the table, refreshed by loadFirewalls().
let firewallRevisions = new Map();

async function loadFirewalls() {
  const token = ++_firewallsLoadToken;
  const tbody = document.querySelector("#firewalls-table tbody");

  if (!currentEnv) {
    tbody.replaceChildren();
    emptyRow(tbody, 6, "No environments. Use the Environment picker → New Environment…");
    return;
  }

  const [firewalls, editable, packages] = await Promise.all([
    api(envUrl("/firewalls")),
    api(`/api/environments/${encodeURIComponent(currentEnv)}/firewalls`),
    api("/api/packages"),
  ]);
  await refreshActiveJobTargets();
  if (token !== _firewallsLoadToken) return; // a newer call started — let it render instead

  const savedSelections = captureRowSelections(tbody, ".fw-name-link");
  tbody.replaceChildren();
  const stateByName = new Map(firewalls.map((f) => [f.name, f]));
  firewallRevisions = new Map(editable.map((f) => [f.name, f.revision]));
  populateFirewallTagsDatalist(editable);

  populatePackageSelect(document.getElementById("fw-bulk-import-package"), packages, { skipAgents: true });
  setAgentPackages(packages);

  for (const fw of sortByRole(editable)) {
    const state = stateByName.get(fw.name);
    const row = el("tpl-firewall-row");
    const selectCb = row.querySelector(".fw-select");
    selectCb.dataset.firewall = fw.name; // read by the bulk-import buttons
    selectCb.addEventListener("change", applyFirewallPackageFilter);
    markRowIfJobActive(selectCb, fw.name);
    row.querySelector(".fw-name-link").textContent = fw.name;
    row.querySelector(".fw-address").textContent = fw.address;
    row.querySelector(".fw-role").textContent = roleLabel(fw.role);
    row.querySelector(".fw-creds").textContent =
      (state && state.credential_set) || "none — not assigned";
    // Read by refreshFirewallState (bootstrap link choice) and by
    // syncActionButtons (skip-verify hiding) — set before renderInstallSelect
    // below, which triggers the latter.
    row.dataset.role = fw.role;
    markFlightChecks(row, state);
    // Read by installFirewallPackage's Spark major-version mismatch check —
    // kept in sync on every refresh too (see refreshFirewallState below).
    row.dataset.version = state?.version || "";
    renderInstallSelect(row, state?.installable ?? [], state?.installed ?? [], fw.name);
    row.querySelector(".skip-verify").checked = !!envSkipVerifyDefault[currentEnv];
    restoreRowSelection(row, fw.name, savedSelections);

    const stateRow = el("tpl-firewall-state-row");
    stateRow.dataset.firewall = fw.name; // looked up by the "Refresh all" button
    // Unlike the Management Servers table (which still nulls out `state`
    // pre-refresh), `state` is passed through as-is here even before the
    // first refresh — renderStateRow shows "Not yet checked." itself in
    // that case, but tags (plain operator metadata, no CPUSE dependency)
    // still need to render regardless of checked_at.
    const hasClusterLine = renderStateRow(stateRow, state, fw.role === "spark_firewall");
    row.classList.toggle("fw-cluster-member", hasClusterLine);
    stateRow
      .querySelector(".srv-refresh-link")
      .addEventListener("click", () => refreshFirewallState(fw.name, row, stateRow));
    stateRow
      .querySelector(".srv-agent-upgrade-link")
      .addEventListener("click", () => upgradeAgent("firewalls", fw.name, stateRow));
    stateRow
      .querySelector(".srv-ping-blocked-link")
      .addEventListener("click", () => openPingBlockedModal(fw.name, fw.address));
    stateRow
      .querySelector(".srv-bootstrap-creds-link")
      .addEventListener("click", () => openBootstrapCredsConfirm(fw.name, {
        setStatus: (text) => { stateRow.querySelector(".srv-summary").textContent = text; },
        verify: () => refreshFirewallState(fw.name, stateRow.previousElementSibling, stateRow),
      }));
    stateRow
      .querySelector(".srv-spark-bootstrap-link")
      .addEventListener("click", () => openSparkBootstrapModal(fw.name));
    stateRow
      .querySelector(".srv-accept-hostkey-link")
      .addEventListener("click", async () => {
        if (await acceptHostKey(fw.name)) {
          await refreshFirewallState(fw.name, row, stateRow);
        }
      });
    const sparkTestCredsLink = stateRow.querySelector(".srv-spark-test-creds-link");
    // Shown proactively for every Spark row (not just reactively after an
    // auth failure like the bootstrap link above) — it's useful any time.
    sparkTestCredsLink.classList.toggle("hidden", fw.role !== "spark_firewall");
    sparkTestCredsLink.addEventListener("click", () => testSparkCredentials(fw.name));
    row.querySelector(".btn-install").addEventListener("click", () => installFirewallPackage(fw.name, row));
    row.querySelector(".btn-uninstall").addEventListener("click", () => openUninstallModal("firewall", fw.name, row));
    // The name itself is the row's only Edit trigger now — Remove lives inside
    // the modal it opens, rather than its own row button.
    row.querySelector(".fw-name-link").addEventListener("click", () => {
      openEditFirewallModal(
        fw,
        state && state.credential_set,
        state && state.cluster_name,
        state && state.mds_domain,
      );
    });
    tbody.appendChild(row);
    tbody.appendChild(stateRow);
  }

  if (!editable.length) {
    emptyRow(tbody, 6, "No firewalls yet — add one manually or discover from a primary.");
  }
  // Rows were just rebuilt — reset select-all state and the package/row kind
  // lock together (restored selections may already imply a lock).
  applyFirewallPackageFilter();
  applyFirewallTableFilter(); // rows were just rebuilt — re-apply any typed filter
  // Both tables are complete now (loadServers loads this one last), so every
  // row can see the environment's newest agent build.
  rerenderAgentLinks();
}

async function refreshFirewallState(name, row, stateRow) {
  const link = stateRow.querySelector(".srv-refresh-link");
  const bootstrapLink = stateRow.querySelector(".srv-bootstrap-creds-link");
  const sparkBootstrapLink = stateRow.querySelector(".srv-spark-bootstrap-link");
  const hostKeyLink = stateRow.querySelector(".srv-accept-hostkey-link");
  const isSpark = row.dataset.role === "spark_firewall";
  const summary = stateRow.querySelector(".srv-summary");
  const extra = await operationCredentials(name, "query live state");
  if (extra === null) return; // credential prompt cancelled
  link.disabled = true;
  bootstrapLink.classList.add("hidden"); // re-evaluated fresh on every attempt
  sparkBootstrapLink.classList.add("hidden");
  hostKeyLink.classList.add("hidden");
  summary.textContent = "querying…";
  stateRow.querySelector(".srv-checked").textContent = "";
  try {
    const state = await api(envUrl(`/firewalls/${encodeURIComponent(name)}/state`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(extra),
    });
    const hasClusterLine = renderStateRow(stateRow, state, isSpark);
    row.classList.toggle("fw-cluster-member", hasClusterLine);
    row.dataset.version = state.version || "";
    renderInstallSelect(row, state.installable ?? [], state.installed ?? [], name);
  } catch (e) {
    cacheEvictCreds(name); // a cached wrong/stale password re-prompts next time
    summary.textContent = "detect failed: " + e.message;
    // Loose match (not a literal "Authentication Failed" string) — paramiko's
    // exact wording isn't a stable contract to pin an exact match to. Spark
    // gets the display-only "Show Bootstrap Commands" link instead of the
    // full-Gaia auto-push one — its clish speaks `add administrator`, not
    // `add user`/`set user password-hash`, and there's no automated push for
    // it (see services/firewall_bootstrap.py's module docstring).
    // Checked first: a changed host key fails before authentication is even
    // attempted, so the fix is the host key, not the credentials — offering
    // "Bootstrap Credentials" here would send the operator down the wrong path
    // (and paramiko's message mentions "key", which /auth/ can also catch).
    if (HOST_KEY_CHANGED_RE.test(e.message)) {
      hostKeyLink.classList.remove("hidden");
    } else if (/auth/i.test(e.message)) {
      (isSpark ? sparkBootstrapLink : bootstrapLink).classList.remove("hidden");
    }
  } finally {
    link.disabled = false;
  }
}

// Spark rows' "Test Credentials" link — SSH login + expert-mode escalation,
// nothing more (see services/spark_patching.py). Submit-and-toast, like
// every other job-submitting action in this app; progress/result show up on
// the Jobs tab rather than an inline poll here.
async function testSparkCredentials(name) {
  const extra = await operationCredentials(
    name, "test SSH login and the expert-mode password", currentEnv, true
  );
  if (extra === null) return; // credential prompt cancelled
  try {
    const job = await api(envUrl(`/firewalls/${encodeURIComponent(name)}/spark-test-credentials`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(extra),
    });
    lastJobStatus.set(job.id, job.status);
    toast(`Credential test started for ${name} — see the Jobs tab for the result.`);
  } catch (e) {
    toast("Could not start the credential test: " + e.message, "error");
  }
}

let fwBootstrapCredsCtx = null;

// `handlers` decouples this from the Firewalls table's own row DOM so the
// Discover Firewalls modal can drive the same confirm-gated push against its
// own status cell: { setStatus(text), verify() } — verify re-runs whatever
// credential check surfaced the failure, to confirm the fix landed.
async function openBootstrapCredsConfirm(name, handlers) {
  try {
    const preview = await api(
      envUrl(`/firewalls/${encodeURIComponent(name)}/bootstrap-credentials/preview`),
    );
    fwBootstrapCredsCtx = { name, handlers };
    document.getElementById("fw-bootstrap-creds-confirm-target").textContent = name;
    document.getElementById("fw-bootstrap-creds-confirm-output").textContent =
      preview.commands.join("\n");
    document.getElementById("fw-bootstrap-creds-confirm-modal").classList.remove("hidden");
  } catch (e) {
    toast("Could not render command preview: " + e.message, "error");
  }
}

function closeBootstrapCredsConfirmModal() {
  document.getElementById("fw-bootstrap-creds-confirm-modal").classList.add("hidden");
  fwBootstrapCredsCtx = null;
}
document.getElementById("fw-bootstrap-creds-confirm-close").addEventListener(
  "click", closeBootstrapCredsConfirmModal,
);
document.getElementById("fw-bootstrap-creds-confirm-cancel").addEventListener(
  "click", closeBootstrapCredsConfirmModal,
);
onBackdropClick("fw-bootstrap-creds-confirm-modal", () => closeBootstrapCredsConfirmModal());

// The push itself, split out of the confirm modal's Run handler so the
// Bootstrap-all batch can drive it too having confirmed once for the whole set.
// Callers are responsible for having obtained the operator's confirmation
// first — the server re-checks it per firewall regardless (app.py).
async function pushBootstrapCredentials(name, handlers) {
  handlers.setStatus("bootstrapping credentials…");
  try {
    const job = await api(envUrl(`/firewalls/${encodeURIComponent(name)}/bootstrap-credentials`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // A confirm modal was the operator's yes; the server re-checks it.
      body: JSON.stringify({ confirmed: true }),
    });
    lastJobStatus.set(job.id, job.status);
    await loadJobs();
    const finished = await waitForJobDone(job.id, { timeoutMs: 30000 });
    if (!finished) {
      handlers.setStatus("Still running — check the Jobs tab for progress.");
      return;
    }
    await loadJobs();
    if (finished.status !== "succeeded") {
      handlers.setStatus(
        `Bootstrap failed: ${finished.error || "see the Jobs tab for details"}`,
      );
      return;
    }
    // Confirm the fix worked by re-running whatever check surfaced the failure.
    await handlers.verify();
  } catch (e) {
    handlers.setStatus("Bootstrap failed to start: " + e.message);
  }
}

document.getElementById("fw-bootstrap-creds-confirm-run").addEventListener("click", async () => {
  if (!fwBootstrapCredsCtx) return;
  const { name, handlers } = fwBootstrapCredsCtx;
  closeBootstrapCredsConfirmModal();
  await pushBootstrapCredentials(name, handlers);
});

// Spark (Gaia Embedded) equivalent of openBootstrapCredsConfirm above —
// display-only, no Run button: the operator pastes the command into the
// device's own clish shell themselves (services/firewall_bootstrap.py's
// preview_spark_admin_commands has no matching submit_*).
//
// Resolves once the operator closes the modal, so a caller stepping through
// several firewalls in sequence (the Discover Firewalls import loop) can
// `await` it and avoid clobbering one row's commands with the next before
// the operator has copied them; the single-shot caller below (Firewalls
// panel's own "Show Bootstrap Commands" link) just doesn't await it.
let _fwSparkBootstrapResolve = null;

async function openSparkBootstrapModal(name) {
  try {
    const preview = await api(
      envUrl(`/firewalls/${encodeURIComponent(name)}/spark-bootstrap-admin/preview`),
    );
    document.getElementById("fw-spark-bootstrap-target").textContent = name;
    document.getElementById("fw-spark-bootstrap-output").textContent = preview.commands.join("\n");
    document.getElementById("fw-spark-bootstrap-modal").classList.remove("hidden");
  } catch (e) {
    toast("Could not render command preview: " + e.message, "error");
    return;
  }
  await new Promise((resolve) => { _fwSparkBootstrapResolve = resolve; });
}

function closeSparkBootstrapModal() {
  document.getElementById("fw-spark-bootstrap-modal").classList.add("hidden");
  const resolve = _fwSparkBootstrapResolve;
  _fwSparkBootstrapResolve = null;
  if (resolve) resolve();
}
document.getElementById("fw-spark-bootstrap-close").addEventListener("click", closeSparkBootstrapModal);
document.getElementById("fw-spark-bootstrap-ok").addEventListener("click", closeSparkBootstrapModal);
onBackdropClick("fw-spark-bootstrap-modal", () => closeSparkBootstrapModal());

// ---- Spark firewall credential scenario modal ------------------------------
// Shared by the Add Firewall modal (role changed to Spark Firewall) and the
// Discover Firewalls import loop — both need the same "which scenario, which
// credential set" prompt (#fw-spark-cred-modal in index.html). Resolves to
// {credentialSetName, scenario} ("direct" | "bootstrap"), or null on
// Cancel/backdrop click.
let _fwSparkCredResolve = null;

function toggleSparkCredNewFields() {
  const isNew = document.getElementById("fw-spark-cred-select").value === "";
  document.getElementById("fw-spark-cred-new-fields").classList.toggle("hidden", !isNew);
}
document.getElementById("fw-spark-cred-select").addEventListener("change", toggleSparkCredNewFields);

async function resolveSparkFirewallCredentials(targetLabel) {
  document.getElementById("fw-spark-cred-target").textContent = targetLabel;
  document.getElementById("fw-spark-cred-form").reset();
  const select = document.getElementById("fw-spark-cred-select");
  select.querySelectorAll("option:not(:first-child)").forEach((o) => o.remove());
  for (const set of await fetchCredentialSets()) select.appendChild(new Option(set.name, set.name));
  select.value = "";
  toggleSparkCredNewFields();
  document.getElementById("fw-spark-cred-modal").classList.remove("hidden");
  return new Promise((resolve) => { _fwSparkCredResolve = resolve; });
}

function closeSparkCredModal(result) {
  document.getElementById("fw-spark-cred-modal").classList.add("hidden");
  const resolve = _fwSparkCredResolve;
  _fwSparkCredResolve = null;
  if (resolve) resolve(result);
}

// Save a new credential set from the Spark scenario modal — same name-collision
// handling as saveBootstrapCredential (prompt overwrite/new/skip). Every
// credential set requires an expert password now (enforced server-side in
// CredentialStore.put_set), so nothing Spark-specific needs to be flagged
// here anymore; the set never becomes the environment default (that's
// reserved for management-server bootstrap creds, see
// saveBootstrapCredential). Unlike saveBootstrapCredential, this checks the
// returned job actually succeeded before reporting success.
async function saveSparkCredential({ name, ssh_username, ssh_password, expert_password, api_key }) {
  await loadCredentialSets(); // refresh before checking for a username collision
  const existing = credentialSets.find((s) => s.ssh_username === ssh_username);
  let setName = name;
  if (existing) {
    const choice = await promptOverwriteChoice(ssh_username, existing.name);
    if (choice === "skip") return { ok: false, reason: "you chose not to save them" };
    setName = choice === "overwrite" ? existing.name : uniqueCredentialName(name);
  }
  try {
    const job = await api(envUrl("/credentials"), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: setName,
        ssh_username,
        ssh_password,
        expert_password,
        api_key: api_key || null,
        revision: credentialSets.find((s) => s.name === setName)?.revision ?? null,
      }),
    });
    lastJobStatus.set(job.id, job.status);
    await Promise.all([loadJobs(), loadCredentialSets()]);
    if (job.status !== "succeeded") return { ok: false, reason: job.error || "unknown error" };
    return { ok: true, name: setName };
  } catch (e) {
    return { ok: false, reason: e.message };
  }
}

document.getElementById("fw-spark-cred-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const scenario = document.querySelector('input[name="fw-spark-cred-scenario"]:checked').value;
  const select = document.getElementById("fw-spark-cred-select");
  if (select.value) {
    closeSparkCredModal({ credentialSetName: select.value, scenario });
    return;
  }
  const name = document.getElementById("fw-spark-cred-name").value.trim();
  const ssh_username = document.getElementById("fw-spark-cred-user").value.trim();
  const ssh_password = document.getElementById("fw-spark-cred-password").value;
  const expert_password = document.getElementById("fw-spark-cred-expert").value;
  const api_key = document.getElementById("fw-spark-cred-api").value;
  if (!name || !ssh_username || !ssh_password) {
    toast("Enter a name, SSH username, and SSH password — or pick an existing credential set.");
    return;
  }
  if (!expert_password) {
    toast("An expert password is required for a Spark firewall credential set.");
    return;
  }
  const result = await saveSparkCredential({ name, ssh_username, ssh_password, expert_password, api_key });
  if (!result.ok) { toast("Save failed: " + result.reason, "error"); return; }
  closeSparkCredModal({ credentialSetName: result.name, scenario });
});
document.getElementById("fw-spark-cred-cancel").addEventListener("click", () => closeSparkCredModal(null));
document.getElementById("fw-spark-cred-close").addEventListener("click", () => closeSparkCredModal(null));
onBackdropClick("fw-spark-cred-modal", () => closeSparkCredModal(null)); // backdrop click cancels

document.getElementById("fw-refresh-all-btn").addEventListener("click", async () => {
  const btn = document.getElementById("fw-refresh-all-btn");
  btn.disabled = true;
  try {
    const stateRows = [...document.querySelectorAll("#firewalls-table tr.srv-state-row")];
    for (const stateRow of stateRows) {
      await refreshFirewallState(stateRow.dataset.firewall, stateRow.previousElementSibling, stateRow);
    }
  } finally {
    btn.disabled = false;
  }
});

// R80.10.00 and R80.10.10 are minor/take variants of the same R80.10 major
// version — the major version is just the first two dot-separated numeric
// groups. Tolerant of both the device-reported dotted form ("R81.10.17",
// from a Spark row's cached data.version) and the package filename's
// underscore form ("fw1_vx_dep_R81_10_17_996004936.img") since it's matched
// against both. Returns null if nothing version-shaped is found (an
// unrefreshed row, or a filename that doesn't follow the usual pattern) —
// callers skip the mismatch check rather than guess.
function sparkMajorVersion(text) {
  const m = /R?(\d+)[._](\d+)/i.exec(text || "");
  return m ? `${m[1]}.${m[2]}` : null;
}

// Resolves true (proceed) or false (cancel/close/backdrop) — same
// Promise-per-button pattern as promptOverwriteChoice above.
let _sparkMajorVersionResolve = null;
function promptSparkMajorVersionConfirm(name, installedVersion, packageId, installedMajor, targetMajor) {
  document.getElementById("spark-major-version-hint").textContent =
    `${name} is currently running ${installedVersion} (major version R${installedMajor}), but ` +
    `${packageId} is a different major version (R${targetMajor}). This is a bigger change than a ` +
    "routine minor/take update — confirm this is intentional before continuing.";
  document.getElementById("spark-major-version-modal").classList.remove("hidden");
  return new Promise((resolve) => { _sparkMajorVersionResolve = resolve; });
}
function closeSparkMajorVersionModal(result) {
  document.getElementById("spark-major-version-modal").classList.add("hidden");
  const resolve = _sparkMajorVersionResolve;
  _sparkMajorVersionResolve = null;
  if (resolve) resolve(result);
}
document.getElementById("spark-major-version-close").addEventListener("click", () => closeSparkMajorVersionModal(false));
document.getElementById("spark-major-version-cancel").addEventListener("click", () => closeSparkMajorVersionModal(false));
document.getElementById("spark-major-version-confirm").addEventListener("click", () => closeSparkMajorVersionModal(true));
onBackdropClick("spark-major-version-modal", () => closeSparkMajorVersionModal(false)); // backdrop click cancels

async function installFirewallPackage(name, row) {
  const select = row.querySelector(".install-select");
  if (!select.value) { toast("Choose a package first."); return; }
  const packageId = select.value;
  const verifyFirst = !row.querySelector(".skip-verify").checked;
  // Spark ignores verify_first server-side (no `installer verify` step on
  // Gaia Embedded — see services/spark_patching.py's submit_install) and its
  // skip-verify checkbox is hidden (syncActionButtons), but the underlying
  // input still carries the environment's default checked state — don't
  // surface a CPUSE-only line about it here either.
  const isSpark = row.dataset.role === "spark_firewall";
  if (isSpark) {
    const installedMajor = sparkMajorVersion(row.dataset.version);
    const targetMajor = sparkMajorVersion(packageId);
    if (installedMajor && targetMajor && installedMajor !== targetMajor) {
      const proceed = await promptSparkMajorVersionConfirm(
        name, row.dataset.version, packageId, installedMajor, targetMajor
      );
      if (!proceed) return;
    }
  }
  // Installs can REBOOT the firewall — always confirm explicitly.
  const flightChecks = await confirmInstall({
    env: currentEnv,
    row,
    title: `Install on ${name}?`,
    subject: packageId,
    message:
      (!isSpark && !verifyFirst ? "Skipping `installer verify`, installing directly.\n\n" : "") +
      "This may reboot the firewall when it completes. " +
      "Make sure this is inside a maintenance window and any HA peer is healthy.",
  });
  if (flightChecks === null) return;
  const extra = await operationCredentials(name, "install a package", currentEnv, true);
  if (extra === null) return;
  try {
    await api(envUrl(`/firewalls/${encodeURIComponent(name)}/install`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        package_id: packageId,
        confirmed: true,
        verify_first: verifyFirst,
        flight_checks: flightChecks,
        ...extra,
      }),
    });
    await loadJobs();
  } catch (e) {
    cacheEvictCreds(name);
    toast("Install failed to start: " + e.message, "error");
  }
}

function selectedFirewallNames() {
  return [...document.querySelectorAll("#firewalls-table .fw-select:checked")]
    .map((cb) => cb.dataset.firewall);
}

// Rows with a job already in flight are disabled (see markRowIfJobActive)
// and excluded — "select all" only ever means "all available rows".
function updateFirewallSelectAllState() {
  const boxes = [...document.querySelectorAll("#firewalls-table .fw-select:not(:disabled)")];
  const selectAll = document.getElementById("fw-select-all");
  const checkedCount = boxes.filter((cb) => cb.checked).length;
  selectAll.checked = boxes.length > 0 && checkedCount === boxes.length;
  selectAll.indeterminate = checkedCount > 0 && checkedCount < boxes.length;
  updateFirewallRemoveButton();
}

// "Remove selected" only exists while there is a selection to act on. Every
// selection change already funnels through updateFirewallSelectAllState above
// (per-row change -> applyFirewallPackageFilter -> setFirewallRowLock), so
// that is the single place this needs hooking into.
function updateFirewallRemoveButton() {
  const names = selectedFirewallNames();
  const btn = document.getElementById("fw-remove-selected-btn");
  btn.classList.toggle("hidden", names.length === 0);
  btn.textContent = `Remove selected (${names.length})`;
}

// Removes the firewalls from THIS tool's inventory only — it does not touch
// the devices themselves, uninstall anything, or alter their credentials.
// Same per-firewall DELETE (a tracked prov.delete job) the edit modal's own
// Remove button issues, just batched.
document.getElementById("fw-remove-selected-btn").addEventListener("click", async () => {
  const names = selectedFirewallNames();
  if (!names.length || !currentEnv) return;
  const revisions = firewallRevisions; // as they were on screen when this was clicked
  const listed = names.length <= 10
    ? names.join(", ")
    : `${names.slice(0, 10).join(", ")} and ${names.length - 10} more`;
  if (!await confirmDialog({
    title: `Remove ${names.length} firewall${names.length === 1 ? "" : "s"} from ${currentEnv}?`,
    message:
      `${listed}\n\n` +
      "This only removes them from this tool's inventory. The devices themselves " +
      "are not changed.",
    confirmLabel: "Remove",
    danger: true,
  })) return;
  const btn = document.getElementById("fw-remove-selected-btn");
  btn.disabled = true;
  const failed = [];
  for (const name of names) {
    try {
      const job = await api(
        atRevision(
          `/api/environments/${encodeURIComponent(currentEnv)}/firewalls/${encodeURIComponent(name)}`,
          revisions.get(name),
        ),
        { method: "DELETE" },
      );
      lastJobStatus.set(job.id, job.status); // so pollJobs() catches it from any tab
      if (job.status !== "succeeded") failed.push(`${name}: ${job.error || "unknown error"}`);
    } catch (e) { failed.push(`${name}: ${e.message}`); }
  }
  btn.disabled = false;
  if (failed.length) toast(`Removed ${names.length - failed.length}. Failed: ${failed.join("; ")}`, "error");
  await Promise.all([loadJobs(), loadFirewalls()]);
});

document.getElementById("fw-select-all").addEventListener("change", (ev) => {
  for (const cb of document.querySelectorAll("#firewalls-table .fw-select:not(:disabled)")) {
    cb.checked = ev.target.checked;
  }
  // Rows of only one kind were enabled to begin with (see setFirewallRowLock)
  // unless nothing was locked yet, in which case this re-derives a lock from
  // whichever kind ends up first and corrects the rest.
  applyFirewallPackageFilter();
});

document.getElementById("fw-bulk-import-package").addEventListener("change", applyFirewallRowLockFromPackage);


document.getElementById("fw-bulk-import-btn").addEventListener("click", () => {
  const btn = document.getElementById("fw-bulk-import-btn");
  const pkg = document.getElementById("fw-bulk-import-package").value;
  if (!pkg) { toast("Choose a package first."); return; }
  if (packageKind(pkg) === "spark_image") {
    // Transfer only — SCPs the image to /storage and stops there. Running the
    // actual upgrade (which reboots the firewall) is a separate, confirmed
    // action from that row's Install button once the transfer lands it in
    // the picker (see renderInstallSelect / spark_patching.py's submit_install).
    bulkImport(btn, selectedFirewallNames, async (name) => {
      const extra = await operationCredentials(
        name, "transfer a Spark firmware image", currentEnv, true
      );
      if (extra === null) { toast(`Skipped ${name}: credentials not provided.`); return; }
      const job = await api(envUrl(`/firewalls/${encodeURIComponent(name)}/spark-import`), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ package: pkg, ...extra }),
      });
      lastJobStatus.set(job.id, job.status);
      return job;
    });
    return;
  }
  bulkImport(btn, selectedFirewallNames, async (name) => {
    const extra = await operationCredentials(name, "import a package", currentEnv, true);
    if (extra === null) { toast(`Skipped ${name}: credentials not provided.`); return; }
    const job = await api(envUrl(`/firewalls/${encodeURIComponent(name)}/import`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package: pkg, force_low_space: false, ...extra }),
    });
    lastJobStatus.set(job.id, job.status);
    return job;
  });
});

document.getElementById("fw-bulk-import-cloud-btn").addEventListener("click", () => {
  const btn = document.getElementById("fw-bulk-import-cloud-btn");
  const packageId = document.getElementById("fw-bulk-import-cloud-id").value.trim();
  if (!packageId) { toast("Enter a CPUSE package identifier first."); return; }
  bulkImport(btn, selectedFirewallNames, async (name) => {
    const extra = await operationCredentials(name, "import a package from Check Point's cloud");
    if (extra === null) { toast(`Skipped ${name}: credentials not provided.`); return; }
    const job = await api(envUrl(`/firewalls/${encodeURIComponent(name)}/import-cloud`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package_id: packageId, ...extra }),
    });
    lastJobStatus.set(job.id, job.status);
    return job;
  });
});

/* ---------- 3c. add/edit firewall (modal) ---------- */

async function populateFirewallCredSelect(assignedSetName) {
  const enabled = storageEnabled();
  document.getElementById("fm-user-label").classList.toggle("hidden", enabled);
  document.getElementById("fm-cred-label").classList.toggle("hidden", !enabled);
  if (!enabled) return;
  const select = document.getElementById("fm-cred-select");
  select.querySelectorAll("option:not(:first-child)").forEach((o) => o.remove());
  const sets = await fetchCredentialSets();
  for (const set of sets) {
    const opt = document.createElement("option");
    opt.value = set.name;
    opt.textContent = set.name;
    select.appendChild(opt);
  }
  select.value = assignedSetName || "";
}

// `credential_set` (string, null, or omitted/undefined) rides in the same
// prov.add/prov.edit job — see addServer above. Returns the JobRecord too.
async function addFirewall({ name, address, role, ssh_user, ssh_port, notes, credential_set, tags, revision }) {
  return await api(`/api/environments/${encodeURIComponent(currentEnv)}/firewalls`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, address, role, ssh_user, ssh_port, notes, credential_set, tags, revision }),
  });
}

// -- firewall tags: chip-list widget (Add/Edit modal) ------------------------------
//
// currentFirewallTags is the modal's working list while it's open — reset in
// openAddFirewallModal/openEditFirewallModal, mutated by the add/remove
// handlers below, and read once at submit time. Free text is always
// accepted (typing anything and pressing Enter/Add commits it); the
// datalist attached to #fm-tag-input just surfaces tags already used
// elsewhere in this environment as suggestions — native browser autocomplete,
// nothing enforced.
let currentFirewallTags = [];

function renderFirewallTagsChips() {
  const container = document.getElementById("fm-tags-list");
  container.replaceChildren();
  for (const tag of currentFirewallTags) {
    const chip = document.createElement("span");
    chip.className = "badge";
    chip.append(tag);
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "tag-chip-remove";
    remove.textContent = "×";
    remove.title = `Remove tag "${tag}"`;
    remove.addEventListener("click", () => {
      currentFirewallTags = currentFirewallTags.filter((t) => t !== tag);
      renderFirewallTagsChips();
    });
    chip.appendChild(remove);
    container.appendChild(chip);
  }
}

function addFirewallTagFromInput() {
  const input = document.getElementById("fm-tag-input");
  const value = input.value.trim();
  input.value = "";
  input.focus();
  if (!value) return;
  if (currentFirewallTags.some((t) => t.toLowerCase() === value.toLowerCase())) return;
  currentFirewallTags.push(value);
  renderFirewallTagsChips();
}

document.getElementById("fm-tag-add").addEventListener("click", addFirewallTagFromInput);
document.getElementById("fm-tag-input").addEventListener("keydown", (ev) => {
  if (ev.key !== "Enter") return;
  ev.preventDefault(); // don't submit the surrounding form
  addFirewallTagFromInput();
});

// Every distinct tag already used on any firewall in the current environment
// — refreshed on every loadFirewalls() so the datalist stays current after
// an add/edit/delete elsewhere.
function populateFirewallTagsDatalist(editableFirewalls) {
  const seen = new Set();
  for (const fw of editableFirewalls) for (const t of fw.tags || []) seen.add(t);
  const datalist = document.getElementById("fw-tags-datalist");
  datalist.replaceChildren();
  for (const t of [...seen].sort((a, b) => a.localeCompare(b))) datalist.appendChild(new Option(t));
}

// Set while the modal is in edit mode — read by the modal's own Remove button,
// which replaces the row-level Remove button (the row's only action now is
// the name link, which opens straight into this modal).
let editingFirewallName = null;
// The same firewall as it was read. Its revision moves on when the modal's own
// cluster and domain buttons change it.
let editingFirewall = null;

// Set when the operator picks "bootstrap a dedicated account" in the Spark
// credential-scenario modal (see fm-role change listener below) — the
// firewall submit handler opens the Spark bootstrap-commands modal right
// after a successful add. Reset on any role change away from Spark, and
// consumed (reset) once acted on.
let pendingSparkBootstrap = false;

// Only the add flow prompts automatically when Spark is picked — editing an
// existing firewall's role to Spark doesn't interrupt with this scenario
// modal; the operator can still assign/replace credentials via the normal
// #fm-cred-select dropdown in that case.
document.getElementById("fm-role").addEventListener("change", async (ev) => {
  if (ev.target.value !== "spark_firewall") { pendingSparkBootstrap = false; return; }
  if (editingFirewallName !== null || !storageEnabled()) return;
  const label = document.getElementById("fm-name").value.trim() || "this firewall";
  const result = await resolveSparkFirewallCredentials(label);
  if (result) {
    await populateFirewallCredSelect(result.credentialSetName);
    pendingSparkBootstrap = result.scenario === "bootstrap";
  } else {
    pendingSparkBootstrap = false; // cancelled — role stays Spark, credential unresolved ("assign later")
  }
});

async function openAddFirewallModal() {
  if (!currentEnv) { toast("Create an environment first (picker → New Environment…)."); return; }
  editingFirewallName = null;
  editingFirewall = null;
  pendingSparkBootstrap = false;
  document.getElementById("firewall-form").reset();
  document.getElementById("fm-name").disabled = false;
  document.getElementById("firewall-modal-title").textContent = "Add firewall";
  document.getElementById("firewall-modal-submit").textContent = "Add firewall";
  document.getElementById("firewall-modal-remove").classList.add("hidden");
  currentFirewallTags = [];
  renderFirewallTagsChips();
  // Nothing to check yet — the host doesn't exist in the store until this
  // form is submitted, and cluster-recheck/domain need an existing firewall.
  document.getElementById("fm-cluster-info").classList.add("hidden");
  document.getElementById("fm-domain-info").classList.add("hidden");
  await populateFirewallCredSelect();
  document.getElementById("firewall-modal").classList.remove("hidden");
  document.getElementById("fm-name").focus();
}
async function openEditFirewallModal(fw, assignedSetName, clusterName, mdsDomain) {
  editingFirewallName = fw.name;
  editingFirewall = { ...fw };
  pendingSparkBootstrap = false;
  document.getElementById("fm-name").value = fw.name;
  document.getElementById("fm-name").disabled = true;
  document.getElementById("fm-address").value = fw.address;
  document.getElementById("fm-role").value = fw.role;
  document.getElementById("fm-user").value = fw.ssh_user;
  document.getElementById("fm-port").value = fw.ssh_port;
  currentFirewallTags = [...(fw.tags || [])];
  renderFirewallTagsChips();
  document.getElementById("firewall-modal-title").textContent = `Edit ${fw.name}`;
  document.getElementById("firewall-modal-submit").textContent = "Save changes";
  document.getElementById("firewall-modal-remove").classList.remove("hidden");
  document.getElementById("fm-cluster-info").classList.remove("hidden");
  renderFirewallClusterInfo(clusterName);
  await populateFirewallCredSelect(assignedSetName);
  if (envIsMds[currentEnv]) {
    document.getElementById("fm-domain-info").classList.remove("hidden");
    await populateFirewallDomainSelect(mdsDomain);
  } else {
    document.getElementById("fm-domain-info").classList.add("hidden");
  }
  document.getElementById("firewall-modal").classList.remove("hidden");
  document.getElementById("fm-address").focus();
}

function renderFirewallClusterInfo(clusterName) {
  document.getElementById("fm-cluster-name").value = clusterName || "";
  document.getElementById("fm-cluster-status").textContent = "";
}

// MDS-only. Populates the Domain dropdown from the same /domains endpoint the
// discover-firewalls modal uses, so the operator picks from real Domain names
// rather than typing one by hand.
async function populateFirewallDomainSelect(currentDomain) {
  const select = document.getElementById("fm-domain-select");
  select.querySelectorAll("option:not(:first-child)").forEach((o) => o.remove());
  document.getElementById("fm-domain-status").textContent = "";
  try {
    const { domains, warnings } = await api(
      `/api/environments/${encodeURIComponent(currentEnv)}/domains`,
    );
    for (const d of domains) select.appendChild(new Option(d, d));
    for (const w of warnings || []) toast(w, "warn");
  } catch (e) {
    document.getElementById("fm-domain-status").textContent = "Could not load domains: " + e.message;
  }
  // The stored domain may not be in the current domains list (renamed/removed
  // on the MDS since it was set) — add it anyway so Save doesn't silently
  // change it just by opening the modal.
  if (currentDomain && !select.querySelector(`option[value="${CSS.escape(currentDomain)}"]`)) {
    select.appendChild(new Option(currentDomain, currentDomain));
  }
  select.value = currentDomain || "";
}

// Management API only, no SSH — Check Point doesn't expose the SmartConsole
// cluster object's own name over the CLI on the member itself, so no live
// command could ever answer this (see clusterxl.py). No credentials needed.
document.getElementById("fm-cluster-recheck").addEventListener("click", async () => {
  const name = editingFirewallName;
  if (!name) return;
  const editing = editingFirewall;
  const btn = document.getElementById("fm-cluster-recheck");
  btn.disabled = true;
  document.getElementById("fm-cluster-status").textContent = "checking…";
  try {
    const result = await api(
      atRevision(envUrl(`/firewalls/${encodeURIComponent(name)}/cluster-recheck`), editing.revision),
      { method: "POST" },
    );
    if (result.resolved) editing.revision = result.revision;
    document.getElementById("fm-cluster-name").value = result.cluster_name || "";
    document.getElementById("fm-cluster-status").textContent = result.resolved
      ? "resolved via Management API"
      : "Management API couldn't resolve this — enter it manually and click Save";
    await loadFirewalls(); // table's status line reflects the new name too
  } catch (e) {
    document.getElementById("fm-cluster-status").textContent = "check failed: " + e.message;
  } finally {
    btn.disabled = false;
  }
});

// Manual fallback for when the Management API can't resolve a name (no
// primary configured, older management version, or no Domain set on this
// firewall on an MDS) — operator types the real cluster object name in by hand.
document.getElementById("fm-cluster-save").addEventListener("click", async () => {
  const name = editingFirewallName;
  if (!name) return;
  const editing = editingFirewall;
  const btn = document.getElementById("fm-cluster-save");
  const value = document.getElementById("fm-cluster-name").value.trim();
  btn.disabled = true;
  try {
    const saved = await api(envUrl(`/firewalls/${encodeURIComponent(name)}/cluster-name`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cluster_name: value || null, revision: editing.revision }),
    });
    editing.revision = saved.revision;
    document.getElementById("fm-cluster-status").textContent = "saved";
    await loadFirewalls();
  } catch (e) {
    document.getElementById("fm-cluster-status").textContent = "save failed: " + e.message;
  } finally {
    btn.disabled = false;
  }
});

// MDS Domain/CMA membership — set automatically at discovery-import time, or
// adjustable here for manually-added firewalls or if it was ever guessed wrong.
document.getElementById("fm-domain-save").addEventListener("click", async () => {
  const name = editingFirewallName;
  if (!name) return;
  const editing = editingFirewall;
  const btn = document.getElementById("fm-domain-save");
  const value = document.getElementById("fm-domain-select").value;
  btn.disabled = true;
  try {
    const saved = await api(envUrl(`/firewalls/${encodeURIComponent(name)}/mds-domain`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mds_domain: value || null, revision: editing.revision }),
    });
    editing.revision = saved.revision;
    document.getElementById("fm-domain-status").textContent = "saved";
    await loadFirewalls();
  } catch (e) {
    document.getElementById("fm-domain-status").textContent = "save failed: " + e.message;
  } finally {
    btn.disabled = false;
  }
});
function closeFirewallModal() {
  document.getElementById("firewall-modal").classList.add("hidden");
}

document.getElementById("add-firewall-btn").addEventListener("click", openAddFirewallModal);
document.getElementById("firewall-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!currentEnv) return;
  const name = document.getElementById("fm-name").value.trim();
  const credSelect = document.getElementById("fm-cred-select");
  const credSet = storageEnabled() ? credSelect.value : null;
  // Storage-enabled: the assigned credential set's own ssh_username is what
  // actually gets used to connect (see services/common.py's
  // default_client_factory) — sending a derived ssh_user here would just be
  // stale data nobody reads, and the field can't be edited independently of
  // the credential set anyway. Storage-disabled: no credential set exists,
  // so this free-text field is still the only username source.
  const sshUser = storageEnabled()
    ? undefined
    : document.getElementById("fm-user").value.trim() || "admin";
  try {
    // Executes immediately as a tracked prov.add/prov.edit job
    // (services/prov_ops.py) — the response is already the finished job, so
    // a validation failure (e.g. bad role, name collision) is known right
    // here, not just on a later Jobs-tab poll.
    const job = await addFirewall({
      name,
      address: document.getElementById("fm-address").value.trim(),
      role: document.getElementById("fm-role").value,
      ssh_user: sshUser,
      ssh_port: Number(document.getElementById("fm-port").value) || 22,
      // Storage-enabled: always explicit (clears to null if left at "none"),
      // matching this modal's previous always-fires-the-assignment behavior.
      credential_set: storageEnabled() ? (credSet || null) : undefined,
      // The full current list, not a diff — same replace-on-every-save
      // semantics as notes (see services/prov_ops.py's tags handling).
      tags: currentFirewallTags,
      notes: editingFirewall?.notes, // not in this form, so passed on as they are
      revision: editingFirewall?.revision ?? null,
    });
    lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if another tab is watching
    if (job.status !== "succeeded") {
      toast("Save failed: " + (job.error || "unknown error"), "error");
      await loadJobs();
      return;
    }
    closeFirewallModal();
    if (job.kind === "prov.add") await watchForStateRefresh(); // newly added — see saveServer
    await Promise.all([loadJobs(), loadFirewalls()]);
    if (pendingSparkBootstrap) {
      pendingSparkBootstrap = false;
      await openSparkBootstrapModal(name);
    }
  } catch (e) {
    toast("Save failed: " + e.message, "error");
    await loadFirewalls(); // the table then shows it as it is now
  }
});
document.getElementById("firewall-modal-remove").addEventListener("click", async () => {
  const name = editingFirewallName;
  const editing = editingFirewall;
  if (!name || !currentEnv) return;
  if (!await confirmDialog({
    title: `Remove firewall ${name}?`,
    message:
      `This removes it from ${currentEnv} in this tool's inventory. ` +
      "The firewall itself is not changed.",
    confirmLabel: "Remove firewall",
    danger: true,
  })) return;
  try {
    // Executes immediately as a tracked prov.delete job — see the firewall
    // form submit handler above.
    const job = await api(
      atRevision(
        `/api/environments/${encodeURIComponent(currentEnv)}/firewalls/${encodeURIComponent(name)}`,
        editing.revision,
      ),
      { method: "DELETE" },
    );
    lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if another tab is watching
    if (job.status !== "succeeded") toast("Remove failed: " + (job.error || "unknown error"), "error");
    closeFirewallModal();
    await Promise.all([loadJobs(), loadFirewalls()]);
  } catch (e) { toast("Remove failed: " + e.message, "error"); }
});
document.getElementById("firewall-modal-close").addEventListener("click", closeFirewallModal);
document.getElementById("firewall-modal-cancel").addEventListener("click", closeFirewallModal);
onBackdropClick("firewall-modal", () => closeFirewallModal()); // backdrop closes

/* ---------- 3d. discover firewalls ---------- */

// The primary's SSH identity, captured when a scan runs so imported firewalls
// can inherit it — same idea as discoverPrimarySshUser/discoverPrimaryCredSet
// above, kept separate since the two discovery flows are independent (per the
// Firewalls panel's design).
let discoverFwPrimarySshUser = "admin";
let discoverFwPrimaryCredSet = null;

// An environment has exactly one primary (SMS or MDS) — the modal never asks
// the operator to pick a source server, it just finds it.
function findPrimaryServer(servers) {
  return servers.find((s) => s.role === "primary_sms" || s.role === "primary_mds") || null;
}

async function openDiscoverFirewallsModal() {
  if (!currentEnv) { toast("Create an environment and add a primary management server first."); return; }
  let servers = [];
  try {
    servers = await api(`/api/environments/${encodeURIComponent(currentEnv)}/servers`);
  } catch (e) { toast("Could not load servers: " + e.message, "error"); return; }
  if (!findPrimaryServer(servers)) {
    toast("Add a Primary SMS or Primary MDS server on the Provisioning tab before discovering firewalls.");
    return;
  }
  resetDiscoverFirewallsResults();
  const domainLabel = document.getElementById("discover-firewalls-domain-label");
  const domainSelect = document.getElementById("discover-firewalls-domain");
  domainSelect.replaceChildren();
  const status = document.getElementById("discover-firewalls-status");
  if (envIsMds[currentEnv]) {
    domainLabel.classList.remove("hidden");
    status.textContent = "Loading domains…";
    try {
      const { domains, warnings } = await api(`/api/environments/${encodeURIComponent(currentEnv)}/domains`);
      for (const d of domains) domainSelect.appendChild(new Option(d, d));
      status.textContent = domains.length ? "" : "No Domains found on the primary MDS.";
      for (const w of warnings || []) toast(w, "warn");
    } catch (e) {
      status.textContent = "Could not load domains: " + e.message;
    }
  } else {
    domainLabel.classList.add("hidden");
  }
  document.getElementById("discover-firewalls-modal").classList.remove("hidden");
}

// Credential sets available to the Discover Firewalls modal, refreshed per
// scan so the row/bulk pickers can't offer a set that was deleted meanwhile.
let discoverFwCredSets = [];

// Fill one row's credential <select>. "" is a real choice (assign later), so
// the placeholder carries an empty value rather than being a disabled prompt.
function fillDiscoverCredSelect(select, selected) {
  select.replaceChildren(new Option("— assign later —", ""));
  for (const set of discoverFwCredSets) select.appendChild(new Option(set.name, set.name));
  select.value = discoverFwCredSets.some((c) => c.name === selected) ? selected : "";
}

function resetDiscoverFirewallsResults() {
  document.getElementById("discover-firewalls-status").textContent = "";
  document.getElementById("discover-firewalls-cred-row").classList.add("hidden");
  document.getElementById("discover-firewalls-bootstrap-all").classList.add("hidden");
  const warn = document.getElementById("discover-firewalls-warnings");
  warn.classList.add("hidden");
  warn.replaceChildren();
  const table = document.getElementById("discover-firewalls-table");
  table.classList.add("hidden");
  table.querySelector("tbody").replaceChildren();
  document.getElementById("discover-firewalls-import").disabled = true;
}

function closeDiscoverFirewallsModal() {
  document.getElementById("discover-firewalls-modal").classList.add("hidden");
}

document.getElementById("discover-firewalls-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!currentEnv) return;
  const isMds = !!envIsMds[currentEnv];
  const domain = isMds ? document.getElementById("discover-firewalls-domain").value : null;
  if (isMds && !domain) { toast("Select a Domain to discover firewalls from."); return; }
  resetDiscoverFirewallsResults();
  const status = document.getElementById("discover-firewalls-status");
  const runBtn = document.getElementById("discover-firewalls-run");
  runBtn.disabled = true;
  try {
    const editableServers = await api(`/api/environments/${encodeURIComponent(currentEnv)}/servers`);
    const primarySrv = findPrimaryServer(editableServers);
    if (!primarySrv) { status.textContent = "No Primary SMS/MDS server configured."; return; }
    status.textContent = `Scanning from ${primarySrv.name}…`;
    discoverFwPrimarySshUser = primarySrv.ssh_user;
    discoverFwPrimaryCredSet = null;
    if (storageEnabled()) {
      const srvs = await api(envUrl("/servers"));
      const match = srvs.find((s) => s.name === primarySrv.name);
      discoverFwPrimaryCredSet = match ? match.credential_set : null;
    }
    discoverFwCredSets = await fetchCredentialSets();
    const result = await api(`/api/environments/${encodeURIComponent(currentEnv)}/discover-firewalls`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain }),
    });
    renderDiscoverFirewallsResults(result);
  } catch (e) {
    status.textContent = "Discovery failed: " + e.message;
  } finally {
    runBtn.disabled = false;
  }
});

function renderDiscoverFirewallsResults(result) {
  const status = document.getElementById("discover-firewalls-status");
  const warn = document.getElementById("discover-firewalls-warnings");
  for (const w of result.warnings || []) {
    warn.classList.remove("hidden");
    const line = document.createElement("div");
    line.textContent = "⚠ " + w;
    warn.appendChild(line);
  }
  const servers = result.servers || [];
  if (!servers.length) {
    status.textContent = "No additional firewalls found.";
    return;
  }
  const already = servers.filter((s) => s.already_in_inventory).length;
  status.textContent =
    `Found ${servers.length} firewall${servers.length === 1 ? "" : "s"}` +
    (already ? ` (${already} already in inventory)` : "") +
    ". Review roles, then import the ones you want.";
  const table = document.getElementById("discover-firewalls-table");
  const tbody = table.querySelector("tbody");
  tbody.replaceChildren();
  for (const s of servers) {
    const row = el("tpl-discovered-firewall-row");
    const pick = row.querySelector(".disc-pick");
    const name = row.querySelector(".disc-name");
    const address = row.querySelector(".disc-address");
    const roleSel = row.querySelector(".disc-role");
    const credSel = row.querySelector(".disc-cred");
    const note = row.querySelector(".disc-note-text");
    fillDiscoverCredSelect(credSel, discoverFwPrimaryCredSet);
    name.value = s.name;
    address.value = s.address;
    roleSel.value = s.role;
    // Stashed for the Import-selected handler below — Management API-
    // resolved at scan time (see DiscoveryService.find_cluster_for_firewall),
    // so it rides straight into the add-firewall payload without a second
    // round trip.
    row.dataset.clusterName = s.cluster_name || "";
    // Same idea as clusterName above — the Domain/CMA this whole scan ran
    // against (None on SMS), so it rides straight into the import payload.
    row.dataset.mdsDomain = s.mds_domain || "";
    let noteText = s.note || "";
    if (s.already_in_inventory) {
      noteText = "already in inventory";
      pick.checked = false;
      pick.disabled = name.disabled = address.disabled = roleSel.disabled = true;
      credSel.disabled = true;
      row.classList.add("disc-existing");
    } else {
      pick.checked = true;
      if (s.needs_review) {
        noteText = noteText ? noteText + " — review" : "review the detected role";
        row.classList.add("disc-review");
      }
    }
    note.textContent = noteText;
    tbody.appendChild(row);
  }
  // Credential pickers only mean anything where sets exist to pick.
  const showCreds = storageEnabled() && discoverFwCredSets.length > 0;
  for (const cell of table.querySelectorAll(".disc-cred-col")) {
    cell.classList.toggle("hidden", !showCreds);
  }
  const bulkRow = document.getElementById("discover-firewalls-cred-row");
  bulkRow.classList.toggle("hidden", !showCreds);
  if (showCreds) {
    fillDiscoverCredSelect(
      document.getElementById("discover-firewalls-cred-all"), discoverFwPrimaryCredSet,
    );
  }
  table.classList.remove("hidden");
  document.getElementById("discover-firewalls-import").disabled =
    servers.length === already; // nothing new to import
}

// Bulk picker: stamp its value onto every row that can still be edited. Rows
// already in inventory are left alone — their select is disabled and nothing
// about them is being imported.
document.getElementById("discover-firewalls-cred-all").addEventListener("change", (ev) => {
  for (const sel of document.querySelectorAll("#discover-firewalls-table tbody .disc-cred")) {
    if (!sel.disabled) sel.value = ev.target.value;
  }
});

document.getElementById("discover-firewalls-import").addEventListener("click", async () => {
  const rows = [...document.querySelectorAll("#discover-firewalls-table tbody tr")];
  const picks = rows.filter((r) => {
    const pick = r.querySelector(".disc-pick");
    return pick.checked && !pick.disabled;
  });
  if (!picks.length) { toast("Nothing selected to import."); return; }
  const importBtn = document.getElementById("discover-firewalls-import");
  importBtn.disabled = true;
  let ok = 0;
  const failed = [];
  const imported = []; // fed to the credential test pass below
  for (const r of picks) {
    const name = r.querySelector(".disc-name").value.trim();
    const address = r.querySelector(".disc-address").value.trim();
    const role = r.querySelector(".disc-role").value;
    if (!name || !address) { failed.push(name || address || "(unnamed)"); continue; }
    // Whatever this row's own picker ended up on — preselected to the primary's
    // set, restamped by the bulk picker above, individually overridable.
    const chosen = (storageEnabled() && r.querySelector(".disc-cred").value) || "";
    let credentialSet = chosen || undefined;
    let bootstrapAfter = false;
    // Spark still gets its own scenario+credential prompt (#fw-spark-cred-modal)
    // when the chosen set cannot serve it: Spark patching needs an expert
    // password, and a set without one fails later at use rather than here at
    // assignment. An explicit pick that DOES carry one is honoured as-is, no
    // prompt. Cancelling leaves the row unassigned ("assign later") rather than
    // blocking the rest of the batch.
    const chosenSet = discoverFwCredSets.find((c) => c.name === chosen);
    if (role === "spark_firewall" && storageEnabled() && !chosenSet?.has_expert) {
      const result = await resolveSparkFirewallCredentials(name);
      credentialSet = result ? result.credentialSetName : undefined;
      bootstrapAfter = result ? result.scenario === "bootstrap" : false;
    }
    try {
      // Add executes immediately as a prov.add job (services/prov_ops.py), so
      // the response already carries the real outcome (e.g. a name collision
      // fails the job right here, not just on a later Jobs-tab poll).
      // Storage-enabled: whichever credential set ends up assigned above (the
      // primary's, or a Spark-specific one just created) is what's actually
      // used to connect — its own ssh_username, live, not a stamped-on value
      // (see services/common.py's default_client_factory). Stamping every
      // row with the primary's ssh_user regardless of which set it ends up
      // with was the actual bug behind a diverged Spark firewall failing SSH
      // auth with the right password/wrong username. Storage-disabled has no
      // credential set to inherit, so the primary's typed username still
      // carries over there.
      const job = await api(`/api/environments/${encodeURIComponent(currentEnv)}/firewalls`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name, address, role,
          ssh_user: storageEnabled() ? undefined : discoverFwPrimarySshUser,
          credential_set: credentialSet,
          cluster_name: r.dataset.clusterName || undefined,
          mds_domain: r.dataset.mdsDomain || undefined,
          revision: null, // never over one that is there by now
        }),
      });
      lastJobStatus.set(job.id, job.status); // so pollJobs() catches it even if another tab is watching
      if (job.status === "succeeded") {
        ok++;
        imported.push({ name, row: r, role });
        // Inputs lock so a second Import-selected click can't resubmit a name
        // that now exists — but the row deliberately does NOT get .disc-existing:
        // after an import the table shows only what was imported, and dimming
        // every remaining row would make the whole table look inert.
        for (const f of r.querySelectorAll("input, select")) f.disabled = true;
        // Awaited so the operator can copy this row's commands before the
        // next Spark row's prompt/preview overwrites the same modal.
        if (bootstrapAfter) await openSparkBootstrapModal(name);
      } else {
        const why = job.error || "unknown error";
        failed.push(`${name}: ${why}`);
        r.querySelector(".disc-note-text").textContent = "import failed: " + why;
      }
    } catch (e) {
      failed.push(`${name}: ${e.message}`);
      r.querySelector(".disc-note-text").textContent = "import failed: " + e.message;
    }
  }
  if (ok) await watchForStateRefresh(); // each imported firewall is queried once
  await Promise.all([loadJobs(), loadFirewalls()]);
  if (failed.length) toast(`Imported ${ok}. Failed: ${failed.join("; ")}`, "error");
  // The table now represents the import, not the scan: drop every row that
  // wasn't picked (unselected, or already in inventory) so what's left is
  // exactly the firewalls chosen — nothing greyed out, nothing to re-read.
  for (const r of document.querySelectorAll("#discover-firewalls-table tbody tr")) {
    if (!picks.includes(r)) r.remove();
  }
  convertNotesToRows();
  // The modal deliberately no longer closes itself on success: the credential
  // test below reports per row, and a row that fails on authentication grows
  // its own Bootstrap button. The operator closes it when done.
  await testImportedFirewallCredentials(imported);
  importBtn.disabled = !document.querySelector(
    "#discover-firewalls-table tbody .disc-pick:not(:disabled)",
  );
});

// A firewall's note text and Bootstrap button live in its own row's Notes cell
// before the import and in the full-width note row beneath it afterwards (see
// convertNotesToRows). Everything that reads or writes them goes through here
// so neither layout has to be special-cased at each call site.
function discNoteEls(row) {
  const next = row.nextElementSibling;
  const scope = next && next.classList.contains("disc-note-row") ? next : row;
  return {
    note: scope.querySelector(".disc-note-text"),
    btn: scope.querySelector(".disc-bootstrap"),
  };
}

// After the import the table describes what was imported, and the Notes column
// costs width the modal does not have. Drop it, and give each firewall a
// full-width row underneath carrying the same span and button — moved, not
// re-created, so there is exactly one of each per firewall.
function convertNotesToRows() {
  const table = document.getElementById("discover-firewalls-table");
  for (const cell of table.querySelectorAll(".disc-note-col")) cell.classList.add("hidden");
  for (const row of [...table.querySelectorAll("tbody tr")]) {
    if (row.classList.contains("disc-note-row")) continue;
    const noteRow = el("tpl-discovered-firewall-note-row");
    const cell = noteRow.querySelector("td");
    // Span the columns that are actually still visible — the credential column
    // is itself hidden on a storage-disabled environment.
    cell.colSpan = [...row.children].filter((c) => !c.classList.contains("hidden")).length;
    for (const node of [...row.querySelectorAll(".disc-note-text, .disc-bootstrap")]) {
      cell.appendChild(node);
    }
    row.classList.add("disc-has-note");
    row.after(noteRow);
  }
}

// Post-import credential check: the same POST /firewalls/{name}/state the
// Firewalls table's Refresh link uses, run once per imported row.
async function testImportedFirewallCredentials(imported) {
  if (!imported.length) return;
  const status = document.getElementById("discover-firewalls-status");
  const n = imported.length;
  status.textContent = `Imported ${n} — testing credentials…`;
  let passed = 0;
  for (const { name, row, role } of imported) {
    discNoteEls(row).note.textContent = "testing credentials…";
    if (await runDiscoverCredentialTest(name, role, row)) passed++;
  }
  status.textContent =
    `Imported ${n}, ${passed} authenticated` +
    (passed === n
      ? ". Close when you're done."
      : ` — use Bootstrap credentials on the ${n - passed} that failed.`);
  updateBootstrapAllButton();
}

// Rows still offering a Bootstrap button, i.e. those whose credential test
// failed on authentication. Drives both the Bootstrap-all button's visibility
// and what that button acts on.
function rowsNeedingBootstrap() {
  return [...document.querySelectorAll("#discover-firewalls-table tbody tr")]
    .filter((r) => !r.classList.contains("disc-note-row")) // detail rows aren't firewalls
    .filter((r) => !discNoteEls(r).btn.classList.contains("hidden"));
}

function updateBootstrapAllButton() {
  const rows = rowsNeedingBootstrap();
  const btn = document.getElementById("discover-firewalls-bootstrap-all");
  btn.classList.toggle("hidden", rows.length < 2); // one row: use its own button
  btn.textContent = `Bootstrap all (${rows.length})`;
}

// One row's credential test; returns true when the firewall authenticated.
// The host-key check comes first for the same reason it does in
// refreshFirewallState: a changed host key fails BEFORE authentication is
// attempted, so offering to bootstrap credentials there sends the operator
// down the wrong path. Loose /auth/i match rather than a literal string —
// paramiko's exact wording isn't a stable contract to pin one to.
async function runDiscoverCredentialTest(name, role, row) {
  const { note, btn } = discNoteEls(row);
  btn.classList.add("hidden");
  const extra = await operationCredentials(name, "test credentials");
  if (extra === null) { note.textContent = "credential prompt cancelled"; return false; }
  try {
    const state = await api(envUrl(`/firewalls/${encodeURIComponent(name)}/state`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(extra),
    });
    note.textContent = state.version ? `credentials OK — ${state.version}` : "credentials OK";
    row.classList.remove("disc-review");
    updateBootstrapAllButton();
    return true;
  } catch (e) {
    cacheEvictCreds(name); // a cached wrong/stale password re-prompts next time
    note.textContent = "credential test failed: " + e.message;
    if (HOST_KEY_CHANGED_RE.test(e.message)) {
      note.textContent += " — accept the new host key from the Firewalls table";
    } else if (/auth/i.test(e.message)) {
      btn.classList.remove("hidden");
      btn.onclick = () => startDiscoverBootstrap(name, role, row);
    }
    updateBootstrapAllButton();
    return false;
  }
}

// Bootstrap from a discovery row. Full Gaia runs the same confirm-gated
// Management-API push the Firewalls table uses and re-tests on success; Spark
// has no push path at all (services/firewall_bootstrap.py), so it shows the
// commands to paste and re-tests once that modal is closed.
async function startDiscoverBootstrap(name, role, row) {
  if (role === "spark_firewall") {
    await openSparkBootstrapModal(name);
    await runDiscoverCredentialTest(name, role, row);
    return;
  }
  openBootstrapCredsConfirm(name, discoverBootstrapHandlers(name, role, row));
}

// Where a discovery row reports progress and how it re-verifies itself —
// shared by the single-row confirm and the Bootstrap-all batch.
function discoverBootstrapHandlers(name, role, row) {
  return {
    setStatus: (text) => { discNoteEls(row).note.textContent = text; },
    verify: () => runDiscoverCredentialTest(name, role, row),
  };
}

function closeBootstrapAllModal() {
  document.getElementById("disc-bootstrap-all-modal").classList.add("hidden");
}
document.getElementById("disc-bootstrap-all-close").addEventListener("click", closeBootstrapAllModal);
document.getElementById("disc-bootstrap-all-cancel").addEventListener("click", closeBootstrapAllModal);
onBackdropClick("disc-bootstrap-all-modal", () => closeBootstrapAllModal());

// One confirmation for the whole set, then a push per firewall. Spark can't be
// pushed to at all, so it's called out here and handled after the rest by
// showing its commands to paste (services/firewall_bootstrap.py).
document.getElementById("discover-firewalls-bootstrap-all").addEventListener("click", () => {
  const rows = rowsNeedingBootstrap();
  if (!rows.length) return;
  const list = document.getElementById("disc-bootstrap-all-list");
  list.replaceChildren();
  for (const r of rows) {
    const li = document.createElement("li");
    const isSpark = r.querySelector(".disc-role").value === "spark_firewall";
    li.textContent =
      r.querySelector(".disc-name").value.trim() + (isSpark ? " (Spark — manual)" : "");
    list.appendChild(li);
  }
  const sparkCount = rows.filter(
    (r) => r.querySelector(".disc-role").value === "spark_firewall",
  ).length;
  const sparkNote = document.getElementById("disc-bootstrap-all-spark");
  sparkNote.classList.toggle("hidden", sparkCount === 0);
  sparkNote.textContent = sparkCount
    ? `${sparkCount} Spark firewall${sparkCount === 1 ? "" : "s"} cannot be pushed to ` +
      "automatically — their commands will be shown for you to paste, one at a time, " +
      "after the others finish."
    : "";
  document.getElementById("disc-bootstrap-all-modal").classList.remove("hidden");
});

document.getElementById("disc-bootstrap-all-run").addEventListener("click", async () => {
  closeBootstrapAllModal();
  const runBtn = document.getElementById("discover-firewalls-bootstrap-all");
  runBtn.disabled = true;
  // Snapshot up front: each push re-tests its row, which mutates the set
  // rowsNeedingBootstrap() would return mid-loop.
  const rows = rowsNeedingBootstrap().map((row) => ({
    row,
    name: row.querySelector(".disc-name").value.trim(),
    role: row.querySelector(".disc-role").value,
  }));
  // Pushable ones first, so the operator isn't interrupted by paste-these
  // modals while the automated ones are still running.
  for (const { row, name, role } of rows.filter((r) => r.role !== "spark_firewall")) {
    await pushBootstrapCredentials(name, discoverBootstrapHandlers(name, role, row));
  }
  for (const { row, name, role } of rows.filter((r) => r.role === "spark_firewall")) {
    await openSparkBootstrapModal(name);
    await runDiscoverCredentialTest(name, role, row);
  }
  runBtn.disabled = false;
  updateBootstrapAllButton();
});

document.getElementById("discover-firewalls-btn").addEventListener("click", openDiscoverFirewallsModal);
document.getElementById("discover-firewalls-close").addEventListener("click", closeDiscoverFirewallsModal);
document.getElementById("discover-firewalls-cancel").addEventListener("click", closeDiscoverFirewallsModal);
onBackdropClick("discover-firewalls-modal", () => closeDiscoverFirewallsModal()); // backdrop click closes

/* ---------- 3e. firewall deployment (CDT) ---------- */

// Candidate rows held in memory between Load and Save. Kept as
// { header: [...], rows: [[...], ...] } exactly as the API speaks.
let cdtCandidates = null;

function cdtServer() {
  const name = document.getElementById("cdt-server").value;
  if (!name) toast("Choose a management server first.");
  return name;
}

async function populateCdtSelectors() {
  const serverSel = document.getElementById("cdt-server");
  const pkgSel = document.getElementById("cdt-package");
  const [servers, packages] = await Promise.all([api(envUrl("/servers")), api("/api/packages")]);
  serverSel.replaceChildren(new Option("— management server —", ""));
  for (const s of servers) serverSel.appendChild(new Option(s.name, s.name));
  populatePackageSelect(pkgSel, packages);
}

async function cdtRefreshStatus() {
  const name = cdtServer();
  if (!name) return;
  const extra = await operationCredentials(name, "query CDT status", currentEnv, true);
  if (extra === null) return;
  const box = document.getElementById("cdt-status");
  box.textContent = "querying…";
  try {
    const s = await api(envUrl(`/cdt/${encodeURIComponent(name)}/status`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(extra),
    });
    box.textContent =
      (s.available ? "CDT available" : "CDT NOT FOUND on this server") +
      (s.running ? " — RUNNING" : " — idle") +
      (s.brief ? " — " + s.brief : "");
  } catch (e) {
    cacheEvictCreds(name);
    box.textContent = "status failed: " + e.message;
  }
}

async function cdtLoadCandidates() {
  const name = cdtServer();
  if (!name) return;
  const extra = await operationCredentials(name, "read the candidates list", currentEnv, true);
  if (extra === null) return;
  try {
    cdtCandidates = await api(envUrl(`/cdt/${encodeURIComponent(name)}/candidates/read`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(extra),
    });
    renderCdtCandidates();
  } catch (e) {
    cacheEvictCreds(name);
    toast("Load failed: " + e.message, "error");
  }
}

function renderCdtCandidates() {
  const headRow = document.querySelector("#cdt-candidates-table thead tr");
  const tbody = document.querySelector("#cdt-candidates-table tbody");
  headRow.replaceChildren();
  tbody.replaceChildren();
  if (!cdtCandidates) return;

  const actionsTh = document.createElement("th"); // order/remove controls column
  headRow.appendChild(actionsTh);
  for (const col of cdtCandidates.header) {
    const th = document.createElement("th");
    th.textContent = col;
    headRow.appendChild(th);
  }

  cdtCandidates.rows.forEach((row, idx) => {
    const tr = el("tpl-cdt-row");
    tr.querySelector(".btn-up").addEventListener("click", () => cdtMoveRow(idx, -1));
    tr.querySelector(".btn-down").addEventListener("click", () => cdtMoveRow(idx, +1));
    tr.querySelector(".btn-remove").addEventListener("click", () => {
      cdtCandidates.rows.splice(idx, 1);
      renderCdtCandidates();
    });
    for (const cell of row) {
      const td = document.createElement("td");
      td.className = "mono";
      td.textContent = cell;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  });
}

function cdtMoveRow(idx, delta) {
  const rows = cdtCandidates.rows;
  const target = idx + delta;
  if (target < 0 || target >= rows.length) return;
  [rows[idx], rows[target]] = [rows[target], rows[idx]];
  renderCdtCandidates();
}

async function cdtSaveCandidates() {
  const name = cdtServer();
  if (!name || !cdtCandidates) { toast("Load candidates first."); return; }
  const extra = await operationCredentials(name, "save the candidates list", currentEnv, true);
  if (extra === null) return;
  try {
    const resp = await api(envUrl(`/cdt/${encodeURIComponent(name)}/candidates`), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...cdtCandidates, ...extra }),
    });
    toast(`Saved ${resp.rows} candidate(s). Row order is the deployment order.`);
  } catch (e) {
    cacheEvictCreds(name);
    toast("Save failed: " + e.message, "error");
  }
}

async function cdtAction(path, body) {
  const name = cdtServer();
  if (!name) return;
  // Every CDT action is bash-native (Expert mode, uid 0) — always requires
  // the expert-mode password in a storage-disabled environment.
  const extra = await operationCredentials(name, path, currentEnv, true);
  if (extra === null) return;
  try {
    await api(envUrl(`/cdt/${encodeURIComponent(name)}/${path}`), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...(body ?? {}), ...extra }),
    });
    await loadJobs();
  } catch (e) {
    cacheEvictCreds(name);
    toast(`${path} failed to start: ` + e.message, "error");
  }
}

document.getElementById("cdt-stage").addEventListener("click", () => {
  const pkg = document.getElementById("cdt-package").value;
  if (!pkg) { toast("Choose an uploaded package first."); return; }
  cdtAction("stage", { package: pkg });
});
document.getElementById("cdt-generate").addEventListener("click", () => cdtAction("generate"));
document.getElementById("cdt-load").addEventListener("click", cdtLoadCandidates);
document.getElementById("cdt-save").addEventListener("click", cdtSaveCandidates);
document.getElementById("cdt-prepare").addEventListener("click", () =>
  cdtAction("prepare", { extended: document.getElementById("cdt-extended").checked }));
document.getElementById("cdt-status-btn").addEventListener("click", cdtRefreshStatus);
document.getElementById("cdt-execute").addEventListener("click", async () => {
  const name = document.getElementById("cdt-server").value;
  const count = cdtCandidates ? cdtCandidates.rows.length : "?";
  // Executing deploys to EVERY firewall in the candidates list, in order.
  const sure = await confirmDialog({
    title: `Execute the CDT deployment from ${name || "?"}?`,
    message:
      `This deploys to ${count} firewall(s) in the saved candidate order, ` +
      "including automatic cluster failovers. Make sure this is inside a " +
      "maintenance window and the candidate list was reviewed and saved.",
    confirmLabel: "Execute deployment",
    danger: true,
  });
  if (sure) cdtAction("execute", { confirmed: true });
});

/* ---------- 4. packages ---------- */

// filename -> display text ("queued" / "NN%") for an in-flight pkgs.push
// job, kept live by refreshPushProgress() (called from pollJobs()) by reading
// the job's own log lines — see ProgressReporter in services/patching.py,
// which logs "upload progress: NN%" at ~10% steps during the SFTP transfer.
const pkgPushProgress = new Map();

// Reflects pkgPushProgress for one already-rendered row — called both right
// after a row is built (loadPackages()) and on every poll tick while a push
// is in flight (refreshPushProgress()), so it must be cheap and idempotent.
function applyPushProgress(row, filename) {
  const span = row.querySelector(".pkg-push-progress");
  const btn = row.querySelector(".btn-push-repo");
  const text = pkgPushProgress.get(filename);
  if (text) {
    span.textContent = text === "queued" ? "queued…" : `uploading… ${text}`;
    span.classList.remove("hidden");
    btn.disabled = true;
  } else {
    span.textContent = "";
    span.classList.add("hidden");
  }
}

// Polls the log of every currently-running pkgs.push job for its
// latest "upload progress: NN%" line (see ProgressReporter, ~10% steps) and
// reflects it on the matching package row. Called from pollJobs() so it rides
// the same 2.5s cadence as everything else there — no separate timer.
async function refreshPushProgress(activeJobs) {
  const seen = new Set();
  for (const job of activeJobs) {
    const filename = job.params && job.params.package;
    if (!filename) continue; // shouldn't happen — submit_push_to_repo always sets it
    seen.add(filename);
    if (job.status !== "running") continue; // "pending" keeps its "queued" placeholder
    try {
      const events = await api(`/api/jobs/${job.id}/events`);
      let pct = null;
      for (let i = events.length - 1; i >= 0; i--) {
        const m = /upload progress: (\d+)%/.exec(events[i].message);
        if (m) { pct = m[1]; break; }
      }
      if (pct != null) pkgPushProgress.set(filename, `${pct}%`);
    } catch { /* transient — next tick retries */ }
  }
  for (const filename of pkgPushProgress.keys()) if (!seen.has(filename)) pkgPushProgress.delete(filename);
  for (const row of document.querySelectorAll("#packages-table tr.pkg-row")) {
    applyPushProgress(row, row.dataset.pkgFilename);
  }
}

async function loadPackages() {
  const tbody = document.querySelector("#packages-table tbody");
  const packages = await api("/api/packages");
  tbody.replaceChildren();
  for (const pkg of packages) {
    const row = el("tpl-package-row");
    row.dataset.pkgFilename = pkg.filename;
    row.querySelector(".pkg-filename").textContent = pkg.filename;
    row.querySelector(".pkg-size").textContent = fmtBytes(pkg.size);
    // Compatible major version / Take / category, extracted from the
    // package file itself at upload time (hfconfig.extract_package_metadata,
    // packages.py) — "—" for anything uploaded before this shipped, or
    // that wasn't a readable CPUSE archive (e.g. a non-CPUSE file).
    // A Deployment Agent package carries no hf.config; its build comes from
    // the filename instead (PackageRecord.da_build).
    // A Jumbo reads "JHF Take <n> for <version>".
    const isJumbo = (pkg.category || "").toUpperCase() === "JUMBO" && pkg.take_number;
    row.querySelector(".pkg-compat").textContent = pkg.da_build != null
      ? `CPUSE Agent ${pkg.da_build}`
      : isJumbo
        ? `JHF Take ${pkg.take_number}${pkg.direct_base_version ? ` for ${pkg.direct_base_version}` : ""}`
        : [pkg.direct_base_version, pkg.take_number ? `Take ${pkg.take_number}` : null, pkg.category]
          .filter(Boolean)
          .join(" · ") || "—";

    const sha1Row = el("tpl-package-sha1-row");
    sha1Row.querySelector(".pkg-sha1").textContent = `sha1: ${pkg.sha1}`;

    // Retention: ticked "Keep" == pinned (no expiry). Otherwise show the deadline.
    const pin = row.querySelector(".pkg-pin");
    const expiry = sha1Row.querySelector(".pkg-expiry");
    const WEEK_MS = 7 * 24 * 60 * 60 * 1000;
    const renderRetention = (rec) => {
      pin.checked = rec.expires_at == null;
      expiry.textContent = rec.expires_at ? `expires ${fmtDate(rec.expires_at)}` : "kept indefinitely";
      const soon = rec.expires_at != null && new Date(rec.expires_at) - Date.now() <= WEEK_MS;
      expiry.classList.toggle("warn", soon);
    };
    renderRetention(pkg);
    // Retention executes immediately (services/pkgs_ops.py) — the response is
    // already the finished pkgs.keep/pkgs.notkeep job, tracked on the Jobs
    // tab for audit history only. Revert the optimistic toggle if the write
    // itself failed, not just on a request-level (network/HTTP) failure.
    pin.addEventListener("change", async () => {
      pin.disabled = true;
      try {
        const job = await api(`/api/packages/${encodeURIComponent(pkg.filename)}/retention`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pinned: pin.checked }),
        });
        lastJobStatus.set(job.id, job.status);
        if (job.status !== "succeeded") {
          pin.checked = !pin.checked; // revert — the write itself failed
          toast("Retention update failed: " + (job.error || "unknown error"), "error");
        }
        await Promise.all([loadJobs(), loadPackages()]);
      } catch (e) {
        pin.checked = !pin.checked; // revert the optimistic toggle — the request itself failed
        toast("Could not update retention: " + e.message, "error");
      } finally {
        pin.disabled = false;
      }
    });

    // Delete likewise executes immediately — see the comment above.
    row.querySelector(".btn-delete").addEventListener("click", async () => {
      if (!await confirmDialog({
        title: "Delete package?",
        subject: pkg.filename,
        message: "This removes it from this tool's package store.",
        confirmLabel: "Delete package",
        danger: true,
      })) return;
      try {
        const job = await api(`/api/packages/${encodeURIComponent(pkg.filename)}`, { method: "DELETE" });
        lastJobStatus.set(job.id, job.status);
        await Promise.all([loadJobs(), loadPackages()]);
      } catch (e) { toast("Delete failed to start: " + e.message, "error"); }
    });

    // Unlike the rest of this table, this is genuinely slow (SFTP to the
    // primary + a server-side import — see services/pkg_repo_ops.py) so it
    // stays a real background job: submit and let the Jobs tab / the
    // PKGS_JOB_KINDS entry in pollJobs() reflect progress and completion,
    // rather than waiting here. Uses the environment name (not a host name —
    // the primary is resolved server-side, and the Packages tab has no
    // per-row host to key on) as the credential-prompt/cache key.
    // SCPs the file to the mgmt server before registering it via the
    // Management API (see services/pkg_repo_ops.py) — unavailable when the
    // current environment has no SSH access to its management server(s).
    // Deployment Agent packages are installed per host (Update CPUSE Agent);
    // the management server's Package Repository doesn't accept them.
    row.querySelector(".btn-push-repo").classList.toggle(
      "hidden", apiOnly() || packageKind(pkg.filename) === "deployment_agent");
    row.querySelector(".btn-push-repo").addEventListener("click", async () => {
      if (!currentEnv) { toast("Pick an environment first."); return; }
      const btn = row.querySelector(".btn-push-repo");
      const extra = await operationCredentials(currentEnv, "upload to the repository", currentEnv, true);
      if (extra === null) return; // credential prompt cancelled
      btn.disabled = true;
      try {
        const job = await api(
          `/api/env/${encodeURIComponent(currentEnv)}/packages/${encodeURIComponent(pkg.filename)}/push-to-repo`,
          { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(extra) },
        );
        lastJobStatus.set(job.id, job.status);
        toast("Upload to repository started.");
        // Shown live on this row (not just the Jobs tab) — pollJobs() picks up
        // the running job and fills in a real percentage; "queued" is just the
        // placeholder for the gap until the first poll tick.
        pkgPushProgress.set(pkg.filename, "queued");
        applyPushProgress(row, pkg.filename);
        await loadJobs();
      } catch (e) {
        toast("Could not start upload: " + e.message, "error");
      } finally {
        // Leave it disabled if the job is now tracked as in-flight — only the
        // failure path (job never got created) should re-enable immediately.
        if (!pkgPushProgress.has(pkg.filename)) btn.disabled = false;
      }
    });
    applyPushProgress(row, pkg.filename); // in case a push-to-repo job is already in flight
    tbody.appendChild(row);
    tbody.appendChild(sha1Row);
  }
  await populateCdtSelectors(); // keep the CDT dropdowns in sync with packages/servers
  // Also keep the CPUSE/Firewalls panels' own bulk-import pickers in sync —
  // otherwise a package uploaded/deleted here only shows up there after
  // that panel's own next full reload (e.g. a browser refresh), since
  // switching tabs alone doesn't re-fetch anything (see selectTab()).
  populatePackageSelect(document.getElementById("bulk-import-package"), packages, { skipAgents: true });
  populatePackageSelect(document.getElementById("fw-bulk-import-package"), packages, { skipAgents: true });
  // An agent package uploaded or deleted here changes which hosts offer
  // "Update CPUSE Agent".
  setAgentPackages(packages);
  rerenderAgentLinks();
}

// Shared upload path for the form and drag & drop. The multipart body itself
// is still sent synchronously (inherent to HTTP — the browser is actively
// streaming it during this request); the server then stages it and does the
// rest (hash, dedupe, store) immediately too — see services/pkgs_ops.py — so
// the response here is already the finished pkgs.upload job, not a "queued"
// placeholder.
const UPLOAD_FIELD_HINT = "Click to choose a file, or drag and drop to begin upload";

async function uploadPackageFile(file) {
  const field = document.getElementById("upload-field");
  const text = document.getElementById("upload-field-text");
  const input = document.getElementById("upload-file");
  const form = new FormData();
  form.append("file", file);
  field.classList.add("uploading"); // blocks re-trigger — see the .uploading rule in app.css
  input.disabled = true;
  text.textContent = `uploading ${file.name}… 0%`;
  try {
    const job = await apiUpload("/api/packages", form, (pct) => {
      // Reaching 100% here just means the browser finished sending the file —
      // the server still has to write/hash it and respond, which can itself
      // take a few seconds for a large package.
      text.textContent = pct < 100 ? `uploading ${file.name}… ${pct}%` : `processing ${file.name}…`;
    });
    lastJobStatus.set(job.id, job.status);
    if (job.status === "succeeded") {
      text.textContent = `${file.name}: stored`;
      await Promise.all([loadJobs(), loadPackages()]);
    } else {
      text.textContent = UPLOAD_FIELD_HINT;
      toast(`Upload of ${file.name} failed: ` + (job.error || "unknown error"), "error");
      await loadJobs();
    }
  } catch (e) {
    text.textContent = UPLOAD_FIELD_HINT;
    toast(`Upload of ${file.name} failed to start: ` + e.message, "error");
  } finally {
    field.classList.remove("uploading");
    input.disabled = false;
  }
}

// The <label for="upload-file"> wrapping the (visually hidden but focusable)
// input already opens the native file dialog on click or keyboard activation —
// no click handler needed for that part. Selecting a file begins the upload
// immediately (no separate submit step), matching the field's own hint text
// and the drag & drop behavior below.
document.getElementById("upload-file").addEventListener("change", async (ev) => {
  const input = ev.target;
  if (!input.files.length) return;
  const file = input.files[0];
  input.value = ""; // reset so choosing the same file again still fires "change"
  await uploadPackageFile(file);
});

// Drag & drop: the whole Packages section is the drop zone. A depth counter
// keeps the highlight stable while dragging across child elements (dragleave
// fires on every child boundary). Multiple files upload sequentially.
{
  const zone = document.getElementById("packages");
  let depth = 0;
  zone.addEventListener("dragenter", (ev) => {
    ev.preventDefault();
    depth += 1;
    zone.classList.add("dragover");
  });
  zone.addEventListener("dragover", (ev) => ev.preventDefault()); // allow drop
  zone.addEventListener("dragleave", () => {
    depth = Math.max(0, depth - 1);
    if (!depth) zone.classList.remove("dragover");
  });
  zone.addEventListener("drop", async (ev) => {
    ev.preventDefault();
    depth = 0;
    zone.classList.remove("dragover");
    for (const file of ev.dataTransfer.files) {
      await uploadPackageFile(file);
    }
  });
  // A missed drop must not make the browser navigate away to the file.
  window.addEventListener("dragover", (ev) => ev.preventDefault());
  window.addEventListener("drop", (ev) => ev.preventDefault());
}

/* ---------- 5. credential sets ---------- */

// Named login sets for the current environment (name → info), refreshed by
// loadCredentialSets and reused to populate the Management-tab assignment picker.
let credentialSets = [];

async function fetchCredentialSets() {
  if (!currentEnv || !storageEnabled()) return [];
  try {
    return await api(envUrl("/credentials"));
  } catch {
    return []; // store locked / not reachable — dropdowns fall back to none
  }
}

async function loadCredentialSets() {
  const tbody = document.querySelector("#credentials-table tbody");
  tbody.replaceChildren();
  // Storage-disabled environments don't keep credential sets — swap the form
  // for an explanatory notice.
  const enabled = storageEnabled();
  document.getElementById("prov-password").placeholder =
    enabled ? "empty: a strong one is generated" : "8+ characters";
  document.getElementById("cred-storage-notice").classList.toggle("hidden", enabled);
  document.getElementById("cred-add-btn").classList.toggle("hidden", !enabled);
  if (!currentEnv || !enabled) {
    credentialSets = [];
    populateConnectPrimaryCredSelect();
    return;
  }
  credentialSets = await fetchCredentialSets();
  const tick = (b) => (b ? "✓" : "—");
  for (const set of credentialSets) {
    const row = el("tpl-credential-row");
    row.querySelector(".cs-name-text").textContent = set.name;
    // The env's default set carries a pill and hides its "Make default" button.
    row.querySelector(".cs-default-pill").classList.toggle("hidden", !set.is_default);
    const defaultBtn = row.querySelector(".btn-default");
    defaultBtn.classList.toggle("hidden", set.is_default);
    defaultBtn.addEventListener("click", async () => {
      try {
        await api(
          atRevision(envUrl(`/credentials/${encodeURIComponent(set.name)}/default`), set.revision),
          { method: "POST" },
        );
        await loadCredentialSets();
      } catch (e) {
        toast("Could not set default: " + e.message, "error");
        await loadCredentialSets();
      }
    });
    row.querySelector(".cs-user").textContent = set.ssh_username ?? "";
    row.querySelector(".cs-auth").textContent = set.ssh_auth; // password | key | none
    row.querySelector(".cs-expert").textContent = tick(set.has_expert);
    row.querySelector(".cs-api").textContent = tick(set.has_api);
    row.querySelector(".btn-edit").addEventListener("click", () => openCredEditModal(set));
    // Executes immediately as a tracked cred.delete job (services/cred_ops.py).
    row.querySelector(".btn-delete").addEventListener("click", async () => {
      if (!await confirmDialog({
        title: `Delete credential set "${set.name}"?`,
        message: "Servers using it lose access.",
        confirmLabel: "Delete credential set",
        danger: true,
      })) return;
      try {
        const job = await api(
          atRevision(envUrl(`/credentials/${encodeURIComponent(set.name)}`), set.revision),
          { method: "DELETE" },
        );
        lastJobStatus.set(job.id, job.status);
        await Promise.all([loadJobs(), loadCredentialSets(), loadServers()]);
      } catch (e) {
        toast("Delete failed: " + e.message, "error");
        await loadCredentialSets();
      }
    });
    tbody.appendChild(row);
  }
  populateConnectPrimaryCredSelect();
}

// Sets the Bootstrap/Connect-to-Primary panels' default open/closed state for
// the current environment: collapsed once hasProvisionedPrimary is true (see
// loadServers/updateServersInfoControls), left open otherwise since
// bootstrapping is likely still needed. Called once per environment load/
// switch — never on every credential-set refresh — so it doesn't yank the
// panels shut/open out from under an operator who's actively working in
// them; the explicit collapse right after a successful Connect to Primary
// run (see the confirm modal's Run handler) covers that moment instead.
function updateProvisionCollapse() {
  document.getElementById("provision-details").open = !hasProvisionedPrimary;
  document.getElementById("connect-primary-details").open = !hasProvisionedPrimary;
  syncConnectPrimaryRole();
  updateApiOnlyVisibility();
}

// Connect to Primary's Role offers only the primary that matches the
// environment's kind: Primary MDS for a Multi-Domain environment, Primary SMS
// otherwise. An environment is entirely one or the other (see envIsMds), so
// offering both only invites recording the wrong kind of primary — the
// backend refuses a mismatch too (PrimaryConnectService.submit_connect_primary).
// Runs on every environment load/switch and estate-type change, via
// updateProvisionCollapse.
function syncConnectPrimaryRole() {
  const role = envIsMds[currentEnv] ? "primary_mds" : "primary_sms";
  const select = document.getElementById("cp-role");
  select.replaceChildren(new Option(roleLabel(role), role));
  select.value = role;
}

// Hides the UI surfaces that assume SSH/SCP reachability to the management
// server(s) when the current environment is API-only (see envApiOnly) —
// Bootstrap and Connect to Primary (Provisioning tab) and the CPUSE tab's
// whole Management Servers panel. (Packages' per-row "Upload to Mgmt"
// button is handled separately at build time in loadPackages(), since it's
// rebuilt on its own schedule.) Firewalls are unaffected everywhere —
// patching them is independent of how the environment's management server
// is reached. Called on every environment load/switch and whenever the
// access-mode toggle changes.
//
// The Provisioning tab's Management Servers table swaps for the Smart-1 Cloud
// panel rather than just hiding: that table's columns (SSH user, port,
// credential set) and both its buttons describe servers the operator owns and
// reaches over SSH, none of which is true of a hosted tenant — and an
// API-only environment left with neither panel has nowhere at all to configure
// its management access.
function updateApiOnlyVisibility() {
  const hide = apiOnly();
  document.getElementById("provision").classList.toggle("hidden", hide);
  document.getElementById("connect-primary").classList.toggle("hidden", hide);
  document.getElementById("servers").classList.toggle("hidden", hide);
  document.getElementById("servers-info").classList.toggle("hidden", hide);
  document.getElementById("smart1cloud").classList.toggle("hidden", !hide);
  if (hide) loadSmart1Cloud();
}

// Whether the credential modal is editing an existing set (vs. adding a new one).
// In edit mode, blank secret fields keep the set's current value (backend merges).
let credEditMode = false;
let credEditRevision = null; // of the set as it was when the modal opened; null for a new one

document.getElementById("credential-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const pwInput = document.getElementById("cs-ssh-password");
  const keyInput = document.getElementById("cs-ssh-key");
  const password = pwInput.value;
  const key = keyInput.value.trim();
  const expertInput = document.getElementById("cs-expert");
  const apiInput = document.getElementById("cs-api");
  // Mirrors put_set's rules, which key off what the SET carries rather than the
  // environment's access mode: a set needs an SSH secret or an API key, and one
  // carrying an SSH secret needs exactly one of them plus an expert password.
  // Every check is relaxed while editing — a blank field there keeps the stored
  // value, so blank means "unchanged", not "empty" (e.g. pasting only the API
  // key into a bootstrapped entry). The backend is the arbiter either way;
  // these only save a round trip on the obvious mistakes.
  // A Smart-1 Cloud environment has no API key field (see
  // updateCredFormApiOnlyVisibility), so a set here is an SSH login or nothing.
  const apiOffered = !apiOnly();
  if (password && key) { toast("Enter an SSH password OR a private key, not both."); return; }
  if (!credEditMode) {
    if (!password && !key && !(apiOffered && apiInput.value)) {
      toast(apiOffered
        ? "Enter an SSH password or a private key, or an API key."
        : "Enter an SSH password or a private key.");
      return;
    }
    // Only what can log in over SSH needs somewhere to escalate to (expert
    // mode). An API-key-only set needs neither.
    if ((password || key) && !expertInput.value) {
      toast("Enter an expert-mode password.");
      return;
    }
  }
  // The username is what actually logs in, and a blank one falls back to the
  // host's own stale SSH user — so it is required alongside any SSH secret,
  // on an edit too. Checked outside the !credEditMode block above because
  // "unchanged" still has to end up non-blank here: an older set stored
  // without a username has to gain one before it can be saved again.
  const sshUser = document.getElementById("cs-ssh-user").value.trim();
  if ((password || key) && !sshUser) { toast("Enter the SSH username this set logs in as."); return; }
  try {
    // Executes immediately (services/cred_ops.py) — the response is already
    // the finished cred.add/cred.edit job, tracked on the Jobs tab for audit
    // history only (unlike packages, this never queues).
    const job = await api(envUrl("/credentials"), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: document.getElementById("cs-name").value.trim(),
        ssh_username: sshUser || null,
        ssh_password: password || null,
        ssh_private_key: key || null,
        expert_password: expertInput.value || null,
        // Never from a hidden field: null means "unchanged" on an edit, so the
        // tenant's own set keeps its key if it is ever opened here.
        api_key: (apiOffered && apiInput.value) || null,
        revision: credEditRevision,
      }),
    });
    lastJobStatus.set(job.id, job.status);
    closeCredAddModal(); // resets the form so no secrets linger in the DOM
    await Promise.all([loadJobs(), loadCredentialSets(), loadServers()]);
  } catch (e) {
    toast("Save failed: " + e.message, "error");
    await loadCredentialSets(); // the table then shows it as it is now
  }
});

// API-only describes how this environment's MANAGEMENT SERVERS are reached —
// it never covered its firewalls, which are still patched over SSH (see
// HostConnector._check_ssh_reachable). So the SSH fields stay on offer here:
// hiding them left an API-only environment with no way to store the very
// credentials its firewall jobs need. Only the guidance changes with the mode.
function updateCredFormApiOnlyVisibility() {
  const api = apiOnly();
  document.getElementById("cred-add-hint").textContent = api
    ? "A named login set, stored encrypted at rest; secrets are never displayed again " +
      "after saving. These are the SSH logins for this environment's firewalls — an " +
      "SSH password or a private key, plus an expert-mode password. The Management API " +
      "key is not entered here: it belongs to the Smart-1 Cloud connection on the " +
      "Provisioning tab, and is never used on a firewall."
    : "A named login set, stored encrypted at rest; secrets are never displayed again " +
      "after saving. Give it an SSH password or a private key, plus an expert-mode " +
      "password — SSH logs in as a plain clish user and elevates to expert only when " +
      "a job needs it. An API key alone is also a valid set.";
  // No API key field on a Smart-1 Cloud environment (operator-specified
  // 2026-08-27). The one API key such an environment has is the tenant's, and
  // it is captured and stored by Connect to Smart-1 Cloud — offering the field
  // here invites a second, unused copy of a management credential in a set
  // that exists to log in to firewalls over SSH.
  document.getElementById("cs-api-label").classList.toggle("hidden", api);
  document.querySelector("#cs-ssh-user-label .cs-label-text").textContent = "SSH username";
  document.getElementById("cs-ssh-user").placeholder = "admin";
}

// The credential-set editor lives in a modal opened from the panel's header.
function openCredAddModal() {
  const form = document.getElementById("credential-form");
  form.reset(); // fresh, empty each open
  addPasswordReveals(form);
  resetPasswordReveals(form); // never inherit the last visit's revealed state
  credEditMode = false;
  credEditRevision = null;
  document.getElementById("cred-add-title").textContent = "Add credential set";
  document.getElementById("cred-add-hint").classList.remove("hidden");
  document.getElementById("cred-edit-hint").classList.add("hidden");
  setCredNameEditable(true);
  updateCredFormApiOnlyVisibility();
  document.getElementById("cred-add-modal").classList.remove("hidden");
  document.getElementById("cs-name").focus();
}
// Add takes a typed name; Edit cannot change it, so it shows the stored name
// as text (#cs-name-static) instead of a field that looks typeable but isn't
// (operator-reported, 2026-08-28). The input itself is only hidden, never
// emptied — it is still what the submit handler reads the name from.
function setCredNameEditable(editable) {
  const input = document.getElementById("cs-name");
  input.readOnly = !editable;
  document.getElementById("cs-name-label").classList.toggle("hidden", !editable);
  document.getElementById("cs-name-static").classList.toggle("hidden", editable);
}
// Edit an existing set: prefill name (locked) + SSH username; blank secret fields
// are kept. Handy for pasting the API key into a bootstrapped entry afterwards.
function openCredEditModal(set) {
  const form = document.getElementById("credential-form");
  form.reset();
  addPasswordReveals(form);
  resetPasswordReveals(form);
  credEditMode = true;
  credEditRevision = set.revision;
  document.getElementById("cred-add-title").textContent = "Edit credential set";
  document.getElementById("cred-add-hint").classList.add("hidden");
  const editHint = document.getElementById("cred-edit-hint");
  editHint.textContent =
    `Editing "${set.name}". Leave a secret field blank to keep its current value.`;
  editHint.classList.remove("hidden");
  // Set the input's value before hiding it — it stays the submitted name.
  document.getElementById("cs-name").value = set.name;
  document.getElementById("cs-name-static-value").textContent = set.name;
  setCredNameEditable(false); // name identifies the set being updated
  document.getElementById("cs-ssh-user").value = set.ssh_username ?? "";
  updateCredFormApiOnlyVisibility();
  document.getElementById("cred-add-modal").classList.remove("hidden");
  document.getElementById("cs-api").focus(); // the common edit is pasting the API key
}
function closeCredAddModal() {
  document.getElementById("cred-add-modal").classList.add("hidden");
  const form = document.getElementById("credential-form");
  form.reset(); // never leave secrets in the DOM
  resetPasswordReveals(form); // ...nor a revealed field waiting for the next open
  setCredNameEditable(true); // next open starts as Add unless it says otherwise
  credEditMode = false;
}
document.getElementById("cred-add-btn").addEventListener("click", openCredAddModal);
document.getElementById("cred-add-close").addEventListener("click", closeCredAddModal);
document.getElementById("cred-add-cancel").addEventListener("click", closeCredAddModal);
onBackdropClick("cred-add-modal", () => closeCredAddModal()); // backdrop click closes

/* ---------- 6. jobs ---------- */

const openJobLogs = new Set(); // job ids whose progress log is expanded

// Last-seen status per job id, so pollJobs() can notice one of these jobs
// finishing and reload the Management/Firewalls tables (see pollJobs()) —
// otherwise the server's newly-cached "refreshed …" timestamp and install
// picker only show up after a manual reload/tab switch, since nothing else
// re-fetches #servers-table on a timer.
// Every kind here also triggers a background state refresh on the server, for
// ANY terminal status — see services/state_refresh.py and
// watchForStateRefresh() below, which is what picks that up once it lands.
// Keep in step with REFRESH_AFTER_JOB_KINDS there — except
// cpuse.daupgrade and cpuse.dacloud, which refresh their host in-job on every
// outcome (services/da_upgrade.py) and are listed here only for the reload on
// finish.
const STATE_REFRESH_JOB_KINDS = [
  "cpuse.import", "cpuse.cloudimport", "cpuse.install", "cpuse.uninstall",
  "cpuse.daupgrade", "cpuse.dacloud", "spark.scp", "spark.install", "pkgs.push", "prov.connect",
];
// pkgs.* (services/pkgs_ops.py) executes immediately, so its own call sites
// already reload the Packages table directly — this only exists as a
// fallback for another tab/session polling in the narrow window between a
// job's insert and its (near-instant) finish.
const PKGS_JOB_KINDS = [
  "pkgs.upload", "pkgs.keep", "pkgs.notkeep", "pkgs.delete", "pkgs.push",
];
// cred.* (services/cred_ops.py) executes immediately, so its own call sites
// already reload the Credentials table directly — this only exists as a
// fallback for another tab/session polling in the narrow window between a
// job's insert and its (near-instant) finish.
const CRED_JOB_KINDS = ["cred.add", "cred.edit", "cred.delete"];
// Management-server AND firewall add/edit/delete (services/prov_ops.py) share
// one set of kinds — no server/firewall split in the Kind column (operator-
// directed, 2026-07-23) — so a finished prov.* job just reloads both tables;
// it's cheap and simpler than tracking which entity type each job touched.
const PROV_JOB_KINDS = ["prov.add", "prov.edit", "prov.delete"];
// Connect to Primary (services/connect_primary.py) touches both the servers
// table (adds/updates the primary) and a credential set (the captured API
// key) — its own call site (the confirm modal's Run handler) already reloads
// both directly; this is the same "other tab/session" fallback as
// CRED_JOB_KINDS above.
const CONNECT_PRIMARY_JOB_KIND = "prov.connect";
const lastJobStatus = new Map();
const TERMINAL_JOB_STATUSES = ["succeeded", "succeeded_warn", "failed", "cancelled", "interrupted", "timed_out"];

// Polls a single job until it's terminal (or timeoutMs elapses). Used only
// where the caller has a real, immediate correctness dependency on the job
// having actually landed — e.g. discovery reads the servers list straight
// from the DB right after adding the environment's first primary, and would
// wrongly report "no primary" if it ran before that add job finished. NOT
// used for the general add/edit/delete UI flow, which — like credentials/
// packages — reloads optimistically and lets pollJobs() (PROV_JOB_KINDS)
// catch the real outcome instead.
async function waitForJobDone(jobId, { timeoutMs = 5000, intervalMs = 150 } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const job = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
    if (TERMINAL_JOB_STATUSES.includes(job.status)) return job;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  return null; // gave up — caller proceeds anyway rather than hanging forever
}

// Live count of not-yet-finished jobs, shown as a pill on the Jobs tab button.
function updateJobsBadge(jobs) {
  const pill = document.getElementById("jobs-badge");
  const n = jobs.filter((j) => j.status === "running" || j.status === "pending").length;
  pill.textContent = n;
  pill.title = `${n} job${n === 1 ? "" : "s"} running or queued`;
  pill.classList.toggle("hidden", n === 0);
}

function jobStatusClass(status) {
  if (status === "succeeded") return "ok";
  // "warn", not "err" — running/pending are still in progress, and a timed-out
  // import isn't a verdict (CPUSE may still be working); it may yet resolve to
  // succeeded via the Jobs tab's "Check status" recheck.
  // succeeded_warn: installed, but post-flight differs from pre-flight.
  return ["running", "pending", "timed_out", "succeeded_warn"].includes(status) ? "warn" : "err";
}

function jobStatusLabel(status) {
  return status === "succeeded_warn" ? "succeeded (!)" : status;
}

// Fills in one job row's cells/badge/cancel-button visibility. Never touches
// listeners — those are attached once in wireJobRow when the row is created,
// so calling this repeatedly (every poll) is safe and cheap.
function renderJobRow(row, job) {
  row.querySelector(".job-kind").textContent = job.kind;
  // pkgs.* jobs (upload/keep/unkeep/delete) aren't scoped to a management
  // environment and don't have a host target — they act on a package file
  // shared across every environment (visible on the Packages tab itself).
  // Give them a synthetic "Packages" env label; the Output column stays the
  // normal outcome text like every other job kind.
  const isPkgs = job.kind.startsWith("pkgs.");
  // pkgs.push is the one pkgs.* kind that IS scoped to a real host —
  // submit_push_to_repo() targets the environment's primary management
  // server (services/pkg_repo_ops.py), unlike upload/keep/notkeep/delete
  // whose target is a filename. Show that host rather than blanking it.
  const isPkgsWithHostTarget = job.kind === "pkgs.push";
  // Every other kind — including cred.* and prov.* — DOES act on a real
  // environment (a credential set or server/firewall belonging to it), so
  // the Env column always shows the actual environment name for them
  // (previously cred.* showed a synthetic "Credentials" label here instead;
  // operator-directed, 2026-07-23 — the real environment is more useful).
  // A Smart-1 Cloud connect job's target is the tenant's maas hostname
  // (services/s1c.py) — a 40-plus-character string that dominated the table's
  // width. There is exactly one tenant per Smart-1 Cloud environment, so the
  // environment name names it just as precisely; the hostname stays one hover
  // away in the cell's title (operator-directed, 2026-08-28).
  const isS1cConnect = job.kind === "prov.s1c";
  const targetCell = row.querySelector(".job-target");
  targetCell.textContent = isS1cConnect
    ? (job.environment ?? job.target ?? "")
    : isPkgs && !isPkgsWithHostTarget
      ? ""
      : (job.target ?? "");
  // Full value on hover — the column ellipses long targets (see .job-target
  // in app.css), and for a Smart-1 Cloud row this is the tenant hostname the
  // cell no longer prints.
  targetCell.title = isPkgs && !isPkgsWithHostTarget ? "" : (job.target ?? "");
  row.querySelector(".job-env").textContent = isPkgs ? "Packages" : (job.environment ?? "");
  // For naming downloaded logs (jobLogFilename).
  row.dataset.jobKind = job.kind ?? "";
  row.dataset.jobTarget = job.target ?? "";
  row.querySelector(".job-user").textContent = job.username ?? "";
  const badge = row.querySelector(".job-status .badge");
  badge.textContent = jobStatusLabel(job.status);
  badge.className = "badge " + jobStatusClass(job.status); // reset, not add — status can change
  row.querySelector(".job-started").textContent = fmtTime(job.started_at ?? job.created_at);
  const errorCell = row.querySelector(".job-error");
  const errorText = errorCell.querySelector(".job-error-text");
  // While pending/running, prefer the live status_text headline (e.g. Spark
  // install's "waiting for reboot"/"pinging" — see JobContext.set_status())
  // over blank; most job kinds never set it, so this is blank for them, same
  // as before. Once terminal, status_text is stale/irrelevant — always show
  // the outcome instead.
  const isActive = job.status === "pending" || job.status === "running";
  const liveText = isActive ? (job.status_text ?? "") : "";
  errorText.textContent =
    job.status === "succeeded" ? `Succeeded ${fmtTime(job.finished_at)}` :
    isActive ? liveText : (job.error ?? "");
  errorCell.title = job.status === "succeeded" ? "" : (isActive ? liveText : (job.error ?? "")); // full text on hover even while truncated/collapsed
  row.querySelector(".btn-cancel").classList.toggle(
    "hidden", !(job.status === "pending" || job.status === "running"),
  );
  // Only a TIMED_OUT import job (see PatchingService.recheck_import) gets a
  // manual recheck link — every other kind/status has nothing to recheck.
  row.querySelector(".btn-recheck-import").classList.toggle(
    "hidden", !(job.status === "timed_out" && job.kind === "cpuse.import"),
  );
  // Only an import that failed the disk-space gate WITH an eligible shortfall
  // gets an override link. A shortfall below the hard floor has no override at
  // all, and the backend refuses the call anyway -- this just keeps the link
  // off rows where it would do nothing.
  row.querySelector(".btn-retry-low-space").classList.toggle(
    "hidden",
    !(
      job.status === "failed" &&
      job.kind === "cpuse.import" &&
      LOW_SPACE_OVERRIDABLE_RE.test(job.error ?? "")
    ),
  );
}

// A copy of CPUSE's own install log file content, once an install job has
// one (only after it finishes and CPUSE reported a log path to fetch it
// from) — a collapsed-by-default section under the job row, below the
// command-output box (the job-events row) when one is open, like the
// package hash lines on the Packages tab but foldable since log files can be
// long. Inserted/updated/removed as it appears; a <details> element keeps
// its own open/closed state across re-renders as long as the row itself
// isn't torn down, which the "sameShape" fast path in loadJobs() guarantees.
// Located by data-job-id, not position — a fixed "always row's next sibling"
// assumption broke once the events row could also claim that slot
// (operator-reported, 2026-07-23; the same class of bug toggleJobLog()
// below was already fixed for). Must run after `row` is attached to the
// table (`.after()` is a no-op on a detached node). The summary line (the
// <details> toggle) shows the on-host path the content was fetched from —
// display only, since CPUSE may since have rotated or deleted that file —
// so an operator can go find the original without digging through job
// events. Older jobs captured before install_log_path existed just omit it.
// "convoy-<kind>-<target>-<job id prefix>-<which>.log", reduced to characters
// that are safe in a filename on any OS.
function jobLogFilename(jobId, which) {
  const row = document.querySelector(`#jobs-table tr.job-row[data-job-id="${jobId}"]`);
  const parts = ["convoy", row?.dataset.jobKind, row?.dataset.jobTarget, jobId.slice(0, 8), which];
  return parts
    .filter(Boolean)
    .join("-")
    .replace(/[^A-Za-z0-9._-]+/g, "_") + ".log";
}

function downloadText(text, filename) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

// Copy/Download for a job log box (the progress log or a collected install
// log): both act on exactly the text shown. `ready()` says whether that text
// is the log yet, rather than "loading…" or a load error.
function wireJobLogActions(container, pre, jobId, which, ready = () => true) {
  // Keep the icons the same distance from the scrollbar as from the top:
  // its width (0 when the log doesn't scroll) feeds the CSS offset. The
  // <pre>'s content box shrinks when a scrollbar appears, so this re-runs.
  const box = pre.closest(".job-log-box");
  new ResizeObserver(() => {
    box.style.setProperty("--log-sbw", `${pre.offsetWidth - pre.clientWidth}px`);
  }).observe(pre);
  const copyBtn = container.querySelector(".job-log-copy");
  copyBtn.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    if (!ready()) { toast("The log hasn't loaded yet."); return; }
    try {
      await copyText(pre.textContent);
      flashCopied(copyBtn);
    } catch {
      toast("Clipboard unavailable — select and copy manually.", "error");
    }
  });
  container.querySelector(".job-log-download").addEventListener("click", (ev) => {
    ev.stopPropagation();
    if (!ready()) { toast("The log hasn't loaded yet."); return; }
    downloadText(pre.textContent, jobLogFilename(jobId, which));
  });
}

function syncInstallLogRow(row, job) {
  const jobId = row.dataset.jobId;
  let logRow = document.querySelector(`#jobs-table tr.job-install-log-row[data-job-id="${jobId}"]`);
  if (job.install_log) {
    if (!logRow) {
      logRow = el("tpl-job-install-log-row");
      logRow.dataset.jobId = jobId;
      wireJobLogActions(logRow, logRow.querySelector(".job-install-log"), jobId, "install");
      // Below the command-output box when one is open, otherwise right
      // after the job row.
      const eventsRow = document.querySelector(`#jobs-table tr.job-events-row[data-job-id="${jobId}"]`);
      (eventsRow ?? row).after(logRow);
    }
    logRow.querySelector(".job-install-log-summary").textContent = job.install_log_path
      ? `Installation log (${fmtBytes(job.install_log.length)}): ${job.install_log_path}`
      : `Installation log (${fmtBytes(job.install_log.length)})`;
    logRow.querySelector(".job-install-log").textContent = job.install_log;
  } else if (logRow) {
    logRow.remove();
  }
}

function wireJobRow(row, jobId) {
  row.dataset.jobId = jobId;
  row.addEventListener("click", () => toggleJobLog(jobId, row));
  row.querySelector(".btn-cancel").addEventListener("click", async (ev) => {
    ev.stopPropagation(); // don't also toggle the log row
    try { await api(`/api/jobs/${jobId}/cancel`, { method: "POST" }); }
    catch (e) { toast("Cancel failed: " + e.message, "error"); }
    await loadJobs();
  });
  row.querySelector(".btn-retry-low-space").addEventListener("click", async (ev) => {
    ev.stopPropagation(); // don't also toggle the log row
    const btn = ev.currentTarget;
    const host = row.querySelector(".job-target").textContent;
    const env = row.querySelector(".job-env").textContent;
    const sure = await confirmDialog({
      title: "Retry the import anyway?",
      message:
        `${host} did not have the recommended free space for this import, but ` +
        "still has at least 1.5x the package size available.\n\n" +
        "The original failure stays on the Jobs tab as the record of why this " +
        "was overridden.",
      confirmLabel: "Retry import",
    });
    if (!sure) return;
    const extra = await operationCredentials(host, "retry the import", env, true);
    if (extra === null) return; // credential prompt cancelled
    btn.disabled = true;
    try {
      const job = await api(`/api/jobs/${jobId}/retry-import-with-override`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(extra),
      });
      lastJobStatus.set(job.id, job.status);
      toast(`Retrying the import on ${host} with the disk-space override.`);
      await loadJobs();
    } catch (e) {
      toast("Retry failed: " + e.message, "error");
    } finally {
      btn.disabled = false;
    }
  });
  row.querySelector(".btn-recheck-import").addEventListener("click", async (ev) => {
    ev.stopPropagation(); // don't also toggle the log row
    const btn = ev.currentTarget;
    // Read straight from the row's own rendered cells rather than threading
    // the job object through — they're already the host/environment this
    // job ran against (renderJobRow fills them from the same job record).
    const host = row.querySelector(".job-target").textContent;
    const env = row.querySelector(".job-env").textContent;
    const extra = await operationCredentials(host, "check import status", env, true);
    if (extra === null) return; // credential prompt cancelled
    btn.disabled = true;
    try {
      const updated = await api(`/api/jobs/${jobId}/recheck-import`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(extra),
      });
      renderJobRow(row, updated);
      toast(
        updated.status === "succeeded"
          ? "Confirmed — package is imported."
          : "Still not listed as imported yet."
      );
    } catch (e) {
      toast("Check status failed: " + e.message, "error");
    } finally {
      btn.disabled = false;
    }
  });
}

// Persisted across reloads, like currentEnv. "0" means unlimited (the "All"
// option) — matches the API's own limit<=0 convention, so it passes straight
// through to /api/jobs without translation.
function jobsLimit() {
  const select = document.getElementById("jobs-limit");
  return select.value;
}

const savedJobsLimit = localStorage.getItem("jobsLimit");
if (savedJobsLimit) document.getElementById("jobs-limit").value = savedJobsLimit;
document.getElementById("jobs-limit").addEventListener("change", async () => {
  localStorage.setItem("jobsLimit", jobsLimit());
  await loadJobs();
});

// Column -> query param name; also the "jobs-filter-<field>" select id
// suffix. FACETS_KEY maps each to its /api/jobs/facets response key — NOT a
// naive "<field>s" (that broke "status", whose facets key is "statuses":
// "status" + "s" is "statuss", not a real key, so facets[...] was undefined
// and the for-of loop below threw — operator-reported, 2026-07-23, as "the
// filters show the right options but no jobs show" — because that throw
// aborted loadJobFacets() (and the loadJobs() call awaiting it) partway
// through the field loop, after kind/target/environment had already
// populated but before the table ever got rebuilt).
const JOBS_FILTER_FIELDS = ["kind", "target", "environment", "status", "user"];
const JOBS_FACETS_KEY = {
  kind: "kinds",
  target: "targets",
  environment: "environments",
  status: "statuses",
  user: "usernames",
};

function jobsFilterSelect(field) {
  return document.getElementById(`jobs-filter-${field}`);
}

// Repeated query params (?kind=a&kind=b&...), one multiselect's selections
// per field, OR'd within a field and AND'd across fields by the API.
function jobsFilterParams() {
  const params = new URLSearchParams();
  for (const field of JOBS_FILTER_FIELDS) {
    for (const opt of jobsFilterSelect(field).selectedOptions) params.append(field, opt.value);
  }
  return params;
}

// Populates each filter <select>'s options from every job that exists
// (not just the currently displayed page — that's the whole point of
// /api/jobs/facets), preserving whatever the operator already had selected.
async function loadJobFacets() {
  const facets = await api("/api/jobs/facets");
  for (const field of JOBS_FILTER_FIELDS) {
    const select = jobsFilterSelect(field);
    const selected = new Set([...select.selectedOptions].map((o) => o.value));
    select.replaceChildren();
    for (const value of facets[JOBS_FACETS_KEY[field]]) {
      const opt = new Option(field === "status" ? jobStatusLabel(value) : value, value);
      opt.selected = selected.has(value);
      select.appendChild(opt);
    }
  }
  updateJobsFilterCount();
}

// Shown next to "Filters" even while the section is collapsed, so an active
// filter narrowing the Jobs list is never invisible (operator-reported,
// 2026-07-23 — a stuck, unnoticed filter looked exactly like missing jobs).
function updateJobsFilterCount() {
  const n = JOBS_FILTER_FIELDS.reduce(
    (total, field) => total + jobsFilterSelect(field).selectedOptions.length,
    0,
  );
  document.getElementById("jobs-filters-count").textContent = n ? `(${n} active)` : "";
}

for (const field of JOBS_FILTER_FIELDS) {
  const select = jobsFilterSelect(field);
  select.addEventListener("change", () => {
    updateJobsFilterCount();
    loadJobs();
  });
  // A plain click on a native <select multiple> option REPLACES the whole
  // selection (Ctrl/Cmd-click is required to add one) — not obvious, and an
  // easy way to accidentally filter the list down to almost nothing with a
  // single unmodified click (operator-reported, 2026-07-23). Intercept the
  // click and toggle just that option instead, so every click behaves like a
  // checkbox regardless of modifier keys.
  select.addEventListener("mousedown", (ev) => {
    if (ev.target.tagName !== "OPTION") return;
    ev.preventDefault();
    ev.target.selected = !ev.target.selected;
    select.dispatchEvent(new Event("change"));
  });
}
document.getElementById("jobs-filter-clear").addEventListener("click", async () => {
  for (const field of JOBS_FILTER_FIELDS) {
    for (const opt of jobsFilterSelect(field).options) opt.selected = false;
  }
  updateJobsFilterCount();
  await loadJobs();
});

async function loadJobs() {
  const tbody = document.querySelector("#jobs-table tbody");
  // The badge is deliberately NOT updated from this fetch — pollJobs() tracks
  // it separately from its own fixed, generous limit, so a small display
  // limit here (e.g. "10") never makes the running/pending count look lower
  // than it really is.
  const params = jobsFilterParams();
  params.set("limit", jobsLimit());
  const jobs = await api(`/api/jobs?${params.toString()}`);

  // Drop tracking for any job that's aged out of the visible list — its log
  // row won't exist after the rebuild below, so there'd be nothing to refresh.
  const currentIds = new Set(jobs.map((j) => j.id));
  for (const id of openJobLogs) if (!currentIds.has(id)) openJobLogs.delete(id);

  // While the same set of jobs (same ids, same order — the common case on a
  // poll tick) is still showing, update each row's text/badge in place
  // instead of tearing down and rebuilding the table. Rebuilding every 2.5s
  // was the source of the visible flicker, and it also blew away any open
  // log's scroll position on every tick.
  const existingRows = [...tbody.querySelectorAll("tr.job-row")];
  const sameShape =
    existingRows.length === jobs.length &&
    existingRows.every((row, i) => row.dataset.jobId === jobs[i].id);

  if (sameShape) {
    jobs.forEach((job, i) => {
      renderJobRow(existingRows[i], job);
      syncInstallLogRow(existingRows[i], job);
    });
  } else {
    // The visible set just changed shape — a plausible moment for a new
    // kind/target/environment/status to have shown up too, so refresh the
    // filter options (cheap; preserves the operator's current selections).
    // A failure here must never block rendering the jobs table itself —
    // that already happened once (2026-07-23: a facets bug threw here and
    // silently left the whole Jobs tab blank even though the job fetch
    // above had already succeeded).
    try {
      await loadJobFacets();
    } catch (e) {
      console.error("could not refresh job filter options:", e);
    }
    tbody.replaceChildren();
    for (const job of jobs) {
      const row = el("tpl-job-row");
      wireJobRow(row, job.id);
      renderJobRow(row, job);
      tbody.appendChild(row);
      // Events row (if open) before the install-log row, per the fixed order
      // (job-row, events-row, install-log-row) — syncInstallLogRow() looks
      // for an existing events row and homes the install-log row below it,
      // so build the events row first.
      if (openJobLogs.has(job.id)) row.after(buildJobLogRow(job.id));
      syncInstallLogRow(row, job);
    }
  }

  for (const jobId of openJobLogs) await refreshJobLogRow(jobId);
}

async function toggleJobLog(jobId, row) {
  if (openJobLogs.has(jobId)) {
    openJobLogs.delete(jobId);
    // Find it by id, not by position — it was previously assumed to always
    // be row's immediate next sibling, which broke (leaving it stuck open
    // and duplicating on every click) once an install-log row could also
    // occupy that slot (operator-reported, 2026-07-23).
    document.querySelector(`#jobs-table tr.job-events-row[data-job-id="${jobId}"]`)?.remove();
  } else {
    openJobLogs.add(jobId);
    // Always directly after the job row — the command-output box comes
    // first, per the fixed row order (job-row, events-row, install-log-row).
    // If an install-log row is already sitting there, this pushes it down to
    // follow the events row instead; syncInstallLogRow() locates it by
    // data-job-id rather than position, so that re-homing doesn't race with it.
    row.after(buildJobLogRow(jobId));
    await refreshJobLogRow(jobId);
  }
}

function buildJobLogRow(jobId) {
  const logRow = el("tpl-job-events");
  logRow.dataset.jobId = jobId;
  const pre = logRow.querySelector(".job-events");
  pre.textContent = "loading…";
  wireJobLogActions(logRow, pre, jobId, "events", () => pre.dataset.loaded === "1");
  return logRow;
}

// Updates an already-open log row's text in place. Skips the DOM write
// entirely when nothing changed, and — when the operator was scrolled to the
// bottom (following live output) — re-pins the scroll position after growing;
// otherwise leaves their scroll position alone so reading an earlier error
// isn't disrupted by the next poll.
async function refreshJobLogRow(jobId) {
  const logRow = document.querySelector(`#jobs-table tr.job-events-row[data-job-id="${jobId}"]`);
  if (!logRow) return;
  const pre = logRow.querySelector(".job-events");
  let text;
  try {
    const events = await api(`/api/jobs/${jobId}/events`);
    text = events.map((e) => `${fmtTime(e.ts)}  [${e.level}]  ${e.message}`).join("\n") || "(no events yet)";
    pre.dataset.loaded = "1";
  } catch (e) {
    // A failed poll after the log loaded keeps the log on screen (and what
    // Copy/Download take) rather than swapping it for the error.
    if (pre.dataset.loaded === "1") return;
    text = "failed to load events: " + e.message;
  }
  if (text === pre.textContent) return;
  const wasAtBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 20;
  pre.textContent = text;
  if (wasAtBottom) pre.scrollTop = pre.scrollHeight;
}

// The server refreshes a host's detected state out-of-band — after any job
// that can have changed it, whatever the outcome, and after a host is added or
// discovered (services/state_refresh.py). That SSH round trip lands seconds
// after the thing that triggered it, so the tables need a way to notice:
// /api/env/<env>/state-version is a MAX(checked_at) token that moves when a
// refresh lands. It is polled only inside a bounded window after something
// that triggers one, never continuously.
const STATE_REFRESH_WATCH_MS = 90000; // covers a slow SSH connect/timeout
let stateRefreshWatchUntil = 0;
let stateRefreshWatchEnv = null;
let stateRefreshBaseline = null; // the token as it stood when the watch began

async function stateVersion() {
  const body = await api(envUrl("/state-version"));
  return body.checked_at ?? null;
}

// Start (or restart) the watch. Callers that also reload the tables right away
// should do so — this covers the refresh that hasn't happened yet, not one
// that already has.
async function watchForStateRefresh() {
  if (!currentEnv) return;
  try {
    stateRefreshBaseline = await stateVersion();
  } catch {
    stateRefreshBaseline = null; // any later value then reads as "landed"
  }
  stateRefreshWatchEnv = currentEnv;
  stateRefreshWatchUntil = Date.now() + STATE_REFRESH_WATCH_MS;
}

// One poll tick of that watch: true once fresh state has landed (and then the
// watch stops until something starts a new one).
async function stateRefreshLanded() {
  if (Date.now() > stateRefreshWatchUntil) return false;
  if (stateRefreshWatchEnv !== currentEnv) { stateRefreshWatchUntil = 0; return false; }
  let token;
  try {
    token = await stateVersion();
  } catch {
    return false; // transient — the next tick retries, within the window
  }
  if (token === stateRefreshBaseline) return false;
  stateRefreshWatchUntil = 0;
  return true;
}

/* Poll while any job is active so statuses and logs stay live. */
async function pollJobs() {
  try {
    const jobs = await api("/api/jobs?limit=25");
    updateJobsBadge(jobs); // keep the tab pill live even when we don't re-render

    // An import job's last step (services/patching.py) refreshes and caches
    // that server's detected state — reload the Management tab the moment
    // one finishes so the operator sees it without a manual reload. Same idea
    // for pkgs.* jobs and the Packages tab.
    let reloadServers = false;
    let watchState = false;
    let reloadPackages = false;
    let reloadCredentials = false;
    let reloadProv = false;
    let statusChanged = false;
    for (const job of jobs) {
      const prev = lastJobStatus.get(job.id);
      if (prev !== job.status) statusChanged = true;
      const justFinished =
        (prev === "pending" || prev === "running") && TERMINAL_JOB_STATUSES.includes(job.status);
      if (justFinished && STATE_REFRESH_JOB_KINDS.includes(job.kind)) {
        // Reload now (the in-job refresh on the success path may already have
        // landed) AND start watching, since the out-of-band one — the only
        // refresh a failed/cancelled job gets — is still seconds away.
        reloadServers = true;
        watchState = true;
      }
      if (justFinished && PKGS_JOB_KINDS.includes(job.kind)) reloadPackages = true;
      if (justFinished && CRED_JOB_KINDS.includes(job.kind)) reloadCredentials = true;
      if (justFinished && PROV_JOB_KINDS.includes(job.kind)) reloadProv = true;
      if (justFinished && job.kind === CONNECT_PRIMARY_JOB_KIND) {
        reloadProv = true;
        reloadCredentials = true;
      }
      lastJobStatus.set(job.id, job.status);
    }
    if (watchState) await watchForStateRefresh();
    const currentIds = new Set(jobs.map((j) => j.id));
    for (const id of lastJobStatus.keys()) if (!currentIds.has(id)) lastJobStatus.delete(id);

    const activePush = jobs.filter(
      (j) => j.kind === "pkgs.push" && (j.status === "pending" || j.status === "running"),
    );
    if (activePush.length || pkgPushProgress.size) await refreshPushProgress(activePush);

    // Also reload on the tick a job changes status: when the last active job
    // finishes, nothing is active any more, and without this its row stayed
    // on "running" until something else (e.g. opening its log) reloaded it.
    const active = jobs.some((j) => j.status === "pending" || j.status === "running");
    if (active || statusChanged || openJobLogs.size) await loadJobs();
    // Any job starting/finishing for a server or firewall can change which
    // rows are blocked (see markRowIfJobActive) — not just import jobs — so
    // this is checked independently of reloadServers above.
    const targetsChanged = await refreshActiveJobTargets();
    // loadServers() reloads the firewalls table at its end too, so one call
    // covers both tables whichever kind of host was refreshed.
    if (reloadServers || targetsChanged || (await stateRefreshLanded())) await loadServers();
    if (reloadPackages) await loadPackages();
    // A credential set's name/default status can show up on the servers/
    // firewalls tables too (assigned-set column), not just the Credentials
    // table itself.
    if (reloadCredentials) await Promise.all([loadCredentialSets(), loadServers()]);
    // A prov.* job (add/edit/delete) could be either a server or a firewall —
    // the kind alone doesn't say which (see PROV_JOB_KINDS) — so just reload
    // both; cheap, and simpler than threading an entity hint through the poll.
    // loadServers() itself reloads firewalls at its end (see its last line) —
    // calling loadFirewalls() again here in parallel raced it: both cleared
    // the firewalls tbody and then both appended their own rows on top,
    // doubling every row (operator-reported, 2026-07-23).
    if (reloadProv) await loadServers();
  } catch { /* transient — next tick will retry */ }
  setTimeout(pollJobs, 2500);
}

/* ---------- boot ---------- */

// Small-screen warning: CSS decides when it shows (a media query); this only
// remembers a dismissal for the rest of the tab session, so it comes back on
// the next visit as a reminder.
(function initSmallScreenWarning() {
  const KEY = "smallScreenWarningDismissed";
  const box = document.getElementById("small-screen-warning");
  if (sessionStorage.getItem(KEY)) box.classList.add("dismissed");
  document.getElementById("small-screen-dismiss").addEventListener("click", () => {
    box.classList.add("dismissed");
    sessionStorage.setItem(KEY, "1");
  });
})();

(async function init() {
  initTabs();
  renderPanelHelp();
  updateHeaderScrolled(); // in case the page loads already scrolled (e.g. a #tab- deep link)
  await initAuth(); // establish session state (logout control, idle timer) first
  const envs = await loadEnvironments(); // must resolve currentEnv before env-scoped loads
  await refreshStatus();
  // Deliberately not awaited: the release check can reach out to GitHub, and
  // nothing on the page depends on its answer (see refreshUpdateNotice).
  void refreshUpdateNotice();
  await Promise.all([loadServers(), loadPackages(), loadCredentialSets(), loadJobs()]);
  updateProvisionCollapse();
  pollJobs();
  await maybeShowWelcome(envs);
})();
