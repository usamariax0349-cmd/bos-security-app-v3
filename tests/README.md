# Tests

A real regression suite, not a smoke check you throw away after one session.
Every test runs the actual `server.py` (as a subprocess, against a throwaway
`DATA_DIR`) and drives it the same way the real frontend does — either
through the HTTP API directly, or, for `test_ui_smoke.py`, through an actual
browser via Playwright. Nothing here mocks the app.

## Setup

```bash
pip install -r requirements.txt -r requirements-dev.txt
playwright install chromium
```

## Running

```bash
pytest tests/
```

Each test session starts one `server.py` process (scope="session" — shared
across all tests, not restarted per test) against a fresh temp SQLite DB,
and tears it down at the end. Tests that create data (a site, a guard) use
function-scoped fixtures with unique emails/names, so they don't collide
with each other even though they share one server and one DB.

## What's covered

- **`test_admin_api.py`** — admin login (success + wrong password), the
  dashboard's stats and trends endpoints, creating a site, and invoice
  export (PDF magic bytes, CSV).
- **`test_guard_flow.py`** — guard login, the full clock-in → clock-out →
  pending submission → admin-approves cycle, geofence enforcement (clocking
  in from 50km away is rejected), cross-guard isolation (a guard can't clock
  into another guard's shift even by calling the API directly), the panic
  alert flow, and incident reporting.
- **`test_ui_smoke.py`** — two browser-driven tests: the admin dashboard
  loads with no console errors, and a guard's slide-to-clock-on gesture
  (via its tap fallback, since simulating a pointer drag isn't worth the
  flakiness) through to clock-out works end-to-end in a real page, checked
  against the actual DB afterward (not just "no error was thrown").
- **`test_mfa.py`** — TOTP enrollment/confirm (with an independent
  RFC 6238 implementation, so this proves interop rather than the server
  checking its own math), wrong-code rejection, `mfa_required` on login for
  an enrolled account, pending 2FA sessions blocked from every other admin
  route, backup-code login (and that a code is single-use), and that
  regenerating backup codes or disabling MFA both require re-entering the
  password.
- **`test_session_persistence.py`** — kills and relaunches the actual
  `server.py` process (its own throwaway server, not the shared session
  fixture) to prove admin and guard sessions survive a restart — a Railway
  deploy or crash — and that a session removed by `/api/logout` stays gone
  after that restart rather than reappearing from a stale persisted row.
- **`test_privacy.py`** — the public `/privacy` policy page, a guard's
  self-service data export (`/api/guard/my-data`, and that it never leaks
  `password_hash`/`salt`), superadmin-only gating on the data retention
  tool, and the anonymize endpoint: rejecting an active guard, rejecting an
  inactive guard who's within the 7-year Fair Work retention window, and on
  an eligible guard clearing personal fields while keeping shift/pay history
  intact for compliance.
- **`test_messaging.py`** — a guard browsing the FAQ list (without seeing
  the internal keyword-matching fields), submitting a support ticket, and
  the reactive auto-reply that matches a free-text message against a FAQ
  keyword.
- **`test_feature_flags.py`** — superadmin-only CRUD on feature flags (a
  guard token gets 401, a manager gets 403), key-format and rollout-percent
  validation, a disabled flag reading as off for everyone, 100%/0% rollout
  being all-or-nothing, a partial rollout landing the same guard on the same
  side of it across five repeated calls (not a coin flip per request), and a
  deleted flag no longer appearing.
- **`test_pwa_update.py`** — launches its own throwaway server (`PUBLIC_PATH`
  pointed at an isolated copy of `public/`, so it can safely rewrite
  `index.html`/`sw.js` on disk) to prove an installed/saved PWA actually
  picks up a deploy: a content-only change shows up on the next reload, an
  already-open page reloads itself once a real service-worker update lands,
  and — the regression this guards against — a brand-new page's own
  first-ever activation never triggers a spurious reload.
- **`test_bulk_roster_dedup.py`** — re-uploading a roster (via either the
  paste-a-roster tool or the OCR screenshot importer) used to silently
  create a second, duplicate shift for every row that already existed.
  Covers the server-side soft warning (a direct duplicate POST still
  succeeds but the audit log flags it) and, at the browser level, that both
  bulk-import tools default a re-uploaded, already-scheduled row to
  unchecked instead of re-creating it.
- **`test_mobile_guards_view.py`** — the admin Guards tab at a phone-width
  viewport: the weekly availability grid collapses by default (one tap to
  expand) instead of pushing the guard list down the page, that collapse
  behavior is a no-op at desktop width, and the Licences/Compliance table's
  8 columns stack into labeled cards instead of only fitting via sideways
  scrolling.
- **`test_guard_leave_request.py`** — the guard-facing "Request time off
  (multiple days)" flow, added because the only way to put in a long leave
  span was tapping through the single-day availability picker one day at a
  time. Covers the new `/api/guard/leave` endpoints: submitting a date range
  creates exactly one record (not one per day), a later range that overlaps
  an earlier one replaces it instead of leaving a stale duplicate behind, an
  end date before the start date is rejected, a guard can cancel their own
  leave but gets a 404 trying to cancel another guard's by guessing its id,
  the range shows up through the existing `/api/guard/availability` read
  path, and — at the browser level — submitting a range through the actual
  "My Availability" UI shows up in the guard's "Your Upcoming Time Off"
  list.
- **`test_guard_activity_audit.py`** — the admin "Audit Activity" tool on
  the Guards tab (`GET /api/guards/client-inactivity-report`, `POST
  /api/guards/bulk-deactivate`), for finding a stale roster entry without
  trawling shift history by hand. Covers: a guard who's gone quiet on one
  client and nowhere else shows up; one who worked that client inside the
  cutoff window doesn't; one who's quiet on this client but still actively
  working a *different* one is left alone rather than swept up with it; a
  guard with no history at the client at all never appears; and that bulk
  deactivation only flips the `active` flag (audited, and reversible via a
  normal guard edit) rather than deleting anything, gated to manager role.
  Also covers the same modal's second tool, `POST
  /api/guards/reconcile-by-name`, for when the app's own shift history
  doesn't go back far enough: an admin pastes in an external worked-shift
  record (e.g. invoices) and this finds active guards matching none of
  those names. Covers: an exact name match keeps a guard off the
  deactivation list; a reordered name (e.g. "Singh Harkirat" vs "Harkirat
  Singh") still matches; a guard matching nobody on the list is flagged;
  a pasted name with no matching guard is reported back rather than
  silently dropped; and the endpoint is gated to manager role and rejects
  an empty list.

## What's deliberately not covered

This isn't full coverage — it's the golden paths that got hand-tested over
and over during this app's development (clock in/out, panic, invoices,
dashboard, MFA, retention). Notification delivery (push/email), the offline
IndexedDB queue, and every admin sub-tab are still manual-only. Worth
extending this suite rather than re-testing those by hand next time they
change.
