"""Roster-hygiene audit: find active guards who've gone quiet on one client
and aren't currently working anywhere else, so an admin can clean up a
stale roster without deactivating someone who's simply busy with other
clients. GET /api/guards/client-inactivity-report powers the admin "Audit
Activity" tool on the Guards tab; POST /api/guards/bulk-deactivate is the
(reversible — it only flips the 'active' flag, never deletes) action it
feeds into.
"""
from datetime import datetime, timedelta

from urllib.parse import quote

from conftest import set_guard_password


def _weeks_ago(n):
    return (datetime.now() - timedelta(weeks=n)).strftime("%Y-%m-%d")


def _complete_shift(api, admin_token, db_path, guard_name, email, site_id, shift_date):
    """Creates a guard (with a known password), schedules+publishes a shift
    at site_id on shift_date, then clocks them in and out of it for real
    through the API — the only way clock_out_at (what "worked" means here)
    legitimately gets set."""
    status, g = api.call(
        "POST", "/api/guards",
        {"name": guard_name, "phone": "0400000000", "email": email, "base_rate": 30},
        token=admin_token,
    )
    assert status in (200, 201), g
    password = "GuardPass123!"
    set_guard_password(db_path, g["id"], password, email=email)

    status, shift = api.call(
        "POST", "/api/shifts",
        {"guard_id": g["id"], "site_id": site_id, "shift_date": shift_date, "start_time": "08:00", "end_time": "16:00"},
        token=admin_token,
    )
    assert status in (200, 201), shift
    status, pub = api.call("POST", "/api/shifts/publish", {"date_from": shift_date, "date_to": shift_date}, token=admin_token)
    assert status == 200, pub

    status, login = api.call("POST", "/api/guard/login", {"email": email, "password": password})
    assert status == 200, login
    guard_token = login["token"]

    status, site = api.call("GET", "/api/sites", token=admin_token)
    assert status == 200
    site_row = next(s for s in site if s["id"] == site_id)

    status, ci = api.call(
        "POST", f"/api/guard/shifts/{shift['id']}/clock-in",
        {"lat": site_row["lat"], "lng": site_row["lng"]}, token=guard_token,
    )
    assert status == 200, ci
    status, co = api.call(
        "POST", f"/api/guard/shifts/{shift['id']}/clock-out",
        {"lat": site_row["lat"], "lng": site_row["lng"]}, token=guard_token,
    )
    assert status == 200, co
    return g


def _other_site(api, admin_token, name, client_name):
    status, s = api.call(
        "POST", "/api/sites",
        {"name": name, "client_name": client_name, "address": "2 Test St",
         "lat": -37.8200, "lng": 144.9700, "geofence_radius": 200, "billing_rate": 40},
        token=admin_token,
    )
    assert status in (200, 201), s
    return s


def test_guard_quiet_on_client_and_nowhere_else_appears_in_report(api, admin_token, db_path, site):
    guard = _complete_shift(api, admin_token, db_path, "Audit Guard Stale", "audit-stale@bos-tests.local",
                             site["id"], _weeks_ago(10))

    status, rows = api.call(
        "GET", f"/api/guards/client-inactivity-report?client_name={quote(site['client_name'])}&weeks=8",
        token=admin_token,
    )
    assert status == 200, rows
    match = next((r for r in rows if r["id"] == guard["id"]), None)
    assert match is not None, f"expected {guard['id']} in the report, got {rows}"
    assert match["last_client_date"] == _weeks_ago(10)
    assert match["last_other_date"] is None


def test_guard_who_worked_the_client_recently_is_excluded(api, admin_token, db_path, site):
    guard = _complete_shift(api, admin_token, db_path, "Audit Guard Recent", "audit-recent@bos-tests.local",
                             site["id"], _weeks_ago(2))

    status, rows = api.call(
        "GET", f"/api/guards/client-inactivity-report?client_name={quote(site['client_name'])}&weeks=8",
        token=admin_token,
    )
    assert status == 200, rows
    assert all(r["id"] != guard["id"] for r in rows), "a guard who worked 2 weeks ago must not show up under an 8-week cutoff"


def test_guard_active_with_another_client_is_left_alone(api, admin_token, db_path, site):
    other = _other_site(api, admin_token, "Other Test Site", "Other Test Client")
    guard = _complete_shift(api, admin_token, db_path, "Audit Guard Busy Elsewhere", "audit-busy@bos-tests.local",
                             site["id"], _weeks_ago(10))
    # Same guard also worked a different client recently.
    status, shift2 = api.call(
        "POST", "/api/shifts",
        {"guard_id": guard["id"], "site_id": other["id"], "shift_date": _weeks_ago(1), "start_time": "08:00", "end_time": "16:00"},
        token=admin_token,
    )
    assert status in (200, 201), shift2
    status, pub = api.call("POST", "/api/shifts/publish", {"date_from": _weeks_ago(1), "date_to": _weeks_ago(1)}, token=admin_token)
    assert status == 200, pub
    status, login = api.call("POST", "/api/guard/login", {"email": "audit-busy@bos-tests.local", "password": "GuardPass123!"})
    guard_token = login["token"]
    api.call("POST", f"/api/guard/shifts/{shift2['id']}/clock-in", {"lat": other["lat"], "lng": other["lng"]}, token=guard_token)
    api.call("POST", f"/api/guard/shifts/{shift2['id']}/clock-out", {"lat": other["lat"], "lng": other["lng"]}, token=guard_token)

    status, rows = api.call(
        "GET", f"/api/guards/client-inactivity-report?client_name={quote(site['client_name'])}&weeks=8",
        token=admin_token,
    )
    assert status == 200, rows
    assert all(r["id"] != guard["id"] for r in rows), (
        "a guard who's quiet on this client but actively working another one must not be flagged"
    )


def test_guard_who_never_worked_the_client_is_not_included(api, admin_token, site):
    status, g = api.call(
        "POST", "/api/guards",
        {"name": "Audit Guard Unrelated", "phone": "0400000000", "email": "audit-unrelated@bos-tests.local", "base_rate": 30},
        token=admin_token,
    )
    assert status in (200, 201), g

    status, rows = api.call(
        "GET", f"/api/guards/client-inactivity-report?client_name={quote(site['client_name'])}&weeks=8",
        token=admin_token,
    )
    assert status == 200, rows
    assert all(r["id"] != g["id"] for r in rows), "a guard with no history at this client shouldn't appear in its audit"


def test_bulk_deactivate_is_reversible_and_audited(api, admin_token, db_path, site):
    guard = _complete_shift(api, admin_token, db_path, "Audit Guard To Deactivate", "audit-deactivate@bos-tests.local",
                             site["id"], _weeks_ago(10))

    status, result = api.call(
        "POST", "/api/guards/bulk-deactivate",
        {"guard_ids": [guard["id"]], "reason": "test cleanup"}, token=admin_token,
    )
    assert status == 200, result
    assert result["updated"] == 1

    status, all_guards = api.call("GET", "/api/guards/all", token=admin_token)
    assert status == 200
    row = next(g for g in all_guards if g["id"] == guard["id"])
    assert row["active"] == 0

    status, audit_rows = api.call("GET", "/api/audit?include_guard=1", token=admin_token)
    audit_rows = [a for a in audit_rows if a["action"] == "GUARD_DEACTIVATE"]
    assert status == 200
    assert any(guard["id"] in a["details"] for a in audit_rows)

    # Reversible: a normal guard edit can bring them straight back.
    status, reactivated = api.call("PUT", f"/api/guards/{guard['id']}", {"active": True}, token=admin_token)
    assert status == 200, reactivated
    assert reactivated["active"] == 1


def test_bulk_deactivate_requires_manager_role(api, guard_with_password):
    _, email, password = guard_with_password
    status, login = api.call("POST", "/api/guard/login", {"email": email, "password": password})
    assert status == 200
    guard_token = login["token"]

    status, body = api.call("POST", "/api/guards/bulk-deactivate", {"guard_ids": ["whatever"]}, token=guard_token)
    assert status in (401, 403), body


# ── Reconcile against an external worked-shift list (e.g. invoices) ────────
# For when the app's own shift history doesn't cover the window an admin
# needs — POST /api/guards/reconcile-by-name takes a pasted list of names
# who are known to have worked recently and reports which active guards
# match none of them. It never writes anything itself; deactivating the
# result goes through the same bulk-deactivate endpoint as the shift-based
# report above.

def test_exact_name_match_is_not_flagged(api, admin_token):
    status, g = api.call(
        "POST", "/api/guards",
        {"name": "Reconcile Exact Match", "phone": "0400000000", "email": "reconcile-exact@bos-tests.local", "base_rate": 30},
        token=admin_token,
    )
    assert status in (200, 201), g

    status, res = api.call(
        "POST", "/api/guards/reconcile-by-name",
        {"worked_names": ["Reconcile Exact Match"]}, token=admin_token,
    )
    assert status == 200, res
    assert any(m["id"] == g["id"] and m["match_type"] == "exact" for m in res["matched"])
    assert all(u["id"] != g["id"] for u in res["unmatched"])


def test_reordered_name_still_matches(api, admin_token):
    status, g = api.call(
        "POST", "/api/guards",
        {"name": "Singh Harkirat", "phone": "0400000000", "email": "reconcile-reorder@bos-tests.local", "base_rate": 30},
        token=admin_token,
    )
    assert status in (200, 201), g

    status, res = api.call(
        "POST", "/api/guards/reconcile-by-name",
        {"worked_names": ["Harkirat Singh"]}, token=admin_token,
    )
    assert status == 200, res
    assert any(m["id"] == g["id"] and m["match_type"] == "same_words" for m in res["matched"])
    assert all(u["id"] != g["id"] for u in res["unmatched"])


def test_guard_with_no_match_anywhere_is_flagged_unmatched(api, admin_token):
    status, g = api.call(
        "POST", "/api/guards",
        {"name": "Nobody Worked This Name", "phone": "0400000000", "email": "reconcile-none@bos-tests.local", "base_rate": 30},
        token=admin_token,
    )
    assert status in (200, 201), g

    status, res = api.call(
        "POST", "/api/guards/reconcile-by-name",
        {"worked_names": ["Completely Different Person"]}, token=admin_token,
    )
    assert status == 200, res
    assert any(u["id"] == g["id"] for u in res["unmatched"])
    assert all(m["id"] != g["id"] for m in res["matched"])


def test_worked_name_with_no_guard_record_is_reported(api, admin_token):
    status, res = api.call(
        "POST", "/api/guards/reconcile-by-name",
        {"worked_names": ["Totally Unknown Person Xyz"]}, token=admin_token,
    )
    assert status == 200, res
    assert "Totally Unknown Person Xyz" in res["not_found_names"]


def test_reconcile_requires_manager_role(api, guard_with_password):
    _, email, password = guard_with_password
    status, login = api.call("POST", "/api/guard/login", {"email": email, "password": password})
    assert status == 200
    guard_token = login["token"]

    status, body = api.call(
        "POST", "/api/guards/reconcile-by-name",
        {"worked_names": ["Whoever"]}, token=guard_token,
    )
    assert status in (401, 403), body


def test_reconcile_rejects_empty_list(api, admin_token):
    status, body = api.call("POST", "/api/guards/reconcile-by-name", {"worked_names": []}, token=admin_token)
    assert status == 400, body
