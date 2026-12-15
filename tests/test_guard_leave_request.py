"""Guards previously had no way to go on leave for more than a single day
at a time without an admin stepping in — "My Availability" only supported
tapping one day at a time (Available/Partial/Unavailable), and the only
range-capable path was the admin-only /api/guards/<id>/leave endpoint.

These tests cover the new guard-facing self-service range endpoints
(GET/POST /api/guard/leave, DELETE /api/guard/leave/<id>) and the UI flow
that drives them ("My Availability" -> "Request time off (multiple days)").
"""
import time
from datetime import datetime, timedelta

from conftest import ADMIN_EMAIL, ADMIN_PASSWORD, set_guard_password


def _future_date(days):
    return (datetime.now() + timedelta(days=days)).strftime("%Y-%m-%d")


def _guard_login(api, email, password):
    status, login = api.call("POST", "/api/guard/login", {"email": email, "password": password})
    assert status == 200, login
    return login["token"]


def test_guard_can_submit_a_long_leave_range_as_one_record(api, admin_token, guard_with_password):
    guard_id, email, password = guard_with_password
    guard_token = _guard_login(api, email, password)
    start, end = _future_date(5), _future_date(40)

    status, created = api.call(
        "POST", "/api/guard/leave",
        {"start_date": start, "end_date": end, "notes": "Annual leave"},
        token=guard_token,
    )
    assert status == 201, created
    assert created["start_date"] == start and created["end_date"] == end
    assert created["leave_type"] == "Fixed Leave"

    status, rows = api.call("GET", "/api/guard/leave", token=guard_token)
    assert status == 200
    assert len(rows) == 1, "a single range submission must create exactly one record, not one per day"
    assert rows[0]["id"] == created["id"]


def test_submitting_an_overlapping_range_replaces_rather_than_duplicates(api, admin_token, guard_with_password):
    guard_id, email, password = guard_with_password
    guard_token = _guard_login(api, email, password)

    status, first = api.call(
        "POST", "/api/guard/leave",
        {"start_date": _future_date(10), "end_date": _future_date(20)},
        token=guard_token,
    )
    assert status == 201, first

    # A second, wider range that overlaps the first should absorb it, not
    # sit alongside it as a stale duplicate.
    start2, end2 = _future_date(8), _future_date(25)
    status, second = api.call(
        "POST", "/api/guard/leave",
        {"start_date": start2, "end_date": end2},
        token=guard_token,
    )
    assert status == 201, second

    status, rows = api.call("GET", "/api/guard/leave", token=guard_token)
    assert status == 200
    assert len(rows) == 1, f"overlapping range should replace the earlier record, got {rows}"
    assert rows[0]["start_date"] == start2 and rows[0]["end_date"] == end2


def test_end_date_before_start_date_is_rejected(api, guard_with_password):
    guard_id, email, password = guard_with_password
    guard_token = _guard_login(api, email, password)
    status, body = api.call(
        "POST", "/api/guard/leave",
        {"start_date": _future_date(10), "end_date": _future_date(5)},
        token=guard_token,
    )
    assert status >= 400, body


def test_guard_can_cancel_their_own_leave_but_not_anothers(api, admin_token, guard_with_password, db_path):
    guard_id, email, password = guard_with_password
    guard_token = _guard_login(api, email, password)

    other_email = f"guard-{int(time.time()*1000)}-b@bos-tests.local"
    status, other_guard = api.call(
        "POST", "/api/guards",
        {"name": "Second Test Guard", "phone": "0400000001", "email": other_email, "base_rate": 30},
        token=admin_token,
    )
    assert status in (200, 201), other_guard
    other_password = "OtherGuardPass123!"
    set_guard_password(db_path, other_guard["id"], other_password, email=other_email)
    other_token = _guard_login(api, other_email, other_password)

    status, created = api.call(
        "POST", "/api/guard/leave",
        {"start_date": _future_date(5), "end_date": _future_date(6)},
        token=guard_token,
    )
    assert status == 201, created
    leave_id = created["id"]

    # The other guard can't cancel this guard's leave by guessing its id.
    status, body = api.call("DELETE", f"/api/guard/leave/{leave_id}", token=other_token)
    assert status == 404, body

    status, rows = api.call("GET", "/api/guard/leave", token=guard_token)
    assert len(rows) == 1, "a failed cancel attempt by another guard must not remove the record"

    status, body = api.call("DELETE", f"/api/guard/leave/{leave_id}", token=guard_token)
    assert status == 200, body

    status, rows = api.call("GET", "/api/guard/leave", token=guard_token)
    assert rows == []


def test_leave_request_is_visible_in_the_weekly_availability_grid(api, admin_token, guard_with_password):
    guard_id, email, password = guard_with_password
    guard_token = _guard_login(api, email, password)
    start, end = _future_date(3), _future_date(10)
    status, created = api.call(
        "POST", "/api/guard/leave", {"start_date": start, "end_date": end}, token=guard_token
    )
    assert status == 201, created

    status, avail = api.call(
        "GET", f"/api/guard/availability?date_from={start}&date_to={end}", token=guard_token
    )
    assert status == 200, avail
    assert len(avail["leave"]) == 1
    assert avail["leave"][0]["start_date"] == start and avail["leave"][0]["end_date"] == end


def test_guard_can_submit_leave_request_via_ui(browser, server, admin_token, guard_with_password):
    guard_id, email, password = guard_with_password

    ctx = browser.new_context(viewport={"width": 390, "height": 844})
    page = ctx.new_page()
    page.goto(server, wait_until="networkidle")
    page.fill("#glogin-email", email)
    page.fill("#glogin-pass", password)
    page.click('button[onclick="guardDoLogin()"]')
    page.wait_for_timeout(1200)

    page.click('button[onclick="startAvailabilityFlow()"]')
    page.wait_for_timeout(600)
    assert page.is_visible("#step-availability")

    page.click('button[onclick="startLeaveRequestFlow()"]')
    page.wait_for_timeout(400)
    assert page.is_visible("#step-leave-request")

    start, end = _future_date(5), _future_date(40)
    page.fill("#glv-start", start)
    page.fill("#glv-end", end)
    page.fill("#glv-notes", "Family trip")
    page.click('button[onclick="submitLeaveRequest()"]')
    page.wait_for_timeout(800)

    list_html = page.inner_html("#glv-list")
    assert "Family trip" in list_html

    ctx.close()
