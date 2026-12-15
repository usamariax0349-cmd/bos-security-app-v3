"""Mobile-viewport layout fixes for the admin Guards tab: the weekly
availability grid used to sit above the guard list with no way to collapse
it, and the Licences/Compliance table's 8 columns only fit by scrolling
sideways — both made "checking guards" on a phone awkward. Neither changes
desktop behavior (both are gated behind a max-width media query), so these
tests run at a narrow viewport on purpose.
"""
from datetime import datetime

from conftest import ADMIN_EMAIL, ADMIN_PASSWORD


def test_availability_collapses_by_default_on_mobile_and_can_expand(browser, server, admin_token):
    ctx = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
    page = ctx.new_page()
    page.goto(server, wait_until="networkidle")
    page.click("text=Admin Login")
    page.fill("#login-email", ADMIN_EMAIL)
    page.fill("#login-pass", ADMIN_PASSWORD)
    page.click('button[onclick="doLogin()"]')
    page.wait_for_timeout(1500)

    page.click('button[data-abn="more"]')
    page.wait_for_timeout(300)
    page.click('.abn-more-row[data-tab="guards"]')
    page.wait_for_timeout(800)

    assert page.evaluate("getComputedStyle(document.getElementById('avail-body')).display") == "none", (
        "the availability grid should start collapsed on a narrow screen, not push the guard list down"
    )

    page.click("#avail-toggle-btn")
    page.wait_for_timeout(300)
    assert page.evaluate("getComputedStyle(document.getElementById('avail-body')).display") == "block"
    assert "Hide" in page.inner_text("#avail-toggle-btn")

    page.click("#avail-toggle-btn")
    page.wait_for_timeout(300)
    assert page.evaluate("getComputedStyle(document.getElementById('avail-body')).display") == "none"

    ctx.close()


def test_availability_stays_expanded_on_desktop(browser, server, admin_token):
    """The collapse behavior is mobile-only — a desktop-width session should
    see the availability grid exactly as before, with no toggle button."""
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.goto(server, wait_until="networkidle")
    page.click("text=Admin Login")
    page.fill("#login-email", ADMIN_EMAIL)
    page.fill("#login-pass", ADMIN_PASSWORD)
    page.click('button[onclick="doLogin()"]')
    page.wait_for_timeout(1500)

    page.click("#org-trigger")
    page.wait_for_timeout(300)
    page.click('.tab-dropdown-item[data-tab="guards"]')
    page.wait_for_timeout(800)

    assert page.evaluate("getComputedStyle(document.getElementById('avail-body')).display") != "none"
    assert page.evaluate("getComputedStyle(document.getElementById('avail-toggle-btn')).display") == "none"

    ctx.close()


def test_compliance_table_stacks_into_cards_on_mobile(browser, server, admin_token, guard_with_password):
    guard_id, email, password = guard_with_password

    ctx = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
    page = ctx.new_page()
    page.goto(server, wait_until="networkidle")
    page.click("text=Admin Login")
    page.fill("#login-email", ADMIN_EMAIL)
    page.fill("#login-pass", ADMIN_PASSWORD)
    page.click('button[onclick="doLogin()"]')
    page.wait_for_timeout(1500)

    page.click('button[data-abn="more"]')
    page.wait_for_timeout(300)
    page.click('.abn-more-row[data-tab="guards"]')
    page.wait_for_timeout(800)

    page.click(".gd-list-item:has-text('Test Guard')")
    page.wait_for_timeout(500)
    for s in page.query_selector_all("#gd-detail-panel .gd-subtab-btn"):
        if "Compliance" in s.inner_text():
            s.click()
            break
    page.wait_for_timeout(600)

    assert page.evaluate("getComputedStyle(document.querySelector('.gd-comp-table thead')).display") == "none", (
        "column headers should be hidden in favor of per-field labels once stacked"
    )
    wrap_width = page.evaluate("document.querySelector('.gd-comp-table').closest('.tbl-wrap').getBoundingClientRect().width")
    table_scroll_width = page.evaluate("document.querySelector('.gd-comp-table').scrollWidth")
    assert table_scroll_width <= wrap_width + 1, (
        f"compliance table ({table_scroll_width}px) should fit its wrapper ({wrap_width}px) without horizontal scroll"
    )
    # Every data cell should carry a label now that the header row is hidden.
    labels = page.eval_on_selector_all(
        ".gd-comp-table tbody tr:first-child td", "els => els.map(e => e.getAttribute('data-label'))"
    )
    assert all(labels), f"every compliance cell needs a data-label for the mobile card view, got {labels}"

    ctx.close()
