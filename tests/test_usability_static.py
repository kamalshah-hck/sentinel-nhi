"""Static usability checks (heuristic self-check, 2026-12-22).

These pin the friction fixes from the Nielsen-style heuristic evaluation
of the dashboard. They are code-side checks only: no participant
usability testing has been done, and these tests do not replace it.
"""
from pathlib import Path

import pytest

from sentinel_nhi.workspace_pages import PAGES, render_page

STATIC = Path(__file__).parent.parent / "sentinel_nhi" / "static"
SHELL = (STATIC / "index.html").read_text(encoding="utf-8")
GOVERNANCE = (STATIC / "governance.js").read_text(encoding="utf-8")
PAGES_HTML = {path: render_page(path) for path in PAGES}


def test_sign_in_explains_demo_and_where_to_start():
    assert "Trying the synthetic demo?" in SHELL
    assert "labelled SYNTHETIC DEMO DATA" in SHELL
    assert "start on Inventory, then review open items under Findings" in SHELL


@pytest.mark.parametrize("path,marker", [
    ("/", "Start here: every monitored machine identity"),
    ("/workspace/findings", "Triage open items here"),
    ("/workspace/least-privilege", "A draft is only a proposal"),
    ("/workspace/risk", "means evidence is missing, not that the identity is safe"),
    ("/workspace/activity", "Saved activity evidence"),
    ("/workspace/anomalies", "Experimental only"),
])
def test_each_page_states_its_purpose(path, marker):
    assert marker in PAGES_HTML[path]


def test_findings_page_explains_approve_keep_open_and_suppression():
    page = PAGES_HTML["/workspace/findings"]
    assert "accepts the changed" in page and "new approved baseline" in page
    assert "Keep open" in page
    assert "does not fix it" in page  # suppression caveat


def test_nav_label_matches_page_title():
    for path, html in PAGES_HTML.items():
        assert ">Admin<" not in html
        assert ">Administration<" in html


def test_clear_filters_controls_wired():
    assert 'id="clear-inventory-filters"' in PAGES_HTML["/"]
    assert 'id="clear-finding-filters"' in PAGES_HTML["/workspace/findings"]
    assert 'el("clear-finding-filters")?.addEventListener' in GOVERNANCE
    assert 'el("clear-inventory-filters")?.addEventListener' in GOVERNANCE
    assert 'el("finding-filters").reset()' in GOVERNANCE
    assert 'el("directory-form").reset()' in GOVERNANCE


def test_empty_states_give_a_next_step():
    assert "Clear the filters above to see every identity" in GOVERNANCE
    assert "Clear the filters above, or use Sync saved evidence" in GOVERNANCE
    permissions = PAGES_HTML["/workspace/permissions"]
    assert "re-seed the synthetic demo, then reload this page" in permissions
    assert "Import CloudTrail activity" in SHELL
    assert "Identities unavailable — reload the page" in SHELL


def test_permissions_page_does_not_claim_real_aws_roles():
    # In the synthetic demo these are fixtures, not real AWS roles.
    assert "These are real AWS roles" not in PAGES_HTML["/workspace/permissions"]
    assert "generated fixtures, labelled above" in PAGES_HTML[
        "/workspace/permissions"]


def test_disabled_buttons_explain_why():
    permissions = PAGES_HTML["/workspace/permissions"]
    assert permissions.count(
        "Enabled once a lab role with a collected policy is selected") == 2


def test_consequential_actions_ask_for_confirmation():
    # Baseline approval, drift approval, suppression, accepting a
    # triage risk: exactly these four.
    assert GOVERNANCE.count("window.confirm(") == 4
    assert "Accept this risk?" in GOVERNANCE
    assert "Approve this identity's current permissions as its baseline?" \
        in GOVERNANCE
    assert 'formValue(form, "decision") === "Approve"' in GOVERNANCE
    assert "Approve this drift?" in GOVERNANCE
    assert "It stays unfixed and reappears when suppression ends" in GOVERNANCE
    # Confirmations state the AWS boundary honestly.
    assert GOVERNANCE.count("does not change anything in AWS") == 2


def test_busy_and_success_feedback():
    for label in ("Approving baseline…", "Recording decision…",
                  "Suppressing…", "Syncing…"):
        assert label in GOVERNANCE
    assert "Baseline approved. Future scans are compared" in GOVERNANCE
    assert "Validating…" in SHELL


def test_findings_triage_summary_counts_open_and_severe():
    assert "finding(s) shown" in GOVERNANCE
    assert "open Critical/High — triage those first" in GOVERNANCE


def test_candidate_review_states_read_only_and_not_applied():
    assert "Validate draft policy (read-only AWS checks)" in SHELL
    assert "does not apply the candidate or change any AWS permission" in SHELL
    assert "Download tested candidate policy JSON (not applied)" in SHELL
    assert "Run AWS policy checks" not in SHELL
