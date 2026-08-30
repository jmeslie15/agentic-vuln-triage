"""The ticket draft: what it writes, what it refuses, and what it cannot reach.

Two of these tests are unusual and both are deliberate.

``test_the_module_has_no_network_client`` reads the module's own imports. The
promise that this project will never file into a real tracker is a promise
about code that does not exist, and the only way to keep such a promise is to
check for the code. A comment saying "do not add an HTTP client here" is a
comment; a test that fails when somebody does is a decision.

``test_nothing_is_drafted_without_an_approval`` duplicates a guarantee the
graph already makes structurally. That is on purpose: the graph's wiring and
this refusal are two independent mechanisms protecting the same property, and
the property is the one the whole milestone is about.
"""

from __future__ import annotations

import ast
from datetime import UTC, datetime
from pathlib import Path

import pytest

from bulwark.agents.approval import ApprovalDecision, Decision
from bulwark.agents.planner import RemediationPlan, ScheduledWindow, UnscheduledWork, WorkItem
from bulwark.agents.state import ResearchedItem
from bulwark.config import Settings
from bulwark.tools import ticket_draft
from bulwark.tools.ticket_draft import (
    UnapprovedDraftError,
    build_tickets,
    render_draft,
    write_draft,
)

#: Anything that could put a ticket somewhere other than a local file.
_NETWORK = frozenset(
    {
        "http",
        "httpx",
        "requests",
        "urllib",
        "urllib3",
        "socket",
        "smtplib",
        "ftplib",
        "aiohttp",
        "psycopg",
        "jira",
        "atlassian",
        "github",
        "slack_sdk",
        "boto3",
    }
)


def _work(cve_id="CVE-2021-44228", team="payments", hours=3.0):
    return WorkItem(
        cve_id=cve_id,
        owner_team=team,
        hostnames=("acme-pay-01", "acme-pay-02"),
        effort_hours=hours,
        risk_score=88.0,
        remediation_type="patch_available",
        maintenance_window="0 2 * * 2",
    )


def _plan(items=None, unscheduled=()):
    items = items or [_work()]
    start = datetime(2026, 8, 4, 2, 0, tzinfo=UTC)
    return RemediationPlan(
        windows=(
            ScheduledWindow(
                starts_at=start,
                ends_at=start,
                owner_team=items[0].owner_team,
                items=tuple(items),
            ),
        ),
        unscheduled=tuple(unscheduled),
        order=tuple(item.item_id for item in items),
    )


def _researched(cve_id="CVE-2021-44228"):
    return ResearchedItem(
        cve_id=cve_id,
        hostnames=["acme-pay-01"],
        pair_id=f"{cve_id}@acme-pay-01",
        claim="Log4j before 2.15.0 executes code from attacker-controlled LDAP endpoints.",
        citations=[("GHSA-jfh8#summary", "https://github.com/advisories/GHSA-jfh8")],
        risk_score=88.0,
        exposure="internet",
        business_tier="critical",
        in_kev=True,
        epss_probability=0.97,
        cvss_base_score=10.0,
        unevidenced=False,
    )


@pytest.fixture
def approval():
    return ApprovalDecision(
        decision=Decision.APPROVED,
        decided_at=datetime(2026, 8, 22, 9, 0, tzinfo=UTC),
    )


@pytest.fixture
def draft_settings(tmp_path: Path) -> Settings:
    return Settings(ticket_draft_dir=tmp_path / "out", langfuse_export_enabled=False)


# ---------------------------------------------------------------------------
# What it cannot reach
# ---------------------------------------------------------------------------


def test_the_module_has_no_network_client():
    tree = ast.parse(Path(ticket_draft.__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    assert not imported & _NETWORK, f"{sorted(imported & _NETWORK)} can leave this machine"


def test_nothing_is_drafted_without_an_approval(draft_settings):
    with pytest.raises(UnapprovedDraftError, match="rejected"):
        write_draft(
            _plan(),
            request="What should we patch this week?",
            decision=ApprovalDecision(decision=Decision.REJECTED, reason="change freeze"),
            settings=draft_settings,
        )

    assert not draft_settings.ticket_draft_dir.exists(), "a refusal must not leave a file"


# ---------------------------------------------------------------------------
# What it writes
# ---------------------------------------------------------------------------


def test_a_ticket_carries_what_somebody_needs_to_act_on_it():
    tickets = build_tickets(_plan(), researched=[_researched()])

    assert len(tickets) == 1
    rendered = tickets[0].render()
    for expected in (
        "CVE-2021-44228",
        "payments",
        "acme-pay-01, acme-pay-02",
        "Tuesday 04 August 2026",
        "3.0 engineer-hours",
        "GHSA-jfh8#summary",
    ):
        assert expected in rendered


def test_unscheduled_work_becomes_a_ticket_too():
    # Work with no window is work somebody has to negotiate a window for. It
    # is a task with an owner and a cost, and omitting it is how the estate
    # quietly looks smaller than it is.
    entry = UnscheduledWork(
        item=_work("CVE-2020-3580", team="network-engineering"), reason="no window"
    )
    tickets = build_tickets(_plan(unscheduled=[entry]))

    assert [ticket.cve_id for ticket in tickets] == ["CVE-2021-44228", "CVE-2020-3580"]
    assert tickets[1].scheduled is False
    assert "no window" in tickets[1].render()


def test_a_ticket_with_no_citation_says_so_rather_than_showing_an_empty_heading():
    # Only evidenced work reaches the plan, so this should be impossible. An
    # empty heading would read as a formatting slip; this reads as something
    # to report.
    rendered = build_tickets(_plan())[0].render()

    assert "do not action this ticket, report it" in rendered


def test_the_draft_names_the_decision_the_request_and_what_was_missed(approval):
    document = render_draft(
        build_tickets(_plan(), researched=[_researched()]),
        request="What should we patch this week?",
        decision=approval,
        gaps=("one host was never assessed",),
        run_id="abcd1234efgh",
    )

    assert "What should we patch this week?" in document
    assert "approved at 2026-08-22 09:00 UTC" in document
    assert "one host was never assessed" in document
    # The whole trace identifier, not the shortened one the filename uses: it
    # is how somebody finds this run in the trace history.
    assert "`abcd1234efgh`" in document
    assert "filed nowhere" in document


def test_an_edited_draft_leads_with_what_the_reviewer_changed(approval):
    document = render_draft(
        build_tickets(_plan()),
        request="What should we patch this week?",
        decision=approval,
        changes=("CVE-2020-3580::network-engineering was booked for Tuesday and removed",),
    )

    assert "What the reviewer changed" in document
    assert document.index("What the reviewer changed") < document.index("## Remediate")


def test_a_run_with_nothing_to_do_still_produces_a_readable_draft(approval):
    document = render_draft([], request="anything", decision=approval)

    assert "Tickets** — 0" in document
    assert "What this run could not do" in document


def test_the_file_lands_in_the_configured_directory_and_sorts_by_time(
    draft_settings,
    approval,
):
    drafted = write_draft(
        _plan(),
        request="What should we patch this week?",
        decision=approval,
        settings=draft_settings,
        researched=[_researched()],
        run_id="abcd1234efgh",
    )

    assert drafted.path.parent == draft_settings.ticket_draft_dir
    assert drafted.path.name == "tickets-20260822T090000Z-abcd1234.md"
    assert drafted.path.read_text(encoding="utf-8").startswith("# Remediation tickets")
    assert drafted.effort_hours == 3.0
