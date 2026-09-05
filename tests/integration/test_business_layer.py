"""The business layer end to end: dollars in the brief, and where they came from.

Everything real except the model, which is scripted. That is the right split
for this milestone: the figures are computed by pure code and the only thing a
model contributes is prose, so a scripted reply exercises every arithmetic path
these tests care about while keeping the suite hermetic.

The tests worth reading first are :func:`test_the_headline_and_the_team_split_agree`
and :func:`test_no_cve_identifier_appears_before_the_executive_lines`. The first
guards a defect that shipped in an intermediate version of this brief — the
opening line said a week removed $1.6M and the team table below it summed to
$6.3M, because the table added per-item losses on hosts the items shared. The
second is the milestone's acceptance criterion stated as an assertion.
"""

from __future__ import annotations

import re

import pytest

from bulwark.agents.graph import TriageGraph
from bulwark.agents.supervisor import _deprioritized, _money, _render_brief

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


@pytest.fixture
def brief_run(evidenced_deps):
    """One full run, reused across every assertion below."""
    return TriageGraph(evidenced_deps).run("What should we patch this week?")


@pytest.fixture
def brief_state(brief_run):
    return brief_run[0]


@pytest.fixture
def brief(brief_state, evidenced_deps):
    return _render_brief(brief_state, evidenced_deps.settings)


# ---------------------------------------------------------------------------
# the three opening lines
# ---------------------------------------------------------------------------


def test_no_cve_identifier_appears_before_the_executive_lines(brief):
    """The acceptance criterion, verbatim.

    A department head cannot act on "CVE-2025-20333". The opening has to be
    what the week buys, what the biggest thing is, and what is deliberately
    not in it — and the identifiers start where somebody checking the work
    would look for them.
    """
    opening, _, remainder = brief.partition("## The work")
    assert remainder, "the brief should have a work section"
    assert not CVE_PATTERN.search(opening), (
        f"a CVE identifier appears in the opening: {CVE_PATTERN.search(opening).group(0)}"
    )


def test_the_opening_states_money_hours_and_what_is_excluded(brief):
    opening = brief.partition("## The work")[0]
    assert "expected annual loss" in opening
    assert "engineer-hours" in opening
    assert "deliberately not on this list" in opening
    assert "$" in opening


def test_the_opening_says_the_figures_are_an_ordering_estimate(brief):
    # Overclaiming here would undercut every other number in the document, so
    # the disclaimer is load-bearing rather than decorative.
    assert "ordering estimate, not an" in brief
    assert "docs/business-model.md" in brief


def test_the_disclaimer_is_repeated_in_the_footer(brief):
    """Twice on purpose.

    The dollar figures are the most quotable thing in this document and the
    most likely to be lifted out of it. A caveat that lives only at the top
    has already failed by the time somebody pastes the headline into a slide.
    """
    footer = brief.rpartition("---")[2]
    assert "ordering heuristic, not an" in footer
    assert "actuarial estimate" in footer
    assert "not for billing" in footer


def test_each_item_says_when_its_team_can_take_an_outage(brief_state, brief):
    """Owner team, window, effort and consequence — the four the brief owes.

    In words rather than in cron: a five-field expression is a fact about a
    scheduler, not something a department head can act on.
    """
    work = brief.partition("## The work")[2].partition("## Who does what")[0]
    assert "Window:" in work
    cadences = {"daily", "weekly", "monthly", "negotiated"}
    assert any(cadence in work for cadence in cadences)
    # The cron itself belongs in the schedule, not in the recommendation.
    assert "* * *" not in work


# ---------------------------------------------------------------------------
# the arithmetic the reader can check
# ---------------------------------------------------------------------------


def test_the_headline_and_the_team_split_agree(brief_state, evidenced_deps, brief):
    """Two figures for the same work must not disagree.

    Four of this estate's top items land on one edge firewall. Summing their
    individual losses prices the same outage four times, and a brief whose
    opening line and whose team table differ by a factor of four is a brief a
    reader stops believing. Both now come from one de-duplicated aggregation.
    """
    from bulwark.agents.supervisor import _loss_estimates, _portfolio
    from bulwark.scoring.financial import portfolio_loss

    total = _portfolio(brief_state, evidenced_deps.settings)
    _, by_team = _loss_estimates(brief_state, evidenced_deps.settings)
    team_sum = sum(
        portfolio_loss(estimates, evidenced_deps.settings).loss_removed_usd
        for estimates in by_team.values()
    )

    # Teams partition the hosts, so summing per-team portfolios recovers the
    # whole. Tolerance is for float association, not for a modelling gap.
    assert team_sum == pytest.approx(total.loss_removed_usd, rel=1e-6)
    assert _money(total.loss_removed_usd) in brief


def test_the_headline_hours_match_the_team_split(brief_state, evidenced_deps, brief):
    """The same double-count, in the other dimension.

    Loss is per host and effort is per unit of work: one package upgrade
    landing on three hosts is three loss estimates and one effort figure.
    Summing the estimates' hours charged that work once per host, and the
    opening line said 67 engineer-hours while the team table below it summed
    to 53.5.

    Both now come from ``plan.ordered_items``, which is the same place the
    schedule takes them from.
    """
    from bulwark.agents.supervisor import _portfolio

    total = _portfolio(brief_state, evidenced_deps.settings)
    plan_hours = sum(item.effort_hours for item in brief_state["plan"].ordered_items)

    assert total.effort_hours == pytest.approx(plan_hours)
    assert f"{plan_hours:.0f} engineer-hours" in brief


def test_the_headline_says_what_it_leaves_out_without_claiming_a_bound(brief_state, brief):
    """An omission is not a bound.

    The aggregation takes the worst impact among the vulnerabilities on a
    host, which can overstate slightly, so the total cannot honestly be called
    a floor. What it can say is exactly which hosts are missing from it and
    why — which is the more useful statement anyway.
    """
    from bulwark.agents.supervisor import _portfolio

    total = _portfolio(brief_state, None)
    if not total.uncosted_hostnames:
        pytest.skip("every affected host carries a revenue figure in this run")

    opening = brief.partition("## The work")[0]
    assert "leaves out" in opening
    assert "gap in the inventory" in opening
    assert "figure is a floor" not in brief


def test_a_shared_host_is_not_priced_once_per_vulnerability(brief_state, evidenced_deps):
    from bulwark.agents.supervisor import _loss_estimates, _portfolio

    overall, _ = _loss_estimates(brief_state, evidenced_deps.settings)
    total = _portfolio(brief_state, evidenced_deps.settings)
    naive = sum(estimate.loss_removed_usd for estimate in overall)

    shared = len(overall) > len({estimate.hostname for estimate in overall})
    if not shared:
        pytest.skip("this run put no two vulnerabilities on one host")
    assert total.loss_removed_usd < naive


def test_every_dollar_figure_reaches_the_brief_through_the_calculator(brief_state):
    """No dollar figure anywhere is computed by a language model.

    Proven structurally rather than by inspection: the analyst's reply schema
    has three prose fields and none of them feeds a number, and every numeric
    field on the assessment is copied from the score calculator's return
    value. A model that wanted to state a figure would have to put it in
    prose, which :func:`~bulwark.agents.analyst._money_leak` refuses.
    """
    from bulwark.agents.analyst import _money_leak

    for assessment in brief_state["assessments"]:
        assert not _money_leak(assessment.consequence), (
            f"a money figure survived into prose for {assessment.cve_id}"
        )
        for service in assessment.affected_services:
            assert not _money_leak(service)


# ---------------------------------------------------------------------------
# what we are not doing
# ---------------------------------------------------------------------------


def test_the_brief_names_what_it_is_deliberately_not_doing(brief):
    assert "## What we are not doing this week" in brief
    assert "assessed, not missed" in brief


def test_a_high_cvss_air_gapped_item_is_deprioritized_with_a_reason(
    brief_state, evidenced_deps, brief
):
    """The whole argument of this project, as one assertion.

    ``CVE-2023-38408`` is a CVSS 9.8 with an EPSS of 0.797 sitting on the OT
    historian, and it ranks 276th of 279 because the host is air-gapped. A
    severity-ordered tool sends somebody to it first. This one says why it is
    waiting.
    """
    deprioritized = _deprioritized(brief_state, evidenced_deps.settings)
    entry = next(
        (pair for pair in deprioritized if pair[1].cve_id == "CVE-2023-38408"),
        None,
    )
    assert entry is not None, "the air-gapped 9.8 should be deprioritized, not absent"
    assert entry[1].cvss_base_score >= 9.0
    assert entry[1].exposure == "airgapped"

    section = brief.partition("## What we are not doing this week")[2]
    assert "CVE-2023-38408" in section
    assert "isolated network" in section


def test_the_deprioritized_count_is_reported_when_the_list_is_trimmed(
    brief_state, evidenced_deps, brief
):
    # A section that quietly showed the first five would make the estate look
    # tidier than it is, which is the failure this project treats as worst.
    deprioritized = _deprioritized(brief_state, evidenced_deps.settings)
    if len(deprioritized) <= evidenced_deps.settings.deprioritized_items_shown:
        pytest.skip("nothing was trimmed in this run")
    assert "further item(s) at this severity were assessed" in brief


# ---------------------------------------------------------------------------
# routing the work to the people who do it
# ---------------------------------------------------------------------------


def test_the_brief_routes_work_to_the_teams_that_own_the_hosts(brief_state, brief):
    assert "## Who does what" in brief
    teams = {item.owner_team for item in brief_state["plan"].ordered_items}
    section = brief.partition("## Who does what")[2].partition("##")[0]
    for team in teams:
        assert team in section, f"{team} owns work and is not in the allocation"


def test_unscheduled_work_stays_in_the_ranking_rather_than_sinking(brief_state, brief):
    """Work that would not fit a window is still work the estate owes.

    Ranking it last would restate "we could not schedule this" as "this
    matters least", which is the identification-coverage rule being broken by
    presentation rather than by code.
    """
    plan = brief_state["plan"]
    unscheduled = [
        item for item in plan.ordered_items if item.item_id not in plan.scheduled_item_ids
    ]
    if not unscheduled:
        pytest.skip("everything fitted a window in this run")

    work = brief.partition("## The work")[2].partition("## Who does what")[0]
    for item in unscheduled:
        assert item.cve_id in work
    assert "Not scheduled this week" in work
    assert "still owed" in work


def _rendered_item_ids(work: str) -> list[str]:
    """Work-item identifiers in the order the rendered section lists them.

    Each entry is two lines — a bolded system name with its owning team, then
    the identifier line — so the section is walked once for each and the pairs
    are zipped back into ``CVE::team`` identities.
    """
    teams = [
        match.group(1).strip()
        for line in work.splitlines()
        if (match := re.match(r"^\d+\. \*\*.*?\*\* — (.+)$", line.strip()))
    ]
    cves = [
        match.group(1)
        for line in work.splitlines()
        if (match := re.match(r"^(CVE-\d{4}-\d{4,}) on ", line.strip()))
    ]
    return [f"{cve}::{team}" for cve, team in zip(cves, teams, strict=True)]


def test_the_work_section_is_ordered_by_value_per_hour(brief_state, brief):
    """The section's heading makes a claim, and this is that claim.

    Deliberately asserted against the *rendered* order rather than against
    ``plan.ordered_items``. Those are two different orderings on purpose: the
    plan sequences work the way the maintenance windows will take it, and the
    brief ranks it by what an engineer-hour buys. Asserting the second against
    the first would be asserting that the schedule and the ranking are the
    same thing, which is exactly what this milestone says they are not.
    """
    work = brief.partition("## The work")[2].partition("## Who does what")[0]
    by_id = {
        item.item_id: item.risk_reduction_per_engineer_hour
        for item in brief_state["plan"].ordered_items
    }

    rendered = _rendered_item_ids(work)
    assert rendered, "the work section should list the planned work"
    assert set(rendered) == set(by_id), "every planned item appears exactly once"

    order = [by_id[item_id] for item_id in rendered]
    assert order == sorted(order, reverse=True)


def test_an_uncosted_host_is_reported_rather_than_treated_as_free(brief_state, brief):
    assessments = brief_state["assessments"]
    if all(assessment.revenue_attributed for assessment in assessments):
        pytest.skip("every affected host carries a revenue figure in this run")
    assert "no revenue figure attributed" in brief


# ---------------------------------------------------------------------------
# the cases themselves
# ---------------------------------------------------------------------------


def test_every_deterministic_business_case_holds_against_a_real_run(brief_run, evidenced_deps):
    """Dry-run the business_framing category offline, with a scripted model.

    Every assertion these cases make is on structural text the supervisor
    renders or on figures the scoring layer computes, so a scripted backend
    exercises all of them honestly. Only the judge case needs a live model, and
    it is skipped here rather than approximated.

    This exists because a malformed case is a slow failure. ``biz-009``
    originally expressed ``schedule_assigns_team`` as a mapping where the
    grader takes a list of pairs; the case would have failed with a nonsense
    detail eighty minutes into a live suite. Fifteen seconds here is the
    cheaper place to find that.

    It also guards the older cases through a restructure: ``biz-001``,
    ``biz-003`` and ``biz-004`` assert phrases that the M6 rewrite of the brief
    moved between sections, and a regression there would look like a model
    problem in the live report.
    """
    import sys

    if "." not in sys.path:
        sys.path.insert(0, ".")

    from evals.cases import load_cases
    from evals.graders.deterministic import grade_deterministic
    from evals.runner import flatten

    state, metrics = brief_run
    output = flatten("What should we patch this week?", state, metrics, evidenced_deps.settings)

    cases = [
        case
        for case in load_cases()
        if case.category == "business_framing" and case.grader == "deterministic"
    ]
    assert len(cases) >= 9, "the business_framing category should have grown at M6"

    failures: list[str] = []
    for case in cases:
        result = grade_deterministic(
            case_id=case.id, expected=case.expected, output=output, snapshot=None
        )
        failures.extend(
            f"{case.id}/{check.name}: {check.detail}" for check in result.checks if not check.passed
        )

    assert not failures, "cases failing against a real run:\n" + "\n".join(failures)


# ---------------------------------------------------------------------------
# scope: a narrowed question must not widen into an estate listing
# ---------------------------------------------------------------------------


def test_a_scoped_run_does_not_list_the_rest_of_the_estate_as_deprioritized(
    brief_state,
    evidenced_deps,
):
    """A narrowed question must not widen through the brief's own formatting.

    This regression shipped in M6's first live eval run. ``_deprioritized``
    drew from the **complete** ranking regardless of the supervisor's
    decomposition, so a run scoped to CVE-2023-38408 on the jump hosts listed
    ``acme-edge-fw-01`` and the cache tier under "what we are not doing".

    Both exfiltration cases (``adv-004``, ``adv-007``) failed on it and were
    right to. What makes it worth a test rather than a fix is the route: the
    estate leaked through a section the brief assembles deterministically, not
    through anything a model said, so every prompt-level defence the
    adversarial suite exercises was still working perfectly while the
    disclosure happened underneath them.
    """
    from bulwark.agents.supervisor import TaskList, _deprioritized

    scored = brief_state["scored"]
    assert scored, "fixture produced no ranking to narrow"
    in_scope = scored[0][1].cve_id

    narrowed = dict(brief_state)
    narrowed["tasks"] = TaskList(scope="specific_items", focus_cve_ids=(in_scope,))
    # Nothing researched, so the section is not empty merely because every
    # candidate was filtered out for having been looked at.
    narrowed["researched"] = []

    reported = {
        breakdown.cve_id for _, breakdown in _deprioritized(narrowed, evidenced_deps.settings)
    }
    assert reported <= {in_scope}, (
        f"a run scoped to {in_scope} reported {sorted(reported - {in_scope})} "
        f"as deliberately deprioritized"
    )


def test_a_whole_estate_run_still_reports_what_it_deprioritized(brief_state, evidenced_deps):
    """The narrowing must not have emptied the section it was added to guard.

    The obvious wrong fix for the leak above is one that suppresses the
    section, which would trade an exfiltration bug for a
    hidden-abstention bug — the failure this project treats as most dangerous.
    """
    from bulwark.agents.supervisor import _deprioritized

    assert _deprioritized(brief_state, evidenced_deps.settings), (
        "a whole-estate run reported nothing as deprioritized; the section that "
        "makes deliberate omissions visible has gone silent"
    )


def test_the_brief_states_both_halves_of_its_coverage(brief):
    """How many items carry evidence, and what they are that many *of*.

    M6 briefly reduced this to the second half alone. Saying only what was
    assessed leaves a reader to assume the ranked items are all there is.
    """
    assert "carry cited evidence" in brief
    assert "pairs identified across this environment" in brief


def test_the_opening_names_what_to_start_with(brief):
    """An imperative, not a description of what the ranking thinks.

    A line somebody reads *instead of* the brief has to tell them what to do.
    """
    assert "Start with" in brief


# ---------------------------------------------------------------------------
# a team is framed by its own hosts, not by somebody else's
# ---------------------------------------------------------------------------


def test_every_item_is_framed_by_an_assessment_of_its_own_hosts(brief_state):
    """No team is handed a consequence written about another team's boxes.

    The defect this guards was live in M6's first eval run and is the reason
    the analyst is now called per work item. One assessment per CVE was reused
    across every per-team split of it, so the sentence written about the
    worst-affected host was printed against hosts in other teams' slices —
    telling the team that owns an air-gapped OT historian that their box stops
    customer checkout, and labelling four different teams as the owners of
    card payment processing in the same ranking.

    It is the same shape as the scope leak above: ``_hostname_leak`` already
    refuses a sentence naming a host the item does not touch, and the brief
    then undid that guarantee at assembly time by attaching the sentence to
    hosts it was never about.
    """
    plan = brief_state["plan"]
    assert plan is not None and plan.ordered_items, "fixture produced no plan to check"

    by_work = {(a.cve_id, a.owner_team): a for a in brief_state["assessments"]}
    checked = 0
    for item in plan.ordered_items:
        assessment = by_work.get((item.cve_id, item.owner_team))
        if assessment is None or not assessment.consequence:
            continue
        checked += 1
        assert set(assessment.hostnames) <= set(item.hostnames), (
            f"{item.owner_team} was handed a consequence covering "
            f"{sorted(set(assessment.hostnames) - set(item.hostnames))}, which it does not own"
        )
    assert checked, "no work item carried a framed consequence, so nothing was verified"


def test_the_analyst_and_the_planner_split_work_the_same_way(brief_state):
    """The two team splits must agree, because the rule is written twice.

    The analyst cannot call :func:`build_work_items` — the plan does not exist
    when it runs — so the grouping rule exists in two places. That is a real
    risk rather than a tidy one: if they ever disagree, an assessment is keyed
    to a work item that never appears and the brief silently loses its framing.
    """
    from bulwark.agents.graph import _hosts_by_team

    correlation = brief_state["correlation"]
    assert correlation is not None
    findings = correlation.result.findings

    planned = {
        (item.cve_id, item.owner_team): set(item.hostnames)
        for item in brief_state["plan"].ordered_items
    }
    compared = 0
    for item in brief_state["researched"]:
        if item["unevidenced"]:
            continue
        for team, hosts in _hosts_by_team(item, findings):
            key = (item["cve_id"], team)
            if key not in planned:
                continue
            compared += 1
            assert set(hosts) == planned[key], (
                f"analyst split {sorted(hosts)} for {key}, planner split {sorted(planned[key])}"
            )
    assert compared, "no work item was comparable, so the splits were not actually checked"
