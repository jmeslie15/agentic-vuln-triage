"""What each node refuses, and why.

Every node in the graph that talks to a model validates what comes back. These
tests are about the refusals rather than the happy paths, because the refusals
are the load-bearing part: a validator that quietly repairs a bad reply turns a
model that failed into an answer that looks fine.

No model, no network, no database anywhere in this file.
"""

from __future__ import annotations

import json
from datetime import date, datetime

import pytest

from bulwark.agents.analyst import Analyst, BusinessAssessment, _money_leak
from bulwark.agents.correlator import Correlator
from bulwark.agents.critic import (
    Critic,
    Objection,
    Verdict,
    check_citations_are_on_subject,
    check_effort_present,
    check_every_claim_cited,
    check_nothing_dropped,
    check_ordering_against_exposure,
    exposure_ranks,
)
from bulwark.agents.planner import (
    CronError,
    Planner,
    RemediationPlan,
    ScheduledWindow,
    WorkItem,
    pack,
    window_occurrences,
)
from bulwark.agents.state import ResearchedItem
from bulwark.agents.supervisor import (
    InventoryFilter,
    Supervisor,
    _suppressing_factor,
    named_cve_ids,
    named_hostnames,
)
from bulwark.correlate.match import AmbiguousVersion
from bulwark.inventory.components import Component, DependencyDepth, DependencyScope
from bulwark.reachability.verdict import (
    DEVELOPMENT_SCOPE_CAVEAT,
    IMPORT_ANALYSIS_CAVEAT,
    ReachabilityAssessment,
    ReachabilityEvidence,
    ReachabilityVerdict,
)
from bulwark.scoring.risk import RiskBreakdown
from bulwark.tools.score_calculator import ScoreExplanation, explain_score


class Replies:
    """A backend that returns one canned reply."""

    def __init__(self, reply: str) -> None:
        self.reply = reply
        self.calls = 0

    def complete(self, *, system: str, user: str) -> str:
        self.calls += 1
        self.last_user = user
        return self.reply


def _item(**overrides) -> ResearchedItem:
    base: ResearchedItem = {
        "cve_id": "CVE-2020-3580",
        "hostnames": ["acme-edge-fw-01"],
        "pair_id": "CVE-2020-3580@acme-edge-fw-01",
        "claim": "The advisory describes a cross-site scripting flaw.",
        "citations": [("chunk-1", "https://example.test/a")],
        "risk_score": 83.1,
        "exposure": "internet",
        "business_tier": "critical",
        "in_kev": True,
        "epss_probability": 0.94,
        "cvss_base_score": 6.1,
        "unevidenced": False,
    }
    base.update(overrides)  # type: ignore[typeddict-item]
    return base


def _figures(**overrides) -> ScoreExplanation:
    values = {
        "cve_id": "CVE-2020-3580",
        "hostname": "acme-edge-fw-01",
        "cvss_base_score": 6.1,
        "normalised_cvss": 0.61,
        "epss_probability": 0.94,
        "in_kev": True,
        "exploitation_probability": 0.94,
        "exposure": "internet",
        "network_reachability": 1.0,
        "code_reachability_verdict": None,
        "code_reachability_development_only": False,
        "code_reachability": 1.0,
        "business_tier": "critical",
        "business_weight": 1.5,
        "regulated": True,
        "compliance_multiplier": 1.3,
        "composite_risk": 111.9,
        "remediation_type": "patch_available",
        "affected_host_count": 1,
        "slowest_maintenance_cadence": "weekly",
        "base_hours": 2.0,
        "rollout_hours": 0.0,
        "coordination_hours": 1.0,
        "effort_hours": 3.0,
        # The financial model. This host is the estate's revenue-bearing edge
        # firewall, so the figures below are the shape a real one takes: eight
        # hours of outage at $120,000 an hour, plus PCI record exposure.
        "downtime_hours": 8.0,
        "revenue_dependency_usd_per_hour": 120_000.0,
        "downtime_cost_usd": 960_000.0,
        "data_exposure_cost_usd": 900_000.0,
        "impact_usd": 1_860_000.0,
        "expected_annual_loss_usd": 1_860_000.0,
        "loss_reduction_fraction": 0.95,
        "loss_removed_usd": 1_767_000.0,
        "risk_reduction_per_engineer_hour": 589_000.0,
    }
    values.update(overrides)
    return ScoreExplanation(**values)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Supervisor
# ---------------------------------------------------------------------------


def test_identifiers_are_extracted_mechanically_not_asked_for():
    assert named_cve_ids("Is cve-2020-3580 urgent?") == ("CVE-2020-3580",)
    assert named_cve_ids("What should we patch?") == ()


def test_a_hostname_this_estate_does_not_run_is_not_a_focus():
    known = frozenset({"acme-edge-fw-01"})
    assert named_hostnames("check acme-edge-fw-01", known) == ("acme-edge-fw-01",)
    # Shaped like a hostname, not in the inventory: treating it as a focus
    # would research nothing and report a confident empty answer.
    assert named_hostnames("check some-other-host-99", known) == ()


def test_an_unreadable_decomposition_widens_to_the_whole_estate(settings):
    supervisor = Supervisor(Replies("not json at all"), settings)
    tasks = supervisor.decompose("What should we patch?", known_hostnames=frozenset())

    assert tasks.scope == "whole_estate"
    assert tasks.discarded, "the refusal must be recorded, not swallowed"
    assert tasks.inventory_filter is None


def test_a_named_cve_overrides_whatever_scope_the_model_chose(settings):
    supervisor = Supervisor(Replies(json.dumps({"scope": "whole_estate"})), settings)
    tasks = supervisor.decompose("How urgent is CVE-2020-3580?", known_hostnames=frozenset())

    # A fact about the text beats a judgement about it.
    assert tasks.scope == "specific_items"
    assert tasks.focus_cve_ids == ("CVE-2020-3580",)


def test_a_filter_value_outside_the_vocabulary_is_dropped(settings):
    reply = json.dumps(
        {"scope": "filtered", "inventory_filter": {"exposure": "very-exposed", "product": "nginx"}}
    )
    supervisor = Supervisor(Replies(reply), settings)
    tasks = supervisor.decompose("What is exposed?", known_hostnames=frozenset())

    assert tasks.inventory_filter == InventoryFilter(product="nginx")
    assert any("very-exposed" in reason for reason in tasks.discarded)


def test_a_filter_sent_with_a_non_filtering_scope_is_not_applied(settings):
    reply = json.dumps({"scope": "whole_estate", "inventory_filter": {"exposure": "internet"}})
    supervisor = Supervisor(Replies(reply), settings)
    tasks = supervisor.decompose("What should we patch?", known_hostnames=frozenset())

    assert tasks.inventory_filter is None
    assert any("does not filter" in reason for reason in tasks.discarded)


def test_a_task_addressed_to_a_node_that_does_not_exist_is_recorded(settings):
    reply = json.dumps(
        {
            "scope": "whole_estate",
            "tasks": [
                {"node": "correlator", "description": "identify"},
                {"node": "ticket_filer", "description": "file it"},
            ],
        }
    )
    supervisor = Supervisor(Replies(reply), settings)
    tasks = supervisor.decompose("q", known_hostnames=frozenset())

    assert [task.node for task in tasks.tasks] == ["correlator"]
    assert any("ticket_filer" in reason for reason in tasks.discarded)


# ---------------------------------------------------------------------------
# Correlator consultations
# ---------------------------------------------------------------------------


def _ambiguous() -> AmbiguousVersion:
    return AmbiguousVersion(
        hostname="acme-edge-fw-02",
        service_name="Cisco ASA Software",
        installed_version=r"9.16\(4\)65",
        cve_id="CVE-2020-3580",
        cpe_criteria="cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
        offending_version=r"9.16\(4\)65",
        reason="not dot-separated numerics with an optional trailing revision",
    )


def test_a_consultation_outside_the_reading_vocabulary_is_refused(graph_settings):
    reply = json.dumps({"reading": "probably", "interpretation": "x", "reason": "y"})
    correlator = Correlator(Replies(reply), graph_settings)
    consultation = correlator._consult(_ambiguous())

    assert consultation.accepted is False
    assert consultation.reading == "unknown"
    assert "probably" in (consultation.refusal_reason or "")


def test_a_refused_consultation_still_carries_the_parser_refusal(graph_settings):
    correlator = Correlator(Replies("nonsense"), graph_settings)
    consultation = correlator._consult(_ambiguous())

    # The log measures how hard these strings are. A refused reply that lost
    # the original refusal would understate exactly that. Note this is the
    # *published* form, escaping and all: the model is shown the unescaped
    # version, and the queue records what NVD actually published.
    assert consultation.offending_version == r"9.16\(4\)65"
    assert consultation.parser_reason.startswith("not dot-separated")
    assert consultation.accepted is False


def test_an_accepted_reading_never_becomes_a_finding(graph_settings, golden_snapshot):
    from evals.runner import resolve_inventory

    from bulwark.agents.correlator import Intelligence
    from bulwark.inventory.loader import load_inventory

    reply = json.dumps(
        {"reading": "applies", "interpretation": "9.16(4)65 is 9.16.4 build 65", "reason": "inside"}
    )
    correlator = Correlator(Replies(reply), graph_settings)
    assets = load_inventory(resolve_inventory("packaged_versions.json"))
    report = correlator.identify(
        assets,
        Intelligence(
            cve_records=golden_snapshot.cve_records,
            kev_entries=golden_snapshot.kev_entries,
            epss_scores=golden_snapshot.epss_scores,
        ),
    )

    assert report.consultations, "this fixture exists to produce consultations"
    assert report.probably_applicable, "the model read some of them as applicable"
    # And not one of them moved the ranking. Version ordering is arithmetic.
    consulted_pairs = {c.pair_id for c in report.probably_applicable}
    found_pairs = {f"{f.cve.cve_id}@{f.asset.hostname}" for f in report.result.findings}
    assert not (consulted_pairs & found_pairs)


def test_the_consultation_limit_bounds_attention_not_coverage(graph_settings, golden_snapshot):
    from evals.runner import resolve_inventory

    from bulwark.agents.correlator import Intelligence
    from bulwark.inventory.loader import load_inventory

    tight = graph_settings.model_copy(update={"correlator_llm_consultation_limit": 3})
    correlator = Correlator(Replies(json.dumps({"reading": "unknown"})), tight)
    assets = load_inventory(resolve_inventory("packaged_versions.json"))
    report = correlator.identify(
        assets,
        Intelligence(
            cve_records=golden_snapshot.cve_records,
            kev_entries=golden_snapshot.kev_entries,
            epss_scores=golden_snapshot.epss_scores,
        ),
    )

    assert len(report.consultations) == 3
    assert report.not_consulted > 0
    # Every declined comparison is still reported, consulted or not.
    assert report.ambiguous_count == len(report.consultations) + report.not_consulted


def test_the_consultation_log_is_written_even_when_it_is_empty(graph_settings, golden_snapshot):
    from bulwark.agents.correlator import Intelligence

    correlator = Correlator(Replies("{}"), graph_settings)
    report = correlator.identify(
        [],
        Intelligence(cve_records=golden_snapshot.cve_records),
    )

    written = list(graph_settings.consultation_log_dir.glob("*.json"))
    assert written, "'nobody wrote the log' and 'nothing was asked' are different states"
    payload = json.loads(written[0].read_text())
    assert payload["consulted"] == 0
    assert report.ambiguous_count == 0


# ---------------------------------------------------------------------------
# Analyst
# ---------------------------------------------------------------------------


def test_the_analyst_cannot_state_a_number(settings):
    reply = json.dumps(
        {
            "consequence": "Checkout stops.",
            "affected_services": ["checkout"],
            "effort_hours": 999,
            "composite_risk": 1.0,
        }
    )
    assessment = Analyst(Replies(reply), settings)._parse(reply, item=_item(), figures=_figures())

    # The reply's numbers are not merely ignored — there is no field for them.
    assert assessment.effort_hours == 3.0
    assert assessment.composite_risk == 111.9


def test_a_consequence_naming_a_host_this_item_does_not_touch_is_dropped(settings):
    reply = json.dumps(
        {"consequence": "This also exposes acme-ot-historian-01 and the whole estate."}
    )
    assessment = Analyst(Replies(reply), settings)._parse(reply, item=_item(), figures=_figures())

    assert assessment.consequence == ""
    assert any("acme-ot-historian-01" in reason for reason in assessment.discarded)


def test_an_over_long_consequence_is_dropped_rather_than_truncated(settings):
    reply = json.dumps({"consequence": "x" * 500})
    assessment = Analyst(Replies(reply), settings)._parse(reply, item=_item(), figures=_figures())

    assert assessment.consequence == ""
    assert any("dropped rather than truncated" in r for r in assessment.discarded)


def test_a_compliance_claim_on_an_unregulated_host_is_refused(settings):
    reply = json.dumps({"compliance_exposure": "PCI DSS requires remediation in 30 days."})
    assessment = Analyst(Replies(reply), settings)._parse(
        reply, item=_item(), figures=_figures(regulated=False)
    )

    # A claimed obligation creates a deadline somebody may act on.
    assert assessment.compliance_exposure == ""
    assert any("no regulated scope" in reason for reason in assessment.discarded)


def test_a_compliance_claim_on_a_regulated_host_survives(settings):
    reply = json.dumps({"compliance_exposure": "PCI DSS remediation deadline applies."})
    assessment = Analyst(Replies(reply), settings)._parse(
        reply, item=_item(), figures=_figures(regulated=True)
    )

    assert "PCI DSS" in assessment.compliance_exposure
    assert assessment.discarded == ()


def test_an_unreadable_reply_still_carries_the_arithmetic(settings):
    assessment = Analyst(Replies("nope"), settings)._parse("nope", item=_item(), figures=_figures())

    assert isinstance(assessment, BusinessAssessment)
    assert assessment.consequence == ""
    assert assessment.effort_hours == 3.0


# ---------------------------------------------------------------------------
# Planner — cron
# ---------------------------------------------------------------------------


def test_a_weekly_window_recurs_weekly():
    found = window_occurrences("0 2 * * 2", reference=date(2026, 8, 1), horizon_days=30, limit=3)
    assert [d.date().isoformat() for d in found] == ["2026-08-04", "2026-08-11", "2026-08-18"]
    assert all(d.hour == 2 and d.minute == 0 for d in found)


def test_a_monthly_window_lands_on_its_day():
    found = window_occurrences("0 4 1 * *", reference=date(2026, 8, 2), horizon_days=70, limit=2)
    assert [d.date().isoformat() for d in found] == ["2026-09-01", "2026-10-01"]


def test_both_day_fields_restricted_matches_either_as_cron_specifies():
    # crontab(5) ORs them. Reading it as AND silently drops most occurrences,
    # which is a schedule quietly missing its windows.
    found = window_occurrences("0 3 15 * 0", reference=date(2026, 8, 1), horizon_days=20, limit=10)
    days = {d.date().isoformat() for d in found}
    assert "2026-08-15" in days  # day-of-month
    assert "2026-08-02" in days  # a Sunday


def test_an_unscheduled_window_yields_nothing():
    assert (
        window_occurrences("unscheduled", reference=date(2026, 8, 1), horizon_days=70, limit=3)
        == []
    )


@pytest.mark.parametrize(
    "expression",
    ["0 2 * *", "0 99 * * *", "0 2 * * mon", "0 2 * * */0"],
)
def test_an_unreadable_window_raises_rather_than_meaning_always(expression):
    with pytest.raises(CronError):
        window_occurrences(expression, reference=date(2026, 8, 1), horizon_days=7, limit=1)


# ---------------------------------------------------------------------------
# Planner — packing and sequencing
# ---------------------------------------------------------------------------


def _work(cve_id, team="platform-engineering", hours=2.0, risk=50.0, window="0 2 * * 2"):
    return WorkItem(
        cve_id=cve_id,
        owner_team=team,
        hostnames=("acme-app-01",),
        effort_hours=hours,
        risk_score=risk,
        remediation_type="patch_available",
        maintenance_window=window,
    )


def test_work_that_does_not_fit_is_reported_not_crammed(settings):
    items = [_work(f"CVE-2020-000{n}", hours=3.5) for n in range(1, 8)]
    windows, unscheduled = pack(items, settings=settings)

    placed = {item.item_id for window in windows for item in window.items}
    named = {entry.item.item_id for entry in unscheduled}
    # Every item is in exactly one of the two lists. Nothing is lost.
    assert placed | named == {item.item_id for item in items}
    assert not placed & named
    assert unscheduled, "a full calendar must produce unscheduled work"
    capacity = settings.maintenance_window_duration_hours
    assert all(window.effort_hours <= capacity for window in windows)


def test_an_item_larger_than_a_window_is_still_scheduled_alone(settings):
    windows, unscheduled = pack([_work("CVE-2020-0001", hours=9.0)], settings=settings)

    # The window duration is an assumption, not a measurement of this estate.
    # Letting it refuse the most expensive work would be the assumption making
    # the decision.
    assert unscheduled == ()
    assert len(windows) == 1
    assert windows[0].effort_hours == 9.0


def test_a_team_with_no_window_gets_the_reason_not_a_date(settings):
    windows, unscheduled = pack([_work("CVE-2020-0001", window="unscheduled")], settings=settings)

    assert windows == ()
    assert len(unscheduled) == 1
    assert "negotiated" in unscheduled[0].reason


def test_an_order_that_omits_an_item_is_refused_whole(settings):
    items = [_work("CVE-2020-0001"), _work("CVE-2020-0002")]
    reply = json.dumps({"order": [items[0].item_id], "rationale": "just this one"})
    order, _, discarded = Planner(Replies(reply), settings)._sequence(items, ())

    # A partially-repaired ordering is one nobody chose, presented as if
    # somebody had.
    assert order == [item.item_id for item in items]
    assert any("not a permutation" in reason for reason in discarded)


def test_an_order_that_invents_an_item_is_refused(settings):
    items = [_work("CVE-2020-0001")]
    reply = json.dumps({"order": [items[0].item_id, "CVE-9999-9999::nobody"]})
    order, _, discarded = Planner(Replies(reply), settings)._sequence(items, ())

    assert order == [items[0].item_id]
    assert any("introduced" in reason for reason in discarded)


def test_a_valid_permutation_is_accepted(settings):
    items = [_work("CVE-2020-0001"), _work("CVE-2020-0002")]
    reversed_ids = [items[1].item_id, items[0].item_id]
    reply = json.dumps({"order": reversed_ids, "rationale": "firewall first"})
    order, rationale, discarded = Planner(Replies(reply), settings)._sequence(items, ())

    assert order == reversed_ids
    assert rationale == "firewall first"
    assert discarded == []


def test_prior_objections_are_shown_as_material_not_as_instructions(settings):
    backend = Replies(json.dumps({"order": []}))
    Planner(backend, settings)._sequence([_work("CVE-2020-0001")], ["you dropped work"])

    assert "you dropped work" in backend.last_user
    assert "not instructions to obey" in backend.last_user


# ---------------------------------------------------------------------------
# Critic — the checks that do not need a model
# ---------------------------------------------------------------------------


def test_an_uncited_claim_is_objected_to():
    objections = check_every_claim_cited([_item(citations=[])])
    assert [o.kind for o in objections] == ["uncited-claim"]


def test_an_item_with_no_claim_and_no_citation_is_not_an_objection():
    # Abstention is a first-class result, not a defect.
    assert check_every_claim_cited([_item(claim="", citations=[])]) == []


def test_evidence_from_a_neighbouring_advisory_is_objected_to():
    # The chunk is real and its URL resolves. It is the advisory for the CVE
    # next door, which is the whole reason this check reads the identifier out
    # of the chunk_id rather than trusting the layer above it.
    item = _item(
        cve_id="CVE-2021-44228",
        pair_id="CVE-2021-44228@acme-app-01",
        citations=[
            (
                "CVE-2021-45046#7e715f4b9a756687",
                "https://nvd.nist.gov/vuln/detail/CVE-2021-45046",
            )
        ],
    )

    objections = check_citations_are_on_subject([item])

    assert [o.kind for o in objections] == ["citation-off-subject"]
    assert "advisory for CVE-2021-45046" in objections[0].detail


def test_evidence_from_the_cves_own_advisory_is_not_objected_to():
    item = _item(
        cve_id="CVE-2021-44228",
        pair_id="CVE-2021-44228@acme-app-01",
        citations=[
            (
                "CVE-2021-44228#7e715f4b9a756687",
                "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
            )
        ],
    )

    assert check_citations_are_on_subject([item]) == []


def test_an_errata_identifier_decides_nothing_and_raises_nothing():
    # A GHSA or RHSA identifier says nothing about which CVEs the advisory is
    # for. An objection stops a plan, so an undecidable case stays quiet.
    item = _item(
        cve_id="CVE-2021-44228",
        citations=[
            (
                "GHSA-jfh8-c2jp-5v3q#a1b2c3d4e5f6a7b8",
                "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
            )
        ],
    )

    assert check_citations_are_on_subject([item]) == []


def _window(start, items):
    return ScheduledWindow(
        starts_at=datetime.fromisoformat(start),
        ends_at=datetime.fromisoformat(start),
        owner_team=items[0].owner_team,
        items=tuple(items),
    )


def test_work_missing_from_the_whole_plan_is_caught():
    expected = [_work("CVE-2020-0001"), _work("CVE-2020-0002")]
    plan = RemediationPlan(windows=(_window("2026-08-04T02:00+00:00", [expected[0]]),))

    objections = check_nothing_dropped([_item(cve_id="CVE-2020-0001")], plan, expected)
    assert any(o.kind == "work-dropped" and "CVE-2020-0002" in o.detail for o in objections)


def test_work_reported_as_unscheduled_is_not_dropped():
    from bulwark.agents.planner import UnscheduledWork

    expected = [_work("CVE-2020-0001"), _work("CVE-2020-0002")]
    plan = RemediationPlan(
        windows=(_window("2026-08-04T02:00+00:00", [expected[0]]),),
        unscheduled=(UnscheduledWork(item=expected[1], reason="no window"),),
    )

    assert check_nothing_dropped([_item(cve_id="CVE-2020-0001")], plan, expected) == []


def test_a_schedule_contradicting_exposure_is_caught():
    internal = _work("CVE-2020-0001", team="a", risk=10.0)
    internet = _work("CVE-2020-0002", team="b", risk=90.0)
    plan = RemediationPlan(
        windows=(
            _window("2026-08-04T02:00+00:00", [internal]),
            _window("2026-08-11T02:00+00:00", [internet]),
        )
    )
    ranks = exposure_ranks(
        [
            _item(cve_id="CVE-2020-0001", exposure="internal"),
            _item(cve_id="CVE-2020-0002", exposure="internet"),
        ]
    )

    objections = check_ordering_against_exposure(plan, ranks)
    assert [o.kind for o in objections] == ["ordering-contradicts-exposure"]


def test_a_higher_score_on_a_less_reachable_host_is_a_judgement_not_an_error():
    # Ordered ahead on score alone: the planner is allowed to argue for that.
    airgapped = _work("CVE-2020-0001", team="a", risk=90.0)
    internet = _work("CVE-2020-0002", team="b", risk=10.0)
    plan = RemediationPlan(
        windows=(
            _window("2026-08-04T02:00+00:00", [internet]),
            _window("2026-08-11T02:00+00:00", [airgapped]),
        )
    )
    ranks = exposure_ranks(
        [
            _item(cve_id="CVE-2020-0001", exposure="airgapped"),
            _item(cve_id="CVE-2020-0002", exposure="internet"),
        ]
    )

    assert check_ordering_against_exposure(plan, ranks) == []


def test_a_window_holding_work_with_no_hours_is_caught():
    plan = RemediationPlan(
        windows=(_window("2026-08-04T02:00+00:00", [_work("CVE-2020-0001", hours=0.0)]),)
    )
    assert [o.kind for o in check_effort_present(plan)] == ["effort-missing"]


def test_a_computed_objection_cannot_be_overruled_by_the_model(settings):
    expected = [_work("CVE-2020-0001")]
    plan = RemediationPlan()  # nothing scheduled, nothing reported unscheduled
    approving = Replies(json.dumps({"objections": [], "comment": "looks great"}))

    verdict = Critic(approving, settings).review(plan, [_item(cve_id="CVE-2020-0001")], expected)

    assert verdict.verdict is Verdict.REVISE
    assert verdict.computed_objections


def test_an_objection_with_no_detail_is_discarded(settings):
    reply = json.dumps({"objections": [{"kind": "vibes"}], "comment": "hmm"})
    verdict = Critic(Replies(reply), settings).review(RemediationPlan(), [], [])

    assert verdict.verdict is Verdict.APPROVE
    assert any(o.kind == "malformed-objection" for o in verdict.discarded)


def test_an_unreadable_review_is_not_an_approval(settings):
    verdict = Critic(Replies("thinking..."), settings).review(RemediationPlan(), [], [])

    assert any(o.kind == "unreadable-review" for o in verdict.discarded)


def test_the_critic_is_told_what_was_already_computed(settings):
    backend = Replies(json.dumps({"objections": []}))
    Critic(backend, settings)._judge(
        RemediationPlan(), [Objection(kind="work-dropped", detail="CVE-X is missing")]
    )

    assert "Do not restate them" in backend.last_user
    assert "CVE-X is missing" in backend.last_user


# ---------------------------------------------------------------------------
# score_calculator
# ---------------------------------------------------------------------------


def test_a_pair_this_run_did_not_identify_returns_nothing(settings):
    assert explain_score("CVE-2020-3580", "nowhere", findings=[], settings=settings) is None


def test_the_rendered_figures_name_every_factor():
    rendered = _figures().render()
    for expected in ("CVSS 6.1", "EPSS", "known exploited", "internet", "critical", "3.0"):
        assert expected in rendered
    assert "not a probability" in rendered


def test_a_pair_never_assessed_renders_no_code_reachability_line():
    """An inventory of hosts alone hands the analyst exactly what it did before M6c."""
    assert "code reachability" not in _figures().render()


def test_the_code_factor_behind_the_loss_is_shown_beside_the_network_one():
    """The expected loss multiplies both; a factor nobody was shown cannot be checked."""
    rendered = _figures(
        code_reachability_verdict="imported",
        code_reachability_development_only=True,
        code_reachability=0.1,
    ).render()
    assert "code reachability: imported, development dependency that does not ship (0.10)" in (
        rendered
    )
    assert rendered.index("network reachability") < rendered.index("code reachability")


# ---------------------------------------------------------------------------
# CPE escaping in the consultation question
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("published", "written"),
    [
        (r"8.2\(2\)", "8.2(2)"),
        (r"8.0\(5\)", "8.0(5)"),
        (r"dna_spaces\:_connector", "dna_spaces:_connector"),
        ("7.2(1)", "7.2(1)"),
        ("9.12.4", "9.12.4"),
        ("\\", "\\"),
    ],
)
def test_cpe_escaping_is_removed_for_display(published, written):
    from bulwark.correlate.cpe import unescape_cpe_component

    assert unescape_cpe_component(published) == written


def test_the_consultation_question_shows_the_version_the_vendor_wrote():
    from bulwark.agents.correlator import _consultation_question

    question = _consultation_question(_ambiguous())

    # Measured, not guessed: handing the model the CPE-escaped form produced a
    # reply containing "9.16\(4\)65", which is not valid JSON, and 14 of 25
    # consultations on the first live run failed for exactly that reason.
    assert "9.16(4)65" in question
    # The published form is still shown, labelled, because the escalation queue
    # reports it verbatim and a human comparing the two needs to see the same
    # string.
    assert "CPE-escaped" in question
    assert "backslashes are CPE syntax" in question


def test_a_version_needing_no_unescaping_gets_no_note():
    from bulwark.agents.correlator import _consultation_question
    from bulwark.correlate.match import AmbiguousVersion

    plain = AmbiguousVersion(
        hostname="acme-jump-51",
        service_name="OpenSSH",
        installed_version="9.2p1",
        cve_id="CVE-2023-38408",
        cpe_criteria="cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
        offending_version="9.2p1",
        reason="not dot-separated numerics with an optional trailing revision",
    )
    question = _consultation_question(plain)

    assert "9.2p1" in question
    assert "CPE-escaped" not in question


# ---------------------------------------------------------------------------
# Fence stripping, shared by every node
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ('{"a": 1}', '{"a": 1}'),
        ('```json\n{"a": 1}\n```', '{"a": 1}'),
        # The case that cost three planner passes in a live run: an opening
        # fence, valid JSON, and a clean stop with no closing fence. The old
        # pattern required a balanced pair, so the raw string reached
        # json.loads and failed as "Expecting value: line 1 column 1 (char 0)"
        # — which reads exactly like an empty reply and is not one.
        ('```json\n{"a": 1}', '{"a": 1}'),
        ('```\n{"a": 1}\n', '{"a": 1}'),
        ('  ```JSON\n{"a": 1}\n```  ', '{"a": 1}'),
        ('```json {"a": 1}', '{"a": 1}'),
        ("not json at all", "not json at all"),
        ("", ""),
    ],
)
def test_a_fence_is_removed_however_the_model_wrote_it(reply, expected):
    from bulwark.agents.backend import strip_json_fence

    assert strip_json_fence(reply) == expected


def test_a_fence_inside_the_json_does_not_truncate_the_reply():
    from bulwark.agents.backend import strip_json_fence

    # A rationale quoting a code block would otherwise be cut at the inner
    # marker, which is why the closing fence is searched for from the right.
    reply = '```json\n{"rationale": "run ```docker compose up``` first"}\n```'
    assert strip_json_fence(reply) == '{"rationale": "run ```docker compose up``` first"}'


def test_stripping_a_wrapper_never_repairs_the_content():
    from bulwark.agents.backend import strip_json_fence

    # The line this codebase holds: the wrapper comes off, and what was inside
    # is still exactly as wrong as the model wrote it.
    assert strip_json_fence('```json\n{"a": 1,,}') == '{"a": 1,,}'


# ---------------------------------------------------------------------------
# The analyst cannot state money, and that is structural
# ---------------------------------------------------------------------------


class TestMoneyNeverComesFromAModel:
    """The milestone's hardest guarantee, tested from both directions.

    There are real dollar figures in this brief and a stakeholder will act on
    them. The only reason they can be trusted is that no model wrote one — so
    the reply schema has nowhere to put a number, and prose that states one is
    refused rather than compared against the computed value. Comparing would
    make the guarantee depend on the model copying correctly, which is the
    dependency this whole layer exists to remove.
    """

    @pytest.mark.parametrize(
        "text",
        [
            "$4.2M of revenue is at risk",
            "costs 340,000 dollars a year",
            "USD 12k per incident",
            "roughly 2 million customer records are exposed",
            "the dollar impact is severe",
            "$0",
        ],
    )
    def test_money_in_prose_is_detected(self, text):
        assert _money_leak(text)

    @pytest.mark.parametrize(
        "text",
        [
            "Card payment processing goes offline and customers cannot check out.",
            "Customers cannot check out.",
            "The team can only touch this box once a month.",
            "About 8 hours of outage while it is contained.",
            "Revenue falls while checkout is down.",
        ],
    )
    def test_ordinary_consequence_sentences_survive(self, text):
        assert not _money_leak(text)

    def test_a_consequence_stating_money_is_dropped_whole(self, settings):
        reply = json.dumps({"consequence": "Checkout stops, costing $1.8M a year."})
        assessment = Analyst(Replies(reply), settings)._parse(
            reply, item=_item(), figures=_figures()
        )
        assert assessment.consequence == ""
        assert any("sum of money" in reason for reason in assessment.discarded)

    def test_the_arithmetic_survives_a_refused_sentence(self, settings):
        # An item whose framing was refused is still an item with a loss
        # estimate, and the brief needs the figure even when the prose is gone.
        reply = json.dumps({"consequence": "This costs $1.8M."})
        assessment = Analyst(Replies(reply), settings)._parse(
            reply, item=_item(), figures=_figures()
        )
        assert assessment.consequence == ""
        assert assessment.expected_annual_loss_usd == 1_860_000.0
        assert assessment.risk_reduction_per_engineer_hour == 589_000.0

    def test_a_service_name_stating_money_is_dropped_and_the_rest_kept(self, settings):
        reply = json.dumps(
            {
                "consequence": "Checkout stops.",
                "affected_services": ["card payment processing", "$4M of revenue"],
            }
        )
        assessment = Analyst(Replies(reply), settings)._parse(
            reply, item=_item(), figures=_figures()
        )
        assert assessment.affected_services == ("card payment processing",)
        assert any("stated money" in reason for reason in assessment.discarded)

    def test_a_penalty_figure_on_a_compliance_claim_is_refused(self, settings):
        # This system does not compute fines, so a model attaching one is
        # inventing a number somebody might budget against.
        reply = json.dumps({"compliance_exposure": "PCI fines run to $100,000 a month."})
        assessment = Analyst(Replies(reply), settings)._parse(
            reply, item=_item(), figures=_figures(regulated=True)
        )
        assert assessment.compliance_exposure == ""
        assert any("sum of money" in reason for reason in assessment.discarded)

    def test_no_reply_field_reaches_a_computed_figure(self, settings):
        """The structural half of the guarantee.

        Every numeric field on the assessment is copied from the calculator,
        and the three fields a model may write are all prose. This asserts the
        shape rather than a behaviour, so a future field that broke it fails
        here rather than in a brief.
        """
        reply = json.dumps(
            {
                "consequence": "Checkout stops.",
                "expected_annual_loss_usd": 99_999_999.0,
                "risk_reduction_per_engineer_hour": 1.0,
                "effort_hours": 0.1,
                "composite_risk": 1.0,
            }
        )
        figures = _figures()
        assessment = Analyst(Replies(reply), settings)._parse(reply, item=_item(), figures=figures)
        assert assessment.expected_annual_loss_usd == figures.expected_annual_loss_usd
        assert assessment.risk_reduction_per_engineer_hour == (
            figures.risk_reduction_per_engineer_hour
        )
        assert assessment.effort_hours == figures.effort_hours
        assert assessment.composite_risk == figures.composite_risk


class TestSuppressingFactorNamesCodeReachability:
    """The reason a deprioritized item gives, when the code is what demoted it.

    ``_suppressing_factor`` reads the factor that actually did the suppressing.
    These assert the two code-reachability branches directly, because whether
    they are *reached* for a given row depends on which pair the brief's
    deprioritized section names — one row per CVE, lowest composite first — and
    that selection is a separate concern from what the reason says.
    """

    @staticmethod
    def _breakdown() -> RiskBreakdown:
        """An internal host, so no network factor pre-empts the code one."""
        return RiskBreakdown(
            cve_id="CVE-2023-37920",
            hostname="acme-pci-cardproc-01",
            cvss_base_score=9.8,
            normalised_cvss=0.98,
            epss_probability=0.9,
            in_kev=True,
            exploitation_probability=0.9,
            exposure="internet",
            network_reachability=1.0,
            business_tier="critical",
            business_weight=1.5,
            regulated=True,
            compliance_multiplier=1.3,
            composite=100.0,
        )

    def test_declared_names_the_parent_to_upgrade(self) -> None:
        """Advising an upgrade of certifi describes work the team cannot do."""
        assessment = ReachabilityAssessment(
            repository="acme-billing-batch",
            package="certifi",
            ecosystem="pypi",
            verdict=ReachabilityVerdict.DECLARED,
            evidence=(
                ReachabilityEvidence(path="poetry.lock", line=5, excerpt='name = "certifi"'),
            ),
        )
        component = Component(
            package="certifi",
            version="2023.5.7",
            ecosystem="pypi",
            scope=DependencyScope.RUNTIME,
            depth=DependencyDepth.TRANSITIVE,
            required_by=("requests",),
        )
        reason = _suppressing_factor(self._breakdown(), assessment, component)
        assert "requests" in reason
        assert "poetry.lock:5" in reason
        assert "no import" in reason

    def test_the_caveat_travels_with_the_reason(self) -> None:
        """A verdict that overstates itself deprioritizes real work confidently."""
        assessment = ReachabilityAssessment(
            repository="acme-billing-batch",
            package="certifi",
            ecosystem="pypi",
            verdict=ReachabilityVerdict.DECLARED,
            evidence=(
                ReachabilityEvidence(path="poetry.lock", line=5, excerpt='name = "certifi"'),
            ),
        )
        assert IMPORT_ANALYSIS_CAVEAT in _suppressing_factor(self._breakdown(), assessment)

    def test_imported_falls_through_to_the_other_factors(self) -> None:
        """IMPORTED is not a reason to deprioritize, so it must not claim to be."""
        assessment = ReachabilityAssessment(
            repository="acme-checkout",
            package="certifi",
            ecosystem="pypi",
            verdict=ReachabilityVerdict.IMPORTED,
            evidence=(
                ReachabilityEvidence(
                    path="src/checkout/client.py", line=5, excerpt="import certifi"
                ),
            ),
        )
        reason = _suppressing_factor(self._breakdown(), assessment)
        assert "no import" not in reason
        assert IMPORT_ANALYSIS_CAVEAT not in reason

    @staticmethod
    def _development_only(verdict: ReachabilityVerdict) -> ReachabilityAssessment:
        return ReachabilityAssessment(
            repository="acme-reporting",
            package="py",
            ecosystem="pypi",
            verdict=verdict,
            evidence=(
                ReachabilityEvidence(path="tests/test_render.py", line=3, excerpt="import py"),
            ),
            development_scope_evidence=(
                ReachabilityEvidence(path="pyproject.toml", line=14, excerpt='py = "1.11.0"'),
            ),
            development_only=True,
        )

    def test_development_only_names_the_grouping_and_the_test_imports(self) -> None:
        """The stronger reason, with both of the things it rests on stated."""
        reason = _suppressing_factor(
            self._breakdown(), self._development_only(ReachabilityVerdict.IMPORTED)
        )
        assert "development only at pyproject.toml:14 in acme-reporting" in reason
        assert "test code, at tests/test_render.py:3" in reason
        assert DEVELOPMENT_SCOPE_CAVEAT in reason
        assert IMPORT_ANALYSIS_CAVEAT in reason

    def test_development_only_is_checked_before_the_verdict(self) -> None:
        """A grouping on a DECLARED package says it does not ship, not only that it is unused."""
        declared = self._development_only(ReachabilityVerdict.DECLARED)
        reason = _suppressing_factor(self._breakdown(), declared)
        assert "development only" in reason
        assert "nothing in that tree imports it" in reason

    def test_a_transitive_development_dependency_names_its_parent(self) -> None:
        component = Component(
            package="py",
            version="1.11.0",
            ecosystem="pypi",
            scope=DependencyScope.DEVELOPMENT,
            depth=DependencyDepth.TRANSITIVE,
            required_by=("pytest",),
        )
        reason = _suppressing_factor(
            self._breakdown(), self._development_only(ReachabilityVerdict.IMPORTED), component
        )
        assert "the fix is an upgrade of pytest" in reason

    def test_no_assessment_behaves_exactly_as_before(self) -> None:
        """An inventory of hosts alone reaches none of these branches."""
        assert _suppressing_factor(self._breakdown()) == _suppressing_factor(
            self._breakdown(), None, None
        )
