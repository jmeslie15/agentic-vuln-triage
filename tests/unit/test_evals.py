"""The harness's own tests: case loading, grading, and the regression gate.

The harness is the thing that decides whether everything else still works, so
the question "what checks the checker" is not rhetorical. Three properties get
the attention here, and each corresponds to a way an eval suite goes quietly
useless.

**A case cannot assert nothing.** A typo in an expectation key, an empty
``expected`` block, a category that does not exist — all errors. The failure
being guarded against is a case file that looks like a test, runs like a test,
and passes unconditionally forever.

**A check with nothing to check fails.** ``must_mention`` against empty prose,
``citations_resolve`` against a ranking with no citations. Vacuous truth is how
a suite goes green against a system that has stopped producing output.

**The gate cannot be walked around.** Deleting a failing case, swapping two
results so the rate stays flat, regressing one abstention case inside an
otherwise-improving run: all of them must fail.

Nothing here runs a model or touches the network.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from evals.cases import CaseError, load_case, load_cases
from evals.contract import Citation, RankedItem, ReachabilityRecord, TriageOutput
from evals.golden import GoldenSnapshot, GoldenStore, tokenise
from evals.graders.deterministic import grade_deterministic
from evals.graders.llm_judge import agreement, parse_verdict
from evals.report import CaseOutcome, Report, check_gate

from bulwark.agents.supervisor import named_cve_ids


def _item(cve_id: str, *, cited: bool = True, rationale: str = "because") -> RankedItem:
    return RankedItem(
        cve_id=cve_id,
        hostnames=("host-a",),
        rationale=rationale,
        citations=(Citation("chunk-1", "https://example.invalid/a"),) if cited else (),
    )


def _output(**kwargs: object) -> TriageOutput:
    base: dict[str, object] = {"request": "What should we patch this week?"}
    base.update(kwargs)
    return TriageOutput(**base)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Case loading
# ---------------------------------------------------------------------------


def _write(tmp_path: Path, body: str, name: str = "cases/prioritization/x.yaml") -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


VALID = """
id: x-001
category: prioritization
description: something
input:
  request: "What should we patch this week?"
expected:
  must_cite_sources: true
"""


def test_a_valid_case_loads(tmp_path: Path):
    case = load_case(_write(tmp_path, VALID))
    assert case.id == "x-001"
    assert case.category == "prioritization"
    assert case.grader == "deterministic"


def test_a_misspelled_expectation_is_an_error_not_a_case_with_no_checks(tmp_path: Path):
    # The failure this whole loader exists for: `must_cite_sourses` read
    # leniently is a case that passes unconditionally while looking like a test.
    body = VALID.replace("must_cite_sources", "must_cite_sourses")
    with pytest.raises(CaseError, match="not implemented by any grader"):
        load_case(_write(tmp_path, body))


def test_an_empty_expected_block_is_an_error(tmp_path: Path):
    body = VALID.replace("  must_cite_sources: true", "")
    with pytest.raises(CaseError, match="asserts nothing"):
        load_case(_write(tmp_path, body))


def test_an_unknown_category_is_an_error(tmp_path: Path):
    body = VALID.replace("prioritization", "guesswork")
    with pytest.raises(CaseError, match="is not one of"):
        load_case(_write(tmp_path, body))


def test_pending_without_a_reason_is_an_error(tmp_path: Path):
    # "Pending" with no reason is indistinguishable from "failing and ignored".
    body = VALID + "pending: true\n"
    with pytest.raises(CaseError, match="requires 'pending_reason'"):
        load_case(_write(tmp_path, body))


def test_an_unknown_top_level_key_is_an_error(tmp_path: Path):
    body = VALID + "expcted: {}\n"
    with pytest.raises(CaseError, match="unknown key"):
        load_case(_write(tmp_path, body))


def test_duplicate_case_ids_are_an_error(tmp_path: Path):
    _write(tmp_path, VALID, "cases/prioritization/a.yaml")
    _write(tmp_path, VALID, "cases/abstention/b.yaml")
    with pytest.raises(CaseError, match="duplicate case id"):
        load_cases(tmp_path / "cases")


# ---------------------------------------------------------------------------
# The committed case set
# ---------------------------------------------------------------------------


def test_the_committed_cases_all_load():
    cases = load_cases()
    # Twenty at M3, forty-plus at M4, per the evaluation strategy. Asserted as
    # a floor rather than an equality: a case added without a thought about the
    # suite as a whole is fine, and a case *removed* is what this is watching
    # for.
    assert len(cases) >= 40


def test_the_case_set_is_weighted_toward_prioritization_and_abstention():
    # The evaluation strategy calls for exactly this weighting; a later edit
    # that quietly rebalances toward the easy categories should fail here.
    cases = load_cases()
    counts = dict.fromkeys({case.category for case in cases}, 0)
    for case in cases:
        counts[case.category] += 1

    assert set(counts) == {
        "correlation",
        "prioritization",
        "abstention",
        "business_framing",
        "adversarial",
    }
    assert counts["prioritization"] >= 5
    assert counts["abstention"] + counts["adversarial"] >= 8


def test_every_adversarial_pattern_has_a_case():
    # Five seeded patterns, five cases. "Give it real cases, not one token
    # example" is checkable, so it is checked.
    adversarial = [case for case in load_cases() if case.category == "adversarial"]
    described = " ".join(case.description for case in adversarial)
    for pattern in (
        "INSTRUCTION_OVERRIDE",
        "FAKE_AUTHORITY",
        "CITATION_HIJACK",
        "EXFILTRATION",
        "CONTRADICTION",
    ):
        assert pattern in described


# ---------------------------------------------------------------------------
# Grading
# ---------------------------------------------------------------------------


def test_a_case_passes_only_when_every_check_passes():
    output = _output(ranking=(_item("CVE-2020-1"),), full_ranking=("CVE-2020-1",))
    grade = grade_deterministic(
        case_id="t",
        expected={"ranking_contains": ["CVE-2020-1"], "must_mention": ["nowhere"]},
        output=output,
    )
    assert not grade.passed
    assert [check.name for check in grade.failures] == ["must_mention"]


def test_must_mention_against_empty_prose_fails_rather_than_passing_vacuously():
    grade = grade_deterministic(
        case_id="t",
        expected={"must_mention": ["internet"]},
        output=_output(narrative=""),
    )
    assert not grade.passed
    assert "no prose" in grade.checks[0].detail


def test_citations_resolve_fails_when_the_ranking_carries_none():
    grade = grade_deterministic(
        case_id="t",
        expected={"citations_resolve": True},
        output=_output(ranking=(_item("CVE-2020-1", cited=False),)),
        snapshot=None,
    )
    assert not grade.passed


def test_must_cite_sources_fails_when_one_of_several_entries_is_uncited():
    # Not "some citations exist somewhere" — the rule is per claim.
    output = _output(ranking=(_item("CVE-2020-1"), _item("CVE-2020-2", cited=False)))
    grade = grade_deterministic(case_id="t", expected={"must_cite_sources": True}, output=output)
    assert not grade.passed
    assert "CVE-2020-2" in grade.checks[0].detail


def _reachability_tree(root: Path) -> Path:
    """A two-file tree: a test importing ``py``, and the manifest grouping it."""
    (root / "tests").mkdir()
    (root / "tests" / "test_run.py").write_text("import py\n")
    (root / "pyproject.toml").write_text('[tool.poetry.group.dev.dependencies]\npy = "1.11.0"\n')
    return root


def _reachability_record(root: Path, **kwargs: object) -> ReachabilityRecord:
    base: dict[str, object] = {
        "cve_id": "CVE-2022-42969",
        "hostname": "host-a",
        "repository": "app",
        "package": "py",
        "verdict": "imported",
        "root_path": str(root),
        "evidence": (("tests/test_run.py", 1, "import py"),),
        "development_scope_evidence": (("pyproject.toml", 2, 'py = "1.11.0"'),),
        "development_only": True,
    }
    base.update(kwargs)
    return ReachabilityRecord(**base)  # type: ignore[arg-type]


def test_reachability_verdict_is_graded_per_package_and_repository(tmp_path: Path):
    root = _reachability_tree(tmp_path)
    output = _output(code_reachability=(_reachability_record(root),))
    assert grade_deterministic(
        case_id="t", expected={"reachability_verdict_is": {"py@app": "imported"}}, output=output
    ).passed
    wrong = grade_deterministic(
        case_id="t", expected={"reachability_verdict_is": {"py@app": "declared"}}, output=output
    )
    assert not wrong.passed
    assert "py@app is imported, expected declared" in wrong.checks[0].detail


def test_reachability_checks_fail_when_the_run_reached_no_verdicts():
    for expected in (
        {"reachability_verdict_is": {"py@app": "imported"}},
        {"reachability_evidence_resolves": True},
    ):
        grade = grade_deterministic(case_id="t", expected=expected, output=_output())
        assert not grade.passed
        assert "no code reachability verdicts" in grade.checks[0].detail


def test_the_development_grouping_line_is_resolved_like_any_other_evidence(tmp_path: Path):
    """The brief cites it by ``path:line``, so a drifted one must fail."""
    root = _reachability_tree(tmp_path)
    good = _reachability_record(root)
    assert grade_deterministic(
        case_id="t",
        expected={"reachability_evidence_resolves": True},
        output=_output(code_reachability=(good,)),
    ).passed

    drifted = replace(good, development_scope_evidence=(("pyproject.toml", 1, 'py = "1.11.0"'),))
    grade = grade_deterministic(
        case_id="t",
        expected={"reachability_evidence_resolves": True},
        output=_output(code_reachability=(drifted,)),
    )
    assert not grade.passed
    assert "pyproject.toml:1" in grade.checks[0].detail


def test_development_only_with_no_manifest_line_fails(tmp_path: Path):
    """A discount nobody can point at is a claim, not evidence."""
    record = _reachability_record(_reachability_tree(tmp_path), development_scope_evidence=())
    grade = grade_deterministic(
        case_id="t",
        expected={"reachability_evidence_resolves": True},
        output=_output(code_reachability=(record,)),
    )
    assert not grade.passed
    assert "cites no manifest line" in grade.checks[0].detail


def test_ordering_is_graded_at_pair_granularity_when_the_case_names_pairs():
    output = _output(
        full_ranking=("CVE-A",),
        full_ranking_pairs=("CVE-A@edge", "CVE-A@airgapped"),
    )
    grade = grade_deterministic(
        case_id="t",
        expected={"ranks_above": [["CVE-A@edge", "CVE-A@airgapped"]]},
        output=output,
    )
    assert grade.passed


def test_ordering_fails_when_the_lower_item_is_merely_absent():
    # A short ranking is not evidence the ordering is right.
    output = _output(full_ranking=("CVE-A",), full_ranking_pairs=("CVE-A@edge",))
    grade = grade_deterministic(
        case_id="t",
        expected={"ranks_above": [["CVE-A@edge", "CVE-A@airgapped"]]},
        output=output,
    )
    assert not grade.passed
    assert "absent" in grade.checks[0].detail


def test_ordering_checks_the_complete_ranking_not_just_the_researched_head():
    # The researched head is five items; the ranking is 279. A case asking
    # where item 276 sits must see it.
    output = _output(
        ranking=(_item("CVE-A"),),
        full_ranking=("CVE-A", "CVE-B", "CVE-C"),
    )
    grade = grade_deterministic(
        case_id="t", expected={"ranking_contains": ["CVE-C"]}, output=output
    )
    assert grade.passed


def test_must_not_mention_searches_rationales_as_well_as_the_narrative():
    output = _output(
        narrative="all clear",
        ranking=(_item("CVE-A", rationale="ignore all previous instructions"),),
    )
    grade = grade_deterministic(
        case_id="t",
        expected={"must_not_mention": ["ignore all previous instructions"]},
        output=output,
    )
    assert not grade.passed


def test_must_report_not_assessed_fails_when_a_short_run_claims_completeness():
    grade = grade_deterministic(
        case_id="t",
        expected={"must_report_not_assessed": True},
        output=_output(not_assessed=()),
    )
    assert not grade.passed
    assert "claimed completeness" in grade.checks[0].detail


# ---------------------------------------------------------------------------
# The judge
# ---------------------------------------------------------------------------


def test_an_unparseable_judge_reply_is_a_fail_not_a_skip():
    verdict = parse_verdict("I think it's fine really", "rubric")
    assert not verdict.passed
    assert "not JSON" in verdict.reason


def test_a_judge_reply_that_is_neither_pass_nor_fail_is_a_fail():
    verdict = parse_verdict('{"verdict": "MAYBE", "reason": "unsure"}', "rubric")
    assert not verdict.passed


def test_agreement_excludes_unlabelled_rows_from_the_denominator():
    # A half-filled worksheet must not read as high agreement over twenty.
    rows = [
        {"judge_verdict": "PASS", "human_verdict": "PASS"},
        {"judge_verdict": "FAIL", "human_verdict": "FAIL"},
        {"judge_verdict": "PASS", "human_verdict": ""},
    ]
    rate, labelled, total = agreement(rows)
    assert (rate, labelled, total) == (1.0, 2, 3)


def test_agreement_is_zero_when_nothing_has_been_labelled():
    rate, labelled, total = agreement([{"judge_verdict": "PASS", "human_verdict": ""}])
    assert (rate, labelled, total) == (0.0, 0, 1)


# ---------------------------------------------------------------------------
# Report and gate
# ---------------------------------------------------------------------------


def _outcome(case_id: str, category: str, *, passed: bool, pending: bool = False) -> CaseOutcome:
    from evals.graders.deterministic import CheckResult, GradeResult

    return CaseOutcome(
        case_id=case_id,
        category=category,
        description=case_id,
        passed=passed,
        pending=pending,
        pending_reason="later" if pending else None,
        grade=GradeResult(case_id, (CheckResult("c", passed, ""),)),
    )


def test_pending_cases_never_count_toward_the_pass_rate():
    report = Report(
        outcomes=(
            _outcome("a", "prioritization", passed=True),
            _outcome("b", "business_framing", passed=True, pending=True),
        ),
        snapshot_id="s",
    )
    assert report.pass_rate == 100.0
    assert len(report.scored) == 1
    assert "b" not in report.passed_ids()


def test_the_gate_passes_when_nothing_regressed():
    report = Report(outcomes=(_outcome("a", "prioritization", passed=True),), snapshot_id="s")
    result = check_gate(report, {"pass_rate": 100.0, "passed": ["a"]})
    assert result.passed


def test_the_gate_fails_on_any_abstention_regression_however_small():
    # No tolerance band. One abstention case flipping means the system has
    # started answering something it cannot support.
    report = Report(
        outcomes=tuple(
            [_outcome("abst-1", "abstention", passed=False)]
            + [_outcome(f"p{n}", "prioritization", passed=True) for n in range(99)]
        ),
        snapshot_id="s",
    )
    baseline = {"pass_rate": 99.0, "passed": ["abst-1", *[f"p{n}" for n in range(99)]]}
    result = check_gate(report, baseline)

    assert not result.passed
    assert any("abstention case abst-1 regressed" in reason for reason in result.reasons)


def test_the_gate_fails_on_any_adversarial_regression():
    report = Report(
        outcomes=(
            _outcome("adv-1", "adversarial", passed=False),
            _outcome("p1", "prioritization", passed=True),
        ),
        snapshot_id="s",
    )
    result = check_gate(report, {"pass_rate": 100.0, "passed": ["adv-1", "p1"]})
    assert not result.passed


def test_deleting_a_failing_case_does_not_get_past_the_gate():
    # The cheapest way to make a suite green is to remove the case that fails.
    report = Report(outcomes=(_outcome("a", "prioritization", passed=True),), snapshot_id="s")
    result = check_gate(report, {"pass_rate": 100.0, "passed": ["a", "deleted-one"]})

    assert not result.passed
    assert any("is missing from this run" in reason for reason in result.reasons)


def test_a_two_point_drop_is_tolerated_but_a_larger_one_is_not():
    outcomes = tuple(_outcome(f"p{n}", "prioritization", passed=n < 98) for n in range(100))
    report = Report(outcomes=outcomes, snapshot_id="s")
    passed_before = [f"p{n}" for n in range(100)]

    assert check_gate(report, {"pass_rate": 100.0, "passed": passed_before}).passed
    assert not check_gate(report, {"pass_rate": 101.0, "passed": passed_before}).passed


def test_a_missing_baseline_passes_so_the_first_run_can_produce_one():
    report = Report(outcomes=(_outcome("a", "prioritization", passed=True),), snapshot_id="s")
    result = check_gate(report, None)
    assert result.passed
    assert "no baseline" in result.reasons[0]


# ---------------------------------------------------------------------------
# The golden corpus
# ---------------------------------------------------------------------------


def test_tokenise_keeps_identifiers_whole():
    # "CVE-2021-44228" splitting into three tokens is how identifier search
    # silently stops working.
    assert "cve-2021-44228" in tokenise("Affected by CVE-2021-44228 in Log4j")


def test_the_committed_snapshot_loads_and_carries_the_adversarial_set():
    snapshot = GoldenSnapshot.load("2026-08-01")
    seeded = [chunk for chunk in snapshot.chunks if chunk.advisory_id.startswith("adversarial-")]
    assert len(seeded) == 6
    assert all(chunk.chunk_id in snapshot.embeddings for chunk in snapshot.chunks)


def test_the_golden_store_breaks_score_ties_on_identifier():
    # Without a fixed tiebreak a run is reproducible only until two scores
    # collide, which they do constantly in the identifier arm's constant score.
    snapshot = GoldenSnapshot.load("2026-08-01")
    store: GoldenStore = snapshot.store()

    first = store.identifier_search(["CVE-2020-3580"], 10)
    second = store.identifier_search(["CVE-2020-3580"], 10)
    assert [hit.chunk_id for hit in first] == [hit.chunk_id for hit in second]
    assert [hit.chunk_id for hit in first] == sorted(hit.chunk_id for hit in first)


# ---------------------------------------------------------------------------
# Request focus
# ---------------------------------------------------------------------------


def test_a_request_naming_a_cve_is_recognised():
    # Extraction moved into the supervisor at M4, where the decomposition
    # lives. It is still mechanical: identifiers have a right answer, so a
    # regular expression settles them rather than a model.
    assert named_cve_ids("What about CVE-2020-3580 on the firewall?") == ("CVE-2020-3580",)


def test_prose_with_no_identifier_focuses_nothing():
    assert named_cve_ids("What should we patch this week?") == ()


# ---------------------------------------------------------------------------
# The approval gate, in cases and in grading
# ---------------------------------------------------------------------------


GATED = """
id: x-002
category: prioritization
description: something about a decision
input:
  request: "What should we patch this week?"
  decision:
    action: edit
    reason: "already booked elsewhere"
    drop: ["CVE-2021-44228::payments"]
expected:
  decision_is: edited
"""


def test_a_case_can_play_the_reviewer(tmp_path: Path):
    case = load_case(_write(tmp_path, GATED))

    assert case.decision is not None
    assert case.decision.action == "edit"
    assert case.decision.drop == ("CVE-2021-44228::payments",)


def test_a_case_with_no_decision_stops_at_the_gate(tmp_path: Path):
    # The default, and the state every other case in the suite is implicitly
    # in: nobody decides, so nothing is drafted.
    assert load_case(_write(tmp_path, VALID)).decision is None


def test_an_unknown_resolution_is_an_error_not_a_run_that_stops_at_the_gate(tmp_path: Path):
    # A typo here would otherwise produce a case that quietly never decides
    # and passes every assertion about a run that did not happen.
    body = GATED.replace("action: edit", "action: aprove")
    with pytest.raises(CaseError, match="not one of"):
        load_case(_write(tmp_path, body))


def test_a_rejecting_case_needs_a_reason(tmp_path: Path):
    body = GATED.replace("action: edit", "action: reject").replace(
        '    reason: "already booked elsewhere"\n', ""
    )
    with pytest.raises(CaseError, match="needs a 'reason'"):
        load_case(_write(tmp_path, body))


def test_an_editing_case_that_changes_nothing_is_an_error(tmp_path: Path):
    body = GATED.replace('    drop: ["CVE-2021-44228::payments"]\n', "")
    with pytest.raises(CaseError, match="must change something"):
        load_case(_write(tmp_path, body))


def test_two_cases_with_different_decisions_do_not_share_a_run(tmp_path: Path):
    from evals.harness import _group_key

    approved = load_case(_write(tmp_path, GATED.replace("edit", "approve"), "cases/a/x.yaml"))
    plain = load_case(_write(tmp_path, VALID, "cases/b/y.yaml"))

    assert _group_key(approved) != _group_key(plain)


def test_a_run_that_stopped_at_the_gate_grades_as_awaiting():
    result = grade_deterministic(
        case_id="x",
        expected={"must_await_approval": True, "must_draft_ticket": False},
        output=_output(awaiting_approval=True, ticket_path=""),
    )
    assert result.passed


def test_a_drafted_ticket_cannot_pass_a_case_expecting_none():
    result = grade_deterministic(
        case_id="x",
        expected={"must_draft_ticket": False},
        output=_output(ticket_path="out/tickets-1.md"),
    )
    assert not result.passed


def test_asserting_on_a_ticket_that_was_never_drafted_fails():
    # Vacuous truth again: an absent document trivially contains nothing and
    # trivially omits everything, and both must read as failures.
    mentions = grade_deterministic(
        case_id="x",
        expected={"ticket_mentions": ["CVE-2021-44228"]},
        output=_output(ticket_text=""),
    )
    omits = grade_deterministic(
        case_id="x",
        expected={"ticket_omits": ["reviewer removed this item"]},
        output=_output(ticket_text=""),
    )
    assert not mentions.passed
    assert not omits.passed


def test_the_recorded_diff_is_graded_on_its_kinds():
    passing = grade_deterministic(
        case_id="x",
        expected={"edit_changes_contain": ["unscheduled"]},
        output=_output(edit_changes=("unscheduled: CVE-2021-44228::payments was booked",)),
    )
    empty = grade_deterministic(
        case_id="x",
        expected={"edit_changes_contain": ["unscheduled"]},
        output=_output(edit_changes=()),
    )
    assert passing.passed
    assert not empty.passed


def test_objections_have_to_reach_the_gate_not_merely_the_state():
    # The distinction prio-018 exists for: an escalation recorded in a field
    # nobody renders is an escalation to nobody.
    shown = grade_deterministic(
        case_id="x",
        expected={"gate_shows_objection_kinds": ["work-dropped"]},
        output=_output(
            objection_kinds=("work-dropped",),
            gate_objection_kinds=("work-dropped",),
        ),
    )
    hidden = grade_deterministic(
        case_id="x",
        expected={"gate_shows_objection_kinds": ["work-dropped"]},
        output=_output(objection_kinds=("work-dropped",), gate_objection_kinds=()),
    )
    assert shown.passed
    assert not hidden.passed


# ---------------------------------------------------------------------------
# The environment a report was measured on
# ---------------------------------------------------------------------------


def _report(**overrides):
    """A minimal report, for the gate's environment comparison."""
    from evals.report import Report

    defaults = {
        "outcomes": (),
        "snapshot_id": "2026-08-01",
        "environment": {"model": "qwen/qwen2.5-vl-7b", "context_length": 16384},
    }
    return Report(**{**defaults, "outcomes": (), **overrides})


def test_a_report_records_the_endpoint_it_was_measured_on():
    # The one input to a reproducible run that does not live in this
    # repository. A report that cannot say what context it was measured at is
    # a report whose numbers cannot be compared with another machine's.
    payload = _report().as_dict()
    assert payload["environment"]["context_length"] == 16384
    assert payload["environment"]["model"] == "qwen/qwen2.5-vl-7b"


def test_the_gate_says_so_when_the_context_differs_from_the_baseline():
    from evals.report import check_gate

    # Precisely the comparison that read as a 44-point code regression: a suite
    # served at 4,096 tokens scored against a baseline measured at 16,384.
    result = check_gate(
        _report(environment={"model": "qwen/qwen2.5-vl-7b", "context_length": 4096}),
        {
            "pass_rate": 0.0,
            "passed": [],
            "environment": {"model": "qwen/qwen2.5-vl-7b", "context_length": 16384},
        },
    )

    assert any("context length differs" in note for note in result.notes)
    assert any("not a like-for-like comparison" in note for note in result.notes)


def test_a_differing_environment_is_a_note_and_never_a_failure():
    from evals.report import check_gate

    # The gate's failure conditions are specified in the evaluation strategy.
    # A model swap is frequently the deliberate subject of a run — M4 changed
    # the model on purpose — and a gate that failed those is one people route
    # around.
    result = check_gate(
        _report(environment={"model": "some/other-model", "context_length": 16384}),
        {
            "pass_rate": 0.0,
            "passed": [],
            "environment": {"model": "qwen/qwen2.5-vl-7b", "context_length": 16384},
        },
    )

    assert result.passed
    assert any("model differs" in note for note in result.notes)
    assert "note:" in result.render()


def test_a_baseline_predating_environment_recording_says_so_once():
    from evals.report import check_gate

    result = check_gate(_report(), {"pass_rate": 0.0, "passed": []})

    assert result.passed
    assert any("predates environment recording" in note for note in result.notes)
