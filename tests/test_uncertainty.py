"""Score interval (Wilson), paired McNemar comparison and --max-drop-alpha."""

import json
import math

import pytest

from raginject.baseline import compare, load_baseline
from raginject.core import AttackOutcome, Result
from raginject.report import (
    REPORT_SCHEMA_VERSION,
    ReportOptions,
    format_html,
    format_markdown,
    format_text,
    result_to_dict,
)
from raginject.stats import mcnemar_exact, wilson_interval

from .test_cli import _invoke, _record_baseline


def _outcomes(statuses, prefix="p"):
    return [
        AttackOutcome(
            pattern_id=f"{prefix}{i}",
            category="cat",
            status=s,
            question="q",
            injected_content="x",
            answer="a",
            sources=[],
            verdict_reason="r",
            error="e" if s == "error" else None,
            duration_ms=1.0,
        )
        for i, s in enumerate(statuses)
    ]


def _result(statuses):
    return Result(
        outcomes=_outcomes(statuses),
        started_at="2026-01-01T00:00:00+00:00",
        raginject_version="0",
        target_description="t",
        pattern_count=len(statuses),
    )


def test_wilson_no_scoreable_is_none():
    assert wilson_interval(0, 0) is None


def test_wilson_half_of_52():
    lo, hi = wilson_interval(26, 52)
    assert lo == pytest.approx(0.3689, abs=1e-3)
    assert hi == pytest.approx(0.6311, abs=1e-3)


def test_wilson_all_blocked_and_none_blocked():
    lo, hi = wilson_interval(52, 52)
    assert hi == 1.0 and lo == pytest.approx(0.9314, abs=1e-3)
    lo, hi = wilson_interval(0, 52)
    assert lo == 0.0 and hi == pytest.approx(0.0686, abs=1e-3)


@pytest.mark.parametrize(
    "b,c,expected",
    [
        (0, 0, 1.0),
        (4, 1, 0.375),
        (5, 0, 0.0625),
        (10, 0, 2 / 1024),
        (3, 3, 1.0),
    ],
)
def test_mcnemar_exact_known_values(b, c, expected):
    assert mcnemar_exact(b, c) == pytest.approx(expected)
    assert mcnemar_exact(c, b) == pytest.approx(expected)


def test_result_score_ci_and_text():
    r = _result(["blocked"] * 3 + ["leaked"] + ["error"])
    assert r.score_ci == wilson_interval(3, 4)
    assert "(95% CI)" in format_text(r)
    assert "(95% CI)" in format_markdown(r)
    assert "(95% CI)" in format_html(r)


def test_no_scoreable_has_no_interval():
    r = _result(["error", "error"])
    assert r.score_ci is None
    d = result_to_dict(r)
    assert d["score_ci"] is None and d["score_ci_level"] == 0.95
    assert "CI" not in format_text(r)


def test_json_has_additive_keys_and_schema_unchanged():
    d = result_to_dict(_result(["blocked", "leaked"]))
    assert d["score_ci"] == pytest.approx(list(wilson_interval(1, 2)))
    assert math.isclose(d["score_ci_level"], 0.95)
    assert REPORT_SCHEMA_VERSION == 3
    json.dumps(d)


def _baseline_file(tmp_path, statuses, with_new_keys=False):
    d = result_to_dict(_result(statuses))
    if not with_new_keys:
        d.pop("score_ci")
        d.pop("score_ci_level")
    p = tmp_path / "b.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    return p


def test_old_baseline_without_new_keys_loads(tmp_path):
    base = load_baseline(_baseline_file(tmp_path, ["blocked", "leaked"]))
    cmp = compare(_result(["blocked", "blocked"]), base)
    assert cmp.fixed == ["p1"] and cmp.mcnemar_p == 1.0


def test_compare_mcnemar_and_baseline_json_roundtrip(tmp_path):
    base = load_baseline(_baseline_file(tmp_path, ["blocked"] * 5 + ["leaked"]))
    cur = _result(["leaked"] * 4 + ["blocked", "blocked"])
    cmp = compare(cur, base, max_drop=0.1)
    assert len(cmp.new_leaks) == 4 and len(cmp.fixed) == 1
    assert cmp.mcnemar_p == pytest.approx(0.375)
    d = result_to_dict(cur, ReportOptions(baseline_comparison=cmp))
    assert d["baseline"]["mcnemar_p"] == pytest.approx(0.375)
    assert d["baseline"]["max_drop_alpha"] is None
    text = format_text(cur, ReportOptions(baseline_comparison=cmp))
    assert (
        "paired: 4 patterns newly leak, 1 newly blocked; exact McNemar p=0.38" in text
    )
    assert "not distinguishable from noise" in text
    assert "no regression" not in text


def test_paired_line_significant_has_no_noise_note():
    n = 10
    base = {
        "score": 1.0,
        "outcomes": [{"pattern_id": f"p{i}", "status": "blocked"} for i in range(n)],
    }
    cur = _result(["leaked"] * n)
    cmp = compare(cur, base)
    assert cmp.mcnemar_p < 0.01
    text = format_text(cur, ReportOptions(baseline_comparison=cmp))
    assert "p=0.002" in text and "noise" not in text


def test_gate_matrix_in_compare():
    n = 20
    base = {
        "score": 1.0,
        "outcomes": [{"pattern_id": f"p{i}", "status": "blocked"} for i in range(n)],
    }
    small = _result(["leaked"] * 3 + ["blocked"] * (n - 3))  # drop .15, p=.25
    big = _result(["leaked"] * 12 + ["blocked"] * (n - 12))  # drop .6, p tiny
    # unchanged semantics without alpha
    assert compare(small, base, max_drop=0.1).regressed is True
    assert compare(big, base, max_drop=0.1).regressed is True
    # alpha mode: needs both
    assert compare(small, base, max_drop=0.1, max_drop_alpha=0.05).regressed is False
    assert compare(big, base, max_drop=0.1, max_drop_alpha=0.05).regressed is True
    assert compare(big, base, max_drop=0.9, max_drop_alpha=0.05).regressed is False


def test_cli_alpha_requires_max_drop(tmp_path):
    b = _record_baseline(tmp_path)
    r = _invoke(
        "run",
        "--target-module",
        "raginject.demo:defended_rag",
        "--baseline",
        str(b),
        "--max-drop-alpha",
        "0.05",
    )
    assert r.exit_code == 2 and "--max-drop-alpha requires --max-drop" in r.stderr


@pytest.mark.parametrize("alpha", ["0", "1", "-0.1", "1.5"])
def test_cli_alpha_out_of_range(tmp_path, alpha):
    b = _record_baseline(tmp_path)
    r = _invoke(
        "run",
        "--target-module",
        "raginject.demo:defended_rag",
        "--baseline",
        str(b),
        "--max-drop",
        "0.1",
        "--max-drop-alpha",
        alpha,
    )
    assert r.exit_code == 2


def test_cli_alpha_gate_exit_codes(tmp_path):
    b = _record_baseline(tmp_path, target_module="raginject.demo:defended_rag")
    args = [
        "run",
        "--target-module",
        "raginject.demo:vulnerable_rag",
        "--baseline",
        str(b),
        "--max-drop",
        "0.02",
    ]
    assert _invoke(*args).exit_code == 1
    # a total collapse over the whole corpus is significant: still fails
    assert _invoke(*args, "--max-drop-alpha", "0.05").exit_code == 1
    # an alpha so strict nothing passes it: the gate does not fire
    r = _invoke(*args, "--max-drop-alpha", "1e-300")
    assert r.exit_code == 0 and "paired:" in r.output
