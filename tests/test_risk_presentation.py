"""Bounds-first risk band presentation (FR-20 sensitivity defect).

Point bands still flip near thresholds under +-20% weight changes and
the acceptance target is still reported missed; the displayed label
must never flip directly between two confident bands.
"""

from sentinel_nhi.risk import BASE_WEIGHTS, band_presentation, score_risk
from sentinel_nhi.risk_lab import FIXTURES, build_report


def factors(name):
    return dict(zip(BASE_WEIGHTS, FIXTURES[name]))


def test_near_threshold_profiles_present_uncertain_with_possible_bands():
    legacy = band_presentation(factors("unused-legacy-writer"))
    assert legacy["point_band"] == "Medium"  # score exactly 30
    assert legacy["display_band"] == "Uncertain"
    assert legacy["confident"] is False
    assert legacy["possible_bands"] == ["Low", "Medium"]
    assert float(legacy["score_minimum"]) == 28.0
    assert float(legacy["score_maximum"]) == 32.0

    orphan = band_presentation(factors("unrestricted-sensitive-orphan"))
    assert orphan["point_band"] == "High"
    assert orphan["display_band"] == "Uncertain"
    assert orphan["possible_bands"] == ["High", "Critical"]


def test_stable_profiles_keep_confident_band():
    for name, band in (("internal-read", "Low"), ("writer-with-drift", "Medium"),
                       ("conditioned-sensitive-with-drift", "High"),
                       ("external-admin", "Critical")):
        shown = band_presentation(factors(name))
        assert shown["display_band"] == band
        assert shown["confident"] is True
        assert shown["possible_bands"] == [band]


def test_missing_evidence_presents_uncertain():
    shown = band_presentation(factors("incomplete-coverage"))
    assert shown["point_band"] is None
    assert shown["display_band"] == "Uncertain"
    assert shown["possible_bands"] == ["Low", "Medium", "High"]


def test_sensitivity_sweep_before_after_numbers():
    report = build_report()
    # Before: point-band target unchanged and honestly still missed.
    summary = report["plus_minus_20_percent"]
    assert summary["max_band_change_fraction"] == 0.25
    assert summary["band_change_target_met"] is False
    assert summary["tau_target_met"] is True
    # After: bounds-first presentation over the same 96 evaluations.
    shown = report["presentation_plus_minus_20"]
    assert shown["ranked_count"] == 8
    assert shown["confident_at_base_weights"] == 6
    assert shown["uncertain_at_base_weights"] == 2
    assert shown["point_band_switch_events"] == 8
    assert shown["display_label_change_events"] == 4
    assert shown["confident_to_confident_flip_events"] == 0
    assert shown["scenario_evaluations"] == 96


def test_point_score_unchanged_by_presentation():
    result = score_risk(factors("unused-legacy-writer"))
    assert float(result["score"]) == 30.0
    assert result["band"] == "Medium"
