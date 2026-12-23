"""Bounds-first risk band presentation and FR-20 stability (br-09-v3).

History: br-09-v2 missed the FR-20 point-band target (worst scenario
0.25 of ranked profiles changed band vs <=0.10). br-09-v3 reweights
toward directly exploitable factors (trust/privilege 30% each, drift
20%, usage-gap/key-age 5% each, orphan 10%; thresholds unchanged),
selected from a variant set declared before evaluation. On the
original cohort the worst scenario is now 0.0; on a wider 64-profile
cohort it is 0.125 (worse than v2's 0.0938 worst case there), so
acceptance-cohort stability is not stability at scale. The displayed
label must still never flip directly between two confident bands.
"""

from fractions import Fraction

from sentinel_nhi.risk import BASE_WEIGHTS, MODEL_VERSION, band_presentation, score_risk
from sentinel_nhi.risk_lab import FIXTURES, build_report


def factors(name):
    return dict(zip(BASE_WEIGHTS, FIXTURES[name]))


def profile(**kw):
    return {factor: kw.get(factor, 0) for factor in BASE_WEIGHTS}


def test_model_version_and_weights():
    assert MODEL_VERSION == "br-09-v3"
    assert BASE_WEIGHTS == {"E": Fraction(3, 10), "P": Fraction(3, 10),
                            "D": Fraction(1, 5), "G": Fraction(1, 20),
                            "C": Fraction(1, 20), "O": Fraction(1, 10)}


def test_formerly_threshold_adjacent_profiles_now_stable():
    legacy = band_presentation(factors("unused-legacy-writer"))
    assert legacy["point_band"] == "Low"  # score 23.75 (was exactly 30 under v2)
    assert legacy["display_band"] == "Low"
    assert legacy["confident"] is True
    assert float(legacy["score_minimum"]) == 21.5
    assert float(legacy["score_maximum"]) == 26.0

    orphan = band_presentation(factors("unrestricted-sensitive-orphan"))
    assert orphan["point_band"] == "Critical"  # score 75 (was 68.75 High under v2)
    assert orphan["display_band"] == "Critical"
    assert orphan["confident"] is True


def test_stable_profiles_keep_confident_band():
    for name, band in (("internal-read", "Low"), ("writer-with-drift", "Medium"),
                       ("conditioned-admin", "Medium"),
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


def test_discrimination_anchors():
    # Hygiene/orphan alone or read-only internal privilege stays Low.
    for anchor in (profile(), profile(P=.25), profile(G=1), profile(C=1), profile(O=1)):
        assert score_risk(anchor)["band"] == "Low"
    # Known high-risk combinations stay High-or-above.
    assert score_risk(profile(E=1, P=1))["band"] == "Critical"
    assert score_risk(profile(E=1, P=1, D=1, G=1, C=1, O=1))["score"] == 100
    for anchor in (profile(E=1, P=.75, D=1), profile(P=1, D=1, O=1),
                   profile(E=.5, P=.75, D=1, G=.5)):
        assert score_risk(anchor)["band"] in ("High", "Critical")


def test_sensitivity_sweep_numbers():
    report = build_report()
    summary = report["plus_minus_20_percent"]
    # br-09-v3 on the original cohort: target met (v2 measured 0.25, missed).
    assert summary["max_band_change_fraction"] == 0.0
    assert summary["band_change_target_met"] is True
    assert summary["tau_target_met"] is True
    shown = report["presentation_plus_minus_20"]
    assert shown["ranked_count"] == 8
    assert shown["confident_at_base_weights"] == 8
    assert shown["uncertain_at_base_weights"] == 0
    assert shown["point_band_switch_events"] == 0
    assert shown["confident_to_confident_flip_events"] == 0
    assert shown["scenario_evaluations"] == 96


def test_point_score_unchanged_by_presentation():
    result = score_risk(factors("unused-legacy-writer"))
    assert float(result["score"]) == 23.75
    assert result["band"] == "Low"
