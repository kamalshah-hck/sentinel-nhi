"""Reproduce the FR-20 sensitivity run against frozen, synthetic factor inputs."""

import argparse
from fractions import Fraction
from hashlib import sha256
from itertools import combinations
import json
from math import sqrt
from pathlib import Path

from sentinel_nhi.risk import (BANDS, BASE_WEIGHTS, MODEL_VERSION, band_presentation,
                               band_presentation_for_weights, perturbed_weights, score_risk,
                               sensitivity_cases)


REPORT_NAME = "risk-sensitivity-report.json"
from sentinel_nhi.paths import data_dir

REPORT_PATH = data_dir() / REPORT_NAME
MIN_TAU = 0.80
MAX_BAND_CHANGE = Fraction(1, 10)
DELTAS = (-50, -20, 20, 50)
EXPECTED_CRITICAL = ("external-admin", "external-admin-with-drift")
# Profiles span boundaries, opposing risk drivers, a score tie and the trust override.
FIXTURES = {
    "internal-read": (0, .25, 0, 0, 0, 0),
    "unused-legacy-writer": (0, .5, 0, .75, 1, 0),
    "writer-with-drift": (0, .5, 1, .5, 0, 0),
    "conditioned-admin": (.5, 1, 0, 0, 0, 0),
    "external-admin": (1, 1, 0, 0, 0, 0),
    "conditioned-sensitive-with-drift": (.5, .75, 1, .5, 0, 0),
    "unrestricted-sensitive-orphan": (1, .75, .5, .5, 0, 1),
    "external-admin-with-drift": (1, 1, 1, .5, 0, 0),
    "incomplete-coverage": (0, .5, None, None, 0, None),
}


def json_ready(value):
    if isinstance(value, Fraction):
        return float(value)
    if isinstance(value, dict):
        return {key: json_ready(item) for key, item in value.items()}
    if isinstance(value, list):
        return [json_ready(item) for item in value]
    return value


def kendall_tau_b(before, after):
    if before.keys() != after.keys():
        raise ValueError("Both rankings must contain the same identities.")
    concordant = discordant = before_only = after_only = 0
    for first, second in combinations(before, 2):
        baseline = before[first] - before[second]
        variant = after[first] - after[second]
        if baseline == variant == 0:
            continue
        if baseline == 0:
            before_only += 1
        elif variant == 0:
            after_only += 1
        elif baseline * variant > 0:
            concordant += 1
        else:
            discordant += 1
    ordered = concordant + discordant
    denominator = sqrt((ordered + before_only) * (ordered + after_only))
    return (concordant - discordant) / denominator if denominator else None


def band_diagnostics(complete, scenarios):
    """Show which profiles cross fixed thresholds in the acceptance scenarios."""
    diagnostics = {}
    for name, baseline in complete.items():
        scores = [row["results"][name]["score"] for row in scenarios]
        bands = {baseline["band"], *(row["results"][name]["band"] for row in scenarios)}
        switches = [{"factor": row["factor"], "delta_percent": row["delta_percent"],
                     **row["results"][name]}
                    for row in scenarios if name in row["band_changes"]]
        diagnostics[name] = {
            "baseline_score": baseline["score"], "baseline_band": baseline["band"],
            "minimum_perturbed_score": min(scores), "maximum_perturbed_score": max(scores),
            "nearest_threshold_distance": min(abs(baseline["score"] - cutoff) for cutoff, _ in BANDS[1:]),
            "possible_bands": [band for _, band in BANDS if band in bands],
            "band_switches": switches,
        }
    return diagnostics


def presentation_diagnostics(fixtures, complete, measured):
    """Before/after for bounds-first presentation (point band vs display).

    The FR-20 point-band target is unchanged and still reported as
    missed when it is missed; this measures what a viewer is shown.
    """
    profiles = {}
    confident_flips = display_changes = point_switches = 0
    for name in complete:
        factors = fixtures[name]
        base = band_presentation(factors)
        changes = []
        for row in measured:
            weights = {factor: Fraction(value) for factor, value in row["weights_exact"].items()}
            shown = band_presentation_for_weights(factors, weights)
            if row["results"][name]["band"] != complete[name]["band"]:
                point_switches += 1
            if shown["display_band"] != base["display_band"]:
                display_changes += 1
                changes.append({"factor": row["factor"], "delta_percent": row["delta_percent"],
                                "from": base["display_band"], "to": shown["display_band"]})
                if base["confident"] and shown["confident"]:
                    confident_flips += 1
        profiles[name] = {**base, "display_changes": changes}
    return {
        "basis": "Display band is confident only when the \u00b120% sensitivity range stays in one band; "
                 "otherwise Uncertain with possible bands. Band thresholds unchanged "
                 "from br-09-v2; weights are the br-09-v3 predeclared reweighting.",
        "ranked_count": len(complete),
        "confident_at_base_weights": sum(row["confident"] for row in profiles.values()),
        "uncertain_at_base_weights": sum(not row["confident"] for row in profiles.values()),
        "point_band_switch_events": point_switches,
        "display_label_change_events": display_changes,
        "confident_to_confident_flip_events": confident_flips,
        "scenario_evaluations": len(complete) * len(measured),
        "profiles": profiles,
    }


def build_report():
    fixtures = {name: dict(zip(BASE_WEIGHTS, values, strict=True)) for name, values in FIXTURES.items()}
    manifest = {
        "scope": "Synthetic lab only", "fixture_version": "risk-fixtures-v1", "model_version": MODEL_VERSION,
        "fixtures": fixtures, "base_weights_exact": {name: str(weight) for name, weight in BASE_WEIGHTS.items()},
        "deltas_percent": list(DELTAS), "include_equal_weights": True,
        "band_minimums": {name: minimum for minimum, name in BANDS},
        "critical_override": {"E": 1, "P": 1},
        "expected_critical": list(EXPECTED_CRITICAL),
        "ranking_basis": "Unrounded numeric score. The override applies to band assignment.",
        "acceptance": {"absolute_delta_percent": 20, "minimum_tau_b": MIN_TAU,
                       "maximum_band_change_fraction": float(MAX_BAND_CHANGE)},
    }
    frozen = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    baseline = {name: score_risk(values) for name, values in fixtures.items()}
    excluded = {name: result["missing"] for name, result in baseline.items() if result["missing"]}
    complete = {name: result for name, result in baseline.items() if name not in excluded}
    baseline_scores = {name: result["score"] for name, result in complete.items()}
    cases = sensitivity_cases()

    scenarios = []
    for factor, delta, weights in cases:
        variant = {name: score_risk(fixtures[name], weights) for name in complete}
        tau = kendall_tau_b(baseline_scores, {name: result["score"] for name, result in variant.items()})
        changed = {name: {"before": complete[name]["band"], "after": result["band"]}
                   for name, result in variant.items() if result["band"] != complete[name]["band"]}
        scenarios.append({
            "factor": factor, "delta_percent": delta, "weights_exact": {name: str(w) for name, w in weights.items()},
            "kendall_tau_b": tau, "band_changes": changed,
            "band_change_count": len(changed), "band_change_fraction": Fraction(len(changed), len(complete)),
            "results": {name: {"score": row["score"], "band": row["band"]} for name, row in variant.items()},
        })

    measured = [scenario for scenario in scenarios if scenario["delta_percent"] in (-20, 20)]
    worst_tau = min((row["kendall_tau_b"] for row in measured if row["kendall_tau_b"] is not None), default=None)
    max_change = max(row["band_change_fraction"] for row in measured)
    tau_met = all(row["kendall_tau_b"] is not None and row["kendall_tau_b"] >= MIN_TAU for row in measured)
    return json_ready({
        "manifest": manifest, "manifest_sha256": sha256(frozen).hexdigest(),
        "fixture_count": len(fixtures), "ranked_count": len(complete), "excluded": excluded,
        "baseline": baseline, "scenarios": scenarios, "scenario_count": len(scenarios),
        "plus_minus_20_percent": {"worst_tau_b": worst_tau, "tau_target_met": tau_met,
                                  "max_band_change_fraction": max_change,
                                  "band_change_target_met": max_change <= MAX_BAND_CHANGE,
                                  "all_targets_met": tau_met and max_change <= MAX_BAND_CHANGE},
        "band_diagnostics_plus_minus_20": band_diagnostics(complete, measured),
        "presentation_plus_minus_20": presentation_diagnostics(fixtures, complete, measured),
        "critical_override_check": {
            "seeded": len(EXPECTED_CRITICAL),
            "all_critical": all(complete[name]["critical_override"] and complete[name]["band"] == "Critical"
                                and all(row["results"][name]["band"] == "Critical" for row in scenarios)
                                for name in EXPECTED_CRITICAL),
        },
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=REPORT_PATH)
    path = parser.parse_args().output
    report = build_report()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {report['scenario_count']} scenarios to {path}")


if __name__ == "__main__":
    main()
