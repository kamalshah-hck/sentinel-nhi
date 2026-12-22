"""Run the M8 experiment offline against synthetic or saved CloudTrail evidence."""

import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from tempfile import NamedTemporaryFile

from sentinel_nhi.anomaly import (Event, FEATURES, FEATURE_VERSION, LOOKBACK, MIN_DAYS, MIN_EVENTS, MIN_WINDOWS,
                                  SESSION_GAP, hour_of, live_events)
from sentinel_nhi.anomaly_models import (MIN_CALIBRATION_WINDOWS, MODEL_VERSION, SEED, TAIL_QUANTILE, TARGETS,
                                         cohort_units, fit_cohort, package_versions, per_technique, score_rows)


from sentinel_nhi.paths import data_dir

DATA = data_dir()
REPORT_NAME = "anomaly-evaluation.json"
LIVE_REPORT_NAME = "anomaly-live.json"
FIXTURE_VERSION = "m8-synthetic-v1"
HELD_OUT = ("Resource fan-out", "Unexpected API sequence")
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
TRAIN_END = START + timedelta(days=90)
CALIBRATION_END = TRAIN_END + timedelta(days=7)
TEST_END = CALIBRATION_END + timedelta(days=3)


def digest(document):
    return sha256(json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def synthetic_evidence():
    rng = Random(SEED)
    types = {"synthetic-lambda": "T1", "synthetic-sparse-ecs": "T2"}
    streams = {identity: [] for identity in types}
    labels = {}
    normal = ("sts:GetCallerIdentity", "s3:GetObject", "dynamodb:PutItem")
    for offset in range((TEST_END - START).days * 24):
        hour = START + timedelta(hours=offset)
        technique = None
        if hour >= CALIBRATION_END:
            relative = int((hour - CALIBRATION_END).total_seconds() // 3600)
            if relative in (3, 12, 24, 37, 53, 62):
                technique = HELD_OUT[0]
            if relative in (6, 16, 29, 42, 56, 66):
                technique = HELD_OUT[1]
        for identity, stream in streams.items():
            if types[identity] == "T2" and offset % 36 != 0:
                continue
            is_attack = types[identity] == "T1" and technique is not None
            if is_attack:
                labels[(identity, hour)] = technique
            repeats = rng.choice((1, 1, 1, 2))
            sequence = normal * repeats
            if is_attack and technique == HELD_OUT[1]:
                sequence = tuple(reversed(normal)) * repeats
            for index, action in enumerate(sequence):
                resource = "fixture:" + action + ":" + str(rng.randrange(4))
                if is_attack and technique == HELD_OUT[0]:
                    resource = f"fixture-unseen:{offset}:{index}"
                failed = rng.random() < .01
                stream.append(Event(hour + timedelta(seconds=15 * index), f"{identity}-{offset}-{index}",
                                    identity + "-principal", action, (resource,), failed))
    return streams, types, labels


def run_experiment(streams, types, boundaries, *, labels=None):
    labelled = labels is not None
    labels = labels or {}
    train_end, calibration_end, test_end = boundaries
    units, identity_support = cohort_units(streams, types, boundaries)
    fitted = {}
    support = {}
    for kind in ("T1", "T2", "T3", "T4", "T5"):
        if kind in units:
            fitted[kind], support[kind] = fit_cohort(units[kind])
        else:
            support[kind] = {"train_windows": 0, "calibration_windows": 0, "test_windows": 0,
                             "training_sessions": 0, "calibration_scored": {},
                             "calibrated_models": [], "unavailable": []}

    # Freeze the dataset, model setup, labels and learned thresholds before scoring held-out rows.
    manifest = {
        "dataset_version": FIXTURE_VERSION if labelled else "normalized-cloudtrail-v1",
        "events_sha256": digest({
            identity: [(row.time.isoformat(), row.event_id, row.principal, row.action, row.resources, row.failed)
                       for row in events if row.time < test_end]
            for identity, events in streams.items()
        }),
        "identity_types": types, "feature_version": FEATURE_VERSION, "model_version": MODEL_VERSION,
        "features": list(FEATURES), "lookback_days": LOOKBACK.days,
        "session_idle_minutes": SESSION_GAP.seconds // 60,
        "session_unit": "Recorded principal with idle-gap split. Max transition surprise across sessions ending in an hour.",
        "observed_hours_only": True,
        "requirements": {"min_days": MIN_DAYS, "min_active_days": MIN_DAYS, "min_events": MIN_EVENTS,
                         "min_train_windows": MIN_WINDOWS, "min_calibration_windows": MIN_CALIBRATION_WINDOWS},
        "split": {"train_before": train_end.isoformat(), "calibration_before": calibration_end.isoformat(),
                  "test_before": test_end.isoformat()},
        "held_out_techniques": list(HELD_OUT) if labelled else [],
        "labels_sha256": digest(sorted((identity, hour.isoformat(), label)
                                       for (identity, hour), label in labels.items())) if labelled else None,
        "libraries": package_versions() if any("Isolation Forest" in models for models in fitted.values()) else {},
        "settings": {"random_seed": SEED, "forest_trees": 100, "forest_jobs": 1, "forest_max_samples": "auto",
                     "ecod": "training-only empirical tails with add-one smoothing",
                     "markov": "Laplace-smoothed first-order transitions; unseen-token transitions "
                               "smoothed against pooled training transitions",
                     "combo": "ECOD+Markov (union) reports the alert set the per-model findings "
                              "already emit; it adds no findings of its own"},
        "threshold_quantile": TAIL_QUANTILE, "threshold_comparison": "strictly greater than",
        "thresholds": {kind: {name: threshold for name, (_, threshold) in models.items()}
                       for kind, models in fitted.items()},
        "targets": TARGETS,
    }
    frozen = digest(manifest)

    results, findings = [], []
    for kind, models in fitted.items():
        rows = units[kind]["test"]
        if not rows:
            continue
        keys = {(identity, hour) for identity, hour, _, _ in rows}
        alert_keys = {}
        for name, (estimator, threshold) in models.items():
            scores = score_rows((name, estimator), rows)
            alert_keys[name] = ({key for key, score in scores.items() if score > threshold}, set(scores))
            counts = [per_technique(scores, threshold, labels, technique, keys) for technique in HELD_OUT] if labelled else []
            results.append({"type": kind, "model": name, "threshold": threshold, "scored_hours": len(scores),
                            "test_hours": len(keys), "per_technique": counts})
            for (identity, hour), score in sorted(scores.items()):
                if score > threshold:
                    findings.append({"label": "Experimental", "identity": identity, "type": kind, "model": name,
                                     "hour": hour.isoformat(), "score": score, "threshold": threshold})
        if {"ECOD", "Markov"} <= alert_keys.keys():
            # The findings above already emit the union of both models' alerts;
            # report that combined alert set's metrics instead of only the
            # per-model rows, which each miss the other's technique.
            alerts = alert_keys["ECOD"][0] | alert_keys["Markov"][0]
            scored = alert_keys["ECOD"][1] | alert_keys["Markov"][1]
            binary = {key: 1.0 if key in alerts else 0.0 for key in scored}
            counts = [per_technique(binary, 0.5, labels, technique, keys) for technique in HELD_OUT] if labelled else []
            results.append({"type": kind, "model": "ECOD+Markov (union)", "threshold": None,
                            "scored_hours": len(scored), "test_hours": len(keys), "per_technique": counts})

    return {
        "label": "Experimental", "scope": "Synthetic only" if labelled else "Saved AWS activity",
        "state": "Scored" if any(row["scored_hours"] for row in results) else "Insufficient eligible scoring data",
        "manifest_sha256": frozen, "manifest": manifest,
        "identity_support": identity_support, "cohorts": support,
        "results": results, "findings": findings,
        "evaluation": ("Per-technique scores use that technique's positives and shared benign hours."
                       if labelled else "No ground-truth attack labels. Precision and recall were not computed."),
        "lstm": "Optional comparison has not been enabled.", "affects_risk_band": False,
    }


def save_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write("\n")
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def live_report(inventory, db, now=None):
    now = now or datetime.now(timezone.utc)
    end = hour_of(now)
    streams = live_events(db, inventory, end)
    types = {row["arn"]: row["types"][0] if len(row["types"]) == 1 else None
             for row in inventory["identities"] if row["arn"] in streams}
    report = run_experiment(streams, types, (end - timedelta(days=9), end - timedelta(days=2), end))
    report.update(project_scope={key: inventory[key] for key in ("project_id", "region")},
                  generated_at=now.isoformat(),
                  identity_versions={row["arn"]: row.get("role_id") or row.get("user_id")
                                     for row in inventory["identities"] if row["arn"] in streams})
    return report


def read_scoped_live_report(path, inventory):
    try:
        report = json.loads(path.read_text(encoding="utf-8-sig"))
    except (FileNotFoundError, ValueError):
        return None
    scope = {key: inventory[key] for key in ("project_id", "region")}
    if not isinstance(report, dict) or report.get("project_scope") != scope or report.get("label") != "Experimental" or not report.get("manifest"):
        return None
    identities = {row["arn"]: row.get("role_id") or row.get("user_id")
                  for row in inventory["identities"] if row.get("types")}
    versions = report.get("identity_versions", {})
    report["findings"] = [row for row in report.get("findings", [])
                          if identities.get(row["identity"]) and versions.get(row["identity"]) == identities[row["identity"]]]
    return report


def refresh_live_report(path, inventory, db, now=None):
    now = now or datetime.now(timezone.utc)
    previous = read_scoped_live_report(path, inventory)
    if previous and previous.get("generated_at"):
        try:
            generated = datetime.fromisoformat(previous["generated_at"])
            fresh = now - timedelta(days=1) < generated <= now
        except (TypeError, ValueError):
            fresh = False
        if fresh:
            return previous
    report = live_report(inventory, db, now)
    save_report(path, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Fit on eligible saved AWS evidence without benchmark labels.")
    parser.add_argument("--db", type=Path, default=DATA / "activity.sqlite3")
    parser.add_argument("--inventory", type=Path, default=DATA / "inventory.json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.live:
        inventory = json.loads(args.inventory.read_text(encoding="utf-8-sig"))
        report = live_report(inventory, args.db)
    else:
        streams, types, labels = synthetic_evidence()
        report = run_experiment(streams, types, (TRAIN_END, CALIBRATION_END, TEST_END), labels=labels)
    output = args.output or DATA / (LIVE_REPORT_NAME if args.live else REPORT_NAME)
    save_report(output, report)
    print(f"{report['scope']}: {report['state']}. Saved to {output}.")


if __name__ == "__main__":
    main()
