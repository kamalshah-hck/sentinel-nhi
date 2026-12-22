"""M8 experimental anomaly: eligibility gate, Markov unseen handling,
calibration minimum, and combo (union) reporting. All data synthetic."""
from datetime import datetime, timedelta, timezone
from random import Random

from sentinel_nhi.anomaly import Event, event_history
from sentinel_nhi.anomaly_eval import (CALIBRATION_END, TEST_END, TRAIN_END,
                                       run_experiment, synthetic_evidence)
from sentinel_nhi.anomaly_models import Markov, fit_cohort, per_technique

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
BEFORE = START + timedelta(days=120)


def make(day, hour, index, identity="synthetic-x"):
    return Event(START + timedelta(days=day, hours=hour, seconds=index),
                 f"{identity}-{day}-{hour}-{index}", identity + "-principal",
                 "s3:GetObject", ("fixture:resource:1",), False)


def steady(days, per_day):
    return [make(day, (index * 24) // per_day, index)
            for day in range(days) for index in range(per_day)]


def test_eligibility_steady_history():
    result = event_history(steady(30, 24), BEFORE)
    assert result["eligible"] is True
    assert result["events"] == 720 and result["active_days"] == 30


def test_eligibility_is_order_independent():
    events = steady(30, 24)
    Random(7).shuffle(events)
    result = event_history(events, BEFORE)
    assert result["eligible"] is True
    assert result["observed_span_days"] > 29


def test_eligibility_burst_plus_straggler_is_sparse():
    events = [make(0, index % 24, index) for index in range(600)] + [make(20, 0, 0)]
    result = event_history(events, BEFORE)
    assert result["eligible"] is False
    assert result["active_days"] == 2
    assert any("distinct UTC days" in reason for reason in result["reasons"])


def test_eligibility_duplicate_event_ids_count_once():
    events = steady(30, 10)
    result = event_history(events + events, BEFORE)
    assert result["events"] == 300
    assert result["eligible"] is False


def test_eligibility_weekday_batch_below_active_day_minimum():
    # SRS-literal span/count pass, but only 10 observed days: exposed sparse
    # until longer history accumulates 14 active days.
    events = [make(day, hour, index)
              for day in (0, 2, 4, 7, 9, 11, 14, 16, 18, 21)
              for hour in range(20) for index in range(3)]
    result = event_history(events, BEFORE)
    assert result["eligible"] is False
    assert result["active_days"] == 10


def test_eligibility_boundary_exact_minimums():
    events = [make(day, 0, index) for day in range(15) for index in range(34)][:500]
    result = event_history(events, BEFORE)
    assert result["events"] == 500 and result["observed_span_days"] == 14.0
    assert result["eligible"] is True


def test_markov_novel_action_sequence_scores_above_normal():
    pattern = ("sts:GetCallerIdentity", "s3:GetObject", "dynamodb:PutItem")
    model = Markov([pattern * 2] * 200)
    normal = model.score(pattern * 2)
    reversed_score = model.score(tuple(reversed(pattern)) * 2)
    novel = model.score(("iam:CreateUser", "iam:AttachUserPolicy", "sts:AssumeRole") * 2)
    assert novel > reversed_score > normal


def _parts(calibration_rows):
    def rows(count, offset):
        return [("synthetic-x", START + timedelta(hours=offset + index),
                 (3, 0, 0, 0.0, 6), [("a", "b", "c")]) for index in range(count)]
    return {"train": rows(2000, 0),
            "calibration": rows(calibration_rows, 3000),
            "test": rows(10, 4000)}


def test_calibration_minimum_abstains_on_sparse_calibration():
    fitted, support = fit_cohort(_parts(3))
    assert fitted == {}
    assert support["calibration_scored"] == {"ECOD": 3, "Markov": 3}
    assert any("calibration has 3 scored windows" in reason
               for reason in support["unavailable"])


def test_calibration_minimum_fits_when_met():
    fitted, support = fit_cohort(_parts(120))
    assert set(fitted) == {"ECOD", "Markov"}
    assert support["calibrated_models"] == ["ECOD", "Markov"]


def test_per_technique_reports_false_positive_rate():
    keys = {(f"id-{index}", START) for index in range(10)}
    labels = {("id-0", START): "Resource fan-out", ("id-1", START): "Resource fan-out"}
    scores = {key: 1.0 if key[0] in {"id-0", "id-2"} else 0.0 for key in keys}
    result = per_technique(scores, 0.5, labels, "Resource fan-out", keys)
    assert result["precision"] == 0.5 and result["recall"] == 0.5
    assert result["false_positive_rate"] == 1 / 8


def test_synthetic_fixture_combo_union_metrics():
    streams, types, labels = synthetic_evidence()
    report = run_experiment(streams, types, (TRAIN_END, CALIBRATION_END, TEST_END),
                            labels=labels)
    assert report["label"] == "Experimental"
    assert report["manifest"]["model_version"] == "m8-models-v2"
    assert report["manifest"]["requirements"]["min_active_days"] == 14
    assert report["manifest"]["requirements"]["min_calibration_windows"] == 100
    by_model = {row["model"]: row for row in report["results"]}
    assert set(by_model) == {"ECOD", "Markov", "ECOD+Markov (union)"}
    combo = {row["technique"]: row for row in by_model["ECOD+Markov (union)"]["per_technique"]}
    for technique in ("Resource fan-out", "Unexpected API sequence"):
        assert combo[technique]["precision"] == 1.0
        assert combo[technique]["recall"] == 1.0
        assert combo[technique]["false_positive_rate"] == 0.0
        assert combo[technique]["target_met"] is True
    # Combo reporting adds no findings: the per-model findings already are
    # the union alert set (6 fan-out + 6 sequence on this fixture).
    assert len(report["findings"]) == 12
    sparse = [row for row in report["identity_support"]
              if row["identity"] == "synthetic-sparse-ecs"][0]
    assert sparse["eligible"] is False
