"""M8 model fitting with frozen calibration and per-technique evaluation."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from importlib.metadata import version
from math import ceil, log
from statistics import mean

from sentinel_nhi.anomaly import MIN_WINDOWS, event_history, hourly_features, hour_of, sessions


MODEL_VERSION = "m8-models-v2"
# A 99th-percentile threshold needs at least 100 scored calibration windows
# (one expected exceedance); fewer is a sparse cohort, exposed not scored.
MIN_CALIBRATION_WINDOWS = 100
SEED = 721
TAIL_QUANTILE = .99
TARGETS = {"precision": .60, "recall": .70}


class FrozenECOD:
    """ECOD tails and skew estimated on training data only, with add-one tail smoothing."""

    def __init__(self, vectors):
        self.columns = [sorted(column) for column in zip(*vectors)]
        self.skew = []
        for column in self.columns:
            center = mean(column)
            third_moment = sum((value - center) ** 3 for value in column)
            self.skew.append((third_moment > 0) - (third_moment < 0))

    def score(self, vector):
        total = 0
        for value, column, skew in zip(vector, self.columns, self.skew, strict=True):
            denominator = len(column) + 1
            left = -log((bisect_right(column, value) + 1) / denominator)
            right = -log((len(column) - bisect_left(column, value) + 1) / denominator)
            corrected = left if skew < 0 else right if skew > 0 else left + right
            total += max(left, right, corrected)
        return total


class Markov:
    """Average first-order transition surprise with Laplace smoothing and an unseen token.

    The unseen token is an open-set marker, not a real action: transitions
    out of it are smoothed against the pooled training transition count, so
    a sequence of entirely novel actions is not scored as more likely than
    a rare known transition merely because the unseen token has no starts.
    """

    def __init__(self, sequences):
        self.vocabulary = {action for sequence in sequences for action in sequence}
        self.pairs = Counter(pair for sequence in sequences for pair in zip(sequence, sequence[1:]))
        self.starts = Counter()
        for (action, _), count in self.pairs.items():
            self.starts[action] += count
        self.total_transitions = sum(self.pairs.values())

    def score(self, sequence):
        mapped = [action if action in self.vocabulary else None for action in sequence]
        return mean(
            -log((self.pairs[first, second] + 1)
                 / ((self.total_transitions if first is None else self.starts[first])
                    + len(self.vocabulary) + 1))
            for first, second in zip(mapped, mapped[1:])
        )


def cohort_units(streams, identity_types, boundaries):
    """Build disjoint UTC splits. The first part supplies history, without using later events."""
    train_end, calibration_end, test_end = boundaries
    by_type = defaultdict(lambda: {name: [] for name in ("train", "calibration", "test")})
    support = []
    for identity, events in streams.items():
        kind = identity_types[identity]
        history = event_history(events, train_end)
        if kind is None:
            history["eligible"] = False
            history["reasons"].append("No unambiguous workload type.")
        support.append({"identity": identity, "type": kind, **history})
        if not history["eligible"]:
            continue
        # Session streams are split first to avoid using any post-cutoff event during calibration.
        for name, lower, upper in (("train", None, train_end), ("calibration", train_end, calibration_end),
                                   ("test", calibration_end, test_end)):
            rows = [event for event in events if (lower is None or event.time >= lower) and event.time < upper]
            sequences = defaultdict(list)
            for group in sessions(rows):
                if len(group) >= 2:
                    sequences[hour_of(group[-1].time)].append(tuple(event.action for event in group))
            for hour, vector in hourly_features(event for event in events if event.time < upper):
                if lower is None or hour >= lower:
                    by_type[kind][name].append((identity, hour, vector, sequences[hour]))
    return by_type, support


def score_rows(model, rows):
    keys = [(identity, hour) for identity, hour, _, _ in rows]
    name, estimator = model
    if name == "Isolation Forest":
        values = -estimator.score_samples([vector for _, _, vector, _ in rows])
    elif name == "ECOD":
        values = [estimator.score(vector) for _, _, vector, _ in rows]
    else:
        values = [max(map(estimator.score, sequences), default=None) for _, _, _, sequences in rows]
    return {key: float(value) for key, value in zip(keys, values, strict=True) if value is not None}


def fit_cohort(parts):
    train = parts["train"]
    vectors = [row[2] for row in train]
    sequences = [sequence for row in train for sequence in row[3]]
    models, unavailable = {}, []
    if len(vectors) >= MIN_WINDOWS:
        models["ECOD"] = FrozenECOD(vectors)
        try:
            from sklearn.ensemble import IsolationForest
        except ImportError:
            unavailable.append("Isolation Forest dependencies unavailable.")
        else:
            models["Isolation Forest"] = IsolationForest(n_estimators=100, random_state=SEED, n_jobs=1).fit(vectors)
    if sequences:
        models["Markov"] = Markov(sequences)
    fitted, calibration_scored = {}, {}
    for name, estimator in models.items():
        values = sorted(score_rows((name, estimator), parts["calibration"]).values())
        calibration_scored[name] = len(values)
        if len(values) >= MIN_CALIBRATION_WINDOWS:
            threshold = values[ceil(TAIL_QUANTILE * len(values)) - 1]
            fitted[name] = (estimator, threshold)
        else:
            unavailable.append(
                f"{name} calibration has {len(values)} scored windows; at least "
                f"{MIN_CALIBRATION_WINDOWS} are required for a 99th-percentile threshold.")
    support = {name + "_windows": len(rows) for name, rows in parts.items()}
    return fitted, {**support, "training_sessions": len(sequences),
                    "calibration_scored": calibration_scored,
                    "calibrated_models": list(fitted), "unavailable": unavailable}


def per_technique(scores, threshold, labels, technique, test_keys):
    """Use this technique's positives and shared benign negatives; report unscored positives."""
    positives = {key for key in test_keys if labels.get(key) == technique}
    negatives = test_keys - labels.keys()
    alerts = {key for key, value in scores.items() if value > threshold}
    tp = len(alerts & positives)
    fp = len(alerts & negatives)
    fn = len(positives) - tp
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / len(positives) if positives else None
    false_positive_rate = fp / len(negatives) if negatives else None
    return {"technique": technique, "support": len(positives), "benign_support": len(negatives),
            "unscored_positives": len(positives - scores.keys()), "unscored_benign": len(negatives - scores.keys()),
            "true_positive": tp, "false_positive": fp, "false_negative": fn,
            "precision": precision, "recall": recall, "false_positive_rate": false_positive_rate,
            "undefined": [name for name, value in (("precision", precision), ("recall", recall),
                                                   ("false_positive_rate", false_positive_rate)) if value is None],
            "target_met": precision is not None and recall is not None
            and precision >= TARGETS["precision"] and recall >= TARGETS["recall"]}


def package_versions():
    return {name: version(name) for name in ("scikit-learn", "numpy", "scipy", "joblib", "threadpoolctl", "cloudpickle")}
