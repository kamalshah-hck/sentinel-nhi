"""_possible_bands analytic states must equal brute-force enumeration."""

import random
from fractions import Fraction
from itertools import product

from sentinel_nhi.risk import BANDS, BASE_WEIGHTS, LEVELS, _band, _possible_bands


def brute(details, lower):
    categories = [f for f in LEVELS if details[f]["value"] is None]
    continuous = sum(details[f]["upper_points"] for f in ("G", "C")
                     if details[f]["value"] is None)
    names = [name for _, name in BANDS]
    possible = set()
    for levels in product(*(LEVELS[f] for f in categories)):
        assumed = dict(zip(categories, map(Fraction, levels)))
        if all(assumed.get(f, details[f]["value"]) == 1 for f in ("E", "P")):
            possible.add("Critical")
        else:
            minimum = lower + sum(100 * details[f]["weight"] * v for f, v in assumed.items())
            possible.update(names[names.index(_band(minimum)):
                                  names.index(_band(minimum + continuous)) + 1])
    return [name for name in names if name in possible]


def test_possible_bands_matches_brute_force_randomized():
    rng = random.Random(20261222)
    for _ in range(400):
        # Random nonnegative weights summing to one (exact fractions).
        cuts = sorted(rng.randrange(101) for _ in range(5))
        shares = [b - a for a, b in zip([0, *cuts], [*cuts, 100])]
        weights = {f: Fraction(s, 100) for f, s in zip(BASE_WEIGHTS, shares)}
        details = {}
        lower = Fraction(0)
        for factor in BASE_WEIGHTS:
            if factor in LEVELS:
                value = rng.choice([None, *LEVELS[factor]])
                value = Fraction(value) if value is not None else None
            else:
                value = rng.choice([None, Fraction(0), Fraction(1, 3), Fraction(1)])
            points = 100 * weights[factor]
            lower_points = Fraction(0) if value is None else value * points
            lower += lower_points
            details[factor] = {"value": value, "weight": weights[factor],
                               "lower_points": lower_points,
                               "upper_points": points if value is None else lower_points}
        assert _possible_bands(details, lower) == brute(details, lower)


def test_score_bounds_matches_score_risk_randomized():
    from sentinel_nhi.risk import _perturbed, _score_bounds, score_risk
    rng = random.Random(7)
    for _ in range(200):
        factors = {}
        for factor in BASE_WEIGHTS:
            if factor in LEVELS:
                factors[factor] = rng.choice([None, *LEVELS[factor]])
            else:
                factors[factor] = rng.choice([None, 0, .37, 1])
        weights = _perturbed(BASE_WEIGHTS, rng.choice(list(BASE_WEIGHTS)),
                             rng.choice([-20, 20]))
        full = score_risk(factors, weights)
        light = _score_bounds(factors, weights)
        assert light == {key: full[key] for key in
                         ("lower", "upper", "possible_bands", "band", "missing")}


def test_presentation_cache_is_mutation_isolated():
    from sentinel_nhi.risk import band_presentation
    factors = {"E": 0, "P": .5, "D": None, "G": None, "C": 0, "O": None}
    first = band_presentation(factors)
    first["possible_bands"].append("Bogus")
    first["display_band"] = "Bogus"
    second = band_presentation(factors)
    assert "Bogus" not in second["possible_bands"]
    assert second["display_band"] != "Bogus"
