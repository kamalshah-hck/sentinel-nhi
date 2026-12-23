"""Automated accessibility DOM checks (scripts/a11y_dom_checks.py).

axe-core/pa11y need a browser + npm packages, unavailable in this
Python-only environment, so the stdlib checker is the automated
floor. It parses rendered pages; it does not run JS, compute
layout/focus order, or replace screen-reader and participant
testing, neither of which has been done yet.
"""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "a11y_dom_checks", ROOT / "scripts" / "a11y_dom_checks.py")
a11y = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(a11y)

GOOD_PAGE = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Example | Sentinel-NHI</title></head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<header>Sentinel-NHI</header>
<main id="main-content" tabindex="-1">
<h1>Example</h1>
<nav aria-label="Workspace pages"><a href="/">Inventory</a></nav>
<h2>Section</h2>
<img src="chart.png" alt="Drift chart">
<img src="decoration.png" alt="">
<form>
<label for="q">Search</label><input id="q" name="q">
<label>Wrapped <input name="wrapped"></label>
<label for="pw">Password</label>
<input id="pw" name="password" type="password"
       autocomplete="current-password">
<button type="submit">Apply</button>
</form>
<button type="button" aria-label="Close dialog"></button>
<table><caption>Identities table</caption>
<tr><th scope="col">Name</th></tr><tr><td>role-a</td></tr></table>
</main>
<footer>Footer</footer>
</body>
</html>
"""


def rules(html):
    return {v.split("[")[1].split("]")[0]
            for v in a11y.check_html(html, "test")}


def test_good_page_passes():
    assert a11y.check_html(GOOD_PAGE, "test") == []


@pytest.mark.parametrize("mutate,rule", [
    (lambda h: h.replace("<!doctype html>", ""), "doctype"),
    (lambda h: h.replace(' lang="en"', ""), "lang"),
    (lambda h: h.replace("Example | Sentinel-NHI", "@@PAGE_TITLE@@"),
     "title"),
    (lambda h: h.replace("initial-scale=1",
                         "initial-scale=1,user-scalable=no"), "viewport"),
    (lambda h: h.replace("<h1>Example</h1>",
                         "<h1>Example</h1><h1>Second</h1>"), "h1"),
    (lambda h: h.replace("<h2>Section</h2>", "<h4>Section</h4>"),
     "heading-order"),
    (lambda h: h.replace("<footer>Footer</footer>", ""), "landmark"),
    (lambda h: h.replace(' aria-label="Workspace pages"', ""), "landmark"),
    (lambda h: h.replace('href="#main-content"', 'href="/"'),
     "skip-link"),
    (lambda h: h.replace(' alt="Drift chart"', ""), "img-alt"),
    (lambda h: h.replace('<label for="q">Search</label>', ""),
     "form-label"),
    (lambda h: h.replace(' autocomplete="current-password"', ""),
     "autocomplete"),
    (lambda h: h.replace(">Apply</button>", "></button>"), "button-name"),
    (lambda h: h.replace(' type="submit"', ""), "button-type"),
    (lambda h: h.replace(">Inventory</a>", "></a>"), "link-name"),
    (lambda h: h.replace('href="/"', 'href="javascript:void(0)"'),
     "link-href"),
    (lambda h: h.replace('id="q"', 'id="main-content"'), "duplicate-id"),
    (lambda h: h.replace("<h2>Section</h2>",
                         '<h2 aria-labelledby="missing-id">Section</h2>'),
     "aria-ref"),
    (lambda h: h.replace('tabindex="-1"', 'tabindex="3"'), "tabindex"),
    (lambda h: h.replace('<button type="button" aria-label=',
                         '<button type="button" aria-hidden="true" '
                         'aria-label='), "aria-hidden-focusable"),
    (lambda h: h.replace("<caption>Identities table</caption>", ""),
     "table-caption"),
    (lambda h: h.replace(' scope="col"', ""), "table-scope"),
])
def test_each_rule_catches_its_violation(mutate, rule):
    assert rule in rules(mutate(GOOD_PAGE))


def test_rendered_dashboard_pages_pass():
    violations, checked = a11y.run()
    assert checked == 8
    assert violations == []


def test_cli_exit_codes(tmp_path):
    assert a11y.main([]) == 0
    bad = tmp_path / "bad.html"
    bad.write_text("<html><body><h1>x</h1></body></html>",
                   encoding="utf-8")
    assert a11y.main([str(bad)]) == 1
    with pytest.raises(SystemExit) as excinfo:
        a11y.main([str(tmp_path / "missing.html")])
    assert excinfo.value.code == 2


def test_css_checks_catch_missing_focus_and_bad_contrast():
    good = a11y.shell_css()
    assert a11y.check_css(good, "shell") == []
    no_focus = good.replace(":focus-visible", ":focus")
    assert any("[focus-style]" in v
               for v in a11y.check_css(no_focus, "shell"))
    pale = good.replace("--muted:#53636e", "--muted:#c9d2d8")
    assert any("[contrast]" in v and "--muted" in v
               for v in a11y.check_css(pale, "shell"))


def test_contrast_ratio_known_values():
    assert a11y.contrast_ratio("#000000", "#ffffff") == pytest.approx(21.0)
    assert a11y.contrast_ratio("#ffffff", "#ffffff") == pytest.approx(1.0)


def test_js_built_submit_buttons_are_typed():
    # JS-built DOM is outside the static parser; pin the helper.
    governance = (ROOT / "sentinel_nhi" / "static"
                  / "governance.js").read_text(encoding="utf-8")
    assert 'control.type = "submit";' in governance
    assert 'control.type = "button";' in governance
