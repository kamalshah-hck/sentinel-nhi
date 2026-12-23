# Accessibility: automated checks

Automated, code-side accessibility checking for the dashboard.
This complements `tests/test_accessibility_static.py`; it does not
replace human testing.

## What runs

```bash
python scripts/a11y_dom_checks.py            # all 8 rendered pages + CSS
python scripts/a11y_dom_checks.py --json     # machine-readable
python scripts/a11y_dom_checks.py page.html  # a specific file
```

`scripts/a11y_dom_checks.py` is stdlib-only (`html.parser`, no
browser, no npm). axe-core and pa11y both need a browser plus npm
packages, which are not available in every environment this repo is
checked in (CI is Python-only), so this script is the
dependency-free floor that always runs. Its rules are covered by
`tests/test_a11y_dom_checks.py`, including a mutation test per rule.

Checked per rendered page (the synthetic demo and the live
dashboard serve the same shell, so these are the pages a demo
visitor receives before JavaScript runs): doctype, `lang`, title
without unrendered placeholders, zoomable viewport, exactly one
`<h1>`, heading order, header/nav/main/footer landmarks, labelled
nav, skip link as the first link, `img alt`, explicit labels on
form controls, accessible names on buttons/links, explicit
`type` on every button, duplicate ids, resolvable ARIA id
references, no positive `tabindex`, no focusable
`aria-hidden="true"` element, password `autocomplete`, and table
caption/`scope`. Shared CSS: visible `:focus-visible` outline,
skip-link reveal, `prefers-reduced-motion`, and WCAG AA contrast
(≥ 4.5:1) for the declared palette pairs plus the hard-coded text
colours outside the palette.

First run (2026-12-23) found 22 violations across the 8 pages, all
one class: buttons without an explicit `type` (8 unique buttons —
sign-in/sign-out, two filter submits, two administration submits,
and the two permission-preview actions), plus the JS
`submitButton()` helper in `governance.js`. All fixed by declaring
`type="submit"` inside forms and `type="button"` outside them;
the checker now passes on all 8 pages.

## What is still not done

- **Screen-reader testing: not done.** No NVDA/JAWS/VoiceOver pass
  has been run. JS-built DOM (identity lists, evidence tables,
  triage forms) is only covered by static assertions, not by a
  live accessibility tree.
- **Participant usability testing: not done.** No user has been
  observed using the dashboard.
- **axe-core/pa11y in a real browser: not run** in this
  environment (no browser/npm packages available). Run them when
  a browser is available; they catch rendered-layout, focus-order,
  and computed-contrast issues a static parser cannot.
- Keyboard-only traversal of the full JS flows has not been
  recorded end to end.

Until those are done, the honest claim is: automated static DOM
checks pass; assistive-technology and participant testing remain
owed before any usability claim.
