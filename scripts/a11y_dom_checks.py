#!/usr/bin/env python3
"""Automated accessibility DOM checks (stdlib only, no browser).

Why this exists: axe-core / pa11y need a browser + npm packages,
neither of which is available in every environment this repo is
checked in (CI here is Python-only, no cloud credentials, no
browser). This script is the dependency-free floor: it parses the
rendered dashboard pages with ``html.parser`` and checks the
structural rules that can be decided from static HTML/CSS.

    python scripts/a11y_dom_checks.py              # all rendered pages
    python scripts/a11y_dom_checks.py page.html    # specific file(s)
    python scripts/a11y_dom_checks.py --json       # machine-readable

Exit code 0 = no violations, 1 = violations found, 2 = usage error.

Rules checked per page: doctype, ``lang``, non-empty ``<title>``
(without unrendered ``@@`` placeholders), viewport that does not
disable zoom, exactly one ``<h1>``, no skipped heading levels,
header/nav/main/footer landmarks, labelled nav, skip link to the
main landmark as the first link, ``alt`` on every ``<img>``, an
explicit label (``label for=``, wrapping ``<label>``, or ARIA) on
every form control, accessible names on buttons and links, explicit
``type`` on every ``<button>``, no duplicate ids, ARIA id references
(``aria-labelledby``/``-describedby``/``-controls``/``-owns``) that
resolve, no positive ``tabindex``, no focusable element hidden with
``aria-hidden="true"``, ``autocomplete`` on password fields, and
caption + ``scope`` on static tables. Shared-CSS checks: a visible
``:focus-visible`` outline, a ``.skip-link:focus`` reveal,
``prefers-reduced-motion`` support, and WCAG AA contrast (>= 4.5:1)
for the declared palette pairs plus the hard-coded text colours the
palette test does not cover.

What this is NOT: it does not run JavaScript, so JS-built DOM is
only covered by the static assertions in
``tests/test_accessibility_static.py``; it does not compute layout,
focus order, or rendered contrast; and it is not a substitute for
participant usability testing or screen-reader testing, neither of
which has been done yet. Those remain owed before any usability
claim. When a browser is available, run axe-core/pa11y as well.
"""

import argparse
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}
CONTROL_TAGS = ("input", "select", "textarea")
ARIA_IDREF_ATTRS = (
    "aria-labelledby", "aria-describedby", "aria-controls", "aria-owns",
)
# (foreground, background) pairs actually used for normal text.
# CSS variables are resolved from the shell's :root palette; literal
# hex pairs cover hard-coded text colours outside the palette.
CONTRAST_PAIRS = [
    ("--ink", "--page"), ("--ink", "--surface"),
    ("--muted", "--page"), ("--muted", "--surface"),
    ("--subtle", "--page"), ("--subtle", "--surface"),
    ("--link", "--page"), ("--link", "--surface"),
    ("--footer-muted", "--page"),
    ("--header-muted", "--header-bg"),
    ("--on-primary", "--primary-bg"),
    ("--focus", "--page"), ("--focus", "--surface"),
    ("#527067", "#f5f4ef"),   # .eyebrow on page
    ("#597268", "#fafbf9"),   # .role span on role background
    ("#267158", "#ffffff"),   # .rule strong (Allow)
    ("#a73f37", "#ffffff"),   # .rule.deny strong / .change-removed
    ("#9a4c16", "#ffffff"),   # .change-added
    ("#5b6c64", "#ffffff"),   # .comparison th
    ("#285244", "#f5f4ef"),   # .workspace-nav a
    ("#285244", "#e8f0e9"),   # .workspace-nav a:hover
    ("#174f42", "#ffffff"),   # .secondary button text
    ("#286650", "#f5f4ef"),   # footer a
    ("#597068", "#f5f4ef"),   # #resource
]


class _Page(HTMLParser):
    """Collect the facts the rules need, with an open-element stack
    so wrapping <label> and aria-hidden ancestry can be decided."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.doctype = False
        self.tags = []            # (tag, attrs)
        self.headings = []        # levels in document order
        self.title_parts = []
        self.controls = []        # (tag, attrs, wrapped_in_label)
        self.label_fors = set()
        self.buttons = []         # (attrs, text)
        self.links = []           # (attrs, text)
        self.images = []          # attrs
        self.tables = []          # {"caption": bool, "attrs": attrs}
        self.table_headers = []   # attrs of each <th>
        self._stack = []          # (tag, attrs) currently open
        self._capture = None      # [tag, attrs, [text parts]]
        self._in_title = False
        self._open_table = None

    def handle_decl(self, decl):
        if decl.strip().lower().startswith("doctype"):
            self.doctype = True

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        if tag == "title":
            self._in_title = True
        if re.fullmatch(r"h[1-6]", tag):
            self.headings.append(int(tag[1]))
        if tag in CONTROL_TAGS and a.get("type") != "hidden":
            wrapped = any(t == "label" for t, _ in self._stack)
            self.controls.append((tag, a, wrapped))
        if tag == "label" and a.get("for"):
            self.label_fors.add(a["for"])
        if tag == "img":
            self.images.append(a)
            if self._capture is not None and a.get("alt"):
                self._capture[2].append(a["alt"])
        if tag == "table":
            self._open_table = {"caption": False, "attrs": a}
            self.tables.append(self._open_table)
        if tag == "caption" and self._open_table is not None:
            self._open_table["caption"] = True
        if tag == "th":
            self.table_headers.append(a)
        if tag in ("button", "a") and self._capture is None:
            self._capture = [tag, a, []]
        if tag not in VOID_TAGS:
            self._stack.append((tag, a))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "table":
            self._open_table = None
        if self._capture and self._capture[0] == tag:
            kind, a, parts = self._capture
            target = self.buttons if kind == "button" else self.links
            target.append((a, "".join(parts).strip()))
            self._capture = None
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)
        if self._capture:
            self._capture[2].append(data)

    @property
    def title(self):
        return "".join(self.title_parts).strip()


def _luminance(hex_color):
    h = hex_color.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    channels = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
              for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast_ratio(foreground, background):
    hi, lo = sorted((_luminance(foreground), _luminance(background)),
                    reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def check_html(html, source="<html>"):
    """Return a list of violation strings for one rendered page."""
    page = _Page()
    page.feed(html)
    page.close()
    out = []

    def fail(rule, detail):
        out.append(f"{source}: [{rule}] {detail}")

    if not page.doctype:
        fail("doctype", "missing <!doctype html>")
    html_attrs = next((a for t, a in page.tags if t == "html"), None)
    if html_attrs is None:
        fail("lang", "no <html> element")
    elif not (html_attrs.get("lang") or "").strip():
        fail("lang", "<html> has no lang attribute")
    if not page.title:
        fail("title", "missing or empty <title>")
    elif "@@" in page.title:
        fail("title", f"unrendered placeholder in title {page.title!r}")

    viewport = next((a.get("content", "") for t, a in page.tags
                     if t == "meta" and a.get("name") == "viewport"), None)
    if viewport is None:
        fail("viewport", "missing viewport meta")
    else:
        compact = viewport.replace(" ", "").lower()
        if "user-scalable=no" in compact or "user-scalable=0" in compact:
            fail("viewport", "viewport disables zoom (user-scalable=no)")
        match = re.search(r"maximum-scale=([0-9.]+)", compact)
        if match and float(match.group(1)) < 2:
            fail("viewport", "viewport maximum-scale < 2 blocks zoom")

    if page.headings.count(1) != 1:
        fail("h1", f"expected exactly one <h1>, found "
                   f"{page.headings.count(1)}")
    if page.headings and page.headings[0] != 1:
        fail("heading-order",
             f"first heading is h{page.headings[0]}, not h1")
    for prev, cur in zip(page.headings, page.headings[1:]):
        if cur > prev + 1:
            fail("heading-order", f"heading jumps h{prev} -> h{cur}")

    for landmark in ("header", "nav", "main", "footer"):
        if not any(t == landmark for t, _ in page.tags):
            fail("landmark", f"missing <{landmark}> landmark")
    for tag, attrs in page.tags:
        if tag == "nav" and not (attrs.get("aria-label")
                                 or attrs.get("aria-labelledby")):
            fail("landmark", "<nav> has no aria-label/aria-labelledby")
    main_attrs = next((a for t, a in page.tags if t == "main"), {})
    main_id = main_attrs.get("id")
    if not main_id:
        fail("skip-link", "<main> has no id for a skip link target")
    elif not page.links or page.links[0][0].get("href") != f"#{main_id}":
        fail("skip-link",
             f"first link is not a skip link to #{main_id}")
    elif "skip" not in page.links[0][1].lower() \
            and "skip" not in (page.links[0][0].get("aria-label") or ""):
        fail("skip-link", "skip link has no accessible 'skip' name")

    for attrs in page.images:
        if "alt" not in attrs:
            fail("img-alt", f"<img> without alt: {attrs.get('src', '?')}")

    for tag, attrs, wrapped in page.controls:
        labelled = wrapped \
            or (attrs.get("id") and attrs["id"] in page.label_fors) \
            or attrs.get("aria-label") or attrs.get("aria-labelledby") \
            or attrs.get("title")
        if not labelled:
            fail("form-label", f"unlabelled <{tag}> {attrs}")
        if tag == "input" and attrs.get("type") == "password" \
                and attrs.get("autocomplete") not in (
                    "current-password", "new-password"):
            fail("autocomplete",
                 "password field lacks autocomplete="
                 "current-password/new-password")

    for attrs, text in page.buttons:
        if not text and not attrs.get("aria-label"):
            fail("button-name", f"button without accessible name {attrs}")
        if attrs.get("type") not in ("button", "submit", "reset"):
            fail("button-type",
                 f"button without explicit type: {text or attrs!r}")
    for attrs, text in page.links:
        if not text and not attrs.get("aria-label"):
            fail("link-name", f"link without accessible name {attrs}")
        href = attrs.get("href")
        if href is None or href.strip() == "":
            fail("link-href", f"link without href {attrs}")
        elif href.strip().lower().startswith("javascript:"):
            fail("link-href", f"javascript: link {href!r}")

    ids = [a["id"] for _, a in page.tags if a.get("id")]
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        fail("duplicate-id", f"id {dup!r} used {ids.count(dup)} times")
    id_set = set(ids)
    for tag, attrs in page.tags:
        for attr in ARIA_IDREF_ATTRS:
            for ref in (attrs.get(attr) or "").split():
                if ref not in id_set:
                    fail("aria-ref",
                         f"<{tag}> {attr} references missing id {ref!r}")
        tabindex = attrs.get("tabindex")
        if tabindex is not None:
            try:
                if int(tabindex) > 0:
                    fail("tabindex",
                         f"positive tabindex={tabindex} on <{tag}>")
            except ValueError:
                fail("tabindex", f"non-numeric tabindex={tabindex!r}")
        if attrs.get("aria-hidden") == "true" and (
                tag in ("a", "button", "input", "select", "textarea")
                or (tabindex is not None and tabindex != "-1")):
            fail("aria-hidden-focusable",
                 f"focusable <{tag}> hidden with aria-hidden=true")

    for table in page.tables:
        if not table["caption"] and not (
                table["attrs"].get("aria-label")
                or table["attrs"].get("aria-labelledby")):
            fail("table-caption", "table without caption or aria-label")
    for attrs in page.table_headers:
        if attrs.get("scope") not in ("col", "row", "colgroup", "rowgroup"):
            fail("table-scope", f"<th> without scope {attrs}")

    return out


def check_css(css, source="<css>"):
    """Focus/reduced-motion presence + declared contrast pairs."""
    out = []

    def fail(rule, detail):
        out.append(f"{source}: [{rule}] {detail}")

    if ":focus-visible" not in css:
        fail("focus-style", "no :focus-visible rule")
    elif not re.search(r":focus-visible[^{}]*\{[^}]*outline\s*:\s*"
                       r"(?!none|0\b)[^;}]+", css):
        fail("focus-style",
             ":focus-visible rule has no visible outline")
    if ".skip-link:focus" not in css:
        fail("focus-style", "no .skip-link:focus reveal rule")
    if "prefers-reduced-motion" not in css:
        fail("reduced-motion", "no prefers-reduced-motion support")

    root = re.search(r":root\{([^}]*)\}", css)
    palette = dict(re.findall(r"(--[\w-]+):(#[0-9a-fA-F]{3,6})",
                              root.group(1))) if root else {}
    for fg, bg in CONTRAST_PAIRS:
        fg_hex = palette.get(fg, fg if fg.startswith("#") else None)
        bg_hex = palette.get(bg, bg if bg.startswith("#") else None)
        if fg_hex is None or bg_hex is None:
            fail("contrast", f"palette variable missing for {fg} on {bg}")
            continue
        ratio = contrast_ratio(fg_hex, bg_hex)
        if ratio < 4.5:
            fail("contrast",
                 f"{fg} ({fg_hex}) on {bg} ({bg_hex}) is "
                 f"{ratio:.2f}:1 (< 4.5:1 WCAG AA normal text)")
    return out


def rendered_pages():
    """(source, html) for every dashboard page, demo shell included.

    The synthetic demo and the live dashboard serve this same shell
    (workspace_pages.render_page), so checking these pages checks
    what a demo visitor's browser receives before JS runs.
    """
    from sentinel_nhi.workspace_pages import PAGES, render_page
    return [(f"rendered {path}", render_page(path)) for path in PAGES]


def shell_css():
    shell = (ROOT / "sentinel_nhi" / "static" / "index.html").read_text(
        encoding="utf-8")
    return "\n".join(re.findall(r"<style>(.*?)</style>", shell, re.S))


def run(paths=None):
    """Return (violations, pages_checked)."""
    violations = []
    if paths:
        pages = [(str(p), Path(p).read_text(encoding="utf-8"))
                 for p in paths]
    else:
        pages = rendered_pages()
    for source, html in pages:
        violations.extend(check_html(html, source))
    violations.extend(check_css(shell_css(), "sentinel_nhi/static/index.html <style>"))
    return violations, len(pages)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Automated accessibility DOM checks (stdlib; "
                    "not a substitute for screen-reader or "
                    "participant testing)")
    parser.add_argument("paths", nargs="*",
                        help="HTML files to check (default: every "
                             "rendered dashboard page)")
    parser.add_argument("--json", action="store_true",
                        help="emit violations as JSON")
    args = parser.parse_args(argv)
    for path in args.paths:
        if not Path(path).is_file():
            parser.exit(2, f"a11y_dom_checks: no such file: {path}\n")
    violations, checked = run(args.paths or None)
    if args.json:
        print(json.dumps({"pages_checked": checked,
                          "violations": violations}, indent=2))
    elif violations:
        print(f"FAIL: {len(violations)} accessibility violation(s) "
              f"across {checked} page(s):")
        for violation in violations:
            print(f"  - {violation}")
    else:
        print(f"PASS: no accessibility DOM violations across "
              f"{checked} rendered page(s) + shared CSS. "
              f"(Static DOM only: no JS execution, no screen-reader "
              f"or participant testing -- still owed.)")
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
