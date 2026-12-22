"""Static accessibility checks (NFR-USE, code-side only).

These parse the rendered dashboard pages and shared CSS/JS. They do not
replace participant usability testing or assistive-technology testing,
neither of which has been done yet.
"""
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from sentinel_nhi.workspace_pages import PAGES, render_page

STATIC = Path(__file__).parent.parent / "sentinel_nhi" / "static"
SHELL = (STATIC / "index.html").read_text(encoding="utf-8")
GOVERNANCE = (STATIC / "governance.js").read_text(encoding="utf-8")


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []          # (tag, attrs dict)
        self.headings = []      # levels in document order
        self.title = ""
        self._in_title = False
        self.controls = []      # (tag, attrs) for input/select/textarea
        self.label_fors = set()
        self.buttons = []       # (attrs, text)
        self.links = []         # (attrs, text)
        self._capture = None    # [tag, attrs, [text parts]]

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        if tag == "title":
            self._in_title = True
        if re.fullmatch(r"h[1-6]", tag):
            self.headings.append(int(tag[1]))
        if tag in ("input", "select", "textarea") and a.get("type") != "hidden":
            self.controls.append((tag, a))
        if tag == "label" and a.get("for"):
            self.label_fors.add(a["for"])
        if tag in ("button", "a"):
            self._capture = [tag, a, []]

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if self._capture and self._capture[0] == tag:
            kind, a, parts = self._capture
            (self.buttons if kind == "button" else self.links).append(
                (a, "".join(parts).strip()))
            self._capture = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self._capture:
            self._capture[2].append(data)


def parse(path):
    page = Page()
    page.feed(render_page(path))
    return page


@pytest.mark.parametrize("path", list(PAGES))
def test_page_language_title_landmarks_skip_link(path):
    page = parse(path)
    html_attrs = next(a for t, a in page.tags if t == "html")
    assert html_attrs.get("lang") == "en"
    assert page.title.strip().endswith("| Sentinel-NHI")
    assert "@@" not in page.title
    for landmark in ("header", "nav", "main", "footer"):
        assert any(t == landmark for t, _ in page.tags), landmark
    nav = next(a for t, a in page.tags if t == "nav")
    assert nav.get("aria-label")
    main = next(a for t, a in page.tags if t == "main")
    assert main.get("id") == "main-content"
    skip = [(a, text) for a, text in page.links if a.get("href") == "#main-content"]
    assert skip and "skip" in skip[0][1].lower()
    assert skip[0][0].get("class") == "skip-link"


@pytest.mark.parametrize("path", list(PAGES))
def test_single_h1_and_heading_order(path):
    page = parse(path)
    assert page.headings.count(1) == 1
    assert page.headings[0] == 1
    for prev, cur in zip(page.headings, page.headings[1:]):
        assert cur <= prev + 1, f"heading jumps h{prev} -> h{cur}"


@pytest.mark.parametrize("path", list(PAGES))
def test_every_form_control_has_explicit_label(path):
    page = parse(path)
    assert page.controls, "expected form controls on every rendered page"
    for tag, attrs in page.controls:
        labelled = (attrs.get("id") and attrs["id"] in page.label_fors) \
            or attrs.get("aria-label") or attrs.get("aria-labelledby")
        assert labelled, f"unlabelled {tag} {attrs}"


@pytest.mark.parametrize("path", list(PAGES))
def test_buttons_and_links_have_accessible_names(path):
    page = parse(path)
    for attrs, text in page.buttons + page.links:
        assert text or attrs.get("aria-label"), attrs
    ids = [a["id"] for _, a in page.tags if a.get("id")]
    assert len(ids) == len(set(ids)), "duplicate ids"


def test_shared_css_focus_visible_and_reduced_motion():
    assert ":focus-visible" in SHELL
    assert "outline:3px solid var(--focus)" in SHELL
    assert "@media (prefers-reduced-motion: reduce)" in SHELL
    assert ".skip-link:focus" in SHELL


def test_dynamic_tables_have_scope_and_caption():
    # Both table builders (comparison + evidenceTable) set th scope=col
    # and append a caption; governance.js reuses evidenceTable.
    assert SHELL.count("th.scope='col'") == 2
    assert "text('caption','Permission answers before and after" in SHELL
    assert "text('caption',caption||headers.join(', ')+' table')" in SHELL
    assert "evidenceTable(" in GOVERNANCE


def test_dynamic_controls_labelled_and_status_live():
    # JS-built fields get a generated id wired to label htmlFor.
    assert "wrapper.htmlFor = input.id" in GOVERNANCE
    assert "label.htmlFor = choice.id" in GOVERNANCE
    assert "label.htmlFor = days.id" in GOVERNANCE
    assert "policyOption.htmlFor = includeBucket.id" in GOVERNANCE
    # Repeated/ambiguous button names are disambiguated.
    assert '"Open evidence for " + row.name' in GOVERNANCE
    assert '"Previous page of identities"' in GOVERNANCE
    assert '"Next page of identities"' in GOVERNANCE
    # Dynamic status text is announced.
    assert 'message.setAttribute("role", "status")' in GOVERNANCE
    assert "status.setAttribute('role','status')" in SHELL
    assert "checks.setAttribute('aria-live','polite')" in SHELL


def test_no_click_only_divs_or_unlabelled_images():
    for source in (SHELL, GOVERNANCE):
        assert not re.search(r"<div[^>]*onclick", source)
        assert not re.search(r"text\(['\"]div['\"][^)]*\)\.addEventListener", source)
    # Decorative brand mark is hidden from assistive tech; no <img> ships.
    assert '<span class="mark" aria-hidden="true">' in SHELL
    assert "<img" not in SHELL


def _luminance(hex_color):
    h = hex_color.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    channels = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
              for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(fg, bg):
    hi, lo = sorted((_luminance(fg), _luminance(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_declared_palette_meets_wcag_aa_normal_text():
    root = re.search(r":root\{([^}]*)\}", SHELL).group(1)
    palette = dict(re.findall(r"(--[\w-]+):(#[0-9a-fA-F]{3,6})", root))
    # Foreground/background pairs actually used for normal text.
    pairs = [
        ("--ink", "--page"), ("--ink", "--surface"),
        ("--muted", "--page"), ("--muted", "--surface"),
        ("--subtle", "--page"), ("--subtle", "--surface"),
        ("--link", "--page"), ("--link", "--surface"),
        ("--footer-muted", "--page"),
        ("--header-muted", "--header-bg"),
        ("--on-primary", "--primary-bg"),
        ("--focus", "--page"), ("--focus", "--surface"),
    ]
    for fg, bg in pairs:
        ratio = _contrast(palette[fg], palette[bg])
        assert ratio >= 4.5, f"{fg} on {bg} is {ratio:.2f}:1 (< 4.5:1)"
