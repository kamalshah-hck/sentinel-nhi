"""Render one workspace page inside the shared local dashboard shell."""

from pathlib import Path

STATIC = Path(__file__).parent / "static"
PAGES = {
    "/": ("inventory", "Inventory", "Identity inventory"),
    "/workspace/permissions": ("permissions", "Permissions", "Permission checks"),
    "/workspace/findings": ("findings", "Findings", "Findings and alerts"),
    "/workspace/activity": ("activity", "AWS activity", "AWS activity"),
    "/workspace/least-privilege": ("least-privilege", "Least privilege", "Least-privilege advisor"),
    "/workspace/risk": ("risk", "Risk", "Risk scoring"),
    "/workspace/anomalies": ("anomalies", "Anomalies", "Anomaly detection"),
    "/workspace/administration": ("administration", "Administration", "Administration"),
}


def render_page(path):
    key, _, title = PAGES[path]
    template = (STATIC / "index.html").read_text(encoding="utf-8")
    content = (STATIC / "pages" / f"{key}.html").read_text(encoding="utf-8")
    links = []
    for route, (page_key, label, _) in PAGES.items():
        current = ' aria-current="page"' if route == path else ""
        restricted = ' class="hidden" data-admin-nav' if page_key == "administration" else ""
        links.append(f'<a href="{route}"{current}{restricted}>{label}</a>')
    return (template.replace("@@PAGE_TITLE@@", title).replace("@@PAGE_KEY@@", key)
            .replace("@@PAGE_NAVIGATION@@", "".join(links)).replace("@@PAGE_CONTENT@@", content))
