"""Summarize completed input groups independently of optional AI advice."""
from collections import Counter
from pathlib import PurePosixPath

import review

LABELS = {
    "bugs": "Functional bugs", "security": "Cybersecurity", "privacy": "Data privacy",
    "quality": "Code quality", "dependencies": "Dependencies", "web": "Web security",
    "compliance": "Compliance risks",
}
SOURCE = {"bugs", "security", "privacy", "quality", "dependencies"}
WEBSITE = {"web", "security", "privacy", "compliance"}
NON_SOURCE = {"Documentation only", "Format only", "Compiled Python cache"}


def selected(categories, category):
    return (categories == ["threats"] or category in categories
            or category == "web" and "security" in categories)


def source_categories(paths):
    groups = set()
    for path in paths:
        groups.add("security")
        kind = review.kind(path)
        name = PurePosixPath(path).name.lower()
        if kind == "python":
            groups.update(("bugs", "quality", "privacy"))
        if kind == "js":
            groups.add("privacy")
        if kind == "manifest" or name.startswith("dockerfile") or name.endswith(".dockerfile"):
            groups.add("dependencies")
    return groups


def summarize(scan):
    source = scan["coverage"].get("github") or scan["coverage"].get("demo") or {}
    web = scan["coverage"].get("website", {})
    applicable = source_categories(source.get("scanned", []))
    limited = set()
    if scan["mode"] in ("github", "combined", "demo"):
        if not source or set(source.get("skip_reasons", {})) - NON_SOURCE or scan.get("omitted_findings"):
            limited.update(SOURCE)
    if scan["mode"] in ("website", "combined"):
        if not 200 <= web.get("status", 0) < 300 or "headers" not in web:
            limited.update(WEBSITE)
        else:
            applicable.update(("security", "web", "privacy"))
            if web.get("html"):
                applicable.add("compliance")
    counts = Counter(row["category"] for row in scan["findings"])
    result = {}
    for key in LABELS:
        count = counts[key]
        if not selected(scan["categories"], key):
            result[key] = "Off"
        elif count:
            suffix = " (incomplete)" if key in limited else ""
            result[key] = f"{count} {'finding' if count == 1 else 'findings'}{suffix}"
        elif key in limited or scan["status"] == "failed":
            result[key] = "Incomplete"
        elif key in applicable:
            result[key] = "No matches"
        else:
            result[key] = "No applicable input"
    return result
