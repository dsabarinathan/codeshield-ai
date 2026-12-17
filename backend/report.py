from collections import Counter
import json
import re

from models import ORDER
from review_scope import LABELS


def summary(scan):
    findings = scan["findings"]
    return dict(total=len(findings), threats=len(scan["threats"]), files_analyzed=scan["files_analyzed"],
                ai_coverage=scan.get("ai_coverage"), agent_progress=scan.get("agent_progress", {}),
                category_coverage=scan.get("category_coverage", {}), incomplete=scan["incomplete"],
                **{key: dict(Counter(f[key] for f in findings)) for key in ("severity", "category", "source")})


def clean(value):
    text = " ".join(str(value).split()).replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_{}\[\]()#+!|~])", r"\\\1", text)


def location(row):
    # Repository paths and website URLs are restricted by the ingestion validators.
    path = row.get("file") or row.get("url") or "Location unavailable"
    path = path.replace("`", "'").replace("|", "%7C").replace("\n", " ")
    suffix = f":{row['line']}" if row.get("line") else ""
    return f"`{path}{suffix}`"


def issue_table(rows, scope):
    if not rows:
        if "Incomplete" in scope.values():
            return ["No findings reported. Coverage was incomplete. See the warnings below."]
        if "No matches" not in scope.values():
            return ["No applicable inputs were reviewed for the selected categories."]
        return ["No matches on the reviewed inputs. See coverage and limitations below."]
    lines = ["| ID | Severity | File and line or URL | Issue | Recommended fix |",
             "| --- | --- | --- | --- | --- |"]
    for row in rows:
        lines.append(f"| {row['id']} | {row['severity']} | {location(row)} | "
                     f"{clean(row['title'])} | {clean(row['recommendation'])} |")
    return lines


def prevention_plan(rows):
    """Group identical existing advice within one source without assuming shared deployment."""
    groups = {}
    for row in rows:
        key = row["source"], row["recommendation"]
        group = groups.setdefault(key, {"rank": len(ORDER), "ids": []})
        group["rank"] = min(group["rank"], ORDER.index(row["severity"]))
        group["ids"].append(row["id"])
    if not groups:
        return ["No reported findings to prioritize. Check coverage and warnings before drawing conclusions."]
    lines = ["Actions are ordered by highest reported severity, then by the number of findings covered.",
             "", "| Source | Highest severity | Recommended action | Finding IDs |",
             "| --- | --- | --- | --- |"]
    ordered = sorted(groups.items(), key=lambda pair: (pair[1]["rank"], -len(pair[1]["ids"]), pair[0]))
    for (source, action), group in ordered:
        lines.append(f"| {clean(source)} | {ORDER[group['rank']]} | {clean(action)} | "
                     f"{', '.join(group['ids'])} |")
    return lines


def inventory(scan):
    source = scan["coverage"].get("github") or scan["coverage"].get("demo")
    if not source:
        return []
    links = {}
    for row in scan["findings"]:
        if row.get("file"):
            links.setdefault(row["file"], []).append(row["id"])
    lines = ["", "## File inventory", "",
             f"{source['files_discovered']} files in scope. {source['files_analyzed']} completed source review."]
    if "archive_integrity_passed" in source:
        lines += [f"{source.get('format_checked', 0)} additional files received format checks. "
                  f"{source['archive_integrity_passed']} files passed ZIP integrity checks. "
                  "These checks only verify archive consistency. Restricted paths are masked."]
    lines += ["", "| File | Checks | Finding IDs or coverage limits |", "| --- | --- | --- |"]
    for path in source["scanned"]:
        kind = source.get("checks_by_file", {}).get(path, "Source review")
        lines.append(f"| {location({'file': path})} | {kind} | "
                     f"{', '.join(links.get(path, [])) or 'No reported matches'} |")
    for item in source.get("skipped_files", []):
        refs = ", ".join(links.get(item["path"], []))
        lines.append(f"| {location({'file': item['path']})} | {clean(item['checks'])} | "
                     f"{clean(item['reason'])}{' · ' + refs if refs else ''} |")
    return lines


def render(scan):
    rows = scan["findings"]
    counts = summary(scan)
    expected = len(scan.get("expected_agents", []))
    ai_progress = (f"{len(scan['completed_agents'])} of {expected} applicable roles"
                   if expected else "none")
    state = "Failed" if scan["status"] == "failed" else "Incomplete" if scan["incomplete"] else "Completed within selected scope"
    metadata = {name: {k: v for k, v in values.items() if k not in ("scanned", "skipped_files", "checks_by_file")}
                for name, values in scan["coverage"].items()}
    lines = ["# CodeShield AI", "", "## Executive summary",
             f"{state}. {len(rows)} findings and {counts['threats']} potential scenarios.",
             "", "### Issues by location", "", *issue_table(rows, counts["category_coverage"]),
             "", "## Project details", scan["scan_id"], scan["created_at"],
             "", "## Analysis mode", scan["mode"], ", ".join(scan["categories"]),
             "", "## Scan coverage", f"Files analyzed: {scan['files_analyzed']}",
             "Analysis engine: " + clean(scan.get("analysis_engine") or "Predefined rules and analysis"),
             "AI status: " + clean(scan.get("ai_status", "not run")),
             "Completed AI reviews: " + ai_progress,
             "Completed roles: " + (", ".join(scan["completed_agents"]) or "none"),
             "AI review model: " + (clean(scan["ai_model"]) if scan["completed_agents"] else "No completed AI review"),
             "", "    " + json.dumps(metadata, indent=2).replace("\n", "\n    ")]
    if ai := scan.get("ai_coverage"):
        lines += ["", "### Multi-agent review", "",
                  f"{ai['paired']} of {ai['total']} findings have both a specialist review and a test plan. "
                  f"{ai['selected']} selected. Agents reviewed labels only. No tests were executed.",
                  "", "| Role | Reviewed | Assigned |", "| --- | --- | --- |"]
        for name, role in scan["agent_progress"].items():
            lines.append(f"| {clean(name)} | {role['reviewed']} | {role['assigned']} |")
    lines += ["", "### Category coverage", "", "| Category | Local review |", "| --- | --- |"]
    for key, status in counts["category_coverage"].items():
        lines.append(f"| {LABELS[key]} | {status} |")
    lines += ["", "### Checks performed", "", "| Check | Completed inputs |", "| --- | --- |"]
    source = scan["coverage"].get("github") or scan["coverage"].get("demo") or {}
    checks = Counter(source.get("checks_by_file", {}).values())
    for label, count in sorted(checks.items()):
        lines.append(f"| {clean(label)} | {count} {'file' if count == 1 else 'files'} |")
    web = scan["coverage"].get("website", {})
    if web.get("headers") is not None:
        lines.append("| Header presence and cookie attributes | 1 response |")
        if web.get("html"):
            lines.append("| HTML resource references | 1 response |")
    if not checks and "headers" not in web:
        lines.append("| No completed checks | 0 |")
    lines += ["", "Only completed input groups are listed. Selected categories filter the reported findings. "
              "A zero count gives no assurance about untested behavior.", "", "## Severity distribution"]
    for level in ORDER:
        lines.append(f"- {level.title()}: {counts['severity'].get(level, 0)}")
    for title, categories in [("Functional bugs", ["bugs"]), ("Cybersecurity findings", ["security", "web"]),
                              ("Privacy findings", ["privacy", "compliance"]), ("Code quality and dependencies", ["quality", "dependencies"])]:
        lines += ["", "## " + title]
        group = [r for r in rows if r["category"] in categories]
        if not group:
            lines.extend(f"- {LABELS[key]} — {counts['category_coverage'].get(key, 'Unavailable')}" for key in categories)
        for row in group:
            lines += ["", f"### {row['id']} · {clean(row['title'])}"]
            for field, value in row.items():
                if value is not None and field not in ("id", "title"):
                    label = {"cwe": "CWE", "owasp": "OWASP", "ai_review": "AI review",
                             "ai_test_case": "Proposed test", "ai_expected_result": "Expected result"}.get(
                                 field, field.replace('_', ' ').capitalize())
                    lines.append(f"- **{label}** {clean(value)}")
    lines += ["", "## Potential future threats", "These conditional scenarios do not establish that an attack occurred. Rule-based likelihood is a rough priority estimate derived from severity."]
    for t in scan["threats"]:
        lines += ["", "### " + clean(t["name"])]
        for field, value in t.items():
            if field != "name":
                lines.append(f"- **{field.replace('_', ' ').capitalize()}** {clean(', '.join(value) if isinstance(value, list) else value)}")
    if not scan["threats"]:
        lines.append("No scenarios generated.")
    lines += ["", "## Prevent first", "", *prevention_plan(rows)]
    lines += ["", "## Verification results", "No changes applied or isolated verification performed.",
              "", "## Prioritized remediation plan"]
    lines += [f"{i}. {location(r)} · {r['id']} ({r['severity']}) · {clean(r['title'])}" for i, r in enumerate(rows, 1)]
    lines += inventory(scan)
    lines += ["", "## Scan errors and warnings"] + ["- " + clean(w) for w in (scan["errors"] + scan["warnings"] or ["None"])]
    lines += ["", "## Limitations", "Limited static rules and single-response observations can miss issues. "
              "Website evidence cannot establish backend behavior or deployment identity. "
              "Scenarios and likelihoods are qualitative estimates. AI advice requires review. No compliance certification."]
    return "\n".join(lines) + "\n"
