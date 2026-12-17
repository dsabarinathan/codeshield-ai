import asyncio
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
import os
from pathlib import Path
from threading import BoundedSemaphore, Lock
from time import monotonic
from uuid import uuid4

import orchestrator
import review
import review_scope
from models import ALL, Finding, ORDER
from paths import ROOT
from scanners import github_scanner, website_scanner
from scanners.url_validator import RedirectBlocked
from web_review import interpret

pool = ThreadPoolExecutor(max_workers=2)
capacity = BoundedSemaphore(6)
lock = Lock()
scans = {}


def snapshot(key):
    with lock:
        return deepcopy(scans.get(key))


def start(mode, repo=None, url=None, categories=None, ai=False, sample="before", *, multi_agent=False):
    if not capacity.acquire(False):
        return None
    key = uuid4().hex
    data = dict(scan_id=key, status="queued", progress=0, stage="validating_input",
                mode=mode, categories=list(dict.fromkeys(categories or ALL)), created_at=datetime.now(timezone.utc).isoformat(),
                files_discovered=0, files_analyzed=0, elapsed_seconds=0, completed_agents=[],
                ai_model=orchestrator.model_name() if ai else None, expected_agents=[],
                ai_provider=orchestrator.provider_label() if ai else None,
                analysis_engine=orchestrator.LOCAL_ENGINE,
                multi_agent=multi_agent, agent_progress={},
                findings=[], threats=[], warnings=[], errors=[], coverage={}, incomplete=False)
    if mode == "demo":
        data["sample"] = sample
    queued = deepcopy(data)
    with lock:
        oldest = None
        if len(scans) >= 40:
            oldest = next((k for k, v in scans.items() if v["status"] in ("completed", "failed")), None)
            if oldest is None:
                capacity.release()
                return None
        # The worker takes this same lock to publish. Commit the queue change
        # only after submission succeeds, before its first update can land.
        try:
            pool.submit(worker, data, repo, url, ai)
        except RuntimeError:
            capacity.release()
            return None
        if oldest is not None:
            del scans[oldest]
        scans[key] = queued
    return key


def _public_url(url):
    """Drop query and fragment so values such as tokens never reach scans or reports."""
    return url.split("#", 1)[0].split("?", 1)[0]


def worker(s, repo, url, ai):
    started = monotonic()

    def publish(stage=None, progress=None):
        if stage:
            s.update(stage=stage, progress=progress)
        if s.get("multi_agent") and s["agent_progress"]:
            s["ai_coverage"] = {
                "total": len(s["findings"]),
                "selected": s["agent_progress"][orchestrator.PLANNER]["assigned"],
                "paired": sum(bool(r["ai_review"] and r["ai_test_case"]) for r in s["findings"]),
            }
        if s["status"] in ("completed", "failed"):
            s["category_coverage"] = review_scope.summarize(s)
        s["elapsed_seconds"] = round(monotonic() - started, 2)
        with lock:
            scans[s["scan_id"]] = deepcopy(s)

    try:
        s["status"] = "running"
        deadline = started + min(120, max(1, int(os.getenv("SCAN_TIMEOUT_SECONDS") or 120)))
        demo = s["mode"] == "demo"
        coverage = s["coverage"]
        files, raw = {}, []
        if demo:
            name = "corrected.py" if s["sample"] == "after" else "app.py"
            files = {name: (ROOT / "demo_project" / name).read_text(encoding="utf8")}
            coverage["demo"] = dict(files_discovered=1, sample=s["sample"], scanned=[], skipped=0)
        if repo:
            publish("retrieving_repository", 10)
            try:
                files, coverage["github"] = github_scanner.collect(repo)
                coverage["github"]["repository"] = repo
            except ValueError as exc:
                s["errors"].append(f"GitHub: {exc}")
        source = coverage.get("demo" if demo else "github")
        if source:
            s["files_discovered"] = source["files_discovered"]
            publish("filtering_source_files", 25)
            files = {p: text for p, text in files.items() if review.supported(p)}
            source["python_files_reviewed"] = 0
            source.update(files_analyzed=0, scanned=[], checks_by_file={}, skipped=s["files_discovered"])
            if not files:
                s["warnings"].append("No eligible source files. Check the file inventory for coverage limits.")
            if repo and set(source.get("skip_reasons", {})) - review_scope.NON_SOURCE:
                s["warnings"].append("Some files could not be fully processed. Open File inventory and select Limited to see why.")
        if url:
            publish("inspecting_website", 35)
            try:
                data = website_scanner.collect(url)
                # Query strings can carry tokens: use them for the request only, never store or report them.
                final = _public_url(data.get("final_url") or url)
                coverage["website"] = dict(website_scanner.public_metadata(data),
                                           url=final, final_url=final, requested_url=_public_url(url))
                # A followed redirect is informational (kept in coverage), not a warning: the page was fully reviewed.
                if not 200 <= data["status"] < 300:
                    s["warnings"].append(f"Only the HTTP {data['status']} response was observed.")
                if data.get("truncated"):
                    s["warnings"].append(f"Website: the page is larger than {data['bytes'] // 1000} KB, so only its first "
                                         f"{data['bytes'] // 1000} KB were checked. Headers, cookies and TLS were checked in full.")
                raw.extend(interpret(final, data))
            except RedirectBlocked as exc:
                coverage["website"] = dict(url=_public_url(url), status=exc.status, response_reviewed=False)
                s["warnings"].append(f"Website: {exc} The final page was not evaluated.")
            except ValueError as exc:
                s["errors"].append(f"Website: {exc}")
        if files:
            publish("running_static_analysis", 50)
            omitted = 0
            last_update = monotonic()
            for path, text in files.items():
                timed_out = monotonic() >= deadline
                rows, notes = ([], ["Scan deadline"]) if timed_out else review.analyze({path: text})
                if notes:
                    reason = "Scan deadline" if timed_out else "Review incomplete"
                    reasons = source.setdefault("skip_reasons", {})
                    reasons[reason] = reasons.get(reason, 0) + 1
                    source.setdefault("skipped_files", []).append(
                        {"path": path, "reason": reason, "checks": "UTF-8"})
                    if reasons[reason] == 1:
                        s["warnings"].append(notes[0])
                else:
                    source["scanned"].append(path)
                    source["checks_by_file"][path] = review.check_label(path)
                    source["skipped"] -= 1
                    source["files_analyzed"] += 1
                    if path.lower().endswith(review.PY_EXT):
                        source["python_files_reviewed"] += 1
                    s["files_analyzed"] += 1
                if demo:
                    # Only bundled examples can show source text in exported findings.
                    lines = text.splitlines()
                    for r in rows:
                        r["source"] = "demo"
                        if r["line"] and 0 < r["line"] <= len(lines):
                            r["snippet"] = review.sample_snippet(lines[r["line"] - 1], r["rule"])
                rows = [r for r in rows if review_scope.selected(s["categories"], r["category"])]
                room = max(0, 500 - len(raw))
                raw.extend(rows[:room])
                omitted += max(0, len(rows) - room)
                if monotonic() - last_update >= .4:
                    publish()
                    last_update = monotonic()
            if omitted:
                s["omitted_findings"] = omitted
                s["warnings"].append(f"Report limit reached. {omitted} additional observations omitted.")
            files.clear()
            del text
        selected = s["categories"]
        for row in sorted(raw, key=lambda r: ORDER.index(r["severity"])):
            if review_scope.selected(selected, row["category"]):
                s["findings"].append(Finding(id=f"CS-{len(s['findings'])+1:03}", **row).model_dump())
        if "threats" in selected:
            s["threats"] = orchestrator.scenarios(s["findings"])
        if not coverage:
            s.update(status="failed", incomplete=True, ai_status="not run")
            publish("failed", 100)
            return
        s["ai_status"] = "disabled"
        if ai:
            jobs = list(orchestrator.select(s["findings"], selected, s["threats"],
                                            multi_agent=s["multi_agent"]))
            s["agent_progress"] = {name: {"assigned": len(rows), "reviewed": 0} for name, _, rows in jobs}
            s["expected_agents"] = list(s["agent_progress"])
            limited = s["multi_agent"] and len(s["findings"]) > orchestrator.REVIEW_LIMIT
            if limited and orchestrator.provider():  # only when agents will actually run
                s["warnings"].append(f"AI review limited to the first {orchestrator.REVIEW_LIMIT} findings "
                                     "in severity order. Other findings have local results only.")
            publish("running_ai_agents", 65)
            remaining = deadline - monotonic()
            expected = len(s["expected_agents"])
            missing = orchestrator.missing_settings()
            s["ai_status"] = "unavailable"
            if not expected:
                s["ai_status"] = "no evidence"
            elif not orchestrator.provider():
                # No key at all: a complete audit using the predefined rules and analysis.
                s["ai_status"] = "local rules"
                s["analysis_engine"] = orchestrator.LOCAL_ENGINE + orchestrator.NO_KEY_NOTE
            elif missing:
                s["warnings"].append("AI review incomplete. Set " + " and ".join(missing) + " on the server.")
            elif remaining < 1:
                s["warnings"].append("AI review skipped because the time limit was reached.")
            else:
                try:
                    asyncio.run(orchestrator.run(s["findings"], selected, s["threats"],
                                s["completed_agents"], s["warnings"], publish, min(40, remaining),
                                jobs=jobs, progress=s["agent_progress"]))
                except Exception:
                    s["warnings"].append("AI review incomplete. Check the SDK configuration.")
                if any(role["reviewed"] for role in s["agent_progress"].values()):
                    s["ai_status"] = "reviewed" if len(s["completed_agents"]) == expected and not limited else "partial"
                    s["analysis_engine"] = (f"Predefined rules and analysis, plus {len(s['completed_agents'])} AI "
                                            f"agents ({s['ai_provider']} {s['ai_model']}). Agents saw labels only.")
        publish("aggregating_findings", 85)
        s["incomplete"] = bool(s["errors"] or s["warnings"])
        publish("preparing_audit_report", 95)
        s["status"] = "completed"
        publish("report_generated", 100)
    except Exception:
        s["errors"].append("Analysis stopped unexpectedly. Check server configuration and retry.")
        s.update(status="failed", incomplete=True)
        publish("failed", 100)
    finally:
        capacity.release()
