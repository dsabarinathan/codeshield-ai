from threading import BoundedSemaphore

import pytest

import orchestrator
import scan_service
from scanners import website_scanner
from scanners.url_validator import RedirectBlocked
from test_github_coverage import put_archive
from test_workflow import client, finish, submit


def test_demo_comparison_and_download(client):
    for sample, expected in (("before", 4), ("after", 0)):
        response = client.post("/api/demo", json={} if sample == "before" else {"sample": sample})
        assert response.status_code == 202
        scan = finish(client, response.json["scan_id"])
        assert scan["status"] == "completed" and not scan["incomplete"]
        assert scan["sample"] == sample and scan["ai_status"] == "disabled"
        assert len(scan["findings"]) == expected
        assert all(f["snippet"] and f["cwe"] and f["owasp"] for f in scan["findings"])
        report = client.get("/api/report/" + scan["scan_id"]).text
        assert "Python syntax and static rules" in report
        if expected:
            assert "**CWE**" in report and "**OWASP**" in report and "**Snippet**" in report
    for invalid in ({"sample": "../app.py"}, {"ai_consent": True}, []):
        assert client.post("/api/demo", json=invalid).status_code == 400


def test_private_text_and_manifest_values_do_not_reach_exports(client, monkeypatch):
    put_archive(monkeypatch, [
        ("events.py", 'print("PRIVATE_MARKER", email)'),
        ("package.json", '{"dependencies":{"widget":"https://example.test/PRIVATE_MARKER"}}'),
    ])
    scan = submit(client, mode="github")
    assert scan["status"] == "completed" and scan["files_analyzed"] == 2
    assert any("[url redacted]" in f["evidence"] for f in scan["findings"])
    assert all(f["snippet"] is None for f in scan["findings"])
    assert "PRIVATE_MARKER" not in str(scan)
    assert "PRIVATE_MARKER" not in client.get("/api/report/" + scan["scan_id"]).text


def test_dependency_details_and_demo_excerpt_boundary():
    from review import declaration_evidence, sample_snippet
    assert "widget==2.1.0" in declaration_evidence("widget==2.1.0 # internal", "Version")
    assert "internal" not in declaration_evidence("widget==2.1.0 # internal", "Version")
    assert "private" not in declaration_evidence("widget @ git+https://private.invalid", "Version")
    assert sample_snippet("public", "hardcoded_secret") is None
    assert sample_snippet("DEMO_TOKEN='private-marker'", "mutable_default") is None
    assert sample_snippet("x" * 300, "mutable_default") == "x" * 220


@pytest.mark.parametrize("name,text", [("package.json", "[]"), ("pyproject.toml", "project = 4")])
def test_bad_manifest_does_not_abort_the_audit(client, monkeypatch, name, text):
    put_archive(monkeypatch, [(name, text), ("other.py", "total = 2")])
    scan = submit(client, mode="github")
    assert scan["status"] == "completed" and scan["incomplete"]
    assert scan["coverage"]["github"]["scanned"] == ["other.py"]
    assert scan["coverage"]["github"]["skip_reasons"] == {"Review incomplete": 1}


def test_redirect_is_explicit_and_no_destination_is_requested(client, monkeypatch):
    calls = []
    def redirect(url, *_):
        calls.append(url)
        raise RedirectBlocked(302)
    monkeypatch.setattr(website_scanner, "fetch", redirect)
    scan = submit(client, mode="website")
    assert scan["status"] == "completed" and scan["incomplete"]
    assert scan["coverage"]["website"]["response_reviewed"] is False
    assert not scan["findings"] and calls == ["https://audit.example/"]
    md = client.get("/api/report/" + scan["scan_id"]).text
    assert "HTTP 302" in md and "No completed checks" in md
    combined = submit(client)
    assert combined["incomplete"] and combined["files_analyzed"] == 1


def test_website_finding_labels_and_category_filter(client):
    scan = submit(client, mode="website", categories=["web"])
    assert scan["findings"] and all(row["category"] == "web" for row in scan["findings"])
    assert all(row["cwe"] and row["owasp"] for row in scan["findings"])


def test_queue_saturation_and_executor_failure_release_capacity(client, monkeypatch):
    scans = {str(i): {"status": "running"} for i in range(40)}
    monkeypatch.setattr(scan_service, "scans", scans)
    monkeypatch.setattr(scan_service, "capacity", BoundedSemaphore(1))
    assert client.post("/api/demo", json={}).status_code == 429
    assert len(scans) == 40
    scans.clear()
    def fail(*args):
        raise RuntimeError("executor unavailable")
    with monkeypatch.context() as m:
        m.setattr(scan_service.pool, "submit", fail)
        assert client.post("/api/demo", json={}).status_code == 429
        assert not scans
    assert client.post("/api/demo", json={}).status_code == 202
    assert finish(client, next(iter(scans)))["status"] == "completed"


def test_worker_rejection_preserves_existing_reports(client, monkeypatch):
    scans = {str(i): {"status": "completed", "scan_id": str(i)} for i in range(40)}
    monkeypatch.setattr(scan_service, "scans", scans)
    monkeypatch.setattr(scan_service, "capacity", BoundedSemaphore(1))

    def reject(*args):
        raise RuntimeError("executor unavailable")

    with monkeypatch.context() as context:
        context.setattr(scan_service.pool, "submit", reject)
        assert client.post("/api/demo", json={}).status_code == 429
        assert list(scans) == [str(i) for i in range(40)]
    response = client.post("/api/demo", json={})
    assert response.status_code == 202
    assert finish(client, response.json["scan_id"])["status"] == "completed"
    assert len(scans) == 40 and "0" not in scans and "1" in scans


def test_ai_states_and_redacted_errors(client, monkeypatch):
    no_key = submit(client, ai_consent=True)
    assert no_key["ai_status"] == "local rules" and not no_key["incomplete"]
    assert "Predefined rules" in no_key["analysis_engine"]
    import review
    original = review.analyze
    with monkeypatch.context() as patch:  # more findings than the AI review limit, but no key
        patch.setattr(review, "analyze", lambda files: (
            [dict(original(files)[0][0], line=i + 1) for i in range(40)], []))
        many = submit(client, mode="github", ai_consent=True, multi_agent=True)
    assert len(many["findings"]) == 40 > orchestrator.REVIEW_LIMIT
    assert many["ai_status"] == "local rules" and not any("AI review" in w for w in many["warnings"])
    assert submit(client, mode="github", categories=["privacy"], ai_consent=True)["ai_status"] == "no evidence"
    from agents import Runner
    import json
    monkeypatch.setenv("OPENAI_API_KEY", "offline")
    async def fake_run(agent, payload, **kwargs):
        from types import SimpleNamespace
        if agent.name == "Website review":
            error = RuntimeError("PRIVATE_MARKER")
            error.status_code = 404
            raise error
        items = [dict(finding_id=r["id"], assessment="Review evidence.",
                      preventive_control="Verify controls.", likelihood="low") for r in json.loads(payload)]
        return SimpleNamespace(final_output=orchestrator.Review(items=items))
    monkeypatch.setattr(Runner, "run", fake_run)
    partial = submit(client, ai_consent=True)
    assert partial["ai_status"] == "partial" and partial["incomplete"]
    assert "OPENAI_MODEL" in str(partial["warnings"]) and "PRIVATE_MARKER" not in str(partial)
    complete = submit(client, mode="github", ai_consent=True)
    assert complete["ai_status"] == "reviewed" and not complete["incomplete"]
    assert complete["findings"][0]["ai_review"] == "Review evidence. Verify controls."
