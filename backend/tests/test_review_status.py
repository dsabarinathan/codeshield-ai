import json
from types import SimpleNamespace

import orchestrator
from scanners import website_scanner
from scanners.url_validator import RedirectBlocked
from test_workflow import client, finish, submit


def demo(client, **body):
    response = client.post("/api/demo", json=body)
    assert response.status_code == 202
    return finish(client, response.json["scan_id"])


def test_missing_model_never_guesses_access(client, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "offline")
    monkeypatch.setenv("OPENAI_MODEL", "  ")
    health = client.get("/api/health").json
    assert health["ai_configured"] is False and health["ai_model"] is None
    scan = demo(client, sample="before", ai_consent=True)
    assert scan["ai_status"] == "unavailable" and scan["incomplete"]
    assert "OPENAI_MODEL" in str(scan["warnings"])
    assert len(scan["findings"]) == 4


def test_opt_in_demo_requires_complete_responses(client, monkeypatch):
    from agents import Runner
    calls = []

    async def fake(agent, payload, **kwargs):
        entries = json.loads(payload)
        calls.append(agent.name)
        assert all(set(r) == {"id", "rule", "category", "severity", "confidence"} for r in entries)
        if agent.name == "Functional review":
            entries = entries[:1]
        return SimpleNamespace(final_output=orchestrator.Review(items=[
            dict(finding_id=r["id"], assessment="Review.", preventive_control="Test.", likelihood="low")
            for r in entries]))

    monkeypatch.setattr(Runner, "run", fake)
    monkeypatch.setenv("OPENAI_API_KEY", "offline")
    monkeypatch.setenv("OPENAI_MODEL", "test-model")
    assert demo(client)["ai_status"] == "disabled" and not calls
    for invalid in ("yes", 1, None):
        assert client.post("/api/demo", json={"sample":"before","ai_consent":invalid}).status_code == 400
    scan = demo(client, sample="before", ai_consent=True)
    assert len(calls) == 4 and len(scan["completed_agents"]) == 3
    assert scan["ai_status"] == "partial" and scan["incomplete"]
    assert "Functional review" not in scan["completed_agents"]
    assert all(not r["ai_review"] for r in scan["findings"] if r["category"] in ("bugs", "quality"))
    assert "3 of 4" in client.get("/api/report/" + scan["scan_id"]).text


def test_demo_category_coverage_in_api_and_report(client):
    scan = demo(client, sample="after")
    scope = scan["category_coverage"]
    assert scope["bugs"] == "No matches"
    assert scope["dependencies"] == scope["web"] == "No applicable input"
    assert scan["incomplete"] is False
    md = client.get("/api/report/" + scan["scan_id"]).text
    assert "| Dependencies | No applicable input |" in md
    assert "| Functional bugs | No matches |" in md
    summary = client.get("/api/scan/" + scan["scan_id"] + "/summary").json
    assert summary["category_coverage"] == scope


def test_selected_categories_and_missing_inputs(client, monkeypatch):
    scan = submit(client, mode="github", categories=["quality"])
    assert scan["category_coverage"]["bugs"] == "Off"
    assert scan["category_coverage"]["quality"] == "No matches"
    def redirect(*args):
        raise RedirectBlocked(302)
    monkeypatch.setattr(website_scanner, "fetch", redirect)
    scan = submit(client, mode="combined")
    assert scan["category_coverage"]["web"] == "Incomplete"
    assert scan["category_coverage"]["bugs"] == "1 finding"
    assert scan["category_coverage"]["privacy"] == "Incomplete"
    scan = submit(client, mode="website")
    md = client.get("/api/report/" + scan["scan_id"]).text
    assert "No findings in the reviewed scope" not in md
    assert "No completed checks" in md
