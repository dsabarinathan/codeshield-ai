import asyncio
from email.message import Message
import io
import time
import zipfile

import pytest
import app
import orchestrator
from scanners import website_scanner, github_scanner


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("ALLOWED_HOSTS", "audit.example")
    monkeypatch.setenv("ALLOWED_REPOS", "example/repo")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_MODEL", "test-model")
    def page(*args):
        headers = Message()
        headers["Content-Type"] = "text/html"
        headers["Set-Cookie"] = "private=never_echo"
        return 200, headers, b'<script src="https://analytics.example/app.js"></script>'
    def archive(*args):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            z.writestr("example-main/service.py", "def totals(items=[]): return items")
            z.writestr("example-main/readme.md", "private")
        return 200, Message(), data.getvalue()
    monkeypatch.setattr(website_scanner, "fetch", page)
    monkeypatch.setattr(github_scanner, "fetch", archive)
    return app.app.test_client()


def submit(client, **opts):
    body = dict(mode="combined", github_url="https://github.com/example/repo",
                website_url="https://audit.example", authorized=True)
    response = client.post("/api/scan", json=body | opts)
    assert response.status_code == 202
    return finish(client, response.json["scan_id"])


def finish(client, key):
    for _ in range(300):
        data = client.get("/api/scan/" + key).json
        if data["status"] in ("completed", "failed"):
            return data
        time.sleep(.01)
    pytest.fail("Worker timed out")


def test_combined(client):
    s = submit(client)
    assert s["status"] == "completed" and not s["incomplete"]
    assert s["files_analyzed"] == 1 and s["files_discovered"] == 2
    assert {r["source"] for r in s["findings"]} == {"github", "website"}
    ids = {r["id"] for r in s["findings"]}
    assert s["threats"] and all(set(t["finding_ids"]) <= ids for t in s["threats"])
    key = s["scan_id"]
    assert client.get("/api/scan/" + key + "/summary").json["total"] == len(ids)
    response = client.get("/api/report/" + key)
    assert response.mimetype == "text/markdown" and "attachment" in response.headers["Content-Disposition"]
    assert b"service.py" in response.data and b"never_echo" not in response.data
    assert b"audit.example" in response.data and b"Executive summary" in response.data


def test_partial_and_recovery(client, monkeypatch):
    def fail(*args):
        raise ValueError("Timed out")
    monkeypatch.setattr(website_scanner, "fetch", fail)
    s = submit(client, ai_consent=True)
    assert s["incomplete"] and s["errors"] and s["findings"]
    assert s["ai_status"] == "local rules" and not s["warnings"]  # no key: predefined rules, no AI warning
    assert submit(client, mode="website")["status"] == "failed"
    assert not submit(client, mode="github", categories=["privacy"])["findings"]


def test_blocked_download_and_partial_website_results(client, monkeypatch):
    def blocked(*args):
        raise ValueError("Outbound HTTPS access denied (Windows 10013).")
    monkeypatch.setattr(github_scanner, "fetch", blocked)
    failed = submit(client, mode="github", ai_consent=True)
    assert failed["status"] == "failed" and failed["ai_status"] == "not run"
    assert not failed["findings"] and not failed["coverage"] and not failed["completed_agents"]
    assert "10013" in failed["errors"][0]
    assert "10013" in client.get("/api/report/" + failed["scan_id"]).text
    partial = submit(client)
    assert partial["status"] == "completed" and partial["incomplete"]
    assert {row["source"] for row in partial["findings"]} == {"website"}


def test_guardrails(client):
    for body in (dict(mode="website", authorized=False, website_url="https://audit.example"),
                 dict(mode="website", authorized=True, website_url="https://localhost"),
                 dict(mode="github", authorized=True, github_url="https://github.com/other/project"),
                 dict(mode="combined", authorized="yes"), {}):
        assert client.post("/api/scan", json=body).status_code in (400, 403)
    assert client.post("/api/demo", headers={"Origin": "https://other.example"}, json={}).status_code == 403
    assert client.post("/api/verify", json={}).status_code == 501
    assert client.get("/api/scan/unknown").status_code == 404


def test_demo(client):
    s = finish(client, client.post("/api/demo", json={}).json["scan_id"])
    assert s["status"] == "completed"
    assert {"bugs", "security", "privacy", "quality"} == {r["category"] for r in s["findings"]}
    assert s["completed_agents"] == []
    assert client.post("/api/fix", json=dict(scan_id=s["scan_id"], finding_id=s["findings"][0]["id"])).json["applied"] is False


def test_agent_boundary(client, monkeypatch):
    from agents import Runner, AgentOutputSchema
    assert AgentOutputSchema(orchestrator.Review).json_schema()
    s = submit(client)
    jobs = list(orchestrator.select(s["findings"], s["categories"], s["threats"]))
    assert len(jobs) == 4
    for _, _, selected in jobs:
        text = orchestrator.payload(selected)
        assert "audit.example" not in text and "service.py" not in text
    invalid = orchestrator.Review(items=[dict(finding_id="unknown", assessment="a", preventive_control="b", likelihood="low")])
    with pytest.raises(ValueError):
        orchestrator.apply(invalid, jobs[0][2], [], False)
    calls = {}
    monkeypatch.delenv("OPENAI_MODEL", raising=False)
    assert client.get("/api/health").json["ai_model"] is None
    monkeypatch.setenv("OPENAI_MODEL", "gpt-6-offline-fixture")
    async def timeout(agent, *args, **kwargs):
        calls[agent.name] = (agent.model.model, agent.model_settings.reasoning.effort,
                             agent.model_settings.store)
        raise TimeoutError()
    monkeypatch.setattr(Runner, "run", timeout)
    monkeypatch.setenv("OPENAI_API_KEY", "offline-test")
    warnings = []
    asyncio.run(orchestrator.run(s["findings"], s["categories"], s["threats"], [], warnings, lambda: None, 1))
    assert len(warnings) == 4
    names = {name for name, _, _ in jobs}
    assert "Website review" in names  # website findings go to the website specialist
    assert calls == {name: ("gpt-6-offline-fixture", "low", False) for name in names}
