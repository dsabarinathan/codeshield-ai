from copy import deepcopy

from report import prevention_plan
from test_workflow import client, finish


def test_plan_ranks_sorts_and_keeps_sources_separate():
    rows = [
        dict(id="A", severity="low", source="github", recommendation="Review settings"),
        dict(id="B", severity="high", source="website", recommendation="Review settings"),
        dict(id="C", severity="high", source="github", recommendation="Review settings"),
        dict(id="D", severity="critical", source="github", recommendation="Fix | verify"),
    ]
    original = deepcopy(rows)
    actions = prevention_plan(rows)[4:]
    assert actions == [
        r"| github | critical | Fix \| verify | D |",
        "| github | high | Review settings | A, C |",
        "| website | high | Review settings | B |",
    ]
    assert rows == original


def test_both_demo_downloads_include_plan(client):
    for sample in ["before", "after"]:
        job = client.post("/api/demo", json={"sample": sample}).json
        result = finish(client, job["scan_id"])
        report = client.get("/api/report/" + job["scan_id"]).text
        assert result["status"] == "completed" and "## Prevent first" in report
        plan = report.split("## Prevent first")[1].split("## Verification results")[0]
        if sample == "before":
            assert result["findings"] and all(plan.count(f["id"]) == 1 for f in result["findings"])
        else:
            assert "No reported findings to prioritize" in plan
