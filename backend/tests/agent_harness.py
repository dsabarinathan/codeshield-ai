"""Record the exact specialist-agent requests of a real audit, then collect real model answers.

Used when no API key is available: separate model agents (for example Claude Sonnet sub-agents) answer
each request file, and test_agent_replay.py replays their answers through the real Anthropic SDK path.

    python tests/agent_harness.py dump <owner/repo|https://site|demo> <work_dir>
        Runs a real local audit and writes findings.json plus request_NN.json per agent batch
        (agent name, system prompt with the agent's skill, labels-only payload, tool name and JSON schema).
    python tests/agent_harness.py collect <work_dir> <name>
        Validates response_NN.json files with the app's own checks and writes
        tests/fixtures/agent_review_<name>.json.
"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import orchestrator  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


def _requests(findings, threats, categories):
    jobs = list(orchestrator.select(findings, categories, threats, multi_agent=True))
    out = []
    for name, task, selected in jobs:
        output_type = orchestrator.TestPlan if name == orchestrator.PLANNER else orchestrator.Review
        tool, about = orchestrator.TOOLS[output_type]
        ids = list(selected)
        for start in range(0, len(ids), orchestrator.BATCH_SIZE):
            batch = {k: selected[k] for k in ids[start:start + orchestrator.BATCH_SIZE]}
            out.append(dict(agent=name, system=orchestrator.instructions(name, task),
                            payload=orchestrator.payload(batch), tool=tool, tool_description=about,
                            schema=orchestrator._inline(output_type.model_json_schema())))
    return out


def dump(target, work):
    from dotenv import load_dotenv
    from paths import ENV_FILE
    import scan_service
    from models import ALL

    from scanners.url_validator import validate_github, validate_website

    load_dotenv(ENV_FILE)
    os.environ["ALLOWED_REPOS"] = os.environ["ALLOWED_HOSTS"] = "*"
    if target == "demo":
        key = scan_service.start("demo")
    elif target.startswith("https://") and "github.com/" not in target:
        key = scan_service.start("website", None, validate_website(target), ALL, False)
    else:
        repo = validate_github(target if "github.com" in target else "https://github.com/" + target)
        key = scan_service.start("github", repo, None, ALL, False)
    for _ in range(600):
        scan = scan_service.snapshot(key)
        if scan["status"] in ("completed", "failed"):
            break
        time.sleep(0.5)
    if scan["status"] != "completed":
        raise SystemExit(f"Scan {scan['status']}: {scan['errors']}")
    work.mkdir(parents=True, exist_ok=True)
    keep = ("id", "rule", "title", "category", "severity", "confidence", "source", "file", "line", "url",
            "business_impact", "recommendation")
    findings = [{k: f[k] for k in keep} for f in scan["findings"]]
    (work / "findings.json").write_text(json.dumps(
        dict(target=target, categories=scan["categories"], findings=findings, threats=scan["threats"]),
        indent=1), encoding="utf-8")
    requests = _requests(scan["findings"], scan["threats"], scan["categories"])
    for n, req in enumerate(requests, 1):
        (work / f"request_{n:02}.json").write_text(json.dumps(req, indent=1), encoding="utf-8")
    print(f"{len(findings)} findings, {len(requests)} agent requests in {work}")


def collect(work, name):
    data = json.loads((work / "findings.json").read_text(encoding="utf-8"))
    answers = []
    for req_file in sorted(work.glob("request_*.json")):
        req = json.loads(req_file.read_text(encoding="utf-8"))
        resp_file = work / req_file.name.replace("request_", "response_")
        answer = json.loads(resp_file.read_text(encoding="utf-8"))
        output_type = orchestrator.TestPlan if req["agent"] == orchestrator.PLANNER else orchestrator.Review
        batch = {r["id"]: dict(r) for r in json.loads(req["payload"])}
        orchestrator.apply(output_type.model_validate(answer), batch, [], False,
                           planning=output_type is orchestrator.TestPlan)  # same checks as the app
        answers.append(dict(agent=req["agent"], ids=list(batch), answer=answer))
    fixture = FIXTURES / f"agent_review_{name}.json"
    FIXTURES.mkdir(exist_ok=True)
    fixture.write_text(json.dumps(dict(data, answers=answers), indent=1), encoding="utf-8")
    print(f"{len(answers)} answers passed validation -> {fixture}")


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    if command == "dump":
        dump(args[0], Path(args[1]))
    elif command == "collect":
        collect(Path(args[0]), args[1])
    else:
        raise SystemExit(__doc__)
