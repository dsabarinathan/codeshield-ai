import os
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, request
from flask_cors import CORS
from pydantic import ValidationError

import report
from orchestrator import (LOCAL_ENGINE, PLANNER, ROLES, missing_settings, model_name, provider,
                          provider_label, skill)
import scan_service
from models import Request
from scanners.url_validator import validate_github, validate_website, _allowed, open_targets

from paths import ENV_FILE, ROOT

load_dotenv(ENV_FILE)
dist = ROOT / "frontend" / "dist"
app = Flask(__name__, static_folder=str(dist), static_url_path="")
app.config.update(MAX_CONTENT_LENGTH=8192, TRUSTED_HOSTS=["localhost", "127.0.0.1"])
port = int(os.getenv("FLASK_PORT") or 5000)
origins = [f"http://{host}:{p}" for host in ("127.0.0.1", "localhost") for p in (5173, port)]
CORS(app, resources={r"/api/.*": {"origins": origins}})


@app.before_request
def protect():
    if request.method == "POST":
        if request.headers.get("Origin") and request.origin not in origins:
            return {"error": "Use the local dashboard."}, 403
        if not request.is_json:
            return {"error": "Expected JSON."}, 415


@app.after_request
def headers(response):
    response.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                             "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})
    return response


@app.get("/")
def home():
    return app.send_static_file("index.html")


PUBLIC_DEMO = ("https://1103-jp.com/", "https://www.tokyomidtown-mc.jp/",
               "https://www.tokyomidtown-mc.jp/en/") if os.getenv("PUBLIC_PAGE_DEMO") == "1" else ()


@app.post("/api/page-check")
def page_check():
    import time
    from scanners.url_validator import fetch, RedirectBlocked
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("url") not in PUBLIC_DEMO:
        return {"error": "Choose a listed public page."}, 403
    if data.get("authorized") is not True:
        return {"error": "Asset authorization is required."}, 403
    start = time.monotonic()
    try:
        status, headers, body = fetch(data["url"], 2_000_001, 10, True)
    except RedirectBlocked as redirect:
        return {"status": redirect.status, "ms": round((time.monotonic()-start)*1000),
                "note": "Redirect not followed."}
    except ValueError as exc:
        return {"error": str(exc)}, 502
    result = {"status": status, "ms": round((time.monotonic()-start)*1000)}
    if status != 200 or headers.get_content_type() != "text/html" or not body or len(body)>2_000_000:
        return dict(result, note="Review requires a complete HTTP 200 HTML page up to 2 MB.")
    from public_review import analyze
    return dict(result, **analyze(body, headers.get_content_charset(), data.get("ai") is True))


@app.get("/api/health")
def health():
    missing = missing_settings()
    return dict(status="ok", ai_model=model_name(), ai_configured=not missing, ai_missing=missing,
                ai_provider=provider_label(), ai_key_set=provider() is not None,
                local_engine=LOCAL_ENGINE, public_pages=PUBLIC_DEMO,
                agents=[dict(name=n, skill=bool(skill(n))) for n in (PLANNER, *ROLES)],
                # Listed names are quick picks; "*" means any public target; blank allows nothing.
                allowed_hosts=sorted(_allowed("ALLOWED_HOSTS") - {"*"}),
                allowed_repos=sorted(_allowed("ALLOWED_REPOS") - {"*"}),
                open_hosts=open_targets("ALLOWED_HOSTS"), open_repos=open_targets("ALLOWED_REPOS"),
                settings_file=str(ENV_FILE))


@app.post("/api/demo")
@app.post("/api/scan")
def submit():
    if request.path == "/api/demo":
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) - {"sample", "ai_consent"} or body.get("sample", "before") not in ("before", "after"):
            return {"error": "Choose the before or after sample."}, 400
        consent = body.get("ai_consent", False)
        if not isinstance(consent, bool) or (consent and "sample" not in body):
            return {"error": "Choose a sample and use a boolean for AI consent."}, 400
        key = scan_service.start("demo", sample=body.get("sample", "before"), ai=consent)
    else:
        try:
            body = Request.model_validate(request.get_json(silent=True))
            if not body.authorized:
                return {"error": "Asset authorization is required."}, 403
            if body.multi_agent and not body.ai_consent:
                return {"error": "Multi-agent review requires consent for this audit."}, 400
            repo = validate_github(body.github_url) if body.mode != "website" else None
            url = validate_website(body.website_url) if body.mode != "github" else None
        except ValidationError:
            return {"error": "Check mode, authorization, URLs and categories."}, 400
        except ValueError as exc:
            return {"error": str(exc)}, 400
        key = scan_service.start(body.mode, repo, url, body.categories, body.ai_consent,
                                 multi_agent=body.multi_agent)
    if not key:
        return {"error": "Audit queue full. Retry shortly."}, 429
    return {"scan_id": key, "status": "queued"}, 202


@app.get("/api/scan/<key>")
@app.get("/api/scan/<key>/<section>")
def status(key, section=None):
    scan = scan_service.snapshot(key)
    if not scan or section not in (None, "findings", "summary", "threats"):
        return {"error": "Audit or section unavailable."}, 404
    if section == "summary":
        return report.summary(scan)
    return jsonify(scan[section] if section else scan)


@app.get("/api/report/<key>")
def download(key):
    scan = scan_service.snapshot(key)
    if not scan:
        return {"error": "Audit unavailable."}, 404
    if scan["status"] not in ("completed", "failed"):
        return {"error": "Audit in progress."}, 409
    return Response(report.render(scan), mimetype="text/markdown",
                    headers={"Content-Disposition": f'attachment; filename="codeshield-{key}.md"'})


@app.post("/api/fix")
def fix():
    body = request.get_json(silent=True)
    if isinstance(body, dict) and isinstance(body.get("scan_id"), str):
        scan = scan_service.snapshot(body["scan_id"])
        for row in (scan or {}).get("findings", []):
            if row["id"] == body.get("finding_id"):
                return {"recommendation": row["recommendation"], "ai_review": row["ai_review"], "applied": False}
    return {"error": "Finding unavailable."}, 404


@app.post("/api/verify")
def verify():
    return {"error": "Isolated execution unavailable. No code was run."}, 501


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=port, debug=False)
