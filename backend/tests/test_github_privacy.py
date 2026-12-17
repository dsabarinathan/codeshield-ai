import io
import zipfile
from email.message import Message
from test_workflow import client, submit
from scanners import github_scanner
from scanners import secrets
from test_github_coverage import put_archive


def test_masked_entries_stay_out_of_exports(client, monkeypatch):
    marker = "AKIA" + "Z" * 16
    put_archive(monkeypatch, [(".env", marker), ("main.py", "count = 0"), ("dist/bundle.js", marker)])
    scan = submit(client, mode="github")
    coverage = scan["coverage"]["github"]
    assert coverage["scanned"] == ["main.py"]
    assert coverage["sensitive_files"] == ["Restricted archive entry 1"]
    for exported in (str(scan), client.get("/api/report/" + scan["scan_id"]).text):
        assert marker not in exported and ".env" not in exported
        assert not list(secrets.scan(exported))


def test_github_privacy_and_threats(client, monkeypatch):
    source = [
        'logging.info("Customer: " + email)',
        'logging.info("Customer: {}".format(email))',
        'logger.info("signup", extra={"contact": customer.email})',
        'logging.info("Customer: %s" % email)',
        'logger.info("signup", extra={"email": mask(email)})',
        'print("email")',
    ]

    def archive(*args):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            z.writestr("repo-main/events.py", "\n".join(source))
            z.writestr("repo-main/view.jsx", "export default null")
        return 200, Message(), data.getvalue()

    monkeypatch.setattr(github_scanner, "fetch", archive)
    scan = submit(client, mode="github", categories=["privacy", "threats"])
    assert scan["status"] == "completed" and not scan["incomplete"]
    assert scan["coverage"]["github"]["python_files_reviewed"] == 1
    assert scan["coverage"]["github"]["skipped"] == 0
    assert set(scan["coverage"]["github"]["scanned"]) == {"events.py", "view.jsx"}
    assert [f["line"] for f in scan["findings"]] == [1, 2, 3, 4]
    assert all(f["category"] == "privacy" for f in scan["findings"])
    assert len(scan["threats"]) == 1
    assert scan["threats"][0]["finding_ids"] == [f["id"] for f in scan["findings"]]
    report = client.get("/api/report/" + scan["scan_id"]).text
    assert "Customer data exposure through logs" in report and "customer.email" not in report
    privacy_only = submit(client, mode="github", categories=["privacy"])
    assert len(privacy_only["findings"]) == 4 and not privacy_only["threats"]
    source[:] = source[4:]
    clean = submit(client, mode="github")
    assert not clean["findings"] and not clean["threats"]
