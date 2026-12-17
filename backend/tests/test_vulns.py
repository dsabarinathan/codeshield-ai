"""Small, inert source strings for the existing local review interface.

No fixtures are executed, fetched or imported. Expectations describe only the
rule label for each example and make no claim about a deployed application.
"""
import json

import pytest

from review import analyze


PY = "sample.py"
JS = "sample.js"
HTML = "sample.html"
FIELD = 'request.args["label"]'
FAKE_KEY = "AKIA" + "Z" * 16


CASES = [
    ("sql_injection", PY, """cursor.execute(f"SELECT '{request.args['label']}'")""",
     'cursor.execute("SELECT ?", (request.args["label"],))'),
    ("command_injection", PY, f'subprocess.run({FIELD}, shell=True)',
     'subprocess.run(["echo", "example"], shell=False)'),
    ("code_injection", PY, f'eval({FIELD})', f'int({FIELD})'),
    ("insecure_deserialization", PY, 'pickle.loads(request.data)', 'json.loads(request.data)'),
    ("unsafe_deserializer", PY, 'yaml.load(document)', 'yaml.safe_load(document)'),
    ("ssrf", PY, f'requests.get({FIELD})', 'requests.get("https://fixture.invalid/")'),
    ("path_traversal", PY, f'open({FIELD})', 'open("fixture.txt")'),
    ("reflected_xss", PY, f'def sample():\n    return "<b>" + {FIELD}', 'def sample():\n    return "ok"'),
    ("open_redirect", PY, f'redirect({FIELD})', 'redirect("/home")'),
    ("hardcoded_secret", PY, 'SECRET_KEY = "synthetic-fixture-only"', 'SECRET_KEY = os.getenv("KEY")'),
    ("idor", PY, '@app.route("/notes/<int:note_id>")\ndef note(note_id):\n    return Note.query.get(note_id)',
     'def note():\n    return "sample"'),
    ("missing_authorization", PY, '@app.route("/admin")\ndef admin():\n    return "sample"',
     '@app.route("/about")\ndef about():\n    return "sample"'),
    ("tls_verify_disabled", PY, 'requests.get(url, verify=False)', 'requests.get(url, verify=True)'),
    ("weak_hash", PY, 'digest = hashlib.md5(password)', 'digest = password_hasher.hash(password)'),
    ("regex_dos", PY, 're.compile("(a+)+$")', 're.compile("a+$")'),
    ("dom_xss", JS, "element.innerHTML = value", "element.textContent = value"),
    ("reflected_xss", JS, "res.send(req.query.x)", "res.json({label: req.query.x})"),
    ("token_in_localstorage", JS, "localStorage.setItem('jwt', token)", "localStorage.setItem('theme', theme)"),
    ("template_unescaped", HTML, "{{ x|safe }}", "{{ x }}"),
    ("form_without_csrf", HTML, '<form method="post"></form>', '<form method="get"></form>'),
    ("ci_script_injection", ".github/workflows/sample.yml", 'run: echo ${{ github.event.issue.title }}',
     'run: echo "sample"'),
    ("vulnerable_dependency", "requirements.txt", "Flask==2.0.1", "samplepackage==1.0.0"),
    ("vulnerable_dependency", "package.json", '{"dependencies":{"lodash":"4.17.15"}}',
     '{"dependencies":{"example":"1.0.0"}}'),
    ("leaked_credential", ".env", "FIELD=" + FAKE_KEY, "# example"),
    ("mutable_default", PY, "def collect(items=[]): pass", "def collect(items=None): pass"),
    ("ignored_exception", PY, "try: pass\nexcept Exception: pass", "try: pass\nexcept ValueError: raise"),
]


def examples():
    for rule, path, example, control in CASES:
        for positive, source in [(True, example), (False, control)]:
            marks = []
            if positive and path == PY and rule in {"sql_injection", "reflected_xss"}:
                marks.append(pytest.mark.xfail(
                    strict=True, raises=AssertionError,
                    reason=f"T4 known miss in isolated Python fixture: {rule}",
                ))
            label = "positive" if positive else "negative"
            yield pytest.param(rule, path, source, positive, marks=marks, id=f"{label}-{rule}-{path}")


@pytest.mark.parametrize("rule,path,source,positive", list(examples()))
def test_local_examples(rule, path, source, positive):
    rows, warnings = analyze({path: source})
    if warnings:
        pytest.fail(str(warnings))
    labels = {row["rule"] for row in rows}
    assert (rule in labels) is positive
    if not positive:
        assert not rows
    if path == ".env":
        assert FAKE_KEY not in json.dumps(rows)
        if positive:
            assert "committed_env_file" in labels
            assert all(row["snippet"] is None for row in rows)
