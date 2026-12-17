"""Dependency declaration checks.

ADVISORIES is a small offline snapshot of widely published fixes. It is not exhaustive and is no
substitute for pip-audit, npm audit or OSV. Entries: name -> [(major or None, first fixed version, severity, ids)]."""
import json
import re
import tomllib
from pathlib import PurePosixPath

PYPI = {
    "flask": [(None, "2.2.5", "high", "CVE-2023-30861 session cookie disclosure via caching proxies")],
    "werkzeug": [(None, "3.0.6", "high", "CVE-2024-34069 debugger RCE; CVE-2023-25577 multipart DoS; CVE-2024-49767")],
    "jinja2": [(None, "3.1.6", "medium", "CVE-2024-22195/CVE-2024-34064 xmlattr XSS; CVE-2024-56326/CVE-2025-27516 sandbox escape")],
    "django": [(None, "5.2.0", "high", "Django releases before 5.2 LTS are end-of-life; older series carry unpatched "
                                       "CVEs such as CVE-2022-34265 and CVE-2024-42005 SQL injection")],
    "requests": [(None, "2.32.4", "medium", "CVE-2023-32681 proxy credential leak; CVE-2024-35195; CVE-2024-47081")],
    "urllib3": [(1, "1.26.19", "medium", "CVE-2023-43804/CVE-2023-45803 header leak on redirect; CVE-2024-37891"),
                (2, "2.2.2", "medium", "CVE-2024-37891 Proxy-Authorization leak on redirect")],
    "pyyaml": [(None, "5.4", "critical", "CVE-2020-14343 / CVE-2020-1747 arbitrary code execution in full_load")],
    "cryptography": [(None, "42.0.4", "high", "CVE-2023-50782 Bleichenbacher timing; CVE-2024-26130; bundled OpenSSL fixes")],
    "pillow": [(None, "10.3.0", "high", "CVE-2023-4863 libwebp heap overflow; CVE-2024-28219 buffer overflow")],
    "certifi": [(None, "2023.7.22", "high", "CVE-2023-37920 untrusted e-Tugra root certificates")],
    "idna": [(None, "3.7", "medium", "CVE-2024-3651 denial of service in encode()")],
    "setuptools": [(None, "70.0.0", "high", "CVE-2024-6345 remote code execution via package_index")],
    "gunicorn": [(None, "22.0.0", "high", "CVE-2024-1135 HTTP request smuggling")],
    "aiohttp": [(None, "3.9.4", "high", "CVE-2024-23334 path traversal; CVE-2024-30251 DoS")],
    "pyjwt": [(None, "2.4.0", "high", "CVE-2022-29217 algorithm confusion")],
    "paramiko": [(None, "3.4.0", "medium", "CVE-2023-48795 Terrapin prefix truncation")],
    "sqlalchemy": [(None, "1.2.18", "high", "CVE-2019-7164/7548 SQL injection via order_by/group_by")],
    "lxml": [(None, "4.9.1", "medium", "CVE-2022-2309 NULL pointer dereference")],
    "pycrypto": [(None, "99", "critical", "Unmaintained; CVE-2013-7459 heap overflow. Replace with pycryptodome")],
}
NPM = {
    "lodash": [(None, "4.17.21", "high", "CVE-2021-23337 command injection; CVE-2020-8203 prototype pollution")],
    "minimist": [(None, "1.2.6", "critical", "CVE-2021-44906 prototype pollution")],
    "axios": [(0, "0.28.0", "medium", "CVE-2023-45857 XSRF token leak"),
              (1, "1.8.2", "high", "CVE-2024-39338 / CVE-2025-27152 SSRF via absolute URLs")],
    "express": [(None, "4.20.0", "medium", "CVE-2024-29041 open redirect; CVE-2024-43796 XSS in redirect")],
    "jsonwebtoken": [(None, "9.0.0", "high", "CVE-2022-23529/23539/23540/23541 signature bypass and key confusion")],
    "node-fetch": [(2, "2.6.7", "high", "CVE-2022-0235 cookie/header leak to third-party hosts")],
    "ws": [(7, "7.5.10", "high", "CVE-2024-37890 DoS via many headers"), (8, "8.17.1", "high", "CVE-2024-37890 DoS")],
    "semver": [(5, "5.7.2", "medium", "CVE-2022-25883 ReDoS"), (6, "6.3.1", "medium", "CVE-2022-25883 ReDoS"),
               (7, "7.5.2", "medium", "CVE-2022-25883 ReDoS")],
    "jquery": [(None, "3.5.0", "medium", "CVE-2020-11022/11023 XSS in htmlPrefilter")],
    "handlebars": [(None, "4.7.7", "critical", "CVE-2021-23369 / CVE-2021-23383 remote code execution")],
    "moment": [(None, "2.29.4", "high", "CVE-2022-31129 ReDoS; CVE-2022-24785 path traversal")],
    "ejs": [(None, "3.1.7", "critical", "CVE-2022-29078 server-side template injection RCE")],
    "pug": [(None, "3.0.1", "high", "CVE-2021-21353 remote code execution")],
    "marked": [(None, "4.0.10", "medium", "CVE-2022-21680/21681 ReDoS")],
    "xml2js": [(None, "0.5.0", "medium", "CVE-2023-0842 prototype pollution")],
    "shell-quote": [(None, "1.7.3", "critical", "CVE-2021-42740 command injection")],
    "serialize-javascript": [(None, "6.0.2", "medium", "CVE-2024-11831 XSS")],
    "next": [(12, "12.3.5", "critical", "CVE-2025-29927 middleware authorization bypass"),
             (13, "13.5.9", "critical", "CVE-2025-29927 middleware authorization bypass"),
             (14, "14.2.25", "critical", "CVE-2025-29927 middleware authorization bypass"),
             (15, "15.2.3", "critical", "CVE-2025-29927 middleware authorization bypass")],
    "jose": [(None, "4.15.5", "medium", "CVE-2024-28176 resource exhaustion")],
    "follow-redirects": [(None, "1.15.6", "medium", "CVE-2024-28849 Proxy-Authorization leak")],
    "tar": [(6, "6.2.1", "medium", "CVE-2024-28863 DoS")],
    "body-parser": [(None, "1.20.3", "high", "CVE-2024-45590 DoS")],
    "path-to-regexp": [(0, "0.1.10", "high", "CVE-2024-45296 ReDoS")],
    "cookie": [(0, "0.7.0", "low", "CVE-2024-47764 cookie field injection")],
}


def version_tuple(text):
    nums = re.findall(r"\d+", text.split("+")[0].split("-")[0])
    return tuple(int(n) for n in nums[:4]) if nums else None


def advisory(table, name, version):
    current = version_tuple(version)
    if not current:
        return None
    for major, fixed, severity, ids in table.get(name.lower(), []):
        if major is not None and current[0] != major:
            continue
        if current < version_tuple(fixed):
            return fixed, severity, ids
    return None


def _python_spec(line):
    line = line.split("#")[0].split(";")[0].strip()
    if not line or line.startswith(("-", "git+", "http", ".")):
        return None
    m = re.match(r"([A-Za-z0-9][A-Za-z0-9_.-]*)(\[[^\]]*\])?\s*(.*)", line)
    if not m:
        return None
    return m.group(1), m.group(3).replace(" ", "")


def _python_finding(name, spec, line):
    out = []
    exact = re.match(r"===?([\w.!+-]+)$", spec)
    if exact:
        hit = advisory(PYPI, name, exact.group(1))
        if hit:
            out.append(dict(rule="vulnerable_dependency", line=line, severity=hit[1],
                            evidence=f"{name}=={exact.group(1)} is older than {hit[0]}: {hit[2]}."))
    elif not spec or not re.search(r"(<|~=|==)", spec):
        out.append(dict(rule="floating_dependency", line=line,
                        evidence=f"{name} has no upper bound or exact pin ({spec or 'no version'})."))
        low = re.match(r">=?([\w.]+)", spec)
        hit = advisory(PYPI, name, low.group(1)) if low else None
        if hit:
            out.append(dict(rule="vulnerable_dependency", line=line, severity=hit[1], confidence="medium",
                            evidence=f"{name}{spec} allows versions older than {hit[0]}: {hit[2]}."))
    return out


def check_requirements(text):
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        spec = _python_spec(line)
        if spec:
            out += _python_finding(spec[0], spec[1], number)
    return out


def _line_of(text, needle):
    for number, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return number
    return None


def check_package_json(text):
    manifest = json.loads(text)
    if not isinstance(manifest, dict):
        raise ValueError("Expected a package.json object.")
    out = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = manifest.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(spec, str):
                continue
            line = _line_of(text, f'"{name}"')
            spec = spec.strip()
            if spec in ("*", "latest", "", "x") or spec.startswith((">", "git", "http", "github:")):
                out.append(dict(rule="floating_dependency", line=line, evidence=f"{name} uses '{spec or 'empty'}' in {section}."))
                continue
            base = re.sub(r"^[\^~=v]+", "", spec).split(" ")[0]
            hit = advisory(NPM, name, base) if re.match(r"\d", base) else None
            if hit:
                out.append(dict(rule="vulnerable_dependency", line=line, severity=hit[1],
                                confidence="high" if spec[0].isdigit() else "medium",
                                evidence=f"{name}@{spec} resolves below {hit[0]}: {hit[2]}."))
    return out


def check_pyproject(text):
    doc = tomllib.loads(text)
    out = []
    deps = list((doc.get("project") or {}).get("dependencies") or [])
    for group in ((doc.get("project") or {}).get("optional-dependencies") or {}).values():
        deps += list(group)
    for entry in deps:
        spec = _python_spec(str(entry))
        if spec:
            out += _python_finding(spec[0], spec[1], _line_of(text, spec[0]))
    poetry = ((doc.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    for name, value in poetry.items():
        if name.lower() == "python":
            continue
        version = value if isinstance(value, str) else (value.get("version", "") if isinstance(value, dict) else "")
        line = _line_of(text, name)
        if version in ("*", ""):
            out.append(dict(rule="floating_dependency", line=line, evidence=f"{name} accepts any version."))
        else:
            hit = advisory(PYPI, name, re.sub(r"^[\^~=<>]+", "", version))
            if hit:
                out.append(dict(rule="vulnerable_dependency", line=line, severity=hit[1], confidence="medium",
                                evidence=f"{name} {version} allows versions below {hit[0]}: {hit[2]}."))
    return out


def is_manifest(path):
    name = PurePosixPath(path).name.lower()
    return (name == "package.json" or name == "pyproject.toml" or name == "pipfile"
            or re.fullmatch(r"requirements[\w.-]*\.(txt|in)", name) is not None)


def check(path, text):
    name = PurePosixPath(path).name.lower()
    if name == "package.json":
        return check_package_json(text)
    if name == "pyproject.toml":
        return check_pyproject(text)
    if name == "pipfile":
        doc = tomllib.loads(text)
        out = []
        for section in ("packages", "dev-packages"):
            for pkg, value in (doc.get(section) or {}).items():
                version = value if isinstance(value, str) else (value.get("version", "*") if isinstance(value, dict) else "*")
                out += _python_finding(pkg, "" if version == "*" else version, _line_of(text, pkg))
        return out
    return check_requirements(text)
