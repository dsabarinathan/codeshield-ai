"""Inventory every entry. Integrity checks and semantic reviews are separate."""

import io
import os
import re
import stat
import zipfile
import zlib
from collections import Counter

from review import supported
from sast_text import is_secret_file
from .format_checks import inspect_format
from .url_validator import fetch, validate_github

_EXCLUDED = {"vendor", "dist", "build", "node_modules", "coverage", "venv", ".venv", "__pycache__",
             "generated", "third_party", "package-lock.json", "bower_components"}


def _policy(entry: zipfile.ZipInfo) -> str:
    """Check the original name before ZipInfo normalizes separators or truncates at NUL."""
    name = entry.orig_filename
    parts = name.lower().split("/")
    kind = stat.S_IFMT(entry.external_attr >> 16)
    if (kind not in (0, stat.S_IFREG) or len(parts) < 2 or len(name) > 240
            or any(part in ("", ".", "..") for part in parts)
            or re.search(r"[\\:\x00-\x1f\x7f-\x9f]", name)):
        return "unsafe"
    if (any(part in _EXCLUDED for part in parts) or parts[-1].endswith(".pyc")
            or re.search(r"\.(min|bundle)\.", name, re.I)):
        return "excluded"
    return "ok"


def _restricted(path: str) -> bool:
    # Path integrity and permission to retain a name or its content are separate decisions.
    return (any(not re.fullmatch(r"[\w-][\w.-]*", part) and part != ".gitignore"
                for part in path.split("/"))
            or bool(re.search(r"credential|secret|token|private|password|keyfile|config|settings|\.(pem|key|pfx|p12|env|sqlite|db|crt)$",
                              path, re.I)))


def _integrity_only(archive, entry):
    """Stream to EOF for ZIP CRC verification without decoding or retaining content."""
    with archive.open(entry) as stream:
        while stream.read(16384):
            pass


def _read(archive: zipfile.ZipFile) -> tuple[dict[str, str], dict]:
    entries = [entry for entry in archive.infolist() if not entry.is_dir()]
    if len(entries) > 5000:
        raise ValueError("Archive exceeds the 5,000 file limit.")
    files = {}
    total = checked = 0
    reasons = Counter()
    seen = set()
    skipped = []
    sensitive = []
    count_limit = min(int(os.getenv("MAX_FILES") or 5000), 5000)
    file_limit = min(int(os.getenv("MAX_FILE_BYTES") or 100000), 100000)
    format_limit = min(int(os.getenv("MAX_FORMAT_BYTES") or 512000), 512000)
    total_limit = min(int(os.getenv("MAX_TOTAL_BYTES") or 10000000), 10000000)
    # Spend the bounded decompression budget on files with review rules first.
    for index, entry in sorted(enumerate(entries, 1), key=lambda pair: not supported(pair[1].filename)):
        path = entry.filename.partition("/")[2]
        limit = format_limit if path.lower().endswith((".lock", ".toml", ".json")) and not supported(path) else file_limit
        checks = "Metadata only"
        policy = _policy(entry)
        sensitive_file = policy == "ok" and is_secret_file(path)
        restricted = policy != "ok" or sensitive_file or _restricted(path)
        if restricted:
            path = f"Restricted archive entry {index}"
            if sensitive_file:
                sensitive.append(path)
        if entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            reason = "Unsupported ZIP encoding"
        elif checked >= count_limit or entry.file_size > total_limit - total:
            reason = "Scan budget"
        else:
            duplicate = path in seen
            seen.add(path)
            # Reading to EOF verifies the ZIP entry CRC. Never extract or execute files.
            checked += 1
            total += entry.file_size
            try:
                if restricted or duplicate or entry.file_size > limit:
                    _integrity_only(archive, entry)
                    if policy == "unsafe":
                        reason = "Unsafe archive entry"
                    elif policy == "excluded" and entry.filename.lower().endswith(".pyc"):
                        reason = "Compiled Python cache"
                    elif policy == "excluded":
                        reason = "Excluded file"
                    else:
                        reason = "File policy" if restricted else "Duplicate path" if duplicate else "File size limit"
                    reasons[reason] += 1
                    skipped.append({"path": path, "reason": reason, "checks": "ZIP integrity"})
                    continue
                data = archive.read(entry)
            except (zipfile.BadZipFile, RuntimeError, EOFError, zlib.error):
                reasons["Integrity check failed"] += 1
                skipped.append({"path": path, "reason": "Integrity check failed", "checks": "CRC failed"})
                continue
            checks = "ZIP integrity"
            if not supported(path):
                result = inspect_format(path, data)
                if result:
                    checks = result
                    reason = "Documentation only" if path.lower().endswith((".md", ".markdown", ".rst")) else "Format only"
                    if result.startswith("Format could not"):
                        reason = "Format check incomplete"
                else:
                    reason = "Binary or non-UTF-8"
            elif b"\0" in data:
                reason = "Binary data"
            else:
                try:
                    files[path] = data.decode("utf-8-sig")
                    continue
                except UnicodeDecodeError:
                    reason = "Invalid UTF-8"
        reasons[reason] += 1
        skipped.append({"path": path, "reason": reason, "checks": checks})
    return files, {"files_discovered": len(entries), "files_analyzed": len(files),
                   "format_checked": sum(reasons[k] for k in ("Documentation only", "Format only", "Format check incomplete")),
                   "metadata_checked": len(entries), "archive_entries_checked": checked,
                   "archive_integrity_passed": checked - reasons["Integrity check failed"],
                   "skip_reasons": dict(reasons), "sensitive_files": sensitive,
                   "skipped_files": skipped, "eligible_for_review": len(files),
                   "skipped": len(entries) - len(files), "scanned": list(files), "bytes": total}


def collect(repo: str) -> tuple[dict[str, str], dict]:
    """Download the approved public default branch or raise ValueError."""
    repo = validate_github(f"https://github.com/{repo}")
    status, _, data = fetch(f"https://codeload.github.com/{repo}/zip/HEAD", 5_000_000, 20)
    if status != 200:
        raise ValueError(f"GitHub returned HTTP {status}. Check repository visibility and name.")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return _read(archive)
    except (zipfile.BadZipFile, RuntimeError, EOFError, zlib.error):
        raise ValueError("Unsupported or invalid GitHub archive.") from None
