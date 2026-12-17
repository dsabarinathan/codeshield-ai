"""Exercise packaged settings selection without launching an EXE or editing user files."""
from types import SimpleNamespace

import pytest

import paths


@pytest.mark.parametrize("writable,existing,beside", [
    (True, False, True),
    (False, False, False),
    (False, True, True),
])
def test_packaged_settings_location(tmp_path, monkeypatch, writable, existing, beside):
    install = tmp_path / "Program Files" / "CodeShield"
    install.mkdir(parents=True)
    user_data = tmp_path / "Roaming"
    settings = install / ".env"
    if existing:
        settings.write_text("FLASK_PORT=5010", encoding="utf8")
    monkeypatch.setattr(paths, "FROZEN", True)
    monkeypatch.setattr(paths, "sys", SimpleNamespace(executable=str(install / "CodeShield.exe")))
    monkeypatch.setattr(paths, "os", SimpleNamespace(
        W_OK=2, access=lambda path, mode: path == install and mode == 2 and writable,
        getenv=lambda name: str(user_data) if name == "APPDATA" else None,
    ))
    assert paths._settings_file() == (settings if beside else user_data / "CodeShield" / ".env")
    if existing:
        assert settings.read_text(encoding="utf8") == "FLASK_PORT=5010"
    else:
        assert not settings.exists()
