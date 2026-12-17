"""File locations that work both from source and inside a PyInstaller build."""
import os
import sys
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)
# Bundled read-only assets (frontend build, demo project).
ROOT = Path(getattr(sys, "_MEIPASS", "")) if FROZEN else Path(__file__).resolve().parents[1]


def _settings_file() -> Path:
    """From source: backend/.env. Packaged: .env next to the exe, or %APPDATA%\\CodeShield\\.env
    when the exe folder is read-only (for example under Program Files)."""
    if not FROZEN:
        return Path(__file__).resolve().parent / ".env"
    beside = Path(sys.executable).resolve().parent / ".env"
    if beside.exists() or os.access(beside.parent, os.W_OK):
        return beside
    return Path(os.getenv("APPDATA") or Path.home()) / "CodeShield" / ".env"


ENV_FILE = _settings_file()
