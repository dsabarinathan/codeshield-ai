"""Desktop entry point (used for CodeShield.exe): start the local server and open the dashboard."""
import os
import socket
import sys
import threading
import webbrowser

from paths import ENV_FILE

DEFAULT_ENV = """# CodeShield AI settings. Edit and restart CodeShield to apply.
# Optional AI agents. Leave every key empty to use the predefined rules and analysis only.
# Anthropic (low-cost Claude Sonnet by default). ANTHROPIC_MODEL may also be claude-haiku-5-5.
ANTHROPIC_API_KEY=
ANTHROPIC_MODEL=claude-sonnet-5-5
# OpenAI (GPT-6 models run with low reasoning effort). Both values are required.
OPENAI_API_KEY=
OPENAI_MODEL=
# anthropic or openai, when both keys are set. Empty = Anthropic first.
AI_PROVIDER=
# "*" = any public target. List names to allow only those. Blank allows nothing.
# Private, loopback and cloud-metadata addresses are always blocked.
ALLOWED_REPOS=*
ALLOWED_HOSTS=*
FLASK_PORT=5000
MAX_FILES=5000
MAX_FILE_BYTES=100000
MAX_FORMAT_BYTES=512000
MAX_TOTAL_BYTES=10000000
SCAN_TIMEOUT_SECONDS=120
WEBSITE_TIMEOUT_SECONDS=10
WEBSITE_MAX_BYTES=2000000
"""


def _port(preferred: int) -> int:
    """Use the preferred port if free, otherwise any free local port."""
    for candidate in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(("127.0.0.1", candidate))
                return probe.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("No free local port.")


def main() -> None:
    if not ENV_FILE.exists():
        ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
        ENV_FILE.write_text(DEFAULT_ENV, encoding="utf-8")
    from dotenv import load_dotenv
    load_dotenv(ENV_FILE)
    port = _port(int(os.getenv("FLASK_PORT") or 5000))
    os.environ["FLASK_PORT"] = str(port)  # must be set before app import (CORS origins use it)

    from werkzeug.serving import make_server
    from app import app

    server = make_server("127.0.0.1", port, app, threaded=True)
    url = f"http://127.0.0.1:{port}/"
    print("=" * 60)
    print("  CodeShield AI is running")
    print(f"  Dashboard: {url}")
    print(f"  Settings:  {ENV_FILE}")
    print("  Close this window or press Ctrl+C to stop.")
    print("=" * 60, flush=True)
    if "--no-browser" not in sys.argv:
        threading.Timer(1.0, webbrowser.open, (url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
