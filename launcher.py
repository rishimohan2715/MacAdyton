#!/usr/bin/env python3
"""MacAdyton launcher — starts the backend and opens the browser.

This is the py2app entry point. It:
  1. Finds the backend directory (inside the .app bundle or next to this script)
  2. Starts uvicorn in a subprocess
  3. Waits for the server to be ready
  4. Opens the default browser
  5. Keeps running until the user quits (Ctrl-C or closing the terminal)
"""

import os
import sys
import signal
import socket
import subprocess
import time
import webbrowser
from pathlib import Path

HOST = "127.0.0.1"
PORT = int(os.environ.get("MACADYTON_PORT", "8001"))
URL = f"http://{HOST}:{PORT}"

def _find_backend() -> Path:
    """Locate the backend directory. Inside a py2app bundle it's at
    Contents/Resources/backend/; in development it's next to this script."""
    if getattr(sys, "frozen", False):
        resources = Path(sys.executable).resolve().parent.parent / "Resources"
        return resources / "backend"
    return Path(__file__).resolve().parent / "backend"


def _port_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex((host, port)) != 0


def _wait_ready(host: str, port: int, timeout: float = 30) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1)
                s.connect((host, port))
                return True
        except OSError:
            time.sleep(0.3)
    return False


def main() -> None:
    backend = _find_backend()
    if not (backend / "main.py").exists():
        print(f"ERROR: backend not found at {backend}", file=sys.stderr)
        sys.exit(1)

    if not _port_free(HOST, PORT):
        print(f"Port {PORT} is already in use. Opening browser to existing instance.")
        webbrowser.open(URL)
        return

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    # Ensure Homebrew tools are on PATH
    for p in ("/opt/homebrew/bin", "/usr/local/bin"):
        if p not in env.get("PATH", ""):
            env["PATH"] = env.get("PATH", "") + os.pathsep + p

    python = sys.executable
    if getattr(sys, "frozen", False):
        # Inside py2app: use the system python or venv python
        venv_python = backend / ".venv" / "bin" / "python"
        if venv_python.exists():
            python = str(venv_python)
        else:
            python = "/usr/bin/python3"

    server = subprocess.Popen(
        [python, "-m", "uvicorn", "main:app",
         "--host", HOST, "--port", str(PORT)],
        cwd=str(backend),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    def _shutdown(signum=None, frame=None):
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    print(f"Starting MacAdyton on {URL} ...")
    if _wait_ready(HOST, PORT):
        print("Server ready.")
        webbrowser.open(URL)
    else:
        print("WARNING: server did not become ready in 30s", file=sys.stderr)

    try:
        server.wait()
    except KeyboardInterrupt:
        _shutdown()


if __name__ == "__main__":
    main()
