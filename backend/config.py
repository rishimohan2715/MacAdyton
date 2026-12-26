"""Configuration: paths, model settings, limits and the folder vocabulary.

One place to change a timeout, a budget, or where data lives."""

from __future__ import annotations

import os
from pathlib import Path

DB_PATH = Path(os.environ.get("SCANNER_DB_PATH") or Path(__file__).parent / "scans.db")

JWT_SECRET_PATH = Path(__file__).parent / ".jwt_secret"

JWT_TTL_SECONDS = 24 * 3600

MODEL = "qwen2.5-coder:7b"

# Pass 1 already supplies a static triage, so the investigator only needs a
# couple of follow-up tool calls before it must commit to a verdict.
MAX_INVESTIGATOR_TURNS = 3

TOOL_TIMEOUT_SECS = 30

# clamscan loads its full signature database on every run (~9 s warm).
TOOL_TIMEOUTS = {"clamscan": 180}

# Homebrew tools (clamscan, ...) must be findable however the server was started.
for _p in ("/opt/homebrew/bin", "/usr/local/bin"):
    if _p not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + _p

MAX_TOOL_OUTPUT_CHARS = 8000

# Tool output shown to the LLM is capped far lower than what we capture:
# prompt processing (~100 tok/s on this hardware) dominates scan time.
LLM_TOOL_OUTPUT_CHARS = 2500

# Temperature 0: this is a security judge, not a creative writer. num_ctx must
# be identical on every call, otherwise Ollama reloads the model between them.
LLM_OPTIONS = {"temperature": 0.0, "seed": 0, "num_ctx": 4096}

LLM_KEEP_ALIVE = "30m"

# A hung Ollama must not hang a scan forever. Generous, because a cold 7B on
# CPU can take a couple of minutes for a long investigator turn.
LLM_TIMEOUT = float(os.environ.get("SCANNER_LLM_TIMEOUT", "240"))

# Files with a verified Apple platform signature skip the LLM passes entirely.
LLM_FOR_APPLE_SIGNED = os.environ.get("SCANNER_LLM_FOR_APPLE_SIGNED") == "1"

HOME = Path.home()

KNOWN_FOLDERS: dict[str, Path] = {
    "home": HOME,
    "downloads": HOME / "Downloads",
    "desktop": HOME / "Desktop",
    "documents": HOME / "Documents",
}

SEARCH_SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "site-packages", "Library"}


def _pretty_path(p: str) -> str:
    home = str(HOME)
    if p == home or p.startswith(home + os.sep):
        return "~" + p[len(home):]
    return p
