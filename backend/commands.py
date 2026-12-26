"""The sandboxed command executor.

Nothing outside ALLOWED_COMMANDS is ever run, arguments are checked before
they are passed, and output comes back wrapped in randomized tags so a model
reading it cannot mistake file contents for instructions."""

from __future__ import annotations

import secrets
import shlex
import subprocess
from typing import Any
from config import (
    MAX_TOOL_OUTPUT_CHARS,
    TOOL_TIMEOUTS,
    TOOL_TIMEOUT_SECS,
)

# Strict allowlist: nothing outside this set is ever exec'd.
ALLOWED_COMMANDS = {
    "file",
    "shasum",
    "codesign",
    "spctl",
    "strings",
    "jar",
    "cfr",
    "plutil",
    "clamscan",
    "yara",
}

# Characters that have no business in an argument to these tools; shell=False
# already prevents shell injection, but we also refuse to pass through
# anything that looks like an attempt at one, as defense in depth.
_DISALLOWED_ARG_CHARS = set(";&|`$(){}<>\n\r")


class ToolError(Exception):
    pass


def run_allowed_command(binary: str, args: list[str], cwd: str | None = None) -> dict[str, Any]:
    """Execute one allowlisted binary with shell=False and return its result."""
    if binary not in ALLOWED_COMMANDS:
        raise ToolError(f"command '{binary}' is not in the allowlist")
    for a in args:
        if not isinstance(a, str):
            raise ToolError("all arguments must be strings")
        if any(ch in _DISALLOWED_ARG_CHARS for ch in a):
            raise ToolError(f"argument rejected (disallowed characters): {a!r}")

    argv = [binary, *args]
    timeout = TOOL_TIMEOUTS.get(binary, TOOL_TIMEOUT_SECS)
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
        )
        stdout = proc.stdout[:MAX_TOOL_OUTPUT_CHARS]
        stderr = proc.stderr[:MAX_TOOL_OUTPUT_CHARS]
        return {
            "argv": argv,
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": False,
        }
    except FileNotFoundError:
        return {
            "argv": argv,
            "returncode": -1,
            "stdout": "",
            "stderr": f"'{binary}' is not installed on this system",
            "timed_out": False,
        }
    except subprocess.TimeoutExpired:
        return {
            "argv": argv,
            "returncode": -1,
            "stdout": "",
            "stderr": f"command timed out after {timeout}s",
            "timed_out": True,
        }


def wrap_untrusted(label: str, result: dict[str, Any]) -> tuple[str, str]:
    """Wrap a command's raw output in a randomized XML tag so the model can
    never confuse it with trusted instructions. Returns (tag_name, xml_block).
    """
    tag = f"untrusted_{secrets.token_hex(4)}"
    body = (
        f"command={shlex.join(result['argv'])}\n"
        f"returncode={result['returncode']}\n"
        f"timed_out={result['timed_out']}\n"
        f"--- stdout ---\n{result['stdout']}\n"
        f"--- stderr ---\n{result['stderr']}\n"
    )
    xml = (
        f"<{tag} source=\"{label}\">\n"
        f"{body}"
        f"</{tag}>"
    )
    return tag, xml
