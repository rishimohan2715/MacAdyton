"""The Ollama client and the plumbing around it.

One client with a bounded timeout, one chat entry point that turns every
transport failure into LLMUnavailable, and the helpers that reduce a model's
loose output to something typed."""

from __future__ import annotations

import json
import ollama
import secrets
from typing import Any
from commands import (
    ToolError,
)
from config import (
    LLM_KEEP_ALIVE,
    LLM_OPTIONS,
    LLM_TIMEOUT,
    MODEL,
)


class LLMUnavailable(RuntimeError):
    """Ollama could not be reached, timed out, or has no such model. Callers
    degrade to a deterministic result rather than failing the whole scan."""


def _llm_client():
    return ollama.Client(timeout=LLM_TIMEOUT)


def _llm_error_text(exc: Exception) -> str:
    """Turn a transport or API error into something a user can act on."""
    name = type(exc).__name__
    text = str(exc)
    low = text.lower()
    if "timeout" in name.lower() or "timeout" in low or "timed out" in low:
        return (
            f"the model did not answer within {LLM_TIMEOUT:.0f}s "
            "(it may still be loading, or the machine is loaded)"
        )
    if "connect" in name.lower() or "connection" in low or "refused" in low:
        return "Ollama is not reachable — start it with `ollama serve`"
    if "not found" in low or "404" in text:
        return f"the model {MODEL} is not installed — run `ollama pull {MODEL}`"
    return f"{name}: {text[:200]}"


def _chat(client, messages, *, tools=None, fmt=None, num_predict=None):
    options = dict(LLM_OPTIONS)
    if num_predict:
        options["num_predict"] = num_predict
    kwargs: dict[str, Any] = {
        "model": MODEL,
        "messages": messages,
        "options": options,
        "keep_alive": LLM_KEEP_ALIVE,
    }
    if tools:
        kwargs["tools"] = tools
    if fmt is not None:
        kwargs["format"] = fmt
    try:
        return client.chat(**kwargs)
    except LLMUnavailable:
        raise
    except Exception as exc:  # noqa: BLE001 - every transport failure looks the same to callers
        raise LLMUnavailable(_llm_error_text(exc)) from exc


def wrap_untrusted_text(label: str, text: str) -> str:
    tag = f"untrusted_{secrets.token_hex(4)}"
    return f'<{tag} source="{label}">\n{text}\n</{tag}>'


def _extract_json(text: str) -> dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        raise ToolError(f"model did not return JSON: {text[:200]!r}")
    return json.loads(text[start : end + 1])


def _str_list(v: Any) -> list[str]:
    return [str(x) for x in v][:10] if isinstance(v, list) else []


def _int_conf(v: Any) -> int:
    try:
        return max(0, min(100, int(v)))
    except (TypeError, ValueError):
        return 50
