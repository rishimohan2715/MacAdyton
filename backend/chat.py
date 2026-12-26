"""Natural language in, a located file or a tidy plan out.

The model only ever sees the user's own message. Its output is reduced to a
small validated intent, and it never picks a filesystem path itself."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
import time
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pathlib import Path
from pydantic import BaseModel
from typing import Any, Iterator, Optional
from auth import (
    get_current_user,
)
from config import (
    HOME,
    KNOWN_FOLDERS,
    SEARCH_SKIP_DIRS,
    _pretty_path,
)
from db import (
    db_conn,
)
from llm import (
    _chat,
    _extract_json,
    _llm_client,
)
from scan import (
    make_scan_events,
)
from streaming import (
    sse,
)
from tidy import (
    _clean_group_list,
    groups_from_text,
    looks_like_move_request,
    tidy_events,
)

router = APIRouter()


class ChatRequest(BaseModel):
    message: str
    context: Optional[str] = None

FIND_MAX_FILES_VISITED = 50_000

FIND_TIME_BUDGET_SECS = 6.0

FIND_MAX_DEPTH = 6

MAX_CANDIDATES = 8

INTENTS = {"scan", "find", "history", "help", "clean", "organize", "undo", "layout", "move"}

HELP_TEXT = (
    "I can find and scan files, clear caches, and organize folders. Tell me how you want things grouped (for example \"all my work stuff in one place, games in one place, designs in one place\") and I'll remember it. Try: \"scan the newest file in my "
    "downloads\", \"is invoice.pdf safe?\", \"find all dmg files on my desktop\", \"free up 3GB\", "
    "\"clear my caches\", \"organize my downloads\", \"sort my documents by date\", or paste a path like "
    "/bin/ls. Cleaning and organizing always show a plan first and change nothing until you press Apply."
)

INTENT_SYSTEM = """You turn ONE user message for a macOS file-scanner assistant into a JSON object \
with these fields:
"intent": "scan" (they want a file checked, scanned or judged safe), "find" (they only want \
files located or listed), "history" (they ask about earlier scan results), "clean" (they want caches \
cleared or disk space freed), "organize" (they want a folder tidied, sorted or organized), "layout" (they describe how they want \
their files grouped, for example "all my work stuff in one place, all my games in one place"), "move" (they want specific files, such as all files of one type, moved into a named folder), "undo" \
(they want the last organize reversed), or "help" (anything else, greetings, or asking what you \
can do).
"filename": the file name or partial name they mention (may contain * wildcards), else null. \
Never include folder paths.
"extensions": lowercase file extensions without dots if they name a file type (e.g. "dmg", \
"pdf", "jar"), else [].
"folder": one of "downloads", "desktop", "documents", "home" if they mention that place, else null.
"newest": true if they ask for the latest / most recent / newest file, else false.
"target_gb": for clean only, the number of GB they want to free, else null.
"organize_by": for organize only, "date" if they ask to sort by date/month/year, "type" if they say by type or kind, else "smart".
"groups": for layout only, the names of the groups they want (e.g. ["work","games","designs"]), else [].

Examples:
"scan the latest thing in my downloads" -> {"intent":"scan","filename":null,"extensions":[],"folder":"downloads","newest":true}
"is invoice.pdf safe?" -> {"intent":"scan","filename":"invoice.pdf","extensions":[],"folder":null,"newest":false}
"find all dmg files on my desktop" -> {"intent":"find","filename":null,"extensions":["dmg"],"folder":"desktop","newest":false}
"what did I scan before" -> {"intent":"history","filename":null,"extensions":[],"folder":null,"newest":false}
"hello" -> {"intent":"help","filename":null,"extensions":[],"folder":null,"newest":false}
"free up 3GB" -> {"intent":"clean","filename":null,"extensions":[],"folder":null,"newest":false,"target_gb":3}
"clear my caches" -> {"intent":"clean","filename":null,"extensions":[],"folder":null,"newest":false,"target_gb":null}
"organize my downloads folder" -> {"intent":"organize","filename":null,"extensions":[],"folder":"downloads","newest":false,"organize_by":"smart"}
"sort my documents by date" -> {"intent":"organize","filename":null,"extensions":[],"folder":"documents","newest":false,"organize_by":"date"}
"undo that" -> {"intent":"undo","filename":null,"extensions":[],"folder":null,"newest":false}
"keep my work files, games and designs each in one place" -> {"intent":"layout","filename":null,"extensions":[],"folder":null,"newest":false,"groups":["work","games","designs"]}

Respond with ONLY the JSON object."""


def _parse_intent_base(message: str) -> dict[str, Any]:
    name_guess = re.search(r"\b[\w\-]+(?:\.[\w\-]+)*\.[A-Za-z0-9]{1,6}\b", message)
    lowered = message.lower()
    folder_guess = next((k for k in ("downloads", "desktop", "documents") if k in lowered), None)
    if re.search(r"\bundo\b", lowered):
        guess = "undo"
    elif re.search(r"\b(organi[sz]e|tidy|declutter|sort)\b", lowered):
        guess = "organize"
    elif re.search(r"\b(cache|caches|free up|disk space|storage)\b", lowered):
        guess = "clean"
    else:
        guess = "scan"
    gb = re.search(r"(\d+(?:\.\d+)?)\s*gb", lowered)
    fallback = {
        "intent": guess,
        "filename": name_guess.group(0) if name_guess and guess == "scan" else None,
        "extensions": [],
        "folder": folder_guess,
        "newest": False,
        "target_gb": float(gb.group(1)) if gb else None,
        "groups": [],
        "organize_by": "date" if "date" in lowered else "type" if re.search(r"\bby (type|kind)\b", lowered) else "smart",
    }
    try:
        resp = _chat(
            _llm_client(),
            [
                {"role": "system", "content": INTENT_SYSTEM},
                {"role": "user", "content": message},
            ],
            fmt="json",
            num_predict=120,
        )
        data = _extract_json(resp["message"].get("content", ""))
    except Exception:  # noqa: BLE001
        return fallback

    intent = data.get("intent") if data.get("intent") in INTENTS else "help"
    raw_name = data.get("filename")
    filename = None
    if isinstance(raw_name, str) and raw_name.strip().lower() not in ("", "null", "none"):
        filename = os.path.basename(raw_name.strip())[:200] or None
    raw_exts = data.get("extensions") if isinstance(data.get("extensions"), list) else []
    exts = [e.lower().lstrip(".") for e in raw_exts if isinstance(e, str)]
    exts = [e for e in exts if re.fullmatch(r"[a-z0-9]{1,10}", e)][:5]
    raw_folder = data.get("folder")
    folder = raw_folder.lower() if isinstance(raw_folder, str) and raw_folder.lower() in KNOWN_FOLDERS else None
    raw_gb = data.get("target_gb")
    target_gb = float(raw_gb) if isinstance(raw_gb, (int, float)) and not isinstance(raw_gb, bool) and 0 < raw_gb < 1000 else None
    return {
        "intent": intent,
        "filename": filename,
        "extensions": exts,
        "folder": folder,
        "newest": data.get("newest") is True,
        "target_gb": target_gb,
        "groups": _clean_group_list(data.get("groups")),
        "organize_by": data.get("organize_by") if data.get("organize_by") in ("type", "date") else "smart",
    }


def parse_intent(message: str) -> dict[str, Any]:
    result = _parse_intent_base(message)
    regex_groups = groups_from_text(message)
    if len(regex_groups) >= 2:  # phrases like "all my X in one place" are reliable; trust them over the model
        result["intent"], result["groups"] = "layout", regex_groups
    elif looks_like_move_request(message):  # "put all my .blend files in a folder..." is a rule, not a tidy-up
        result["intent"] = "move"
    elif result["intent"] == "layout" or (result["intent"] == "organize" and len(result.get("groups") or []) >= 2):
        result["intent"] = "layout"
        result["groups"] = result.get("groups") or regex_groups
    return result


def _explicit_paths(message: str) -> list[str]:
    """Paths the user typed outright (absolute or ~/...) that exist on disk."""
    found = re.findall(r"""["'`](~?/[^"'`]+)["'`]""", message)
    found += re.findall(r"""(?:^|\s)(~?/[^\s"'`]+)""", message)
    out: list[str] = []
    for raw in found:
        p = os.path.abspath(os.path.expanduser(raw.rstrip(".,;:!?)")))
        if os.path.exists(p) and p not in out:
            out.append(p)
    return out


def find_files(
    roots: list[Path], name_query: Optional[str], extensions: list[str]
) -> tuple[list[dict[str, Any]], int, bool]:
    """Walk the roots without following symlinks. Returns (best candidates,
    total matches, whether the walk hit its file/time budget)."""
    deadline = time.monotonic() + FIND_TIME_BUDGET_SECS
    q = name_query.lower() if name_query else None
    is_glob = bool(q) and any(c in q for c in "*?[")
    matches: list[dict[str, Any]] = []
    visited = 0
    truncated = False

    for root in roots:
        if not root.is_dir():
            continue
        root_depth = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root):
            if len(Path(dirpath).parts) - root_depth >= FIND_MAX_DEPTH:
                dirnames[:] = []
            else:
                dirnames[:] = [
                    d for d in dirnames
                    if not d.startswith(".") and d not in SEARCH_SKIP_DIRS and not d.endswith(".app")
                ]
            for fn in filenames:
                visited += 1
                if visited > FIND_MAX_FILES_VISITED or time.monotonic() > deadline:
                    truncated = True
                    break
                lower = fn.lower()
                if extensions and os.path.splitext(lower)[1].lstrip(".") not in extensions:
                    continue
                if q and not (fnmatch.fnmatch(lower, q) if is_glob else q in lower):
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                matches.append(
                    {
                        "path": full,
                        "display": _pretty_path(full),
                        "name": fn,
                        "size": st.st_size,
                        "mtime": st.st_mtime,
                    }
                )
            if truncated:
                break
        if truncated:
            break

    exact = q if q and not is_glob else None
    matches.sort(key=lambda m: (m["name"].lower() != exact, -m["mtime"]))
    return matches[:MAX_CANDIDATES], len(matches), truncated

_NEW_COMMAND = re.compile(
    r"(?:scan|find|free|clear|clean|organi[sz]e|sort|what|who|how|why|hello|hi|hey|thanks|thank|undo|help|show|list)\b", re.I
)


def chat_events(message: str, context: Optional[str] = None) -> Iterator[str]:
    def say(text: str, ask: bool = False) -> str:
        return sse("assistant", {"text": text, "ask": ask})

    # A short reply to one of my clarifying questions is read together with the request it answers.
    if context and len(message.split()) <= 10 and not _NEW_COMMAND.match(message.strip()):
        message = f"{context}. {message}"
    explicit = _explicit_paths(message)
    explicit_files = [p for p in explicit if os.path.isfile(p)]
    explicit_dirs = [p for p in explicit if os.path.isdir(p)]

    if explicit_files:
        yield say(f"Scanning {_pretty_path(explicit_files[0])}...")
        yield from make_scan_events(explicit_files[0])
        return

    intent = parse_intent(message)

    if intent["intent"] == "help":
        yield say(HELP_TEXT)
        return

    if intent["intent"] in ("clean", "organize", "undo", "layout", "move"):
        yield from tidy_events(intent["intent"], intent, explicit_dirs, message)
        return

    if intent["intent"] == "history":
        with db_conn() as conn:
            rows = conn.execute(
                "SELECT id, file_path, verdict FROM scans WHERE verdict IS NOT NULL ORDER BY id DESC LIMIT 5"
            ).fetchall()
        if not rows:
            yield say("You haven't completed any scans yet.")
        else:
            lines = [f"#{r['id']} {_pretty_path(r['file_path'])} - {r['verdict']}" for r in rows]
            yield say("Your most recent scans:\n" + "\n".join(lines))
        return

    if explicit_dirs:
        roots = [Path(explicit_dirs[0])]
    elif intent["folder"]:
        roots = [KNOWN_FOLDERS[intent["folder"]]]
    else:
        roots = [HOME]

    if not (intent["filename"] or intent["extensions"] or explicit_dirs or intent["folder"]):
        yield say("Tell me which file to look for: a name, a type like .dmg, or a folder like Downloads.", ask=True)
        return

    yield say("Searching " + ", ".join(_pretty_path(str(r)) for r in roots) + "...")
    matches, total, truncated = find_files(roots, intent["filename"], intent["extensions"])
    note = " (the search hit its time/size limit, so this may be incomplete)" if truncated else ""

    if not matches:
        if intent["filename"] and intent["filename"].lower().endswith(".app"):
            yield say(".app bundles are folders, which I can't scan yet. Point me at the executable inside it (Contents/MacOS/...).")
        else:
            yield say("I couldn't find a matching file" + note + ".")
        return

    if intent["intent"] == "scan" and (len(matches) == 1 or intent["newest"]):
        target = matches[0]
        yield say(f"Found {target['display']}{note}. Scanning it now...")
        yield from make_scan_events(target["path"])
        return

    shown = f", showing the {len(matches)} best" if total > len(matches) else ""
    yield say(f"Found {total} matching file{'s' if total != 1 else ''}{shown}{note}. Pick one to scan:")
    yield sse("candidates", {"files": matches})


@router.post("/api/chat")
def chat(req: ChatRequest, user: str = Depends(get_current_user)):
    message = req.message.strip()[:1000]
    if not message:
        raise HTTPException(status_code=400, detail="empty message")
    context = (req.context or "").strip()[:1000] or None
    return StreamingResponse(chat_events(message, context), media_type="text/event-stream")
