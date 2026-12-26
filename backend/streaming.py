"""Server-sent events, and running a blocking job while streaming its log."""

from __future__ import annotations

import json
import queue
import threading
from typing import Any, Iterator


def stream_call(fn, *args) -> Iterator[tuple[str, Any]]:
    """Run fn(*args, log) in a worker thread and yield ("log", line) as it
    logs, then ("result", value) or ("error", exception)."""
    q: "queue.Queue[tuple[str, Any]]" = queue.Queue()

    def worker() -> None:
        try:
            q.put(("result", fn(*args, lambda line: q.put(("log", line)))))
        except Exception as e:  # noqa: BLE001
            q.put(("error", e))

    threading.Thread(target=worker, daemon=True).start()
    while True:
        kind, val = q.get()
        yield kind, val
        if kind != "log":
            return


def sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"
