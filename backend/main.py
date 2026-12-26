"""The FastAPI application: middleware, startup, and the feature routers."""

from __future__ import annotations

import os
import ollama
import shutil
from pathlib import Path
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from auth import (
    ensure_admin_user,
    get_current_user,
)
from config import (
    MODEL,
)
from db import (
    init_db,
)
from tidy import (
    _data_volume,
)
from auth import router as auth_router
from scan import router as scan_router
from tidy import router as tidy_router
from chat import router as chat_router

_BACKEND_DIR = Path(__file__).resolve().parent
_STATIC_DIR = _BACKEND_DIR / "static"

app = FastAPI(title="Local File Security Scanner")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8001",
        "http://127.0.0.1:8001",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(scan_router)
app.include_router(tidy_router)
app.include_router(chat_router)


@app.on_event("startup")
def _startup() -> None:
    init_db()
    ensure_admin_user()


@app.get("/api/status")
def status(user: str = Depends(get_current_user)):
    usage = shutil.disk_usage(_data_volume())
    ollama_ok = model_ready = False
    try:
        listed = ollama.Client(timeout=2).list()
        ollama_ok = True
        model_ready = any((m.model or "") == MODEL for m in listed.models)
    except Exception:  # noqa: BLE001
        pass
    return {
        "disk": {"total": usage.total, "free": usage.free},
        "ollama": {"ok": ollama_ok, "model": MODEL, "model_ready": model_ready},
        "clamav": shutil.which("clamscan") is not None,
    }

if _STATIC_DIR.is_dir():
    app.mount("/assets", StaticFiles(directory=_STATIC_DIR / "assets"), name="assets")

    @app.get("/{full_path:path}")
    def _spa_fallback(full_path: str):
        file = _STATIC_DIR / full_path
        if file.is_file():
            return FileResponse(file)
        return FileResponse(_STATIC_DIR / "index.html")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8001)
