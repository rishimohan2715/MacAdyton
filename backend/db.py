"""Everything that talks to SQLite: schema, saved plans, preferences.

This layer stores what it is given. It knows nothing about how a password is
hashed or what a plan means."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Iterator, Optional
from config import (
    DB_PATH,
)


@contextmanager
def db_conn() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with db_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL,
                started_at REAL NOT NULL,
                finished_at REAL,
                verdict TEXT,
                pass1_json TEXT,
                pass2_json TEXT,
                pass3_json TEXT,
                overview_text TEXT,
                raw_log TEXT
            )
            """
        )
        existing_cols = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
        if "overview_text" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN overview_text TEXT")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tidy_plans (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                created_at REAL NOT NULL,
                status TEXT NOT NULL,
                root TEXT,
                plan_json TEXT NOT NULL,
                result_json TEXT
            )
            """
        )
        conn.execute("CREATE TABLE IF NOT EXISTS prefs (key TEXT PRIMARY KEY, value TEXT NOT NULL)")


def save_plan(plan: dict[str, Any]) -> None:
    with db_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO tidy_plans (id, kind, created_at, status, root, plan_json, result_json) "
            "VALUES (?, ?, ?, 'proposed', ?, ?, NULL)",
            (plan["id"], plan["kind"], time.time(), plan.get("root"), json.dumps(plan)),
        )


def load_plan(plan_id: str) -> Optional[dict[str, Any]]:
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM tidy_plans WHERE id=?", (plan_id,)).fetchone()
    if not row:
        return None
    plan = json.loads(row["plan_json"])
    plan["status"] = row["status"]
    plan["result"] = json.loads(row["result_json"]) if row["result_json"] else None
    return plan


def _claim_plan(plan_id: str, from_status: str, to_status: str) -> bool:
    """Atomically move a plan between states so a double click cannot run it twice."""
    with db_conn() as conn:
        cur = conn.execute(
            "UPDATE tidy_plans SET status=? WHERE id=? AND status=?", (to_status, plan_id, from_status)
        )
        return cur.rowcount == 1


def _finish_plan(plan_id: str, status: str, result: dict[str, Any]) -> None:
    with db_conn() as conn:
        conn.execute(
            "UPDATE tidy_plans SET status=?, result_json=? WHERE id=?", (status, json.dumps(result), plan_id)
        )


def get_layout() -> Optional[dict[str, Any]]:
    with db_conn() as conn:
        row = conn.execute("SELECT value FROM prefs WHERE key='layout'").fetchone()
    return json.loads(row["value"]) if row else None


def save_layout(layout: dict[str, Any]) -> None:
    with db_conn() as conn:
        conn.execute("INSERT OR REPLACE INTO prefs (key, value) VALUES ('layout', ?)", (json.dumps(layout),))


def clear_layout() -> None:
    with db_conn() as conn:
        conn.execute("DELETE FROM prefs WHERE key='layout'")
