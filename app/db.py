"""
SQLite-хранилище состояния агентов, syslog-источников, self-health и дайджестов.
Поддерживает безопасную миграцию существующей v1-базы (agent_state).
"""
from __future__ import annotations

import logging
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_state (
    client_name     TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    agent_name      TEXT NOT NULL,
    agent_ip        TEXT DEFAULT '?',
    conn_status     TEXT NOT NULL,        -- 'active' | 'disconnected' | 'never_connected' | 'pending'
    log_state       TEXT NOT NULL,        -- 'ok' | 'silent'
    last_event_ts   TEXT,
    fail_streak     INTEGER NOT NULL DEFAULT 0,
    silent_streak   INTEGER NOT NULL DEFAULT 0,
    alerted_down    INTEGER NOT NULL DEFAULT 0,
    alerted_silent  INTEGER NOT NULL DEFAULT 0,
    first_seen_at   TEXT,
    agent_groups    TEXT,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (client_name, agent_id)
);

CREATE TABLE IF NOT EXISTS syslog_state (
    client_name     TEXT NOT NULL,
    source_name     TEXT NOT NULL,
    status          TEXT NOT NULL,        -- 'ok' | 'silent'
    fail_streak     INTEGER NOT NULL DEFAULT 0,
    alerted_silent  INTEGER NOT NULL DEFAULT 0,
    last_event_ts   TEXT,
    first_seen_at   TEXT,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (client_name, source_name)
);

CREATE TABLE IF NOT EXISTS health_state (
    client_name     TEXT NOT NULL,
    check_key       TEXT NOT NULL,
    severity        TEXT NOT NULL,        -- 'ok' | 'warn' | 'crit'
    detail          TEXT,
    last_alert_ts   TEXT,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (client_name, check_key)
);

CREATE TABLE IF NOT EXISTS meta_state (
    client_name     TEXT NOT NULL,
    key             TEXT NOT NULL,
    value           TEXT,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (client_name, key)
);
"""

# Колонки, добавленные в v2 к существующей таблице agent_state из v1
AGENT_V2_COLUMNS = {
    "agent_ip": "TEXT DEFAULT '?'",
    "fail_streak": "INTEGER NOT NULL DEFAULT 0",
    "silent_streak": "INTEGER NOT NULL DEFAULT 0",
    "alerted_down": "INTEGER NOT NULL DEFAULT 0",
    "alerted_silent": "INTEGER NOT NULL DEFAULT 0",
    "first_seen_at": "TEXT",
    "agent_groups": "TEXT",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class StateDB:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.path = path
        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.executescript(SCHEMA)
            self._migrate_v1_agent_state(conn)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _migrate_v1_agent_state(self, conn: sqlite3.Connection) -> None:
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(agent_state)").fetchall()}
        was_v1 = "alerted_down" not in cols
        migrated = False
        for col, ddl in AGENT_V2_COLUMNS.items():
            if col not in cols:
                conn.execute(f"ALTER TABLE agent_state ADD COLUMN {col} {ddl}")
                migrated = True
        if migrated and was_v1:
            # Для записей из v1: если агент уже был disconnected/silent — считаем, что по нему уже алертили,
            # чтобы после апгрейда на v2 не вывалилась пачка повторных алертов по старым мёртвым агентам.
            conn.execute(
                "UPDATE agent_state SET alerted_down = 1 WHERE conn_status != 'active' AND alerted_down = 0"
            )
            conn.execute(
                "UPDATE agent_state SET alerted_silent = 1 WHERE log_state = 'silent' AND alerted_silent = 0"
            )
            conn.execute(
                "UPDATE agent_state SET first_seen_at = updated_at WHERE first_seen_at IS NULL"
            )
            logger.info("Выполнена автоматическая миграция state.db с v1 на v2")
        elif migrated:
            logger.info("Выполнено обновление схемы state.db (добавлены новые колонки)")

    # ---------- agent_state ----------

    def get_all_agents(self, client_name: str) -> Dict[str, Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM agent_state WHERE client_name=?", (client_name,)
            ).fetchall()
        return {row["agent_id"]: dict(row) for row in rows}

    def get_state(self, client_name: str, agent_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM agent_state WHERE client_name=? AND agent_id=?",
                (client_name, agent_id),
            ).fetchone()
        return dict(row) if row is not None else None

    def upsert_state(
        self,
        client_name: str,
        agent_id: str,
        agent_name: str,
        agent_ip: str,
        conn_status: str,
        log_state: str,
        last_event_ts: Optional[str],
        fail_streak: int = 0,
        silent_streak: int = 0,
        alerted_down: bool = False,
        alerted_silent: bool = False,
        first_seen_at: Optional[str] = None,
        agent_groups: Optional[str] = None,
    ) -> None:
        now = _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO agent_state (
                    client_name, agent_id, agent_name, agent_ip,
                    conn_status, log_state, last_event_ts,
                    fail_streak, silent_streak, alerted_down, alerted_silent,
                    first_seen_at, agent_groups, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(client_name, agent_id) DO UPDATE SET
                    agent_name=excluded.agent_name,
                    agent_ip=excluded.agent_ip,
                    conn_status=excluded.conn_status,
                    log_state=excluded.log_state,
                    last_event_ts=COALESCE(excluded.last_event_ts, agent_state.last_event_ts),
                    fail_streak=excluded.fail_streak,
                    silent_streak=excluded.silent_streak,
                    alerted_down=excluded.alerted_down,
                    alerted_silent=excluded.alerted_silent,
                    first_seen_at=COALESCE(agent_state.first_seen_at, excluded.first_seen_at),
                    agent_groups=COALESCE(excluded.agent_groups, agent_state.agent_groups),
                    updated_at=excluded.updated_at
                """,
                (
                    client_name,
                    agent_id,
                    agent_name,
                    agent_ip,
                    conn_status,
                    log_state,
                    last_event_ts,
                    int(fail_streak),
                    int(silent_streak),
                    1 if alerted_down else 0,
                    1 if alerted_silent else 0,
                    first_seen_at or now,
                    agent_groups,
                    now,
                ),
            )

    def delete_agent(self, client_name: str, agent_id: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "DELETE FROM agent_state WHERE client_name=? AND agent_id=?",
                (client_name, agent_id),
            )

    def known_agent_ids(self, client_name: str) -> Set[str]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT agent_id FROM agent_state WHERE client_name=?", (client_name,)
            ).fetchall()
        return {row["agent_id"] for row in rows}

    # ---------- syslog_state ----------

    def get_syslog_state(self, client_name: str, source_name: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM syslog_state WHERE client_name=? AND source_name=?",
                (client_name, source_name),
            ).fetchone()
        return dict(row) if row is not None else None

    def upsert_syslog_state(
        self,
        client_name: str,
        source_name: str,
        status: str,
        fail_streak: int,
        alerted_silent: bool,
        last_event_ts: Optional[str],
        first_seen_at: Optional[str] = None,
    ) -> None:
        now = _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO syslog_state (
                    client_name, source_name, status, fail_streak,
                    alerted_silent, last_event_ts, first_seen_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(client_name, source_name) DO UPDATE SET
                    status=excluded.status,
                    fail_streak=excluded.fail_streak,
                    alerted_silent=excluded.alerted_silent,
                    last_event_ts=COALESCE(excluded.last_event_ts, syslog_state.last_event_ts),
                    first_seen_at=COALESCE(syslog_state.first_seen_at, excluded.first_seen_at),
                    updated_at=excluded.updated_at
                """,
                (
                    client_name,
                    source_name,
                    status,
                    int(fail_streak),
                    1 if alerted_silent else 0,
                    last_event_ts,
                    first_seen_at or now,
                    now,
                ),
            )

    # ---------- health_state ----------

    def get_health_state(self, client_name: str, check_key: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM health_state WHERE client_name=? AND check_key=?",
                (client_name, check_key),
            ).fetchone()
        return dict(row) if row is not None else None

    def upsert_health_state(
        self,
        client_name: str,
        check_key: str,
        severity: str,
        detail: str,
        last_alert_ts: Optional[str],
    ) -> None:
        now = _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO health_state (
                    client_name, check_key, severity, detail, last_alert_ts, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(client_name, check_key) DO UPDATE SET
                    severity=excluded.severity,
                    detail=excluded.detail,
                    last_alert_ts=excluded.last_alert_ts,
                    updated_at=excluded.updated_at
                """,
                (client_name, check_key, severity, detail, last_alert_ts, now),
            )

    # ---------- meta_state ----------

    def get_meta(self, client_name: str, key: str) -> Optional[str]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT value FROM meta_state WHERE client_name=? AND key=?",
                (client_name, key),
            ).fetchone()
        return row["value"] if row is not None else None

    def set_meta(self, client_name: str, key: str, value: str) -> None:
        now = _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO meta_state (client_name, key, value, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(client_name, key) DO UPDATE SET
                    value=excluded.value,
                    updated_at=excluded.updated_at
                """,
                (client_name, key, value, now),
            )
