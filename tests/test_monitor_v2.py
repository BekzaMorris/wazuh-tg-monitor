"""Автоматические unit-тесты для wazuh-tg-monitor v2 (без внешних сетевых вызовов)."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
from zoneinfo import ZoneInfo

import requests

from app.config import (
    ApiConfig,
    AppConfig,
    DigestConfig,
    SelfHealthConfig,
    SyslogSourceConfig,
    TelegramConfig,
    load_config,
)
from app.db import StateDB
from app.health import HealthCheckResult, evaluate_opensearch_health
from app.monitor import Monitor
from app.telegram_notifier import TelegramNotifier, esc, split_message
from app.wazuh_client import WazuhManagerClient


class FakeNotifier:
    """Мок TelegramNotifier, записывающий все отправленные сообщения и топики."""

    def __init__(self, should_succeed: bool = True):
        self.should_succeed = should_succeed
        self.sent = []  # list of (topic, text)

    def send(self, text: str, topic: str = "default") -> bool:
        self.sent.append((topic, text))
        return self.should_succeed


class FakeManager:
    def __init__(self, agents=None, error=None):
        self.agents = agents if agents is not None else []
        self.error = error

    def get_agents(self):
        if self.error:
            raise self.error
        return list(self.agents)


class FakeIndexer:
    def __init__(self, events=None, syslog_events=None, cluster_health=None, error=None):
        self.events = events if events is not None else {}
        self.syslog_events = syslog_events if syslog_events is not None else {}
        self.cluster_health = cluster_health or {
            "status": "green",
            "unassigned_shards": 0,
            "active_primary_shards": 100,
        }
        self.error = error

    def get_last_event_times(self, agent_ids, lookback_days=None):
        if self.error:
            raise self.error
        return {aid: ts for aid, ts in self.events.items() if aid in agent_ids}

    def get_syslog_last_event(self, source, lookback_days=None):
        if self.error:
            raise self.error
        return self.syslog_events.get(source.name)

    def get_cluster_health(self):
        if self.error:
            raise self.error
        return dict(self.cluster_health)


def make_config(db_path: str, **overrides) -> AppConfig:
    base = dict(
        client_name="Test<Client>&Co",
        timezone_name="Asia/Almaty",
        tz=ZoneInfo("Asia/Almaty"),
        log_silence_hours=12.0,
        critical_log_silence_minutes=30,
        confirm_failures=2,
        mass_disconnect_percent=50,
        detect_removed_agents=True,
        error_repeat_hours=6.0,
        critical_agents=["ad01"],
        ignore_agents=["099"],
        agent_overrides={},
        manager=ApiConfig("https://localhost:55000", "u", "p", False),
        indexer=ApiConfig("https://localhost:9200", "u", "p", False),
        syslog_sources=[],
        self_health=SelfHealthConfig(enabled=False),
        digest=DigestConfig(enabled=False, hour=9),
        telegram=TelegramConfig(
            bot_token="123:ABC",
            chat_id="-100123",
            topics={"agents": 10, "syslog": 20, "health": 30, "digest": 40, "default": None},
        ),
        db_path=db_path,
    )
    base.update(overrides)
    return AppConfig(**base)


class TestWazuhMonitorV2(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "state.db")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_v1_config_backward_compatibility(self):
        cfg_file = os.path.join(self.tmpdir.name, "v1.yaml")
        with open(cfg_file, "w", encoding="utf-8") as f:
            f.write(
                """
client_name: "LegacyClient"
log_silence_hours: 12
manager:
  url: "https://localhost:55000"
  user: "wazuh-wui"
  password: "secret"
  verify_ssl: false
indexer:
  url: "https://localhost:9200"
  user: "admin"
  password: "secret"
  verify_ssl: false
  index_pattern: "wazuh-archives-*"
"""
            )
        env = {
            "TELEGRAM_BOT_TOKEN": "123:XYZ",
            "TELEGRAM_CHAT_ID": "-100999",
            "TELEGRAM_TOPIC_AGENTS": "11",
            "TELEGRAM_TOPIC_DIGEST": "",
        }
        with patch.dict(os.environ, env, clear=False):
            cfg = load_config(cfg_file)
        self.assertEqual(cfg.client_name, "LegacyClient")
        self.assertEqual(cfg.confirm_failures, 2)
        self.assertEqual(cfg.telegram.topics["agents"], 11)
        self.assertIsNone(cfg.telegram.topics["digest"])
        self.assertEqual(cfg.indexer.index_pattern, "wazuh-archives-*")

    def test_v1_sqlite_migration_no_false_alerts(self):
        # Создаём старую v1 таблицу без новых колонок
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """
            CREATE TABLE agent_state (
                client_name TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                conn_status TEXT NOT NULL,
                log_state TEXT NOT NULL,
                last_event_ts TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (client_name, agent_id)
            )
            """
        )
        conn.execute(
            "INSERT INTO agent_state VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("Test<Client>&Co", "006", "old-dead", "disconnected", "ok", None, "2026-12-01T00:00:00"),
        )
        conn.commit()
        conn.close()

        db = StateDB(self.db_path)
        row = db.get_state("Test<Client>&Co", "006")
        self.assertEqual(row["alerted_down"], 1)  # не должен спамить после апгрейда

        cfg = make_config(self.db_path)
        notifier = FakeNotifier()
        mgr = FakeManager([{"id": "006", "name": "old-dead", "ip": "10.0.0.6", "status": "disconnected"}])
        mon = Monitor(cfg, db, notifier, mgr, FakeIndexer())
        mon.run_once()
        self.assertEqual(notifier.sent, [])

    def test_first_run_seeds_silently(self):
        db = StateDB(self.db_path)
        cfg = make_config(self.db_path)
        notifier = FakeNotifier()
        now = datetime.now(timezone.utc)
        mgr = FakeManager(
            [
                {"id": "001", "name": "AD01", "ip": "10.0.0.1", "status": "active", "dateAdd": "2026-01-01T00:00:00Z"},
                {"id": "006", "name": "old-srv", "ip": "10.0.0.6", "status": "disconnected"},
                {"id": "099", "name": "ignored-srv", "ip": "10.0.0.99", "status": "disconnected"},
            ]
        )
        idx = FakeIndexer(events={"001": now - timedelta(minutes=2)})
        Monitor(cfg, db, notifier, mgr, idx).run_once()
        self.assertEqual(notifier.sent, [])
        self.assertEqual(db.get_meta(cfg.client_name, "initialized"), "1")
        self.assertIsNone(db.get_state(cfg.client_name, "099"))

    def test_antiflapping_and_critical_immediate_and_recovery(self):
        db = StateDB(self.db_path)
        cfg = make_config(self.db_path, confirm_failures=2)
        notifier = FakeNotifier()
        now = datetime.now(timezone.utc)

        # Seed run: оба active
        agents = [
            {"id": "001", "name": "AD01", "ip": "10.0.0.1", "status": "active", "dateAdd": "2026-01-01T00:00:00Z"},
            {"id": "002", "name": "app-01", "ip": "10.0.0.2", "status": "active", "dateAdd": "2026-01-01T00:00:00Z"},
        ]
        idx = FakeIndexer(events={"001": now, "002": now})
        Monitor(cfg, db, notifier, FakeManager(agents), idx).run_once()
        self.assertEqual(notifier.sent, [])

        # Run 2: оба disconnected -> AD01 (critical) алертит СРАЗУ, app-01 (обычный) ждёт 2-ю проверку
        agents_down = [
            {"id": "001", "name": "AD01", "ip": "10.0.0.1", "status": "disconnected", "lastKeepAlive": now.isoformat()},
            {"id": "002", "name": "app-01", "ip": "10.0.0.2", "status": "disconnected", "lastKeepAlive": now.isoformat()},
        ]
        Monitor(cfg, db, notifier, FakeManager(agents_down), idx).run_once()
        self.assertEqual(len(notifier.sent), 1)
        topic, text = notifier.sent[0]
        self.assertEqual(topic, "agents")
        self.assertIn("AD01", text)
        self.assertIn("[CRITICAL]", text)
        self.assertIn("Test&lt;Client&gt;&amp;Co", text)  # HTML escaped!
        self.assertNotIn("app-01", text)

        # Run 3: app-01 всё ещё disconnected -> теперь алертит app-01, а AD01 не дублируется
        notifier.sent.clear()
        Monitor(cfg, db, notifier, FakeManager(agents_down), idx).run_once()
        self.assertEqual(len(notifier.sent), 1)
        self.assertIn("app-01", notifier.sent[0][1])
        self.assertNotIn("AD01", notifier.sent[0][1])

        # Run 4: оба вернулись -> одно сгруппированное сообщение о восстановлении
        notifier.sent.clear()
        Monitor(cfg, db, notifier, FakeManager(agents), idx).run_once()
        self.assertEqual(len(notifier.sent), 1)
        self.assertEqual(notifier.sent[0][0], "agents")
        self.assertIn("восстановились (2)", notifier.sent[0][1])

    def test_silence_when_last_event_is_none_fixed(self):
        db = StateDB(self.db_path)
        cfg = make_config(self.db_path, confirm_failures=1)
        notifier = FakeNotifier()
        now = datetime.now(timezone.utc)

        # Seed: old-agent и new-agent оба active
        old_date = (now - timedelta(days=30)).isoformat()
        new_date = (now - timedelta(minutes=5)).isoformat()
        agents = [
            {"id": "010", "name": "old-silent", "ip": "10.0.0.10", "status": "active", "dateAdd": old_date},
            {"id": "011", "name": "brand-new", "ip": "10.0.0.11", "status": "active", "dateAdd": new_date},
        ]
        # Seed с событиями для old-silent, чтобы перейти в silent на следующем шаге
        Monitor(cfg, db, notifier, FakeManager(agents), FakeIndexer(events={"010": now})).run_once()
        self.assertEqual(notifier.sent, [])

        # Теперь OpenSearch возвращает {} (нет событий за 3 дня), а old-silent имеет старый last_event_ts > 12ч
        db.upsert_state(
            cfg.client_name,
            "010",
            "old-silent",
            "10.0.0.10",
            "active",
            "ok",
            (now - timedelta(hours=20)).isoformat(),
            first_seen_at=old_date,
        )
        Monitor(cfg, db, notifier, FakeManager(agents), FakeIndexer(events={})).run_once()
        self.assertEqual(len(notifier.sent), 1)
        self.assertIn("old-silent", notifier.sent[0][1])
        self.assertNotIn("brand-new", notifier.sent[0][1])  # новый агент в grace period

    def test_delivery_guarantee_retries_on_telegram_failure(self):
        db = StateDB(self.db_path)
        cfg = make_config(self.db_path, confirm_failures=1)
        now = datetime.now(timezone.utc)

        agents_ok = [{"id": "001", "name": "AD01", "ip": "10.0.0.1", "status": "active"}]
        Monitor(cfg, db, FakeNotifier(True), FakeManager(agents_ok), FakeIndexer({"001": now})).run_once()

        # Telegram упал -> alerted_down НЕ должен стать 1
        agents_down = [{"id": "001", "name": "AD01", "ip": "10.0.0.1", "status": "disconnected"}]
        bad_notifier = FakeNotifier(should_succeed=False)
        Monitor(cfg, db, bad_notifier, FakeManager(agents_down), FakeIndexer()).run_once()
        self.assertEqual(len(bad_notifier.sent), 1)
        self.assertEqual(db.get_state(cfg.client_name, "001")["alerted_down"], 0)

        # Telegram ожил -> повторная отправка и фиксация alerted_down = 1
        good_notifier = FakeNotifier(should_succeed=True)
        Monitor(cfg, db, good_notifier, FakeManager(agents_down), FakeIndexer()).run_once()
        self.assertEqual(len(good_notifier.sent), 1)
        self.assertEqual(db.get_state(cfg.client_name, "001")["alerted_down"], 1)

    def test_mass_disconnect_single_summary(self):
        db = StateDB(self.db_path)
        cfg = make_config(self.db_path, confirm_failures=1, mass_disconnect_percent=50)
        now = datetime.now(timezone.utc)

        agents_ok = [
            {"id": f"00{i}", "name": f"srv-{i}", "ip": f"10.0.0.{i}", "status": "active"}
            for i in range(1, 5)
        ]
        Monitor(
            cfg, db, FakeNotifier(), FakeManager(agents_ok), FakeIndexer({a["id"]: now for a in agents_ok})
        ).run_once()

        # 3 из 4 упали (75% >= 50%)
        agents_mass = [
            {"id": "001", "name": "srv-1", "ip": "10.0.0.1", "status": "disconnected"},
            {"id": "002", "name": "srv-2", "ip": "10.0.0.2", "status": "disconnected"},
            {"id": "003", "name": "srv-3", "ip": "10.0.0.3", "status": "disconnected"},
            {"id": "004", "name": "srv-4", "ip": "10.0.0.4", "status": "active"},
        ]
        notifier = FakeNotifier()
        Monitor(cfg, db, notifier, FakeManager(agents_mass), FakeIndexer({"004": now})).run_once()
        self.assertEqual(len(notifier.sent), 1)
        self.assertIn("Массовое отключение агентов (3 из 4)", notifier.sent[0][1])

    def test_syslog_source_silence_and_recovery_topic(self):
        db = StateDB(self.db_path)
        src = SyslogSourceConfig(
            name="FortiGate 601E",
            filter={"term": {"location": "10.0.0.1"}},
            silence_minutes=15,
            critical=True,
            confirm_failures=1,
        )
        cfg = make_config(self.db_path, syslog_sources=[src])
        notifier = FakeNotifier()
        now = datetime.now(timezone.utc)

        # Нет логов 40 минут -> алерт в топик syslog
        idx_silent = FakeIndexer(syslog_events={"FortiGate 601E": now - timedelta(minutes=40)})
        Monitor(cfg, db, notifier, FakeManager([]), idx_silent).run_once()
        self.assertEqual(len(notifier.sent), 1)
        self.assertEqual(notifier.sent[0][0], "syslog")
        self.assertIn("FortiGate 601E", notifier.sent[0][1])
        self.assertIn("[CRITICAL]", notifier.sent[0][1])

        # Повторный прогон -> без дубля
        notifier.sent.clear()
        Monitor(cfg, db, notifier, FakeManager([]), idx_silent).run_once()
        self.assertEqual(notifier.sent, [])

        # Логи пошли -> восстановление в топик syslog
        idx_ok = FakeIndexer(syslog_events={"FortiGate 601E": now - timedelta(minutes=1)})
        Monitor(cfg, db, notifier, FakeManager([]), idx_ok).run_once()
        self.assertEqual(len(notifier.sent), 1)
        self.assertEqual(notifier.sent[0][0], "syslog")
        self.assertIn("возобновились", notifier.sent[0][1])

    def test_health_dedup_escalation_and_recovery(self):
        db = StateDB(self.db_path)
        cfg = make_config(self.db_path, error_repeat_hours=6.0)
        notifier = FakeNotifier()
        mon = Monitor(cfg, db, notifier, FakeManager([]), FakeIndexer())
        now = datetime.now(timezone.utc)

        # warn -> шлёт 1 раз
        r_warn = HealthCheckResult("disk:/", "Диск /", "warn", "занято 86%", "/ 86%")
        mon._process_health_result(r_warn, now)
        mon._process_health_result(r_warn, now + timedelta(minutes=10))
        self.assertEqual(len(notifier.sent), 1)
        self.assertEqual(notifier.sent[0][0], "health")
        self.assertIn("WARNING", notifier.sent[0][1])

        # эскалация warn -> crit шлёт СРАЗУ
        notifier.sent.clear()
        r_crit = HealthCheckResult("disk:/", "Диск /", "crit", "занято 94%", "/ 94%")
        mon._process_health_result(r_crit, now + timedelta(minutes=15))
        self.assertEqual(len(notifier.sent), 1)
        self.assertIn("CRITICAL", notifier.sent[0][1])

        # восстановление crit -> ok
        notifier.sent.clear()
        r_ok = HealthCheckResult("disk:/", "Диск /", "ok", "занято 70%", "/ 70%")
        mon._process_health_result(r_ok, now + timedelta(minutes=20))
        self.assertEqual(len(notifier.sent), 1)
        self.assertIn("восстановлено", notifier.sent[0][1])

    def test_daily_digest_once_per_day(self):
        db = StateDB(self.db_path)
        cfg = make_config(
            self.db_path,
            digest=DigestConfig(enabled=True, hour=0),  # 00:00 -> всегда сработает в текущие сутки
        )
        notifier = FakeNotifier()
        now = datetime.now(timezone.utc)
        agents = [{"id": "001", "name": "AD01", "ip": "10.0.0.1", "status": "active"}]
        mon = Monitor(cfg, db, notifier, FakeManager(agents), FakeIndexer({"001": now}))
        mon.run_once()
        self.assertEqual(len(notifier.sent), 1)
        self.assertEqual(notifier.sent[0][0], "digest")
        self.assertIn("Ежедневная сводка SIEM", notifier.sent[0][1])

        # Второй прогон в тот же день не дублирует дайджест
        notifier.sent.clear()
        mon.run_once()
        self.assertEqual(notifier.sent, [])

    def test_manager_401_no_infinite_loop(self):
        client = WazuhManagerClient(ApiConfig("https://localhost:55000", "u", "p", False, retries=1))
        auth_resp = MagicMock(status_code=200)
        auth_resp.json.return_value = {"data": {"token": "tok"}}
        unauth_resp = MagicMock(status_code=401)
        unauth_resp.raise_for_status.side_effect = requests.HTTPError("401 Unauthorized")

        with patch.object(
            client.session,
            "request",
            side_effect=[auth_resp, unauth_resp, auth_resp, unauth_resp],
        ):
            with self.assertRaises(requests.HTTPError):
                client.get_agents()

    def test_telegram_topic_routing_and_split(self):
        n = TelegramNotifier("tok", "-1001", topics={"agents": 42, "default": None})
        self.assertEqual(n.resolve_thread_id("agents"), 42)
        self.assertIsNone(n.resolve_thread_id("digest"))

        self.assertEqual(esc("a<b>c&d"), "a&lt;b&gt;c&amp;d")
        long_text = "\n".join(f"line-{i:04d} " + "x" * 60 for i in range(100))
        chunks = split_message(long_text, max_len=1000)
        self.assertGreater(len(chunks), 3)
        for ch in chunks:
            self.assertLessEqual(len(ch), 1000)

    def test_whitelist_include_agents_with_wildcards_and_ephemeral_churn(self):
        """Динамические агенты со сменой ID/IP не флудят при включённом include_agents."""
        db = StateDB(self.db_path)
        cfg = make_config(
            self.db_path,
            confirm_failures=1,
            include_agents=["AD01", "srv-*"],
            ignore_agents=[],
        )
        notifier = FakeNotifier()
        now = datetime.now(timezone.utc)

        # Прогон 1 (seed): 2 нормальных + 2 динамических
        agents_run1 = [
            {"id": "001", "name": "AD01", "ip": "10.0.0.1", "status": "active", "group": ["default"]},
            {"id": "002", "name": "srv-db-01", "ip": "10.0.0.2", "status": "active", "group": ["default"]},
            {"id": "101", "name": "laptop-1", "ip": "10.1.0.5", "status": "active", "group": ["default"]},
            {"id": "102", "name": "vdi-temp-9", "ip": "10.1.0.6", "status": "disconnected", "group": ["default"]},
        ]
        Monitor(
            cfg,
            db,
            notifier,
            FakeManager(agents_run1),
            FakeIndexer({"001": now, "002": now, "101": now}),
        ).run_once()
        self.assertEqual(notifier.sent, [])
        self.assertEqual(db.known_agent_ids(cfg.client_name), {"001", "002"})

        # Прогон 2: laptop-1 сменил ID (101 удалён, появился 155), vdi-temp-9 упал, появился новый 156 disconnected
        # Никаких алертов быть не должно!
        agents_run2 = [
            {"id": "001", "name": "AD01", "ip": "10.0.0.1", "status": "active", "group": ["default"]},
            {"id": "002", "name": "srv-db-01", "ip": "10.0.0.2", "status": "active", "group": ["default"]},
            {"id": "155", "name": "laptop-1", "ip": "10.1.0.99", "status": "disconnected", "group": ["default"]},
            {"id": "156", "name": "random-pc", "ip": "10.1.0.100", "status": "disconnected", "group": ["default"]},
        ]
        Monitor(
            cfg,
            db,
            notifier,
            FakeManager(agents_run2),
            FakeIndexer({"001": now, "002": now}),
        ).run_once()
        self.assertEqual(notifier.sent, [])

        # Прогон 3: упал нормальный srv-db-01 -> алерт приходит ТОЛЬКО по нему
        agents_run3 = [
            {"id": "001", "name": "AD01", "ip": "10.0.0.1", "status": "active", "group": ["default"]},
            {"id": "002", "name": "srv-db-01", "ip": "10.0.0.2", "status": "disconnected", "group": ["default"]},
            {"id": "155", "name": "laptop-1", "ip": "10.1.0.99", "status": "disconnected", "group": ["default"]},
        ]
        Monitor(
            cfg,
            db,
            notifier,
            FakeManager(agents_run3),
            FakeIndexer({"001": now}),
        ).run_once()
        self.assertEqual(len(notifier.sent), 1)
        self.assertIn("srv-db-01", notifier.sent[0][1])
        self.assertNotIn("laptop-1", notifier.sent[0][1])

    def test_whitelist_include_groups_and_ignore_precedence_and_mass_disconnect(self):
        """include_groups + include_agents (ИЛИ), ignore_* имеет приоритет выше, mass_disconnect только по целевым."""
        db = StateDB(self.db_path)
        cfg = make_config(
            self.db_path,
            confirm_failures=1,
            mass_disconnect_percent=50,
            include_groups=["servers"],
            include_agents=["standalone-01"],
            ignore_agents=["srv-test-*"],
            ignore_groups=["quarantine"],
            digest=DigestConfig(enabled=True, hour=0),
        )
        notifier = FakeNotifier()
        now = datetime.now(timezone.utc)

        agents_ok = [
            {"id": "001", "name": "srv-1", "ip": "10.0.0.1", "status": "active", "group": ["default", "servers"]},
            {"id": "002", "name": "srv-2", "ip": "10.0.0.2", "status": "active", "group": ["servers"]},
            {"id": "003", "name": "srv-3", "ip": "10.0.0.3", "status": "active", "group": ["servers"]},
            {"id": "004", "name": "standalone-01", "ip": "10.0.0.4", "status": "active", "group": ["default"]},
            # Должны быть исключены:
            {"id": "005", "name": "srv-test-01", "ip": "10.0.0.5", "status": "active", "group": ["servers"]},
            {"id": "006", "name": "srv-q", "ip": "10.0.0.6", "status": "active", "group": ["servers", "quarantine"]},
            {"id": "007", "name": "dynamic-pc-1", "ip": "10.0.0.7", "status": "active", "group": ["default"]},
            {"id": "008", "name": "dynamic-pc-2", "ip": "10.0.0.8", "status": "disconnected", "group": ["default"]},
        ]
        idx_ok = FakeIndexer({a["id"]: now for a in agents_ok})
        Monitor(cfg, db, notifier, FakeManager(agents_ok), idx_ok).run_once()

        # В БД только 4 целевых агента, а дайджест показывает 4/4 active (вне фильтра: 4)
        self.assertEqual(db.known_agent_ids(cfg.client_name), {"001", "002", "003", "004"})
        self.assertEqual(len(notifier.sent), 1)
        self.assertEqual(notifier.sent[0][0], "digest")
        self.assertIn("4/4 active (вне фильтра: 4)", notifier.sent[0][1])

        # Падают 3 из 4 целевых + падают все нецелевые -> массовое падение (3 из 4), без нецелевых
        notifier.sent.clear()
        agents_down = [
            {"id": "001", "name": "srv-1", "ip": "10.0.0.1", "status": "disconnected", "group": ["default", "servers"]},
            {"id": "002", "name": "srv-2", "ip": "10.0.0.2", "status": "disconnected", "group": ["servers"]},
            {"id": "003", "name": "srv-3", "ip": "10.0.0.3", "status": "disconnected", "group": ["servers"]},
            {"id": "004", "name": "standalone-01", "ip": "10.0.0.4", "status": "active", "group": ["default"]},
            {"id": "005", "name": "srv-test-01", "ip": "10.0.0.5", "status": "disconnected", "group": ["servers"]},
            {"id": "006", "name": "srv-q", "ip": "10.0.0.6", "status": "disconnected", "group": ["servers", "quarantine"]},
            {"id": "007", "name": "dynamic-pc-1", "ip": "10.0.0.7", "status": "disconnected", "group": ["default"]},
        ]
        Monitor(cfg, db, notifier, FakeManager(agents_down), FakeIndexer({"004": now})).run_once()
        self.assertEqual(len(notifier.sent), 1)
        self.assertIn("Массовое отключение агентов (3 из 4)", notifier.sent[0][1])
        self.assertNotIn("srv-test-01", notifier.sent[0][1])
        self.assertNotIn("srv-q", notifier.sent[0][1])
        self.assertNotIn("dynamic-pc-1", notifier.sent[0][1])

    def test_enabling_whitelist_on_existing_db_no_false_removed_alerts(self):
        """Включение whitelist на уже работающем сервере не шлёт ложных алертов об удалении."""
        db = StateDB(self.db_path)
        now = datetime.now(timezone.utc)

        # Сначала работали БЕЗ whitelist: в БД попали и нормальный сервер, и динамические хосты
        cfg_all = make_config(self.db_path, confirm_failures=1, ignore_agents=[])
        agents_initial = [
            {"id": "001", "name": "srv-prod-1", "ip": "10.0.0.1", "status": "active", "group": ["servers"]},
            {"id": "002", "name": "srv-prod-2", "ip": "10.0.0.2", "status": "active", "group": ["servers"]},
            {"id": "050", "name": "laptop-a", "ip": "10.0.1.50", "status": "active", "group": ["default"]},
            {"id": "051", "name": "laptop-b", "ip": "10.0.1.51", "status": "disconnected", "group": ["default"]},
        ]
        Monitor(
            cfg_all,
            db,
            FakeNotifier(),
            FakeManager(agents_initial),
            FakeIndexer({"001": now, "002": now, "050": now}),
        ).run_once()
        self.assertEqual(db.known_agent_ids(cfg_all.client_name), {"001", "002", "050", "051"})

        # Теперь включили include_groups: ["servers"], при этом laptop-b ещё и исчез из Wazuh,
        # а srv-prod-2 действительно удалили из Wazuh
        cfg_wl = make_config(
            self.db_path,
            confirm_failures=1,
            include_groups=["servers"],
            ignore_agents=[],
        )
        notifier = FakeNotifier()
        agents_after = [
            {"id": "001", "name": "srv-prod-1", "ip": "10.0.0.1", "status": "active", "group": ["servers"]},
            {"id": "050", "name": "laptop-a", "ip": "10.0.1.50", "status": "disconnected", "group": ["default"]},
        ]
        Monitor(
            cfg_wl,
            db,
            notifier,
            FakeManager(agents_after),
            FakeIndexer({"001": now}),
        ).run_once()

        # Алерт об удалении должен прийти ТОЛЬКО по srv-prod-2, а laptop-a и laptop-b тихо вычищены из БД
        self.assertEqual(len(notifier.sent), 1)
        self.assertIn("Агенты удалены из Wazuh (1)", notifier.sent[0][1])
        self.assertIn("srv-prod-2", notifier.sent[0][1])
        self.assertNotIn("laptop-a", notifier.sent[0][1])
        self.assertNotIn("laptop-b", notifier.sent[0][1])
        self.assertEqual(db.known_agent_ids(cfg_wl.client_name), {"001"})

    def test_load_config_parses_whitelist_and_groups(self):
        cfg_file = os.path.join(self.tmpdir.name, "wl.yaml")
        with open(cfg_file, "w", encoding="utf-8") as f:
            f.write(
                """
client_name: "WhitelistClient"
include_agents:
  - "AD01"
  - "srv-*"
include_groups:
  - "Servers"
ignore_groups:
  - "Workstations"
manager:
  url: "https://localhost:55000"
  user: "wazuh-wui"
  password: "secret"
indexer:
  url: "https://localhost:9200"
  user: "admin"
  password: "secret"
"""
            )
        env = {"TELEGRAM_BOT_TOKEN": "123:XYZ", "TELEGRAM_CHAT_ID": "-100999"}
        with patch.dict(os.environ, env, clear=False):
            cfg = load_config(cfg_file)
        self.assertEqual(cfg.include_agents, ["ad01", "srv-*"])
        self.assertEqual(cfg.include_groups, ["servers"])
        self.assertEqual(cfg.ignore_groups, ["workstations"])


if __name__ == "__main__":
    unittest.main()
