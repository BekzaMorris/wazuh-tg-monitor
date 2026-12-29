"""
Основной движок мониторинга v2:
  - Агенты Wazuh (подключение, тишина с учётом last_event=None, антифлаппинг, батчинг, массовое падение, удаление)
  - Безагентные syslog-источники (FortiGate, Cisco, WAF, KES и т.д.)
  - Self-Health SIEM-сервера (диски, сервисы systemd, кластер OpenSearch, ошибки API с дедупликацией)
  - Ежедневный дайджест состояния (dead-man's switch)
  - Маршрутизация по топикам Telegram (agents / syslog / health / digest)
"""
from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Dict, List, Optional, Tuple

from .config import AppConfig, SyslogSourceConfig
from .db import StateDB
from .health import (
    HealthCheckResult,
    check_disks,
    check_services,
    evaluate_opensearch_health,
)
from .telegram_notifier import TelegramNotifier, esc
from .wazuh_client import WazuhIndexerClient, WazuhManagerClient

logger = logging.getLogger(__name__)


def normalize_agent_groups(raw_groups: Any) -> List[str]:
    """Приводит поле group агента Wazuh (list/str/None) к списку имён групп в нижнем регистре."""
    if not raw_groups:
        return []
    if isinstance(raw_groups, str):
        return [g.strip().lower() for g in raw_groups.split(",") if g.strip()]
    if isinstance(raw_groups, (list, tuple, set)):
        return [str(g).strip().lower() for g in raw_groups if str(g).strip()]
    s = str(raw_groups).strip().lower()
    return [s] if s else []


def _matches_any(value: str, patterns: List[str]) -> bool:
    val = value.lower()
    return any(fnmatchcase(val, pat.lower()) for pat in patterns)


def parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    s = str(value).strip()
    if not s or s in ("?", "n/a", "9999-12-31T23:59:59+00:00"):
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


class Monitor:
    """Мониторинг одного Wazuh-сервера."""

    def __init__(
        self,
        app_config: AppConfig,
        db: StateDB,
        notifier: TelegramNotifier,
        manager_client: Optional[WazuhManagerClient] = None,
        indexer_client: Optional[WazuhIndexerClient] = None,
        dry_run: bool = False,
        force_digest: bool = False,
    ):
        self.cfg = app_config
        self.db = db
        self.notifier = notifier
        self.client_name = app_config.client_name
        self.manager = manager_client or WazuhManagerClient(app_config.manager)
        self.indexer = indexer_client or WazuhIndexerClient(app_config.indexer)
        self.dry_run = dry_run
        self.force_digest = force_digest

    # ---------- Форматирование времени ----------

    def fmt_dt(self, dt: Optional[datetime]) -> str:
        if dt is None:
            return "нет данных"
        local = dt.astimezone(self.cfg.tz)
        tz_abbr = local.strftime("%z")
        tz_short = f"{tz_abbr[:3]}:{tz_abbr[3:]}" if len(tz_abbr) == 5 else tz_abbr
        return f"{local.strftime('%Y-%m-%d %H:%M')} (UTC{tz_short})"

    def fmt_raw_ts(self, raw: Optional[str]) -> str:
        dt = parse_iso_dt(raw)
        if dt is not None:
            return self.fmt_dt(dt)
        return esc(raw) if raw else "неизвестно"

    @staticmethod
    def fmt_duration_minutes(minutes: float) -> str:
        mins = int(round(minutes))
        if mins < 60:
            return f"{mins} мин"
        hours = mins // 60
        rem = mins % 60
        return f"{hours} ч" if rem == 0 else f"{hours} ч {rem} мин"

    # ---------- Приоритеты и фильтрация агентов (whitelist / blacklist / группы) ----------

    def _has_whitelist(self) -> bool:
        return bool(self.cfg.include_agents or self.cfg.include_groups)

    def _is_ignored(
        self,
        agent_id: str,
        agent_name: str,
        agent_groups: Optional[List[str]] = None,
    ) -> bool:
        groups = agent_groups or []

        # 1. Исключения (ignore_agents / ignore_groups) всегда имеют наивысший приоритет
        if self.cfg.ignore_agents and (
            _matches_any(agent_id, self.cfg.ignore_agents)
            or _matches_any(agent_name, self.cfg.ignore_agents)
        ):
            return True
        if self.cfg.ignore_groups and any(
            _matches_any(g, self.cfg.ignore_groups) for g in groups
        ):
            return True

        # 2. Если задан белый список (include_agents и/или include_groups),
        #    пропускаем агента, если он не попал ни в один из них (логика ИЛИ между include_*).
        if self._has_whitelist():
            in_agents = bool(self.cfg.include_agents) and (
                _matches_any(agent_id, self.cfg.include_agents)
                or _matches_any(agent_name, self.cfg.include_agents)
            )
            in_groups = bool(self.cfg.include_groups) and any(
                _matches_any(g, self.cfg.include_groups) for g in groups
            )
            if not (in_agents or in_groups):
                return True

        return False

    def _is_critical_agent(self, agent_id: str, agent_name: str) -> bool:
        return _matches_any(agent_id, self.cfg.critical_agents) or _matches_any(
            agent_name, self.cfg.critical_agents
        )

    def _agent_thresholds(self, agent_id: str, agent_name: str) -> Tuple[float, int, bool]:
        """Возвращает (silence_seconds, confirm_failures, is_critical)."""
        is_crit = self._is_critical_agent(agent_id, agent_name)
        aid_l = agent_id.lower()
        name_l = agent_name.lower()
        override = (
            self.cfg.agent_overrides.get(aid_l)
            or self.cfg.agent_overrides.get(name_l)
        )
        if override is None and self.cfg.agent_overrides:
            for pat, ov in self.cfg.agent_overrides.items():
                pat_l = pat.lower()
                if fnmatchcase(aid_l, pat_l) or fnmatchcase(name_l, pat_l):
                    override = ov
                    break

        if override and override.silence_minutes is not None:
            silence_sec = float(override.silence_minutes) * 60.0
        elif is_crit:
            silence_sec = float(self.cfg.critical_log_silence_minutes) * 60.0
        else:
            silence_sec = float(self.cfg.log_silence_hours) * 3600.0

        if override and override.confirm_failures is not None:
            confirm = max(1, override.confirm_failures)
        elif is_crit:
            confirm = 1
        else:
            confirm = self.cfg.confirm_failures

        return silence_sec, confirm, is_crit

    # ---------- Точка входа одного прогона ----------

    def run_once(self) -> None:
        now = datetime.now(timezone.utc)
        health_results: List[HealthCheckResult] = []
        agent_summary: Optional[Dict[str, Any]] = None
        syslog_summary: Optional[Dict[str, Any]] = None

        # 1. Локальные проверки диска и сервисов — выполняем ДО обращений к БД/API,
        # чтобы при заполненном диске сразу сообщить реальную причину.
        if self.cfg.self_health.enabled:
            health_results.extend(check_disks(self.cfg.self_health))
            health_results.extend(check_services(self.cfg.self_health))

        try:
            for res in health_results:
                self._process_health_result(res, now)

            # 2. Проверяем Manager API и Indexer API независимо, чтобы сбой одного не ослеплял второй
            agents, mgr_ok = self._fetch_agents_safe(now)
            indexer_ok = True
            last_events: Dict[str, datetime] = {}

            if mgr_ok and agents is not None:
                active_ids = [
                    str(a["id"])
                    for a in agents
                    if a.get("status") == "active"
                    and not self._is_ignored(
                        str(a["id"]),
                        str(a.get("name", a["id"])),
                        normalize_agent_groups(a.get("group")),
                    )
                ]
                last_events, indexer_ok = self._fetch_agent_events_safe(active_ids, now)
                agent_summary = self._process_agents(agents, last_events, indexer_ok, now)

            # 3. Безагентные syslog-источники
            if self.cfg.syslog_sources:
                syslog_summary = self._process_syslog_sources(now)

            # 4. Здоровье кластера OpenSearch
            if self.cfg.self_health.enabled and self.cfg.self_health.check_opensearch_cluster:
                os_res = self._check_opensearch_cluster()
                health_results.append(os_res)
                self._process_health_result(os_res, now)

            # 5. Ежедневный дайджест
            if self.cfg.digest.enabled:
                self._maybe_send_digest(now, agent_summary, syslog_summary, health_results)

        except sqlite3.OperationalError as exc:
            logger.exception("Ошибка SQLite (%s)", exc)
            disk_hint = ""
            if health_results:
                disk_parts = [r.short_summary for r in health_results if r.check_key.startswith("disk:")]
                if disk_parts:
                    disk_hint = f"\nДиски: {esc(', '.join(disk_parts))}"
            self.notifier.send(
                f"🚨 <b>Критическая ошибка БД мониторинга (SQLite)</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Причина: <code>{esc(type(exc).__name__)}: {esc(str(exc)[:200])}</code>"
                f"{disk_hint}\n"
                f"Проверьте свободное место и права на <code>{esc(self.cfg.db_path)}</code>.",
                topic="health",
            )
        except Exception as exc:
            logger.exception("Непредвиденная ошибка мониторинга")
            self._report_dedup_error(
                check_key="monitor:unexpected",
                title="Непредвиденная ошибка мониторинга",
                detail=f"{type(exc).__name__}: {str(exc)[:250]}",
                now=now,
            )

    # ---------- Безопасный опрос API с дедупликацией ошибок ----------

    def _fetch_agents_safe(self, now: datetime) -> Tuple[Optional[List[Dict[str, Any]]], bool]:
        try:
            agents = self.manager.get_agents()
            self._process_health_result(
                HealthCheckResult(
                    check_key="api:manager",
                    title="Wazuh Manager API",
                    severity="ok",
                    detail="доступен",
                    short_summary="Manager API: OK",
                ),
                now,
            )
            return agents, True
        except Exception as exc:
            logger.error("Ошибка Wazuh Manager API: %s: %s", type(exc).__name__, exc)
            self._process_health_result(
                HealthCheckResult(
                    check_key="api:manager",
                    title="Wazuh Manager API",
                    severity="crit",
                    detail=f"{type(exc).__name__}: {str(exc)[:220]}",
                    short_summary="Manager API: ERROR",
                ),
                now,
            )
            return None, False

    def _fetch_agent_events_safe(
        self, active_ids: List[str], now: datetime
    ) -> Tuple[Dict[str, datetime], bool]:
        if not active_ids:
            return {}, True
        try:
            events = self.indexer.get_last_event_times(active_ids)
            self._process_health_result(
                HealthCheckResult(
                    check_key="api:indexer",
                    title="Wazuh Indexer (OpenSearch) API",
                    severity="ok",
                    detail="доступен",
                    short_summary="Indexer API: OK",
                ),
                now,
            )
            return events, True
        except Exception as exc:
            logger.error("Ошибка Wazuh Indexer API: %s: %s", type(exc).__name__, exc)
            self._process_health_result(
                HealthCheckResult(
                    check_key="api:indexer",
                    title="Wazuh Indexer (OpenSearch) API",
                    severity="crit",
                    detail=f"{type(exc).__name__}: {str(exc)[:220]}",
                    short_summary="Indexer API: ERROR",
                ),
                now,
            )
            return {}, False

    def _check_opensearch_cluster(self) -> HealthCheckResult:
        try:
            data = self.indexer.get_cluster_health()
            return evaluate_opensearch_health(self.cfg.self_health, data)
        except Exception as exc:
            return evaluate_opensearch_health(
                self.cfg.self_health, None, error=f"{type(exc).__name__}: {str(exc)[:150]}"
            )

    def _report_dedup_error(self, check_key: str, title: str, detail: str, now: datetime) -> None:
        try:
            self._process_health_result(
                HealthCheckResult(
                    check_key=check_key,
                    title=title,
                    severity="crit",
                    detail=detail,
                    short_summary=f"{title}: ERROR",
                ),
                now,
            )
        except Exception:
            # Если даже БД недоступна — шлём напрямую
            self.notifier.send(
                f"⚠️ <b>{esc(title)}</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Причина: <code>{esc(detail)}</code>",
                topic="health",
            )

    def _process_health_result(self, res: HealthCheckResult, now: datetime) -> None:
        prev = self.db.get_health_state(self.client_name, res.check_key)
        prev_sev = prev["severity"] if prev else "ok"
        prev_alert_dt = parse_iso_dt(prev["last_alert_ts"]) if prev else None
        repeat_sec = self.cfg.error_repeat_hours * 3600.0

        should_alert = False
        is_recovery = False

        if res.severity == "ok":
            if prev is not None and prev_sev in ("warn", "crit"):
                is_recovery = True
        else:
            if prev_sev == "ok":
                should_alert = True
            elif prev_sev == "warn" and res.severity == "crit":
                should_alert = True  # эскалация warn -> crit
            elif prev_alert_dt is None or (now - prev_alert_dt).total_seconds() >= repeat_sec:
                should_alert = True

        last_alert_ts = prev["last_alert_ts"] if prev else None

        if is_recovery:
            msg = (
                f"🟢 <b>{esc(res.title)} — восстановлено</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Состояние: {esc(res.detail)}\n"
                f"Время: {self.fmt_dt(now)}"
            )
            if self.notifier.send(msg, topic="health"):
                last_alert_ts = None
                if not self.dry_run:
                    self.db.upsert_health_state(
                        self.client_name, res.check_key, "ok", res.detail, None
                    )
            return

        if should_alert:
            icon = "🚨" if res.severity == "crit" else "⚠️"
            level_label = "CRITICAL" if res.severity == "crit" else "WARNING"
            msg = (
                f"{icon} <b>SIEM Health [{level_label}]: {esc(res.title)}</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Детали: <code>{esc(res.detail)}</code>\n"
                f"Время: {self.fmt_dt(now)}"
            )
            if self.notifier.send(msg, topic="health"):
                last_alert_ts = now.isoformat()
                if not self.dry_run:
                    self.db.upsert_health_state(
                        self.client_name, res.check_key, res.severity, res.detail, last_alert_ts
                    )
            return

        # Без отправки алерта просто обновляем текущее состояние (если оно не должно оставаться неотправленным)
        if not self.dry_run:
            # Если алерт не требовался (например ok->ok или warn в окне дедупликации), фиксируем
            self.db.upsert_health_state(
                self.client_name, res.check_key, res.severity, res.detail, last_alert_ts
            )

    # ---------- Обработка агентов ----------

    def _process_agents(
        self,
        agents: List[Dict[str, Any]],
        last_events: Dict[str, datetime],
        indexer_ok: bool,
        now: datetime,
    ) -> Dict[str, Any]:
        prev_map = self.db.get_all_agents(self.client_name)
        initialized = self.db.get_meta(self.client_name, "initialized") == "1"
        is_first_run = (not initialized) and (len(prev_map) == 0)

        newly_down: List[Dict[str, Any]] = []
        newly_recovered: List[Dict[str, Any]] = []
        newly_silent: List[Dict[str, Any]] = []
        logs_resumed: List[Dict[str, Any]] = []
        removed_agents: List[Dict[str, Any]] = []

        # Подготовка обновлений БД (будут зафиксированы после статуса доставки Telegram)
        pending_updates: Dict[str, Dict[str, Any]] = {}
        current_ids = set()
        excluded_api_ids = set()

        active_count = 0
        disconnected_list: List[str] = []
        silent_list: List[str] = []
        ignored_count = 0

        for agent in agents:
            agent_id = str(agent["id"])
            agent_name = str(agent.get("name", agent_id))
            agent_ip = str(agent.get("ip", "?"))
            agent_groups = normalize_agent_groups(agent.get("group"))
            groups_csv = ",".join(agent_groups)
            conn_status = str(agent.get("status", "unknown"))
            last_keep_alive = agent.get("lastKeepAlive")
            date_add_dt = parse_iso_dt(agent.get("dateAdd"))

            if self._is_ignored(agent_id, agent_name, agent_groups):
                ignored_count += 1
                excluded_api_ids.add(agent_id)
                continue

            current_ids.add(agent_id)
            prev = prev_map.get(agent_id)
            silence_sec, confirm_req, is_crit = self._agent_thresholds(agent_id, agent_name)
            last_event = last_events.get(agent_id) if indexer_ok else None

            # Определяем log_state (исправлен баг v1: last_event=None у старого активного агента -> silent!)
            if conn_status == "active":
                active_count += 1
                if not indexer_ok:
                    # Если Indexer временно недоступен — сохраняем прошлое состояние тишины
                    log_state = prev["log_state"] if prev else "ok"
                    effective_last_event_ts = prev["last_event_ts"] if prev else None
                else:
                    if last_event is not None:
                        is_silent_now = (now - last_event).total_seconds() > silence_sec
                        effective_last_event_ts = last_event.isoformat()
                    else:
                        # Нет событий за lookback_days: проверяем, не новый ли это агент (grace period)
                        prev_last_dt = parse_iso_dt(prev["last_event_ts"]) if prev else None
                        first_seen_dt = parse_iso_dt(prev["first_seen_at"]) if prev else None
                        ref_dt = prev_last_dt or date_add_dt or first_seen_dt or now
                        is_silent_now = (now - ref_dt).total_seconds() > silence_sec
                        effective_last_event_ts = prev["last_event_ts"] if prev else None
                    log_state = "silent" if is_silent_now else "ok"
            else:
                disconnected_list.append(f"{agent_name} ({agent_id})")
                log_state = "ok"
                effective_last_event_ts = prev["last_event_ts"] if prev else None

            if log_state == "silent":
                silent_list.append(f"{agent_name} ({agent_id})")

            # Первый запуск — тихо фиксируем базовую линию без шторма алертов
            if is_first_run:
                pending_updates[agent_id] = {
                    "agent_name": agent_name,
                    "agent_ip": agent_ip,
                    "conn_status": conn_status,
                    "log_state": log_state,
                    "last_event_ts": effective_last_event_ts,
                    "fail_streak": 0 if conn_status == "active" else confirm_req,
                    "silent_streak": 0 if log_state == "ok" else confirm_req,
                    "alerted_down": conn_status != "active",
                    "alerted_silent": log_state == "silent",
                    "first_seen_at": (date_add_dt or now).isoformat(),
                    "agent_groups": groups_csv,
                }
                continue

            # Новый агент на уже работающем сервере
            if prev is None:
                pending_updates[agent_id] = {
                    "agent_name": agent_name,
                    "agent_ip": agent_ip,
                    "conn_status": conn_status,
                    "log_state": log_state,
                    "last_event_ts": effective_last_event_ts,
                    "fail_streak": 0,
                    "silent_streak": 0,
                    "alerted_down": False,
                    "alerted_silent": False,
                    "first_seen_at": (date_add_dt or now).isoformat(),
                    "agent_groups": groups_csv,
                }
                continue

            prev_alerted_down = bool(prev["alerted_down"])
            prev_alerted_silent = bool(prev["alerted_silent"])
            fail_streak = int(prev["fail_streak"])
            silent_streak = int(prev["silent_streak"])

            # --- Логика подключения ---
            if conn_status != "active":
                # Никогда не подключавшийся агент не должен слать "отключился"
                ever_active = (
                    prev["conn_status"] == "active" or fail_streak > 0 or prev_alerted_down
                )
                if ever_active:
                    fail_streak += 1
                    if fail_streak >= confirm_req and not prev_alerted_down:
                        newly_down.append(
                            {
                                "id": agent_id,
                                "name": agent_name,
                                "ip": agent_ip,
                                "status": conn_status,
                                "last_keep_alive": last_keep_alive,
                                "critical": is_crit,
                            }
                        )
                silent_streak = 0
                pending_updates[agent_id] = {
                    "agent_name": agent_name,
                    "agent_ip": agent_ip,
                    "conn_status": conn_status,
                    "log_state": "ok",
                    "last_event_ts": effective_last_event_ts,
                    "fail_streak": fail_streak,
                    "silent_streak": 0,
                    "alerted_down": prev_alerted_down,
                    "alerted_silent": False,
                    "first_seen_at": prev["first_seen_at"],
                    "agent_groups": groups_csv,
                }
                continue

            # Агент сейчас active
            fail_streak = 0
            if prev_alerted_down:
                newly_recovered.append(
                    {
                        "id": agent_id,
                        "name": agent_name,
                        "ip": agent_ip,
                        "critical": is_crit,
                    }
                )

            # --- Логика тишины логов ---
            if indexer_ok:
                if log_state == "silent":
                    silent_streak += 1
                    if silent_streak >= confirm_req and not prev_alerted_silent:
                        newly_silent.append(
                            {
                                "id": agent_id,
                                "name": agent_name,
                                "ip": agent_ip,
                                "critical": is_crit,
                                "threshold_min": silence_sec / 60.0,
                                "last_event": last_event or parse_iso_dt(prev["last_event_ts"]),
                            }
                        )
                else:
                    silent_streak = 0
                    if prev_alerted_silent:
                        logs_resumed.append(
                            {
                                "id": agent_id,
                                "name": agent_name,
                                "ip": agent_ip,
                                "critical": is_crit,
                                "last_event": last_event,
                            }
                        )

            pending_updates[agent_id] = {
                "agent_name": agent_name,
                "agent_ip": agent_ip,
                "conn_status": conn_status,
                "log_state": log_state,
                "last_event_ts": effective_last_event_ts,
                "fail_streak": fail_streak,
                "silent_streak": silent_streak,
                "alerted_down": prev_alerted_down,
                "alerted_silent": prev_alerted_silent,
                "first_seen_at": prev["first_seen_at"],
                "agent_groups": groups_csv,
            }

        # --- Детект удалённых агентов и очистка исключённых из state.db ---
        stale_excluded_ids: List[str] = []
        for old_id, old_row in prev_map.items():
            if old_id in current_ids:
                continue
            old_groups = normalize_agent_groups(old_row.get("agent_groups"))
            if old_id in excluded_api_ids or self._is_ignored(
                old_id, old_row["agent_name"], old_groups
            ):
                stale_excluded_ids.append(old_id)
            elif not is_first_run and self.cfg.detect_removed_agents:
                removed_agents.append(
                    {
                        "id": old_id,
                        "name": old_row["agent_name"],
                        "ip": old_row.get("agent_ip", "?"),
                        "prev_status": old_row["conn_status"],
                    }
                )

        if is_first_run:
            logger.info(
                "Первичная инициализация БД для '%s': сохранено %d агентов (проигнорировано %d)",
                self.client_name,
                len(pending_updates),
                ignored_count,
            )
            if not self.dry_run:
                for aid, st in pending_updates.items():
                    self.db.upsert_state(client_name=self.client_name, agent_id=aid, **st)
                self.db.set_meta(self.client_name, "initialized", "1")
        else:
            # --- Отправка сгруппированных уведомлений + фиксация флагов только при успешной доставке ---
            prev_active_count = sum(
                1
                for aid, r in prev_map.items()
                if r["conn_status"] == "active"
                and (
                    aid in current_ids
                    or (
                        aid not in excluded_api_ids
                        and not self._is_ignored(
                            aid,
                            r["agent_name"],
                            normalize_agent_groups(r.get("agent_groups")),
                        )
                    )
                )
            )

            if newly_down:
                sent = self._send_down_alerts(newly_down, prev_active_count, now)
                if sent:
                    for item in newly_down:
                        pending_updates[item["id"]]["alerted_down"] = True

            if newly_recovered:
                sent = self._send_recovered_alerts(newly_recovered, now)
                if sent:
                    for item in newly_recovered:
                        pending_updates[item["id"]]["alerted_down"] = False

            if newly_silent:
                sent = self._send_silent_alerts(newly_silent, now)
                if sent:
                    for item in newly_silent:
                        pending_updates[item["id"]]["alerted_silent"] = True

            if logs_resumed:
                sent = self._send_logs_resumed_alerts(logs_resumed, now)
                if sent:
                    for item in logs_resumed:
                        pending_updates[item["id"]]["alerted_silent"] = False

            if removed_agents:
                sent = self._send_removed_alerts(removed_agents, now)
                if sent and not self.dry_run:
                    for item in removed_agents:
                        self.db.delete_agent(self.client_name, item["id"])

            if not self.dry_run:
                for old_id in stale_excluded_ids:
                    self.db.delete_agent(self.client_name, old_id)
                for aid, st in pending_updates.items():
                    self.db.upsert_state(client_name=self.client_name, agent_id=aid, **st)
                if not initialized:
                    self.db.set_meta(self.client_name, "initialized", "1")

        return {
            "total": len(current_ids),
            "active": active_count,
            "disconnected": disconnected_list,
            "silent": silent_list,
            "ignored": ignored_count,
        }

    # ---------- Форматирование батч-алертов агентов ----------

    def _send_down_alerts(
        self, items: List[Dict[str, Any]], prev_active_count: int, now: datetime
    ) -> bool:
        # Сортируем: критичные сначала
        items_sorted = sorted(items, key=lambda x: (not x["critical"], x["id"]))
        is_mass = (
            len(items_sorted) >= 3
            and prev_active_count > 0
            and (len(items_sorted) / prev_active_count * 100.0) >= self.cfg.mass_disconnect_percent
        )

        if len(items_sorted) == 1:
            a = items_sorted[0]
            badge = " [CRITICAL]" if a["critical"] else ""
            icon = "🚨" if a["critical"] else "🔴"
            msg = (
                f"{icon} <b>Агент отключился{badge}</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Агент: <code>{esc(a['name'])}</code> (ID: {esc(a['id'])})\n"
                f"IP: <code>{esc(a['ip'])}</code>\n"
                f"Статус: {esc(a['status'])}\n"
                f"Последний коннект: {self.fmt_raw_ts(a['last_keep_alive'])}"
            )
            return self.notifier.send(msg, topic="agents")

        header = (
            f"🚨 <b>Массовое отключение агентов ({len(items_sorted)} из {prev_active_count})</b>\n"
            f"Клиент: <b>{esc(self.client_name)}</b>\n"
            f"<i>Возможен сбой сети, VPN или перезапуск wazuh-manager</i>\n"
            if is_mass
            else f"🔴 <b>Отключились агенты ({len(items_sorted)})</b>\n"
            f"Клиент: <b>{esc(self.client_name)}</b>\n"
        )
        lines = [header]
        for a in items_sorted:
            crit_tag = " 🚨" if a["critical"] else ""
            lines.append(
                f"• <code>{esc(a['name'])}</code> (ID: {esc(a['id'])}, {esc(a['ip'])}){crit_tag} — "
                f"коннект: {self.fmt_raw_ts(a['last_keep_alive'])}"
            )
        lines.append(f"\nВремя проверки: {self.fmt_dt(now)}")
        return self.notifier.send("\n".join(lines), topic="agents")

    def _send_recovered_alerts(self, items: List[Dict[str, Any]], now: datetime) -> bool:
        if len(items) == 1:
            a = items[0]
            msg = (
                f"🟢 <b>Агент восстановился</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Агент: <code>{esc(a['name'])}</code> (ID: {esc(a['id'])})\n"
                f"IP: <code>{esc(a['ip'])}</code>\n"
                f"Время: {self.fmt_dt(now)}"
            )
            return self.notifier.send(msg, topic="agents")

        lines = [
            f"🟢 <b>Агенты восстановились ({len(items)})</b>",
            f"Клиент: <b>{esc(self.client_name)}</b>",
        ]
        for a in items:
            lines.append(f"• <code>{esc(a['name'])}</code> (ID: {esc(a['id'])}, {esc(a['ip'])})")
        lines.append(f"\nВремя: {self.fmt_dt(now)}")
        return self.notifier.send("\n".join(lines), topic="agents")

    def _send_silent_alerts(self, items: List[Dict[str, Any]], now: datetime) -> bool:
        items_sorted = sorted(items, key=lambda x: (not x["critical"], x["id"]))
        if len(items_sorted) == 1:
            a = items_sorted[0]
            icon = "🚨" if a["critical"] else "🟡"
            badge = " [CRITICAL]" if a["critical"] else ""
            msg = (
                f"{icon} <b>Нет логов от агента более {self.fmt_duration_minutes(a['threshold_min'])}{badge}</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Агент: <code>{esc(a['name'])}</code> (ID: {esc(a['id'])})\n"
                f"IP: <code>{esc(a['ip'])}</code>\n"
                f"Последнее событие: {self.fmt_dt(a['last_event'])}"
            )
            return self.notifier.send(msg, topic="agents")

        lines = [
            f"🟡 <b>Нет логов от агентов ({len(items_sorted)})</b>",
            f"Клиент: <b>{esc(self.client_name)}</b>",
        ]
        for a in items_sorted:
            crit_tag = " 🚨" if a["critical"] else ""
            lines.append(
                f"• <code>{esc(a['name'])}</code> (ID: {esc(a['id'])}, {esc(a['ip'])}){crit_tag} — "
                f"порог {self.fmt_duration_minutes(a['threshold_min'])}, "
                f"посл.: {self.fmt_dt(a['last_event'])}"
            )
        lines.append(f"\nВремя проверки: {self.fmt_dt(now)}")
        return self.notifier.send("\n".join(lines), topic="agents")

    def _send_logs_resumed_alerts(self, items: List[Dict[str, Any]], now: datetime) -> bool:
        if len(items) == 1:
            a = items[0]
            msg = (
                f"🟢 <b>Логи агента возобновились</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Агент: <code>{esc(a['name'])}</code> (ID: {esc(a['id'])})\n"
                f"IP: <code>{esc(a['ip'])}</code>\n"
                f"Последнее событие: {self.fmt_dt(a['last_event'])}"
            )
            return self.notifier.send(msg, topic="agents")

        lines = [
            f"🟢 <b>Логи агентов возобновились ({len(items)})</b>",
            f"Клиент: <b>{esc(self.client_name)}</b>",
        ]
        for a in items:
            lines.append(
                f"• <code>{esc(a['name'])}</code> (ID: {esc(a['id'])}) — {self.fmt_dt(a['last_event'])}"
            )
        lines.append(f"\nВремя: {self.fmt_dt(now)}")
        return self.notifier.send("\n".join(lines), topic="agents")

    def _send_removed_alerts(self, items: List[Dict[str, Any]], now: datetime) -> bool:
        lines = [
            f"⚪ <b>Агенты удалены из Wazuh ({len(items)})</b>",
            f"Клиент: <b>{esc(self.client_name)}</b>",
        ]
        for a in items:
            lines.append(
                f"• <code>{esc(a['name'])}</code> (ID: {esc(a['id'])}, {esc(a['ip'])}, был: {esc(a['prev_status'])})"
            )
        lines.append(f"\nВремя: {self.fmt_dt(now)}")
        return self.notifier.send("\n".join(lines), topic="agents")

    # ---------- Обработка безагентных syslog-источников ----------

    def _process_syslog_sources(self, now: datetime) -> Dict[str, Any]:
        newly_silent: List[Dict[str, Any]] = []
        resumed: List[Dict[str, Any]] = []
        pending_updates: Dict[str, Dict[str, Any]] = {}

        ok_count = 0
        silent_names: List[str] = []

        for src in self.cfg.syslog_sources:
            try:
                last_event = self.indexer.get_syslog_last_event(src)
            except Exception as exc:
                logger.error("Ошибка проверки syslog-источника '%s': %s", src.name, exc)
                self._process_health_result(
                    HealthCheckResult(
                        check_key=f"syslog_err:{src.name}",
                        title=f"Ошибка запроса syslog ({src.name})",
                        severity="warn",
                        detail=f"{type(exc).__name__}: {str(exc)[:180]}",
                        short_summary=f"Syslog {src.name}: query error",
                    ),
                    now,
                )
                continue

            prev = self.db.get_syslog_state(self.client_name, src.name)
            threshold_sec = float(src.silence_minutes) * 60.0

            if last_event is not None:
                is_silent = (now - last_event).total_seconds() > threshold_sec
                effective_ts = last_event.isoformat()
            else:
                # Ни разу не было событий за lookback_days
                prev_last_dt = parse_iso_dt(prev["last_event_ts"]) if prev else None
                first_seen_dt = parse_iso_dt(prev["first_seen_at"]) if prev else None
                ref_dt = prev_last_dt or first_seen_dt or now
                # Если источник добавлен впервые и событий вообще нет — даём grace = threshold_sec,
                # либо если уже прошло больше порога — считаем молчащим
                is_silent = (now - ref_dt).total_seconds() > threshold_sec
                effective_ts = prev["last_event_ts"] if prev else None

            if is_silent:
                silent_names.append(src.name)
            else:
                ok_count += 1

            prev_alerted = bool(prev["alerted_silent"]) if prev else False
            fail_streak = int(prev["fail_streak"]) if prev else 0
            first_seen = prev["first_seen_at"] if prev else now.isoformat()

            if is_silent:
                fail_streak += 1
                if fail_streak >= max(1, src.confirm_failures) and not prev_alerted:
                    newly_silent.append(
                        {
                            "source": src,
                            "last_event": last_event or (parse_iso_dt(prev["last_event_ts"]) if prev else None),
                        }
                    )
            else:
                fail_streak = 0
                if prev_alerted:
                    resumed.append({"source": src, "last_event": last_event})

            pending_updates[src.name] = {
                "status": "silent" if is_silent else "ok",
                "fail_streak": fail_streak,
                "alerted_silent": prev_alerted,
                "last_event_ts": effective_ts,
                "first_seen_at": first_seen,
            }

        if newly_silent:
            sent = self._send_syslog_silent_alerts(newly_silent, now)
            if sent:
                for item in newly_silent:
                    pending_updates[item["source"].name]["alerted_silent"] = True

        if resumed:
            sent = self._send_syslog_resumed_alerts(resumed, now)
            if sent:
                for item in resumed:
                    pending_updates[item["source"].name]["alerted_silent"] = False

        if not self.dry_run:
            for name, st in pending_updates.items():
                self.db.upsert_syslog_state(client_name=self.client_name, source_name=name, **st)

        return {
            "total": len(self.cfg.syslog_sources),
            "ok": ok_count,
            "silent": silent_names,
        }

    def _send_syslog_silent_alerts(self, items: List[Dict[str, Any]], now: datetime) -> bool:
        items_sorted = sorted(items, key=lambda x: (not x["source"].critical, x["source"].name))
        if len(items_sorted) == 1:
            src: SyslogSourceConfig = items_sorted[0]["source"]
            icon = "🚨" if src.critical else "🟠"
            badge = " [CRITICAL]" if src.critical else ""
            msg = (
                f"{icon} <b>Пропали логи от безагентного источника{badge}</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Источник: <code>{esc(src.name)}</code>\n"
                f"Порог тишины: {self.fmt_duration_minutes(src.silence_minutes)}\n"
                f"Последнее событие: {self.fmt_dt(items_sorted[0]['last_event'])}"
            )
            return self.notifier.send(msg, topic="syslog")

        lines = [
            f"🚨 <b>Пропали логи от безагентных источников ({len(items_sorted)})</b>",
            f"Клиент: <b>{esc(self.client_name)}</b>",
        ]
        for item in items_sorted:
            src = item["source"]
            crit_tag = " 🚨" if src.critical else ""
            lines.append(
                f"• <code>{esc(src.name)}</code>{crit_tag} — порог "
                f"{self.fmt_duration_minutes(src.silence_minutes)}, "
                f"посл.: {self.fmt_dt(item['last_event'])}"
            )
        lines.append(f"\nВремя проверки: {self.fmt_dt(now)}")
        return self.notifier.send("\n".join(lines), topic="syslog")

    def _send_syslog_resumed_alerts(self, items: List[Dict[str, Any]], now: datetime) -> bool:
        if len(items) == 1:
            src: SyslogSourceConfig = items[0]["source"]
            msg = (
                f"🟢 <b>Логи безагентного источника возобновились</b>\n"
                f"Клиент: <b>{esc(self.client_name)}</b>\n"
                f"Источник: <code>{esc(src.name)}</code>\n"
                f"Последнее событие: {self.fmt_dt(items[0]['last_event'])}"
            )
            return self.notifier.send(msg, topic="syslog")

        lines = [
            f"🟢 <b>Возобновились логи безагентных источников ({len(items)})</b>",
            f"Клиент: <b>{esc(self.client_name)}</b>",
        ]
        for item in items:
            src = item["source"]
            lines.append(f"• <code>{esc(src.name)}</code> — {self.fmt_dt(item['last_event'])}")
        lines.append(f"\nВремя: {self.fmt_dt(now)}")
        return self.notifier.send("\n".join(lines), topic="syslog")

    # ---------- Ежедневный дайджест ----------

    def _maybe_send_digest(
        self,
        now: datetime,
        agent_summary: Optional[Dict[str, Any]],
        syslog_summary: Optional[Dict[str, Any]],
        health_results: List[HealthCheckResult],
    ) -> None:
        local_now = now.astimezone(self.cfg.tz)
        today_str = local_now.strftime("%Y-%m-%d")

        if not self.force_digest:
            if local_now.hour < self.cfg.digest.hour:
                return
            last_digest = self.db.get_meta(self.client_name, "last_digest_date")
            if last_digest == today_str:
                return

        lines = [
            f"📊 <b>Ежедневная сводка SIEM — {esc(self.client_name)}</b>",
            f"Дата: {self.fmt_dt(now)}",
            "",
        ]

        if agent_summary is not None:
            a_icon = "✅" if (not agent_summary["disconnected"] and not agent_summary["silent"]) else "⚠️"
            skip_label = "вне фильтра" if self._has_whitelist() else "игнор"
            lines.append(
                f"{a_icon} <b>Агенты:</b> {agent_summary['active']}/{agent_summary['total']} active"
                + (
                    f" ({skip_label}: {agent_summary['ignored']})"
                    if agent_summary["ignored"]
                    else ""
                )
            )
            if agent_summary["disconnected"]:
                sample = ", ".join(esc(x) for x in agent_summary["disconnected"][:8])
                extra = len(agent_summary["disconnected"]) - 8
                lines.append(
                    f"   🔴 Отключены ({len(agent_summary['disconnected'])}): {sample}"
                    + (f" и ещё {extra}" if extra > 0 else "")
                )
            if agent_summary["silent"]:
                sample = ", ".join(esc(x) for x in agent_summary["silent"][:8])
                extra = len(agent_summary["silent"]) - 8
                lines.append(
                    f"   🟡 Молчат ({len(agent_summary['silent'])}): {sample}"
                    + (f" и ещё {extra}" if extra > 0 else "")
                )
        else:
            lines.append("❌ <b>Агенты:</b> не удалось опросить Wazuh Manager API")

        if syslog_summary is not None:
            s_icon = "✅" if not syslog_summary["silent"] else "⚠️"
            lines.append(
                f"{s_icon} <b>Syslog-источники:</b> {syslog_summary['ok']}/{syslog_summary['total']} OK"
            )
            if syslog_summary["silent"]:
                lines.append(
                    "   🟠 Молчат: " + ", ".join(esc(x) for x in syslog_summary["silent"][:8])
                )

        if health_results:
            bad = [r for r in health_results if r.severity != "ok"]
            h_icon = "✅" if not bad else ("🚨" if any(r.severity == "crit" for r in bad) else "⚠️")
            lines.append(f"{h_icon} <b>Здоровье SIEM:</b>")
            for r in health_results:
                r_icon = "✅" if r.severity == "ok" else ("🚨" if r.severity == "crit" else "⚠️")
                lines.append(f"   {r_icon} {esc(r.short_summary)}")

        if self.notifier.send("\n".join(lines), topic="digest"):
            if not self.dry_run:
                self.db.set_meta(self.client_name, "last_digest_date", today_str)
