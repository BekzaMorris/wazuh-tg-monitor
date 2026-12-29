"""Загрузка config.yaml + .env — версия v2 (универсальная для всех Wazuh-серверов)."""
from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)


@dataclass
class ApiConfig:
    url: str
    user: str
    password: str
    verify_ssl: bool = True
    index_pattern: str = "wazuh-alerts-*"
    lookback_days: int = 3
    timeout: int = 30
    retries: int = 3
    client_cert: Optional[str] = None
    client_key: Optional[str] = None


@dataclass
class SyslogSourceConfig:
    name: str
    filter: Dict[str, Any]
    silence_minutes: int = 30
    index_pattern: Optional[str] = None
    critical: bool = False
    confirm_failures: int = 1


@dataclass
class SelfHealthConfig:
    enabled: bool = True
    disk_paths: List[str] = field(default_factory=lambda: ["/"])
    disk_warn_percent: int = 85
    disk_crit_percent: int = 92
    check_opensearch_cluster: bool = True
    alert_on_yellow: bool = True
    services: List[str] = field(
        default_factory=lambda: ["wazuh-manager", "wazuh-indexer", "filebeat"]
    )


@dataclass
class DigestConfig:
    enabled: bool = True
    hour: int = 9


@dataclass
class TelegramConfig:
    bot_token: str
    chat_id: str
    topics: Dict[str, Optional[int]] = field(default_factory=dict)
    proxy: Optional[str] = None
    timeout: int = 15
    retries: int = 3


@dataclass
class AgentOverride:
    silence_minutes: Optional[int] = None
    confirm_failures: Optional[int] = None


@dataclass
class AppConfig:
    client_name: str
    timezone_name: str
    tz: ZoneInfo
    log_silence_hours: float
    critical_log_silence_minutes: int
    confirm_failures: int
    mass_disconnect_percent: int
    detect_removed_agents: bool
    error_repeat_hours: float
    critical_agents: List[str]
    ignore_agents: List[str]
    agent_overrides: Dict[str, AgentOverride]
    manager: ApiConfig
    indexer: ApiConfig
    syslog_sources: List[SyslogSourceConfig]
    self_health: SelfHealthConfig
    digest: DigestConfig
    telegram: TelegramConfig
    db_path: str = "data/state.db"
    include_agents: List[str] = field(default_factory=list)
    include_groups: List[str] = field(default_factory=list)
    ignore_groups: List[str] = field(default_factory=list)

    # Совместимость с v1-атрибутами
    @property
    def telegram_bot_token(self) -> str:
        return self.telegram.bot_token

    @property
    def telegram_chat_id(self) -> str:
        return self.telegram.chat_id


def _parse_optional_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        logger.warning("Некорректный integer для topic/id: %r (игнорируется)", value)
        return None


def _load_topics(raw_tg: Dict[str, Any]) -> Dict[str, Optional[int]]:
    env_map = {
        "default": "TELEGRAM_TOPIC_DEFAULT",
        "agents": "TELEGRAM_TOPIC_AGENTS",
        "syslog": "TELEGRAM_TOPIC_SYSLOG",
        "health": "TELEGRAM_TOPIC_HEALTH",
        "digest": "TELEGRAM_TOPIC_DIGEST",
    }
    raw_topics = raw_tg.get("topics") or {}
    topics: Dict[str, Optional[int]] = {}
    for key, env_name in env_map.items():
        # Приоритет: явное значение в config.yaml -> переменная в .env -> None
        if key in raw_topics and raw_topics[key] is not None:
            topics[key] = _parse_optional_int(raw_topics[key])
        else:
            topics[key] = _parse_optional_int(os.environ.get(env_name))
    return topics


def _load_timezone(tz_name: str) -> ZoneInfo:
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        logger.warning("Часовой пояс '%s' не найден, использую UTC", tz_name)
        return ZoneInfo("UTC")


def load_config(path: Optional[str] = None) -> AppConfig:
    path = path or os.environ.get("CONFIG_PATH", "config.yaml")

    if not os.path.exists(path):
        print(f"[config] Файл конфигурации не найден: {path}", file=sys.stderr)
        sys.exit(1)

    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    if not raw.get("client_name"):
        print("[config] Не задан client_name в config.yaml", file=sys.stderr)
        sys.exit(1)

    for section in ("manager", "indexer"):
        if section not in raw or not isinstance(raw[section], dict):
            print(f"[config] Отсутствует секция '{section}' в config.yaml", file=sys.stderr)
            sys.exit(1)

    raw_mgr = raw["manager"]
    raw_idx = raw["indexer"]

    manager = ApiConfig(
        url=str(raw_mgr["url"]).rstrip("/"),
        user=str(raw_mgr.get("user", "")),
        password=str(raw_mgr.get("password", "")),
        verify_ssl=bool(raw_mgr.get("verify_ssl", True)),
        timeout=int(raw_mgr.get("timeout", 20)),
        retries=int(raw_mgr.get("retries", 3)),
    )
    indexer = ApiConfig(
        url=str(raw_idx["url"]).rstrip("/"),
        user=str(raw_idx.get("user", "")),
        password=str(raw_idx.get("password", "")),
        verify_ssl=bool(raw_idx.get("verify_ssl", True)),
        index_pattern=str(raw_idx.get("index_pattern", "wazuh-alerts-*")),
        lookback_days=int(raw_idx.get("lookback_days", 3)),
        timeout=int(raw_idx.get("timeout", 60)),
        retries=int(raw_idx.get("retries", 3)),
        client_cert=raw_idx.get("client_cert"),
        client_key=raw_idx.get("client_key"),
    )

    raw_tg = raw.get("telegram") or {}
    bot_token = os.environ.get("TELEGRAM_BOT_TOKEN") or str(raw_tg.get("bot_token", "")).strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID") or str(raw_tg.get("chat_id", "")).strip()

    if not bot_token or not chat_id:
        print("[config] TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID не заданы в .env", file=sys.stderr)
        sys.exit(1)

    telegram = TelegramConfig(
        bot_token=bot_token,
        chat_id=str(chat_id),
        topics=_load_topics(raw_tg),
        proxy=os.environ.get("TELEGRAM_PROXY") or raw_tg.get("proxy"),
        timeout=int(raw_tg.get("timeout", 15)),
        retries=int(raw_tg.get("retries", 3)),
    )

    syslog_sources: List[SyslogSourceConfig] = []
    for item in raw.get("syslog_sources") or []:
        if not isinstance(item, dict) or not item.get("name") or not item.get("filter"):
            logger.warning("Пропущен некорректный syslog_source: %r", item)
            continue
        syslog_sources.append(
            SyslogSourceConfig(
                name=str(item["name"]),
                filter=dict(item["filter"]),
                silence_minutes=int(item.get("silence_minutes", 30)),
                index_pattern=item.get("index_pattern"),
                critical=bool(item.get("critical", False)),
                confirm_failures=int(item.get("confirm_failures", 1)),
            )
        )

    raw_sh = raw.get("self_health") or {}
    self_health = SelfHealthConfig(
        enabled=bool(raw_sh.get("enabled", True)),
        disk_paths=[str(p) for p in raw_sh.get("disk_paths", ["/"])],
        disk_warn_percent=int(raw_sh.get("disk_warn_percent", 85)),
        disk_crit_percent=int(raw_sh.get("disk_crit_percent", 92)),
        check_opensearch_cluster=bool(raw_sh.get("check_opensearch_cluster", True)),
        alert_on_yellow=bool(raw_sh.get("alert_on_yellow", True)),
        services=[
            str(s)
            for s in raw_sh.get("services", ["wazuh-manager", "wazuh-indexer", "filebeat"])
        ],
    )

    raw_digest = raw.get("digest") or {}
    digest = DigestConfig(
        enabled=bool(raw_digest.get("enabled", True)),
        hour=int(raw_digest.get("hour", 9)),
    )

    overrides: Dict[str, AgentOverride] = {}
    for k, v in (raw.get("agent_overrides") or {}).items():
        if isinstance(v, dict):
            overrides[str(k).lower()] = AgentOverride(
                silence_minutes=_parse_optional_int(v.get("silence_minutes")),
                confirm_failures=_parse_optional_int(v.get("confirm_failures")),
            )

    tz_name = str(raw.get("timezone", "Asia/Almaty"))

    return AppConfig(
        client_name=str(raw["client_name"]),
        timezone_name=tz_name,
        tz=_load_timezone(tz_name),
        log_silence_hours=float(raw.get("log_silence_hours", 12)),
        critical_log_silence_minutes=int(raw.get("critical_log_silence_minutes", 30)),
        confirm_failures=max(1, int(raw.get("confirm_failures", 2))),
        mass_disconnect_percent=int(raw.get("mass_disconnect_percent", 50)),
        detect_removed_agents=bool(raw.get("detect_removed_agents", True)),
        error_repeat_hours=float(raw.get("error_repeat_hours", 6.0)),
        critical_agents=[
            str(x).strip().lower() for x in (raw.get("critical_agents") or []) if str(x).strip()
        ],
        ignore_agents=[
            str(x).strip().lower() for x in (raw.get("ignore_agents") or []) if str(x).strip()
        ],
        agent_overrides=overrides,
        manager=manager,
        indexer=indexer,
        syslog_sources=syslog_sources,
        self_health=self_health,
        digest=digest,
        telegram=telegram,
        db_path=os.environ.get("DB_PATH", "data/state.db"),
        include_agents=[
            str(x).strip().lower() for x in (raw.get("include_agents") or []) if str(x).strip()
        ],
        include_groups=[
            str(x).strip().lower() for x in (raw.get("include_groups") or []) if str(x).strip()
        ],
        ignore_groups=[
            str(x).strip().lower() for x in (raw.get("ignore_groups") or []) if str(x).strip()
        ],
    )
