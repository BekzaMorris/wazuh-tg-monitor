"""Точка входа wazuh-tg-monitor v2 (запускается разово через systemd timer)."""
from __future__ import annotations

import argparse
import fcntl
import logging
import os
import sys

from .config import load_config
from .db import StateDB
from .monitor import Monitor
from .telegram_notifier import TelegramNotifier, esc

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("main")


def _acquire_lock(db_path: str):
    """Защита от наложения двух одновременных запусков через fcntl.flock."""
    lock_dir = os.path.dirname(db_path) or "."
    os.makedirs(lock_dir, exist_ok=True)
    lock_path = os.path.join(lock_dir, ".monitor.lock")
    lock_file = open(lock_path, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock_file.close()
        return None
    return lock_file


def _test_topics(cfg, notifier: TelegramNotifier) -> int:
    """Отправляет тестовое сообщение в каждый настроенный топик для проверки ID."""
    categories = [
        ("agents", "🔴 Тест топика: <b>Алерты агентов</b>"),
        ("syslog", "🟠 Тест топика: <b>Безагентные syslog-источники</b>"),
        ("health", "⚠️ Тест топика: <b>Здоровье SIEM и ошибки</b>"),
        ("digest", "📊 Тест топика: <b>Ежедневная сводка</b>"),
    ]
    all_ok = True
    for topic, label in categories:
        tid = notifier.resolve_thread_id(topic)
        ok = notifier.send(
            f"{label}\nКлиент: <b>{esc(cfg.client_name)}</b>\n"
            f"Категория: <code>{topic}</code> (thread_id: <code>{tid}</code>)",
            topic=topic,
        )
        logger.info("Тест топика '%s' (thread_id=%s): %s", topic, tid, "OK" if ok else "FAIL")
        if not ok:
            all_ok = False
    return 0 if all_ok else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Wazuh Telegram Monitor v2")
    parser.add_argument("--config", help="Путь к config.yaml (перекрывает CONFIG_PATH)")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Выполнить проверку без отправки в Telegram и без записи в SQLite",
    )
    parser.add_argument(
        "--force-digest",
        action="store_true",
        help="Принудительно отправить ежедневный дайджест прямо сейчас",
    )
    parser.add_argument(
        "--test-topics",
        action="store_true",
        help="Отправить тестовый пинг в каждый настроенный Telegram-топик и выйти",
    )
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    notifier = TelegramNotifier(
        bot_token=cfg.telegram.bot_token,
        chat_id=cfg.telegram.chat_id,
        topics=cfg.telegram.topics,
        proxy=cfg.telegram.proxy,
        timeout=cfg.telegram.timeout,
        retries=cfg.telegram.retries,
        dry_run=args.dry_run,
    )

    if args.test_topics:
        return _test_topics(cfg, notifier)

    lock_file = _acquire_lock(cfg.db_path)
    if lock_file is None:
        logger.warning("Предыдущий запуск ещё выполняется (lock занят), выхожу")
        return 0

    try:
        db = StateDB(cfg.db_path)
        monitor = Monitor(
            cfg,
            db,
            notifier,
            dry_run=args.dry_run,
            force_digest=args.force_digest,
        )
        filter_info = ""
        if cfg.include_agents or cfg.include_groups:
            filter_info = (
                f", whitelist(agents={len(cfg.include_agents)}, groups={len(cfg.include_groups)})"
            )
        logger.info(
            "Проверка клиента '%s' (порог тишины: %s ч, крит.: %d мин, syslog: %d%s, dry_run=%s)",
            cfg.client_name,
            cfg.log_silence_hours,
            cfg.critical_log_silence_minutes,
            len(cfg.syslog_sources),
            filter_info,
            args.dry_run,
        )
        monitor.run_once()
        logger.info("Проверка завершена")
    finally:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            lock_file.close()
        except Exception:
            pass

    return 0


if __name__ == "__main__":
    sys.exit(main())
