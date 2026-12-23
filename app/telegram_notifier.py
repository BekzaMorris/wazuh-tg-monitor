"""
Отправка уведомлений в Telegram с поддержкой:
  - Forum Topics (message_thread_id) по категориям: agents / syslog / health / digest
  - Экранирования HTML (защита от 400 Bad Request: can't parse entities)
  - Разбиения длинных сообщений (>4000 символов)
  - Retry с backoff и обработкой 429 Too Many Requests (Retry-After)
  - Dry-run режима для безопасной проверки
"""
from __future__ import annotations

import html
import logging
import time
from typing import Dict, List, Optional

import requests

logger = logging.getLogger(__name__)

MAX_MESSAGE_LEN = 4000


def esc(value: object) -> str:
    """Безопасно экранирует динамический текст для Telegram HTML parse_mode."""
    if value is None:
        return ""
    return html.escape(str(value), quote=False)


def split_message(text: str, max_len: int = MAX_MESSAGE_LEN) -> List[str]:
    """Разбивает длинное сообщение по границам строк, не ломая формат."""
    if len(text) <= max_len:
        return [text]

    chunks: List[str] = []
    current_lines: List[str] = []
    current_len = 0

    for line in text.splitlines(keepends=True):
        if len(line) > max_len:
            if current_lines:
                chunks.append("".join(current_lines).rstrip())
                current_lines = []
                current_len = 0
            for i in range(0, len(line), max_len):
                chunks.append(line[i : i + max_len])
            continue

        if current_len + len(line) > max_len and current_lines:
            chunks.append("".join(current_lines).rstrip())
            current_lines = [line]
            current_len = len(line)
        else:
            current_lines.append(line)
            current_len += len(line)

    if current_lines:
        chunks.append("".join(current_lines).rstrip())

    return chunks


class TelegramNotifier:
    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        topics: Optional[Dict[str, Optional[int]]] = None,
        proxy: Optional[str] = None,
        timeout: int = 15,
        retries: int = 3,
        dry_run: bool = False,
    ):
        self.api_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        self.chat_id = str(chat_id)
        self.topics = topics or {}
        self.timeout = timeout
        self.retries = max(1, retries)
        self.dry_run = dry_run
        self.session = requests.Session()
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

    def resolve_thread_id(self, topic: str) -> Optional[int]:
        thread_id = self.topics.get(topic)
        if thread_id is None:
            thread_id = self.topics.get("default")
        return thread_id

    def send(self, text: str, topic: str = "default") -> bool:
        """
        Отправляет сообщение (при необходимости частями) в нужный топик.
        Возвращает True, только если все части успешно доставлены.
        """
        thread_id = self.resolve_thread_id(topic)
        chunks = split_message(text)

        if self.dry_run:
            for idx, chunk in enumerate(chunks, 1):
                logger.info(
                    "[DRY-RUN] topic=%s thread_id=%s (%d/%d):\n%s",
                    topic,
                    thread_id,
                    idx,
                    len(chunks),
                    chunk,
                )
            return True

        all_ok = True
        for chunk in chunks:
            if not self._send_single(chunk, thread_id):
                all_ok = False
        return all_ok

    def _send_single(self, text: str, thread_id: Optional[int]) -> bool:
        payload = {
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if thread_id is not None:
            payload["message_thread_id"] = thread_id

        for attempt in range(1, self.retries + 1):
            try:
                resp = self.session.post(self.api_url, json=payload, timeout=self.timeout)
                if resp.status_code == 200:
                    return True

                if resp.status_code == 429:
                    retry_after = 3
                    try:
                        retry_after = int(
                            resp.json().get("parameters", {}).get("retry_after", 3)
                        )
                    except Exception:
                        pass
                    wait_sec = min(max(retry_after, 1), 30)
                    logger.warning(
                        "Telegram API 429 Too Many Requests, жду %dс (попытка %d/%d)",
                        wait_sec,
                        attempt,
                        self.retries,
                    )
                    time.sleep(wait_sec)
                    continue

                if 500 <= resp.status_code < 600 and attempt < self.retries:
                    wait_sec = 2 * attempt
                    logger.warning(
                        "Telegram API %s, повтор через %dс (попытка %d/%d)",
                        resp.status_code,
                        wait_sec,
                        attempt,
                        self.retries,
                    )
                    time.sleep(wait_sec)
                    continue

                # 400 (например, неверный thread_id или HTML) — ретраить бессмысленно
                logger.error(
                    "Telegram API вернул ошибку %s (thread_id=%s): %s",
                    resp.status_code,
                    thread_id,
                    resp.text[:500],
                )
                return False
            except requests.RequestException as exc:
                if attempt < self.retries:
                    wait_sec = 2 * attempt
                    logger.warning(
                        "Сетевая ошибка Telegram (%s), повтор через %dс (%d/%d)",
                        type(exc).__name__,
                        wait_sec,
                        attempt,
                        self.retries,
                    )
                    time.sleep(wait_sec)
                else:
                    logger.error("Не удалось отправить сообщение в Telegram: %s", exc)
                    return False

        return False
