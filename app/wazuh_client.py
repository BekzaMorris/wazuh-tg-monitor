"""
Клиенты для двух Wazuh API с retry/backoff и защитой от бесконечного 401:
  - Manager API (55000)  -> статус агентов (active/disconnected/never_connected)
  - Indexer API (9200)   -> время последнего события агентов и syslog-источников + здоровье кластера
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests
import urllib3
from requests.auth import HTTPBasicAuth

from .config import ApiConfig, SyslogSourceConfig

logger = logging.getLogger(__name__)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _request_with_retry(
    session: requests.Session,
    method: str,
    url: str,
    retries: int = 3,
    **kwargs,
) -> requests.Response:
    """Выполняет HTTP-запрос с exponential backoff на сетевые ошибки и 5xx."""
    last_exc: Optional[Exception] = None
    attempts = max(1, retries)

    for attempt in range(1, attempts + 1):
        try:
            resp = session.request(method, url, **kwargs)
            if 500 <= resp.status_code < 600 and attempt < attempts:
                wait_sec = 2 ** (attempt - 1)
                logger.warning(
                    "HTTP %d от %s, повтор через %dс (%d/%d)",
                    resp.status_code,
                    url,
                    wait_sec,
                    attempt,
                    attempts,
                )
                time.sleep(wait_sec)
                continue
            return resp
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < attempts:
                wait_sec = 2 ** (attempt - 1)
                logger.warning(
                    "Сетевая ошибка %s (%s), повтор через %dс (%d/%d)",
                    type(exc).__name__,
                    url,
                    wait_sec,
                    attempt,
                    attempts,
                )
                time.sleep(wait_sec)
            else:
                raise

    assert last_exc is not None
    raise last_exc


class WazuhManagerClient:
    def __init__(self, cfg: ApiConfig):
        self.url = cfg.url
        self.user = cfg.user
        self.password = cfg.password
        self.verify_ssl = cfg.verify_ssl
        self.timeout = cfg.timeout
        self.retries = cfg.retries
        self._token: Optional[str] = None
        self.session = requests.Session()

    def _authenticate(self) -> None:
        resp = _request_with_retry(
            self.session,
            "POST",
            f"{self.url}/security/user/authenticate",
            retries=self.retries,
            auth=HTTPBasicAuth(self.user, self.password),
            verify=self.verify_ssl,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        self._token = resp.json()["data"]["token"]

    def _headers(self) -> Dict[str, str]:
        if not self._token:
            self._authenticate()
        return {"Authorization": f"Bearer {self._token}"}

    def get_agents(self) -> List[Dict[str, Any]]:
        """
        Возвращает список агентов (кроме manager'а с id=000):
        [{id, name, ip, status, lastKeepAlive, dateAdd, version, group}]
        """
        headers = self._headers()
        params: Dict[str, Any] = {
            "limit": 500,
            "select": "id,name,ip,status,lastKeepAlive,dateAdd,version,group",
        }
        agents: List[Dict[str, Any]] = []
        offset = 0
        reauthed_this_page = False

        while True:
            params["offset"] = offset
            resp = _request_with_retry(
                self.session,
                "GET",
                f"{self.url}/agents",
                retries=self.retries,
                headers=headers,
                params=params,
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
            if resp.status_code == 401:
                if reauthed_this_page:
                    # Защита от бесконечного цикла при ошибке прав / невалидном токене
                    resp.raise_for_status()
                reauthed_this_page = True
                self._authenticate()
                headers = self._headers()
                continue

            reauthed_this_page = False
            resp.raise_for_status()
            data = resp.json()["data"]
            items = data.get("affected_items", [])
            agents.extend(items)

            offset += len(items)
            if offset >= data.get("total_affected_items", 0) or not items:
                break

        return [a for a in agents if a.get("id") != "000"]


class WazuhIndexerClient:
    def __init__(self, cfg: ApiConfig):
        self.url = cfg.url
        self.user = cfg.user
        self.password = cfg.password
        self.verify_ssl = cfg.verify_ssl
        self.index_pattern = cfg.index_pattern
        self.lookback_days = max(1, cfg.lookback_days)
        self.timeout = cfg.timeout
        self.retries = cfg.retries
        self.cert: Optional[Tuple[str, str]] = (
            (cfg.client_cert, cfg.client_key)
            if cfg.client_cert and cfg.client_key
            else None
        )
        self.session = requests.Session()

    def _auth_kwargs(self) -> Dict[str, Any]:
        kw: Dict[str, Any] = {"verify": self.verify_ssl, "timeout": self.timeout}
        if self.cert:
            kw["cert"] = self.cert
        elif self.user:
            kw["auth"] = HTTPBasicAuth(self.user, self.password)
        return kw

    @staticmethod
    def _chunked(items: List[str], size: int) -> Iterable[List[str]]:
        for i in range(0, len(items), size):
            yield items[i : i + size]

    def get_last_event_times(
        self, agent_ids: List[str], lookback_days: Optional[int] = None
    ) -> Dict[str, datetime]:
        """
        Для списка agent_id возвращает {agent_id: datetime последнего события (UTC)}.
        Режет на батчи по 500 ID, чтобы не упираться в лимиты terms/aggs.
        """
        if not agent_ids:
            return {}

        days = max(1, lookback_days or self.lookback_days)
        result: Dict[str, datetime] = {}

        for batch in self._chunked(agent_ids, 500):
            query = {
                "size": 0,
                "query": {
                    "bool": {
                        "filter": [
                            {"terms": {"agent.id": batch}},
                            {"range": {"timestamp": {"gte": f"now-{days}d"}}},
                        ]
                    }
                },
                "aggs": {
                    "by_agent": {
                        "terms": {"field": "agent.id", "size": len(batch)},
                        "aggs": {"last_seen": {"max": {"field": "timestamp"}}},
                    }
                },
            }

            resp = _request_with_retry(
                self.session,
                "POST",
                f"{self.url}/{self.index_pattern}/_search",
                retries=self.retries,
                json=query,
                **self._auth_kwargs(),
            )
            if resp.status_code == 404:
                # Индексы ещё не созданы — возвращаем пустой результат без падения
                logger.warning("Индексы %s не найдены (404)", self.index_pattern)
                return result

            resp.raise_for_status()
            buckets = (
                resp.json()
                .get("aggregations", {})
                .get("by_agent", {})
                .get("buckets", [])
            )
            for b in buckets:
                ts_millis = b.get("last_seen", {}).get("value")
                if ts_millis is None:
                    continue
                result[str(b["key"])] = datetime.fromtimestamp(
                    ts_millis / 1000.0, tz=timezone.utc
                )

        return result

    def get_syslog_last_event(
        self, source: SyslogSourceConfig, lookback_days: Optional[int] = None
    ) -> Optional[datetime]:
        """Возвращает UTC-время последнего события для безагентного syslog-источника."""
        index_pattern = source.index_pattern or self.index_pattern
        days = max(1, lookback_days or self.lookback_days)

        query = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        source.filter,
                        {"range": {"timestamp": {"gte": f"now-{days}d"}}},
                    ]
                }
            },
            "aggs": {"last_seen": {"max": {"field": "timestamp"}}},
        }

        resp = _request_with_retry(
            self.session,
            "POST",
            f"{self.url}/{index_pattern}/_search",
            retries=self.retries,
            json=query,
            **self._auth_kwargs(),
        )
        if resp.status_code == 404:
            logger.warning("Индексы %s не найдены (404) для %s", index_pattern, source.name)
            return None

        resp.raise_for_status()
        ts_millis = resp.json().get("aggregations", {}).get("last_seen", {}).get("value")
        if ts_millis is None:
            return None
        return datetime.fromtimestamp(ts_millis / 1000.0, tz=timezone.utc)

    def get_cluster_health(self) -> Dict[str, Any]:
        """Возвращает состояние кластера OpenSearch (/_cluster/health)."""
        resp = _request_with_retry(
            self.session,
            "GET",
            f"{self.url}/_cluster/health",
            retries=self.retries,
            **self._auth_kwargs(),
        )
        resp.raise_for_status()
        return resp.json()
