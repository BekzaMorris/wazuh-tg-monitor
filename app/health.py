"""
Локальные проверки здоровья самого SIEM-сервера (Self-Health):
  - заполнение дисков (warn / crit)
  - состояние systemd-сервисов (wazuh-manager, wazuh-indexer, filebeat)
  - здоровье кластера OpenSearch (green / yellow / red, unassigned_shards)
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .config import SelfHealthConfig

logger = logging.getLogger(__name__)


@dataclass
class HealthCheckResult:
    check_key: str
    title: str
    severity: str  # 'ok' | 'warn' | 'crit'
    detail: str
    short_summary: str  # для ежедневного дайджеста


def check_disks(cfg: SelfHealthConfig) -> List[HealthCheckResult]:
    results: List[HealthCheckResult] = []
    for path in cfg.disk_paths:
        if not os.path.exists(path):
            results.append(
                HealthCheckResult(
                    check_key=f"disk:{path}",
                    title=f"Диск {path}",
                    severity="warn",
                    detail=f"Путь {path} не существует",
                    short_summary=f"{path}: нет пути",
                )
            )
            continue

        usage = shutil.disk_usage(path)
        used_pct = round((usage.used / usage.total) * 100, 1) if usage.total else 0.0
        free_gb = round(usage.free / (1024 ** 3), 1)
        total_gb = round(usage.total / (1024 ** 3), 1)

        if used_pct >= cfg.disk_crit_percent:
            sev = "crit"
        elif used_pct >= cfg.disk_warn_percent:
            sev = "warn"
        else:
            sev = "ok"

        results.append(
            HealthCheckResult(
                check_key=f"disk:{path}",
                title=f"Диск {path}",
                severity=sev,
                detail=f"занято {used_pct}% (свободно {free_gb} ГБ из {total_gb} ГБ)",
                short_summary=f"{path} {used_pct}% (своб. {free_gb} ГБ)",
            )
        )
    return results


def check_services(cfg: SelfHealthConfig) -> List[HealthCheckResult]:
    results: List[HealthCheckResult] = []
    systemctl = shutil.which("systemctl")
    if not systemctl:
        logger.debug("systemctl не найден, проверка сервисов пропущена")
        return results

    for svc in cfg.services:
        try:
            proc = subprocess.run(
                [systemctl, "is-active", svc],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            state = (proc.stdout or proc.stderr or "unknown").strip()
            sev = "ok" if proc.returncode == 0 and state == "active" else "crit"
            results.append(
                HealthCheckResult(
                    check_key=f"service:{svc}",
                    title=f"Сервис {svc}",
                    severity=sev,
                    detail=f"статус: {state}",
                    short_summary=f"{svc}: {state}",
                )
            )
        except Exception as exc:
            results.append(
                HealthCheckResult(
                    check_key=f"service:{svc}",
                    title=f"Сервис {svc}",
                    severity="warn",
                    detail=f"не удалось проверить ({type(exc).__name__})",
                    short_summary=f"{svc}: ошибка проверки",
                )
            )
    return results


def evaluate_opensearch_health(
    cfg: SelfHealthConfig, health_data: Optional[Dict[str, Any]], error: Optional[str] = None
) -> HealthCheckResult:
    if error is not None or health_data is None:
        return HealthCheckResult(
            check_key="opensearch:cluster",
            title="OpenSearch кластер",
            severity="crit",
            detail=f"недоступен ({error or 'нет ответа'})",
            short_summary="OpenSearch: ERROR",
        )

    status = str(health_data.get("status", "unknown")).lower()
    unassigned = int(health_data.get("unassigned_shards", 0))
    active_primary = int(health_data.get("active_primary_shards", 0))

    if status == "red":
        sev = "crit"
    elif status == "yellow" and cfg.alert_on_yellow:
        sev = "warn"
    elif status == "green":
        sev = "ok"
    else:
        sev = "warn" if status != "yellow" else "ok"

    detail = (
        f"статус {status.upper()}, активных шардов: {active_primary}, "
        f"unassigned: {unassigned}"
    )
    short = f"OpenSearch {status.upper()} (unassigned: {unassigned})"

    return HealthCheckResult(
        check_key="opensearch:cluster",
        title="OpenSearch кластер",
        severity=sev,
        detail=detail,
        short_summary=short,
    )
