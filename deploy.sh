#!/usr/bin/env bash
# Удалённый деплой / обновление wazuh-tg-monitor v2 с ноутбука на любой сервер клиента по SSH.
#
# Что делает:
#   - Если на сервере УЖЕ стоит старый /opt/wazuh-tg-monitor -> делает бэкап,
#     меняет код и systemd на v2, СОХРАНЯЕТ config.yaml, .env и data/state.db.
#   - Если на сервере его НЕТ -> копирует v2 и запускает чистую установку
#     (с интерактивным мастером для client_name / паролей Wazuh).
#   - Если передать --sync-env /path/to/common.env -> автоматически подтянет
#     общий TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID и TELEGRAM_TOPIC_* на сервер.
#
# Примеры:
#   ./deploy.sh user@192.0.2.10
#   ./deploy.sh user@192.0.2.10 --sync-env /path/to/common.env
#   ./deploy.sh -p 2222 root@10.20.30.40 --sync-env ~/common-tg.env
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SSH_PORT="22"
SYNC_ENV=""
EXTRA_INSTALL_ARGS=()
TARGET=""

usage() {
  cat <<EOF
Usage: $0 [-p PORT] <user@host> [--sync-env /path/to/.env] [--overwrite-config]

Примеры:
  $0 user@192.0.2.10
  $0 user@192.0.2.10 --sync-env /path/to/common.env
  $0 -p 2222 ubuntu@192.168.1.10 --sync-env ~/tg-topics.env
EOF
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -p|--port)
      SSH_PORT="${2:-}"; shift 2 ;;
    --sync-env)
      SYNC_ENV="${2:-}"
      [[ -f "${SYNC_ENV}" ]] || { echo "Файл --sync-env не найден: ${SYNC_ENV}" >&2; exit 1; }
      shift 2
      ;;
    --overwrite-config|--upgrade)
      EXTRA_INSTALL_ARGS+=("$1"); shift ;;
    -h|--help)
      usage ;;
    -*)
      echo "Неизвестная опция: $1" >&2; usage ;;
    *)
      if [[ -z "${TARGET}" ]]; then
        TARGET="$1"
      else
        echo "Лишний аргумент: $1" >&2; usage
      fi
      shift
      ;;
  esac
done

[[ -n "${TARGET}" ]] || usage

# Используем SSH ControlMaster, чтобы ввести пароль SSH один раз за весь деплой
CTL_SOCKET="/tmp/wazuh-tg-deploy-$$.sock"
TMP_TAR="/tmp/wazuh-tg-monitor-v2-$$.tar.gz"
REMOTE_TMP="/tmp/wazuh-tg-monitor-v2-deploy-$$"

cleanup() {
  rm -f "${TMP_TAR}"
  if [[ -S "${CTL_SOCKET}" ]]; then
    ssh -S "${CTL_SOCKET}" -O exit "${TARGET}" &>/dev/null || true
  fi
}
trap cleanup EXIT

echo "==> Собираю пакет wazuh-tg-monitor v2 (без локальных секретов и кэша)"
tar -czf "${TMP_TAR}" \
  -C "${SCRIPT_DIR}" \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  --exclude='.env' \
  --exclude='config.yaml' \
  --exclude='data' \
  --exclude='venv' \
  app systemd install.sh requirements.txt config.example.yaml .env.example README.md

SSH_OPTS=(-p "${SSH_PORT}" -o ControlMaster=auto -o ControlPath="${CTL_SOCKET}" -o ControlPersist=120)
SCP_OPTS=(-P "${SSH_PORT}" -o ControlMaster=auto -o ControlPath="${CTL_SOCKET}" -o ControlPersist=120)

echo "==> Подключаюсь к ${TARGET} (порт ${SSH_PORT})..."
ssh "${SSH_OPTS[@]}" "${TARGET}" "mkdir -p ${REMOTE_TMP}"

echo "==> Загружаю пакет на ${TARGET}"
scp "${SCP_OPTS[@]}" -q "${TMP_TAR}" "${TARGET}:${REMOTE_TMP}/pkg.tar.gz"

REMOTE_SYNC_ARG=""
if [[ -n "${SYNC_ENV}" ]]; then
  echo "==> Загружаю общий файл Telegram-переменных (${SYNC_ENV})"
  scp "${SCP_OPTS[@]}" -q "${SYNC_ENV}" "${TARGET}:${REMOTE_TMP}/common.env"
  chmod 600 "${SYNC_ENV}" 2>/dev/null || true
  REMOTE_SYNC_ARG="--sync-env ${REMOTE_TMP}/common.env"
fi

echo "==> Запускаю установку / обновление на ${TARGET} (при необходимости запросит пароль sudo)"
REMOTE_EXTRA="${EXTRA_INSTALL_ARGS[*]:-}"
ssh -t "${SSH_OPTS[@]}" "${TARGET}" \
  "set -e; trap 'rm -rf ${REMOTE_TMP}' EXIT; cd ${REMOTE_TMP}; tar -xzf pkg.tar.gz; chmod +x install.sh; if [ -f common.env ]; then chmod 600 common.env; fi; sudo ./install.sh ${REMOTE_SYNC_ARG} ${REMOTE_EXTRA}"

echo ""
echo "==> Деплой на ${TARGET} завершён!"
