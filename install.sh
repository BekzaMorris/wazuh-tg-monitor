#!/usr/bin/env bash
# Универсальный установщик / обновлятор wazuh-tg-monitor v2 на Wazuh-сервере.
#
# Поведение:
#   - Если /opt/wazuh-tg-monitor уже существует -> режим ОБНОВЛЕНИЯ:
#       делает бэкап, заменяет app/, systemd/, requirements.txt,
#       СОХРАНЯЕТ config.yaml, .env и data/state.db (БД мигрируется сама).
#   - Если /opt/wazuh-tg-monitor НЕТ -> ЧИСТАЯ УСТАНОВКА:
#       использует локальные config.yaml и .env (а если их нет — запускает
#       интерактивный мастер заполнения).
#
# Флаги:
#   --upgrade           принудительный режим обновления
#   --overwrite-config  перезаписать config.yaml и .env из текущей папки
#   --sync-env <file>   обновить/добавить TELEGRAM_* переменные в .env из файла
set -euo pipefail

INSTALL_DIR="/opt/wazuh-tg-monitor"
SERVICE_USER="wazuh-monitor"
UPGRADE_MODE=false
OVERWRITE_CONFIG=false
SYNC_ENV_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --upgrade) UPGRADE_MODE=true; shift ;;
    --overwrite-config) OVERWRITE_CONFIG=true; shift ;;
    --sync-env)
      SYNC_ENV_FILE="${2:-}"
      [[ -n "${SYNC_ENV_FILE}" && -f "${SYNC_ENV_FILE}" ]] || {
        echo "Ошибка: файл для --sync-env не найден: ${SYNC_ENV_FILE}" >&2
        exit 1
      }
      shift 2
      ;;
    -h|--help)
      echo "Usage: sudo $0 [--upgrade] [--overwrite-config] [--sync-env /path/to/.env]"
      exit 0
      ;;
    *)
      echo "Неизвестный аргумент: $1" >&2
      exit 1
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Запустите через sudo/root: sudo $0 $*" >&2
  exit 1
fi

# Автоопределение: есть ли уже установленная версия
if [[ -d "${INSTALL_DIR}" && -f "${INSTALL_DIR}/config.yaml" && -f "${INSTALL_DIR}/.env" && "${OVERWRITE_CONFIG}" == "false" ]]; then
  UPGRADE_MODE=true
  echo "==> Найден установленный wazuh-tg-monitor в ${INSTALL_DIR}"
  echo "==> Режим ОБНОВЛЕНИЯ: config.yaml, .env и data/state.db будут сохранены."
else
  echo "==> Существующая установка не найдена (или задан --overwrite-config) — ЧИСТАЯ УСТАНОВКА."
fi

# Интерактивный мастер для чистой установки, если config.yaml или .env не подготовлены
run_wizard_if_needed() {
  if [[ ! -f ".env" && -n "${SYNC_ENV_FILE}" ]]; then
    cp "${SYNC_ENV_FILE}" .env
    echo "==> Скопировал .env из ${SYNC_ENV_FILE}"
  fi

  if [[ ! -f ".env" ]]; then
    if [[ ! -t 0 ]]; then
      echo "Не найден .env. Скопируйте .env.example -> .env или передайте --sync-env." >&2
      exit 1
    fi
    echo ""
    echo "--- Настройка Telegram (.env) ---"
    read -r -p "TELEGRAM_BOT_TOKEN: " tg_token
    read -r -p "TELEGRAM_CHAT_ID (например -1001234567890): " tg_chat
    read -r -p "ID топика 'Алерты агентов' (Enter = пропустить): " t_agents
    read -r -p "ID топика 'Безагентные syslog' (Enter = пропустить): " t_syslog
    read -r -p "ID топика 'Здоровье SIEM / ошибки' (Enter = пропустить): " t_health
    read -r -p "ID топика 'Ежедневная сводка' (Enter = пропустить): " t_digest
    cat > .env <<EOF
TELEGRAM_BOT_TOKEN=${tg_token}
TELEGRAM_CHAT_ID=${tg_chat}
TELEGRAM_TOPIC_AGENTS=${t_agents}
TELEGRAM_TOPIC_SYSLOG=${t_syslog}
TELEGRAM_TOPIC_HEALTH=${t_health}
TELEGRAM_TOPIC_DIGEST=${t_digest}
CONFIG_PATH=${INSTALL_DIR}/config.yaml
DB_PATH=${INSTALL_DIR}/data/state.db
EOF
  fi

  if [[ ! -f "config.yaml" ]]; then
    if [[ ! -t 0 ]]; then
      echo "Не найден config.yaml. Скопируйте config.example.yaml -> config.yaml и заполните." >&2
      exit 1
    fi
    echo ""
    echo "--- Настройка клиента (config.yaml) ---"
    read -r -p "Название клиента (client_name): " c_name
    read -r -p "Wazuh Manager API URL [https://localhost:55000]: " mgr_url
    mgr_url="${mgr_url:-https://localhost:55000}"
    read -r -p "Wazuh Manager API user [wazuh-wui]: " mgr_user
    mgr_user="${mgr_user:-wazuh-wui}"
    read -r -s -p "Wazuh Manager API password: " mgr_pass
    echo ""
    read -r -p "Wazuh Indexer URL [https://localhost:9200]: " idx_url
    idx_url="${idx_url:-https://localhost:9200}"
    read -r -p "Wazuh Indexer user [admin]: " idx_user
    idx_user="${idx_user:-admin}"
    read -r -s -p "Wazuh Indexer password: " idx_pass
    echo ""
    read -r -p "Index pattern [wazuh-archives-*]: " idx_pat
    idx_pat="${idx_pat:-wazuh-archives-*}"

    cp config.example.yaml config.yaml
    python3 - "${c_name}" "${mgr_url}" "${mgr_user}" "${mgr_pass}" "${idx_url}" "${idx_user}" "${idx_pass}" "${idx_pat}" <<'PYEOF'
import sys, re
c_name, mgr_url, mgr_user, mgr_pass, idx_url, idx_user, idx_pass, idx_pat = sys.argv[1:9]
with open("config.yaml", "r", encoding="utf-8") as f:
    text = f.read()

def q(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'

text = re.sub(r'^client_name:.*$', f'client_name: {q(c_name)}', text, count=1, flags=re.M)
# Заменяем в секции manager и indexer аккуратно построчно
out = []
sec = None
for line in text.splitlines():
    if re.match(r'^manager:\s*$', line):
        sec = "manager"
    elif re.match(r'^indexer:\s*$', line):
        sec = "indexer"
    elif re.match(r'^[a-zA-Z_]+:', line):
        sec = None

    if sec == "manager":
        if line.strip().startswith("url:"): line = f"  url: {q(mgr_url)}"
        elif line.strip().startswith("user:"): line = f"  user: {q(mgr_user)}"
        elif line.strip().startswith("password:"): line = f"  password: {q(mgr_pass)}"
    elif sec == "indexer":
        if line.strip().startswith("url:"): line = f"  url: {q(idx_url)}"
        elif line.strip().startswith("user:"): line = f"  user: {q(idx_user)}"
        elif line.strip().startswith("password:"): line = f"  password: {q(idx_pass)}"
        elif line.strip().startswith("index_pattern:"): line = f"  index_pattern: {q(idx_pat)}"
    out.append(line)

with open("config.yaml", "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
PYEOF
    echo "==> Сформирован config.yaml (при желании допишите critical_agents и syslog_sources позже)."
  fi
}

# Обновление TELEGRAM_* переменных в существующем .env из общего файла --sync-env
merge_telegram_env() {
  local target_env="$1"
  local source_env="$2"
  echo "==> Синхронизирую TELEGRAM_* переменные в ${target_env}"
  python3 - "${target_env}" "${source_env}" <<'PYEOF'
import sys

target_path, source_path = sys.argv[1], sys.argv[2]

def read_kv(path):
    lines = []
    kv = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            lines.append(line.rstrip("\n"))
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                k, v = s.split("=", 1)
                kv[k.strip()] = v.strip()
    return lines, kv

t_lines, _ = read_kv(target_path)
_, s_kv = read_kv(source_path)

tg_keys = [k for k in s_kv if k.startswith("TELEGRAM_")]
updated = set()
new_lines = []
for line in t_lines:
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k = s.split("=", 1)[0].strip()
        if k in s_kv and k.startswith("TELEGRAM_"):
            new_lines.append(f"{k}={s_kv[k]}")
            updated.add(k)
            continue
    new_lines.append(line)

for k in tg_keys:
    if k not in updated:
        new_lines.append(f"{k}={s_kv[k]}")

with open(target_path, "w", encoding="utf-8") as f:
    f.write("\n".join(new_lines) + "\n")
PYEOF
}

if [[ "${UPGRADE_MODE}" == "false" ]]; then
  run_wizard_if_needed
fi

# Бэкап перед обновлением (без venv, чтобы быстро и компактно)
if [[ "${UPGRADE_MODE}" == "true" && -d "${INSTALL_DIR}" ]]; then
  BACKUP_DIR="/opt/wazuh-tg-monitor.bak.$(date +%Y%m%d-%H%M%S)"
  echo "==> Делаю бэкап текущей установки в ${BACKUP_DIR}"
  mkdir -p "${BACKUP_DIR}"
  for item in app config.yaml .env data requirements.txt; do
    [[ -e "${INSTALL_DIR}/${item}" ]] && cp -a "${INSTALL_DIR}/${item}" "${BACKUP_DIR}/"
  done
  chmod -R go-rwx "${BACKUP_DIR}"
fi

echo "==> Проверяю системного пользователя ${SERVICE_USER}"
id -u "${SERVICE_USER}" &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"

echo "==> Копирую код v2 в ${INSTALL_DIR}"
mkdir -p "${INSTALL_DIR}/data"
rm -rf "${INSTALL_DIR}/app"
cp -r app "${INSTALL_DIR}/"
cp requirements.txt "${INSTALL_DIR}/"

if [[ "${UPGRADE_MODE}" == "false" || "${OVERWRITE_CONFIG}" == "true" ]]; then
  echo "==> Копирую config.yaml и .env"
  cp config.yaml "${INSTALL_DIR}/"
  cp .env "${INSTALL_DIR}/"
elif [[ -n "${SYNC_ENV_FILE}" ]]; then
  merge_telegram_env "${INSTALL_DIR}/.env" "${SYNC_ENV_FILE}"
fi

# Убедимся, что в .env есть подсказки по топикам (если пользователь захочет заполнить руками)
if ! grep -q "TELEGRAM_TOPIC_AGENTS" "${INSTALL_DIR}/.env" 2>/dev/null; then
  cat >> "${INSTALL_DIR}/.env" <<'EOF'

# Топики Telegram (супергруппа с включёнными "Темами"); оставьте пустым для общего потока
# TELEGRAM_TOPIC_AGENTS=
# TELEGRAM_TOPIC_SYSLOG=
# TELEGRAM_TOPIC_HEALTH=
# TELEGRAM_TOPIC_DIGEST=
EOF
fi

echo "==> Проверяю Python venv и зависимости"
if ! python3 -m venv --help &>/dev/null; then
  PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
  if command -v apt-get &>/dev/null; then
    apt-get update -qq
    apt-get install -y -qq "python${PY_VER}-venv" || apt-get install -y -qq python3-venv
  elif command -v dnf &>/dev/null; then
    dnf install -y -q python3
  elif command -v yum &>/dev/null; then
    yum install -y -q python3
  fi
fi

if [[ ! -d "${INSTALL_DIR}/venv" ]]; then
  python3 -m venv "${INSTALL_DIR}/venv"
fi
"${INSTALL_DIR}/venv/bin/pip" install --quiet --upgrade pip
"${INSTALL_DIR}/venv/bin/pip" install --quiet -r "${INSTALL_DIR}/requirements.txt"

echo "==> Выставляю права"
chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}"
chmod 600 "${INSTALL_DIR}/.env" "${INSTALL_DIR}/config.yaml"

echo "==> Устанавливаю systemd unit'ы (интервал 5 мин)"
cp systemd/wazuh-tg-monitor.service /etc/systemd/system/
cp systemd/wazuh-tg-monitor.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now wazuh-tg-monitor.timer
systemctl restart wazuh-tg-monitor.timer

echo "==> Тестовый dry-run прогон (без отправки в Telegram и без записи в БД)"
sudo -u "${SERVICE_USER}" bash -c "cd ${INSTALL_DIR} && set -a && source .env && set +a && ./venv/bin/python -m app.main --dry-run"

echo ""
echo "==> Готово!"
echo "1) Проверить топики TG:   sudo -u ${SERVICE_USER} bash -c 'cd ${INSTALL_DIR} && set -a && source .env && set +a && ./venv/bin/python -m app.main --test-topics'"
echo "2) Тест сводки (digest):  sudo -u ${SERVICE_USER} bash -c 'cd ${INSTALL_DIR} && set -a && source .env && set +a && ./venv/bin/python -m app.main --force-digest'"
echo "3) Боевой запуск сейчас:  sudo systemctl start wazuh-tg-monitor.service"
echo "4) Логи и таймер:         journalctl -u wazuh-tg-monitor -n 30 --no-pager && systemctl status wazuh-tg-monitor.timer --no-pager"
