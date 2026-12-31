# Wazuh Telegram Monitor v2 (локальный, для всех клиентов)

Универсальный мониторинг Wazuh SIEM, устанавливаемый **локально на каждый Wazuh-сервер клиента** (ходит в `localhost:55000` и `localhost:9200`, порты наружу не открываются). Все серверы шлют уведомления в **единую супергруппу Telegram** с разделением по **топикам (Topics)**.

Запускается через `systemd timer` каждые **5 минут** (по умолчанию), защищён файловой блокировкой (`flock`) и укладывается в SLA ≤ 15 минут.

## Возможности v2

- **Агенты Wazuh (`agents`)**:
  - отключение/восстановление агентов с антифлаппингом (`confirm_failures`);
  - контроль «тишины» логов (включая корректную обработку `last_event = None` + grace-период для новых агентов);
  - отдельные жёсткие пороги и мгновенные алерты для `critical_agents`, белый список `include_agents` / `include_groups` (если нужно мониторить только выбранные серверы/группы Wazuh), исключения `ignore_agents` / `ignore_groups` (с поддержкой масок `*`), индивидуальные `agent_overrides`;
  - группировка (батчинг) падений в одно сообщение и детектор массового падения (`🚨 Массовое отключение`);
  - детект удаления агентов из Wazuh;
  - тихая инициализация на первом запуске (без шторма старых `disconnected`-агентов).
- **Безагентные syslog-источники (`syslog`)**:
  - контроль тишины и восстановления для FortiGate, Cisco, WAF, KES и любых других источников через OpenSearch-фильтры в `config.yaml`.
- **Здоровье самого SIEM-сервера (`health`)**:
  - заполнение дисков (`warn` 85% / `crit` 92% — предупреждает заранее до `disk is full`);
  - здоровье кластера OpenSearch (`GREEN` / `YELLOW` / `RED`, `unassigned_shards`);
  - статус локальных сервисов (`wazuh-manager`, `wazuh-indexer`, `filebeat`);
  - реальная причина ошибок API/SQLite с дедупликацией (`error_repeat_hours`) и уведомлением о восстановлении.
- **Ежедневный дайджест (`digest`)**:
  - утренняя сводка по клиенту (dead-man's switch: агенты, syslog, диски, OpenSearch, сервисы).
- **Надёжная доставка в Telegram**:
  - `html.escape()` всех динамических полей;
  - разбиение сообщений > 4000 символов;
  - retry с backoff + обработка `429 Retry-After`;
  - фиксация флага «алерт отправлен» в SQLite **только после успешного ответа Telegram** (алерты не теряются при временном сбое сети).

---

## Настройка топиков (Topics) в Telegram

> **Важно:** топики (`message_thread_id`) в Telegram работают в **супергруппе с включённым режимом «Темы» (Topics)**, а не в обычном канале. Если у вас создан канал — создайте супергруппу, включите в её настройках **«Темы» (Topics)** и добавьте туда бота с правом отправки сообщений.

Рекомендуемые 4 топика:
1. **Алерты агентов** (`TELEGRAM_TOPIC_AGENTS`)
2. **Безагентные источники** (`TELEGRAM_TOPIC_SYSLOG`)
3. **Здоровье SIEM / ошибки** (`TELEGRAM_TOPIC_HEALTH`)
4. **Ежедневные сводки** (`TELEGRAM_TOPIC_DIGEST`)

### Как узнать `TELEGRAM_CHAT_ID` и `message_thread_id` каждого топика
1. Создайте топики в супергруппе и отправьте в каждый по 1 сообщению.
2. В Telegram Desktop нажмите правой кнопкой на сообщение внутри нужного топика → **«Копировать ссылку на сообщение»**:
   - Ссылка имеет вид `https://t.me/c/1234567890/42/43` (или `.../1234567890/42`).
   - `TELEGRAM_CHAT_ID` = `-100` + первое число → `-1001234567890`.
   - `message_thread_id` топика = второе число → `42`.
   - Для системного топика **General** ID не нужен (оставьте пустым или `1`).
3. Пропишите значения в `.env` и проверьте командой `--test-topics`:
   ```bash
   sudo -u wazuh-monitor bash -c 'cd /opt/wazuh-tg-monitor && set -a && source .env && set +a && ./venv/bin/python -m app.main --test-topics'
   ```

Если оставить `TELEGRAM_TOPIC_*` пустыми — все уведомления по старинке пойдут в основной поток (полная совместимость с v1).

---

## Установка и обновление

### Способ 1 (рекомендуемый) — одной командой с ноутбука (`deploy.sh`)
Скрипт [deploy.sh](deploy.sh) сам определит состояние сервера:
- если `/opt/wazuh-tg-monitor` **уже есть** → сделает бэкап, заменит код и systemd на v2, сохранит `config.yaml`, `.env` и `state.db` (БД мигрирует сама);
- если его **нет** → развернёт с нуля и запустит короткий мастер заполнения (`client_name`, пароли Manager/Indexer).

```bash
cd /home/bekza/agy/wazuh/wazuh-tg-monitor-local

# Обновить или установить на сервер клиента (с общим .env, где токен бота и ID топиков):
./deploy.sh user@192.0.2.10 --sync-env /path/to/common.env

# Или без синхронизации .env (если на сервере уже настроен свой .env):
./deploy.sh user@192.0.2.10

# Нестандартный SSH-порт:
./deploy.sh -p 2222 user@10.20.30.40 --sync-env /home/bekza/wazuh-tg-monitor-local/.env
```

### Способ 2 — локально прямо на сервере (`install.sh`)
```bash
cd wazuh-tg-monitor-local
sudo ./install.sh            # сам поймёт: обновить существующий или установить с нуля (с мастером)
# или обновить + подтянуть новые топики из файла:
sudo ./install.sh --upgrade --sync-env /tmp/common.env
```

### Полезные CLI-команды
```bash
# Проверка без отправки в Telegram и без изменения БД
sudo -u wazuh-monitor bash -c 'cd /opt/wazuh-tg-monitor && set -a && source .env && set +a && ./venv/bin/python -m app.main --dry-run'

# Тест всех настроенных Telegram-топиков
sudo -u wazuh-monitor bash -c 'cd /opt/wazuh-tg-monitor && set -a && source .env && set +a && ./venv/bin/python -m app.main --test-topics'

# Принудительно отправить ежедневную сводку прямо сейчас
sudo -u wazuh-monitor bash -c 'cd /opt/wazuh-tg-monitor && set -a && source .env && set +a && ./venv/bin/python -m app.main --force-digest'

# Статус таймера и журнал
systemctl status wazuh-tg-monitor.timer
journalctl -u wazuh-tg-monitor -n 40 --no-pager
```
### CLI-команды
```bash
sudo ./fix_opensearch_yellow.sh \
  --cert /etc/wazuh-indexer/certs/admin.pem \
  --key /etc/wazuh-indexer/certs/admin-key.pem \
  --cacert /etc/wazuh-indexer/certs/root-ca.pem
```
## Лицензия

[MIT](LICENSE)
