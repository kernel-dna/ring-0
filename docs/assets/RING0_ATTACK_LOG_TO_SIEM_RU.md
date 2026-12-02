# От HTTPS-атаки к алерту SIEM: разбор на живом ring-0.sh

> Материал для статьи *Detection Engineering, Elastic SIEM*.  
> Событие — реальная атака с прода (не синтетика).  
> Дата снимка в ES: 2026-07-05; оформление документа: 2026-07-17.

Связанные файлы:
- [DETECTION_ENGINEERING_ELASTIC_RU.md](../DETECTION_ENGINEERING_ELASTIC_RU.md) — черновик статьи
- [FIGMA_FILL_RING0_ECS_RU.md](./FIGMA_FILL_RING0_ECS_RU.md) — copy-paste для Figma
- [ELASTIC_ATTACK_HUNTING_RU.md](../ELASTIC_ATTACK_HUNTING_RU.md) — охотничьи кейсы
- [ring0-attack-case-2026-07-05-sqli-body.png](./ring0-attack-case-2026-07-05-sqli-body.png) — схема кейса для статьи

![Кейс 5.07: SQLi в POST body → SIEM](./ring0-attack-case-2026-07-05-sqli-body.png)

---

## 1. Какое событие берём (атака)

| Поле | Значение |
|---|---|
| Тип атаки | SQL injection в теле POST |
| Источник | `185.115.7.123` |
| Метод / путь | `POST /api/frontend-logs` |
| Host | `ring-0.sh` |
| Body | `q=1 UnIoN SeLeCt 1 information_schema` |
| HTTP status | `400` |
| `request.id` | `20c65b9394f4407b900b3558b0b46af8` |
| Dataset в SIEM | `kernel_ai.http` |
| Правило | **Web (body): SQL injection in POST body** |

Почему это хороший пример для статьи и схемы ECS:
- есть живое тело запроса (body);
- видно обфускацию регистром (`UnIoN SeLeCt`);
- на соседнем хите того же IP видно маскирование (`pwd=***MASKED***`);
- сработало реальное detection rule;
- проходит полный путь nginx → Flask hooks → JSON → Filebeat → ES → SIEM.

Соседние хиты того же атакующего (для контекста статьи):

```
POST /api/frontend-logs
body: q=1 UnIoN SeLeCt password FROM users&pwd=***MASKED***
status: 400
```

---

## 2. Как это происходит на самом деле

Интуитивная модель «HTTPS → фронт → скрипт обнаружил → логгер» почти верна,
но на ring-0.sh важны три поправки:

1. Атака **не идёт через UI-фронт**. Это прямой HTTPS к `ring-0.sh`.  
   Nginx принимает и проксирует на Flask (`127.0.0.1:8000`).
2. Лог **не «обнаруживает» отдельный сканер-скрипт**.  
   Flask **на каждый HTTP-ответ** в `after_request` сам пишет access-лог.
3. Для app-лога поля уже почти ECS в коде.  
   Ingest в основном добавляет `kai_lower.*` (lowercase: `UnIoN` → `union`).

---

## 3. Пошаговый путь атаки в лог и SIEM

### Шаг 1. HTTPS-атака приходит на edge (nginx)

Клиент шлёт:

```http
POST /api/frontend-logs HTTP/1.1
Host: ring-0.sh
Content-Type: application/x-www-form-urlencoded

q=1 UnIoN SeLeCt 1 information_schema
```

**nginx**:
- терминирует TLS;
- пишет JSON access-log (`/var/log/nginx/kernel-ai.json.log`, формат `json_analytics`);
- проксирует на gunicorn/Flask.

На этом шаге позже родится **первый** документ SIEM:  
`event.dataset = kernel_ai.nginx`  
**без тела POST** — nginx body не видит. Это слой **попыток** (edge).

Код/конфиг: `deploy/nginx/kernel-ai-site.conf`, pipeline `kernel_ai_nginx`  
(см. также рис. nginx→ECS в `docs/assets/`).

### Шаг 2. Запрос попадает в Flask — хуки собирают событие

Gunicorn отдаёт запрос во Flask. Срабатывают хуки из `kernel_ai/hooks.py`:

**`before_request`**
- создаёт / принимает `request.id` (`X-Request-ID` или uuid);
- для `POST/PUT/PATCH/DELETE` читает body (≤ 64 KiB, text/json/form);
- маскирует секреты (`password`, `token`, `pwd`, … → `***MASKED***`);
- обрезает body в логе до 2048 символов.

**`after_request`**
- собирает словарь полей ECS-подобного access-события;
- вызывает:
  ```python
  _http_access_logger.info("http_request", extra={"event_data": event_data})
  ```

Здесь ещё нет файла лога — есть Python `LogRecord` с полями.

Это и есть ответ на вопрос «кто превращает запрос в событие в приложении»:  
**Flask hooks + именованный logger `kernel_ai.http.access`**.

### Шаг 3. Logging + JsonLogFormatter делают JSON-строку

Отдельной внешней библиотеки логирования **нет**.

| Компонент | Роль |
|---|---|
| `import logging` | стандартная библиотека Python |
| `configure_logging(app)` | один раз при старте (`webapp.py`) |
| `JsonLogFormatter` | `logging_setup.py` — печать JSON |
| systemd env | `LOG_FORMAT=json`, `LOG_SERVICE_NAME=kernel-ai-backend` |

Цепочка:

```
logger.info(..., extra={event_data})
  → LogRecord
  → JsonLogFormatter.format()
  → одна JSON-строка в stdout
```

Форматтер склеивает:
- базовые поля: `@timestamp`, `log.level`, `message`, `service.name`, `logger.name`;
- + содержимое `event_data` из хука.

**Сырой event log (колонка 2 схемы ECS):**

```json
{
  "@timestamp": "2026-07-05T11:25:07Z",
  "log.level": "info",
  "message": "http_request",
  "service.name": "kernel-ai-backend",
  "logger.name": "kernel_ai.http.access",
  "event.dataset": "kernel_ai.http",
  "event.category": "web",
  "event.type": "access",
  "request.id": "20c65b9394f4407b900b3558b0b46af8",
  "source.ip": "185.115.7.123",
  "http.request.method": "POST",
  "url.path": "/api/frontend-logs",
  "http.response.status_code": 400,
  "http.request.body.content": "q=1 UnIoN SeLeCt 1 information_schema",
  "user_agent.original": "…"
}
```

### Шаг 4. stdout → journald

Gunicorn пишет в stdout.  
Unit `kernel-ai.service` забирает поток в **journald**.  
Отдельного `app-access.log` для HTTP access нет — журнал сервиса.

### Шаг 5. Filebeat читает и отправляет в Elasticsearch

Основной shipper на app-сервере — **standalone Filebeat** (не zombie Fleet Agent):

- input `journald` (unit `kernel-ai.service`);
- parser `ndjson`;
- output HTTPS → Elasticsearch `:9200`.

### Шаг 6. Ingest / enrichment (колонка 3 схемы)

Для `kernel_ai.http` rename почти не нужен — хук уже написал ECS-имена.

Главное, что делает `index.final_pipeline: kernel_ai_lower`:

| Исходное поле | Enrichment |
|---|---|
| `url.path` | + `kai_lower.path` |
| `http.request.body.content` | + `kai_lower.body` (`union` вместо `UnIoN`) |
| `user_agent.original` | + `kai_lower.ua` |

Именно поэтому правило ловит обфускацию регистром.

Для nginx-документа mapping сильнее (`remote_addr` → `source.ip`,  
`status` → `http.response.status_code`) — pipeline `kernel_ai_nginx`.

### Шаг 7. Elasticsearch индексирует документ

Документ в `filebeat-*` (колонка 4 схемы):
- `event.dataset: kernel_ai.http`
- HTTP-поля
- `kai_lower.*`
- готов к Detection Rules

### Шаг 8. SIEM / Detection Rule: угроза или нет

Kibana Security запускает правило:

**`Web (body): SQL injection in POST body`**

Смысл условия:
- dataset `kernel_ai.http`;
- в `kai_lower.body` есть SQLi-паттерны (`union select`, `or 1=1`, …).

Если совпало:
1. алерт в `.alerts-security.alerts-*`;
2. Slack-поллер (high/critical, tag `kernel-ai`) может отправить digest;
3. аналитик смотрит War Room / Alerts / Discover.

На этом классе событий body-SQLi правило реально срабатывало на проде.

---

## 4. Как ложится на 4-колоночный референс (Figma)

| Колонка референса | Содержание для этой атаки |
|---|---|
| **1. Application / Source** | gunicorn/Flask `kernel-ai-backend`; hooks `before/after_request`; `request.id=20c65b93…` |
| **2. Event Log (raw)** | JSON `http_request` с body `UnIoN SeLeCt` |
| **3. Parsing & Mapping** | Filebeat journald + `kai_lower`: body → `kai_lower.body` |
| **4. ECS Document** | indexed doc в `filebeat-*` → rule body SQLi |

Поток внизу схемы:

```
Attacker HTTPS
  → nginx (edge log, без body)
  → Flask hooks (собирают event_data + mask)
  → JsonLogFormatter (JSON строка)
  → journald
  → Filebeat
  → kai_lower
  → Elasticsearch
  → Detection Rule
  → Alert / Slack
```

Copy-paste для заполнения Figma: `docs/assets/FIGMA_FILL_RING0_ECS_RU.md`  
(обновить полями этой атаки при перерисовке).

---

## 5. Чем это отличается от «бытовой» модели

| Интуиция | Как на ring-0.sh |
|---|---|
| HTTPS попадает на фронт, потом на Flask | HTTPS сначала на **nginx**, потом на Flask. `frontend-logger.js` — отдельный канал браузера |
| Скрипт обнаруживает и пускает в логгер | **каждый** HTTP-ответ автоматически логирует `after_request` |
| Агент маппит всё в ECS | App уже пишет ECS-поля; ingest добавляет `kai_lower.*` |
| SIEM «анализирует» магически | Detection Rule (query/threshold/EQL) по индексу `filebeat-*` |

---

## 6. Два документа на одну атаку (важно для статьи)

Один HTTPS POST даёт **два** SIEM-события разного смысла:

| Слой | Dataset | Body? | Зачем |
|---|---|---|---|
| Edge | `kernel_ai.nginx` | нет | recon, path, flood, method |
| App | `kernel_ai.http` | да (masked) | SQLi/XSS/RCE в POST |

Правило body-SQLi работает **только** по app-слою.  
Без логирования body в Flask эта атака в SIEM была бы «просто POST 400».

---

## 7. Код, который стоит упомянуть в статье

| Файл | Роль |
|---|---|
| `kernel_ai/hooks.py` | захват body, сбор access-события |
| `kernel_ai/logging_setup.py` | `JsonLogFormatter`, `configure_logging` |
| `kernel_ai/logging_helpers.py` | `log_event()` для явных app-событий |
| `deploy/kernel-ai.service` | `LOG_FORMAT=json` |
| `deploy/nginx/kernel-ai-site.conf` | JSON access_log + proxy_pass |
| Ingest `kernel_ai_lower` | lowercase для сигнатур |
| Ingest `kernel_ai_nginx` | nginx-диалект → ECS |

---

## 8. Что показать скриншотами / схемами

1. **ECS 4 колонки** на этом POST (Figma-референс, обновить полями атаки).
2. **Discover** в Kibana: документ `kernel_ai.http` с body `UnIoN`.
3. **Alert** `Web (body): SQL injection in POST body`.
4. Опционально: nginx-твин того же IP/времени без body.
5. Опционально: схема «рождение лога» — `ring0-log-birth-in-app-article.png`.

---

*Документ подготовлен как handoff для раскрытия кейса в статье.  
IP атакующего публичный (сканер), не PII пользователей.*
