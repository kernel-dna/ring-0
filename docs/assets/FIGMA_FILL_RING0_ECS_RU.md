# Figma: заполнение шаблона ECS-маппинга данными ring-0.sh

Шаблон тот же (4 колонки + легенда + поток + польза).
Ниже — **проверенные по коду и живому ES** тексты для вставки.
Источник: `hooks.py`, `logging_setup.py`, `kernel-ai.service`, pipeline `kernel_ai_lower`,
событие `request.id=0c7f2be5…` от 2026-07-17.

> Для статьи про SIEM/DE это правильный пример: не login (его на ring-0.sh нет),
> а **HTTP access + masked body** — то, на чём живут правила `Web (body):*`.

---

## Заголовок

**Как событие (event log) мапится в поля Elastic ECS**  
**Пример: HTTP access ring-0.sh (`event.dataset = kernel_ai.http`)**

---

## 1. Application / Source

**Карточка приложения**
- Приложение: **gunicorn / Flask** (`kernel_ai.webapp:app`)
- Сервис: **kernel-ai-backend**
- Хост: **ring-0.sh** (upstream `127.0.0.1:8000`)
- Генерирует событие: `after_request` → logger `kernel_ai.http.access`

**Контекст генерации**
```
request.id: 0c7f2be568754aa39ae822a79c24fd2c
LOG_FORMAT: json
LOG_SERVICE_NAME: kernel-ai-backend
Environment: production
hooks: before_request (body+id) / after_request (ECS event)
delivery: stdout → journald (unit kernel-ai.service)
```

---

## 2. Event Log (raw) — JSON из приложения

Это **реальный** вид строки в journald (поля уже почти ECS — так пишет хук):

```json
{
  "@timestamp": "2026-07-17T06:05:54.000Z",
  "log.level": "info",
  "message": "http_request",
  "service.name": "kernel-ai-backend",
  "logger.name": "kernel_ai.http.access",
  "event.category": "web",
  "event.type": "access",
  "event.dataset": "kernel_ai.http",
  "request.id": "0c7f2be568754aa39ae822a79c24fd2c",
  "source.ip": "149.3.36.8",
  "http.request.method": "POST",
  "http.version": "HTTP/1.1",
  "host.name": "ring-0.sh",
  "url.path": "/api/frontend-logs",
  "url.query": "",
  "user_agent.original": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) … Chrome/150",
  "http.response.status_code": 200,
  "http.request.body.content": "{\"events\":[{\"message\":\"frontend-logger initialized\",\"sessionId\":\"***MASKED***\",…}]}",
  "http.request.body.bytes": 337,
  "event.duration": 585350,
  "service.environment": "production"
}
```

**Важно для подписи под колонкой 2:**  
секрет `sessionId` уже `***MASKED***` в приложении — до Filebeat/SIEM.

---

## 3. Parsing & Mapping — что реально делает ingest

На ring-0.sh app-лог **не** «переименовывает user_id→user.id» как в auth-примере:
хук пишет ECS-имена сразу. Колонка 3 = **доставка + enrichment**:

| Из raw / код | Что происходит | Результат |
|---|---|---|
| JSON stdout | Filebeat `journald` + `ndjson` | поля документа |
| `url.path` | `final_pipeline: kernel_ai_lower` | + `kai_lower.path` |
| `url.query` | lowercase copy | + `kai_lower.query` |
| `user_agent.original` | lowercase copy | + `kai_lower.ua` |
| `http.request.body.content` | lowercase copy | + `kai_lower.body` |
| (уже в коде) `event.dataset` | без rename | `kernel_ai.http` |
| (уже в коде) `source.ip` | XFF first hop в хуке | готов к правилам |

Подзаголовок колонки 3:  
**Filebeat journald → final_pipeline `kernel_ai_lower` (анти-обфускация регистром)**

Сноска мелким:  
*Параллельный edge-поток: nginx `json_analytics` → pipeline `kernel_ai_nginx` → `kernel_ai.nginx` (без body).*

---

## 4. Elastic ECS Document (indexed)

Как видно в Discover / ES|QL после ingest (плоские ключи + enrichment):

```json
{
  "@timestamp": "2026-07-17T06:05:54.000Z",
  "log.level": "info",
  "message": "http_request",
  "event.dataset": "kernel_ai.http",
  "event.category": "web",
  "event.type": "access",
  "event.duration": 585350,
  "service.name": "kernel-ai-backend",
  "host.name": "ring-0.sh",
  "request.id": "0c7f2be568754aa39ae822a79c24fd2c",
  "source.ip": "149.3.36.8",
  "http.request.method": "POST",
  "http.response.status_code": 200,
  "http.request.body.content": "{… sessionId\":\"***MASKED***\" …}",
  "http.request.body.bytes": 337,
  "url.path": "/api/frontend-logs",
  "user_agent.original": "Mozilla/5.0 … Chrome/150",
  "kai_lower": {
    "path": "/api/frontend-logs",
    "ua": "mozilla/5.0 … chrome/150…",
    "body": "{… \"sessionid\": \"***masked***\" …}"
  }
}
```

Подпись:  
**Документ в `filebeat-*` — готов к Detection Rules (`Web (body):*`, threshold, EQL).**

---

## Категории ECS (правая легенда) — для ring-0 HTTP

| Бейдж | Смысл на ring-0.sh |
|---|---|
| `@timestamp` | Время события |
| `log.*` | Уровень (`info`) |
| `event.*` | dataset / category / type / duration |
| `message` | `http_request` |
| `source.*` | Клиентский IP (из XFF) |
| `url.*` | path / query |
| `http.*` | method, status, **body** (masked) |
| `user_agent.*` | UA клиента |
| `request.id` | Корреляция с `X-Request-ID` |
| `service.*` | `kernel-ai-backend` |
| `kai_lower.*` | lowercase для сигнатур (`*union*`, `*jndi*`) |
| `host.*` | `ring-0.sh` |

Убрать с auth-шаблона (на ring-0 HTTP access нет):  
`user.*`, `authentication.*`, `session.*` как auth-сессия, `trace.*`/`span.*`  
(если нет OpenTelemetry в этом потоке).

---

## Поток обработки (низ)

1. **gunicorn/Flask** — хук собирает ECS-событие (+ mask body)  
2. **JSON в stdout** → **journald** (`kernel-ai.service`)  
3. **Filebeat** (input `journald`, parser `ndjson`)  
4. **Ingest** — `index.final_pipeline: kernel_ai_lower`  
5. **Elasticsearch** — индекс `filebeat-*`  
6. **Kibana Detections / War Room / Slack** (high/critical)

---

## Польза маппинга (чекбокс)

- Единый формат для nginx + app + auth + host (`event.dataset`)
- Поиск/фильтры в Kibana без «диалекта» каждого логгера
- Совместимость с Elastic Security (Detection Rules)
- `kai_lower.*` → правила не ломаются на `UnIoN` / `JnDi`
- Маскирование секретов до SIEM → можно логировать body для детекта
- Корреляция по `source.ip` / `request.id` / EQL между dataset'ами

---

## Опциональная врезка (если места мало — сноска)

**Твин на edge (тот же HTTPS, другой документ):**

| nginx raw | → ECS (`kernel_ai_nginx`) |
|---|---|
| `remote_addr` / XFF | `source.ip` |
| `request_method` | `http.request.method` |
| `request_uri` | `url.path` (+ query) |
| `status` | `http.response.status_code` |
| `http_user_agent` | `user_agent.original` |
| — | `event.dataset: kernel_ai.nginx` + geoip |

Живой пример: `GET /.env` → 404, IP `80.96.70.29`, country `RO`.  
Тела POST на edge **нет** — поэтому нужен второй документ `kernel_ai.http`.

---

## Файлы рядом

| Файл | Назначение |
|---|---|
| `ring0-ecs-http-figma-fill.svg` | вектор для Place/drag в Figma |
| `ring0-ecs-mapping-http-article.png` | растр для статьи (Habr) |
| `ecs-mapping-login-figma.svg` | старый auth-шаблон (другой проект) |
