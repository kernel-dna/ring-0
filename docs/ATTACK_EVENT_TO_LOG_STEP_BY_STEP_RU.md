# Как событие атаки шаг за шагом превращается в лог

> Живой разбор на [ring-0.sh](https://ring-0.sh): SQL injection в теле POST  
> (`q=1 UnIoN SeLeCt 1 information_schema`, 2026-07-05) проходит путь  
> **запрос → объекты Flask → словарь → LogRecord → JSON-строка → stdout**.
>
> Статья для разработчика и DevOps: не «куда кликнуть в Kibana», а что именно  
> происходит внутри приложения, пока факт атаки ещё не стал документом SIEM.
>
> Схема: ![SQLi → stdout](./assets/ring0-sqli-event-to-logrecord-stdout.png)  
> Figma/SVG: [ring0-sqli-event-to-log-figma.svg](./assets/ring0-sqli-event-to-log-figma.svg)

---

## Зачем дробить на шаги

Многие думают так:

```text
пришла атака → фреймворк «залогировал» → SIEM увидел SQLi
```

На проде это пять разных превращений. Пока вы не прошли их осознанно,  
в Elasticsearch не из чего строить правило.

Главная мысль статьи:

> Лог — это не «магия logging».  
> Это **сериализация факта**, который вы сами собрали из HTTP-запроса.

Атаку «распознаёт» не логгер, а detection rule — уже по готовым полям документа.

---

## Какую атаку ведём через шаги

| Поле | Значение |
|---|---|
| Тип | SQL injection в POST body |
| Когда | 2026-07-05 |
| IP | `185.115.7.123` |
| Запрос | `POST /api/frontend-logs` |
| Body | `q=1 UnIoN SeLeCt 1 information_schema` |
| HTTP status | `400` |
| Dataset в SIEM | `kernel_ai.http` |
| Правило (позже) | Web (body): SQL injection in POST body |

Это прямой HTTPS к API, не клик в UI. JS-фронт в цепочке не участвует.

---

## Шаг 0. До приложения: nginx видит попытку, но не body

Клиент бьёт в `https://ring-0.sh`. Nginx терминирует TLS и проксирует на gunicorn/Flask.

Edge пишет свой JSON access-log (`kernel_ai.nginx`): method, path, status, IP, UA.  
**Тела POST там нет.**

Для нашей атаки nginx-документ полезен как «был POST на `/api/frontend-logs`, 400».  
Строки `UnIoN SeLeCt` в нём нет. Дальше работаем только с app-слоем.

```text
Attacker ──HTTPS──► nginx ──proxy──► Flask :8000
              │
              └── access_log (без body) → позже kernel_ai.nginx
```

---

## Шаг 1. Реальное действие: сырой HTTP

На проводе (упрощённо):

```http
POST /api/frontend-logs HTTP/1.1
Host: ring-0.sh
Content-Type: application/x-www-form-urlencoded
User-Agent: curl/7.81.0

q=1 UnIoN SeLeCt 1 information_schema
```

На этом шаге есть только **факт**: байты запроса.  
Ни `event_data`, ни лога, ни «алерта SQLi» ещё не существует.

Смешанный регистр (`UnIoN` / `SeLeCt`) — типичный обход наивных сигнатур.  
На проде его потом нормализуют в `kai_lower.body` на ingest; в приложении  
в лог уезжает body как есть (после маски секретов).

---

## Шаг 2. Объект запроса во Flask (`request` + `g`)

Gunicorn отдаёт запрос во Flask. Срабатывают хуки из `hooks.py`.

### `before_request` — пока поток тела ещё доступен

```text
g.request_id          ← X-Request-ID или uuid
g.request_started_ns  ← метка времени
g.req_body_content    ← результат _capture_body() (masked text или None)
g.req_body_bytes      ← размер
```

`_capture_body()` на проде:

| Правило | Значение |
|---|---|
| Методы | `POST` / `PUT` / `PATCH` / `DELETE` |
| Чтение | ≤ 64 KiB |
| Типы | json / form / `text/` |
| Секреты | `password`, `pwd`, `token`… → `***MASKED***` |
| В лог | ≤ 2048 символов |
| Ошибки | `try/except` — захват не роняет HTTP |

Важно: **`source.ip` в `g` не кладётся**. IP появится позже, в `after_request`.

### Пока крутится view

Эндпоинт обрабатывает запрос и отвечает, у нас — **400**.  
Access-лога ещё нет: есть объекты в памяти процесса.

### `after_request` — собираем всё для записи

- IP: первый hop из `X-Forwarded-For` или `request.remote_addr`
- status: `response.status_code`
- path, method, UA, query, `request.id`, duration
- body из `g.req_body_content`, если был

Здесь данные всё ещё **Python-объекты**, не строка лога.

---

## Шаг 3. Структурированное событие: словарь `event_data`

Хук собирает обычный `dict` с **плоскими** ECS-подобными ключами  
(так на ring-0.sh пишется в код — не вложенный `{ "url": { "path": … } }` на этом этапе):

```python
event_data = {
    "event.category": "web",
    "event.type": "access",           # не event.action
    "event.dataset": "kernel_ai.http",
    "request.id": "20c65b9394f4407b900b3558b0b46af8",
    "source.ip": "185.115.7.123",
    "http.request.method": "POST",
    "url.path": "/api/frontend-logs",
    "url.query": "",
    "user_agent.original": "curl/7.81.0",
    "http.response.status_code": 400,
    "event.duration": …,
    "http.request.body.content": "q=1 UnIoN SeLeCt 1 information_schema",
}
```

На что обратить внимание:

1. **`event.type: "access"`** — это access-событие, не «тип атаки».  
   Поля «sql_injection» приложение не выставляет.
2. **`http_request` здесь ещё нет** — это будет `message` у логгера на следующем шаге.  
   Поля `event.action` на проде в этом потоке нет.
3. Payload живёт в **`http.request.body.content`**. Без шага 2 этого ключа не будет.

Пока это dict в RAM. SIEM его не видит.

---

## Шаг 4. `LogRecord`: событие входит в Python logging

Вызов в конце `after_request`:

```python
_http_access_logger.info(
    "http_request",
    extra={"event_data": event_data},
)
```

Логгер — канал `kernel_ai.http.access` (не обязательно `__name__`).

Внутри stdlib примерно:

```text
Logger.info(...)
  → makeRecord(...)
  → LogRecord
```

У `LogRecord` появляются:

| Атрибут | Значение |
|---|---|
| `name` | `kernel_ai.http.access` |
| `msg` / message | `http_request` |
| `levelname` | `INFO` |
| `event_data` | тот самый dict (через `extra`) |

Это всё ещё **объект в памяти**. В journald и Elasticsearch он сам не уедет.  
Нужен форматтер и handler.

Цепочка:

```text
LogRecord
  → JsonLogFormatter.format(record)
  → json.dumps(payload) → str
  → StreamHandler.emit → stdout
```

`JsonLogFormatter` (из `logging_setup.py`) делает:

1. базовые поля: `@timestamp`, `log.level`, `message`, `service.name`, `logger.name`;
2. `payload.update(record.event_data)` — мержит ECS-поля в корень;
3. возвращает **одну JSON-строку**.

---

## Шаг 5. JSON-строка в stdout — вот это уже «лог»

На выходе процесса (схематично, плоские ключи как на проде):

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
  "http.request.body.content": "q=1 UnIoN SeLeCt 1 information_schema"
}
```

С этого момента:

- gunicorn пишет в **stdout**;
- systemd unit `kernel-ai.service` забирает поток в **journald**;
- Filebeat читает journald, парсит **ndjson**, шлёт в Elasticsearch;
- ingest (`kai_lower`) добавляет lowercase-копии для сигнатур;
- Detection Rule ищет, например, `union select` в `kai_lower.body`;
- при совпадении появляется **alert**.

Но граница статьи «атака → лог» — именно шаг 5:  
**факт стал одной парсируемой JSON-строкой.**

До шага 5 SIEM не к чему цепляться.  
После шага 5 «лог» уже есть; алерт — отдельная история доставки и правил.

---

## Одна лента: атака → лог

```text
1. HTTP bytes + payload UnIoN SeLeCt
        ↓
2. Flask request / g  (before: body capture; after: IP, status)
        ↓
3. event_data: dict   (плоские ECS-ключи, body внутри)
        ↓
4. LogRecord          (message=http_request, extra=event_data)
        ↓
5. JSON string        (JsonLogFormatter → stdout)
        ↓
   journald → Filebeat → ES document → rule → alert
```

Payload проходит **все** стадии 1→5 в поле body.  
Ни на одном шаге приложение не пишет «detected SQL injection» — оно пишет access.

---

## Что на каком шаге «появляется»

| Шаг | Форма данных | Уже лог? | Уже «атака» для SIEM? |
|---|---|---|---|
| 1. HTTP | байты на сокете | нет | нет |
| 2. Flask | `request` / `g` | нет | нет |
| 3. `event_data` | `dict` | нет | нет (нет интерпретации) |
| 4. `LogRecord` | объект logging | нет | нет |
| 5. JSON stdout | `str` | **да** | ещё нет (нужны агент + rule) |
| ES + rule | document + signal | да | **да** |

---

## Частые путаницы

**«Flask сам залогировал атаку»**  
Flask дал объекты. Словарь и вызов логгера — наш hook.

**«`logger.info` = документ в Kibana»**  
`logger.info` создаёт `LogRecord` и (через форматтер) строку в stdout.  
Документ появляется после Filebeat.

**«В логе должно быть поле attack_type=sqli»**  
На ring-0.sh access-лог сознательно пишет факт. Класс атаки задаёт правило  
по `kai_lower.body` / path / threshold.

**«Хватит nginx»**  
Для этой атаки — нет. Без app body в SIEM останется «POST 400».

**«Плоские ключи vs вложенный ECS»**  
В stdout ключи плоские (`"url.path"`). В Discover/после ingest часть полей  
может выглядеть вложенной; для app-потока ориентируйтесь на то, что пишет хук.

---

## Минимальный чеклист «атака станет логом»

Чтобы такой POST снова превратился в полезную строку:

1. `configure_logging` — JSON в stdout один раз на процесс  
2. `before_request` — `_capture_body` с маской и лимитами  
3. `after_request` — сборка `event_data` + `logger.info(..., extra=...)`  
4. Проверка: `journalctl -u kernel-ai.service` показывает JSON с body  
5. (Дальше) Filebeat + правило по body — уже не «рождение лога», а SIEM

Код на ring-0.sh: `kernel_ai/hooks.py`, `logging_setup.py`,  
`Environment=LOG_FORMAT=json` в `deploy/kernel-ai.service`.

---

## Связанные материалы

| Документ | Когда читать |
|---|---|
| [LOGGING_FOR_SIEM_RULES_RU.md](./LOGGING_FOR_SIEM_RULES_RU.md) | как внедрить логирование с нуля в похожем проекте |
| [EVENT_TO_LOG_PIPELINE_RU.md](./EVENT_TO_LOG_PIPELINE_RU.md) | миф «само залогируется» + чеклист этапов до правила |
| [RING0_ATTACK_LOG_TO_SIEM_RU.md](./assets/RING0_ATTACK_LOG_TO_SIEM_RU.md) | полный handoff кейса 5.07 до алерта |
| [DETECTION_ENGINEERING_ELASTIC_RU.md](./DETECTION_ENGINEERING_ELASTIC_RU.md) | правила, шум, цикл Detection Engineering |
| [ring0-sqli-event-to-log-figma.svg](./assets/ring0-sqli-event-to-log-figma.svg) | редактируемая схема для Figma |

---

*IP атакующего — публичный сканер, не PII пользователей.  
Логгер фиксирует наблюдаемый факт; класс угрозы назначает SIEM.*
