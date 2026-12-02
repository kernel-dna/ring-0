# Как SQL injection превращается в лог (и почему «само» не залогируется)

> Статья-разбор на живом примере [ring-0.sh](https://ring-0.sh):  
> `POST` с `UnIoN SeLeCt` в теле → JSON в journald → документ в Elasticsearch → алерт SIEM.
>
> Дата атаки в ES: **2026-07-05**. Код: `kernel_ai/hooks.py`, `logging_setup.py`,
> `logging_helpers.py`. Полный handoff кейса —
> [RING0_ATTACK_LOG_TO_SIEM_RU.md](./assets/RING0_ATTACK_LOG_TO_SIEM_RU.md).
>
> Как настраивать логирование на похожем стеке, чтобы документы попадали под
> правила: [LOGGING_FOR_SIEM_RULES_RU.md](./LOGGING_FOR_SIEM_RULES_RU.md).
>
> Пошаговый путь «атака → лог» (Habr-тон):  
> [ATTACK_EVENT_TO_LOG_STEP_BY_STEP_RU.md](./ATTACK_EVENT_TO_LOG_STEP_BY_STEP_RU.md).

---

## TL;DR

Написали JS-фронт и Python-бэк — **запрос обработается**.  
**Структурированный лог с телом POST, из которого SIEM ловит SQLi, сам не появится.**

Нужно явно пройти этапы:

1. поймать HTTP и (для body-атак) **прочитать/замаскировать тело**;
2. собрать словарь полей (`event_data`);
3. прогнать через Python `logging` → `LogRecord` → JSON-форматтер → **строку** в stdout;
4. доставить строку агентом в Elasticsearch;
5. написать detection rule по полям документа.

Лог для SIEM — это не «магия фреймворка».  
Это **сериализация согласованного объекта в одну JSON-строку**.

---

## 1. Миф: «фреймворк сам залогирует атаку»

Интуитивная картина часто такая:

```text
Атакующий → мой фронт → мой бэк → «система логирования» → SIEM увидел SQLi
```

Проблемы этой картины:

| Ожидание | Реальность |
|---|---|
| Flask/Django «сами пишут access с body» | Нет. Из коробки — в лучшем случае текстовый debug/access без ECS и без тела |
| JS на странице участвует в каждой атаке | Нет. Прямой `curl`/сканер бьёт в API, минуя UI |
| nginx-лог = всё нужное для веб-SIEM | Нет. Типичный access **не содержит POST body** |
| `import logging` уже «логирование для SIEM» | Нет. Модуль есть, handler/format/поля — ваши |
| SIEM «анализирует трафик» | Нет. SIEM ищет по **полям документов**, которые вы туда положили |

Короткий ответ на главный вопрос статьи:

> Если просто написать фронт и бэк — **оно само в SIEM как детектируемое событие не залогируется.**  
> Нужно прошить этапы ниже. Часть — один раз (middleware), часть — инфраструктура, часть — правило.

---

## 2. Какая атака разбираем

Живой хит с прода ring-0.sh (не синтетика):

| Поле | Значение |
|---|---|
| Тип | SQL injection в теле POST |
| IP | `185.115.7.123` |
| Запрос | `POST /api/frontend-logs` |
| Body | `q=1 UnIoN SeLeCt 1 information_schema` |
| HTTP status | `400` |
| `request.id` | `20c65b9394f4407b900b3558b0b46af8` |
| Dataset | `kernel_ai.http` |
| Правило | **Web (body): SQL injection in POST body** |

Почему пример удобный:

- payload сидит в **body**, а не только в path;
- есть обфускация регистром (`UnIoN` / `SeLeCt`) — без lowercase-нормализации правило слепнет;
- на соседнем хите того же IP видно маскирование (`pwd=***MASKED***`);
- видно полный путь «руки разработчика → агент → правило».

Схема кейса (атака → SIEM):

![Кейс 5.07: SQLi в POST body → SIEM](./assets/ring0-attack-case-2026-07-05-sqli-body.png)

Схема внутри процесса (payload → Request → event_data → LogRecord → JSON → stdout):

![SQLi: от действия к JSON в stdout](./assets/ring0-sqli-event-to-logrecord-stdout.png)

Редактируемо в Figma: [`ring0-sqli-event-to-log-figma.svg`](./assets/ring0-sqli-event-to-log-figma.svg)  
(как импортировать — [`FIGMA_IMPORT_RU.md`](./assets/FIGMA_IMPORT_RU.md), fill — [`FIGMA_FILL_RING0_SQLI_EVENT_TO_LOG_RU.md`](./assets/FIGMA_FILL_RING0_SQLI_EVENT_TO_LOG_RU.md)).

Важно: путь `/api/frontend-logs` — это **API бэкенда**.  
Атакующий не обязан открывать UI и не обязан вызывать `frontendLogger`.  
Это обычный HTTPS POST на origin.

---

## 3. Что будет, если «просто написать JS + Flask»

Представим минимальный стек без observability-слоя ring-0.sh.

| Компонент | Что получите «из коробки» | Хватит ли для body-SQLi? |
|---|---|---|
| Браузерный JS | Ничего про чужой `curl` | Нет |
| Flask view | Обработает POST, вернёт 400/200 | Обработка ≠ лог |
| `print` / дефолтный logging | Случайный текст в консоль | Нет стабильных полей |
| nginx access (если есть) | method, path, status, IP | **Body нет** → SQLi невидима |
| Elasticsearch | Пусто, пока нет shipper | — |
| Detection rule | Не на чем сработать | — |

Итог: атака **может «отбить» 400**, а в SIEM вы увидите в лучшем случае
«POST /api/… 400» без строки `union select`. Для детекта инъекции в теле
этого недостаточно.

---

## 4. Какие этапы нужно прошить руками

Ниже — чеклист именно для класса атак «SQLi/XSS/RCE-признаки в POST body».

### Этап 0. Edge-лог (полезно, но не заменяет app)

**Кто пишет:** nginx (конфиг), не Flask.

**Что даёт:** факт запроса — IP, method, path, status, UA.  
Dataset на ring-0.sh: `kernel_ai.nginx`.

**Чего не даёт:** тела POST.

Для нашей атаки nginx-документ — «был POST на `/api/frontend-logs`, status 400».  
Правило body-SQLi по нему **не работает**.

Писать руками: `access_log` в JSON, Filebeat на файл, ingest `kernel_ai_nginx`
(rename `remote_addr` → `source.ip` и т.д.).

### Этап 1. Один раз настроить JSON-логирование процесса

Flask не включает SIEM-формат сам. На ring-0.sh:

```python
# при создании app
configure_logging(app)  # StreamHandler + JsonLogFormatter → stdout
register_hooks(app)     # before/after_request
```

systemd задаёт:

```ini
Environment=LOG_FORMAT=json
Environment=LOG_SERVICE_NAME=kernel-ai-backend
```

Без этого даже идеальный `event_data` может уехать «человеческой» строкой,
которую Filebeat не разложит по полям.

### Этап 2. Middleware: захват body (критично для SQLi)

**Пишете вы.** На ring-0.sh — `before_request` + `_capture_body()`.

Пока поток тела ещё не съеден вьюхой:

- читаем body только для `POST/PUT/PATCH/DELETE`;
- ограничиваем размер (≤ 64 KiB);
- берём только text/json/form;
- маскируем секреты (`password`, `pwd`, `token`, … → `***MASKED***`);
- обрезаем то, что уйдёт в лог (≤ 2048 символов);
- любая ошибка захвата → `None`, запрос **не падает**.

Без этапа 2 в логе не будет:

```text
http.request.body.content = "q=1 UnIoN SeLeCt 1 information_schema"
```

и дальше не из чего строить правило.

> Маскирование — не «приятный бонус».  
> Это условие, при котором body вообще можно слать в Elasticsearch.

### Этап 3. Middleware: сборка `event_data` на каждый ответ

**Пишете вы.** На ring-0.sh — `after_request`.

Из объектов Flask (`request`, `response`, `g`) собирается обычный Python-`dict`:

```python
event_data = {
    "event.category": "web",
    "event.type": "access",
    "event.dataset": "kernel_ai.http",
    "request.id": request_id,
    "source.ip": source_ip,
    "http.request.method": request.method,
    "url.path": request.path,
    "url.query": ...,
    "user_agent.original": ...,
    "http.response.status_code": response.status_code,
    "event.duration": duration_ns,
}
if body_content:
    event_data["http.request.body.content"] = body_content  # уже masked

_http_access_logger.info("http_request", extra={"event_data": event_data})
```

Здесь важная развилка:

| Автоматически (один hook на всё приложение) | Явно в бизнес-коде (`log_event`) |
|---|---|
| каждый HTTP: method, path, status, latency, body | login_failed, access_denied, payout_rejected… |
| не надо дублировать в каждом view | middleware **не знает** смысл решения |

Для SQLi в POST достаточно hook’а.  
Отдельный `log_event("sqli_detected")` в приложении **не нужен** —
обнаружение делает SIEM-правило по уже записанному body.

### Этап 4. Сериализация: dict → LogRecord → JSON-строка

Это стандартный Python `logging`, не отдельный SDK.

```text
logger.info("http_request", extra={"event_data": event_data})
    ↓
Logger.makeRecord()     → объект LogRecord
    ↓                     (на нём атрибут record.event_data = dict)
JsonLogFormatter.format()
    ↓
json.dumps(payload)     → str  (одна JSON-строка)
    ↓
StreamHandler.emit()    → stdout
```

`JsonLogFormatter` делает roughly:

```python
payload = {
    "@timestamp": ...,
    "log.level": record.levelname.lower(),
    "message": record.getMessage(),      # "http_request"
    "service.name": "kernel-ai-backend",
    "logger.name": record.name,
}
payload.update(record.event_data)        # merge ECS в корень
return json.dumps(payload, ensure_ascii=True)
```

До `json.dumps` SIEM ещё не существует: в памяти процессa лежит dict/объект.  
После `emit` наружу уходит **строка**. Именно со строкой дальше работает агент.

### Этап 5. Доставка: stdout → journald → Filebeat → ES

**Инфраструктура, тоже руками**, просто не в Flask-view.

На ring-0.sh:

- gunicorn пишет в stdout;
- systemd unit `kernel-ai.service` → **journald**;
- standalone Filebeat: input `journald` + parser `ndjson` → Elasticsearch.

Пока агента нет, JSON-строки крутятся только на хосте.  
Документа в индексе нет — правила цепляться не к чему.

### Этап 6. Нормализация под сигнатуры

App уже пишет плоские ECS-ключи (`url.path`, `http.request.body.content`).  
Ingest добавляет lowercase-копии:

| Исходное поле | Enrichment |
|---|---|
| `http.request.body.content` | `kai_lower.body` (`union` вместо `UnIoN`) |
| `url.path` | `kai_lower.path` |
| `user_agent.original` | `kai_lower.ua` |

Без этого правило вида `*union*select*` легко обходится `UnIoN SeLeCt`.

### Этап 7. Detection rule

Даже идеальный документ молчит, пока нет правила.

Смысл **Web (body): SQL injection in POST body**:

- `event.dataset: kernel_ai.http`;
- в `kai_lower.body` — паттерны вроде `union select`, `or 1=1`, …

Совпадение → алерт в Security → (опционально) Slack digest.

---

## 5. Сквозной путь атаки 5.07 одной лентой

```text
Attacker
  POST /api/frontend-logs
  body: q=1 UnIoN SeLeCt 1 information_schema
        │
        ▼
┌─ nginx ──────────────────────────────────────────┐
│ TLS, proxy на 127.0.0.1:8000                     │
│ JSON access_log → later: kernel_ai.nginx         │
│ (method/path/status/IP — БЕЗ body)               │
└──────────────────────┬───────────────────────────┘
                       ▼
┌─ Flask hooks (пишем мы) ─────────────────────────┐
│ before_request: request.id + capture/mask body   │
│ view: отвечает 400                               │
│ after_request: event_data dict                   │
│ logger.info(..., extra={event_data})             │
│   → LogRecord → JsonLogFormatter → JSON str      │
└──────────────────────┬───────────────────────────┘
                       ▼
              stdout → journald
                       ▼
              Filebeat (ndjson)
                       ▼
              kai_lower.body = "... union select ..."
                       ▼
              Elasticsearch document (kernel_ai.http)
                       ▼
              Rule: Web (body) SQL injection
                       ▼
              Alert
```

Один HTTPS POST даёт **два** смысла в SIEM:

| Слой | Dataset | Body | Что закрывает |
|---|---|---|---|
| Edge | `kernel_ai.nginx` | нет | recon, path, flood |
| App | `kernel_ai.http` | да (masked) | SQLi/XSS-признаки в POST |

Body-SQLi живёт только во второй строке.  
Выключили hook с body — атака деградирует до «просто POST 400».

---

## 6. Две цепочки, которые нельзя смешивать

### A. Смысл события (что логируем)

```text
HTTP bytes
  → Flask Request / Response / g
  → event_data: dict          ← собрали мы
  → LogRecord
  → JSON string
  → (агент) ES document
```

Flask **не создаёт** `event_data`.  
Он даёт объекты запроса; словарь с ECS-полями собирает наш код.

### B. Механика `logging` (как уезжает на stdout)

```text
logger.info(...)
  → makeRecord() → LogRecord
  → Formatter.format()
  → json.dumps → str
  → Handler.emit → stdout
```

Многие останавливаются на «вызвали `logger.info()`».  
Для SIEM важно другое: **вызвали → получилась одна парсируемая JSON-строка
с нужными ключами**.

---

## 7. Где фронт, а где нет

На ring-0.sh есть `window.frontendLogger` — отдельный канал:

- ошибки браузера (`window.error`, `unhandledrejection`);
- явные `frontendLogger.info/warn` из UI;
- доставка на бэкенд (в т.ч. `/api/frontend-logs`).

Это **не** путь атаки 5.07.  
Сканер ударил в API напрямую. Залогировал его **backend access-hook**,  
потому что любой HTTP-ответ проходит `after_request`.

Правило размещения:

| Слой | Что логировать |
|---|---|
| Hook / middleware | одинаковые факты всех запросов: method, path, status, body, latency |
| Business / `log_event` | security decision: deny, login_failed, role_changed… |
| Frontend logger | UX/ошибки клиента, не замена server access-лога |
| Edge nginx | попытки и разведка без body |

**Не нужно** логировать каждую функцию и каждый helper.  
Нужно гарантировать, что **класс событий, на котором стоит детект**,
вообще попадает в индекс стабильными полями.

---

## 8. Минимальный чеклист «чтобы body-SQLi стала видна»

Если строите похожий контур с нуля:

- [ ] JSON access на edge (опционально, без body)
- [ ] `configure_logging`: JSON в stdout процесса приложения
- [ ] `before_request`: безопасный захват + маска body
- [ ] `after_request`: `event_data` + `logger.info(..., extra=...)`
- [ ] Filebeat/agent читает journald или файл и шлёт в ES
- [ ] lowercase/normalize для body/path/UA (`kai_lower.*` или аналог)
- [ ] Detection rule по dataset + body-паттернам
- [ ] Проверка на живом POST с `UnIoN SeLeCt` (и соседний с `pwd=...`)

Пока не закрыты пункты с body и правилом — «SIEM веб-атак» для POST-инъекций
ещё нет, даже если Kibana уже установлена.

---

## 9. Сырой лог, который должен получиться

Схематично то, что уехало в journald после атаки 5.07:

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

Обратите внимание:

- status `400` ≠ «детект свершился»; детект — это уже rule по document;
- `UnIoN` в сыром поле нормален; правило смотрит на `kai_lower.body`;
- это **строка JSON**, не Python-dict и ещё не «документ Kibana» —
  документ появится после Filebeat.

---

## 10. Главная мысль

> Написать приложение и «поставить Elastic» недостаточно.  
> Атака становится видимой только там, где вы **осознанно сериализовали факт**  
> (для SQLi — method/path/status **и** masked body) в стабильные поля,  
> доставили их агентом и повесили правило.

Цепочка одной фразой:

```text
HTTP request
  → объекты Flask
  → event_data (dict)     ← руками / hook
  → LogRecord             ← stdlib logging
  → JSON string           ← JsonLogFormatter
  → journald / Filebeat
  → ES document
  → detection rule
  → alert
```

Лог — не отдельная сущность «рядом с кодом».  
Лог — **результат сериализации**.  
SQLi в SIEM появляется только если эта сериализация включает тело запроса.

---

## Связанные материалы

| Файл | Зачем |
|---|---|
| [RING0_ATTACK_LOG_TO_SIEM_RU.md](./assets/RING0_ATTACK_LOG_TO_SIEM_RU.md) | подробный handoff кейса 5.07 |
| [ring0-attack-case-2026-07-05-sqli-body.png](./assets/ring0-attack-case-2026-07-05-sqli-body.png) | схема для статьи |
| [LOGGING_FOR_SIEM_RULES_RU.md](./LOGGING_FOR_SIEM_RULES_RU.md) | настройка логов под SIEM-правила |
| [DETECTION_ENGINEERING_ELASTIC_RU.md](./DETECTION_ENGINEERING_ELASTIC_RU.md) | широкая статья: шум, правила, DE-цикл |
| [RING0_ATTACK_LFI_2026-07-16_RU.md](./assets/RING0_ATTACK_LFI_2026-07-16_RU.md) | контраст: edge/LFI без body |
| `kernel_ai/hooks.py` | захват body + access `event_data` |
| `kernel_ai/logging_setup.py` | `JsonLogFormatter` |
| `kernel_ai/logging_helpers.py` | явные `log_event()` |

*IP атакующего — публичный сканер, не PII пользователей.*
