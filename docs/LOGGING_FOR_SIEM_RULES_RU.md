# Нет логов в приложении: что добавить в код, чтобы события стали логами

> Статья для разработчика или DevOps, который **сам ещё не настраивал
> логирование**. Стек как у [ring-0.sh](https://ring-0.sh): JS-фронт, Python-бэкенд
> (Flask/gunicorn), nginx спереди. Приложение уже работает, но «логов для
> безопасности / SIEM» нет — или есть только `print` и случайный текст в консоли.
>
> Цель текста: понять, **что именно дописать в код и конфиг**, чтобы факт
> (HTTP-запрос, ошибка, отказ в доступе) превратился в **структурированный лог**,
> который потом сможет прочитать SIEM.
>
> Глубже про механику SQLi → алерт: [EVENT_TO_LOG_PIPELINE_RU.md](./EVENT_TO_LOG_PIPELINE_RU.md).  
> Пошагово атака → лог: [ATTACK_EVENT_TO_LOG_STEP_BY_STEP_RU.md](./ATTACK_EVENT_TO_LOG_STEP_BY_STEP_RU.md).  
> Полный Elastic setup: [SIEM_WEBAPP_GUIDE_RU.md](./SIEM_WEBAPP_GUIDE_RU.md).

---

## TL;DR

Приложение **не пишет логи само**, просто потому что у вас есть JS и Python.
Запрос обрабатывается — да. Запись «вот что произошло, вот поля» — только если
вы это заложили.

Минимально нужно три вещи в коде/процессе:

1. **Настроить логгер один раз** — вывод в stdout одной JSON-строкой на событие.
2. **В точках событий собирать словарь полей** и вызывать логгер
   (для HTTP — один middleware/hook на всё приложение, не в каждой функции).
3. **Договориться об именах полей** (`source.ip`, `url.path`, `event.dataset`…),
   чтобы потом правило SIEM могло их найти.

Фронт сам на диск сервера не пишет: он **шлёт событие на бэкенд**, а бэкенд уже
логирует. Nginx — отдельный полезный слой, но **без тела POST**; для SQLi в body
нужен именно app-лог.

---

## 0. Полный цикл с нуля: «проект без логов → залогировали»

Представьте: у вас уже есть приложение как ring-0.sh — JS, Flask, nginx —
но **логирования нет** (или только `print`). Ниже — порядок действий новичка,
буквально «что создать и куда вставить».

### День 0. Что есть и чего нет

Есть:

- `webapp.py` с `create_app()` и роутами;
- хендлеры API;
- фронт в `static/js/`;
- процесс под gunicorn/systemd.

Нет:

- JSON-логов в journald;
- access-событий на каждый HTTP;
- полей `source.ip` / `url.path` / body для SIEM.

Библиотеку ставить через `pip` **не нужно**: в Python уже есть `logging`.
Мы пишем тонкую обвязку вокруг него.

### Шаг 1. Импорт — это не «подключить SDK»

В любом файле, где будете писать или настраивать логи:

```python
import logging
```

Это стандартная библиотека Python (как `json`, `os`).  
Отдельный пакет «для SIEM» на этом этапе не обязателен.

Дальше различайте два действия:

1. **Настроить** систему логирования процесса — **один раз**.
2. **Взять канал** `getLogger` и вызвать `.info()` — там, где есть событие.

### Шаг 2. Создайте файл настройки `logging_setup.py`

Новый файл в пакете приложения (у нас `kernel_ai/logging_setup.py`).

В нём две вещи:

**а) Форматтер** — превращает запись лога в одну JSON-строку:

```python
import json
import logging
from datetime import datetime, timezone

class JsonLogFormatter(logging.Formatter):
    def __init__(self, service_name: str):
        super().__init__()
        self._service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "log.level": record.levelname.lower(),
            "message": record.getMessage(),
            "service.name": self._service_name,
            "logger.name": record.name,
        }
        # наши поля для SIEM приезжают сюда через extra={"event_data": {...}}
        event_data = getattr(record, "event_data", None)
        if isinstance(event_data, dict):
            payload.update(event_data)
        return json.dumps(payload, ensure_ascii=True)
```

**б) Функция «включить логирование»** — один раз на процесс:

```python
def configure_logging(app) -> None:
    root = logging.getLogger()                    # корневой логгер процесса
    root.setLevel(logging.INFO)

    handler = logging.StreamHandler()             # писать в stdout
    handler.setFormatter(
        JsonLogFormatter(service_name="myapp-backend")
    )
    root.addHandler(handler)
```

Смысл: любой последующий `logger.info(...)` из любого модуля уедет в stdout
как JSON (gunicorn/systemd заберёт это в journald).

### Шаг 3. Вызовите настройку при старте приложения

В `create_app()` / фабрике Flask — **один раз**, рядом с созданием `app`:

```python
from myapp.logging_setup import configure_logging
from myapp.hooks import register_hooks  # появится на шаге 5

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    configure_logging(app)   # ← включили JSON-логирование процесса
    register_hooks(app)      # ← включили HTTP access (шаг 5)
    # ... роуты ...
    return app
```

Пока вы **не** вызываете `configure_logging`, `getLogger` в файлах почти бесполезен:
канал есть, а «куда писать и в каком формате» — не настроено.

### Шаг 4. В модулях: канал `getLogger`, не новая настройка

Там, где будете писать **явные** события (старт приложения, login failed…),
вверху файла:

```python
import logging

logger = logging.getLogger(__name__)
```

`__name__` станет именем канала, например `myapp.webapp` или `myapp.services.auth`.
Это удобно читать потом в поле `logger.name`.

Первая проверка, что конвейер жив — в `create_app()` после `configure_logging`:

```python
logger = logging.getLogger(__name__)
logger.info("app_startup")  # пока без event_data — уже должна быть JSON-строка
```

Запустите приложение и посмотрите stdout / journal:

```bash
journalctl -u myapp.service -n 20 --no-pager
# ожидаете строку вида:
# {"@timestamp":"...","log.level":"info","message":"app_startup",...}
```

Если JSON виден — **базовый цикл уже работает**:  
import → configure → getLogger → info → stdout.

### Шаг 5. Главный объём: HTTP access одним hook (не в каждом route)

Создайте `hooks.py`. Здесь рождается 90% полезных веб-логов.

```python
import logging
from flask import request, g, current_app

# отдельный канал именно для access (не __name__, а явное имя)
_http_access_logger = logging.getLogger("myapp.http.access")

def register_hooks(app):
    @app.before_request
    def before():
        g.request_id = ...          # uuid или X-Request-ID
        g.req_body_content = ...    # опционально: masked body (шаг 6)

    @app.after_request
    def after(response):
        event_data = {
            "event.dataset": "myapp.http",
            "event.category": "web",
            "event.type": "access",
            "request.id": g.request_id,
            "source.ip": ...,
            "http.request.method": request.method,
            "url.path": request.path,
            "url.query": ...,
            "user_agent.original": request.headers.get("User-Agent"),
            "http.response.status_code": response.status_code,
        }
        if getattr(g, "req_body_content", None):
            event_data["http.request.body.content"] = g.req_body_content

        _http_access_logger.info(
            "http_request",
            extra={"event_data": event_data},  # ← поля уедут в JSON
        )
        return response
```

Не добавляйте такой блок в каждый `@app.route`.  
Один `register_hooks(app)` покрывает все запросы.

Проверка:

```bash
curl -sS http://127.0.0.1:8000/api/health
journalctl -u myapp.service -n 5 --no-pager
# ищите "http_request" и url.path / status
```

### Шаг 6. Тело POST (если нужны атаки вроде SQLi)

В том же `before_request` безопасно читаете body (лимит, text/json/form, маска
паролей) и кладёте в `g`. В `after_request` добавляете в `event_data`.

Без этого шага SIEM увидит «POST /api/... 400», но не строку `UnIoN SeLeCt`.

### Шаг 7. Обёртка `log_event` для точечных решений

Создайте `logging_helpers.py` — чтобы не копировать `extra={"event_data": ...}`:

```python
def log_event(logger, level, message, *, event_dataset=None, event_data=None, ...):
    payload = dict(event_data or {})
    if event_dataset:
        payload["event.dataset"] = event_dataset
    # + sanitize секретов, + request.id из flask.g
    logger.log(level, message, extra={"event_data": payload})
```

Использование — **только рядом с решением**, не в каждом хелпере:

```python
# services/auth.py
import logging
from myapp.logging_helpers import log_event

logger = logging.getLogger(__name__)

def login(...):
    if bad_password:
        log_event(
            logger,
            "WARNING",
            "login_failed",
            event_dataset="myapp.auth",
            event_data={"user.name": username, "reason": "bad_password"},
        )
        return deny
```

### Шаг 8. Переменные окружения процесса

В systemd unit / docker:

```ini
Environment=LOG_FORMAT=json
Environment=LOG_LEVEL=INFO
Environment=LOG_SERVICE_NAME=myapp-backend
```

`configure_logging` читает их из `app.config` (куда вы пробросили env).  
Так в проде всегда JSON, локально при желании можно `LOG_FORMAT=text`.

### Шаг 9. Карта файлов после «залогировали»

```text
myapp/
  logging_setup.py      ← JsonLogFormatter + configure_logging   (шаги 2–3)
  logging_helpers.py    ← log_event()                            (шаг 7)
  hooks.py              ← before/after_request + access info     (шаги 5–6)
  webapp.py             ← configure_logging(); register_hooks()  (шаг 3)
  services/auth.py      ← getLogger + log_event при fail         (шаг 7)
  api/*.py              ← чаще без логов: access уже пишет hook
```

Цикл одной строкой:

```text
import logging
  → configure_logging() один раз
  → getLogger(...) в нужных модулях
  → .info / log_event в hook или у решения
  → JSON в stdout
  → journald
  → (позже) Filebeat → Elasticsearch → правило SIEM
```

### Шаг 10. Что делать потом (уже не «код приложения»)

Когда JSON стабильно виден в `journalctl`:

1. Filebeat читает journald unit приложения;
2. в Elasticsearch появляются документы с полями;
3. пишете detection rule по `event.dataset` + `url.path` / body;
4. опционально: nginx JSON access, JS `frontendLogger` → API.

Новичок часто начинает с Kibana — и не понимает, почему правил нет.  
Правильный порядок: **сначала шаги 1–9 в коде**, потом агент и правила.

### Чеклист «проект залогирован»

- [ ] Есть `logging_setup.py`, в `create_app` вызывается `configure_logging`
- [ ] `journalctl` показывает JSON, не голый текст
- [ ] Есть `hooks.py` + `register_hooks` — на каждый HTTP есть `http_request`
- [ ] В access есть `event.dataset`, `source.ip`, `url.path`, `status`
- [ ] (для веб-атак) body маскируется и попадает в лог
- [ ] `getLogger` только в модулях с явными событиями; не в каждом файле
- [ ] View/handlers не дублируют access-лог

---

## 1. Стартовая точка: «есть приложение, логов нет»

Типичная картина:

- есть UI на JS;
- есть API на Python;
- nginx проксирует HTTPS;
- в проде смотрите `journalctl` / docker logs и видите либо пусто, либо строки вида
  `127.0.0.1 - - [..] "GET / HTTP/1.1" 200`.

Такой текст **сложно** превратить в правило «в теле POST был SQL injection».
SIEM (и человек) хочет не простыню, а документ с полями:

```json
{
  "event.dataset": "myapp.http",
  "source.ip": "185.115.7.123",
  "http.request.method": "POST",
  "url.path": "/api/frontend-logs",
  "http.response.status_code": 400,
  "http.request.body.content": "q=1 UnIoN SeLeCt 1 information_schema"
}
```

Задача логирования: **взять факт из рантайма и сериализовать его в такую строку**.

```text
Событие в приложении          Вы добавляете                 На выходе процесса
─────────────────────         ─────────────                 ──────────────────
HTTP Request / Response  →    словарь полей + logger   →    одна JSON-строка
ошибка JS в браузере     →    send на API + запись     →    JSON-строка / файл
login failed             →    явный log_event(...)     →    JSON-строка
```

Пока словаря и вызова логгера нет — **интерпретировать нечего**. Нечему стать логом.

---

## 2. Главная идея простыми словами

### Что такое «лог» здесь

Не «магический модуль фреймворка», а:

> обычный объект/словарь с полями → стандартный Python `logging` →
> форматтер делает JSON → строка уходит в stdout → (потом) агент кладёт в SIEM.

### Чего Flask и JS не делают за вас

| Есть «из коробки» | Нет «из коробки» |
|---|---|
| Обработка HTTP, роутинг, 400/200 | Access-лог в ECS с телом POST |
| Иногда debug-строки в консоль | Стабильные имена полей под правила |
| Возможность `console.log` во фронте | Доставка ошибок браузера в серверный SIEM |

То есть: **событие есть всегда** (запрос пришёл).  
**Лог появляется только после вашего кода**, который говорит: «запиши вот эти поля».

---

## 3. Что добавить на бэкенде (Python) — по шагам

Ниже — порядок, в котором обычно добавляют логирование в приложение вроде ring-0.sh.
Имена файлов — как в нашем репозитории; в своём проекте можете назвать иначе.

### Шаг A. Один раз настроить JSON-логгер

**Зачем:** чтобы любая запись логгера стала одной JSON-строкой, а не текстом
`INFO:werkzeug:...`.

При создании приложения:

```python
# webapp.py / create_app()
configure_logging(app)   # один раз
register_hooks(app)      # middleware для HTTP (шаг C)
```

Суть `configure_logging`:

- берём root logger;
- вешаем `StreamHandler` (пишет в **stdout**);
- ставим `JsonLogFormatter`: из `LogRecord` собирает dict и делает `json.dumps`.

В systemd / docker задайте:

```ini
Environment=LOG_FORMAT=json
Environment=LOG_LEVEL=INFO
Environment=LOG_SERVICE_NAME=myapp-backend
```

После этого даже простой `logger.info("hello")` уедет JSON-ом.  
Но для SIEM этого мало — нужны **поля события**, не только `message`.

### Шаг A′. Что такое «логгер» и куда писать вызовы (частый вопрос)

Это не отдельная коммерческая библиотека вроде «подключили SDK — и всё логируется».
В Python это **стандартный модуль** `logging` из коробки:

```python
import logging
```

В нём два разных действия, которые новички часто смешивают:

| Действие | Сколько раз | Где |
|---|---|---|
| **Настроить** вывод (handler + JSON-форматтер → stdout) | **один раз** на процесс | `configure_logging(app)` при старте (`webapp.py`) |
| **Взять канал** `getLogger(...)` и вызвать `.info()` | в тех модулях, где есть *что* логировать | см. ниже |

#### `logger = logging.getLogger(__name__)` — что это и зачем

Строка в начале модуля:

```python
# например в services/payments.py или webapp.py
import logging

logger = logging.getLogger(__name__)
```

Это **не** повторная настройка логирования.  
Это «дай мне именованный канал», обычно с именем модуля
(`kernel_ai.services.payments`, `kernel_ai.webapp`).

Принцип:

1. В файле, где будете писать **явные** события (`log_event` / `logger.info`),
   вверху один раз: `logger = logging.getLogger(__name__)`.
2. **Не** копируйте `configure_logging` в каждый файл.
3. Запись «поднимается» к уже настроенному root-handler → JSON в stdout.
4. Имя логгера попадает в поле `logger.name` — удобно понять, *какой модуль*
   породил строку.

Для HTTP access на ring-0.sh канал фиксированный, не `__name__`:

```python
# hooks.py — один раз на модуль
_http_access_logger = logging.getLogger("kernel_ai.http.access")
```

Так в SIEM сразу видно: это access, а не случайный runtime-лог.

**Нужно ли прописывать `getLogger` в каждом файле?**  
Нет. Только там, где вы реально вызываете логгер.  
Большинство view/handlers после access-hook **вообще не трогают** logging.

#### Куда добавлять `logger.info(...)` / `log_event(...)`

Не «в каждый файл», а по двум принципам:

```text
┌─────────────────────────────────────────────────────────────┐
│ 1) ОДИН раз на всё приложение — HTTP access                   │
│    Файл: hooks.py (middleware)                                │
│    Кто вызывает: after_request → _http_access_logger.info(...)│
│    Покрывает: каждый запрос, в т.ч. сканеры и SQLi в body     │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ 2) Точечно — рядом с security/business решениемшением              │
│    Файлы: auth, payments, admin… (где есть if/результат)      │
│    Кто вызывает: log_event(logger, ..., event_data={...})     │
│    Покрывает: login_failed, access_denied, role_changed…      │
└─────────────────────────────────────────────────────────────┘
```

Пример размещения в дереве проекта:

```text
webapp.py          → configure_logging() + getLogger для app_startup
hooks.py           → getLogger("…http.access") + .info в after_request   ← главный объём
logging_helpers.py → функция log_event() (обёртка, не «ещё одна настройка»)
services/auth.py   → getLogger(__name__) + log_event при login fail
services/pay.py    → getLogger(__name__) + log_event при reject
api/views/*.py     → чаще ВСЕГО ничего: access уже пишет hook
```

Правило одной фразой:

> **Настройка — один раз. Канал (`getLogger`) — в модуле, где пишете.  
> Вызов `.info` — либо в общем HTTP-hook, либо рядом с решением, не «везде».**

### Шаг B. Договорённость: поля кладём в `event_data`

Мы не придумываем новый фреймворк. Используем стандартный `logging`.

Пример ниже — это **не** шаблон «вставьте в каждый файл».  
Так выглядит вызов **внутри** `after_request` в `hooks.py` (или внутри `log_event`):

```python
# hooks.py, внутри after_request — сюда, а не в каждый route
_http_access_logger.info(
    "http_request",
    extra={
        "event_data": {
            "event.dataset": "myapp.http",
            "source.ip": "1.2.3.4",
            "url.path": "/api/...",
            # ...
        }
    },
)
```

Что происходит внутри (кратко):

```text
extra={"event_data": {...}}
    → logging создаёт LogRecord
    → у record появляется атрибут event_data (dict)
    → JsonLogFormatter мержит dict в корень JSON
    → в stdout одна строка
```

`event_data` — не тип Flask и не тип Elastic.  
Это **ваш словарь**, который вы решили логировать. Форматтер просто сериализует его.

Имена полей лучше сразу брать «как в Elastic Common Schema» (ECS), чтобы потом
не переименовывать:

- `source.ip`, не `ip`
- `url.path`, не `path`
- `http.response.status_code`, не `status`
- `event.dataset` — метка потока (`myapp.http`, `myapp.app`, `myapp.auth`)

### Шаг C. HTTP access: один hook на всё приложение

**Самое важное для веб-SIEM.**  
Именно сюда (в `hooks.py`) добавляется тот `…info(..., extra={"event_data": ...})`
из шага B — **один раз**, а не в каждый `@app.route`.

Добавляете middleware:

1. **`before_request`** — выдать `request.id`, по возможности прочитать body
   (пока поток не съеден вьюхой), замаскировать секреты.
2. **`after_request`** — собрать словарь из `request` / `response` / `g` и вызвать логгер.

Смысл кода (как в `hooks.py` на ring-0.sh):

```python
# before_request
g.request_id = request.headers.get("X-Request-ID") or uuid4().hex
g.req_body_content, g.req_body_bytes = _capture_body()  # masked / limited

# after_request
event_data = {
    "event.dataset": "myapp.http",
    "event.category": "web",
    "event.type": "access",
    "request.id": g.request_id,
    "source.ip": first_ip_from_xff_or_remote,
    "http.request.method": request.method,
    "url.path": request.path,
    "url.query": request.query_string.decode("utf-8", "ignore"),
    "user_agent.original": request.headers.get("User-Agent"),
    "http.response.status_code": response.status_code,
}
if g.req_body_content:
    event_data["http.request.body.content"] = g.req_body_content

access_logger.info("http_request", extra={"event_data": event_data})
return response
```

После этого **каждый** HTTP-ответ (в том числе атака сканера и ошибка 400)
становится логом — без правок в каждом хендлере.

#### Body: отдельно и осторожно

Без тела POST вы не увидите классический SQLi в form/json.  
Но тело нельзя логировать «как есть»:

| Правило | Зачем |
|---|---|
| Только `POST/PUT/PATCH/DELETE` | GET обычно без тела |
| Только text/json/form | не тащить бинарь/upload |
| Лимит чтения (например 64 KiB) | не убить память |
| Обрезка в логе (например 2 KiB) | хватает для сигнатур |
| Маска `password` / `token` / `pwd` → `***MASKED***` | иначе SIEM = склад секретов |
| `try/except` вокруг capture | лог **никогда** не роняет запрос |

Именно этот hook превращает атаку:

```http
POST /api/... HTTP/1.1
q=1 UnIoN SeLeCt 1 information_schema
```

в поле лога `http.request.body.content`, которое потом сможет съесть правило SIEM.

### Шаг D. Явные события бизнеса / безопасности

Middleware знает method/path/status.  
Он **не знает**, что «пользователю отказано в выплате» или «логин неверный».

Там, где принимается решение, добавляете явный вызов:

```python
from kernel_ai.logging_helpers import log_event

if not authorized:
    log_event(
        logger,
        "WARNING",
        "access_denied",
        event_dataset="myapp.auth",
        component="payments",
        operation="approve",
        event_data={
            "user.id": user_id,
            "resource.id": resource_id,
            "reason": "role_mismatch",
        },
    )
    raise Forbidden()
```

`log_event` внутри делает то же самое: sanitize → `extra={"event_data": ...}` →
тот же JSON-форматтер.

**Когда что использовать:**

| Ситуация | Как логировать |
|---|---|
| Любой HTTP (access) | hook / middleware один раз |
| Login fail, deny, смена роли, экспорт | явный `log_event` рядом с `if` |
| Каждая вспомогательная функция | **не надо** — будет шум |

### Шаг E. Проверить, что событие стало логом

Локально или на сервере:

```bash
# процесс пишет в stdout → systemd journal
journalctl -u myapp.service -n 50 --no-pager
```

Ищите строку JSON с `"message":"http_request"` и вашими полями.  
Если строка есть — **вы уже превратили событие в лог**.  
Дальше инфраструктура только доставляет эту строку в Elasticsearch.

---

## 4. Что добавить на фронте (JS)

Браузер **не пишет** в journald сервера. Цепочка такая:

```text
событие в браузере  →  HTTP POST на ваш API  →  бэкенд пишет лог/файл  →  SIEM
```

На ring-0.sh это `window.frontendLogger` + эндпоинт `/api/frontend-logs`.

Минимальная схема:

1. В JS — очередь событий + периодический `fetch`/`sendBeacon` на бэкенд.
2. Автоматически ловить `window.error` и `unhandledrejection`.
3. По желанию — явные вызовы: `frontendLogger.warn("panel failed", { panel })`.
4. На бэкенде — принять JSON, провалидировать, записать (файл `.jsonl` или тот же
   structured logger) с `event.dataset: myapp.frontend`.

Важно для безопасности:

- фронт-лог **не заменяет** server access-лог;
- атакующий с `curl` **не обязан** открывать ваш UI — его поймает backend hook;
- не принимайте с клиента произвольные гигабайты и секреты без лимитов.

Если цель статьи/MVP — «видеть веб-атаки в SIEM», начинайте с **Python access-hook**.
Фронт добавляйте вторым слоем (UX-ошибки, CSP, клиентский XSS-след).

---

## 5. Nginx: нужно ли трогать, если «логов не было»

Имеет смысл сразу, даже новичку:

- nginx видит **реальный IP** и запросы, которые приложение может не принять;
- JSON access-лог → потом правила на path/LFI/404-сканеры.

Но:

- в типичном access **нет POST body**;
- для SQLi в теле без app-hookа вы всё равно слепы.

Практичный порядок для новичка:

1. Python: JSON logger + HTTP hook (+ body mask) — **обязательно**.  
2. nginx JSON access — очень желательно.  
3. JS frontend logger — полезно, но не первый шаг.  
4. Filebeat → Elasticsearch → правило — когда JSON уже стабильно сыплется в journald.

---

## 6. Как эти логи потом «попадают под SIEM-правила»

Когда код уже пишет JSON, DevOps-часть короче, чем кажется:

```text
stdout / journald / файл
    → Filebeat (читает, парсит ndjson)
    → Elasticsearch (документ с полями)
    → Detection rule (запрос по полям)
    → Alert
```

Правило — это не ИИ «над трафиком». Это условие вида:

```text
event.dataset: "myapp.http"
and kai_lower.body: (*union*select* or *information_schema*)
```

Поэтому в коде вы обязаны:

1. писать стабильный `event.dataset`;
2. писать поля, которые правило будет искать;
3. для сигнатур в body/path — иметь lowercase-копию на ingest (у нас `kai_lower.*`),
   иначе `UnIoN` обойдёт наивный поиск.

**Контракт новичка (минимум полей в access-логе):**

| Поле | Зачем |
|---|---|
| `event.dataset` | отделить app от nginx |
| `source.ip` | кто стучится |
| `http.request.method` + `url.path` | что хотели |
| `http.response.status_code` | чем закончилось |
| `http.request.body.content` | чем ловить SQLi в POST |
| `request.id` | склеить расследование |

Нет поля в логе → правило по нему написать нельзя.  
Сначала поля в коде, потом правило в Kibana.

---

## 7. Карта «куда что вставить» для приложения как ring-0.sh

```text
Репозиторий приложения
├── logging_setup.py      ← Шаг A: JsonLogFormatter + configure_logging
├── logging_helpers.py    ← Шаг D: log_event() для явных решений
├── hooks.py              ← Шаг C: before/after_request, body mask, access log
├── webapp.py             ← вызвать configure_logging + register_hooks при старте
├── static/js/
│   └── frontend-logger.js ← Шаг фронт: очередь + POST на API
└── API /frontend-logs     ← принять события браузера и записать

Рядом с кодом (DevOps)
├── systemd unit          ← LOG_FORMAT=json, stdout → journald
├── nginx access_log JSON ← edge без body
└── Filebeat              ← journald + nginx file → Elasticsearch
```

На ring-0.sh это уже сделано: `configure_logging` и `register_hooks` вызываются
в `create_app()`. Новому проекту нужно ровно эту «обвязку», а не логирование
в каждой бизнес-функции.

---

## 8. Минимальный план на один день

Если у вас «приложение есть, логов нет»:

1. **Утро — бэкенд**
   - JSON-форматтер + `configure_logging`
   - `after_request` access без body
   - проверить JSON в `journalctl`
2. **День — body**
   - `before_request` capture + mask
   - `curl` с `UnIoN SeLeCt` и `pwd=secret` → в логе payload есть, пароль замаскирован
3. **Вечер — доставка**
   - Filebeat на journald
   - в Discover увидеть поля, не одну простыню `message`
4. **Когда поля стабильны**
   - одно правило body-SQLi по `event.dataset` + body
   - не раньше

Не начинайте с «настроить 40 detection rules».  
Начинайте с **одного честного access-лога**, в котором событие уже
интерпретировано как структура.

---

## 9. Частые вопросы новичков

**«Я добавил `console.log` / `print` — этого хватит?»**  
Для отладки — да. Для SIEM — нет: нет стабильных полей, нет dataset, агенту нечего парсить.

**«Нужно логировать каждую функцию?»**  
Нет. Нужны: все HTTP (middleware), security decisions (явно), ошибки границ
(exception с `request.id`). Не нужны: каждый helper и цикл.

**«Почему атака не через мой JS?»**  
Потому что сканер бьёт в API напрямую. Server access-hook обязателен; фронт — дополнение.

**«Когда событие становится логом?»**  
В момент `logger.info(..., extra={"event_data": ...})` + format → JSON-строка.
До этого это просто объекты Flask/ваши переменные в памяти.

**«Когда лог становится алертом?»**  
Когда строка доехала до индекса и сработало правило. Код приложения алерт не создаёт.

---

## 10. Одна формула на всю статью

```text
Факт в рантайме
  → вы собрали dict (поля события)
  → logging / LogRecord
  → JSON-строка в stdout
  → (агент) документ в SIEM
  → (правило) алерт
```

Ваша работа как разработчика или DevOps на первом этапе — **левая половина**:
сделать так, чтобы факты приложения стабильно превращались в JSON-логи с нужными
полями. Правая половина (Filebeat, правила, Slack) начинает иметь смысл только
после этого.

---

## Связанные материалы

| Документ | Когда читать |
|---|---|
| [EVENT_TO_LOG_PIPELINE_RU.md](./EVENT_TO_LOG_PIPELINE_RU.md) | разобрать SQLi путь и LogRecord глубже |
| [SIEM_WEBAPP_GUIDE_RU.md](./SIEM_WEBAPP_GUIDE_RU.md) | поставить Filebeat/Elastic/правила с нуля |
| [DETECTION_ENGINEERING_ELASTIC_RU.md](./DETECTION_ENGINEERING_ELASTIC_RU.md) | какие правила вешать на слои стека |
| `kernel_ai/hooks.py` | референс HTTP + body |
| `kernel_ai/logging_setup.py` | референс JSON-форматтера |
| `static/js/frontend-logger.js` | референс клиентской доставки |
