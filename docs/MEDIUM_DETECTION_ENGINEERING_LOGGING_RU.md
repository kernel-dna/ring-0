# Detection Engineering, Elastic SIEM: логирование и механизм обнаружения атак

> Черновик для Medium. Живой прод: [ring-0.sh](https://ring-0.sh)  
> (визуализация ядра Linux · JS front · nginx · gunicorn/Flask).  
> Кейс: SQL injection в POST body, 2026-07-05.
>
> Схемы к статье:  
> `docs/assets/ring0-sqli-event-to-logrecord-stdout.png`  
> `docs/assets/ring0-attack-case-2026-07-05-sqli-body.png`

---

## Редакционная заметка (не публиковать)

**Чувствительные данные — ок для публикации с оговорками:**

| Что в тексте | Риск | Рекомендация |
|---|---|---|
| IP сканера `185.115.7.123` | низкий (публичный сканер, не пользователь) | можно полностью **или** `185.115.7.x` — но **одинаково** везде |
| `request.id` целиком | низкий | можно оставить (корреляция); или `20c65b93…` |
| Body `UnIoN SeLeCt…` | нет (атакующий payload) | оставляем — смысл статьи |
| `pwd=***MASKED***` | нет | хороший пример маскирования |
| Внутренние pipeline/unit имена | низкий | ок для tech-статьи |
| Пароли, токены, `.env`, API keys | — | **не публикуем** (и в логе их быть не должно) |

В исходном черновике IP то `1xx.115.7.xxx`, то полный — лучше один стиль.  
Ниже в тексте: полный IP сканера (как в ES); при желании замените на `185.115.7.x`.

**Что поправил в структуре черновика:** убрал дубли про `hooks.py` / stdout;  
собрал одну сквозную линию «атака → лог → SIEM»; вынес FAQ в конец.

---

## Текст для Medium

### Detection Engineering, Elastic SIEM: логирование и механизм обнаружения атак

Detection Engineering — это не только готовые правила в Kibana.  
Часто важнее другой вопрос: **как из телеметрии вытащить «повод» (lead) и превратить его в правило**, которое реально срабатывает на проде.

В этой статье я провожу **одну живую атаку** по реальному пайплайну:  
от HTTPS-запроса на [ring-0.sh](https://ring-0.sh) до алерта Elastic SIEM.

Стек: JS (front), nginx, gunicorn, Python/Flask (backend).  
Observability: JSON-логи приложения → journald → Filebeat → Elasticsearch → Detection Rules → Slack.

Цель — показать, **как событие возникает в приложении и превращается в лог**,  
а не разобрать всю конфигурацию Elastic с нуля. На конфиги своего life/prod буду ссылаться точечно.

---

### Какую атаку берём

Событием повезло — свежий и показательный кейс с прода.

| Поле | Значение |
|---|---|
| Атака | SQL injection в теле POST |
| Источник | `185.115.7.123` |
| Запрос | `POST https://ring-0.sh/api/frontend-logs` |
| Body | `q=1 UnIoN SeLeCt 1 information_schema` |
| Ответ приложения | `400` |
| `request.id` | `20c65b9394f4407b900b3558b0b46af8` |
| Правило SIEM | **Web (body): SQL injection in POST body** |

Почему этот кейс удобнее абстрактного `user_login` с другого проекта:

- есть **живое тело** запроса (body);
- на соседнем хите того же IP видно **маскирование** (`pwd=***MASKED***`);
- срабатывает **реальное** detection rule;
- виден полный путь: nginx → Flask hooks → JSON → Filebeat → ES → SIEM.

*[сюда: схема «атака → stdout» или 4-колоночный ECS-референс]*

---

### Почему «из коробки» этого не будет

Представим минимальный стек **без** observability-слоя: UI на JS, API на Python,  
nginx проксирует HTTPS, дефолтный logging / access combined.

Что получите:

- Flask обработает POST и вернёт 400/200;
- в `journalctl` / docker logs — пусто или строки вида  
  `127.0.0.1 - - […] "GET / HTTP/1.1" 200`;
- nginx в лучшем случае покажет `POST /api/… 400` **без** `union select`.

Такой текст сложно превратить в правило «в теле POST был SQL injection».  
SIEM (и человек) хочет не простыню, а **документ с полями**:

```json
{
  "event.dataset": "kernel_ai.http",
  "source.ip": "185.115.7.123",
  "http.request.method": "POST",
  "url.path": "/api/frontend-logs",
  "http.response.status_code": 400,
  "http.request.body.content": "q=1 UnIoN SeLeCt 1 information_schema"
}
```

Задача логирования: взять факт из рантайма и **сериализовать** его в такую строку.

Три канала одним взглядом:

```text
HTTP Request/Response  →  словарь полей + logger      →  одна JSON-строка
ошибка JS в браузере   →  send на API + запись на бэке →  JSON-строка / файл
login failed           →  явный log_event(...)          →  JSON-строка
```

Фронт **сам на диск сервера не пишет**: он шлёт событие на бэкенд, бэкенд логирует.  
Nginx — полезный edge-слой, но **без тела POST**. Для SQLi в body нужен именно **app-лог**.

---

### Как устроено логирование в приложении (коротко)

Отдельного SIEM-SDK нет. Используем стандартный Python `logging` и тонкую обвязку.

**1. Один раз настраиваем формат** — `logging_setup.py`:

- `JsonLogFormatter` — договорённость: одна запись = одна JSON-строка  
  с базовыми ключами (`@timestamp`, `log.level`, `message`, `service.name`,  
  `logger.name`) плюс всё из `event_data`;
- `configure_logging(app)` — вешает на root logger `StreamHandler` → **stdout** в JSON.

Это не «перехват всех `print` магией». Это настройка объектов `logging.Logger`:  
куда и в каком виде эмитить записи после `logger.info(...)`.  
`print()`, чужие конфиги logging и stderr gunicorn — отдельная история.

Gunicorn пишет stdout → systemd unit забирает поток в **journald**.

**2. Подключаем при старте Flask** — один раз в `create_app()`:

```python
def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    configure_logging(app)   # JSON-логирование процесса
    register_hooks(app)      # HTTP access на каждый запрос
    # ... роуты ...
    return app
```

**3. Access пишем не в каждом route**, а в `hooks.py` — middleware Flask:

- `before_request` / `after_request` на **каждый** HTTP;
- `register_hooks(app)` вызывается только из `webapp.py`;
- `api/`, `services/` hooks не импортируют и access сами не дублируют.

Так один hook покрывает все роуты — в том числе атаку на `/api/frontend-logs`.

---

### Три поправки к бытовой модели

Интуиция «запрос → лог → SIEM» почти верная, но:

1. Атака **не идёт через UI-фронт**. Это прямой HTTPS к ring-0.sh; nginx → Flask.
2. Лог **не «обнаруживает» сканер отдельным скриптом**.  
   Flask на каждый ответ в `after_request` пишет access-событие.
3. Для app-лога поля уже почти ECS в коде.  
   Ingest в основном добавляет `kai_lower.*` (`UnIoN` → `union`).

---

### Шаг 1. HTTPS-атака на edge (nginx)

Клиент шлёт:

```http
POST /api/frontend-logs HTTP/1.1
Host: ring-0.sh
Content-Type: application/x-www-form-urlencoded

q=1 UnIoN SeLeCt 1 information_schema
```

nginx принимает TLS, пишет JSON access-log и проксирует на `127.0.0.1:8000` (gunicorn/Flask).

Позже из этого файла родится документ `event.dataset = kernel_ai.nginx` —  
**без тела POST**. Это слой попыток на edge.

---

### Шаг 2. Запрос во Flask: hooks превращают HTTP в событие

Gunicorn отдаёт запрос во Flask. Срабатывают хуки из `hooks.py`.

**`before_request`**

- создаёт / принимает `request.id`;
- для `POST/PUT/PATCH/DELETE` читает body (лимит размера, text/json/form);
- маскирует секреты (`password` / `token` / … → `***MASKED***`);
- обрезает body в логе (у нас ≤ 2048 символов).

**`after_request`**

- собирает словарь полей (`event_data`);
- берёт IP из `X-Forwarded-For` / `remote_addr`;
- вызывает:

```python
_http_access_logger.info(
    "http_request",
    extra={"event_data": event_data},
)
```

Файла лога ещё нет. Есть Python **`LogRecord`** с полями в памяти.

---

### Шаг 3. Логгер + форматтер → одна JSON-строка

Цепочка без внешних библиотек:

```text
logging (stdlib)
  → LogRecord
  → JsonLogFormatter  (logging_setup.py)
  → json.dumps → str
  → StreamHandler → stdout
```

Конфиг процесса (systemd): `LOG_FORMAT=json`, `LOG_SERVICE_NAME=kernel-ai-backend`.

Форматтер склеивает базовые поля и содержимое `event_data`.  
Получается сырой event log примерно такого вида:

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

Обратите внимание: ключи **плоские** (`"url.path"`),  
`event.type` = `access`, а `http_request` — это **message**, не «тип атаки».  
Приложение записало факт; класс угрозы назначит правило SIEM.

*[сюда: схема колонок HTTP → Flask → event_data → LogRecord → stdout]*

---

### Шаг 4. stdout → journald

Gunicorn пишет в stdout.  
Unit `kernel-ai.service` забирает поток в journald.  
Отдельного `app-access.log` для HTTP access нет — журнал сервиса.

---

### Шаг 5. Filebeat → Elasticsearch

Основной путь на app-сервере — **standalone Filebeat** (не zombie Fleet Agent):

- input `journald` (unit `kernel-ai.service`);
- parser `ndjson`;
- output HTTPS → Elasticsearch `:9200`.

---

### Шаг 6. Ingest / enrichment

Для `kernel_ai.http` rename почти не нужен — хук уже написал ECS-имена.

Главное, что добавляет `kernel_ai_lower`:

| Было | Стало |
|---|---|
| `url.path` | + `kai_lower.path` |
| `http.request.body.content` | + `kai_lower.body` (`union` вместо `UnIoN`) |
| `user_agent.original` | + `kai_lower.ua` |

Именно поэтому правило ловит обфускацию регистром.

Для nginx-события mapping сильнее  
(`remote_addr` → `source.ip`, `status` → `http.response.status_code`) —  
pipeline `kernel_ai_nginx`.

---

### Шаг 7. Документ в индексе

Документ в `filebeat-*`:

- `event.dataset: kernel_ai.http`
- HTTP-поля
- `kai_lower.*`
- готов к Detection Rules

Один HTTPS POST даёт **два** смысла: edge без body (`kernel_ai.nginx`)  
и app с body (`kernel_ai.http`). Body-SQLi живёт только во втором.

---

### Шаг 8. SIEM решает: угроза или нет

Kibana Security запускает правило:

**Web (body): SQL injection in POST body**

Смысл условия:

- `event.dataset: kernel_ai.http`;
- в `kai_lower.body` — паттерны вроде `union select`, `or 1=1`, …

Если совпало:

1. алерт в `.alerts-security.alerts-*`;
2. Slack-поллер (high/critical) может отправить digest;
3. аналитик смотрит Alerts / War Room / Discover.

На этом классе событий body-SQLi правило реально срабатывало на проде.

---

### Что забрать с собой

1. **Лог для SIEM — сериализация факта**, не «встроенное обнаружение атак» во Flask.  
2. **Hook один раз** на все HTTP важнее, чем `logger.info` в каждом route.  
3. **Body в app-логе** (с маской и лимитами) — условие детекта POST-инъекций.  
4. **Edge и app — разные dataset’ы**; nginx не заменяет body-телеметрию.  
5. **Правило ест поля документа**; без стабильного JSON и `kai_lower.*`  
   обфускация регистром легко обходит наивный поиск.

Detection Engineering начинается не с «напишем 40 rules»,  
а с вопроса: **какой факт мы обязаны сериализовать, чтобы lead вообще появился?**

---

*IP в примере — публичный интернет-сканер, не данные пользователей.  
Секреты в логах маскируются до записи (`***MASKED***`).*
