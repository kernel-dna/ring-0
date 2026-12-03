# SIEM для веб-приложения на Elastic: полное руководство (на примере ring-0.sh)

Статус: реализовано в проде · Язык: RU · Контекст: безопасность веб-приложения

Эта статья — практическое руководство «как с нуля организовать SIEM
(Security Information and Event Management) для веб-приложения» на стеке
**Elastic**. Всё, что здесь описано, развёрнуто и проверено боевыми атаками на
`ring-0.sh` (Flask/gunicorn за nginx). Цель — не «поставить галочку», а получить
**рабочий механизм обнаружения атак**: от того, что и как логировать, до правил
детекта, корреляции, алёртинга в Slack и честной оценки оставшихся пробелов.

> Все секреты, пароли, ключи и IP-адреса в примерах заменены плейсхолдерами
> вида `<ELASTIC_PASSWORD>`, `<APP_SERVER>`, `<SLACK_WEBHOOK>`.

---

## 0. Что такое SIEM и модель угроз

**SIEM** — это система, которая собирает события со всех компонентов (веб-сервер,
приложение, ОС), приводит их к единому виду, хранит, **обнаруживает атаки по
правилам** и уведомляет. Формула проста:

```
логи  →  доставка  →  нормализация (ECS)  →  обогащение  →  детект-правила  →  алёрт/дашборд
```

Прежде чем настраивать, ответьте на три вопроса модели угроз:

1. **Что защищаем?** Публичный веб-эндпоинт (HTTP/HTTPS), сервер под ним, данные.
2. **От кого?** Автоматические сканеры, эксплуатация уязвимостей (инъекции,
   traversal, RCE), брутфорс, пост-эксплуатация (reverse shell, persistence).
3. **Что считаем инцидентом?** Не «одиночный подозрительный запрос», а
   **успешную эксплуатацию** и **цепочки** (разведка → эксплуатация → закрепление).

Ключевой принцип: **логируйте решения безопасности и факты**, а не только ошибки.
SIEM полезен ровно настолько, насколько богаты входные логи.

---

## 1. Архитектура

Минимально надёжная схема — **два сервера** (изоляция: даже если ломают
приложение, SIEM с логами живёт отдельно):

```
                         Интернет
                            │  HTTPS
                            ▼
┌──────────────────────────────────────────┐        ┌──────────────────────────────┐
│  APP-СЕРВЕР  (<APP_SERVER>)               │        │  ELASTIC-СЕРВЕР (<ELASTIC>)   │
│                                            │        │                               │
│  nginx (TLS, reverse proxy)                │        │  Elasticsearch (TLS, security)│
│    │ access_log (JSON, real IP, все методы)│        │     ▲                         │
│    ▼                                        │        │     │ ingest pipelines        │
│  gunicorn/Flask (127.0.0.1:8000)           │        │     │  (ECS, geoip, UA, lower)│
│    │ ECS-логи доступа (+ тело POST маск.)  │        │     │                         │
│    ▼                                        │  logs  │  Kibana (за nginx+TLS)        │
│  journald / файлы .jsonl                    │ ──────▶│     └─ Detections (правила)   │
│  Filebeat (journald + files + module system)│  9200 │     └─ Dashboards             │
│                                            │        │  Slack-поллер (systemd timer) │
└──────────────────────────────────────────┘        └───────────────┬──────────────┘
                                                                     │ webhook
                                                                     ▼   Slack
```

Та же схема в виде диаграммы (рендерится на GitHub/Habr/Medium):

```mermaid
flowchart TB
    Internet(["Интернет / клиенты"]) -->|HTTPS| NGINX
    Admin(["Аналитик"]) -->|HTTPS| KB

    subgraph APP["APP-сервер (VPC)"]
        direction TB
        NGINX["nginx · TLS · reverse proxy<br/>JSON access-log: реальный IP, все методы"]
        GUN["gunicorn / Flask :8000<br/>ECS-логи доступа + тело POST (маскирование)"]
        JOUR["journald / .jsonl"]
        FB["Filebeat<br/>journald + filestream + module system"]
        NGINX -->|proxy_pass| GUN
        NGINX -->|access log| JOUR
        GUN -->|journal| JOUR
        JOUR --> FB
    end

    subgraph ELK["ELASTIC-сервер (VPC)"]
        direction TB
        ING["Ingest pipelines<br/>ECS · geoip · user_agent · kai_lower"]
        ES[("Elasticsearch · TLS · security<br/>data streams + .alerts")]
        KB["Kibana (за nginx + TLS)<br/>Detections · Dashboards"]
        POLL["Slack-поллер<br/>systemd timer · 5 мин"]
        ING --> ES
        ES --> KB
        ES --> POLL
    end

    FB -->|"HTTPS :9200 · API key"| ING
    KB -.->|"правила: query / threshold / EQL"| ES
    POLL -->|webhook| SLACK(["Slack #alerts"])
```

Почему так:
- **nginx на краю (edge)** видит реальный клиентский IP и **все** HTTP-методы
  (в т.ч. нестандартные, которые приложение отфильтрует).
- **приложение** видит бизнес-контекст: тело запроса, аутентификацию, результат.
- **Filebeat** — единый агент доставки; **Elasticsearch** — хранение и детект;
  **Kibana** — правила и визуализация.
- Оба сервера — в одной приватной сети (VPC); порт 9200 открыт только внутри.

---

## 2. Единый язык событий — ECS

**ECS (Elastic Common Schema)** — соглашение об именах полей: `source.ip`,
`url.path`, `http.request.method`, `http.response.status_code`,
`user_agent.original`, `event.category`, `event.dataset` и т.д. Приведение всех
источников к ECS — фундамент: правила пишутся один раз и работают по всем логам.

Договоритесь о `event.dataset` для разделения источников, например:
`kernel_ai.nginx` (edge), `kernel_ai.http` (приложение), `system.auth`,
`system.syslog`, `kernel_ai.frontend`.

---

## 3. Типы логов приложения и путь события в SIEM

Прежде чем настраивать конкретные источники (Шаг 1), полезно увидеть полную
карту: какие типы логов вообще есть в приложении «Python-бэкенд + JS-фронтенд»,
что в них логировать, как не утонуть в шуме — и как одно событие проходит путь
от строчки кода до алёрта.

### 3.1 Таксономия: какие логи бывают

**Бэкенд (Python).** Разделяйте по назначению и по `event.dataset` — это потом
даёт дешёвую фильтрацию и разные политики хранения/шума.

| Тип лога | `event.dataset` | Что логировать | Как «завести» |
|---|---|---|---|
| **Access / HTTP** | `app.http` | метод, путь, query, статус, latency, `source.ip`, UA, тело POST (маск.) | `after_request`-хук (Шаг 1) |
| **Application / runtime** | `app.app` | старт/стоп, конфиг, warning/error, **исключения + traceback** | стандартный `logging` + JSON-форматтер |
| **Auth / аутентификация** | `app.auth` | login ok/fail, logout, отказ в доступе, выдача/отзыв токена — **без пароля** | явный лог в слое аутентификации |
| **Audit / действия** | `app.audit` | смена роли/прав, экспорт данных, админ-операции, смена конфига/пароля — «кто что сделал» | явный «security-decision» лог |
| **Outbound / интеграции** | `app.egress` | исходящие HTTP (куда, статус, размер) — след SSRF/эксфильтрации | обёртка над http-клиентом |
| **Background / воркеры** | `app.jobs` | старт/успех/падение фоновых задач, крон, скедулер | лог в задачах |
| **DB (опц.)** | — | ошибки и медленные запросы (без PII) | обычно на стороне БД |
| **Server / framework** | — | gunicorn/uvicorn workers, nginx `error_log` | stdout/файлы |

**Фронтенд (JS).** Клиент не пишет на диск сервера — он **отправляет** события
на бэкенд-эндпоинт (`navigator.sendBeacon('/api/frontend-logs', json)`), а бэкенд
кладёт их в `.jsonl`/лог. Ключевые типы:

| Тип лога | Что логировать | Как «завести» |
|---|---|---|
| **JS-исключения** | `window.onerror`, `unhandledrejection`: message, stack, url, UA | глобальный обработчик → beacon |
| **CSP-violations** | нарушения Content-Security-Policy — **прямой сигнал XSS/инъекции скриптов** | заголовок CSP с `report-to`/`report-uri` |
| **User actions / телеметрия** | навигация, ключевые действия (без PII) | явные вызовы beacon |
| **Performance / RUM** | метрики загрузки (обычно не для безопасности) | опционально |

> CSP-отчёты — один из немногих способов увидеть **реальный** XSS на стороне
> клиента (когда payload уже исполнился в браузере), а не только попытку в логе.

### 3.2 Как избегать шума, не создавая пробелов

Главный конфликт логирования: слишком много → тонешь и платишь за хранение;
слишком мало → слепые зоны. Баланс достигается не «уровнем логирования», а
**разделением потоков**:

- **Отдельный логгер безопасности.** Access/auth/audit пишите через выделенный
  логгер и `event.dataset`, **независимо от общего уровня** приложения. Тогда
  можно поднять порог для «шумного» runtime (WARNING) и не потерять события
  безопасности (всегда INFO).
- **Структурно, а не текстом.** JSON/ECS с самого начала — иначе на ingest
  придётся хрупко парсить строки regex-ом.
- **Сэмплируйте только неважное.** Health-checks, статику, повторяющийся debug —
  можно прореживать/не логировать. **Никогда** не сэмплируйте access/auth/audit:
  на них строится корреляция и расследование — пропуск = дыра.
- **Дедуп клиентских ошибок.** Один сломанный клиент может залить тысячи
  одинаковых `onerror`; ограничивайте частоту/схлопывайте на бэкенде.
- **Не логируйте секреты/PII.** Маскирование — это и приватность, и меньше шума.
- **Сквозной `request.id`.** Прокидывайте корреляционный id в access/app/auth —
  тогда одно расследование сшивает все логи одного запроса.
- **Золотое правило:** логируйте **решение и достаточный контекст, чтобы
  восстановить событие, — один раз**. Не «на всякий случай всё подряд».

Практический ориентир по объёму: сохраняйте 100% событий безопасности (access,
auth, audit, security-decisions) и агрессивно прореживайте операционный шум.

### 3.3 Путь события: от кода до SIEM

Проследим **одно событие** от места, где оно родилось, до алёрта:

```mermaid
flowchart LR
    subgraph EMIT["1 · Порождение (в коде)"]
      A1["Python: logger.info(extra=event_data)<br/>→ JSON (ECS) в stdout"]
      A2["nginx → JSON-строка в access.log"]
      A3["JS: sendBeacon('/api/frontend-logs')<br/>→ бэкенд пишет .jsonl"]
    end
    A1 --> J["journald"]
    A2 --> F1["файл access.log"]
    A3 --> F2["файл .jsonl"]
    J --> FB
    F1 --> FB
    F2 --> FB
    FB["2 · Filebeat: harvest + ndjson-parse<br/>registry/offset = at-least-once"]
    FB -->|"bulk · HTTPS :9200 · API key"| ING["3 · Ingest pipeline<br/>ECS · geoip · UA · kai_lower"]
    ING --> IDX["4 · Индексация в data stream<br/>типы полей: keyword/ip/date/long"]
    IDX --> DET["5 · Detection rule (KQL/EQL)<br/>прогон каждые N минут"]
    DET -->|совпадение| AL[".alerts-security.*"]
    AL --> NOT["6 · Поллер/коннектор → Slack + дашборды"]
```

**1. Порождение.** Приложение вызывает логгер со структурированным payload
(`extra={"event_data": {...ECS...}}`); JSON-форматтер сериализует строку в
stdout, которую systemd отправляет в **journald**. nginx сам пишет JSON-строку в
файл. Фронт отправляет событие по сети — бэкенд валидирует и дописывает в
`.jsonl`. На этом этапе это ещё **просто строки текста**.

**2. Сбор агентом (Filebeat).** Агент «харвестит» источники: `journald`-инпут
читает журнал юнита, `filestream` — файлы (nginx, `.jsonl`), модуль `system` —
`auth.log`/`syslog`. Парсер `ndjson` превращает каждую строку в **структурное
событие** (ключи JSON → поля). Filebeat хранит offset в registry → доставка
**at-least-once** (после рестарта продолжит с места; возможны дубли, но не
потери). Здесь же добавляются метаданные хоста и `@metadata` (куда писать, каким
пайплайном).

**3. Трансформация в поля (ingest pipeline на ES).** Сырые поля приводятся к
**ECS**: `rename`/`convert`/`date` меняют имена и типы, `geoip` и `user_agent`
обогащают, `kai_lower.*` нормализует регистр; `final_pipeline` гарантирует, что
нормализация применится ко всем документам. Именно тут «строка лога»
окончательно становится **документом с предсказуемыми полями**.

**4. Индексация.** Документ пишется в data stream (`filebeat-9.x.y`), поля
раскладываются по типам согласно шаблону (`source.ip` → `ip`, `@timestamp` →
`date`, `http.response.status_code` → `long`, текст → `keyword`). С этого момента
событие **ищется и агрегируется**.

**5. Детект.** Правила Detections по расписанию выполняют KQL/EQL-запрос по
индексу. Совпадение → создаётся **алёрт** в `.alerts-security.alerts-*` со
снимком совпавших полей, severity и ATT&CK-разметкой (Шаг 5).

**6. Реакция.** Поллер (или нативный коннектор) читает новые алёрты и шлёт сводку
в Slack; дашборды агрегируют те же данные (Шаги 6–7).

**Тайминг и надёжность.** Между «породилось» и «видно в SIEM» обычно проходит
~15–30 c (буферизация journald + флаш Filebeat), плюс интервал правила (1–5 мин)
и интервал алёртинга. Для расследования это нормально, но важно помнить при
реакции на «быстрые» атаки. At-least-once означает: возможны дубликаты (правила
должны быть к ним устойчивы), но при штатных рестартах события не теряются.

---

## 4. Шаг 1 — что и как логировать

### 4.1 nginx: JSON access-log с реальным IP

Стандартный `combined`-лог неудобно парсить и в нём нет XFF. Заводим JSON-формат:

```nginx
# /etc/nginx/nginx.conf  (в http {})
log_format json_analytics escape=json '{'
  '"time_iso8601":"$time_iso8601",'
  '"remote_addr":"$remote_addr",'
  '"http_x_forwarded_for":"$http_x_forwarded_for",'
  '"request_method":"$request_method",'
  '"request_uri":"$request_uri",'
  '"args":"$args",'
  '"status":$status,'
  '"body_bytes_sent":$body_bytes_sent,'
  '"request_time":$request_time,'
  '"http_user_agent":"$http_user_agent",'
  '"http_referer":"$http_referer",'
  '"server_protocol":"$server_protocol",'
  '"http_host":"$http_host",'
  '"scheme":"$scheme"'
'}';
```

```nginx
# в server {} вашего сайта:
access_log /var/log/nginx/app.json.log json_analytics;
```

Зачем edge-лог: приложение за прокси видит `127.0.0.1`, а реальный IP — в
`X-Forwarded-For`; нестандартные методы (`PUT/DELETE/TRACE`) nginx часто режет до
приложения — на краю они видны.

### 4.2 Приложение: структурный ECS-лог доступа + тело POST (с маскированием)

На уровне приложения логируем каждый запрос в ECS-виде. Самое ценное и самое
опасное — **тело POST**: там прячутся инъекции, которых нет в URL. Правила
безопасной реализации (на примере Flask-хука):

- читать тело в `before_request` (там поток ещё доступен и кешируется для вьюх);
- только для методов с телом и текстовых типов (`json`, форма, `text/*`);
- **лимит** (не тянуть мегабайты/бинарь в память);
- **маскировать секреты** (`password`, `token`, `secret`, `authorization`, …);
- **обрезать** до ~2 КБ;
- весь захват — в `try/except`: логирование **не должно ронять запрос**.

```python
# hooks.py (сокращённо) — ключевые моменты
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_MAX_BODY_READ = 64 * 1024      # не читаем больше
_BODY_LOG_MAX  = 2048           # обрезаем в логе
_SENSITIVE_KEYS = ("password","token","secret","authorization","cookie","session", ...)
_MASK = "***MASKED***"

def _capture_body():
    if request.method not in _BODY_METHODS: return None, None
    size = request.content_length or 0
    if size <= 0 or size > _MAX_BODY_READ: return None, (size or None)
    ctype = (request.content_type or "").lower()
    if not any(t in ctype for t in ("json","x-www-form-urlencoded","text/")):
        return None, size
    raw = request.get_data(cache=True, as_text=False) or b""   # cache=True: вьюхи не сломаются
    text = raw.decode("utf-8", errors="replace")
    masked = _mask_json(text) if "json" in ctype else _mask_text(text)  # маскируем секреты
    if len(masked) > _BODY_LOG_MAX: masked = masked[:_BODY_LOG_MAX] + "...[truncated]"
    return masked, len(raw)

@app.before_request
def _capture():
    g.body, g.body_bytes = None, None
    try: g.body, g.body_bytes = _capture_body()
    except Exception: pass       # fail-safe

@app.after_request
def _access_log(resp):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    if ip and "," in ip: ip = ip.split(",")[0].strip()
    ev = {
      "@timestamp": now_iso(), "event.category":"web", "event.type":"access",
      "event.dataset":"kernel_ai.http", "source.ip": ip,
      "http.request.method": request.method, "url.path": request.path,
      "url.query": request.query_string.decode("utf-8","ignore"),
      "user_agent.original": request.headers.get("User-Agent"),
      "http.response.status_code": resp.status_code,
    }
    if g.get("body"): ev["http.request.body.content"] = g.body        # маскированное тело
    if g.get("body_bytes"): ev["http.request.body.bytes"] = g.body_bytes
    access_logger.info("http_request", extra={"event_data": ev})
    return resp
```

Результат в SIEM (секрет скрыт, payload виден):
```
http.request.body.content: "q=1 UnIoN SeLeCt password FROM users&pwd=***MASKED***"
```

Компромисс приватности: маскирование паролей — правильно, но означает, что
содержимое этих полей SIEM «не видит» (это осознанный выбор).

### 4.3 Системные логи и фронтенд

- **ОС**: включите модуль `system` в Filebeat (`auth.log` → `system.auth`,
  `syslog` → `system.syslog`) — это SSH-логины, sudo, sshd.
- **Фронтенд**: клиентские события можно принимать своим эндпоинтом и писать в
  `.jsonl` (`event.dataset: *.frontend`).

---

## 5. Шаг 2 — установка Elastic (безопасно)

Однонодовый кластер достаточно для старта, но **обязательно с security + TLS**:

- `xpack.security.enabled: true` (в 8.x/9.x включено по умолчанию), HTTP по TLS.
- Ограничьте heap под объём RAM (напр. 1.5 ГБ):
  `/etc/elasticsearch/jvm.options.d/heap.options` → `-Xms1536m` / `-Xmx1536m`.
- Kibana **не** публикуйте напрямую: `server.host: "localhost"`, а наружу —
  через nginx reverse proxy с отдельным доменом и Let's Encrypt TLS:

```nginx
server {
  listen 443 ssl;
  server_name siem.example.com;
  ssl_certificate     /etc/letsencrypt/live/siem.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/siem.example.com/privkey.pem;
  location / {
    proxy_pass http://localhost:5601;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}
```
```yaml
# kibana.yml
server.host: "localhost"
server.publicBaseUrl: "https://siem.example.com"
```

Аутентификация к ES/Kibana — пользователь `elastic` (пароль сбрасывается
`elasticsearch-reset-password -u elastic`) или отдельные роли/API-ключи.

---

## 6. Шаг 3 — доставка логов (Filebeat)

Один агент на app-сервере читает несколько источников и шлёт в ES по API-ключу.

```yaml
# /etc/filebeat/filebeat.yml (сокращённо)
filebeat.inputs:
  - type: journald                 # логи приложения из systemd
    id: app-journald
    units: ["kernel-ai.service", "kernel-ai-ml.service"]
    parsers:
      - ndjson: { target: "", overwrite_keys: true, add_error_key: true }

  - type: filestream               # nginx JSON access log
    id: nginx-json
    paths: ["/var/log/nginx/app.json.log"]
    parsers:
      - ndjson: { target: "", overwrite_keys: true }
    pipeline: kernel_ai_nginx      # см. шаг 4

filebeat.modules:                  # системные логи (SSH/sudo)
  - module: system
    auth:   { enabled: true }
    syslog: { enabled: true }

setup.template.settings:
  index.number_of_shards: 1
  index.number_of_replicas: 0
  index.final_pipeline: "kernel_ai_lower"   # анти-обфускация для всех (шаг 4)

output.elasticsearch:
  hosts: ["https://<ELASTIC_INTERNAL_IP>:9200"]
  api_key: "<FILEBEAT_API_KEY>"
  ssl.certificate_authorities: ["/etc/filebeat/certs/http_ca.crt"]
```

Проверка: `filebeat test config`, `filebeat test output`, затем
`systemctl restart filebeat`. Данные летят в data stream `filebeat-9.x.y`.

---

## 7. Шаг 4 — нормализация и обогащение (ingest pipelines)

Ingest-пайплайн — это набор процессоров, выполняемых **при записи** документа.
Здесь мы (а) мапим сырой лог в ECS, (б) обогащаем, (в) готовим к детекту.

### 7.1 Пайплайн для nginx: ECS + geoip + user_agent

```json
PUT _ingest/pipeline/kernel_ai_nginx
{
  "processors": [
    { "drop":   { "if": "ctx.remote_addr == '127.0.0.1'" } },
    { "set":    { "field": "event.dataset", "value": "kernel_ai.nginx" } },
    { "date":   { "field": "time_iso8601", "target_field": "@timestamp", "formats": ["ISO8601"] } },
    { "rename": { "field": "request_method", "target_field": "http.request.method" } },
    { "convert":{ "field": "status", "target_field": "http.response.status_code", "type": "long" } },
    { "rename": { "field": "request_uri", "target_field": "url.original" } },
    { "script": { "lang":"painless",
        "source": "if (ctx.url?.original != null){ String u=ctx.url.original; int q=u.indexOf('?'); ctx.url.path = q>=0 ? u.substring(0,q) : u; }" } },
    { "rename": { "field": "args", "target_field": "url.query", "ignore_missing": true } },
    { "rename": { "field": "http_user_agent", "target_field": "user_agent.original", "ignore_missing": true } },
    { "user_agent": { "field": "user_agent.original", "ignore_missing": true } },
    { "set":    { "field": "source.ip", "copy_from": "remote_addr", "ignore_empty_value": true } },
    { "script": { "lang":"painless",
        "source": "if (ctx.http_x_forwarded_for != null && ctx.http_x_forwarded_for != ''){ def f=ctx.http_x_forwarded_for.splitOnToken(',')[0].trim(); if (f.length()>0){ if (ctx.source==null) ctx.source=new HashMap(); ctx.source.ip=f; } }" } },
    { "geoip":  { "field": "source.ip", "target_field": "source.geo", "ignore_missing": true } }
  ]
}
```

Идея: реальный IP берём из `X-Forwarded-For` (первый элемент), `url.path`
отделяем от query, обогащаем гео и разбором User-Agent.

### 7.2 Анти-обфускация регистром (важнейший приём)

Поля типа `keyword` **регистрозависимы** для wildcard: `*union*` не поймает
`UnIoN`, а `*nikto*` — UA `NiKTo`. Плохое решение — плодить в каждом правиле
варианты регистра. Правильное — **один раз** привести данные к нижнему регистру
на ingest и завести отдельные поля `kai_lower.*`, а правила писать строчными
паттернами:

```json
PUT _ingest/pipeline/kernel_ai_lower
{
  "processors": [
    { "script": { "lang": "painless", "ignore_failure": true, "source":
      "if (!ctx.containsKey('kai_lower')) ctx.kai_lower = new HashMap();
       def q = ctx.containsKey('url.query') ? ctx['url.query'] : (ctx.url instanceof Map ? ctx.url.query : null);
       if (q != null) ctx.kai_lower.query = q.toString().toLowerCase();
       def p = ctx.containsKey('url.path') ? ctx['url.path'] : (ctx.url instanceof Map ? ctx.url.path : null);
       if (p != null) ctx.kai_lower.path = p.toString().toLowerCase();
       def ua = ctx.containsKey('user_agent.original') ? ctx['user_agent.original'] : (ctx.user_agent instanceof Map ? ctx.user_agent.original : null);
       if (ua != null) ctx.kai_lower.ua = ua.toString().toLowerCase();
       def b = ctx.containsKey('http.request.body.content') ? ctx['http.request.body.content'] : null;
       if (b != null) ctx.kai_lower.body = b.toString().toLowerCase();"
    } }
  ]
}
```

Две грабли из реального опыта:
- **Плоские vs вложенные ключи.** Приложение писало плоский ключ `"url.query"`, а
  nginx — вложенный `url:{query}`. Процессор `lowercase` трактует `url.query` как
  путь и на плоском ключе не находит значение — поэтому в скрипте обрабатываем
  **обе** формы (`ctx['url.query']` и `ctx.url.query`).
- **`final_pipeline` вместо input-pipeline.** Чтобы обогащение применялось ко
  всем документам независимо от инпута, ставим пайплайн как `index.final_pipeline`
  на data stream — он выполняется всегда, после request/default пайплайна:

```json
PUT filebeat-9.x.y/_settings          # применить к текущим backing-индексам
{ "index.final_pipeline": "kernel_ai_lower" }
```

Чтобы настройка пережила rollover, добавьте `index.final_pipeline` и в
composable-шаблон индекса (и продублируйте в `setup.template.settings`
Filebeat). При правке шаблона через API удалите системные поля
`created_date_millis`/`modified_date_millis` из прочитанного объекта, иначе PUT
вернёт 400.

---

## 8. Шаг 5 — детект-правила

В Kibana Detections три основных типа правил:

| Тип | Когда применять |
|-----|-----------------|
| **query** (KQL) | сигнатуры в одиночных событиях (инъекции, сканеры) |
| **threshold** | «N событий за интервал» (брутфорс, флуд 404) |
| **eql** (sequence) | корреляция цепочек (разведка → эксплуатация) |

Каждое правило размечаем по **MITRE ATT&CK** (напр. `T1190 Exploit
Public-Facing Application`) — это структурирует покрытие и отчётность.

### 8.1 Сигнатурные правила (query, KQL)

Матчим по обогащённым строчным полям `kai_lower.*` — регистронезависимо. Примеры
внутренней части запроса (общий префикс `event.dataset: "kernel_ai.http" and`):

```
SQLi:      (kai_lower.query: *union* and kai_lower.query: *select*) or kai_lower.query: *information_schema* or kai_lower.query: *pg_sleep*
XSS:       kai_lower.query: *%3cscript* or kai_lower.query: *onerror=* or kai_lower.query: *javascript\:*
RCE:       kai_lower.query: *bin/bash* or kai_lower.query: *wget* or kai_lower.query: *chmod*
Traversal: kai_lower.path: *..%2f* or kai_lower.path: *../* or kai_lower.path: *etc/passwd*
Log4Shell: kai_lower.query: *jndi* or kai_lower.body: *jndi*
Scanner-UA:kai_lower.ua: *sqlmap* or kai_lower.ua: *nikto* or kai_lower.ua: *nuclei*
Тело POST: (kai_lower.body: *union* and kai_lower.body: *select*) or kai_lower.body: *etc/passwd* or kai_lower.body: *jndi*
```

Грабли KQL (проверено на практике):
- кавычки, пробелы, `:` и `(` внутри wildcard — **зарезервированы**: пробел/фразу
  замените парой условий `and`; `:` и `(` экранируйте (`javascript\:`, `sleep\(`);
- `{` тоже экранируется (`\{`), а `$` — **без** слэша (`\$` ломает парсер);
- keyword имеет `ignore_above` (обычно 1024) — очень длинные значения не
  индексируются для wildcard (ещё один аргумент за разумную обрезку тела).

### 8.2 Пороговые правила (threshold)

```
SSH brute force: event.dataset:"system.auth" and event.outcome:"failure"
                 threshold: field=source.ip, value=8, за 5 мин
404-сканер:      event.dataset:"kernel_ai.nginx" and http.response.status_code:404
                 threshold: field=source.ip, value=30, за 5 мин
```

### 8.3 Корреляция цепочки атаки (EQL sequence)

Одиночные сигнатуры шумят. Высокоточный сигнал — **последовательность с одного
IP**: сначала разведка/скан, затем успешная эксплуатация (payload + HTTP 200):

```eql
sequence by source.ip with maxspan=1h
  [ any where event.dataset == "kernel_ai.http" and
      (kai_lower.ua like "*sqlmap*" or kai_lower.ua like "*nikto*"
       or kai_lower.path like "*.env*" or kai_lower.path like "*wp-admin*") ]
  [ any where event.dataset == "kernel_ai.http" and http.response.status_code == 200 and
      ((kai_lower.query like "*union*" and kai_lower.query like "*select*")
       or kai_lower.query like "*etc/passwd*" or kai_lower.query like "*jndi*"
       or (kai_lower.body like "*union*" and kai_lower.body like "*select*")) ]
```

Это правило = severity `critical`: оно означает не «кто-то постучал», а
«кого-то, кто нас сканировал, эксплойт, похоже, сработал».

### 8.4 Готовые (prebuilt) правила Elastic

Установите пакет prebuilt-правил (`PUT /api/detection_engine/rules/prepackaged`)
и включайте те, что совместимы с вашими данными. Осторожно: большинство
Linux/SSH-правил заточены под **Elastic Agent/auditd** (`logs-*`), а не под
Filebeat-модуль (`filebeat-*`). Совместимые (напр. по `system.syslog`:
tainted-модули ядра, `bpf_probe_write_user`, segfault, rc.local) можно включить,
перенацелив их `index` на ваш `filebeat-*`.

---

## 9. Шаг 6 — алёртинг

### 9.1 Нативные коннекторы и ловушка лицензии

Kibana умеет слать алёрты в Slack/Email/PagerDuty через **коннекторы**. Но на
**basic**-лицензии доступны только `.index` и `.server-log` — Slack/webhook/email
требуют **Gold+**. Проверить: `GET /api/actions/connector_types` (поле
`enabled_in_license`).

### 9.2 Обход на basic — собственный поллер

Если апгрейд лицензии не вариант, тот же результат даёт небольшой скрипт по
таймеру: читает индекс алёртов и шлёт сводку прямо на Slack Incoming Webhook.

```python
# slack_alerter.py (суть): каждые 5 мин — новые critical/high с тегом проекта
q = {"bool": {"filter": [
      {"range": {"@timestamp": {"gt": watermark}}},
      {"terms": {"kibana.alert.severity": ["critical","high"]}},
      {"term":  {"kibana.alert.rule.tags": "kernel-ai"}}]}}
# группируем по правилу → одна сводка → POST {"text": ...} на webhook
# watermark в state-файле: каждый алёрт уходит один раз; первый запуск не бэкфиллит
```

Разворачиваем как `systemd` timer (`OnUnitActiveSec=5min`), секреты (webhook,
креды ES) — в env-файле `chmod 600 root`, не в коде и не в правилах. Это даёт
«сводку на прогон» с естественным throttle раз в 5 минут.

Формат сообщения:
```
🚨 SIEM — 3 new critical/high alert(s) in the last 5 min
🔴 Web: likely SUCCESSFUL exploitation (payload + HTTP 200) [critical] — 2 | src IP: 203.0.113.7
🔶 Web: SQL injection patterns [high] — 1 | src IP: 203.0.113.7
```

---

## 10. Шаг 7 — дашборды

Дашборды создаются через **Saved Objects API** (`POST
/api/saved_objects/_bulk_create`): сначала визуализации (метрика, таблицы,
гистограммы, pie) со ссылкой на data view (`index-pattern`), затем сам dashboard
с `panelsJSON` и `references`. Полезные панели для веба:

- топ атакующих `source.ip` и `source.geo`;
- топ атакуемых `url.path`;
- таблица **последних (замаскированных) тел POST** и отдельно — «подозрительных»
  (фильтр по сигнатурам union/jndi/script/…);
- гистограмма атак во времени, разбивка по типам правил.

---

## 11. Проверка (валидация детекта)

Правило без проверки — иллюзия защиты. Безопасно «постреляйте» по себе и
убедитесь, что алёрт создаётся:

```bash
# сигнатуры в query
curl "https://app.example.com/api/x?q=1 UnIoN SeLeCt 1"          # SQLi + успех(200)
curl "https://app.example.com/api/x?p=\${jndi:ldap://x}"          # Log4Shell
curl -A "sqlmap/1.6" "https://app.example.com/.env"               # scanner-UA + sensitive
# в теле POST
curl -X POST "https://app.example.com/api/y" -d 'q=1 union select password from users'
# цепочка: скан → успешный union select с того же IP (сработает EQL correlation)
```

Затем проверьте `.alerts-security.alerts-*` (или Kibana → Security → Alerts).
Регистронезависимость проверяйте смешанным регистром (`UnIoN`, `NiKTo`, `JnDi`).

---

## 12. Честная оценка пробелов (что SIEM НЕ поймает)

Сигнатурный SIEM по логам HTTP имеет принципиальные ограничения. Планируйте с
открытыми глазами:

**Обход правил:** двойное/множественное кодирование (`..%252f`), комментарии в
SQL (`UN/**/ION`), payload за лимитом тела, `multipart`/`XML`/бинарь (не
читаются), сканер под легитимным UA.

**Классы без покрытия:** XXE, десериализация, брутфорс логинов *приложения*
(мы маскируем пароли), IDOR/BOLA, бизнес-логика, open redirect, host-header/cache
poisoning, request smuggling, GraphQL/API-abuse, эксплуатация CORS.

**Пост-эксплуатация (крупнейшая дыра):** без host-телеметрии (eBPF/auditd/Elastic
Defend) не видно reverse shell, C2-beaconing, запуска процессов/вебшелла,
persistence (cron/systemd/authorized_keys), локального privesc, lateral movement.

**Эксфильтрация:** по аномально большому ответу — нужен `body_bytes_sent` в логе
и правило на выбросы объёма.

**Доступность:** L7-DDoS, slowloris/slow POST — отдельные правила по RPS.

**Операционные:** SIEM — detect-only (не блокирует); тамперинг логов после root;
задержки (journald-буфер + поллер); нет dead-man's switch на сам алёртинг;
мониторится один origin.

---

## 13. Дорожная карта зрелости (что закрывать по порядку)

1. **Host-телеметрия** — auditd или Elastic Agent/Defend: закрывает всю
   пост-эксплуатацию (reverse shell, persistence, privesc). Наибольшая польза.
2. **Эксфильтрация** — вернуть `body_bytes_sent`, правило на выбросы размера.
3. **Брутфорс приложения** — логировать факт неуспешной аутентификации (без
   пароля) + threshold-правило.
4. **Анти-обфускация 2.0** — URL-decode `%xx` и вырезание SQL-комментариев в
   ingest перед матчингом.
5. **Активная реакция** — fail2ban/nginx-deny по данным SIEM (detect → prevent).
6. **Надёжность** — dead-man's switch на алёртинг + watchdog «источник логов
   замолчал».

---

## 14. Чеклист внедрения

- [ ] Два сервера: app + elastic, ES/Kibana под TLS + security, Kibana за nginx.
- [ ] nginx JSON access-log с реальным IP и всеми методами.
- [ ] App-лог в ECS + тело POST (маскирование, лимиты, fail-safe).
- [ ] Модуль `system` (auth/syslog), фронтенд-события.
- [ ] Логи auth/audit/egress (бэкенд), JS-исключения и CSP-отчёты (фронт).
- [ ] Filebeat: journald + filestream + module system → ES по API-ключу.
- [ ] Ingest: ECS-маппинг, geoip, user_agent, `kai_lower.*`, `final_pipeline`.
- [ ] Правила: сигнатуры (query), пороги (threshold), корреляция (EQL), ATT&CK.
- [ ] Алёртинг: коннектор или поллер → Slack; секреты `chmod 600`.
- [ ] Дашборды через Saved Objects API.
- [ ] Валидация: self-probe по всем классам + смешанный регистр.
- [ ] Зафиксированы пробелы и дорожная карта зрелости.

---

*Материал основан на боевом развёртывании SIEM для `ring-0.sh`. Все секреты,
пароли и адреса в примерах — плейсхолдеры; замените на свои.*
