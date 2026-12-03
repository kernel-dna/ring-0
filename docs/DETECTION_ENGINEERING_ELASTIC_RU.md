# Detection Engineering, Elastic SIEM: логирование, рабочий механизм обнаружения атак

> Практическая статья на примере живого сервиса [ring-0.sh](https://ring-0.sh)
> (nginx → gunicorn/Flask → Filebeat → Elasticsearch → Kibana Detections → Slack).
> Не про «поставить Elastic и включить prebuilt rules», а про три вещи, которые
> отличают рабочий SIEM от демо: **как событие становится логом**, **какими
> правилами закрыть свой стек** и **как устроен цикл Detection Engineering**.

**Для кого:** backend/platform-инженеры, SecOps и те, кто строит детект на Elastic
с нуля или хочет понять, почему на публичном IP «тысячи атак» — в основном шум.

**Что внутри:** три топика + честный снимок живого SIEM + сквозной пример «от лога
к правилу». Глубокие hunting-кейсы с IP и ES|QL — в отдельном материале
[ELASTIC_ATTACK_HUNTING_RU.md](./ELASTIC_ATTACK_HUNTING_RU.md).

Связанные документы:
- охотничьи кейсы с живыми IP — [ELASTIC_ATTACK_HUNTING_RU.md](./ELASTIC_ATTACK_HUNTING_RU.md)
- пошаговый SIEM setup — [SIEM_WEBAPP_GUIDE_RU.md](./SIEM_WEBAPP_GUIDE_RU.md)
- реагирование — [INCIDENT_RUNBOOK_RU.md](./INCIDENT_RUNBOOK_RU.md)

---

## Оглавление

1. [TL;DR](#tldr)
2. [Как выглядит SIEM на живом интернете: шум vs реальные атаки](#как-выглядит-siem-на-живом-интернете-шум-vs-реальные-атаки)
3. [Топик 1 — Как событие превращается в лог и попадает в SIEM](#топик-1-как-событие-в-приложении-превращается-в-лог-и-попадает-в-siem)
4. [Топик 2 — Правила по архитектурному стеку ring-0.sh (+ Fintech)](#топик-2-какие-правила-покрывают-архитектурный-стек-ring-0sh)
5. [Топик 3 — Процесс Detection Engineering](#топик-3-как-протекает-процесс-detection-engineering)
6. [Сквозной пример: от запроса к алерту](#сквозной-пример-от-запроса-к-алерту)
7. [Что в итоге детектится (payoff)](#что-в-итоге-детектится-payoff)
8. [Заключение](#заключение)

---

## TL;DR

Три топика статьи:

1. **Рождение лога** — запрос → хук/access_log → JSON → Filebeat → ingest → `filebeat-*`.
2. **Правила по слоям стека** ring-0.sh (edge → app → auth → kernel) + отдельный блок для Fintech.
3. **Detection Engineering** — цикл от наблюдений к правилу, тюнингу и корреляции.

**Вишенка:** большинство веб-SIEM ловят *попытку* (404, CVE-path, SQLi в body).
Вопрос, который закрывает зрелый детект: **эксплойт сработал?** Ответ — не в
access-логе, а в том, что `gunicorn` внезапно породил `/bin/bash` или `curl`.
Три слоя: **nginx (попытки) → app/body (инъекции) → kernel/proc (последствия)**.

**Честное ожидание:** на публичном IP текущее состояние SIEM — это в основном
**шум интернета** (массовые сканеры). Редкая «настоящая» атака выглядит иначе:
цепочка, тело запроса, elevated severity, а в идеале — сигнал с host-слоя.
См. раздел ниже.

---

## Как выглядит SIEM на живом интернете: шум vs реальные атаки

Публичный сервис вроде [ring-0.sh](https://ring-0.sh) непрерывно получает чужой
трафик. Если открыть Kibana Alerts без контекста, кажется, что «нас постоянно
ломают». На практике **большая часть алертов — фоновый шум сканеров**, а не
инцидент, на который нужно будить on-call.

![Воронка: шум vs реальная атака](./assets/ring0-noise-vs-attack-funnel.png)

*Рис. 0. Воронка восприятия: сырые логи → medium (шум разведки) → high →
critical/host. Ценность SIEM — severity и цепочка, не число алертов.*

### Снимок за 7 дней (живой прод, ~2026-07)

| Метрика | Значение | Как читать |
|---|---|---|
| Запросы nginx | ~99 000 | обычный фон + сканы + пользователи |
| Уникальных IP | ~1 450 | большинство — разовые зонды |
| HTTP 404 | ~3 100 | энумерация и «не тот стек» |
| Алертов Security всего | **777** | воронка детекта |
| └ medium | **743** (~96%) | почти весь объём = шум/recon |
| └ high | **31** | уже «интереснее», но не всегда инцидент |
| └ critical | **3** | из них часть — selftest пайплайна |

Разбивка medium/high по правилам (тот же окна):

| Правило | Sev | Алертов / 7d | Класс |
|---|---|---|---|
| Web: sensitive file / dotfile probing | medium | **696** | шум разведки (`.env` и т.п.) |
| Web: scanner — many 404s from one source | medium | 39 | шум энумерации |
| Web: path traversal / LFI attempt | high | 28 | массовые LFI/CVE-зонды |
| SSH: multiple failed logins | medium | 7 | infra brute (фон ботнетов) |
| Web: likely SUCCESSFUL exploitation | critical | 1 | редкий «похож на успех»* |
| Kernel: unexpected child / web→kernel | critical | **0** | нет последствий на host |

\* одиночный critical с payload+200 нужно всегда перепроверять (часто selftest,
локальный вызов или ложное совпадение path) — см. runbook.

Типичные path из шума за ту же неделю: сотни `GET /.env` (301/404), пачки
`.../phpunit/.../eval-stdin.php` с 404 — интернет ищет чужой PHP-стек на вашем
Flask. Это **не** значит, что вас взломали; значит, периметр виден сканерам.

### Что такое «шум» в этом контексте

Шум — это события и алерты, которые:

1. **повторяются у всех** в интернете (`.env`, `wp-admin`, `phpunit`, GraphQL,
   `/.git`);
2. заканчиваются **404/301/403**, без follow-up на ваш реальный API;
3. не связаны с **identity / money / host-consequence**;
4. полезны для baseline и hunting, но **не как PagerDuty на каждый hit**.

На ring-0.sh medium-алерты (dotfile, 404-scanner) специально живут как
**обзор разведки**, а в Slack уходит только `high`/`critical` с тегом
`kernel-ai`. Иначе канал превращается в радио сканеров.

| Слой восприятия | Что видит аналитик | Действие |
|---|---|---|
| Discover / сырые логи | тысячи строк | hunting, не инцидент |
| medium alerts | «нас сканируют» | дашборд / недельный обзор |
| high alerts | целевой зонд / LFI / body | разбор по runbook |
| critical + host/EQL | возможный **успех** | немедленная реакция |

### Как выглядит реальная (или близкая к реальной) атака в SIEM

Шум — это **точка**. Атака, на которую стоит смотреть, — **линия** или смена слоя.

```
[шум]     IP → GET /.env → 404          → medium, можно не будить
[интерес] IP → пачка LFI/CVE path       → high, сверить с вашим стеком
[атака]   IP → recon 404  →  exploit path / SQLi body  → EQL chain
[успех]   … →  gunicorn породил bash/curl              → critical (kernel)
```

Признаки, что это уже не фон:

| Признак | Шум сканера | Похоже на атаку / инцидент |
|---|---|---|
| Разнообразие path | огромное, «не ваш стек» | бьёт в ваши реальные `/api/*` |
| Статусы | почти все 404 | смесь 404 → затем 200 на опасном path, или body-hit |
| Тело POST | пусто / нет | SQLi/RCE/XSS в `kernel_ai.http` |
| Повтор во времени | один sweep и ушёл | recon → exploit с того же IP (EQL) |
| Host | тишина / allowlisted children | `labels.suspicious: true` у web-стека |
| Параллельный контур | только web | web + SSH brute с того же ASN/IP |

**Как это читается в Kibana на практике:**

1. **War Room / Alerts** — сначала фильтр `severity: high OR critical` (не medium).
2. Открыть alert → `source.ip`, `url.path`, dataset (`nginx` vs `http` vs `ebpf`).
3. Рядом ES|QL: что ещё делал этот IP за час (status codes, unique paths, body).
4. Проверить kernel-слой: были ли suspicious children на хосте после зонда.
5. Только потом — блок / rate-limit / эскалация по [INCIDENT_RUNBOOK_RU.md](./INCIDENT_RUNBOOK_RU.md).

### Анти-примеры: громко, но не атака

Живые ложные «страшилки» с того же стенда (подробнее в hunting-статье):

- **Uptime-бот** — сотни `200`, UA вроде `SentryUptimeBot` → allowlist, иначе
  вечный FP.
- **Краулер / активный пользователь** — много уникальных path, но miss_ratio
  низкий (в основном 200/304) → не «scanner — many 404s».
- **Скрейпер валидных API** — тысячи `200` на `/api/*`, ротация UA → скорее
  rate-limit/abuse, чем signature-alert.
- **Kernel allowlist** — `gunicorn → tracepath`, `python3 → cloud-id` — норма
  хоста, не RCE.

Без таких оговорок SIEM «на реальных атаках» выглядит как сирена 24/7.
С оговорками — как **воронка**: снизу океан шума, наверху редкие события,
где нужна голова.

### Практический вывод для читателя

> Текущее состояние публичного веб-SIEM — это **детектор разведки и попыток**,
> в котором 9 из 10 алертов по объёму — шум. Ценность системы не в числе
> срабатываний, а в том, умеете ли вы **отделить фон**, поднять severity на
> цепочку/body/host и не проспать единственный critical, где попытка стала успехом.

Именно поэтому в топиках ниже акцент на качестве логов, карте правил по слоям
и цикле Detection Engineering — а не на «ещё 50 path-правил против сканеров».

Разбор конкретных IP и запросов — в
[ELASTIC_ATTACK_HUNTING_RU.md](./ELASTIC_ATTACK_HUNTING_RU.md).

---

## Топик 1. Как событие в приложении превращается в лог и попадает в SIEM

> **Вопрос топика:** не «куда ставить Filebeat», а **за счёт чего** HTTP-запрос
> становится структурированным событием с полями, пригодными для правила.

Короткий ответ: лог для детекта **не появляется сам**. Его нужно **спроектировать**
в трёх местах — на edge (nginx), в коде приложения (хуки + JSON-форматтер) и на
ingest в Elasticsearch. Ниже — как это сделано на ring-0.sh, по шагам жизни одного
запроса.

### 1.1. Что вообще считается «событием безопасности»

Не каждое `print` и не каждая строка `INFO` — событие для детекта. Для SIEM
нужны **факты и решения**:

| Факт | Пример | Зачем SIEM |
|---|---|---|
| HTTP-доступ | метод, path, status, IP, UA | разведка, эксплуатация, флуд |
| Тело запроса (маскированное) | POST с `UNION SELECT` | инъекции, которые edge не видит |
| Auth-решение | login fail / token revoke | брутфорс, угон сессии |
| Audit-действие | смена роли, экспорт | инсайдер / компрометация аккаунта |
| Host-следствие | child process web-стека | **успех** RCE, не попытка |

Принцип: логируйте **решения безопасности**, а не только exceptions.
Правило не родится из пустого датасета — и не родится из «сырого» combined-лога
nginx без стабильных полей `source.ip` / `url.path` / `event.dataset`.

### 1.2. Как логгер «крепится» к событию

Логгер не привязывается к каждой функции. Он состоит из двух частей:

1. **Инфраструктура** один раз настраивает формат и транспорт.
2. **Код в точке события** передаёт логгеру факт и его контекст.

![Как событие становится логом в ring-0.sh](./assets/ring0-log-birth-in-app-article.png)

*Рис. Рождение лога в приложении: frontend + backend. Редактируемый SVG для Figma —
[ring0-event-to-log-flow.svg](./assets/ring0-event-to-log-flow.svg).*

На backend это выглядит так:

```python
# Один раз при создании Flask app:
configure_logging(app)  # root logger → StreamHandler → JSON stdout

# В каждом модуле берём именованный канал, но ничего заново не настраиваем:
logger = logging.getLogger(__name__)

# Только в точке значимого события:
log_event(
    logger,
    "INFO",
    "app_startup",
    event_dataset="kernel_ai.app",
    component="webapp",
    operation="create_app",
    event_data={...},
)
```

`logging.getLogger(__name__)` не «оборачивает функцию». Он возвращает именованный
канал (`kernel_ai.services.network`, `kernel_ai.webapp` и т.д.), а запись
поднимается к уже настроенному root-handler. `JsonLogFormatter` превращает
`LogRecord + event_data` в одну JSON-строку.

#### Где логирование ставится автоматически

Cross-cutting события не нужно дублировать во всех обработчиках:

- Flask `before_request` создаёт `request.id`, замеряет время и безопасно
  захватывает body;
- Flask `after_request` один раз логирует **каждый** HTTP-ответ (`kernel_ai.http`);
- `window.error` и `unhandledrejection` автоматически ловят ошибки браузера;
- proc-collector автоматически замечает новые дочерние процессы web-стека.

Это middleware/hooks: одна точка покрывает много функций.

#### Где событие нужно логировать явно

Бизнес-смысл middleware не знает. Поэтому лог ставится **рядом с решением**:

```python
if not authorized:
    log_event(
        logger,
        "WARNING",
        "access_denied",
        event_dataset="app.auth",
        event_data={"user.id": user_id, "resource.id": resource_id},
    )
    raise Forbidden()
```

Для Fintech аналогично логируются `login_failed`, `mfa_denied`,
`transfer_approved`, `payout_rejected`, `beneficiary_added`, `role_changed`.
Не функция важна сама по себе, а **изменение состояния или security decision**.

Правило размещения:

| Где | Что логировать |
|---|---|
| Middleware / hook | одинаковые факты всех запросов: method, path, status, latency |
| Business/service layer | результат операции: approve/reject/change |
| AuthZ boundary | access granted/denied, роль, policy/reason |
| Integration boundary | вызов PSP/KYC/API: destination, outcome, latency (без секретов) |
| Job boundary | start/success/failure фоновой задачи |
| Exception boundary | один stack trace с operation/request.id, не пять дублей |

**Не надо логировать каждую функцию**, helper, итерацию цикла или render. Это
даёт шум, стоимость хранения и риск утечки данных, но почти не добавляет
детектируемой семантики.

#### Как это устроено на frontend

В ring-0.sh уже есть небольшая библиотека `window.frontendLogger`:

```javascript
frontendLogger.info("panel opened", { panel: "kernel-dna" });
frontendLogger.warn("API response delayed", { endpoint, durationMs });
frontendLogger.error("render failed", { component, reason });
```

Она:

1. строит событие (`level`, `message`, path, URL, UA, sessionId, meta);
2. складывает его в очередь (до 200);
3. отправляет batch до 20 событий каждые 3 секунды;
4. перед закрытием страницы использует `sendBeacon`;
5. backend принимает `POST /api/frontend-logs`, валидирует batch и пишет
   `frontend-events.jsonl` с dataset `kernel_ai.frontend`;
6. Filebeat доставляет JSONL в Elasticsearch.

Автоматически уже ловятся JS exceptions и rejected promises. Явно стоит
добавлять только действия, важные для диагностики или безопасности: отказ API,
смену security-настройки, результат критичной формы. Логировать каждый click и
scroll не нужно.

#### Нужна ли дополнительная библиотека

Для текущего ring-0.sh — **нет**:

- backend: стандартный Python `logging` + собственные `JsonLogFormatter` и
  `log_event()` уже решают задачу;
- frontend: собственный `frontendLogger` уже реализует API, очередь и transport.

Библиотека вроде `structlog`, OpenTelemetry или Sentry нужна не «чтобы появились
логи», а когда потребуются trace/span correlation, централизованный контекст,
sampling, sourcemaps и более надёжная доставка. Семантику бизнес-событий она всё
равно не придумает за приложение.

### 1.3. От сырого JSON к Elastic ECS

Пока поля называются как удобно разработчику (`source_ip`, `user_id`, `result`),
детект и корреляция хрупкие: каждое правило знает «свой» диалект. **Elastic
Common Schema (ECS)** — договорённость имён и вложенности, на которой живут
Kibana Security, detection rules и enrichment.

Ниже — маппинг **живого HTTP-события ring-0.sh** (не auth-login с другого
проекта): Flask-хук пишет access-лог → Filebeat/journald → enrichment
`kai_lower` → индексируемый документ для правил.

Данные на схеме сверены с кодом (`hooks.py`, `logging_setup.py`,
`kernel-ai.service`) и с продом (ES, 2026-07-17, `POST /api/frontend-logs`).

![HTTP-событие ring-0.sh: маппинг в Elastic ECS](./assets/ring0-ecs-mapping-http-article.png)

*Рис. 1. ring-0.sh: gunicorn/Flask → raw JSON (`kernel_ai.http`, body уже
с `***MASKED***`) → Filebeat + `kai_lower` → документ в `filebeat-*`.
Справа — группы полей; внизу — поток до Detections/Slack.
Заполнение того же шаблона в Figma: [FIGMA_FILL_RING0_ECS_RU.md](./assets/FIGMA_FILL_RING0_ECS_RU.md).*

Что важно считать с этой схемы (отличие от «классического» auth→ECS):

1. **Хук пишет ECS-имена сразу** (`source.ip`, `url.path`, `event.dataset`) —
   колонка Mapping у ring-0.sh — это в основном **enrichment**, не rename.
2. **Секреты маскируются в приложении** (`sessionId` → `***MASKED***`) до SIEM —
   иначе body нельзя слать в Elasticsearch.
3. **`kai_lower.*`** — lowercase-копии path/ua/body для сигнатур (`UnIoN`→`union`).
4. **Параллельно** тот же HTTPS даёт второй документ `kernel_ai.nginx` (без body).

```
Flask hooks → JSON journald → Filebeat → kai_lower → ES → Kibana Detections / Slack
```

| Поле в индексе | Зачем правилу |
|---|---|
| `event.dataset: kernel_ai.http` | фильтр слоя app |
| `source.ip` | threshold / EQL by IP |
| `url.path` + `kai_lower.path` | recon / path rules |
| `http.request.body.content` + `kai_lower.body` | Web (body): SQLi/XSS/RCE |
| `http.response.status_code` | miss_ratio, payload+200 |
| `request.id` | корреляция с `X-Request-ID` |

> Для Fintech/auth тот же каркас колонок, но другие поля (`user.*`,
> `event.outcome`, `session.id`) — см. §2.8. Старый auth-скрин с другого
> проекта не подставляй в статью про ring-0.sh.

### 1.4. Архитектура потоков на ring-0.sh

```
Клиент HTTPS
    │
    ▼
nginx (TLS, reverse proxy)
    │  access_log JSON ──► /var/log/nginx/kernel-ai.json.log
    │                      → Filebeat filestream
    │                      → pipeline kernel_ai_nginx
    │                      → event.dataset: kernel_ai.nginx
    ▼
gunicorn / Flask :8000
    │  after_request hook ─► JSON stdout → journald (kernel-ai.service)
    │                      → Filebeat journald + ndjson
    │                      → event.dataset: kernel_ai.http  (+ body)
    │  log_event(...) ─────► тот же journal → kernel_ai.app
    │
    ├─ POST /api/frontend-logs → frontend-events.jsonl → kernel_ai.frontend
    │
    └─ (параллельно) proc-collector → ebpf-events.jsonl → kernel_ai.ebpf

OS: /var/log/auth.log → Filebeat module system → system.auth

                    ▼
         Elasticsearch (:9200)
         final_pipeline: kernel_ai_lower
                    ▼
         Kibana Detection rules → .alerts-* → Slack (timer 5 мин)
```

Два сервера намеренно: app и Elastic разнесены. Даже если ломают приложение,
журнал и правила живут отдельно.

**Ключевая идея топика:** один клиентский HTTPS-запрос может породить
**несколько документов** в разных dataset'ах:

![Один HTTPS → два SIEM-документа](./assets/ring0-dual-documents-https.png)

*Рис. 2. Один запрос → `kernel_ai.nginx` (попытки, без body) и `kernel_ai.http`
(инъекции в body). Правила на этих dataset'ах — разные поверхности, не дубли.*

Детект строится не «на логе вообще», а на **правильном dataset для нужного вопроса**.

---

### 1.5. Edge: как nginx «рождает» лог попытки

На edge пишется **каждый** HTTP-запрос, включая те, что приложение никогда
не увидит (странный method, отсечённый до `proxy_pass`, мусорный URI).

#### Зачем отдельный JSON, а не `combined`

Стандартный combined неудобно парсить и часто теряет XFF. На ring-0.sh в
`http {}` заведён формат `json_analytics` (`escape=json`), а в `server {}` —
двойной access-log:

```nginx
# идея формата (в http {})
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
  ...
'}';

# в server {} сайта
access_log /var/log/nginx/kernel-ai.access.log;
access_log /var/log/nginx/kernel-ai.json.log json_analytics;
```

Уже на диске это **одна JSON-строка на запрос** — Filebeat может читать её как
ndjson, без grok-адa.

#### Что nginx знает, а чего не знает

Прокси пробрасывает клиентский IP в приложение:

```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

Но для детекта web-атак **источник истины всё равно nginx**:

| Видит | Не видит |
|---|---|
| реальный клиентский IP (`remote_addr` / XFF) | тело POST |
| все методы и полный URI | бизнес-смысл ответа приложения |
| status, latency, UA, bytes sent | «успел ли эксплойт породить shell» |

`/static/` у нас с `access_log off` — иначе SIEM тонет в JS/CSS. Это осознанный
trade-off: меньше шума, слепая зона на раздаче статики (для атак на API обычно
приемлемо).

#### Как сырой nginx-JSON становится `kernel_ai.nginx`

Filebeat filestream → ingest-pipeline **`kernel_ai_nginx`**:

1. drop локального шума (`remote_addr == 127.0.0.1`);
2. `event.dataset = kernel_ai.nginx`;
3. rename/convert в ECS: `http.request.method`, `http.response.status_code`,
   `url.path` / `url.query`, `user_agent.original`;
4. `source.ip` = `remote_addr`, с приоритетом первого hop из XFF;
5. enrichment: `geoip`, разбор User-Agent.

**Пример смысла после ingest** (схематично):

```json
{
  "@timestamp": "2026-07-16T06:12:01.000Z",
  "event.dataset": "kernel_ai.nginx",
  "source.ip": "81.17.28.130",
  "http.request.method": "GET",
  "url.path": "/.env",
  "http.response.status_code": 404,
  "user_agent.original": "Mozilla/5.0 ... Chrome/144",
  "source.geo.country_iso_code": "…"
}
```

Именно такие поля потом едят threshold-правила «много 404 / много sensitive path».

Полный путь nginx-диалекта в ECS:

![nginx raw → kernel_ai_nginx → ECS](./assets/ring0-ecs-mapping-nginx.png)

*Рис. 3. Edge ring-0.sh: сырой `json_analytics` (`remote_addr`, `request_uri`,
`status`) → pipeline `kernel_ai_nginx` → документ `kernel_ai.nginx` (+ geoip).
Тела POST здесь нет — это слепая зона edge.*

**Итог edge:** одно HTTPS-нажатие → JSON-строка на диске → документ
`kernel_ai.nginx`. Это слой **попыток**.

---

### 1.6. Приложение: конвейер «запрос → ECS JSON → journald»

Здесь происходит то, чего нет у «просто nginx + Filebeat»: приложение само
собирает **структурированное access-событие** и (для мутаций) — **маскированное тело**.

Разберём по слоям кода, как на ring-0.sh.

#### Шаг A — процесс обязан писать JSON в stdout

Systemd unit задаёт формат ещё до кода:

```ini
# deploy/kernel-ai.service
Environment=LOG_FORMAT=json
Environment=LOG_LEVEL=INFO
Environment=LOG_SERVICE_NAME=kernel-ai-backend
ExecStart=.../gunicorn --bind 127.0.0.1:8000 ... kernel_ai.webapp:app
```

Gunicorn пишет в stdout → systemd → **journald** unit `kernel-ai.service`.
Никаких «файлов access.log приложения» для HTTP: SIEM читает journal.

При старте Flask `configure_logging()` вешает на root-logger `StreamHandler` +
`JsonLogFormatter`: одна запись = одна JSON-строка. Базовые поля форматтера:

```python
# kernel_ai/logging_setup.py (смысл)
payload = {
    "@timestamp": ...,
    "log.level": record.levelname.lower(),
    "message": record.getMessage(),
    "service.name": service_name,   # kernel-ai-backend
    "logger.name": record.name,
}
# + всё из record.event_data (если передали)
return json.dumps(payload, ensure_ascii=True)
```

`event_data` — договорённость: хуки и `log_event()` кладут ECS-поля в
`extra={"event_data": {...}}`, форматтер **мержит** их в корень JSON.
Так из обычного Python `logging` получается SIEM-документ без отдельного SDK.

#### Шаг B — `before_request`: request.id + захват body

Пока поток тела ещё не съеден вьюхой:

```python
# kernel_ai/hooks.py — смысл before_request
g.request_id = incoming_X_Request_ID or uuid4().hex
g.request_started_ns = time.time_ns()
g.req_body_content, g.req_body_bytes = _capture_body()  # в try/except
```

Правила захвата тела — это и есть «безопасность логирования»:

| Ограничение | Значение на ring-0.sh | Зачем |
|---|---|---|
| Методы | только `POST/PUT/PATCH/DELETE` | GET без тела не трогаем |
| Размер чтения | ≤ 64 KiB | не тащить upload/бинарь в RAM |
| Content-Type | json / form / `text/` | сигнатуры атак осмысленны в тексте |
| Маскирование | `password`, `token`, `cvv`, `otp`, … → `***MASKED***` | иначе SIEM = склад секретов |
| Обрезка в логе | ≤ 2048 символов | хватает для SQLi/XSS-сигнатур, не для дампа |
| Ошибки | любой fail → `None`, запрос жив | логирование **никогда** не роняет HTTP |

Маскирование двухуровневое: для JSON — рекурсия по ключам; для form/raw —
regex на `key=value` / `"key": "value"`. Это компромисс: идеально не поймает
все формы секретов, но закрывает типичный clear-text в SIEM.

> Маскирование — не «удобство», а **условие**, при котором body вообще можно
> слать в Elasticsearch. Без него детект инъекций в POST конфликтует с
> хранением паролей и токенов.

#### Шаг C — `after_request`: сборка ECS access-события

После ответа собирается словарь и уходит в выделенный логгер
`kernel_ai.http.access`:

```python
# kernel_ai/hooks.py — смысл after_request
event_data = {
    "event.category": "web",
    "event.type": "access",
    "event.dataset": "kernel_ai.http",
    "request.id": request_id,
    "source.ip": first_hop_of_XFF_or_remote_addr,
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

`X-Request-ID` возвращается клиенту в заголовке ответа — тот же id лежит в логе.
Это дешёвая корреляция «тикет / жалоба пользователя ↔ событие в SIEM».

**Пример итогового JSON в journald** (схематично, POST с инъекцией):

```json
{
  "@timestamp": "2026-07-16T06:15:44.123456+00:00",
  "log.level": "info",
  "message": "http_request",
  "service.name": "kernel-ai-backend",
  "logger.name": "kernel_ai.http.access",
  "event.dataset": "kernel_ai.http",
  "request.id": "a1b2c3…",
  "source.ip": "185.115.7.123",
  "http.request.method": "POST",
  "url.path": "/api/frontend-logs",
  "http.response.status_code": 200,
  "http.request.body.content": "{\"events\":[{\"message\":\"' OR 1=1 --\"}]}",
  "event.duration": 12400000
}
```

Обратите внимание: status `200` здесь **не** значит «атака успешна» — часто
это просто «эндпоинт принял JSON». Успех смотрим на других слоях (топик 2, L4).

#### Шаг D — доставка из journald в Elasticsearch

Filebeat input `journald` (units: `kernel-ai.service`) + parser `ndjson`
разворачивает JSON-строку в поля документа. Дальше срабатывает
**`index.final_pipeline: kernel_ai_lower`** (на все `filebeat-*`):

- копирует в нижний регистр: `kai_lower.path`, `kai_lower.query`,
  `kai_lower.ua`, `kai_lower.body`;
- правила пишутся строчными (`*union*`, `*jndi*`) и ловят `UnIoN` / `JnDi`
  без зоопарка вариантов в каждом KQL.

Практическая грабля, которую мы уже поймали: Flask пишет **плоские** ключи
(`"url.query"`), nginx после ingest — часто **вложенные** (`url.query`).
Lowercase-скрипт обязан понимать **обе** формы, иначе app-body «молча» не
нормализуется и body-правила деградируют.

#### Два документа на один запрос — это фича

| Слой | Dataset | Body? | IP | Зачем правилу |
|---|---|---|---|---|
| nginx | `kernel_ai.nginx` | нет | реальный (edge) | recon, CVE-path, flood, странный method |
| app | `kernel_ai.http` | да (masked) | через XFF | SQLi/XSS/RCE **в POST** |

«SQLi в URL» на nginx и «SQLi в body» на app — не дубли, а **две поверхности**.
Edge не видит тело; app не всегда видит запросы, отброшенные до прокси.
Одно без другого — дыра в покрытии.

---

### 1.7. Другие способы «рождения» лога в том же SIEM

Не всё идёт через HTTP access-хук. На ring-0.sh ещё четыре канала:

#### A. Явные app-события — `log_event()` → `kernel_ai.app`

Хелпер `kernel_ai/logging_helpers.py` санитизирует payload (mask + truncate 512),
подмешивает `request.id` из контекста Flask и пишет structured event.
Это runtime/ops (старт, ошибки коллекторов) — для атак обычно вторично, но
тот же JSON-конвейер и тот же journald.

#### B. Frontend beacon → `kernel_ai.frontend`

```
Browser (frontend-logger.js)
  → POST /api/frontend-logs
  → write_frontend_event() → /opt/ring0/kernel-ai/logs/frontend-events.jsonl
  → Filebeat filestream → event.dataset: kernel_ai.frontend
```

На диске — JSONL с `message`, `url.path`, `session.id`, `error.stack_trace`
(с `safe_trim`). Для детекта важно дважды:

1. клиентские сбои / аномалии UX;
2. сам `POST /api/frontend-logs` — **поверхность для body-инъекций**
   (правила `Web (body):*` часто срабатывают именно здесь).

#### C. Host / proc-collector → `kernel_ai.ebpf`

Отдельный systemd-сервис раз в ~2 с сканирует `/proc`, ищет **новых детей**
родителей из `{nginx, gunicorn, python, python3}` и дописывает JSONL:

```json
{
  "event.dataset": "kernel_ai.ebpf",
  "event.action": "web_stack_child_exec",
  "process.name": "bash",
  "process.parent.name": "gunicorn",
  "labels.suspicious": true,
  "labels.collector": "proc"
}
```

`labels.suspicious` выставляется, если child из списка shell/curl/wget/… или
path содержит `/bin/sh` и т.п. Heartbeat раз в ~5 мин подтверждает, что
коллектор жив (иначе «тишина» неотличима от «всё спокойно»).

На текущем проде это **не** eBPF-hook (kernel 6.8 без BTF, хост 2 GB) —
read-only `/proc`. Формат событий и правила те же. Детект «успеха» не обязан
ждать идеальный eBPF: нужен стабильный dataset последствий.

#### D. OS auth → `system.auth`

Классика Filebeat module `system`: SSH fail/success из `/var/log/auth.log`.
Другая схема полей — и отдельный класс правил (brute). Pivot «странный web IP
→ смотри SSH» делается уже на этапе hunting / EQL, не «магически» одним логом.

---

### 1.8. Жизненный цикл одного запроса (сводка по времени)

```
t+0ms     TCP/TLS → nginx access_log JSON (попытка зафиксирована)
t+1ms     proxy_pass → gunicorn worker
t+1ms     before_request: request.id, body capture+mask
t+…       view / business logic
t+Nms     after_request: ECS event → JsonLogFormatter → stdout → journald
t+15–30s  Filebeat ship → ES ingest (kernel_ai_nginx и/или kai_lower)
t+1–5min  Detection rule interval → .alerts-security.alerts-*
t+≤5min   Slack-поллер (только high/critical, tag kernel-ai)
```

Параллельно (не на каждый HTTP): proc-collector может увидеть child web-стека
через 0–2 с после реального `exec` — это уже другой документ (`kernel_ai.ebpf`).

Доставка **at-least-once** (возможны дубликаты): нормально для детекта, плохо
для наивных «уникальных» счётчиков без дедупа по `event.id` / hash.

---

### 1.9. Какие поля реально ест детект (мини-контракт)

Если проектируете логи «под SIEM», зафиксируйте контракт полей **до** правил:

| Поле | Откуда | Для каких правил |
|---|---|---|
| `event.dataset` | код / ingest | фильтрация слоя |
| `source.ip` | nginx / XFF | threshold, EQL `sequence by` |
| `url.path`, `url.query` | nginx / app | recon, CVE, SQLi-URL |
| `http.response.status_code` | оба | miss_ratio, «payload+200» |
| `http.request.body.content` | только app | body SQLi/XSS/RCE |
| `kai_lower.*` | final_pipeline | регистронезависимые сигнатуры |
| `request.id` | app hook | корреляция с саппортом / трейсом |
| `labels.suspicious` | proc-collector | critical host-детект |
| `user_agent.original` | оба | allowlist ботов, hunting |

Нет поля в контракте → нет устойчивого правила. «Потом добавим в лог» обычно
означает месяцы дыры.

### 1.10. Чеклист «лог готов к детект»

- [ ] У события есть стабильный `event.dataset`
- [ ] Есть коррелируемые поля: `source.ip`, `url.path`, `http.response.status_code`, `request.id`
- [ ] Секреты и PII не попадают в clear text (mask + лимиты размера)
- [ ] Есть lowercase/нормализация для сигнатур (`kai_lower.*`)
- [ ] Edge и app не схлопнуты в один поток «на всякий случай»
- [ ] Body логируется только там, где это нужно, и только текстовые типы
- [ ] Логирование не может уронить запрос (`try/except` вокруг capture)
- [ ] Есть хотя бы один источник **последствий** (host/proc), иначе SIEM вечно
      отвечает только на вопрос «кто стучался», а не «кто вошёл»

---

## Топик 2. Какие правила покрывают архитектурный стек ring-0.sh

> **Вопрос топика:** какой **минимальный набор** правил закрывает nginx → app →
> auth → host, не превращая SIEM в справочник CVE-path.

Правило привязывается не к «CVE из блога», а к **слою архитектуры**, который
вы уже логируете. Ниже — карта покрытия живого стека.

### 2.1. Слои стека → поверхности атаки

```
Internet
  → [L1] nginx          — разведка, CVE-path, flood, anomalous method
  → [L2] Flask/gunicorn — инъекции в body, API abuse (частично)
  → [L3] OS auth        — SSH brute / sudo
  → [L4] Host/proc      — child exec, (план) egress
  → [Lx] Correlation    — цепочки attempt → exploit → consequence
```

### 2.2. L1 — Edge (nginx / `kernel_ai.nginx`)

| Правило | Тип | Что закрывает | ATT&CK | Sev |
|---|---|---|---|---|
| Web: sensitive file / dotfile probing | threshold | массовый перебор `.env`, dotfiles, секретных path | T1595, T1083 | medium |
| Web: scanner — many 404s from one source | threshold | enumeration / scanner (~30×404 / 5m / IP) | T1595 | medium |
| Web: path traversal / LFI attempt | query | `../`, `/etc/passwd`, LFI-зонды | T1190 | high |
| Web: SQL injection patterns (URL/query) | query | SQLi в URI/query | T1190 | high |
| Web: Log4Shell / JNDI injection | query | `${jndi:...}` | T1190 | critical |
| Web (nginx edge): anomalous HTTP method | query | методы, которые app не видит | edge abuse | medium |
| Web: likely SUCCESSFUL exploitation | query | payload + HTTP 200 | T1190 | critical |
| `kernelai-flood-per-ip` | threshold | ≳ 500 req/min с одного IP | T1498 | high |
| `kernelai-flood-traffic-spike` | threshold | ≳ 5000 req/h на сайт | T1498/T1499 | high |
| `kernelai-flood-5xx-spike` | threshold | всплеск 5xx / давление на backend | availability | high |

**Зачем слой обязателен:** без nginx вы не увидите запросы, отброшенные до
приложения, и потеряете реальный клиентский IP в части сценариев.

**Чего edge не закроет:** POST-body инъекции, успех RCE «тихо» при 200/404 на
безобидном path, бизнес-логику.

### 2.3. L2 — Application body (`kernel_ai.http`)

| Правило | Тип | Что закрывает | ATT&CK | Sev |
|---|---|---|---|---|
| Web (body): SQL injection in POST body | query | SQLi в теле | T1190 | high |
| Web (body): command injection / RCE in POST body | query | shell/curl/wget-паттерны в body | T1190, T1059 | high |
| Web (body): XSS payload in POST body | query | `<script`, `onerror=`… | T1190 | medium |
| Log4Shell / JNDI (shared) | query | JNDI в `kai_lower.body` | T1190 | critical |

Условие работы: хук захвата body + маскирование + `kai_lower`. Без этого
«правило на SQLi» существует только в PowerPoint.

### 2.4. L3 — Host auth (`system.auth`)

| Правило | Тип | Что закрывает | ATT&CK | Sev |
|---|---|---|---|---|
| SSH: multiple failed logins | threshold | словарный SSH brute (часто с botnet IP) | T1110 | medium |

На ring-0.sh это **инфраструктурный** контур, не login формы приложения.
Pivot «странное web-поведение → смотри SSH» — отдельный hunting-ход
(см. кейс 3 в hunting-статье).

### 2.5. L4 — Kernel / proc (`kernel_ai.ebpf`) — вишенка покрытия

| Правило | rule_id | Что закрывает | ATT&CK | Sev |
|---|---|---|---|---|
| Kernel: unexpected child from web stack | `kernelai-kernel-unexpected-exec` | nginx/gunicorn/python породили shell/`curl`/`wget`… | T1059 | **critical** |
| Chain: web probe → kernel unexpected exec | `kernelai-web-kernel-chain` | сначала web-зонд, потом suspicious child (30m, host) | T1190 + T1059 | **critical** |

Allowlist шума baseline: gunicorn→gunicorn, nginx→nginx, gunicorn→tracepath,
cloud-id/apt hooks.

![Attempt → success: web probe → kernel child](./assets/ring0-attempt-to-success-kernel.png)

*Рис. 4. Вишенка покрытия: L1 (кто ломился) → L4 (получилось ли). EQL-цепочка
и `labels.suspicious` поднимают severity до critical.*

**Смысл слоя:** правила L1–L2 отвечают «кто ломился». L4 отвечает
«**получилось ли**». Без L4 SIEM на публичном вебе — радар попыток, не детектор
компрометации.

### 2.6. Lx — Корреляция (EQL)

| Правило | Цепочка | Зачем |
|---|---|---|
| `kernelai-web-attack-chain` | 404-recon → exploit-path (тот же IP, ~1h) | отличить целевую атаку от фонового скана |
| `kernelai-web-kernel-chain` | web-probe → suspicious child | attempt → **success** |

Односигнальные правила дают объём. EQL даёт **смысл**.

### 2.7. Минимальный набор «покрыть стек ring-0.sh»

Если строите с нуля такой же стек, порядок включения:

1. Dotfile / 404-scanner / traversal / SQLi-URL / Log4Shell — **edge**
2. Body SQLi / RCE / XSS — **app**
3. Flood per-IP + 5xx spike — **availability**
4. SSH failed logins — **infra**
5. Unexpected child + web→kernel EQL — **consequence**
6. Recon→exploit EQL — **intent**

Не начинайте с десятков узких path-правил (GraphQL, `/hello.world`): при низком
объёме их съедает scanner/404-rule или hunting-заметка. Правила — за **классы
поведения**, не за каждый URL из threat intel.

### 2.8. Отдельно: правила, необходимые для Fintech

ring-0.sh — публичный demo/телеметрия, **не** платёжный контур. Но если тот же
паттерн SIEM переносить на Fintech (кошельки, переводы, карты, KYC), L1–L4
остаются фундаментом edge/RCE — и **недостаточны**. Ниже — обязательный
надстроечный контур.

#### 2.8.1. Что Fintech добавляет к модели угроз

| Риск | Почему edge/SQLi мало |
|---|---|
| Угон аккаунта / session | атака после успешного login |
| Мошеннические переводы / payout | легитимный API, аномальное поведение |
| Привилегии / admin abuse | инсайдер или компрометация staff |
| BOLA/IDOR | «правильный» запрос к чужому ресурсу |
| Карточные / PII утечки | детект vs запрет логировать PAN |
| Партнёрские API / SSRF / exfil | исходящий контур |

#### 2.8.2. События, без которых Fintech-детект не взлетит

Сначала **логи**, потом правила:

| Dataset (рекомендация) | Обязательные факты (без секретов) |
|---|---|
| `app.auth` | login success/fail, MFA challenge/result, logout, lockout, token issue/revoke, `user.id`, `session.id`, IP, UA |
| `app.audit` | смена роли, доступ к admin, экспорт выписок, смена лимитов, break-glass |
| `app.payment` / `app.transfer` | create/approve/settle/refund/payout: amount, currency, src/dst account (токены), status, initiator, channel |
| `app.api` | `api_key`/`client_id`, route, outcome, rate-limit hit |
| `app.egress` | исходящие вызовы к PSP/KYC/банкам: destination, status, bytes |

Card data / CVV / полный PAN в SIEM **не логировать**. Для детекта достаточно
токена карты, last4, amount, merchant_id, decision.

#### 2.8.3. Правила Fintech (минимальный must-have)

**A. Идентичность и сессия**

| Правило | Сигнал | Sev |
|---|---|---|
| App login brute / credential stuffing | N fail / user или / IP за окно; или fail→success с нового UA/ASN | high |
| Impossible travel / new device | success login с невозможной сменой гео/устройства | high |
| Session anomaly | concurrent sessions, token reuse after revoke, session fixation markers | critical |
| MFA bypass / fatigue | много MFA push deny/timeout → один success | high |

**B. Движение денег**

| Правило | Сигнал | Sev |
|---|---|---|
| Transfer velocity | N переводов / user / short window | high |
| Amount outlier | сумма ≫ user/merchant baseline (перцентили, не «магическое число») | high |
| New beneficiary + large payout | первый dst + крупная сумма в коротком TTL после login | critical |
| Refund / chargeback spike | аномалия refunds vs captures | medium–high |
| Mule pattern | много мелких in → один крупный out | critical |

**C. Авторизация и API (то, чего сигнатурный SQLi не видит)**

| Правило | Сигнал | Sev |
|---|---|---|
| BOLA/IDOR heuristic | 403/404 на чужие object id → затем 200 на другой id с тем же token (осторожно с FP) | high |
| Admin / privilege change | любое `app.audit` role escalate вне change window | critical |
| API key abuse | один key → аномальный RPS или fan-out по accounts | high |
| Mass enumeration | последовательный перебор account/iban/order id | high |

**D. Инфра + пост-эксплуатация (наследует ring-0.sh)**

Оставляете L1–L4 как есть: edge recon/exploit, body injection, flood, SSH,
**web→kernel**. Для Fintech critical RCE на payment-host — это уже не «сканер»,
а инцидент уровня регулятора.

**E. Что не класть в «ещё одно query-rule»**

- Граф связей mule-сетей, device fingerprint ML, vendor fraud score — это
  antifraud-платформа, не замена Detection Engineering в Elastic.
- Дублировать каждый ISO8583/PSP код ответа правилом SIEM — шум; лучше
  агрегаты и correlation с `app.payment`.

#### 2.8.4. Матрица: ring-0.sh vs Fintech

| Слой | ring-0.sh (live) | Fintech must-have |
|---|---|---|
| nginx edge | ✅ | ✅ (тот же) |
| POST body injection | ✅ | ✅ + жёстче маскирование PCI |
| SSH brute | ✅ | ✅ |
| Kernel unexpected child | ✅ | ✅ (ещё важнее) |
| App login / MFA / session | ❌ (нет продукта) | ✅ обязательно |
| Money movement / velocity | ❌ | ✅ обязательно |
| Admin audit / privilege | ❌ (taxonomy в гайде) | ✅ обязательно |
| BOLA/IDOR / API authZ | ❌ (осознанный gap) | ✅ обязательно |
| Egress to PSP/partners | частично в планах | ✅ |

**Вывод:** стек ring-0.sh хорошо учит **закрывать периметр и факт компрометации**.
Fintech поверх этого требует **identity + money + authZ** телеметрию. Без
`app.auth` / `app.payment` / `app.audit` любые «fintech rules» в Kibana — декорация.

---

## Топик 3. Как протекает процесс Detection Engineering

> **Вопрос топика:** как из шума и аномалий получить правило, которое не молчит
> и не топит Slack — **до** того как вы нажали «Create rule» в Kibana.

### 3.1. Определение без маркетинга

**Detection Engineering** — дисциплина превращения телеметрии в **проверяемые,
тюнируемые, привязанные к угрозе** правила с понятным FP-профилем и владельцем.

Это не «написать KQL». Это цикл, в котором правило — артефакт в конце, а не
в начале.

### 3.2. Конвейер

![Цикл Detection Engineering](./assets/ring0-detection-engineering-cycle.png)

*Рис. 5. Цикл DE: от телеметрии до runbook. Критический участок — lead →
гипотеза → проверка ES|QL **до** Create rule.*

```mermaid
flowchart LR
    T[Телеметрия] --> B[Baseline]
    B --> A[Аномалия / lead]
    A --> H[Гипотеза]
    H --> V[Проверка ES\|QL<br/>hit count + FP]
    V --> R[Правило<br/>query / threshold / EQL]
    R --> U[Тюнинг<br/>allowlist / порог]
    U --> M[ATT&CK + severity + alert]
    M --> C[Корреляция / runbook]
    C -.-> B
```

Критический участок — **A→H→V**. Правило без проверки на истории либо молчит,
либо топит канал алертов.

### 3.3. Шаги подробно

#### 1) Инвентаризация телеметрии

Вопрос: «Что у меня уже есть?» не «Какие CVE модны?».

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours
| STATS c = COUNT() BY event.dataset
| SORT c DESC
```

Нет dataset → нет правила на этом слое. Сначала логирование (топик 1), потом детект.

#### 2) Baseline «что нормально»

Без нормы любой пик — «атака». Для ring-0.sh норма включает:

- фоновые сканеры с 404;
- gunicorn→tracepath;
- легитимные краулеры с высоким разнообразием path и низким miss_ratio.

Baseline — таблица/запрос, не ощущение.

#### 3) Lead (повод)

Lead — наблюдение, которое **не объясняется** нормой:

- один IP и пачка `.env` 404;
- POST с `UNION` в body;
- web-probe и сразу child `bash` у gunicorn.

Источники lead: hunting ES|QL, алерт-шум, post-incident, threat intel
(осторожно: intel без вашей телеметрии = чужой use-case).

#### 4) Гипотеза

Одной фразой: «это X, потому что Y, отличить от Z так-то».

Пример: «это сканер секретов, а не пользователь: высокий miss_ratio + sensitive
paths; краулер отсекаем по miss_ratio &lt; 0.8».

#### 5) Проверка до правила

На исторических данных:

- сколько hit'ов за 7/30 дней?
- кто в allowlist окажется легитимным?
- какой порог отделяет фон от инцидента?

Если за неделю 10 000 FP — это не «потюним потом», это плохое условие.

#### 6) Выбор типа правила

| Тип | Когда |
|---|---|
| **Query** | есть надёжная сигнатура (path, body pattern, label) |
| **Threshold** | важен объём/частота (404/min, req/min, fail/min) |
| **EQL** | важен порядок событий (recon→exploit, probe→shell) |

Не тащите EQL туда, где хватает threshold — сложнее тюнить и объяснять.

#### 7) Severity, ATT&CK, маршрутизация

- medium — hunting / дашборд / низкий шум;
- high — Slack, нужен взгляд;
- critical — «успех» или близко (RCE, web→kernel, money+new beneficiary).

ATT&CK нужен не для галочки, а чтобы видеть **дыры покрытия** (есть T1595,
нет T1078 — значит identity не закрыт).

#### 8) Тюнинг и allowlist

После включения — обязательно окно наблюдения. Allowlist только с причиной
(process path, ASN, service account), не «IP друга».

#### 9) Корреляция и runbook

Правило без «что делать» создаёт тревогу, не безопасность. У ring-0.sh:
War Room → проверка IP/path → host children → изоляция / rate-limit
([INCIDENT_RUNBOOK_RU.md](./INCIDENT_RUNBOOK_RU.md)).

#### 10) Обратная связь в baseline

Каждый FP и каждый true positive обновляют норму. DE без этой петли гниёт
в сторону либо тишины, либо сирены.

### 3.4. Анти-паттерны

| Анти-паттерн | Почему ломает |
|---|---|
| Правило из CVE-блога без ваших логов | другие path, другой стек, другой фон |
| Один признак (`есть ../`) | краулеры и сканеры неразличимы |
| Десятки path-правил вместо классов | шум + пропуски новых зондов |
| Critical на каждый 404 | выгорание on-call |
| Только edge, без body и host | слепота к успешной эксплуатации |
| Логировать PAN/пароли «для детекта» | compliance-инцидент вместо security |

### 3.5. Роли и ритм

| Роль | Делает |
|---|---|
| Detection engineer | lead → rule → FP-budget |
| App/platform | рождает логи (топик 1), маскирование, `request.id` |
| On-call / IR | runbook, подтверждение TP/FP |
| Product (Fintech) | определяет money/auth события и риск-appetite |

Практичный ритм: **еженедельный hunting** (1–2 lead'а) + ревью FP по high/critical.
Не плодить правила каждый день — покрывать классы и цепочки.

### 3.6. Где в цикле «вишенка»

```
Попытка (L1/L2)  →  правило medium/high
Успех  (L4/EQL)  →  правило critical
```

Detection Engineering на вебе без вопроса «а сработало ли?» останавливается
на половине kill chain. Закрытие attempt→consequence — и есть зрелость,
которую не даёт ни один набор prebuilt nginx rules из коробки.

### 3.7. Мини-чеклист перед merge правила

- [ ] Есть dataset и поля, на которые опираетесь
- [ ] Есть гипотеза и ES|QL-проверка на 7–30 днях
- [ ] Понятен FP-бюджет (сколько алертов/день приемлемо)
- [ ] Выбран правильный тип (query/threshold/EQL)
- [ ] Severity соответствует «попытка» vs «успех»
- [ ] Есть ATT&CK + tag для маршрутизации (например `kernel-ai`)
- [ ] Есть строка в runbook / War Room
- [ ] Назначен владелец тюнинга на первую неделю

---

## Сквозной пример: от запроса к алерту

Три топика выше — теория. Ниже — один живой сценарий, где они сходятся в одну линию.
IP и цифры — с боевого `ring-0.sh`; полный разбор — в
[ELASTIC_ATTACK_HUNTING_RU.md](./ELASTIC_ATTACK_HUNTING_RU.md) (кейс 1).

### Шаг 1. Событие рождается (топик 1)

Бот `81.17.28.130` шлёт `GET /.env`, `GET /.env.local`, … — сотни вариантов.

1. **nginx** пишет JSON в `/var/log/nginx/kernel-ai.json.log` → Filebeat →
   `event.dataset: kernel_ai.nginx`, реальный IP, status `404`.
2. До Flask запрос **доходит**, но ответ — 404; `after_request` всё равно пишет
   `kernel_ai.http` **без тела** (GET). Для этого кейса важен именно nginx-слой.
3. Ingest: `kernel_ai_nginx` + `kai_lower` → документ в `filebeat-*`.

Без edge-лога мы бы видели только «ещё один 404 в приложении», без масштаба
перебора с одного IP.

### Шаг 2. Правило, которое закрывает класс атаки (топик 2)

Это не «правило на `/.env`», а **класс поведения** на L1:

| Условие | Зачем |
|---|---|
| один `source.ip` | фокус на источнике |
| `COUNT_DISTINCT(url.path) ≥ 20` за окно | энумерация, не один промах |
| `miss_ratio > 0.8` (доля 404) | отсечь краулеров с 200/304 |
| `event.dataset == kernel_ai.nginx` | edge, не app |

На проде: **«Web: sensitive file / dotfile probing»**, severity **medium**, ATT&CK
T1595/T1083. За 7 дней — **686** срабатываний: типичный **шум разведки**, не PagerDuty.

### Шаг 3. Detection Engineering в действии (топик 3)

Как это правило появилось — не из CVE-листа, а из цикла:

```
baseline (топ IP по path diversity)
  → аномалия: 126 путей, все 404, один IP
  → гипотеза: перебор секретов, не пользователь
  → ES|QL на 7/30 дней: только сканеры, не краулеры
  → threshold rule + allowlist UptimeBot/Googlebot
  → medium severity (recon, не success)
  → War Room + weekly hunting, не Slack на каждый hit
```

**Где здесь «реальная атака»?** Пока только recon. Если тот же IP позже шлёт
LFI/CVE-path (high) или порождает `bash` у gunicorn (critical) — срабатывают
правила L1/L4 и EQL-цепочки из топика 2. Именно так SIEM отличает **фон** от
**линии атаки**.

### Что показать на скриншотах для публикации

| # | Что снять / вставить | Зачем читателю |
|---|---|---|
| 0 | Рис. 0 — воронка шум/атака | ожидание от публичного SIEM |
| 1 | Рис. 1–3 — ECS HTTP, dual docs, nginx | топик 1 «как рождается лог» |
| 2 | Kibana Alerts: high/critical vs medium | живые цифры |
| 3 | Discover: один IP, path + 404 | рождение lead |
| 4 | Рис. 4 — attempt→success | вишенка |
| 5 | Рис. 5 — цикл DE | топик 3 |
| 6 | War Room `kai-war-room` | operational view |

---

## Что в итоге детектится (payoff)

Снимок с живого Elastic за **7 дней** (~2026-07-16). Проверка:

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 7 days
| STATS c = COUNT() BY kibana.alert.rule.name, kibana.alert.severity
| SORT c DESC
```

### Алерты по правилам

| Правило | Sev | / 7d | Слой |
|---|---|---|---|
| Web: sensitive file / dotfile probing | medium | **686** | L1 edge |
| Web: scanner — many 404s from one source | medium | 39 | L1 edge |
| Web: path traversal / LFI attempt | high | 30 | L1 edge |
| SSH: multiple failed logins | medium | 7 | L3 auth |
| Web (nginx edge): anomalous HTTP method | medium | 1 | L1 edge |
| Web: likely SUCCESSFUL exploitation | critical | 1* | L1 edge |
| Kernel: unexpected child / web→kernel chain | critical | **0** | L4 host |
| `kernelai-flood-*` | high | 0 | availability |

\* перепроверять: selftest / локальный вызов / ложное совпадение path+200.

### Телеметрия за 24 ч (контекст объёма)

| event.dataset | events / 24h |
|---|---|
| `system.syslog` | 9 306 |
| `kernel_ai.nginx` | 3 481 |
| `kernel_ai.http` | 1 638 |
| `system.auth` | 747 |
| `kernel_ai.ebpf` | 307 |
| `kernel_ai.frontend` | 63 |

**Как читать payoff:** строки с сотнями medium — **рабочий радар разведки**.
Нули на kernel/flood при живом трафике — **чистый baseline**, не «сломанный SIEM».
Critical с ненулевым счётчиком без host-подтверждения — повод для runbook, не
паники.

Подробные кейсы с IP, запросами и anti-кейсами — в
[ELASTIC_ATTACK_HUNTING_RU.md](./ELASTIC_ATTACK_HUNTING_RU.md).

---

## Заключение

1. **На публичном IP SIEM по объёму — это шум разведки** (~96% medium за неделю на
   ring-0.sh). Реальная атака читается как цепочка и/или смена слоя, не как
   одиночный `GET /.env`.
2. **Лог рождается в коде и на edge**, не в Elasticsearch. Хуки, маскирование,
   journald/JSONL и ingest — часть detection surface.
3. **Покрытие стека** — карта слоёв (nginx → app → auth → kernel → EQL), не список
   CVE. Для Fintech поверх этого обязательны identity, money и authZ.
4. **Detection Engineering** — цикл проверки гипотез на ваших данных; правило —
   последний шаг, critical — за фактом компрометации, не за каждым сканом.

Дальше по материалу: живые кейсы и запросы — в
[ELASTIC_ATTACK_HUNTING_RU.md](./ELASTIC_ATTACK_HUNTING_RU.md); внедрение
пайплайна с нуля — в [SIEM_WEBAPP_GUIDE_RU.md](./SIEM_WEBAPP_GUIDE_RU.md).

---

## Чеклист перед публикацией

- [ ] Скриншоты из раздела «Сквозной пример» (Alerts, Discover, War Room)
- [ ] Финальная вычитка: убрать внутренние selftest-правила из публичного текста
- [ ] Выбрать площадку: Habr / личный блог
- [ ] (Опционально) EN-версия или ссылка только на hunting EN
- [ ] Обновить payoff за 7 дней перед выходом (MCP / Kibana)
