# От лога к правилу: как я ищу атаки в Elastic на живом сервисе

> Практическая статья о detection engineering: не про готовые правила из коробки, а про то,
> как из телеметрии, которая у тебя **уже есть**, вытащить «повод» (lead) и превратить его в
> детект. Все примеры — с боевого сервиса [ring-0.sh](https://ring-0.sh), который круглосуточно
> ловит реальные сканеры, эксплойты и переборы. IP-адреса настоящие (это атакующие, не жалко).

---

## TL;DR

- Детект-инжиниринг — это цикл: **наблюдение → гипотеза → проверка → правило → тюнинг → корреляция**.
- Главная ошибка новичка — строить правило на **одном** сигнале (объём, число путей, наличие `../`).
  Живые данные почти всегда ловят на этом: легитимный краулер и сканер выглядят одинаково, пока
  не посмотришь на **комбинацию** признаков.
- Хорошее правило рождается не из «какие атаки бывают», а из вопроса «**что в моих логах ведёт себя
  ненормально и почему**».
- Три слоя: **nginx** (попытки) → **app/body** (инъекции) → **kernel/proc** (последствия: shell, egress).
- В конце — как я ускоряю рутину hunting'а с помощью MCP (LLM + Elasticsearch), и почему это
  «быстрые руки», а не «голова».

---

## Механизм: цикл detection engineering

Прежде чем лезть в данные, зафиксируем процесс. Правило не берётся из воздуха — оно проходит
через один и тот же конвейер:

```mermaid
flowchart LR
    A[Телеметрия<br/>access/auth/app логи] --> B[Baseline<br/>что такое норма]
    B --> C[Аномалия<br/>выброс в агрегации]
    C --> D[Гипотеза<br/>что это и почему]
    D --> E[Проверка ES-QL<br/>сколько сработает / FP]
    E --> F[Правило<br/>query / threshold / EQL]
    F --> G[Тюнинг<br/>allowlist, пороги]
    G --> H[ATT&CK + severity]
    H --> I[Корреляция + алерт]
    I -.новые наблюдения.-> B
```

Ключевой момент — шаги **C→D→E**. Именно там ты находишь «повод» и проверяешь его на реальных
данных, **до** того как создавать правило. Правило, написанное без этой проверки, либо молчит,
либо топит тебя в ложных срабатываниях.

---

## Стенд: что логируем и куда

На `ring-0.sh` вся телеметрия уезжает в Elastic через Filebeat. Смотрим, какие датасеты вообще
есть (это и есть «инвентаризация источников»):

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours
| STATS c = COUNT() BY event.dataset
| SORT c DESC
```

| event.dataset | events / 24h | что это |
|---|---|---|
| `system.syslog` | 20 164 | системный журнал |
| `kernel_ai.nginx` | 10 679 | **nginx access-логи (реальный клиентский IP)** |
| `kernel_ai.http` | 8 774 | access-логи уровня приложения (Flask) |
| `system.auth` | 1 646 | **аутентификация (SSH и пр.)** |
| `kernel_ai.frontend` | 163 | клиентские (браузерные) логи |
| `kernel_ai.app` | 6 | прикладные события |

Два вывода сразу:

1. **Web-атаки ищем в `kernel_ai.nginx`**, а не в `kernel_ai.http`. Nginx видит настоящий IP
   клиента и все запросы, включая те, что приложение отбрасывает раньше (аномальные методы,
   мусор). Это принципиально: правило «аномальный HTTP-метод» на уровне приложения не срабатывало,
   потому что до приложения такой запрос просто не доходил.
2. **Перебор паролей — это другой источник** (`system.auth`), с другой схемой полей. Значит и
   правило будет другим, и корреляция между «web» и «auth» — отдельная история (см. кейс 3).

---

## Разминка: baseline и топ-источники

Первый заход в любой охоте — «кто вообще шумит». Считаем по каждому источнику: сколько запросов,
сколько **уникальных путей**, сколько **разных статусов**.

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours
| STATS reqs = COUNT(),
        distinct_paths = COUNT_DISTINCT(url.path),
        statuses = COUNT_DISTINCT(http.response.status_code)
    BY source.ip
| SORT reqs DESC
| LIMIT 12
```

| source.ip | reqs | distinct paths | statuses | первое впечатление |
|---|---|---|---|---|
| `null` | 23 461 | 8 | 0 | ⚠️ пробел нормализации (см. ниже) |
| `185.70.54.21` | 12 191 | 79 | 3 | много всего — надо разбираться |
| `185.70.52.206` | 2 600 | 6 | 1 | ? |
| `149.3.36.8` | 2 152 | **104** | 2 | много путей — сканер? |
| `35.204.169.245` | 480 | 1 | 1 | ровно, 1 путь |
| `174.49.134.228` | 266 | 0 | 0 | 0 путей?! |
| `81.17.28.130` | 252 | **126** | 1 | **126 путей, 1 статус** 🚩 |
| `52.12.127.159` | 232 | 78 | 3 | много путей + разные статусы |
| `144.126.215.119` | 87 | 43 | 3 | мало запросов, много путей |

Уже здесь виден соблазн, о котором я предупреждал: «много уникальных путей» есть и у `81.17.28.130`
(126), и у `149.3.36.8` (104). Если построить правило только на этом — поймаем обоих. Но это
**разные** сущности, и мы это сейчас докажем.

Обрати внимание на аномалии-подсказки:

- `source.ip = null` (23 461) — у кучи событий **нет** IP. Это не атака, это **дефект
  нормализации**: часть событий (внутренние healthcheck'и, syslog без web-контекста) не имеет
  `source.ip`. Урок №0 детект-инжиниринга: **нормализуй прежде, чем детектить** — иначе твои
  агрегации врут. Такие события надо либо обогащать, либо явно исключать из web-охоты
  (`WHERE source.ip IS NOT NULL`).
- `174.49.134.228` — 266 запросов, но **0 путей и 0 статусов**. Потому что это вообще не web:
  это SSH-перебор, попавший в выборку через `system.auth`. Полей `url.path` там нет.

---

## Кейс 1. Разведка секретов: перебор `.env`

Берём подозреваемого №1 — `81.17.28.130` (126 путей, 1 статус). Классифицируем: раскладываем
по статусам и user-agent.

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours AND source.ip == "81.17.28.130"
| STATS reqs = COUNT(), agents = VALUES(user_agent.original)
    BY http.response.status_code
```

Результат: **252 запроса, все `404`**, один user-agent `Chrome/144`. Смотрим, **что** именно
перебирали:

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours AND source.ip == "81.17.28.130"
| STATS c = COUNT() BY url.path
| SORT c DESC
```

```
/.env            /.env.local        /.env.production   /.env.prod
/.env.dev        /.env.staging      /.env.test         /.env.qa
/.env.bak        /.env.backup       /.env.old          /.env.save
/.env.swp        /.env.example      /.env.dist         /public/.env
/public/.env.local   /public/.env.production   ... (всего 126 вариантов)
```

**Что это.** Бот перебирает все мыслимые имена файла с секретами (`.env` и его вариации в разных
директориях). Каждый запрос — новый путь, ответ всегда `404` (у нас нет такого файла). Ни одного
`200` — то есть он **ничего не нашёл**, но методично прочесал поверхность.

**Повод для правила (lead).** Не «много путей» сам по себе, а **комбинация**:

- один `source.ip`;
- высокий `COUNT_DISTINCT(url.path)` за короткое окно;
- **доля `404` близка к 100%** (перебор — это промахи);
- user-agent не в allowlist известных ботов.

**Гипотеза правила** (проверяем на данных, прежде чем создавать):

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 10 minutes AND event.dataset == "kernel_ai.nginx"
| STATS total = COUNT(),
        misses = COUNT(WHERE http.response.status_code == 404),
        paths = COUNT_DISTINCT(url.path)
    BY source.ip
| EVAL miss_ratio = misses::double / total
| WHERE paths >= 20 AND miss_ratio > 0.8
| SORT paths DESC
```

Если на исторических данных этот запрос стабильно возвращает только сканеры и **не** цепляет
живых пользователей — гипотеза верна, оформляем в **threshold/ES|QL detection rule**.

**ATT&CK.** [T1595 — Active Scanning](https://attack.mitre.org/techniques/T1595/) (+ [T1083 —
File and Directory Discovery](https://attack.mitre.org/techniques/T1083/)). Severity: medium
(это разведка, не пробитие — но повод занести IP в watchlist).

На проде это правило уже живёт под именем **«Web: sensitive file / dotfile probing»** и за сутки
дало 146 срабатываний.

---

## Кейс 2. Попытка эксплуатации: known-CVE probing

Теперь `144.126.215.119` — всего 87 запросов, но 43 пути и **3 разных статуса**. Мало объёма ≠
неинтересно. Разворачиваем запросы с методом, путём и query-строкой:

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours AND source.ip == "144.126.215.119"
| STATS c = COUNT()
    BY http.request.method, url.path, url.query, http.response.status_code
| SORT c DESC
```

Вот тут интереснее, чем у «тупого» перебора `.env`:

```
GET  /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php            404
GET  /lib/phpunit/phpunit/src/Util/PHP/eval-stdin.php               404
GET  /laravel/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php    404
GET  /www/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php        404
     ... (десятки префиксов пути к одному и тому же файлу)
POST /hello.world?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input   404
```

**Что это** — два разных, узнаваемых эксплойта:

1. `eval-stdin.php` — [**CVE-2017-9841**](https://nvd.nist.gov/vuln/detail/CVE-2017-9841), RCE
   в PHPUnit. Бот перебирает десятки вариантов пути (`/vendor/…`, `/lib/…`, `/laravel/…`), потому
   что не знает структуру проекта — и надеется, что где-то лежит уязвимый файл.
2. `POST …?%ADd allow_url_include=1 %ADd auto_prepend_file=php://input` — argument injection в
   PHP-CGI ([**CVE-2024-4577**](https://nvd.nist.gov/vuln/detail/CVE-2024-4577) / наследник
   CVE-2012-1823). Классика: заставить PHP исполнить тело запроса как код.

У нас нет PHP вообще, поэтому всё это — `404`, вреда ноль. Но **намерение** совсем другого уровня,
чем у кейса 1: это не разведка, это попытка **исполнить код**.

**Повод для правила (lead).** Здесь объём и доля `404` — **вообще не главное** (было всего 87
запросов). Главное — **сигнатура полезной нагрузки**: наличие маркеров эксплойтов в `url.path` /
`url.query`:

- `eval-stdin.php`, `php://input`, `auto_prepend_file`, `allow_url_include`;
- `../`, `..%2f`, `/etc/passwd`, `/proc/self/environ` (traversal/LFI);
- `<script`, `onerror=`, `union select`, `; drop table` (XSS/SQLi).

**Гипотеза правила** — не threshold, а **query rule на паттерны** (срабатывает даже с одного
запроса, потому что одна успешная RCE — это уже конец):

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.nginx"
    AND (url.path LIKE "*eval-stdin.php*"
      OR url.query LIKE "*php://input*"
      OR url.query LIKE "*auto_prepend_file*"
      OR url.path RLIKE ".*(\\.\\./|/etc/passwd|/proc/self/).*")
| KEEP @timestamp, source.ip, http.request.method, url.path, url.query, http.response.status_code
| SORT @timestamp DESC
```

**Разница с кейсом 1, которую важно проговорить в правиле:**

| | Кейс 1 (разведка) | Кейс 2 (эксплуатация) |
|---|---|---|
| тип правила | threshold (объём + доля 404) | query (сигнатура payload) |
| порог срабатывания | много запросов | **один** запрос |
| severity | medium | **high** |
| ATT&CK | T1595 / T1083 | [T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |

На проде это **«Web: path traversal / LFI attempt»** (high) — 5 срабатываний за сутки.

---

## Кейс 3. Pivot в другой источник: SSH-перебор

Помнишь `174.49.134.228` с «0 путей, 0 статусов»? Это web-охота его не объясняет — надо
**переключить датасет** на `system.auth`.

```esql
FROM filebeat-*
| WHERE event.dataset == "system.auth" AND source.ip == "174.49.134.228"
| STATS c = COUNT() BY event.action, user.name, event.outcome
| SORT c DESC
```

| event.action | user.name | outcome | count |
|---|---|---|---|
| ssh_login | `user` | failure | 88 |
| ssh_login | `admin` | failure | 88 |
| ssh_login | `debian` | failure | 88 |
| ssh_login | `ftp` | failure | 1 |
| ssh_login | `pi` | failure | 1 |

Словарный перебор по типовым логинам. А теперь — красивое: посмотрим **всех** переборщиков SSH.

```esql
FROM filebeat-*
| WHERE event.dataset == "system.auth"
| STATS fails = COUNT() BY source.ip, event.action
| SORT fails DESC
| LIMIT 15
```

Полтора десятка IP, каждый ровно по ~260 неудач — это **распределённый** перебор (ботнет). И среди
них внезапно всплывает `185.70.54.21` (190 неудач) — тот самый «высокообъёмный» web-клиент из
разминки. То есть один хост бьёт **и по web, и по SSH** — многовекторный. Отличный повод для
корреляции (ниже).

**Повод для правила (lead).** `event.outcome == "failure"` по `event.action == "ssh_login"`,
сгруппированный по `source.ip`, с порогом за окно:

```esql
FROM filebeat-*
| WHERE event.dataset == "system.auth"
    AND event.action == "ssh_login" AND event.outcome == "failure"
    AND @timestamp > NOW() - 15 minutes
| STATS fails = COUNT(), users = COUNT_DISTINCT(user.name) BY source.ip
| WHERE fails >= 20
| SORT fails DESC
```

**ATT&CK.** [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/). На проде —
**«SSH: multiple failed logins»**.

Мораль кейса: **одна аномалия («0 путей») — это дверь в другой источник данных.** Хороший
детект-инженер не бросает нить, а идёт за ней в соседний датасет.

---

## Кейс 4. Объёмный шум: флуд, автоматизация и baseline трафика

Кейсы 1–3 — про **сигнатуры и паттерны** (пути, статусы, auth). Кейс 4 — про **объём**: что
делать, когда один IP или весь сайт получает аномально много запросов. Это отдельный класс
угрозы (T1498/T1499) и отдельный класс ложных срабатываний (мониторинг, скрейпинг, свой
Playwright).

### Baseline: почасовой ритм

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.nginx" AND @timestamp > NOW() - 7 days
| STATS reqs = COUNT() BY DATE_TRUNC(1 hour, @timestamp)
| SORT reqs DESC
| LIMIT 10
```

Топ часов за неделю:

| час (UTC) | запросов |
|---|---|
| 2026-07-08 18:00 | 4 863 |
| 2026-07-08 19:00 | 4 347 |
| 2026-07-10 14:00 | 4 118 |
| 2026-07-11 07:00 | 3 770 |

Дневная норма — **600–1 000 req/ч**, пики от ботов — **до ~4 900**. Это и есть baseline для
War Room и для threshold-правил.

### Подозреваемый №1 по объёму: `185.70.54.21`

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.nginx" AND source.ip == "185.70.54.21"
    AND @timestamp > NOW() - 7 days
| STATS reqs = COUNT(), misses = COUNT(WHERE http.response.status_code == 404),
        ok = COUNT(WHERE http.response.status_code == 200) BY source.ip
```

Результат за 7 дней: **37 134 запроса**, `404 = 0`, **`200 ≈ 99.9%`**. Пиковая скорость:

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.nginx" AND source.ip == "185.70.54.21"
    AND @timestamp > NOW() - 7 days
| STATS reqs = COUNT() BY DATE_TRUNC(1 minute, @timestamp)
| SORT reqs DESC
| LIMIT 5
```

| минута (UTC) | req/min |
|---|---|
| 2026-07-10 14:58 | **282** |
| 2026-07-12 14:49 | **257** |
| 2026-07-10 13:34 | 208 |

User-Agent: ротация `Chrome` + `HeadlessChrome` + `curl`. Ходит по **валидным** `/api/*` — всё
`200`.

**Интерпретация.** Это **не** кейс 1 (нет 404) и **не** кейс 2 (нет CVE-сигнатур). Это
**автоматизация/скрейпинг** на существующих эндпоинтах. Security-alert здесь будет шуметь —
нужен **rate-limit** (nginx `limit_req`) и отдельный War Room, а не dotfile-rule.

**Повод для flood-правил (другой порог):**

- per-IP: **> 500 req/min** — явный флуд (наш легит-пик ~282/min → порог с запасом);
- суммарно: **> 5 000 req/ч** — всплеск трафика (baseline пики ~3 800–4 900).

На проде живут как `kernelai-flood-per-ip`, `kernelai-flood-traffic-spike`, `kernelai-flood-5xx-spike`
(severity: high, Slack). Дашборд: **War Room** (`kai-war-room`).

**ATT&CK.** [T1498 — Network Denial of Service](https://attack.mitre.org/techniques/T1498/) при
реальном флуде; для `185.70.54.21` — скорее **не DoS**, а observability + capacity planning.

---

## Кейс 5. POST-body: инъекции там, где nginx не видит тело

Кейсы 1–2 смотрят **URL и статус** в `kernel_ai.nginx`. Но SQLi/XSS/RCE часто живут в **теле
POST** — его видит только приложение. Поэтому отдельный датасет `kernel_ai.http` (Flask
`after_request` + маскирование секретов в теле).

### Почему отдельный источник

| Слой | Видит тело POST | Реальный IP |
|---|---|---|
| `kernel_ai.nginx` | нет | да |
| `kernel_ai.http` | **да** (sanitized) | да (если проброшен) |

Правила `Web (body):*` работают по `kernel_ai.http`. Edge-правила — по nginx. Оба нужны.

### Реальный lead: SQLi в легитимный эндпоинт

Алерты за 30 дней:

```esql
FROM .alerts-security.alerts-*
| WHERE kibana.alert.rule.name == "Web (body): SQL injection in POST body"
| STATS c = COUNT(), ips = VALUES(source.ip), paths = VALUES(url.path)
```

| срабатываний | IP | путь |
|---|---|---|
| 3 | `185.115.7.123` | `/api/frontend-logs` |

Эндпоинт **существует** и в норме принимает POST от фронтенда (`200`). Атакующий шлёт туда же,
но с SQLi в теле. По nginx это выглядит как обычный `POST 200` — без body-логирования правило
не построить.

Проверка в сырых логах:

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.http" AND source.ip == "185.115.7.123"
    AND url.path == "/api/frontend-logs" AND @timestamp > NOW() - 30 days
| STATS c = COUNT() BY http.response.status_code, http.request.method
```

`POST 200` — 166 раз (легитимный фон + атака), `POST 400` — 9 (отклонённые).

**Повод для правила.** Не путь и не статус, а **сигнатура в `http.request.body.content`**:
`UNION SELECT`, `' OR 1=1`, `; DROP`, и т.д. + ingest pipeline `kernel_ai_lower` для
case-insensitive match.

**Связанные срабатывания за 7 дней:**

| правило | severity | count |
|---|---|---|
| Web (body): SQL injection in POST body | high | 3 |
| Web: SQL injection patterns (URL/query) | high | 8 |
| Web (body): command injection / RCE in POST body | high | 2 |
| Web (body): XSS payload in POST body | medium | 2 |
| Web: Log4Shell / JNDI injection | critical | 4 |

**ATT&CK.** [T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/),
[T1059](https://attack.mitre.org/techniques/T1059/). Severity: high/critical по классу инъекции.

Дашборд: **kernel-ai — POST Body Attacks (SIEM)**.

### Hunting-lead из того же слоя

Пока не оформлен в правило, но стоит смотреть:

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.http" AND @timestamp > NOW() - 7 days
| WHERE url.path LIKE "*graphql*" OR url.path == "/hello.world"
| STATS c = COUNT() BY source.ip, url.path, http.request.method
```

`POST /hello.world`, `POST /api/graphql` — классические зонды; у нас `404`, но паттерн
повторяется с разных IP → кандидат на query-rule (см. [WEEKLY_HUNTING_PLAN_RU.md](./WEEKLY_HUNTING_PLAN_RU.md)).

---

## Кейс 7. Kernel-слой: от web-probe к shell (попытка → успех)

Кейсы 1–5 смотрят **логи приложения и nginx**. Но самый ценный вопрос другой: **эксплойт
сработал?** Постфактум это видно не по `404`, а по тому, что `gunicorn` внезапно породил
`/bin/bash` или `curl` наружу. Это уже ядро / процессы — третий слой телеметрии.

### Источник: `kernel_ai.ebpf`

На проде крутится read-only коллектор (`kernel-ai-ebpf-collector.service`): каждые 2 сек сканирует
`/proc` и логирует **новых детей** у `nginx`, `gunicorn`, `python`. События уходят в
`filebeat-*` с `event.dataset: kernel_ai.ebpf`.

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.ebpf"
| STATS total = COUNT(),
        heartbeats = COUNT(*) WHERE event.action == "collector_heartbeat",
        exec_events = COUNT(*) WHERE event.action == "web_stack_child_exec",
        suspicious = COUNT(*) WHERE labels.suspicious == true
```

После **48 часов** recon (Phase 1):

| метрика | значение |
|---|---|
| всего событий | 510 |
| heartbeat | 488 |
| exec (дети web-стека) | 22 |
| **suspicious** | **0** |

**Интерпретация.** Веб-стек «тихий» — ни одного shell/curl/wget от воркеров. Это и есть baseline
нормы перед включением алертов.

### Что считается легитимным (не алертим)

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.ebpf" AND event.action == "web_stack_child_exec"
| STATS c = COUNT() BY process.parent.name, process.name, labels.suspicious
| SORT c DESC
```

| parent | child | suspicious | что это |
|---|---|---|---|
| gunicorn | tracepath | false | сетевой probe, не RCE |
| python3 | cloud-id, apt-esm-hook | false | ubuntu motd/apt hooks |
| gunicorn | gunicorn | false | respawn воркера |
| nginx | nginx | false | worker process |

Правило должно срабатывать только на `labels.suspicious: true` (child ∈ `{sh, bash, curl, wget, ...}`
или подозрительный `process.executable`).

### Phase 2: два правила

**1. Точечный детект (query):**

```
event.dataset: "kernel_ai.ebpf"
and event.action: "web_stack_child_exec"
and labels.suspicious: true
```

→ `kernelai-kernel-unexpected-exec`, severity **critical**, Slack.

**2. Корреляция web → kernel (EQL):**

```eql
sequence by host.name with maxspan=30m
  [web] event.dataset == "kernel_ai.nginx" and (
    url.path like "*/.env*" or url.path like "*phpunit*" or url.path like "*eval-stdin*"
    or url.path like "*../*" or url.path like "*wp-admin*" or url.path like "*wp-login*"
  )
  [kernel] event.dataset == "kernel_ai.ebpf"
      and event.action == "web_stack_child_exec" and labels.suspicious == true
```

→ `kernelai-web-kernel-chain`, severity **critical**.

Логика: «на том же хосте сначала web-probe, потом подозрительный exec» — это уже не фоновый
сканер, а **попытка с последствием в ядре**. Окно 30 минут: эксплуатация редко мгновенная.

Дашборд: **kernel-ai — Kernel Invariants (Phase 2)** (`kai-kernel-invariants`).

**ATT&CK.** [T1059 — Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/)
+ [T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/).

### proc vs eBPF — это блокер?

**Нет.** На Phase 2 это не блокер. Коллектор сейчас в **proc-mode** (не kernel hook), потому что
на kernel 6.8 без BTF BCC-программа не загрузилась, а на хосте 2 GB RAM тяжёлый eBPF-агент
нежелателен. Но **формат событий и правила одинаковые** — `kernel_ai.ebpf`, те же поля, те же
detection rules. Proc даёт ~11 MB RAM и нулевой suspicious за 48 ч — для ring-0.sh этого достаточно.

eBPF (Phase 1b) — **апгрейд**, не prerequisite: когда появится BTF или 4 GB RAM, можно заменить
сборщик без переделки SIEM-правил.

---

## Кейс 6 (анти-кейс). Почему не всё, что шумит, — атака

Вернёмся к «страшным» героям разминки, которые **не** являются атакой. Это важнее, чем кажется:
90% работы над правилом — это **тюнинг ложных срабатываний**.

```esql
FROM filebeat-*
| WHERE @timestamp > NOW() - 24 hours
    AND source.ip IN ("149.3.36.8", "35.204.169.245")
| STATS reqs = COUNT(), agents = VALUES(user_agent.original)
    BY source.ip, http.response.status_code
```

- **`35.204.169.245`** — 480 запросов, все `200`, UA = `SentryUptimeBot`. Это **мониторинг
  аптайма**. Правило обязано его игнорировать (allowlist по UA/подсети). Иначе каждую минуту —
  ложный алерт.
- **`149.3.36.8`** — 104 **уникальных пути**, но в основном `200`/`304`. Тот самый двойник
  сканера из разминки. Разница — в **статусе**: он ходит по **существующим** страницам и получает
  контент. Это либо живой активный пользователь, либо добросовестный краулер. **Не** сканер.

Вот почему правило кейса 1 обязано содержать `miss_ratio > 0.8`: без этого условия `149.3.36.8`
(104 пути, но 200-е) сгенерировал бы ложный алерт, а `35.204.169.245` — фоновый шум.

И отдельно `185.70.54.21`: 12k запросов с **ротацией UA** (`Chrome` + `HeadlessChrome` + `curl`)
по нашим же валидным `/api/*` эндпоинтам, всё `200`. Это не энумерация (нет 404) и не эксплойт
(нет сигнатур) — это **автоматизация/скрейпинг на валидных ручках**. Отдельная категория, для неё
нужен отдельный разговор (rate-limit, а не security-alert)... пока не вспомнишь, что он же лезет в
SSH. Контекст решает.

**Правило анти-шума:**

```esql
// пример allowlist прямо в правиле
... | WHERE NOT (user_agent.original LIKE "*UptimeBot*"
              OR user_agent.original LIKE "*Googlebot*"
              OR source.ip IN ("<свои мониторинги>"))
```

---

## Корреляция: связать разведку и эксплуатацию

Отдельные алерты — это точки. Kill chain — это линия. Сила SIEM в том, чтобы сказать: «IP, который
5 минут назад сканировал `.env`, теперь **шлёт эксплойт**». В Elastic это делается **EQL sequence**:

```eql
sequence by source.ip with maxspan=30m
  [ any where event.dataset == "kernel_ai.nginx" and http.response.status_code == 404 ]
  [ any where event.dataset == "kernel_ai.nginx"
      and (url.path like "*eval-stdin.php*" or url.query like "*php://input*") ]
```

Такое правило поднимает severity, потому что «разведка → попытка эксплуатации с того же адреса» —
это уже осмысленная атака, а не фоновый шум. На проде живёт как `kernelai-web-attack-chain`.

---

## Что в итоге детектится (payoff)

Проверим, какие правила реально сработали за сутки — это замыкает цикл «lead → rule → alert»:

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 hours
| STATS c = COUNT() BY kibana.alert.rule.name, kibana.alert.severity
| SORT c DESC
```

| правило | severity | срабатываний / 7d |
|---|---|---|
| Web: sensitive file / dotfile probing | medium | 642 |
| Web: scanner — many 404s from one source | medium | 41 |
| Web: path traversal / LFI attempt | **high** | 36 |
| SSH: multiple failed logins | medium | 11 |
| Web: SQL injection patterns | high | 8 |
| Web (body): SQL injection in POST body | high | 3 |
| Web: Log4Shell / JNDI injection | critical | 4 |
| Web (nginx edge): anomalous HTTP method | medium | 3 |
| Web: likely SUCCESSFUL exploitation | **critical** | 1 |
| kernelai-flood-* (новые) | high | 0* |
| Kernel: unexpected child from web stack | **critical** | 0† |
| Chain: web probe then kernel unexpected exec | **critical** | 0† |

\* flood-правила добавлены 2026-07-12; на момент обновления статьи реального флуда выше порога не было — это хороший знак для baseline.

† kernel-правила (Phase 2) включены 2026-07-15; 0 срабатываний = baseline чистый, не баг.

Каждая строка здесь — это пройденный цикл: наблюдение в логах → повод → правило → тюнинг → ATT&CK.

---

## Бонус: AI-ускоренный hunting через MCP

Всё, что выше, я гонял не через клики в Kibana Discover, а через **MCP** (Model Context Protocol) —
LLM с прямым read-only доступом к Elasticsearch. Модель формулирует и выполняет ES|QL, я читаю
результат и думаю.

Важный принцип, который я вывел для себя (и рекомендую):

> **MCP — это быстрые руки, а не голова.** Он мгновенно пишет запрос и считает агрегацию. Но
> *гипотезу* («а что если один IP перебирает `.env`?»), *интерпретацию* («это recon, а не
> эксплуатация») и *решение* («это сигнал, а это healthcheck») формулирую я. Как только отдаёшь
> LLM «сделай мне правила» целиком — получаешь чёрный ящик, а на проде чёрный ящик = ложные
> срабатывания и пропуски.

Минимальная безопасная схема, если хочешь повторить:

- Отдельный **read-only** API-ключ, scoped строго на нужные индексы (`filebeat-*`,
  `.alerts-security.alerts-*`), привилегии `read` + `view_index_metadata` + `monitor`. Никакого
  write (проверяется тривиально: `PUT` должен возвращать `403`).
- Elasticsearch **не** торчит наружу — MCP ходит через локальный **SSH-туннель** до кластера.
- Официальный образ `docker.elastic.co/mcp/elasticsearch`, транспорт `stdio`, ключ и endpoint —
  только в локальном конфиге клиента.

Тогда AI ускоряет рутину (набор DSL, листание Discover), но не подменяет инженерное мышление —
которое и есть суть detection engineering.

---

## Чек-лист: как найти повод для правила

1. **Инвентаризуй источники** (`STATS BY event.dataset`) — знай, где что лежит.
2. **Нормализуй** — разберись с `null`-полями до того, как строить агрегации.
3. **Найди выброс** — `STATS reqs, distinct_paths, statuses BY source.ip`.
4. **Классифицируй** — разложи подозреваемого по статусам и user-agent. **Никогда** не делай
   вывод по одному сигналу.
5. **Сформулируй комбинацию** — что именно делает поведение аномальным (объём + доля промахов +
   сигнатура + не-allowlist).
6. **Проверь гипотезу на истории** — сколько сработает, сколько FP. Только потом создавай правило.
7. **Выбери тип правила** под задачу: threshold (перебор), query (сигнатура), EQL (цепочка).
8. **Затюнь** — allowlist мониторингов/краулеров/своих healthcheck'ов.
9. **Разметь** ATT&CK + severity.
10. **Скоррелируй** отдельные детекты в kill chain.

---

*Стенд: Elastic 9.4.3 (Elasticsearch + Kibana + Filebeat), nginx JSON access-логи → ingest
pipeline → ECS, кастомные detection rules + prebuilt Linux rules, алертинг в Slack. Все запросы
и данные — с боевого [ring-0.sh](https://ring-0.sh).*
