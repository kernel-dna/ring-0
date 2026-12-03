# Kernel-level baseline & anomaly detection — архитектура потоков

> Design-doc для ring-0.sh: как связать **веб-SIEM (nginx)**,
> **eBPF-наблюдение ядра** и **приватный близнец** в одну систему
> детекта. Фокус — не live-diff двух серверов, а **профили поведения**
> + корреляция слоёв.

---

## 1. Три оси эталона (что с чем сравниваем)

```mermaid
flowchart TB
    subgraph axes["Источники «нормы»"]
        T["Временна́я ось<br/>self-baseline на проде<br/>(EWMA / z-score / drift)"]
        S["Структурная ось<br/>инварианты allowlist<br/>(exec / egress / secrets)"]
        P["Пространственная ось<br/>приватный близнец<br/>(golden profile offline)"]
    end

    subgraph signals["Сигналы с прода"]
        E["eBPF events<br/>execve / connect / open"]
        M["Kernel DNA metrics<br/>syscall n-grams / load"]
        N["nginx ECS logs<br/>kernel_ai.nginx"]
    end

    T --> DET
    S --> DET
    P --> DET
    E --> DET
    M --> DET
    N --> DET

    DET["Детектор + коррелятор"]
    DET --> ES["Elasticsearch SIEM"]
    DET --> UI["Kernel DNA UI"]
    DET --> SL["Slack alerter"]
```

| Ось | Вопрос | Где живёт | Нужен ли близнец |
|---|---|---|---|
| **Структурная** | «Этот процесс **вообще** может делать X?» | allowlist-правила eBPF | нет |
| **Временна́я** | «Сегодня этот сервис **ведёт себя иначе**, чем вчера?» | Kernel DNA ML на проде | нет |
| **Пространственная** | «Пороги и профили **валидны** под нагрузкой?» | offline-обучение на близнеце | да |

---

## 2. Общая топология (прод + близнец + SIEM)

```mermaid
flowchart LR
    subgraph internet["Internet"]
        ATK["Атакующие / боты"]
        USR["Легит пользователи"]
    end

    subgraph prod["Прод: 3.69.61.160 (public)"]
        NGX["nginx edge"]
        APP["kernel-ai<br/>gunicorn / python"]
        EBPF_P["eBPF sensor<br/>(Tetragon / Falco / BCC)"]
        DNA["Kernel DNA collector<br/>+ ML pipeline"]
        FB_P["Filebeat"]
    end

    subgraph shadow["Близнец: private VPC only"]
        NGX_S["nginx (копия конфига)"]
        APP_S["kernel-ai (копия кода)"]
        EBPF_S["eBPF sensor (тот же)"]
        LOAD["Load generator /<br/>traffic replay"]
        MIRROR["(опц.) mirror sink<br/>детонационная песочница"]
    end

    subgraph siem["Elastic SIEM: 3.127.231.182"]
        ES["Elasticsearch"]
        KB["Kibana / Security"]
        RULES["Detection rules<br/>+ EQL correlation"]
        DASH["War Room + Kernel alerts"]
    end

    ATK --> NGX
    USR --> NGX
    NGX --> APP

    NGX --> FB_P
    APP --> FB_P
    EBPF_P --> FB_P
    DNA --> FB_P

    LOAD --> NGX_S
    NGX_S --> APP_S
    MIRROR -.->|опц. зеркало атак| NGX_S
    EBPF_S --> ES
    NGX_S --> ES

    FB_P --> ES
    ES --> RULES
    RULES --> KB
    RULES --> DASH
    RULES --> SL["Slack timer"]
```

**Ключевое:** близнец **не** сравнивается с продом в реальном времени 1:1.
Он даёт **golden profile** и **детонацию**; прод сравнивается с **собой во времени**
и с **жёсткими инвариантами**.

---

## 3. Поток A — структурные инварианты (слой 1, самый дешёвый)

Высокосигнальные события ядра. Не требуют ML и близнеца.

```mermaid
sequenceDiagram
    participant K as Linux kernel
    participant E as eBPF sensor
    participant F as Filebeat
    participant ES as Elasticsearch
    participant R as Detection rule
    participant S as Slack

    K->>E: execve(nginx→/bin/sh)
    E->>E: filter: parent in {nginx, gunicorn}
    E->>F: ECS event (process.parent.name, process.name, cgroup)
    F->>ES: index filebeat-*
    ES->>R: rule: unexpected child process
    R->>S: high severity digest
```

**События (минимальный набор):**

| event.type | Условие | severity |
|---|---|---|
| `process_started` | parent ∈ {nginx, gunicorn} AND child ∈ {sh, bash, python -c, curl, wget, nc} | critical |
| `network_connection` | initiator = gunicorn AND direction = egress AND not allowlisted | high |
| `file_access` | path ∈ {/etc/shadow, .env, id_rsa, /proc/self/environ} | high |
| `privilege_change` | setuid / capset / ptrace от веб-воркера | critical |

**Поток данных:**

```
kernel hook (tracepoint/kprobe)
    → eBPF filter (cgroup / comm / parent comm)
    → JSON ECS (event.dataset: kernel_ai.ebpf)
    → Filebeat / Elastic Agent
    → filebeat-*
    → Kibana rule (immediate, no baseline)
    → Slack (high/critical)
```

**Почему это работает без baseline:** веб-воркер **никогда** не должен порождать shell.
Это не «статистическая аномалия», а **нарушение инварианта**.

---

## 4. Поток B — временной self-baseline (слой 2, Kernel DNA)

Тонкие отклонения в профиле syscalls / нагрузки. Сравнение **прод-сегодня vs прод-вчера**.

```mermaid
flowchart TB
    subgraph collect["Сбор на проде"]
        SC["syscall n-grams<br/>(STIDE)"]
        LD["load metrics<br/>(PELT-style EWMA)"]
        AG["агрегация per-service<br/>cgroup / unit"]
    end

    subgraph ml["Kernel DNA ML (уже есть)"]
        Z["z-score / EWMA"]
        IF["Isolation Forest"]
        DR["drift detector"]
        RT["auto-retrain"]
    end

    subgraph out["Выход"]
        API["/api/ml-drift<br/>/api/kernel-metrics"]
        UI["Kernel DNA helix"]
        ES2["(опц.) anomaly events → ES"]
    end

    SC --> Z
    LD --> Z
    Z --> IF
    IF --> DR
    DR --> RT
    RT --> Z
    Z --> API
    IF --> API
    API --> UI
    IF --> ES2
```

**Поток:**

```
/proc + eBPF samples (каждые N сек)
    → feature vector per service (nginx, kernel-ai)
    → EWMA baseline (скользящее окно 7–14 дней)
    → z-score > θ  OR  Isolation Forest outlier
    → drift? → retrain
    → UI anomaly marker + (опц.) SIEM alert
```

**Почему не близнец:** трафик на проде меняется по часам (ночь/день, боты).
Self-baseline автоматически **матчит нагрузку**, близнец без того же трафика — нет.

---

## 5. Поток C — близнец как golden profile (слой 3, offline)

Близнец в приватной сети. **Не** live-diff с продом.

```mermaid
flowchart TB
    subgraph prep["Подготовка близнеца"]
        AMI["AMI / snapshot прода<br/>(без секретов / с фейковыми)"]
        PRIV["только private subnet<br/>no public IP"]
        SYNC["периодический sync кода<br/>rsync / CI artifact"]
    end

    subgraph train["Обучение «нормы под нагрузкой»"]
        REP["Traffic replay<br/>санированный nginx access.log"]
        BENCH["k6 / locust<br/>легит-сценарии"]
        RUN["прогон 30–60 мин"]
        CAP["eBPF + Kernel DNA capture"]
    end

    subgraph artifact["Артефакты"]
        GP["golden_profile.json<br/>syscall histograms<br/>allowed children (empty)<br/>egress allowlist"]
        TH["thresholds.yaml<br/>z-score θ, IF contamination"]
        VER["version + git sha"]
    end

    subgraph deploy["Катинг на прод"]
        VAL["валидация на проде<br/>7 дней shadow mode"]
        ACT["активация порогов"]
    end

    AMI --> PRIV --> SYNC
    REP --> RUN
    BENCH --> RUN
    RUN --> CAP
    CAP --> GP
    CAP --> TH
    GP --> VAL
    TH --> VAL
    VAL --> ACT
```

**Что именно снимаем на близнеце (golden profile):**

```json
{
  "service": "kernel-ai",
  "git_sha": "abc123",
  "captured_at": "2026-07-13T12:00:00Z",
  "load_scenario": "replay_24h_sanitized + api_smoke",
  "invariants": {
    "child_processes": [],
    "egress_destinations": [],
    "sensitive_file_reads": []
  },
  "syscall_top_ngrams": ["read,write,read,...", "..."],
  "metrics": {
    "requests_per_min_p50": 12,
    "requests_per_min_p99": 45,
    "cpu_ewma": 0.08
  },
  "ml_thresholds": {
    "z_score": 3.5,
    "if_contamination": 0.02
  }
}
```

**Расписание:** раз в релиз (или раз в неделю) — переснять профиль, сравнить с предыдущим,
катить пороги на прод в **shadow mode** (логируем, не алертим) → через 7 дней активируем.

---

## 6. Поток D — детонационная песочница (опционально)

Зеркалим **весь** публичный трафик (включая атаки) на близнец **без исходящего в интернет**.

```mermaid
flowchart LR
    NGX_P["nginx prod"] -->|mirror / duplicate| NGX_S["nginx shadow"]
    NGX_S --> APP_S["kernel-ai shadow"]
    APP_S --> EBPF_S["eBPF"]
    EBPF_S --> ES["Elasticsearch<br/>event.dataset: kernel_ai.sandbox"]
    ES --> HUNT["Threat hunting<br/>«что сделала атака в ядре?»"]
```

**nginx mirror (концепт):**

```nginx
location / {
    mirror /sandbox;
    mirror_request_body on;
    proxy_pass http://kernel-ai;
}
location = /sandbox {
    internal;
    proxy_pass http://10.x.x.x:5000;   # private IP близнеца
}
```

**Ограничения:**
- Близнец **не** должен иметь доступ к prod-БД / реальным секретам.
- POST с PII — санировать или не зеркалить тело.
- Shadow отвечает клиенту не влияет (mirror async).

**Ценность:** видишь **kernel-последствие** конкретной nginx-атаки без риска для прода.

---

## 7. Поток E — корреляция nginx ↔ kernel (самый ценный детект)

Склеиваем «попытку» (веб) и «успех» (ядро).

```mermaid
sequenceDiagram
    participant IP as Attacker IP
    participant NGX as nginx prod
    participant APP as gunicorn
    participant K as kernel / eBPF
    participant ES as Elasticsearch
    participant EQL as EQL sequence rule

    IP->>NGX: SQLi / RCE probe
    NGX->>ES: kernel_ai.nginx alert (web-attack)
    IP->>NGX: successful exploit (hypothetical)
    NGX->>APP: malicious request
    APP->>K: execve("/bin/sh")
    K->>ES: kernel_ai.ebpf alert (unexpected child)
    ES->>EQL: sequence within 120s same host
    EQL->>ES: CRITICAL: web attack → kernel compromise
```

**EQL (концепт):**

```sql
sequence by host.name with maxspan=2m
  [nginx] event.dataset == "kernel_ai.nginx" and kibana.alert.severity in ("high", "critical")
  [kernel] event.dataset == "kernel_ai.ebpf" and event.action == "unexpected_child_process"
```

**Поля связи:** `host.name`, `process.parent.name`, `source.ip` (если eBPF видит cgroup → map to connection).

---

## 8. Индексы и event.dataset (единая схема в Elastic)

| event.dataset | Источник | Назначение |
|---|---|---|
| `kernel_ai.nginx` | Filebeat nginx | веб-атаки, флуд (уже есть) |
| `kernel_ai.http` | Flask app log | POST-body, app-level (уже есть) |
| `kernel_ai.ebpf` | eBPF sensor prod | kernel инварианты, live |
| `kernel_ai.sandbox` | eBPF shadow | детонация / forensics |
| `kernel_ai.ml` | Kernel DNA exporter | anomaly scores, drift flags |
| `kernel_ai.golden` | offline job | snapshot golden profiles (редко) |

Все в `filebeat-*` → одни detection rules, один War Room, одна корреляция.

---

## 9. Режимы работы близнеца (сводка)

```mermaid
flowchart TB
    subgraph modes["Режимы близнеца"]
        M1["🟢 Clean-room<br/>replay легит-трафика<br/>→ golden profile"]
        M2["🔴 Detonation<br/>mirror всех атак<br/>→ forensics"]
        M3["🟡 Decoy (опц.)<br/>публичный honeypot<br/>→ профиль атак"]
    end

    M1 --> ML["Обучение / валидация порогов"]
    M2 --> HUNT["Разбор «что делает эксплойт»"]
    M3 --> ATKDB["База индикаторов атак"]
```

| Режим | Трафик | Интернет у близнеца | Риск | Польза |
|---|---|---|---|---|
| Clean-room | синтетика + replay | нет | низкий | golden profile |
| Detonation | mirror с прода | нет egress | средний | kernel forensics |
| Decoy | только сканеры | да (изолирован) | изолирован | IOC / ATT&CK |

Для ring-0.sh рекомендуем начать с **Clean-room**; Detonation — фаза 2.

---

## 10. Фазы внедрения (прагматичный план)

```mermaid
gantt
    title Kernel baseline rollout
    dateFormat  YYYY-MM-DD
    section Phase 1
    eBPF инварианты на проде (read-only)     :p1, 2026-07-14, 7d
    Индексация kernel_ai.ebpf в ES           :p1b, after p1, 3d
    Правила unexpected exec / egress         :p1c, after p1b, 2d
    section Phase 2
    EQL nginx → kernel correlation           :p2, after p1c, 5d
    Kernel DNA → ES export (ml anomalies)    :p2b, after p2, 5d
    section Phase 3
    Близнец в private VPC                    :p3, after p2b, 7d
    Golden profile pipeline                  :p3b, after p3, 7d
    Shadow mode → activate thresholds        :p3c, after p3b, 7d
    section Phase 4
    Detonation mirror (опц.)                 :p4, after p3c, 14d
```

| Фаза | Что | Близнец | Результат |
|---|---|---|---|
| **1** | eBPF + allowlist на проде | нет | ловим RCE/shell без ML |
| **2** | EQL корреляция + ML→ES | нет | «попытка → успех» |
| **3** | близнец + golden profile | да | валидные пороги ML |
| **4** | mirror sandbox | да | forensics атак |

---

## 11. Чего НЕ делать (антипаттерны)

1. **Live diff прод vs близнец без одинакового трафика** — легит-нагрузка = ложные аномалии.
2. **Зеркалить всё на близнец с prod-секретами** — утечка `.env` / ключей в песочницу.
3. **Сырой syscall firehose в ES** — захлебнётся; фильтровать в eBPF, слать только нарушения.
4. **Один порог на все часы** — ночь/день разные; использовать EWMA или hour-of-week baseline.
5. **Только ML без инвариантов** — пропустишь очевидный `nginx → bash` пока модель «учится».

---

## 12. Связь с текущим стеком ring-0.sh

```
Уже есть                          Добавляем
─────────────────────────────────────────────────────────
kernel_ai.nginx → ES              kernel_ai.ebpf → ES
Detection rules (web)             + kernel invariant rules
EQL web-attack-chain              + EQL web→kernel chain
Kernel DNA (EWMA, IF, STIDE)      + golden profile from shadow
War Room dashboard                + Kernel compromise panel
Slack alerter (high/critical)     ← те же алерты, новые правила
MCP + ES|QL hunting               + sandbox forensics queries
```

---

## 13. Открытые решения (на обсуждение)

1. **Сенсор:** Falco vs Tetragon vs кастомный BCC (у тебя уже BCC для crypto).
2. **Доставка событий:** Filebeat vs Elastic Agent vs прямой HTTP в ES.
3. **Близнец:** отдельный EC2 в той же VPC (private) vs тот же AMI что прод.
4. **Replay:** GoReplay vs nginx mirror vs офлайн `ab`/`k6` по OpenAPI.
5. **Секреты на близнеце:** фейковый `.env` + отдельная тестовая БД (обязательно).

---

*Документ: архитектурный набросок. Следующий шаг — Phase 1: read-only eBPF-прототип на проде
(только сбор «золотых» событий 24–48 ч, без алертов) и оценка «насколько тихий» baseline у nginx/gunicorn.*

**→ Handoff для возврата к работе:** [KERNEL_BASELINE_PHASE2_HANDOFF_RU.md](./KERNEL_BASELINE_PHASE2_HANDOFF_RU.md)
(Фаза 1 развёрнута 2026-07-13; Фаза 2 — правила + EQL корреляция после проверки baseline).
