# Kernel baseline — возврат к Фазе 2 (handoff)

> **Для завтра:** начни с §2 (проверка Фазы 1), затем §4 (чеклист Фазы 2 по порядку).
> Скажи ассистенту: *«продолжаем KERNEL_BASELINE Phase 2 по docs/KERNEL_BASELINE_PHASE2_HANDOFF_RU.md»*.

Связанные документы:
- [KERNEL_BASELINE_ARCHITECTURE_RU.md](./KERNEL_BASELINE_ARCHITECTURE_RU.md) — полная архитектура
- [INCIDENT_RUNBOOK_RU.md](./INCIDENT_RUNBOOK_RU.md) — реагирование при срабатывании
- [ELASTIC_ATTACK_HUNTING_RU.md](./ELASTIC_ATTACK_HUNTING_RU.md) — методология детекта

---

## 1. Что уже сделано (Фаза 1 — 2026-07-13)

| Компонент | Где | Статус |
|---|---|---|
| Коллектор | `kernel-ai-ebpf-collector.service` на проде `3.69.61.160` | ✅ active |
| Скрипт | `/opt/ring0/kernel-ai/deploy/ebpf/kernel_invariant_collector.py` | proc-mode (read-only) |
| Лог | `/opt/ring0/kernel-ai/logs/ebpf-events.jsonl` | JSONL, ECS-поля |
| Filebeat input | `id: kernel-ai-ebpf` в `/etc/filebeat/filebeat.yml` | ✅ patched |
| Индекс ES | `filebeat-*`, `event.dataset: kernel_ai.ebpf` | события уходят в SIEM |
| Режим | **detect** — правила `kernelai-kernel-unexpected-exec`, `kernelai-web-kernel-chain` | Phase 2 с 2026-07-15 |

**Что ловит коллектор:** новый дочерний процесс, если parent ∈ `{nginx, gunicorn, python, python3}`.
Поле `labels.suspicious: true` — если child ∈ `{sh, bash, curl, wget, ...}` или exe подозрительный.

**Что НЕ ломает:** `kernel-ai.service`, nginx, ML, crypto/sched/hotfiles коллекторы, веб-SIEM, Slack-алертер.

**Почему proc, а не eBPF:** на kernel 6.8 без BTF BCC-программа не загрузилась; proc-mode — тот же формат логов, ~11 MB RAM. Апгрейд на eBPF — опционально в Фазе 1b (§6).

---

## 2. Перед Фазой 2 — проверка baseline (15 мин)

Выполни **после ≥24 ч** с момента включения коллектора.

### 2.1 Kibana Discover / ES|QL

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.ebpf"
| STATS total=COUNT(), suspicious=COUNT(*) WHERE labels.suspicious == true,
         heartbeats=COUNT(*) WHERE event.action == "collector_heartbeat"
| KEEP total, suspicious, heartbeats
```

```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.ebpf" AND event.action == "web_stack_child_exec"
| STATS c=COUNT() BY process.parent.name, process.name, labels.suspicious
| SORT c DESC
```

**Ожидание для ring-0.sh:** `suspicious = 0`, exec-событий мало или ноль. Heartbeat ~ каждые 5 мин.

### 2.2 SSH на прод

```bash
ssh -i ~/.ssh/tmp/webserver ubuntu@3.69.61.160

# сервис жив?
systemctl is-active kernel-ai-ebpf-collector.service

# последние строки лога
tail -5 /opt/ring0/kernel-ai/logs/ebpf-events.jsonl | python3 -m json.tool

# память коллектора
ps aux | grep kernel_invariant | grep -v grep
```

### 2.3 Критерий «можно в Фазу 2»

- [ ] Heartbeat стабильно в ES ≥24 ч
- [ ] Нет неожиданных `labels.suspicious: true` (или каждый разобран и объяснён)
- [ ] Список легитимных parent→child зафиксирован (если есть — см. §3)

Если baseline «грязный» (ложные suspicious) — **сначала** подстроить список в коллекторе (`SUSPICIOUS_CHILD` / `WEB_PARENT_COMMS` в скрипте), перезапустить сервис, подождать ещё сутки.

---

## 3. Зафиксировать легитимную норму (если нашлись события)

Если в §2 появились exec-события с `suspicious: false` — это **норма** (например, gunicorn worker restart). Запиши сюда:

| parent | child | exe | легит? | заметка |
|---|---|---|---|---|
| gunicorn | tracepath | — | ✅ | сетевой probe от воркера, не атака |
| python3 | cloud-id, apt-esm-hook, gpgv, https, lsb_release | — | ✅ | ubuntu motd/apt hooks |
| gunicorn | gunicorn | — | ✅ | worker respawn |
| python | python | — | ✅ | ML/subprocess |
| nginx | nginx | — | ✅ | worker process |

**Итог baseline (2026-07-15, ~48ч):** 510 событий, 488 heartbeat, 22 exec, **0 suspicious** → Фаза 2 включена.

Эта таблица нужна, чтобы в Фазе 2 не алертить на известное.

---

## 4. Фаза 2 — чеклист (делать по порядку)

Цель: перейти от **recon** к **детекту** + **корреляции nginx ↔ kernel**.

### Шаг 1 — Правило: подозрительный child process

**Elastic Detection Engine** (Kibana → Security → Rules → Create rule).

| Поле | Значение |
|---|---|
| type | `query` (или `threshold` если шумно) |
| index | `filebeat-*` |
| query (KQL) | `event.dataset: "kernel_ai.ebpf" and event.action: "web_stack_child_exec" and labels.suspicious: true` |
| rule_id | `kernelai-kernel-unexpected-exec` |
| name | `Kernel: unexpected child from web stack` |
| severity | `critical` |
| tags | `kernel-ai`, `kernel`, `web-stack` |
| interval | `1m`, from `now-5m` |
| MITRE | TA0002 Execution — T1059 Command and Scripting Interpreter |

После создания: rule **включить** → попадёт в Slack (high/critical + tag `kernel-ai`).

### Шаг 2 — EQL: web-attack → kernel exec (корреляция)

Склеить веб-алерт и kernel-событие на одном хосте за 2 мин.

| Поле | Значение |
|---|---|
| type | `eql` |
| rule_id | `kernelai-web-kernel-chain` |
| name | `Chain: web attack then kernel unexpected exec` |
| severity | `critical` |
| tags | `kernel-ai`, `correlation` |

**EQL (стартовый вариант — подстроить после просмотра полей в Discover):**

```sql
sequence by host.name with maxspan=2m
  [web] event.dataset == "kernel_ai.nginx" and kibana.alert.severity in ("high", "critical")
  [kernel] event.dataset == "kernel_ai.ebpf" and labels.suspicious == true
```

> Если sequence не матчится: в Discover сравни `host.name` у nginx-логов и ebpf-событий; при необходимости correlировать по `source.ip` + time (шаг 2b).

### Шаг 3 — Панель в Kibana (опционально)

Дашборд **«kernel-ai — Kernel Invariants»**:
- timeline `kernel_ai.ebpf` по `labels.suspicious`
- table parent → child → exe
- ссылка на существующий War Room (`kai-war-room`)

### Шаг 4 — Обновить runbook

В [INCIDENT_RUNBOOK_RU.md](./INCIDENT_RUNBOOK_RU.md) §2 добавить строки:

| Правило | Playbook |
|---|---|
| `kernelai-kernel-unexpected-exec` | §4.4 + немедленная эскалация |
| `kernelai-web-kernel-chain` | §4.4 + §5 post-incident |

### Шаг 5 — Тест end-to-end (безопасный)

На проде **вручную** (не через веб):

```bash
# под пользователем www-data или из gunicorn worker — только в тестовом окне
# ПРЕДУПРЕДИТЬ: это создаст critical алерт
sudo -u www-data /bin/true   # не suspicious — не должно алертить

# для проверки цепочки (осторожно!):
# sudo -u www-data /bin/bash -c 'echo test'  # ДОЛЖНО алертить если parent цепочка видна
```

Лучше: временное правило с threshold на heartbeat для проверки Slack (как делали `kernelai-selftest-e2e`), затем боевое правило.

### Шаг 6 — Сменить phase label (после стабилизации правил)

В коллекторе `labels.phase` → `2-detect` (косметика, не обязательно сразу).

---

## 5. Что сказать ассистенту завтра (copy-paste)

```
Продолжаем Kernel baseline Phase 2 по docs/KERNEL_BASELINE_PHASE2_HANDOFF_RU.md.

1) Проверь baseline в ES (§2 ES|QL) — прошло ли ≥24ч с 2026-07-13.
2) Если baseline чистый — создай правила §4 шаги 1–2 на Elastic.
3) Прогони безопасный e2e тест Slack.
4) Опционально — дашборд §4 шаг 3.
```

---

## 6. Фаза 1b (опционально, не блокирует Фазу 2)

Перейти с proc на eBPF, когда:
- апгрейд RAM до 4 GB, **или**
- включён BTF (`/sys/kernel/btf/vmlinux` существует), **или**
- ставим Falco/Tetragon отдельным агентом на SIEM-хост (не на 2 GB прод).

Файл для доработки: `deploy/ebpf/kernel_invariant_collector.py` (есть закомментированная/старая BPF-версия в git history).

---

## 7. Быстрые ссылки

| Ресурс | URL / путь |
|---|---|
| Kibana | https://siem.ring-0.sh |
| War Room | https://siem.ring-0.sh/app/dashboards#/view/kai-war-room |
| Alerts | https://siem.ring-0.sh/app/security/alerts |
| Прод SSH | `ssh -i ~/.ssh/tmp/webserver ubuntu@3.69.61.160` |
| Коллектор unit | `kernel-ai-ebpf-collector.service` |
| Дашборд | https://siem.ring-0.sh/app/dashboards#/view/kai-kernel-invariants | Phase 2 |

---

## 8. Текущий контекст SIEM (уже есть до kernel phase)

Не путать с kernel phase — это отдельный слой, уже работает:

- War Room: `kai-war-room`
- Flood rules: `kernelai-flood-per-ip`, `kernelai-flood-traffic-spike`, `kernelai-flood-5xx-spike`
- Web attacks: `kernel-ai — Web Security (SIEM)`
- Slack: `kernel-ai-slack-alerter.timer` (каждые 5 мин, high/critical, tag `kernel-ai`)

Фаза 2 **добавляет** kernel-правила к этому стеку, ничего не заменяет.

---

*Создано: 2026-07-13. Обновляй §3 таблицу нормы после просмотра baseline.*
