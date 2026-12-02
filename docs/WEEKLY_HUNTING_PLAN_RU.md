# Недельный план: статья + hunting (2026-07-14 — 2026-07-20)

> **Цели на неделю:** (1) дописать и подготовить к публикации статью по Elastic;
> (2) еженедельный hunting — новые leads и правила.
>
> **Старт:** скажи ассистенту *«недельный hunting, день N»* или *«кейс из WEEKLY_HUNTING_PLAN»*.

Связанные документы:
- [ELASTIC_ATTACK_HUNTING_RU.md](./ELASTIC_ATTACK_HUNTING_RU.md) — статья (кейсы 1–6)
- [ELASTIC_ATTACK_HUNTING_EN.md](./ELASTIC_ATTACK_HUNTING_EN.md) — EN-версия
- [INCIDENT_RUNBOOK_RU.md](./INCIDENT_RUNBOOK_RU.md) — реагирование
- [KERNEL_BASELINE_PHASE2_HANDOFF_RU.md](./KERNEL_BASELINE_PHASE2_HANDOFF_RU.md) — kernel (параллельно, не блокирует)

---

## Карта недели

| День | Фокус | Результат |
|---|---|---|
| **Пн** | Кейсы 4–5 в статью + свежие цифры | черновик §4–5 готов ✅ |
| **Вт** | Hunting: lead #1 GraphQL | гипотеза + проверка ES\|QL |
| **Ср** | Hunting: lead #2 `/hello.world` | правило или тюнинг |
| **Чт** | EN-перевод новых кейсов + payoff-таблица | статья синхронизирована RU/EN |
| **Пт** | Редактура + публикация (Habr/блог) | опубликованный черновик |
| **Сб–Вс** | Опционально: kernel baseline §2 handoff | если прошло ≥24 ч |

---

## Трек 1 — Статья (публикация)

### Уже в статье
- Кейсы 1–3: `.env` recon, CVE probing, SSH brute
- Кейс 6 (бывш. 4): анти-кейс — шум vs атака
- Корреляция EQL, MCP, чек-лист

### Добавлено 2026-07-14
- **Кейс 4:** флуд / volume baseline → правила `kernelai-flood-*`
- **Кейс 5:** POST-body инъекции → `kernel_ai.http` + правила `Web (body):*`

### Осталось до публикации
- [ ] Скриншот 1: War Room (`kai-war-room`) для кейса 4
- [ ] Скриншот 2: дашборд POST-body или алерт в Security
- [ ] Обновить payoff-таблицу (§«Что в итоге детектится») свежими 7-дневными цифрами
- [ ] Синхронизировать `ELASTIC_ATTACK_HUNTING_EN.md`
- [ ] Выбрать площадку: Habr / личный блог / Medium

**Copy-paste для ассистента:**
```
Обнови payoff-таблицу в ELASTIC_ATTACK_HUNTING_RU.md за последние 7 дней через MCP.
Переведи кейсы 4–5 в ELASTIC_ATTACK_HUNTING_EN.md.
```

---

## Трек 2 — Weekly hunting (leads на эту неделю)

Цикл каждого lead: **наблюдение → гипотеза → ES|QL → FP-check → правило/тюнинг**.

### Lead #1 — GraphQL / API schema probing (Вт)

**Наблюдение (7 дней):**
- IP `20.9.240.150`: POST `/api/graphql`, GET `/schema.graphql`, `/graphql/schema.json` — всё `404`
- Похожие: `34.79.56.220`, `43.153.206.227` на `/graphql`, `/api/graphql`

**Гипотеза:** сканер ищет GraphQL-эндпоинты (типичный bot sweep).

**Проверка:**
```esql
FROM filebeat-*
| WHERE event.dataset == "kernel_ai.nginx" AND @timestamp > NOW() - 7 days
| WHERE url.path LIKE "*graphql*" OR url.path LIKE "*gql*"
| STATS c = COUNT(), codes = VALUES(http.response.status_code) BY source.ip, url.path
| SORT c DESC
```

**Действие если подтвердится:**
- Query-rule: `url.path LIKE "*graphql*" AND http.response.status_code == 404` + threshold по IP
- Или расширить существующее dotfile/scanner rule
- ATT&CK: T1595.002 Vulnerability Scanning

**Статус:** ⬜ не начат

---

### Lead #2 — `POST /hello.world` (Ср)

**Наблюдение:**
- Несколько IP: `43.153.206.227`, `66.226.147.116`, `31.132.90.3`, `81.226.129.67`
- Классический PHP/RCE probe (`/hello.world` из старых эксплойт-листов)

**Проверка:**
```esql
FROM filebeat-*
| WHERE event.dataset IN ("kernel_ai.nginx", "kernel_ai.http")
  AND url.path == "/hello.world" AND @timestamp > NOW() - 30 days
| STATS c = COUNT() BY source.ip, http.request.method, http.response.status_code
```

**Действие:** простое query-rule «Web: hello.world probe» (low noise) или включить в combined injection rule.

**Статус:** ⬜ не начат

---

### Lead #3 — Ротация UA + смешанные статусы (Чт, если останется время)

**Наблюдение:**
- `158.247.251.241` — 778 req/7d, **десятки разных User-Agent**, статусы `200/301/400/404`
- Похоже на сканер с random UA (не как `185.70.54.21` — тот легит-автоматизация с `200`)

**Проверка:**
```esql
FROM filebeat-*
| WHERE source.ip == "158.247.251.241" AND event.dataset == "kernel_ai.nginx"
  AND @timestamp > NOW() - 7 days
| STATS reqs = COUNT(), uas = COUNT_DISTINCT(user_agent.original),
        paths = COUNT_DISTINCT(url.path) BY http.response.status_code
```

**Вопрос:** это новый класс сканера или краулер? Смотреть долю 404 и пути.

**Статус:** ⬜ backlog

---

### Lead #4 — Автоматизация vs атака (не security-alert, для статьи)

**Уже разобрано в кейсе 4:**
- `185.70.54.21` — 37k req/7d, пик **282 req/min**, `miss_ratio ≈ 0`, все `200`
- Это **не** scanner rule (нет 404), это **rate-limit** кандидат

**Действие:** nginx `limit_req` (см. runbook §6) — отдельная задача, не hunting-rule.

**Статус:** 📝 задокументировано в статье

---

## Сводка алертов за 7 дней (для payoff)

| правило | severity | срабатываний |
|---|---|---|
| Web: sensitive file / dotfile probing | medium | 642 |
| Web: scanner — many 404s | medium | 41 |
| Web: path traversal / LFI | high | 36 |
| SSH: multiple failed logins | medium | 11 |
| Web (body): SQL injection in POST | high | 3 |
| Web: SQL injection patterns | high | 8 |
| Web: likely SUCCESSFUL exploitation | critical | 1 |

*Снято MCP 2026-07-14. Обновляй перед публикацией.*

---

## Быстрые команды

```bash
# Kibana
open https://siem.ring-0.sh/app/security/alerts
open https://siem.ring-0.sh/app/dashboards#/view/kai-war-room

# MCP в Cursor — любой ES|QL из этой страницы
```

---

## Что НЕ в фокусе этой недели

- Kernel Phase 2 (правила) — после проверки baseline, см. handoff
- Rate-limit nginx на проде — по отдельному согласию
- Близнец / shadow server — не нужен сейчас

---

*Обновляй статусы leads вручную или проси ассистента «обнови WEEKLY_HUNTING_PLAN статусы».*
