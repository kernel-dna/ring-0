# Stage 9 — Понимать атаки на ring-0.sh через ML

Статус: реализовано (код, флаг **OFF** по умолчанию) · Язык: RU  
Контекст: продолжение [`ML_PIPELINE_RU.md`](ML_PIPELINE_RU.md). На прод не
включать, пока нет офлайн-метрик на живом логе.

## Цель

Локально, без Elastic в детект-пути, отличать **попытку** (сканер, wordlist,
инъекция в URL/body) от **успеха** (процесс сайта перестал быть собой).
SIEM — учитель меток и архив, не рантайм.

«Понимать» = мутация Kernel DNA с классом (`scanner` / `sqli` / `lfi` / `flood`),
score, окном IP и `why`. Stage 7 ATT&CK (T1498/T1499) **не** учим.

## Две модели, не два леса

| Слой | Алгоритм | Данные | Класс |
|---|---|---|---|
| Ядро (Stage 1–4) | EWMA + IsolationForest + STIDE | procfs / n-граммы | норма машины / pid |
| HTTP (Stage 9) | LogisticRegression | окно IP за 60 с | `attempt` / `benign` |

Сшивка: свежий `http_attempt` и в следующие 30 с ядерная мутация с comm
`nginx` / `gunicorn` / `python` → `http_success:exec`.

```
nginx JSON + kernel_ai.http
        │  правила kernelai-* (учитель)
        ▼
ml_http_labels / ml_http_windows
        │  http_train.py
        ▼
http_attempt_latest.joblib  ──► worker (STAGE9) ──► ml_anomalies
                                                       │
ядро (лес / STIDE / Stage 5) ──────────────────────────┤
                                                       ▼
                                         join → stage9_success
                                                       ▼
                                         Kernel DNA (source=ml)
```

## Файлы

| Путь | Роль |
|---|---|
| `kernel_ai/ml/http_parse.py` | nginx `json_analytics` + ECS `kernel_ai.http` → событие |
| `kernel_ai/ml/http_rules.py` | учитель: те же идеи, что Elastic `kernelai-*` |
| `kernel_ai/ml/http_features.py` | окно IP, 60 с |
| `kernel_ai/ml/http_label.py` | прогон лога → `ml_http_labels` |
| `kernel_ai/ml/http_model.py` | fit / score / save (без MLflow) |
| `kernel_ai/ml/http_train.py` | обучение, champion/challenger, rollback |
| `kernel_ai/ml/http_join.py` | попытка затем exec |
| `kernel_ai/ml/http_gap.py` | отчёт: попытки vs ядерные мутации |
| `kernel_ai/ml/http_tail.py` | хвост лога для воркера |

## Контракт DNA

Строка в `ml_anomalies`:

- `source`: `stage9_http` или `stage9_success`
- `feature`: `http_attempt:scanner`, `http_attempt:sqli`, `http_success:exec` —
  не один ключ на все попытки (маппер дедупит по `feature`)
- маппер ставит `source: "ml"` для спирали; `ml_source` / `why` / хвост IP
  уходят в tooltip
- в досье процесса аномалии не кладутся

## Команды

```bash
# Этап 0: метки с локального лога (не ES)
venv/bin/python -m kernel_ai.ml.http_label \
    --nginx-log /var/log/nginx/kernel-ai.json.log --hours 24

# Этап 1: обучить (нужны attempt и benign в ml_http_labels)
venv/bin/python -m kernel_ai.ml.http_train --min-samples 40

# Откат артефакта
venv/bin/python -m kernel_ai.ml.http_train --rollback

# Этап 2: дыра леса vs HTTP-попытки
venv/bin/python -m kernel_ai.ml.http_gap --hours 24

# Полигон (dev)
venv/bin/python -m kernel_ai.ml.polygon http-wordlist
venv/bin/python -m kernel_ai.ml.polygon http-rce
```

Воркер: `KERNEL_AI_ML_STAGE9=true` и файл `mldata/http_attempt_latest.joblib`.
Default **false**. Ночной ретрейн: `kernel-ai-ml-retrain.service` вызывает
HTTP-train с guardrail; при провале остаётся предыдущий joblib.

## Полигон

- **http-wordlist** — много 404 / `.env` с одного IP → только HTTP-модель.
- **http-rce** — окно-попытка + lineage `nginx → bash` → сшивка `success`.
- Контроль: обычные GET `/` → `benign`, join не срабатывает.

Успех с прода почти не приходит. Профиль взлома — с полигона; норма HTTP и
ядра — с хоста. Успех не ретренить каждую ночь с ring-0.sh.

## Чего нет в этом контуре

- LSTM / eBPF L2 вместо HTTP-модели
- Supervised на T1498/T1499
- Второй IsolationForest по ctxt «на всё»
- Ptrace gunicorn
- Включение на прод до офлайн-метрик
