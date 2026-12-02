# ML-детекция аномалий ядра Linux: 4 стадии, подробный разбор по коду

Статус: реализовано (Stage 1–4) · Язык: RU · Контекст: раздел **Kernel DNA**

Этот документ — «учебник по нашему собственному коду». Он объясняет, **что** мы
построили в `kernel_ai/ml/`, **почему** выбраны именно эти алгоритмы, **какие
библиотеки** нужны и **как это выглядит в коде** — стадия за стадией. В конце —
куда двигаться дальше в ML-анализе ядра для поиска уязвимостей и атак.

Если нужен общий продуктовый замысел и метафора «мутаций ДНК» — см.
`KERNEL_DNA_AIML_ROADMAP.md`. Англоязычные краткие справки по стадиям —
`ML_STAGE1.md … ML_STAGE4.md`. Здесь — единый подробный разбор на русском.

---

## 0. Общая картина

### Ключевая идея: модель «self» (иммунитет)

У нас **нет размеченных атак**. Поэтому мы не учим «как выглядит атака», а учим
**как выглядит норма именно этой машины** (метафора «дикий тип» ДНК), и
подсвечиваем отклонения как «мутации». Это снимает блокер «нет меток» — для
старта метки не нужны, учим только норму (unsupervised anomaly detection).

### Архитектура и поток данных

```
PROD-хост                                         PostgreSQL (общий стор)
┌─────────────────────────────────────────┐      ┌──────────────────────────┐
│ kernel-ai-ml.service (отдельный процесс)  │      │ ml_feature_snapshots     │
│                                            │ ───▶ │ ml_anomalies             │
│  каждый тик (2 c):                         │ пишет│ ml_baseline_state        │
│   features → baseline(z) → IsoForest →     │      │ ml_drift                 │
│   STIDE → формирует «мутации»              │      │ ml_syscall_ngrams        │
└─────────────────────────────────────────┘      └───────────┬──────────────┘
┌─────────────────────────────────────────┐                  │ только читает
│ kernel-ai.service (Flask/gunicorn)        │  ◀───────────────┘
│  GET /api/ml-anomalies, /api/ml-drift     │
│  → отдаёт во фронт (Kernel DNA helix)     │
└─────────────────────────────────────────┘
┌─────────────────────────────────────────┐
│ kernel-ai-ml-retrain (systemd timer)      │  ежедневно: дрейф → переобучение
└─────────────────────────────────────────┘
```

Жёсткий принцип: **ML всегда вне request-path**. Воркер считает всё в фоне и
кладёт готовое в Postgres; Flask только читает (и деградирует в пустой список,
если БД недоступна). Это прямое следствие старого инцидента, когда
`cpu_percent(interval=1)` блокировал HTTP-запрос.

### Карта файлов `kernel_ai/ml/`

| Файл | Стадия | Роль |
|---|---|---|
| `config.py` | все | настройки через переменные окружения (одна точка правды) |
| `features.py` | 1 | procfs → плоский вектор `{имя: float}`; счётчики → скорости в секунду |
| `baseline.py` | 1 | онлайн-EWMA среднее/дисперсия + робастная z-оценка |
| `model.py` | 2 | обёртка над `sklearn.IsolationForest` (fit/score/save/load) |
| `train.py` | 2/4 | обучение IsoForest + логирование в MLflow + пересборка STIDE |
| `drift.py` | 3 | измерение дрейфа распределения (без меток) |
| `retrain.py` | 3 | оркестратор: дрейф → решение → переобучение |
| `sequence.py` | 4 | STIDE: сэмплер syscalls, трекер n-грамм, модель последовательностей |
| `worker.py` | все | главный цикл: collect → score → emit → persist |
| `store.py` | все | схема Postgres + запись (воркер) + чтение (API) |

Названия стадий в коде: **Stage 1** — статистический бейзлайн, **Stage 2** —
Isolation Forest, **Stage 3** — дрейф + авто-ретрейн, **Stage 4** —
последовательности syscalls (STIDE). (В roadmap нумерация чуть другая —
последовательности там названы Stage 3; в реализации мы сделали дрейф раньше.)

---

## Стадия 1 — Статистический бейзлайн (EWMA + z-оценка)

### Что и зачем

Самый дешёвый детектор, без всяких ML-библиотек. Идея: атаки выглядят как
**всплески** — внезапный рост числа процессов, переключений контекста, ретрансмитов
TCP, page faults, прерываний. Для каждого признака мы держим медленно
адаптирующуюся оценку его **нормы** (скользящее среднее) и **разброса** (дисперсия),
и если текущее значение ушло сильно вверх — это «мутация».

**Почему EWMA, а не обычное среднее.** EWMA (экспоненциально взвешенное среднее)
даёт O(1) памяти на признак (одно число, не окно истории) и автоматически
«забывает» старое — бейзлайн плавно подстраивается под суточные циклы нагрузки.
Чистый Python, десятки МБ RAM — это важно на маленьком хосте.

### Шаг 1.1: извлечение признаков (`features.py`)

Раз в тик читаем procfs и собираем ~19 признаков. Монотонные счётчики
(переключения контекста, page faults, ретрансмиты) превращаем в **скорости в
секунду** через предыдущий снимок — потому что форму атаки показывает именно
*темп*, а не абсолютная сумма с момента загрузки:

```231:258:kernel_ai/ml/features.py
        def rate(key: str) -> float:
            return max(0.0, (raw[key] - prev.get(key, raw[key])) / dt)

        cpu_total_delta = raw["cpu_total"] - prev.get("cpu_total", raw["cpu_total"])
        cpu_busy_delta = raw["cpu_busy"] - prev.get("cpu_busy", raw["cpu_busy"])
        cpu_busy_pct = (cpu_busy_delta / cpu_total_delta * 100.0) if cpu_total_delta > 0 else 0.0

        return {
            "proc_count": float(_count_procs()),
            "procs_running": float(stat["procs_running"]),
            "procs_blocked": float(stat["procs_blocked"]),
            "ctxt_per_sec": rate("ctxt"),
            ...
```

Каждый признак заранее описан в `FEATURE_SPECS`: к какой подсистеме относится
(`sched`/`net`/`fs`/`mm`/`drivers`), его позиция на спирали ДНК (0..1) и
**пол шума** (`min_std`) — минимальный разброс, ниже которого мы не верим z-оценке.
Это нужно, чтобы «тихий», почти константный признак не зажигал мутацию из-за
микроскопических колебаний.

### Шаг 1.2: бейзлайн и z-оценка (`baseline.py`)

Инкрементальное обновление среднего и дисперсии (форма West'а для EWMA-дисперсии):

```44:54:kernel_ai/ml/baseline.py
    def _update(self, st: _Stat, x: float) -> None:
        if st.count == 0:
            st.mean = x
            st.var = 0.0
        else:
            diff = x - st.mean
            incr = self.alpha * diff
            st.mean += incr
            # West's incremental EWMA variance.
            st.var = (1.0 - self.alpha) * (st.var + diff * incr)
        st.count += 1
```

Здесь `alpha = 2 / (window + 1)` (см. `config.alpha`) — чем больше окно, тем
«спокойнее» и медленнее бейзлайн.

Скоринг — это классическая z-оценка `z = (x − mean) / std`, но с двумя важными
деталями: (1) **сначала скорим, потом обновляем** — чтобы реальный всплеск
измерялся относительно *до-всплесковой* нормы, пока он ещё не «всосан» в среднее;
(2) знаменатель не может упасть ниже пола шума:

```56:72:kernel_ai/ml/baseline.py
    def update_and_score(self, features: dict[str, float], min_std: dict[str, float]) -> dict[str, Score]:
        scores: dict[str, Score] = {}
        for name, value in features.items():
            st = self._stats.setdefault(name, _Stat())
            warm = st.count < self.warmup
            std = math.sqrt(max(0.0, st.var))
            floor = max(min_std.get(name, 0.0), 1e-9)
            std_eff = max(std, floor)
            z = (value - st.mean) / std_eff if st.count > 0 else 0.0
            scores[name] = Score(name=name, value=value, mean=st.mean, std=std, z=z, warm=warm)
            self._update(st, value)
        return scores
```

### Шаг 1.3: превращение z в «мутацию» (`worker.py`)

Зажигаем мутацию только на **рост** (`value > mean`) и только после прогрева
(`warmup`). `z ≥ z_warn (4σ)` → severity `medium`, `z ≥ z_crit (7σ)` → `high`:

```29:58:kernel_ai/ml/worker.py
def _build_anomalies(scores: dict[str, Score], cfg: MLConfig) -> list[dict]:
    """Turn high positive z-scores into Kernel DNA mutation records."""
    out: list[dict] = []
    for name, sc in scores.items():
        if sc.warm:
            continue
        # Attacks present as bursts: we flag upward deviations only.
        if sc.z < cfg.z_warn or sc.value <= sc.mean:
            continue
        spec = FEATURE_SPECS.get(name)
        severity = "high" if sc.z >= cfg.z_crit else "medium"
        ...
```

Объяснимость встроена: в `message` пишем «retrans/s = 4.2σ над нормой», в
`position`/`subsystem` — куда поставить мутацию на спирали. Никакой «магии».

### Тёплый рестарт

Состояние бейзлайна (`mean/var/count` по каждому признаку) периодически
сохраняется в `ml_baseline_state` и восстанавливается при старте
(`export_state`/`load_state`), чтобы рестарт воркера не сбрасывал обучение.

**Библиотеки Стадии 1:** только стандартная библиотека Python (`math`) +
`psycopg` для записи. Ноль ML-зависимостей.

---

## Стадия 2 — Isolation Forest (ансамбль деревьев)

### Что и зачем

Z-оценка смотрит на каждый признак **по отдельности**. Но бывает аномалия как
*необычная комбинация*: например, много syscalls + низкий CPU + высокий
retrans одновременно — каждый по себе в норме, а вместе — нет. Это ловит
**Isolation Forest**.

**Алгоритм (интуиция).** Строим много случайных деревьев: на каждом шаге берём
случайный признак и случайный порог, разрезая данные. Аномальная точка лежит «на
отшибе», поэтому её удаётся **изолировать за малое число разрезов** (короткий путь
до листа). Среднее по лесу глубины изоляции → балл аномальности.

**Почему именно он:**
- Unsupervised — учится только на норме (ровно наш случай).
- Деревья → **масштабирование признаков не нужно** (артефакт простой).
- Линейная сложность, маленькая модель (единицы МБ), инференс — микросекунды.
- Параметр `contamination` напрямую задаёт ожидаемую долю аномалий.

### Шаг 2.1: обёртка модели (`model.py`)

Модуль намеренно **не знает про MLflow** — только fit/score/save/load. Трекинг
живёт в `train.py`, а воркер просто грузит joblib-артефакт:

```28:54:kernel_ai/ml/model.py
    def fit(
        self,
        matrix: list[list[float]],
        *,
        contamination: float = 0.02,
        n_estimators: int = 200,
        random_state: int = 42,
    ) -> "IsolationForestModel":
        from sklearn.ensemble import IsolationForest

        clf = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
            n_jobs=1,
        )
        clf.fit(matrix)
        self.model = clf
        ...
```

Скоринг одного вектора: `predict` даёт метку (−1 = аномалия), а балл — это
`−decision_function`, так что **выше = аномальнее**, а ноль — это граница нормы,
выученная моделью:

```59:70:kernel_ai/ml/model.py
    def score_one(self, features: dict[str, float]) -> tuple[bool, float]:
        if self.model is None:
            return False, 0.0
        vec = [self._vectorize(features)]
        is_anomaly = bool(self.model.predict(vec)[0] == -1)
        anomaly_score = float(-self.model.decision_function(vec)[0])
        return is_anomaly, anomaly_score
```

### Шаг 2.2: обучение + MLflow + защита (`train.py`)

Поток: `ml_feature_snapshots` → матрица → fit → оценка → артефакт + MLflow.

Важная деталь — мы сохраняем в `meta` модели **распределение обучающих
признаков** (среднее/std по каждому), чтобы потом Стадия 3 могла сравнить «живые»
данные с тем, на чём модель училась:

```38:47:kernel_ai/ml/train.py
def _feature_stats(matrix: list[list[float]]) -> dict[str, dict]:
    """Per-feature mean/std over the training set, stored in the model meta so
    the drift monitor can later compare live data against the trained 'normal'."""
    stats: dict[str, dict] = {}
    for col, name in enumerate(FEATURE_ORDER):
        values = [row[col] for row in matrix]
        mean = statistics.fmean(values) if values else 0.0
        std = statistics.pstdev(values) if len(values) > 1 else 0.0
        stats[name] = {"mean": mean, "std": std}
    return stats
```

**Guardrail (защита от вырожденной модели):** если только что обученная модель
флагует «почти ничего» или «почти всё» — отказываемся её сохранять и оставляем
предыдущую:

```103:107:kernel_ai/ml/train.py
    if enforce_guardrails and not (cfg.retrain_min_flag_rate <= flag_rate <= cfg.retrain_max_flag_rate):
        raise SystemExit(
            f"Refusing to save model: flag_rate={flag_rate:.3f} outside sane band "
            f"[{cfg.retrain_min_flag_rate}, {cfg.retrain_max_flag_rate}]. Keeping previous model."
        )
```

**MLflow** (sqlite-бэкенд) даёт и трекинг экспериментов, и реестр моделей без
постоянно работающего сервера. Логирование — best-effort: если MLflow икнул,
артефакт уже сохранён, обучение не падает. (Тонкость: MLflow при инициализации
делает `mkdir ./mlruns` относительно cwd, поэтому весь блок выполняется из
каталога данных `mldata/`, писабельного для `www-data`.)

### Шаг 2.3: «второе мнение» в воркере

Воркер грузит модель лениво и **горячо перечитывает** её после ретрейна (по
mtime файла, без рестарта). На каждом тике, если модель сказала «аномалия»,
добавляем мутацию `stage2_isoforest` — но с cooldown'ом, чтобы при затяжной
аномалии не спамить по мутации на тик. Чтобы дать человеку причину, лес
«одалживает» z-оценки Стадии 1 и показывает самый отклонившийся признак.

**Библиотеки Стадии 2:** `scikit-learn==1.5.2`, `joblib==1.4.2`,
`mlflow==2.17.2`.

---

## Стадия 3 — Дрейф распределения + авто-переобучение

### Что и зачем

Норма системы со временем **уезжает** (новые сервисы, рост трафика, обновления).
Если модель не переобучать — она деградирует: либо начинает флагать всё подряд,
либо слепнет. Стадия 3 измеряет дрейф **без меток** и решает, надо ли переобучать.

### Два независимых сигнала дрейфа (`drift.py`)

1. **`flag_rate`** — доля недавних снимков, которые модель считает аномальными.
   Если она устойчиво **сильно выше** заложенной `contamination` (без реального
   инцидента) — значит «норма» сдвинулась.
2. **`feature_drift`** — средний сдвиг распределения признаков относительно
   обучающего, измеренный в единицах обучающего std (PSI-подобная z-метрика).

Сдвиг каждого признака считается в единицах std, с тем же полом шума, что и в
Стадии 1, и обрезается сверху, чтобы один «тихий» признак не разнёс агрегат:

```44:60:kernel_ai/ml/drift.py
    per_feature = {}
    z_values = []
    for name, st in feature_stats.items():
        vals = [float(r.get(name, 0.0)) for r in recent]
        if not vals:
            continue
        recent_mean = statistics.fmean(vals)
        train_mean = float(st.get("mean", 0.0))
        train_std = float(st.get("std", 0.0))
        spec = FEATURE_SPECS.get(name)
        noise_floor = spec.min_std if spec else 0.0
        floor = max(train_std, noise_floor, abs(train_mean) * 0.05, 1e-6)
        z = min(_MAX_FEATURE_Z, abs(recent_mean - train_mean) / floor)
        per_feature[name] = round(z, 3)
        z_values.append(z)
    aggregate = statistics.fmean(z_values) if z_values else 0.0
```

Вердикт: дрейф зажигается, если сработал **любой** из сигналов. Плюс защита от
поспешных выводов сразу после рестарта (`drift_min_recent` — минимум недавних
снимков, иначе вердикт «данных мало», `drifted=False`):

```94:96:kernel_ai/ml/drift.py
    rate_drift = flag_rate > contamination * cfg.drift_rate_mult
    dist_drift = feature_drift > cfg.drift_feature_z
    drifted = bool(rate_drift or dist_drift)
```

Каждое измерение пишется в таблицу `ml_drift` (с топ-5 самых «уехавших»
признаков для объяснимости) — это и есть то, что показывает индикатор дрейфа на
фронте (`FRESH` / `DRIFTED`) через `/api/ml-drift`.

### Оркестратор переобучения (`retrain.py`)

Запускается systemd-таймером. Логика: измерить дрейф → решить → переобучить:

```28:52:kernel_ai/ml/retrain.py
def run(*, only_if_drift: bool, min_samples: int) -> int:
    cfg = MLConfig()
    drift = compute_drift(cfg, persist=True)

    if only_if_drift and drift.get("available") and not drift.get("drifted"):
        logger.info("no drift detected (flag_rate=%s) - skipping retrain", drift.get("flag_rate"))
        return 0

    try:
        metrics = train_mod.train(
            cfg,
            min_samples=min_samples,
            contamination=cfg.if_contamination,
            trees=cfg.if_n_estimators,
            exclude_anomalous=True,
            enforce_guardrails=True,
        )
    except SystemExit as exc:
        logger.warning("retrain skipped: %s", exc)
        return 0
    ...
```

### Два уровня защиты от «отравления» (poison guard)

Критично: модель не должна **выучить атаку как норму**.
- **По времени** (Стадия 2/3): из обучающей выборки исключаются снимки в
  пределах ±`poison_guard_sec` от любой `high`-аномалии (SQL `NOT EXISTS` в
  `fetch_training_snapshots`).
- **По частоте** (Стадия 4): см. ниже — разовая последовательность в профиль не
  попадает.

**Библиотеки Стадии 3:** только стандартная (`statistics`) + переиспользование
модели/стора Стадии 2.

---

## Стадия 4 — Последовательности syscalls (STIDE / n-граммы)

### Что и зачем

Стадии 1–3 смотрят на **величины** (скорости, давления). Они слепы к **порядку**
операций. Классический результат host-IDS (Forrest et al., *«A Sense of Self for
Unix Processes»*, 1996): нормальные программы порождают небольшой стабильный
словарь коротких **последовательностей** syscalls; вторжения дают
последовательности, которых в норме не было (например `open→mmap→mprotect→execve`
у эксплойта).

**STIDE** (Sequence TIme-Delay Embedding): выучиваем множество «нормальных»
n-грамм syscalls, затем флагуем окна, где слишком много **новых** (невиданных)
n-грамм.

**Честная пометка про данные.** У нас нет непрерывного трассировщика syscalls,
поэтому мы **сэмплируем** `/proc/<pid>/syscall` каждый тик (тот syscall, в котором
задача сейчас «сидит»). Это грубый сигнал уровня **L0** — он ловит в основном
«запаркованные» syscalls + часть переходов из мини-серии под-сэмплов. Зато ноль
привилегий по сути и ноль зависимостей. Апгрейд до eBPF/auditd (L2) меняет только
*сэмплер*, а модель/стор/воркер/обучение остаются те же.

### Шаг 4.1: сэмплер и трекер n-грамм (`sequence.py`)

`SyscallSampler.sample()` читает текущий syscall у процессов. `NgramTracker`
держит на каждый pid скользящую историю и выдаёт n-граммы:

```88:103:kernel_ai/ml/sequence.py
    def update(self, samples: dict[int, str]) -> None:
        # Drop histories for pids that vanished to bound memory.
        if len(self._hist) > self.max_pids:
            for dead in [p for p in self._hist if p not in samples]:
                self._hist.pop(dead, None)

        for pid, name in samples.items():
            hist = self._hist.get(pid)
            if hist is None:
                hist = deque(maxlen=self.n)
                self._hist[pid] = hist
            hist.append(name)
            if len(hist) == self.n:
                key = _SEP.join(hist)
                self._recent.append(key)
                self._pending[key] = self._pending.get(key, 0) + 1
```

### Шаг 4.2: модель и скоринг окна

Модель — это просто **множество** «нормальных» n-грамм. Балл окна —
доля n-грамм, которых в словаре нет:

```123:133:kernel_ai/ml/sequence.py
    def score_window(self, window: list[str]) -> tuple[float, int]:
        """Return ``(mismatch_rate, n_mismatches)`` for a window of n-gram keys.

        mismatch_rate = fraction of n-grams in the window not present in the
        learned normal vocabulary. High rate -> the system is doing things in an
        order it never did while the profile was learned.
        """
        if not window:
            return 0.0, 0
        misses = sum(1 for g in window if g not in self.ngrams)
        return misses / len(window), misses
```

### Шаг 4.3: сборка профиля с частотным poison-guard

В профиль попадают только n-граммы, встреченные **не менее** `seq_min_ngram_count`
раз. Так разовая атакующая цепочка никогда не станет «нормой». Плюс требуем
минимум `seq_min_vocab` разных n-грамм, иначе профиль не строим:

```175:192:kernel_ai/ml/sequence.py
    kept = {g for g, c in counts.items() if c >= cfg.seq_min_ngram_count}
    if not kept:
        raise SystemExit("STIDE profile empty after frequency filter; lower SEQ_MIN_COUNT or collect more data")

    meta = {
        "stage": 4,
        "n": cfg.seq_n,
        "vocab_total": total,
        "vocab_kept": len(kept),
        "min_count": cfg.seq_min_ngram_count,
    }
    model = StideModel(n=cfg.seq_n, ngrams=kept, meta=meta)
    model.save(cfg.seq_model_path)
```

### Шаг 4.4: интеграция в воркер

Сэмплер и трекер работают **всегда** (словарь растёт), а скоринг включается, когда
появился профиль. Мини-серия под-сэмплов на тик ловит реальные переходы syscalls,
а не только «запаркованный»:

```221:233:kernel_ai/ml/worker.py
        if self.seq_model is None:
            return None
        window = self.seq_tracker.recent()
        if len(window) < self.cfg.seq_min_window:
            return None
        mismatch, misses = self.seq_model.score_window(window)
        if mismatch < self.cfg.seq_mismatch_warn:
            return None
        if (now - self._last_seq_emit) < self.cfg.seq_cooldown_sec:
            return None
        self._last_seq_emit = now
        top = self.seq_model.top_unseen(window, limit=3)
        return _build_sequence_anomaly(mismatch, misses, len(window), top, self.cfg)
```

### Привилегии (важно)

Файлы `/proc/<pid>/syscall` имеют режим `0400` и принадлежат пользователю
процесса. При `yama ptrace_scope >= 1` не-root воркер видит только свои процессы.
Чтобы видеть всю систему, юнит выдаёт две **узкие** capability: `CAP_DAC_READ_SEARCH`
(открыть `0400`-файлы) и `CAP_SYS_PTRACE` (пройти проверку `ptrace_may_access`).
Важно: `CAP_DAC_READ_SEARCH` позволяет читать **любой** файл на хосте — если это
неприемлемо, ставим `KERNEL_AI_ML_STAGE4=false` и убираем capability; Стадии 1–3
продолжают работать.

**Библиотеки Стадии 4:** только стандартная (`collections.deque`, `os`) + `joblib`
для сохранения профиля.

---

## Хранилище (Postgres) и схема

Всё создаётся on-demand в `store.py` (`_SCHEMA`):

| Таблица | Назначение |
|---|---|
| `ml_feature_snapshots(ts, features jsonb)` | по строке на тик — материал для обучения и дрейфа |
| `ml_anomalies(...)` | детектированные мутации, которые отдаются во фронт |
| `ml_baseline_state(name, mean, var, count)` | EWMA-состояние для тёплого рестарта |
| `ml_drift(ts, flag_rate, feature_drift, drifted, detail)` | история измерений дрейфа |
| `ml_syscall_ngrams(ngram, n, count, ...)` | накопленный словарь n-грамм для STIDE |

Воркер держит одно долгоживущее соединение (write-side `PostgresStore`), а Flask
открывает короткое соединение на запрос и **никогда не падает** на проблемах БД —
возвращает пустой результат.

---

## Конфигурация (всё через ENV, `config.py`)

Один и тот же код работает локально и на PROD — меняется только DSN. Главное:

| Переменная | Дефолт | Смысл |
|---|---|---|
| `KERNEL_AI_ML_DSN` | dev-DSN | строка подключения к Postgres |
| `KERNEL_AI_ML_DATA_DIR` | `mldata/` | каталог моделей + MLflow (владелец `www-data`) |
| `KERNEL_AI_ML_INTERVAL_SEC` | `2.0` | период тика |
| `KERNEL_AI_ML_BASELINE_WINDOW` | `60` | окно EWMA (больше = спокойнее) |
| `KERNEL_AI_ML_Z_WARN` / `_Z_CRIT` | `4.0` / `7.0` | пороги z (medium/high) |
| `KERNEL_AI_ML_STAGE2` | `true` | включить Isolation Forest |
| `KERNEL_AI_ML_IF_CONTAMINATION` | `0.02` | ожидаемая доля аномалий |
| `KERNEL_AI_ML_DRIFT_RATE_MULT` | `5.0` | во сколько раз flag_rate выше нормы = дрейф |
| `KERNEL_AI_ML_DRIFT_FEATURE_Z` | `3.0` | порог сдвига распределения |
| `KERNEL_AI_ML_POISON_GUARD_SEC` | `120` | окно исключения вокруг `high`-аномалий |
| `KERNEL_AI_ML_STAGE4` | `true` | включить последовательности syscalls |
| `KERNEL_AI_ML_SEQ_N` | `3` | размер n-граммы |

Полный список — в `kernel_ai/ml/config.py` (там же — параметры STIDE и
guardrail'ов ретрейна).

---

## Эксплуатация (systemd)

```bash
# воркер (фоновый детектор)
sudo systemctl status kernel-ai-ml
journalctl -u kernel-ai-ml -f

# разовое переобучение (то же, что делает ежедневный таймер)
sudo systemctl start kernel-ai-ml-retrain.service
journalctl -u kernel-ai-ml-retrain -n 40 --no-pager

# проверить последнюю запись дрейфа
psql "$KERNEL_AI_ML_DSN" -c "SELECT ts, flag_rate, feature_drift, drifted FROM ml_drift ORDER BY ts DESC LIMIT 1;"
```

Подробности продакшен-деплоя (env-файл `/etc/kernel-ai/ml.env`, права,
capability) — в `docs/ML_PROD_DEPLOY.md`.

**Зависимости (`requirements.txt`):** `scikit-learn==1.5.2`, `joblib==1.4.2`,
`mlflow==2.17.2`, `psycopg[binary]==3.2.3`. Стадии 1 и 3 их даже не требуют —
тяжёлое подтягивается лениво, только когда есть модель.

---

## Как двигаться дальше: ML-анализ ядра для поиска уязвимостей

Сейчас у нас крепкий фундамент HIDS на модели «self». Дальше — повышение
**достоверности данных** и переход от «аномалия» к «это вот такая атака/класс
уязвимости». По возрастанию сложности:

### A. Поднять качество источника syscalls: L0 → L2/L3

Главное ограничение Стадии 4 — сэмплинг procfs. Следующий шаг — **eBPF** (через
`bcc`/`libbpf`/`bpftrace`) или **auditd**: видеть *каждый* syscall по порядку с
PID/UID/аргументами. Это меняет только `SyscallSampler`, всё остальное —
n-граммы, стор, обучение, UI — остаётся. Эффект: STIDE сразу становится
высокоточным, появляются реальные цепочки эксплойтов
(`open→mmap→mprotect→execve`, нетипичные `ptrace`, `setuid`-инверсии).

### B. Признаки на уровне процессов (L1) и родословная

Добавить вектор на (процесс, окно): время жизни, fork/execve-rate у
короткоживущих, churn файловых дескрипторов/сокетов, неожиданный родитель
(`bash→nc`, `nginx→sh`), инверсии `listen→connect`. Это ловит reverse-shell,
web-shell, lateral movement — то, что host-агрегаты пропускают.

### C. Последовательностные модели глубже STIDE

После L2-данных: **Markov / HMM** на переходах syscalls → затем
**LSTM/Transformer** на последовательностях (PyTorch). Они ловят не только
«невиданные n-граммы», но и «маловероятный порядок» — устойчивее к mimicry-атакам.
Объяснимость — через внимание/перплексию на подпоследовательности.

### D. Атрибуция к технике атаки (supervised поверх аномалий)

Классификатор «аномалия → техника **MITRE ATT&CK**» (exec T1059, C2 T1071,
scan T1046, privesc, crypto-miner). Метки берём из **безопасного симуляционного
полигона** в dev (atomic-red-team, self-`nmap`, fork-bomb, reverse-shell sim,
miner-stub) + публичных датасетов (**ADFA-LD** для syscall-HIDS, **CICIDS2017**
для сети, **LANL** для lateral movement). Результат — осмысленные имена/цвета
мутаций и связка с конкретным семейством уязвимостей.

### E. Связь с конкретными уязвимостями/CVE

Гибрид с **Sigma-правилами** как дешёвый высокоточный канал рядом с ML
(сигнатуры известных эксплойт-паттернов: Dirty Pipe, нетипичные `io_uring`,
`overlayfs`-привесы). ML находит «странное», Sigma говорит «это похоже на
эксплуатацию CVE-XXXX». Можно сопоставлять аномальные syscall-цепочки с базой
PoC-эксплойтов конкретных CVE ядра.

### F. Качество и доверие

- **Симуляционный полигон** в dev → метрики precision/recall/F1, time-to-detect.
- **Alert-budget**: ≤ N мутаций/час на «тихой» системе (прокси false-positive).
- **Калибровка порогов** под целевой бюджет; агрегация коррелированных мутаций в
  «гены» (кластер на спирали), чтобы один инцидент не разваливался на сотню точек.

### Рекомендованный порядок

1. **L1 process-признаки** (дёшево, без новых системных зависимостей, большой
   прирост покрытия).
2. **eBPF-сэмплер для Стадии 4** (превращает демонстратор STIDE в настоящий HIDS).
3. **ATT&CK-атрибуция + Sigma-канал** (от «аномалия» к «именованная угроза/CVE»).
4. **Глубокие sequence-модели** (когда есть качественный L2-поток и метки с
   полигона).

**Подробный дизайн-док/план реализации этих стадий (Stage 5–8)** — с источниками
данных, алгоритмами, библиотеками, вписыванием в архитектуру, метриками/DoD и
графом зависимостей — см. `ML_ROADMAP_STAGE5-8_RU.md`.

Полная матрица источников (L0–L3), вех (M1–M5) и рисков — в
`KERNEL_DNA_AIML_ROADMAP.md`.

**Stage 9 (HTTP-попытки + сшивка успеха)** — отдельный supervised-контур по
логам nginx / `kernel_ai.http`, не второй IsolationForest. См.
`ML_STAGE9_HTTP_RU.md`. Флаг `KERNEL_AI_ML_STAGE9` по умолчанию выключен.
