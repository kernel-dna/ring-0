# Развёртывание ML-пайплайна на PROD

Целевая топология (твоя схема):

```
        ┌─────────────────────────────┐         ┌──────────────────────────────┐
        │  APP-сервер (EC2, 2 ГБ)      │         │  DATA-сервер (рядом)         │
        │                              │  5432   │                              │
        │  nginx ─ gunicorn (Flask)    │ ───────▶│  PostgreSQL  (ML-хранилище)  │
        │  kernel-ai-ml.service (воркер)         │  Elasticsearch (позже)       │
        │  kernel-ai-ml-retrain.timer  │         │                              │
        └─────────────────────────────┘         └──────────────────────────────┘
```

- **APP-сервер** крутит веб-приложение + ML-воркер (скоринг Stage 1–3) + ежедневный
  таймер переобучения. Локально здесь ничего из ML-данных не хранится, кроме файлов
  MLflow (см. шаг 5).
- **DATA-сервер** держит PostgreSQL (ML-хранилище) и, позже, Elasticsearch.
- **Stage 4 (последовательности syscall'ов) на PROD ВЫКЛЮЧЕН** — ему нужны широкие
  capabilities хоста, которые мы не хотим давать публичной машине (см. `docs/ML_STAGE4.md`).

Всё ниже — copy-paste; подставь свои `10.0.0.X` и пароли.

---

## 0. Про память (2 ГБ)

Воркер подгружает scikit-learn для скоринга Stage 2 (~150–250 МБ), а ежедневное
переобучение на несколько секунд поднимает потребление выше. На 2 ГБ рядом с gunicorn
это впритык, поэтому первым делом добавь swap (один раз):

```bash
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

В systemd-юнитах уже стоят лимиты памяти (`MemoryMax`), поэтому воркер/переобучение
никогда не уронят хост — при достижении лимита убивается/перезапускается только они,
веб-приложение продолжает работать. EC2 можно увеличить позже без изменений в коде.

---

## 1. DATA-сервер — PostgreSQL

```bash
sudo apt update && sudo apt install -y postgresql postgresql-contrib
sudo -u postgres psql <<'SQL'
CREATE ROLE kernel_ai LOGIN PASSWORD 'СИЛЬНЫЙ_ПАРОЛЬ';
CREATE DATABASE kernel_ai_ml OWNER kernel_ai;
SQL
```

Дай доступ с app-сервера (только приватная сеть — никогда не выставляй 5432 наружу):

```bash
# postgresql.conf
sudo sed -i "s/^#*listen_addresses.*/listen_addresses = '10.0.0.DATA'/" \
    /etc/postgresql/*/main/postgresql.conf
# pg_hba.conf — разрешить только приватный IP app-сервера, требовать TLS+пароль
echo "hostssl kernel_ai_ml kernel_ai 10.0.0.APP/32 scram-sha-256" | \
    sudo tee -a /etc/postgresql/*/main/pg_hba.conf
sudo systemctl restart postgresql
```

Затем в **AWS Security Group** data-сервера разреши входящий `5432` **только** из
security group app-сервера (не `0.0.0.0/0`).

> Воркер создаёт все таблицы сам при первом подключении (`ensure_schema`), так что
> ручного шага миграции нет.

---

## 2. APP-сервер — зависимости Python

```bash
cd /opt/ring0/kernel-ai
source venv/bin/activate
pip install -r requirements.txt   # psycopg, scikit-learn, joblib, mlflow
```

---

## 3. APP-сервер — секреты (DSN вне git)

```bash
sudo mkdir -p /etc/kernel-ai
sudo tee /etc/kernel-ai/ml.env >/dev/null <<'ENV'
KERNEL_AI_ML_DSN=postgresql://kernel_ai:СИЛЬНЫЙ_ПАРОЛЬ@10.0.0.DATA:5432/kernel_ai_ml?sslmode=require
# Stage 4 на PROD не поддерживается (нет capabilities хоста) — держим выключенным:
KERNEL_AI_ML_STAGE4=false
ENV
sudo chmod 600 /etc/kernel-ai/ml.env
```

---

## 4. APP-сервер — systemd-юниты

В репозитории лежат PROD-безопасные юниты (без capabilities для Stage 4). Подключаем
к ним env-файл:

```bash
cd /opt/ring0/kernel-ai
sudo cp deploy/kernel-ai-ml.service          /etc/systemd/system/
sudo cp deploy/kernel-ai-ml-retrain.service  /etc/systemd/system/
sudo cp deploy/kernel-ai-ml-retrain.timer    /etc/systemd/system/

# Добавь EnvironmentFile в юнит воркера И в юнит переобучения:
sudo systemctl edit kernel-ai-ml         # вставь override ниже
sudo systemctl edit kernel-ai-ml-retrain # вставь тот же override
```

Содержимое override (для каждого `systemctl edit`):

```ini
[Service]
EnvironmentFile=/etc/kernel-ai/ml.env
```

Включаем:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now kernel-ai-ml
sudo systemctl enable --now kernel-ai-ml-retrain.timer
```

---

## 5. Где живёт MLflow

Переобучение пишет в MLflow. По умолчанию это sqlite-БД + артефакты в каталоге
`mldata/` на app-сервере. Создай его с владельцем — сервисным пользователем:

```bash
cd /opt/ring0/kernel-ai
sudo mkdir -p mldata && sudo chown www-data:www-data mldata && sudo chmod 775 mldata
```

> **Рекомендуемый апгрейд для PROD (опционально):** раз у тебя будет Postgres + AWS,
> направь tracking MLflow в Postgres, а артефакты — в S3 вместо локальных файлов.
> Добавь в `/etc/kernel-ai/ml.env`:
> ```
> KERNEL_AI_MLFLOW_URI=postgresql://kernel_ai:...@10.0.0.DATA:5432/kernel_ai_ml
> KERNEL_AI_MLFLOW_ARTIFACT_URI=s3://твой-бакет/kernel-ai/mlruns
> ```
> (и выдай инстансу IAM-роль с доступом к бакету). Так всё ML-состояние уезжает с
> диска app-сервера.

---

## 6. Первичное обучение модели

Воркер начинает скоринг по Stage 1 сразу. Stage 2 нужна одна обученная модель. Дай
воркеру собрать данные ~20–30 минут, затем:

```bash
cd /opt/ring0/kernel-ai
sudo -u www-data bash -c \
  'set -a; . /etc/kernel-ai/ml.env; set +a; \
   PATH=$PWD/venv/bin:/usr/bin venv/bin/python -m kernel_ai.ml.train --min-samples 100'
```

Дальше ежедневный таймер сам держит модель свежей.

---

## 7. Фронтенд

Выложи обновлённую статику (индикатору дрейфа нужен `kernel-dna.js?v=34`) и убедись,
что nginx никогда не кэширует `index.html`:

```nginx
location = /index.html {
    add_header Cache-Control "no-cache, must-revalidate" always;
    expires off;
}
```

---

## 8. Проверка

```bash
# воркер поднят и общается с удалённой БД
systemctl status kernel-ai-ml
journalctl -u kernel-ai-ml -n 30

# данные приземляются в PROD Postgres (запускать с app-сервера)
psql "$KERNEL_AI_ML_DSN" -c "SELECT count(*) FROM ml_feature_snapshots;"

# API отдаёт дрейф + аномалии
curl -s http://127.0.0.1:8000/api/ml-drift   | head
curl -s http://127.0.0.1:8000/api/ml-anomalies | head
```

В UI открой **Kernel DNA** → прибор «здоровья модели» показывается слева снизу
(`FRESH/DRIFTED` + спарклайн flag-rate); ML-мутации рисуются голубым рядом с серыми
rule-based.

---

## 9. Диагностика (если воркер падает: `status=1/FAILURE`)

`systemctl status` сам по себе причину не показывает — нужен трейсбек. Запусти воркер
руками (venv уже активен) и/или посмотри журнал:

```bash
cd /opt/ring0/kernel-ai
set -a; . /etc/kernel-ai/ml.env 2>/dev/null; set +a
venv/bin/python -m kernel_ai.ml          # выведет точную ошибку в консоль
journalctl -u kernel-ai-ml -n 50 --no-pager
```

Частые причины (по убыванию вероятности):

1. **`EnvironmentFile` не подключён** → воркер берёт дефолтный DSN `127.0.0.1:5432`,
   а локального Postgres на app-сервере нет → `connection refused`. Проверь:
   ```bash
   systemctl cat kernel-ai-ml | grep EnvironmentFile
   # ожидается: EnvironmentFile=/etc/kernel-ai/ml.env
   ```
   Если строки нет — повтори `sudo systemctl edit kernel-ai-ml` (шаг 4),
   затем `sudo systemctl daemon-reload && sudo systemctl restart kernel-ai-ml`.

2. **Postgres недоступен с app-сервера** (Security Group / `pg_hba` / `listen_addresses`):
   ```bash
   psql "postgresql://kernel_ai:ПАРОЛЬ@10.0.0.DATA:5432/kernel_ai_ml?sslmode=require" -c "select 1"
   ```
   Ошибка `timeout`/`no route` → Security Group; `no pg_hba entry` → строка в `pg_hba.conf`;
   `connection refused` → `listen_addresses` или Postgres не слушает приватный IP.

3. **Зависимости не доставлены** (`psycopg`, `scikit-learn`, `mlflow`, `joblib`):
   ```bash
   venv/bin/python -c "import psycopg, sklearn, mlflow, joblib; print('ok')"
   ```
   Если ImportError → `pip install -r requirements.txt` (шаг 2).

4. **Права на `mldata/`** (нужно только для переобучения): каталог должен принадлежать
   `www-data` (шаг 5), иначе MLflow/сохранение модели упадёт с `PermissionError`.

---

## 10. Выключение / откат

```bash
sudo systemctl disable --now kernel-ai-ml kernel-ai-ml-retrain.timer
```

Веб-приложение полностью независимо от воркера — остановка просто убирает ML-мутации
из Kernel DNA; всё остальное продолжает работать.

---

## Отложено (по твоему роадмапу)

- **Elasticsearch / SIEM** на data-сервере: зеркалить `ml_anomalies` в индекс для
  алертов/поиска. Добавить экспортёр, когда поднимется Elastic.
- **Stage 4 на «богатом» коллекторе** (eBPF/auditd) как отдельный минимально-привилегированный
  юнит, чтобы детекция по последовательностям syscall'ов работала без `CAP_DAC_READ_SEARCH`.
- **Перенести переобучение на data-сервер**, если 2 ГБ app-сервера станет тесно —
  меняются только DSN/пути, без кода.
```
