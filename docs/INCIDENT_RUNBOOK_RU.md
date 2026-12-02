# Runbook реагирования на веб-агрессию — ring-0.sh

> Оперативная инструкция «что делать, когда прилетело». Рассчитана на текущую
> инфраструктуру: прод-приложение за nginx + Elastic SIEM + Slack-алертер.
> Читать сверху вниз во время инцидента; готовые команды — copy-paste.

---

## 0. Карта окружения (кого куда)

| Компонент | Где | Доступ |
|---|---|---|
| Прод-приложение (`kernel-ai.service`, gunicorn) | `ubuntu@3.69.61.160`, `/opt/ring0/kernel-ai` | `ssh -i ~/.ssh/tmp/webserver` |
| Edge (nginx) | тот же хост, `/etc/nginx/sites-available/kernel-ai` | realip + geoip2 загружены |
| Elastic SIEM (Kibana) | https://siem.ring-0.sh | Security → Alerts / Dashboards |
| Elastic (ES API) | `ubuntu@3.127.231.182`, `https://localhost:9200` | key/basic из `/etc/kernel-ai-siem/alerter.env` |
| Slack-алертер | таймер `kernel-ai-slack-alerter` (каждые 5 мин, `high`/`critical`) | Slack webhook |
| War Room дашборд | https://siem.ring-0.sh/app/dashboards#/view/kai-war-room | live-триаж трафика |

**Данные детекта:** `event.dataset: kernel_ai.nginx` (edge, реальный IP + гео) в `filebeat-*`;
алерты — в `.alerts-security.alerts-*`.

---

## 1. Baseline (что есть «норма»)

Пороги правил выведены отсюда — держи в голове при триаже:

- Трафик: ночь ~60–130 req/ч, день ~600–1000 req/ч, боты-пики до ~3800 req/ч.
- Уникальных IP/час: 10–18 (max 28).
- Статусы: `200` ≈ 92%, `404` ≈ 4.5%, **`5xx` = 0**.
- Пик одного IP: ~257 req/мин (легальная автоматизация).

**Правило большого пальца:** любой устойчивый `5xx`, один IP > 500/мин, или суммарно > 5000/ч — это уже аномалия.

---

## 2. Триаж за 60 секунд (сработал алерт)

1. **Slack** → прочитай дайджест: имя правила, severity, `src IP`.
2. Открой **War Room**: https://siem.ring-0.sh/app/dashboards#/view/kai-war-room
   - «Requests over time» — есть ли всплеск объёма?
   - «Unique source IPs over time» — один источник или распределённо?
   - «5xx over time» — страдает ли бэкенд?
   - «Top source IPs / countries / paths / User-Agents» — кто и куда бьёт.
3. Открой **Alerts**: https://siem.ring-0.sh/app/security/alerts (детали, ATT&CK).
4. Классифицируй по таблице ниже → перейди в соответствующий playbook (§4).

| Правило (rule_id) | Что значит | Playbook |
|---|---|---|
| `kernelai-flood-per-ip` | один IP ≈ >500/мин | §4.1 бан IP + rate-limit |
| `kernelai-flood-traffic-spike` | суммарно >5000/ч | §4.2 распределёнка / rate-limit / гео |
| `kernelai-flood-5xx-spike` | всплеск 5xx (стресс) | §4.3 защита бэкенда |
| `kernelai-web-*` (SQLi/XSS/RCE/traversal) | инъекции/эксплойт-попытки | §4.4 блок источника + проверка |
| `[Logs System] SSH login attempts` / brute | перебор SSH | §4.5 SSH |
| `kernelai-web-attack-chain` (EQL) | recon → эксплуатация | §4.4 + эскалация |
| `kernelai-kernel-unexpected-exec` | web-стек породил shell/curl/wget | §4.4 + **немедленная эскалация** |
| `kernelai-web-kernel-chain` (EQL) | web-probe → kernel exec (30m) | §4.4 + §5 post-incident |

---

## 3. Подтверждение (быстрые ES|QL)

Открой Kibana → **Discover / ES|QL** (или через MCP с dev-бокса). Замени окно при необходимости.

**Топ-агрессоры за 10 мин:**
```esql
FROM filebeat-* | WHERE event.dataset=="kernel_ai.nginx" AND @timestamp>NOW()-10 minutes
| STATS reqs=COUNT(), paths=COUNT_DISTINCT(url.path) BY source.ip, source.geo.country_name
| SORT reqs DESC | LIMIT 20
```

**Профиль одного IP (что делает):**
```esql
FROM filebeat-* | WHERE event.dataset=="kernel_ai.nginx" AND source.ip=="<IP>" AND @timestamp>NOW()-30 minutes
| STATS reqs=COUNT() BY url.path, http.response.status_code, http.request.method
| SORT reqs DESC | LIMIT 30
```

**Всплеск ошибок:**
```esql
FROM filebeat-* | WHERE event.dataset=="kernel_ai.nginx" AND http.response.status_code>=400 AND @timestamp>NOW()-15 minutes
| STATS c=COUNT() BY http.response.status_code, source.ip | SORT c DESC | LIMIT 20
```

---

## 4. Playbooks (containment)

> ⚠️ Все действия ниже — **инфраструктурные изменения на проде** (nginx / iptables).
> Применять во время инцидента; после — откатывать (см. §5). nginx видит реальный
> клиентский IP (realip), поэтому L7-`deny` и логи оперируют настоящим `source.ip`.

### 4.1 Флуд с одного IP

**Немедленно (L3, без nginx, мгновенно):**
```bash
ssh -i ~/.ssh/tmp/webserver ubuntu@3.69.61.160
sudo iptables -I INPUT -s <IP> -j DROP        # снять: sudo iptables -D INPUT -s <IP> -j DROP
```
> Использовать, если соединения идут напрямую. Если перед nginx есть прокси/CDN —
> `-s` заблокирует прокси; тогда бань на L7 (ниже).

**L7-бан в nginx (видит реальный IP):**
```bash
# денилист, подключённый в server-блок
echo "deny <IP>;" | sudo tee -a /etc/nginx/conf.d/ring0-denylist.conf
sudo nginx -t && sudo systemctl reload nginx
```
> Разово добавить в `server {}` сайта `kernel-ai`: `include /etc/nginx/conf.d/ring0-denylist.conf;`

**Durable rate-limit (готовим один раз, ловит будущие флуды):** см. §6.

### 4.2 Суммарный всплеск трафика (>5000/ч)

1. По «Top source IPs» реши: 1–3 источника → бань как §4.1.
2. Распределёнка (много IP, одна страна/ASN) → блок по гео (§6, geoip2) или включи rate-limit (§6).
3. Ботнет по всему миру → rate-limit + при наличии Cloudflare/WAF включай challenge там.
4. Включи `new_terms`-правило для раннего сигнала по новым IP:
```bash
# на ES-хосте, enable rule kernelai-new-source-ip
curl -sk -u "$ES_AUTH" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -X POST 'https://siem.ring-0.sh/api/detection_engine/rules/_bulk_action' \
  -d '{"action":"enable","query":"alert.attributes.params.ruleId:kernelai-new-source-ip"}'
```
> Не забудь выключить его после инцидента — шумит.

### 4.3 Всплеск 5xx (бэкенд под нагрузкой)

Baseline 5xx = 0, поэтому это либо перегрузка, либо эксплойт, роняющий воркеры.
```bash
ssh -i ~/.ssh/tmp/webserver ubuntu@3.69.61.160
systemctl status kernel-ai.service --no-pager           # живой ли сервис
sudo journalctl -u kernel-ai.service --since "-15min" --no-pager | tail -50   # трейсбэки/OOM
```
- Источник ошибок = один IP/путь → бань источник (§4.1), это его роняет.
- Ошибки размазаны, сервис жив → перегрузка: включи rate-limit (§6), при необходимости `sudo systemctl restart kernel-ai.service` (уведомить команду о рестарте).
- В логах трейсбэк на конкретный payload → это эксплуатация: §4.4 + эскалация.

### 4.4 Инъекции / сканеры / traversal / RCE-попытки

1. Подтверди по алерту (какое правило, какой `url.path` / тело POST).
2. Проверь **успех**: искомый endpoint вернул `200` вместо `403/404`?
```esql
FROM filebeat-* | WHERE event.dataset=="kernel_ai.nginx" AND source.ip=="<IP>" AND http.response.status_code<400
| STATS c=COUNT() BY url.path, http.response.status_code | SORT c DESC | LIMIT 30
```
3. Бань источник (§4.1). Если сработал EQL `kernelai-web-attack-chain` (recon→эксплуатация) — **эскалация**: снять артефакты, проверить целостность приложения.
4. Зафиксируй индикаторы (IP, UA, пути, payload) для post-mortem.

### 4.5 SSH brute-force

```bash
ssh -i ~/.ssh/tmp/webserver ubuntu@3.69.61.160
sudo journalctl -u ssh --since "-30min" --no-pager | grep -i "failed\|invalid" | tail
sudo iptables -I INPUT -s <IP> -p tcp --dport 22 -j DROP
```
> Долгосрочно: включить fail2ban (сейчас inactive) — см. §6.

---

## 5. Восстановление и post-incident

1. **Снять временные блоки**, когда атака стихла:
   - iptables: `sudo iptables -D INPUT -s <IP> -j DROP`
   - nginx: убрать строки из `/etc/nginx/conf.d/ring0-denylist.conf` → `nginx -t && systemctl reload nginx`
   - выключить `kernelai-new-source-ip` (bulk_action `disable`).
2. **Проверить сервис:** `systemctl is-active kernel-ai.service`, 5xx вернулись к 0 в War Room.
3. **Ретро:** таймлайн, индикаторы, сработавшие правила, что помогло/нет.
4. **Обновить пороги** правил, если были ложные/пропуски (см. `docs/ELASTIC_ATTACK_HUNTING_RU.md`).
5. **Обновить baseline** (§1), если легитимный трафик вырос.

---

## 6. Заготовки «на потом» (подготовить в мирное время)

> Держать наготове, применять/включать в инциденте. Всё — правки nginx/systemd на проде.

**A. Rate-limit (nginx).** Файл `/etc/nginx/conf.d/ring0-ratelimit.conf` (conf.d включается в `http{}`):
```nginx
limit_req_zone $binary_remote_addr zone=ring0_perip:10m rate=120r/m;   # ~легит-фон, пики режем
limit_req_status 429;
```
В `server{}` сайта `kernel-ai` (в нужном `location /`):
```nginx
limit_req zone=ring0_perip burst=60 nodelay;
```
`sudo nginx -t && sudo systemctl reload nginx`. Начни мягко (выше легит-пика 257/мин → напр. rate=300r/m), ужесточай при атаке.

**B. Блок по стране (geoip2, модуль уже загружен).** `/etc/nginx/conf.d/ring0-geo.conf`:
```nginx
geoip2 /usr/share/GeoIP/GeoLite2-Country.mmdb { $geoip2_country_iso source=$remote_addr country iso_code; }
map $geoip2_country_iso $ring0_block_country { default 0; }   # в инциденте: "CN" 1; "RU" 1; ...
```
В `server{}`: `if ($ring0_block_country) { return 403; }`
> Проверь путь к `.mmdb` (`ls /usr/share/GeoIP/`). Блок по стране — крайняя мера (режет и легит).

**C. fail2ban для SSH/nginx** (сейчас inactive): `sudo apt install fail2ban`, jail `sshd` + фильтр по nginx 4xx-флуду.

**D. Денилист include.** Один раз добавить в `server{}` сайта:
```nginx
include /etc/nginx/conf.d/ring0-denylist.conf;   # файл может быть пустым
```
чтобы §4.1 работал через reload без правки основного конфига.

---

## 7. Быстрые ссылки

- War Room: https://siem.ring-0.sh/app/dashboards#/view/kai-war-room
- Alerts: https://siem.ring-0.sh/app/security/alerts
- Web Security дашборд: `kernel-ai — Web Security (SIEM)`
- Методология детекта: `docs/ELASTIC_ATTACK_HUNTING_RU.md`
- Архитектура SIEM: `docs/SIEM_WEBAPP_GUIDE_RU.md`

## 8. Чеклист инцидента (копировать в тикет)

- [ ] Зафиксировано время начала и правило-триггер
- [ ] Классифицирован тип (flood / spike / 5xx / injection / brute)
- [ ] Определены источники (IP / страна / ASN / UA)
- [ ] Проверен успех атаки (были ли 2xx на чувствительных путях)
- [ ] Применён containment (iptables / nginx deny / rate-limit / гео)
- [ ] Подтверждён эффект (падение req/5xx в War Room)
- [ ] Оценена необходимость эскалации (EQL chain / успешная эксплуатация)
- [ ] Сняты временные блоки после инцидента
- [ ] Записаны индикаторы и проведено ретро
- [ ] Обновлены пороги/baseline при необходимости
