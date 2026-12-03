# Кейс 16 июля 2026: LFI / PHPUnit / ThinkPHP-зонды (edge)

> Свежий интересный кейс с прода ring-0.sh.  
> Основной слой: **nginx** (`kernel_ai.nginx`), не body-атака.  
> Снимок ES: 2026-07-16 ~23:01–23:03 UTC.

Связано: [RING0_ATTACK_LOG_TO_SIEM_RU.md](./RING0_ATTACK_LOG_TO_SIEM_RU.md) (body-SQLi от 5.07).

Схема для статьи:
- [ring0-attack-case-2026-07-16-lfi-edge.png](./ring0-attack-case-2026-07-16-lfi-edge.png)

![Кейс 16.07: LFI / PHPUnit / ThinkPHP → SIEM](./ring0-attack-case-2026-07-16-lfi-edge.png)

---

## 1. Карточка события

| Поле | Значение |
|---|---|
| Когда | **2026-07-16**, ~23:01–23:03 UTC |
| IP | `165.1.78.209` |
| Geo | `US` |
| UA | `libredtail-http` |
| Объём | **46** запросов, **43** уникальных path |
| Статусы | в основном `404`, также `400`, `405` |
| Dataset | `kernel_ai.nginx` (+ часть дошла до `kernel_ai.http` как 404) |
| Алерты | **Web: path traversal / LFI attempt** (high); **Web: scanner — many 404s** (medium) |

Это не «один URL», а **короткий автоматический sweep** известных PHP/RCE-дыр.

---

## 2. Что за атака (по смыслу)

Бот ищет чужой **PHP-стек** на вашем Flask-сайте:

1. **PHP CGI / `allow_url_include` + `php://input`** — попытка RCE через query-флаги  
2. **PHPUnit `eval-stdin.php`** — известная RCE в старых vendor-деревьях  
3. **ThinkPHP `invokefunction`** — RCE через роутинг фреймворка  
4. **LFI через `lang=../../../../...`** — path traversal / запись webshell  
5. **Docker API** `/containers/json` — утечка/доступ к Docker socket извне  
6. Ранее в sweep: `POST /hello.world` — старый probe из эксплойт-листов  

Все ответы у нас **404/400/405** → эксплойт **не сработал**, но паттерн для SIEM явный.

---

## 3. Хронология (по ES)

### Старт (~23:01:50)
- «кривые» `POST` без нормального path → `400` (мусор/битый HTTP)

### PHP CGI RCE probe (~23:01:58–23:02:00)
```
POST /hello.world?%ADd+allow_url_include=1+%ADd+auto_prepend_file=php://input  → 404
POST /?%ADd+allow_url_include=1+%ADd+auto_prepend_file=php://input            → 405
```

### PHPUnit eval-stdin sweep (~23:02:02–23:03:21)
Десятки вариантов одного файла в разных префиксах:
```
/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php
/laravel/vendor/phpunit/.../eval-stdin.php
/yii/vendor/phpunit/...
/admin/vendor/phpunit/...
/api/vendor/phpunit/...
… и т.д. → все 404
```

### ThinkPHP + LFI (~23:03:26–23:03:32) — самые «вкусные» для статьи
```
GET /index.php?s=/index/\think\app/invokefunction&function=call_user_func_array&vars[0]=md5&vars[1][]=Hello
GET /public/index.php?s=/index/\think\app/invokefunction&...
GET /index.php?lang=../../../../../../../../usr/local/lib/php/pearcmd&+config-create+/&/<?echo(md5("hi"));?>+/tmp/index1.php
GET /index.php?lang=../../../../../../../../tmp/index1
```

### Docker probe (~23:03:35)
```
GET /containers/json → 404
```

---

## 4. Путь в SIEM (чем отличается от body-SQLi 5.07)

```
Attacker (libredtail-http)
  → HTTPS → nginx (edge)
       → JSON access_log → Filebeat → pipeline kernel_ai_nginx
       → event.dataset: kernel_ai.nginx
       → kai_lower.path / kai_lower.query
  → proxy → Flask (часть запросов)
       → after_request → kernel_ai.http (часто тоже 404, body пустой/нерелевантен)
  → Detection Rules:
       - Web: path traversal / LFI attempt (high)
       - Web: scanner — many 404s from one source (medium)
```

**Главное отличие от кейса 5 июля:**  
здесь «оружие» в **URL path/query**, не в POST body.  
Схему «рождение лога в приложении + masked body» этот кейс **не раскрывает** — он идеален для **edge / nginx / LFI-rule**.

Пример nginx-документа (после ingest), смысловой каркас:

```json
{
  "@timestamp": "2026-07-16T23:03:30.000Z",
  "event.dataset": "kernel_ai.nginx",
  "source.ip": "165.1.78.209",
  "source.geo.country_iso_code": "US",
  "http.request.method": "GET",
  "url.path": "/index.php",
  "url.query": "lang=../../../../../../../../usr/local/lib/php/pearcmd&...",
  "http.response.status_code": 404,
  "user_agent.original": "libredtail-http"
}
```

---

## 5. Как ложится на 4 колонки Figma (edge-версия)

| Колонка | Содержание |
|---|---|
| 1. Source | nginx / ring-0.sh edge; UA `libredtail-http` |
| 2. Raw (nginx dialect) | `remote_addr`, `request_uri`, `args`, `status`, `http_user_agent` |
| 3. Mapping | pipeline `kernel_ai_nginx` + `kai_lower` |
| 4. Indexed | `kernel_ai.nginx` → rule LFI / scanner 404 |

Поток:
`bot → nginx JSON log → Filebeat → kernel_ai_nginx → ES → LFI rule → Alert`

---

## 6. Почему это интересно для статьи

- Свежее (вчера относительно 17.07).
- Виден **класс поведения**, не один CVE-path.
- Хорошо объясняет: SIEM ловит **попытку эксплуатации**, даже когда стек другой (PHP vs Flask) и всё 404.
- Пара к кейсу 5.07:  
  - 5.07 = **app/body** (SQLi в POST);  
  - 16.07 = **edge/URL** (LFI/RCE probes).

Итог для читателя: **эксплойт не успешен (404), но детект осмысленный** — это разведка/эксплуатация чужого стека на вашей поверхности.
