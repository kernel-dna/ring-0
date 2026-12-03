# Figma: SQLi event → LogRecord → stdout (ring-0.sh)

Редактируемый вектор (текст = text-ноды после Ungroup):

| Файл | Назначение |
|---|---|
| [`ring0-sqli-event-to-log-figma.svg`](./ring0-sqli-event-to-log-figma.svg) | **импорт в Figma** |
| [`ring0-sqli-event-to-logrecord-stdout.png`](./ring0-sqli-event-to-logrecord-stdout.png) | растр для статьи / подложка |

Как импортировать: см. [`FIGMA_IMPORT_RU.md`](./FIGMA_IMPORT_RU.md)  
(скачать SVG локально → drag на canvas → Ungroup → Inter).

Нативного `.fig` в git нет: Figma хранит файл в облаке; SVG — стандартный способ дать редактируемую схему из репо.

---

## Правки под прод (уже в SVG)

1. Плоские ключи: `"event.dataset"`, `"url.path"` — не вложенный `{ event: { dataset } }` в stdout.
2. `event.type: "access"`; **нет** `event.action`.
3. `message: "http_request"` — на LogRecord / в JSON, не поле `event.action`.
4. В `g`: `request_id`, `req_body_*`; **IP только в after_request**.
5. Body methods: `POST/PUT/PATCH/DELETE`.
6. Функция: `_capture_body()` (не «магический» safe_body_capture как имя в коде).

---

## Copy-paste заголовки колонок

1. Входящий HTTP-запрос  
2. Представление во Flask  
3. Структурированное событие (`event_data` dict)  
4. LogRecord (stdlib logging)  
5. JSON-строка → stdout  

Нижний поток:

```text
Attacker HTTPS → nginx (без body) → Flask hooks → event_data → LogRecord
→ JsonLogFormatter → stdout → journald → Filebeat ndjson → kai_lower
→ Elasticsearch → Detection Rule → Alert / Slack
```
