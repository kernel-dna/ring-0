# Как перенести схему в Figma (редактируемая)

Готовые **векторные** файлы (текст = настоящие text-ноды, не картинка):

| Файл | Содержание |
|---|---|
| [`ecs-mapping-login-figma.svg`](./ecs-mapping-login-figma.svg) | auth / user_login → ECS (как на твоём скрине) |
| [`ring0-ecs-mapping-http-figma.svg`](./ring0-ecs-mapping-http-figma.svg) | ring-0.sh HTTP access → ECS |
| [`ring0-sqli-event-to-log-figma.svg`](./ring0-sqli-event-to-log-figma.svg) | SQLi: HTTP → Flask → event_data → LogRecord → stdout |
| [`FIGMA_FILL_RING0_SQLI_EVENT_TO_LOG_RU.md`](./FIGMA_FILL_RING0_SQLI_EVENT_TO_LOG_RU.md) | copy-paste / правки под прод для SQLi-схемы |
| PNG в этой папке | растровые референсы (подложить на фон) |

PNG **не** станет по-настоящему редактируемым текстом (только «обвести»).
SVG — да.

---

## Почему «File → Place image…» ничего не делает

Это частая ловушка Figma, не баг файла.

### 1. Place — это два шага (самое частое)

1. `File → Place image…` / `Shift+Ctrl+K` (Win) / `Shift+Cmd+K` (Mac) → выбираешь файл → **Open**.
2. Курсор меняется (бейдж с «1») — схема **ещё не на холсте**.
3. Нужно **кликнуть один раз по пустому месту на canvas** — только тогда объект появится.

Если закрыть диалог или нажать Esc до клика — «ничего не произошло».

### 2. Файл должен быть на той машине, где крутится Figma

SVG лежит в репо на сервере (`/opt/ring0/kernel-ai/docs/assets/…`).
Figma Desktop/браузер видит только **локальный** диск ноутбука.

Сначала скачай SVG к себе (Cursor: ПКМ по файлу → Download), положи в `Downloads`.

### 3. Place image иногда капризничает с SVG

Надёжнее:

1. Открой папку `Downloads` в Finder / Explorer.
2. **Перетащи** `ecs-mapping-login-figma.svg` прямо на canvas Figma.
3. Если Desktop в fullscreen/maximized и drag не работает — сверни окно Figma (не maximize) и повтори. Известный баг Desktop на Windows.

### 4. Фильтр в диалоге файлов

В окне выбора поставь **All files** / «Все файлы», не только Images — иначе `.svg` может не отображаться.

---

## Способ A — Drag & drop SVG (рекомендую)

1. Скачай `ecs-mapping-login-figma.svg` на ноутбук.
2. Открой **Figma Design** file (не FigJam).
3. Перетащи SVG на холст.
4. Выдели → ПКМ → **Ungroup** (иногда 1–2 раза).
5. Кликай по подписям — это Text; шрифт → Inter.

---

## Способ B — Place image правильно

1. `Shift+Ctrl+K` / `Shift+Cmd+K`.
2. Выбери SVG → Open.
3. **Кликни по canvas** (курсор с бейджем «1»).
4. Ungroup → правь текст.

---

## Способ C — PNG как подложка

Положи `ecs-event-mapping-login-ref.png`, Opacity 30%, Lock, обведи поверх. Всегда работает.

---

## Быстрая проверка «файл живой»

Открой SVG двойным кликом в браузере. Должна отрисоваться схема 4 колонок.
Если в браузере видно, а Figma молчит — проблема в Place/пути, не в SVG.
