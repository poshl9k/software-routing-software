# Веб-контур мастера на 10.12.2026

Что реально опубликовано с `48.103.254.105` (мастер). Домен `vell-serv.xyz` делегирован на этот хост, DNS-записи `@`, `my`, `admin`, `entry`, `exit` ведутся `scripts/hostinger_domains.py`.

| Адрес | Состояние | Чем отдаётся |
|---|---|---|
| `https://vell-serv.xyz/` | 200, публичный сайт: главная, `#/news`, `#/wiki`, `#/downloads` (LE-сертификат) | Caddy `file_server` из `/var/www/vell-serv` + `reverse_proxy` для `/api/*` и `/health` |
| `https://my.vell-serv.xyz/`, `/portal/` | 200, тот же SPA «Мастер-портал» | Caddy `reverse_proxy 127.0.0.1:8440` |
| `https://admin.vell-serv.xyz/` | 200, тот же SPA | Caddy `reverse_proxy 127.0.0.1:8440` |
| `https://my.poshl9k.ru/`, `/portal/` | 200, тот же SPA (исторический адрес) | Caddy `reverse_proxy 127.0.0.1:8440` |
| `www.vell-serv.xyz` | нет DNS-записи и нет vhost | — |

Источник истины конфига — `deploy/master-site/` (`Caddyfile`, `index.html`, `site.js`, `install.sh`): установка идёт `bash install.sh` на мастере, скрипт делает бэкап, `caddy validate`, `systemctl reload`. Проверено дважды — повторный запуск даёт тот же конфиг (md5 совпадает с репозиторием).

## Роли хостов включены (S0, 10.12.2026)

`VS_MASTER_HOST_ROLES` в `/etc/vs-router/master.env`:

| Host | Роль |
|---|---|
| `vell-serv.xyz` | `public` — только `/api/content`, `/api/downloads`, `/api/support`, `/api/rulesets`, `/api/client`, `/health`; отдаётся в основном `file_server` из `/var/www/vell-serv`, API проксируется на приложение |
| `my.vell-serv.xyz` | `portal` — кабинет под `/portal/*` + его `/assets/*` + `/api/portal/*`; корень `/` редиректит на `/portal/` |
| `admin.vell-serv.xyz` | `admin` — админский shell, глубокие ссылки, `/api/admin/*`, `/api/master-admin/*` |
| `my.poshl9k.ru` | `admin` — исторический вход, полный доступ (чтобы не закрыть админку) |
| `48.103.254.105` | `admin` — служебный доступ по IP, чтобы проверка установщика не упиралась в `host.unknown` |

Проверено живьём после включения: `admin./` → 200, `/api/master-admin/nodes` → 401 (нужна авторизация), `/api/future/thing` → **404 `host.route_not_allowed`** (раньше неизвестный путь отдавал HTML-фолбэк SPA); `my./` → 302 `/portal/`, `/api/master-admin/nodes` на `my.` → 404; `vell-serv.xyz/api/content/wiki` → 200, `vell-serv.xyz/api/master-admin/nodes` → 404; неизвестный Host → `host.unknown`. Админка на `my.poshl9k.ru` открывается с прежней сессией, кабинет на `my.vell-serv.xyz/portal/` грузит 4 ассета и 200.

Что пришлось поменять в коде: `vs_master.host_guard.path_roles` теперь разрешает `/portal*` и `/assets/*` ролям `portal`+`admin` (раньше любой не-API путь был только админским, и кабинет на `my.` получал 403). Покрыто тестами `backend/tests/test_master_host_guard.py` (19 passed вместе с `test_master_content.py`).

## Деплой мастера 10.12.2026

Мастер работал на пакете от 22.11 (без `host_guard`, без content/downloads/support). Выкатили код из `main`:

- Бэкап: `/root/backup-20261210-072030/` (БД через `sqlite3.backup`, `code.tgz`, `ui.tgz`, `master.env`), `integrity_check ok`, версия до миграции `0019_master`.
- Миграции: `0019_master` → `0028_master_demo_rules` с `VS_MASTER_LEGACY_DEMO_TARIFF_IDS=4` (тариф `Demo`: 1 устройство, 7 дней). Его 4 подписки стали `kind='legacy_demo'`, `status='expired'`; три платных тарифа и 16 устройств не тронуты.
- Код: `vs_master`/`vs_portal`/`vs_router` из `backend/src` заменены в `/opt/vs-master/venv/.../site-packages`; сервисы перезапущены, все три `active`.
- Фронт остался прежней сборкой (`/var/lib/vs-router/master/ui`): старый SPA уже ходит в `/api/master-admin/*`, поэтому совместим с новым бэкендом.

Порядок и ловушки записаны в навык `vs-master-deploy`. Откат: вернуть `code.tgz`/`ui.tgz`/БД из `/root/backup-20261210-072030/` и перезапустить сервисы.

## Публичный сайт (S3, 10.12.2026)

`https://vell-serv.xyz/` теперь не заглушка, а статический сайт без сборки и внешних зависимостей (`deploy/master-site/index.html` + `site.js`), который читает только публичные API мастера:

- `#/news` → `/api/content/news`, `#/wiki` → `/api/content/wiki`, материал — `/api/content/{kind}/{slug}`;
- `#/downloads` → `/api/downloads` (текущая и предыдущая версии по платформам, ссылка на файл — `/api/downloads/releases/<id>`);
- главная — короткий порядок подключения и кнопки «Кабинет» (`my.vell-serv.xyz/portal/`) и бот.

Markdown рендерится собственным рендерером после полного экранирования HTML; ссылки допускаются только со схемами `http/https/mailto`, `javascript:` отбрасывается (проверено в браузере: `<script>` выходит текстом, ссылка гасится). Пустые состояния честные: «Пока ничего не опубликовано», «Готовых публичных сборок пока нет» — тексты не выдумываются (O6 плана).

Проверено живьём: главная рендерит 3 карточки и навигацию, `#/news`, `#/wiki`, `#/downloads` отдают пустые состояния, `#/wiki/missing` — «Материал не найден»; вёрстка центрирована на десктопе (контент 880 px), на 390 px без горизонтального скролла.

## Ограничения, которые остались

Публичных обещаний нет: ни цен, ни скоростей, ни сроков демо, ни «поддержки 24/7». `robots: noindex`, CSP `default-src 'self'`, HSTS без `preload`.

`master_settings.master_public_url` переключён на `https://my.vell-serv.xyz` — из него бот строит ссылки на кабинет (`telegram_bot.py:487` читает настройку на каждое сообщение). Старые ссылки на `my.poshl9k.ru` продолжают работать, потому что хост обслуживается так же.

## Бот

`vs-master-bot` (`python -m vs_master.telegram_bot`), токен — `master_settings.master_bot_token` в `enc:`-виде, ключ расшифровки — `VS_ROUTER_SECRET_KEY` из `/etc/vs-router/master.env`. Webhook не используется (long-poll), ссылки в сообщениях строятся из `master_settings.master_public_url` (`https://my.vell-serv.xyz`). Проверка живости: `getMe` → `@master_vsr_bot`, `getWebhookInfo.pending_update_count = 0`.

## Что осталось до «настоящего» сайта

1. **Срез S3 — редакция в админке.** Публичная часть сайта уже читает API (см. выше), но UI редактора и загрузок в `admin.vell-serv.xyz` нет: `frontend-master/src` содержит только `pages.tsx`, `SubscriberPortal.tsx`, `TelegramPage.tsx`. Бэкенд для этого готов (`/api/master-admin/content`, `/api/master-admin/downloads`, `/api/support`).
2. Контент: рубрики, первые новости и инструкции — по плану O6 их отсутствие не повод печатать выдуманный текст; сайт покажет их сразу после публикации.
3. `www` — записи нет; решить, нужна ли.
4. `my.poshl9k.ru` — служебный вход; свести к редиректу можно после того, как админка закрепится на `admin.vell-serv.xyz`.
5. Статья на сайте проверена только по 404-ветке: опубликованных документов нет, поэтому реальный материал с картинками/списками на живой БД ещё не открывался.

## S0 в бою (10.12.2026)

Три домена обслуживает один бандл мастера: `vell-serv.xyz` — публичный сайт,
`my.vell-serv.xyz` — кабинет (`/portal`), `admin.vell-serv.xyz` — админка.
Клиент выбирает дерево по hostname (`src/host.ts`), серверный гейт ролей
(`host_guard`) открывает сайту только его пути и `/assets`, а админские deep
links и `/api/master-admin/*` на публичном хосте дают 404.

Публичный сайт отдаётся тем же приложением: `vell-serv.xyz` в Caddy целиком
`reverse_proxy 127.0.0.1:8440`, статическая заглушка `/var/www/vell-serv` больше
не используется. Проверено снаружи: `/`, `/news`, `/downloads`, `/support`,
`/api/content/news`, `/api/downloads` — 200; `/nodes`,
`/api/master-admin/nodes` — 404; `/portal` — 200 (кабинет), админка — 200.

Релизы: `vs-master-0.4.0` (узлы, rule-sets, host_guard), `0.4.1` (сайт из бандла
мастера, открытые пути сайта и ассеты в гейте, Caddy проксирует приложение),
`0.4.2` (`/health` отвечает на любой Host — иначе установщик падал на
readiness-check под включённым гейтом). Канал роутера при этом остаётся на
`vs-router-fd48233`: `releases/latest/download/release.json` указывает на него.
Контент (новости, инструкции, релизы) редакция ещё не заполняла — сайт
показывает пустые состояния.

## Редакция и новый сайт (10.12.2026, мастер 0.4.3–0.4.5)

В админке появилась вкладка **«Редакция»** (`frontend-master/src/Editorial.tsx`):
новости и инструкции со списком версий, редактор Markdown с живым
предпросмотром, публикация и снятие; раздел «Загрузки» с загрузкой файла,
пометкой проверки, подтверждением подписи и публикацией сборки. Работает
через уже существующий admin-API (`/api/master-admin/content/*`,
`/api/master-admin/releases*`), бэкенд не менялся.

Публичный сайт переработан: липкая шапка с кнопкой кабинета, герой-панель с
градиентом, карточки разделов (4 колонки на широких экранах), карточки
материалов с датой и анонсом, страница материала с типографикой, карточки
платформ в загрузках, оформленные пустые состояния. Тело материала рендерит
`src/markdown.tsx`: React экранирует текст, ссылки только `http(s)`/`mailto`,
HTML не исполняется — проверено тестом с `<img onerror>`.

Заголовок вкладки ставит клиент: сайт — «vell-serv — сервис доступа», админка —
свой. Тесты `frontend-master`: 68 passed, `tsc` чистый, `build` зелёный.
Живой мастер на 0.4.5 (`ui/index-BVHjeSAq.js`), контента пока нет.

## Регистрация без Telegram (мастер 0.4.6)

Кабинет получил `/portal/register` (имя, почта, пароль 12+) и
`/portal/register/confirm` (одноразовая ссылка из письма). Вход — по почте и
паролю на `/portal/login?method=password`; Telegram не обязателен. Квитанция
нейтральная («если адрес свободен»), лимит 3/час на адрес и 10/час на IP,
подтверждённый адрес даёт демо-грант.

Живой мастер: страница отдаётся, но регистрация пока отвечает
`503 portal.email_unavailable` — SMTP не настроен. Порядок включения и
проверки: `docs/master-smtp-setup.md`.

## Какой бот и какая команда (мастер 0.4.9)

Экран входа и страница регистрации берут имя бота из публичной меты
`GET /api/public/meta` (доступна на всех трёх хостах, отдаёт
`{"bot_username","bot_url"}`) и показывают «Откройте бота @master_vsr_bot» с
кнопкой на `https://t.me/<username>`.

Имя разрешается из токена через Telegram `getMe` и кешируется в
`master_settings.master_bot_username` — публичный запрос никогда не зовёт сеть
и не видит токен. Обновить после смены бота:

```sh
set -a; . /etc/vs-router/master.env; set +a
export VS_MASTER_DATABASE_URL=sqlite:////var/lib/vs-router/master/vs-master.db
/opt/vs-master/venv/bin/python -m vs_master.bot_identity
```

**Команда для кода — `/login-code`**: `/login` присылает постоянную ссылку на
кабинет, а код для ввода на сайте выдаёт именно `/login-code` (живёт 2 минуты,
одноразовый).
