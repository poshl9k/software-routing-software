# Редакция контента мастера без UI

Пока в админке (`admin.vell-serv.xyz`) нет вкладки «Редакция»: экранов для
новостей, страниц и загрузок нет, но API готов полностью. Здесь — рабочие
рецепты, чтобы наполнять сайт `vell-serv.xyz` вручную.

## Вход

Пароль администратора — тот же, что у админки. Логин без имени:

```bash
BASE=https://admin.vell-serv.xyz
curl -sS -c /tmp/master.jar -H 'content-type: application/json' \
  -d '{"password":"<пароль>"}' "$BASE/api/admin/login" -o /dev/null -w '%{http_code}\n'
```

`200` — сессия в `/tmp/master.jar`. Cookie `Secure`/`HttpOnly`, поэтому только
по https и только через `-b`/`-c`.

## Материалы (news / wiki)

`kind` — только `news` или `wiki`; `slug` — латиница в нижнем регистре через
дефис (`^[a-z0-9]+(?:-[a-z0-9]+)*$`, 3–96 символов). `body` — markdown,
проверяется на безопасные ссылки; HTML не рендерится, показывается как текст.

Создать материал (версия 1, ещё черновик):

```bash
curl -sS -b /tmp/master.jar -H 'content-type: application/json' \
  -d '{"kind":"news","slug":"start-2026","title":"Старт сервиса","body":"Первый абзац.\n\nВторой."}' \
  "$BASE/api/master-admin/content/documents"
```

Новая версия существующего материала:

```bash
curl -sS -b /tmp/master.jar -H 'content-type: application/json' \
  -d '{"title":"Старт сервиса","body":"Обновлённый текст."}' \
  "$BASE/api/master-admin/content/news/start-2026/revisions"
```

Опубликовать версию и снять с публикации:

```bash
curl -sS -b /tmp/master.jar -H 'content-type: application/json' \
  -d '{"revision":2}' "$BASE/api/master-admin/content/news/start-2026/publish"
curl -sS -b /tmp/master.jar -X POST \
  "$BASE/api/master-admin/content/news/start-2026/unpublish" -o /dev/null -w '%{http_code}\n'
```

Обзор: `GET /api/master-admin/content/news` — список со счётчиком версий и
номером опубликованной. Черновики публичный API не отдаёт никогда.

## Загрузки

Платформа и допустимые расширения: `android` (apk), `linux` (deb, appimage,
tar.gz), `windows` (msi, exe), `darwin` (dmg).

1. Загрузить файл (тело запроса — сам файл, параметры в query):

```bash
curl -sS -b /tmp/master.jar -X POST \
  --data-binary @vell-client.apk \
  "$BASE/api/master-admin/releases?platform=android&version=1.0.0&filename=vell-client.apk"
```

2. Подтвердить проверки — обе обязательны до публикации:

```bash
curl -sS -b /tmp/master.jar -H 'content-type: application/json' \
  -d '{"kind":"testing"}' "$BASE/api/master-admin/releases/1/confirm"
curl -sS -b /tmp/master.jar -H 'content-type: application/json' \
  -d '{"kind":"signature","provenance_url":"https://example.org/build-log"}' \
  "$BASE/api/master-admin/releases/1/confirm"
```

3. Опубликовать (прошлая версия платформы автоматически становится previous):

```bash
curl -sS -b /tmp/master.jar -X POST "$BASE/api/master-admin/releases/1/publish"
```

Обзор: `GET /api/master-admin/releases`.

## Картинки

```bash
curl -sS -b /tmp/master.jar -X POST --data-binary @cover.png \
  "$BASE/api/master-admin/images?filename=cover.png"
```
Далее `POST /api/master-admin/images/{id}/publish` (или `/unpublish`).

## Проверка результата

Публичный API отдаёт только опубликованное; страницы сайта берут данные оттуда:

```bash
curl -sS https://vell-serv.xyz/api/content/news
curl -sS https://vell-serv.xyz/api/downloads   # {} пока платформы не заведены
```

Админские пути с публичного хоста всегда `404` (`/api/master-admin/*`) — это
гейт ролей, работайте с `admin.vell-serv.xyz`.
