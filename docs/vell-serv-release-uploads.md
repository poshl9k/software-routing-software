# S3b: безопасная ручная загрузка и публикация релизов/изображений

Backend-срез на `vs_master` (одна мастер-БД, без второго CMS-хранилища). Код:
`backend/src/vs_master/downloads.py`, модели в `backend/src/vs_master/models.py`,
миграция `backend/alembic-master/versions/0027_master_release_uploads.py`.

## Технический allowlist

Основа выбора: ADR-0036 называет целевые платформы Vell Client — Android,
Windows, Linux (iOS вне объёма); `apps/desktop/src-tauri/tauri.conf.json` в
`vell-client` задаёт `"targets": "all"`; D13 плана прямо называет APK. Список
намеренно узкий: расширение проверяется по содержимому и по платформе.

| Платформа | Расширения | Проверка содержимого |
| --- | --- | --- |
| `android` | `.apk` | ZIP-магия, `AndroidManifest.xml` + `classes.dex`, эвристика подписи (APK Signing Block или `META-INF/*.RSA\|EC\|DSA`) |
| `windows` | `.msi`, `.exe` | OLE2-магия для MSI; `MZ` + PE-заголовок для EXE |
| `linux` | `.deb`, `.appimage`, `.tar.gz` | `!<arch>\n` + `debian-binary`; ELF + `AI\x02`; gzip + `ustar` |
| `darwin` | `.dmg` | `koly`-маркер в последнем блоке |

Изображения: `.png`, `.jpg`, `.jpeg`, `.webp`, не более 10 МиБ. SVG, HTML,
JS и прочие форматы отклоняются; декодирование идёт через Pillow по фактическому
формату файла, а не по MIME/расширению. MIME клиента игнорируется полностью.
Отправленный `Content-Type` не влияет на решение сервера.

## Хранилище и лимиты

- `VS_MASTER_UPLOAD_DIR` — обязательный **абсолютный** путь к приватному
  каталогу вне каталогов кода, статики и исполняемого окружения. Абсолютность
  проверяется по заданному значению **до** `resolve()`: иначе относительный
  путь молча привязывался бы к рабочему каталогу процесса. Запрещены каталог
  пакета `vs_master`, его родительский source root и каталог приложения,
  `VS_MASTER_STATIC_DIR` (при отсутствии переменной — обычные соседние `ui`
  каталоги исходного/установленного приложения), а также venv и root
  установки (`/opt/vs-master` на мастере). Симлинки резолвятся перед проверкой,
  поэтому обойти её ссылкой нельзя. Запрет точечный: приватный путь вида
  `/var/lib/vs-master/uploads` или `/var/lib/vs-router/master/uploads`
  разрешён. При нарушении загрузка отказывается с 503
  `upload.storage_unconfigured`, каталог не создаётся. Байты пишутся в
  `<root>/staging`, затем атомарно `os.replace` в `<root>/releases` или
  `<root>/images`.
- Установщик: 1 GiB; изображение: 10 МиБ. Лимит проверяется по
  `Content-Length` **и** при потоковом чтении (`request.stream()`, куски 1 МиБ);
  при превышении, обрыве или ошибке валидации частичный файл удаляется.
- Имена файлов на диске — только внутренние UUID + проверенное расширение.
  Путь клиентом не задаётся; `stored_path` отклоняет `..`, симлинки и всё, что
  не является обычным файлом в ожидаемом каталоге.
- Загрузка — **сырое бинарное тело**, метаданные в query-параметрах, без
  `multipart` (новые зависимости не добавлялись).

## Подтверждение и публикация

1. `POST /api/master-admin/releases?platform=…&version=…&filename=…` создаёт
   черновик. Ответ содержит серверный SHA-256, размер и `status: draft`.
2. `POST /api/master-admin/releases/{id}/confirm` с `{"kind":"testing"}`.
3. Тот же вызов с `{"kind":"signature","provenance_url":"https://…"}`.
   Это **ручное подтверждение оператором** результаты тестирования и внешнего
   доказательства подписи/provenance; сервер хеш не считает подписью.
4. `POST /api/master-admin/releases/{id}/publish` — одна транзакция:
   `previous = current`, `current = новый`. Пока нет обоих подтверждений —
   409 `release.confirmations_missing`.
5. Публично доступны только `current` и `previous` **для каждой платформы
   отдельно**. Старые версии скрыты из выдачи, но файлы не удаляются;
   чистка — ручная процедура после проверки бэкапа.

Изображения: `POST /api/master-admin/images?filename=…`, затем
`…/publish` или `…/unpublish`; публичная выдача до публикации — 404.

## Публичные маршруты

- `GET /api/downloads` — текущая и предыдущая версия по платформам.
- `GET /api/downloads/releases/{id}` — только опубликованный релиз,
  `Content-Disposition: attachment`, `application/octet-stream`,
  `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`,
  `Cache-Control: no-store`, `X-Release-SHA256`.
- `GET /api/downloads/images/{id}` — только опубликованное изображение,
  `inline` с точным `image/png|jpeg|webp`, `nosniff`, CSP, no-store.

Маршруты загружены в `host_guard.path_roles`: `/api/downloads*` — только
публичный host, `/api/master-admin/*` — только admin host. `X-Forwarded-Host`
не влияет на роль.

## Ограничения, которые не снимает этот срез

- Эвристика APK-подписи не криптографическая проверка: сервер не проверяет
  сертификат, цепочку доверия, attestation GitHub или подлинность сборки.
  Debug/unsigned APK отклоняются по структуре, но финальное решение —
  оператор; описание `provenance_url` обязательно перед публикацией.
- Ссылки `github_url` / `provenance_url` принимаются только по HTTPS, без
  учётных данных в URL: http-ссылка не защищает provenance при передаче.
- Нет проверки на реальных устройствах Windows/Linux/Android, нет live DNS/TLS,
  нет деплоя и миграций боевой БД. Публикация сайта и денежные операции — отдельные разрешения.
- Нет UI и multipart-формы: админка должна будет отправить сырое тело и
  query-метаданные; это отдельный slice.
- Нет рендерера Markdown: изображения выдаются отдельным URL, будущий редактор
  обязан сам запретить raw HTML/JSX и санитизировать ссылки (см. S3a).
- Downgrade 0027 отказывается при любых строках в трёх новых таблицах:
  удаление метаданных оставило бы приватные файлы без владельца.


## Hard kill и осиротевшие staging-файлы

`receive_limited` удаляет частичный `.part` при любом Python-исключении,
отмене клиента или ошибке валидации (`except BaseException`), а `finalize`
удаляет уже перемещённый файл при ошибке фиксации метаданных. Но SIGKILL,
OOM-killer, потеря питания или падение файловой системы не дают коду выполнить
`finally`: в `<root>/staging` может остаться `.part`-файл.

Оставшийся файл не публикуется и не выдаётся: `stored_path` ищет только в
`releases`/`images`, принимает ключи формата `<uuid>.<ext>` и отклоняет `.part`;
файлы создаются с режимом `0600` внутри каталога `0700`. Риск — только расход
дискового места и наличие мусора, а не утечка через публичный API.

Автоматической чистки таких файлов намеренно нет: приложение не может
надёжно отличить осиротевший файл от файла, который в этот момент пишет
параллельный запрос; удаление по шаблону могло бы испортить активную загрузку.
Оператор проверяет `<root>/staging` вручную (желательно при остановленном
сервисе или после подтверждения отсутствия активных загрузок),
сопоставляет с бэкапом и удаляет только явно осиротевшие файлы. Эту
проверку стоит включать в регламент вместе с `docs/master-backup.md`.

## Проверка

Из `backend/` в контейнере `vs-router-bridge-tests:local`
(см. `vs-router-backend-tests-windows`):

```sh
docker run --rm -v "D:/code/software-routing-software:/repo" -w /repo/backend \
  -e PYTHONPATH=/repo/backend/src vs-router-bridge-tests:local \
  sh -c '/work/backend/.venv/bin/python -m pytest -q -p no:cacheprovider \
    tests/test_master_release_uploads.py tests/test_master_release_uploads_migration.py \
    tests/test_master_host_guard.py'
```
