# Онлайн-обновление: канал выпусков (ADR-0010)

Чек-лист внедрения канала обновлений «по проводу». Формат выпуска задан
ADR-0010: манифест `release.json` + tar-артефакт зафиксированного коммита,
сверка `source_sha256` и `REVISION == commit`. Ветки и `latest` запрещены
(ADR-0005). Хост выпусков — ассеты GitHub Release (бесплатно; лимит 2 ГиБ на
файл, общего лимита и лимита трафика нет).

## Оставшийся объём

- [x] **Хост выпусков:** GitHub Release assets на тег `vs-router-<commit>`.
      Обоснование: бесплатный, версионируемый, неизменяемый URL ассета;
      `release.json` кладём рядом с архивом.
- [x] **`backend/packaging/make-release.sh`** — собрать `vs-router-<commit>.tar.gz`
      (дерево коммита + `REVISION` внутри) и `release.json`
      (`commit/semver/source_url/source_sha256/min_os`); опционально
      `--upload` через `gh release create`. По умолчанию в архив включаются
      ПРЕБИЛД-артефакты: собранный `frontend/dist` и backend-wheel
      (`backend/dist/*.whl`) — онлайн-установка не собирает ничего на хосте,
      а `source_sha256` покрывает финальный архив вместе с бинарниками.
      `--skip-build` публикует источник-без-сборки (наследие).
- [x] **`update.sh` без `git fetch`:** `--release <40hex>` / `--manifest <url>`
      → скачать манифест → проверить `sha256` и `REVISION` → распаковать в
      `/opt/vs-router.new` (прежнее дерево сохраняется в `/opt/vs-router.prev`)
      → пересборка/wheel/`alembic`/деплой UI+units/рестарт.
      Обоснование: на self-contained ISO (ADR-0008) в `/opt/vs-router` нет
      `.git`, поэтому git-путь неработоспособен.
- [x] **Строгие проверки:** https-only загрузка, sha256 артефакта
      (fail-closed), `REVISION` из архива == коммит манифеста, проверка
      раскладки дерева до подмены; падение миграции/рестарта — фатально.
- [x] **Панель + RPC:** `GET /api/update` (read-only, admin, no-store) сравнивает
      установленный выпуск (`/api/release`) с манифестом; `POST /api/update`
      (admin) запускает обновление через whitelisted RPC агента
      (`update_status` / `apply_update`). Применение не блокирует RPC-цикл:
      агент стартует detached-юнит `vs-router-update` с
      `backend/packaging/update-run.sh`, который пишет итог в
      `/run/vs-router/update-state.json`; статус показывает «выполняется» и
      последний результат. Запрошенный коммит сверяется с манифестом (нельзя
      поставить произвольный код). URL манифеста — host-owned
      `/etc/vs-router/update.json` (`{"manifest_url": "https://..."}`) или
      `VS_ROUTER_UPDATE_MANIFEST_URL`.
- [x] **Публикуемая точка входа `get.sh`:** ассет того же выпуска, внутрь вшиты
      commit/`source_url`/`source_sha256`, поэтому однострочная установка не
      ссылается ни на ветку, ни на `latest` (ADR-0005). Проверено вживую:
      установка панели на чистый Debian 13 из сети, обе формы вызова (curl и
      python3 на хосте без curl).
- [ ] **Подпись артефакта** (minisign/cosign) — будущее усиление поверх sha256.
- [ ] **Автооткат выпуска проверен вживую.** Механизм в коде есть и подробнее
      прежней формулировки: `update.sh` сохраняет прежнее дерево
      (`/opt/vs-router.prev`), после рестарта проверяет панель и SSH,
      и при провале возвращает дерево и ревизию БД (`verify_update` →
      `rollback_update`, строки 116–166, 346–348); панельный путь наследует это
      через `update-run.sh`. Не проверено вживую ни само обновление, ни откат.

## Настройка хоста

Канал записывается автоматически: и `install-release.sh`, и `update.sh` после
проверки выпуска сохраняют URL манифеста в host-owned
`/etc/vs-router/update.json` (`{"manifest_url": "https://..."}`). Закреплённый
GitHub-URL выпуска перезаписывается на стабильный
`releases/latest/download/release.json`, чтобы канал не замер на установленном
выпуске. Запись не блокирует установку: при неудаче скрипт пишет warning, и
настройку можно сделать вручную:

```bash
echo '{"manifest_url": "https://github.com/<owner>/<repo>/releases/latest/download/release.json"}' \
    > /etc/vs-router/update.json
```

Без этого файла (и без `VS_ROUTER_UPDATE_MANIFEST_URL`) панель показывает
«URL манифеста не задан», а `POST /api/update` отвечает `update.not_configured`.
Панельная «применить» требует, чтобы `commit` манифеста совпал с запрошенным,
и стартует detached-юнит `vs-router-update` (`backend/packaging/update-run.sh`);
прогресс и результат видны в `/run/vs-router/update-state.json`.

### Резервные IP-источники (опционально)

Все три загрузки обновления (манифест, архив, опциональный тулчейн) идут через
общий `backend/packaging/release-fetch.py`: HTTPS (включая редиректы),
проверка сертификата, только ошибки сети (curl 6/7/28/52/55/56) передают
эстафету следующему источнику; HTTP/TLS/некорректный ответ не повторяются.
Хост может включить до двух литеральных IPv4-адресов источника в том же
host-owned файле — это **дополнительное** поле, контракт манифеста и API не
меняется:

```json
{
  "manifest_url": "https://github.com/<owner>/<repo>/releases/latest/download/release.json",
  "fallback_ipv4": ["192.0.2.10", "198.51.100.20"]
}
```

Сначала всегда пробуется прямой путь без привязки; при сетевой ошибке
загрузчик повторяет запрос с `--interface <IPv4>` для каждого адреса по очереди.
Имена интерфейсов, туннели, прокси из окружения и `~/.curlrc` не используются,
системные маршруты не меняются. Манифест ограничен 8 секундами на одну
логическую загрузку (прямая попытка ~2 с, остальное время остаётся резерву),
архив — отдельным, более щедрым лимитом. Файл публикуется только после полной
загрузки атомарной заменой; частичных файлов и утечки подписанных URL в логи нет.

## Как выпустить

```bash
# локально: собрать артефакт и манифест в ./release. По умолчанию в архив
# входят пребилд frontend/dist и backend-wheel — на хосте ничего не собирается.
# Нужен node+npm и uv (или python3+pip+setuptools+wheel) на рабочей станции.
VS_ROUTER_RELEASE_BASE_URL="https://github.com/<owner>/<repo>/releases/download/vs-router-<commit>" \
    backend/packaging/make-release.sh <40-hex-commit>

# загрузить в GitHub Release (ассеты получают неизменяемые URL)
backend/packaging/make-release.sh <40-hex-commit> --upload

# источник-без-сборки (наследие): архив без пребилд-артефактов — хост соберёт сам
backend/packaging/make-release.sh <40-hex-commit> --skip-build
```

Потребители выпуска (`update.sh`, `install-release.sh`) видят пребилд-набор
(`backend/dist/*.whl` + `frontend/dist/index.html`) и пропускают сборку на хосте
без флагов; при неполном наборе или источнике-без-сборки хост собирает как
раньше.

## Как обновиться на сервере

```bash
# по манифесту конкретного выпуска (пиннинг по коммиту)
sudo backend/packaging/update.sh \
  --manifest https://github.com/<owner>/<repo>/releases/download/vs-router-<commit>/release.json

# либо: пиннинг по коммиту + базовый URL манифеста через env
sudo VS_ROUTER_UPDATE_MANIFEST_URL=https://github.com/<owner>/<repo>/releases/latest/download/release.json \
  backend/packaging/update.sh --release <40-hex-commit>
```

`--release` сверяет `commit` манифеста с запрошенным — «latest/download» в URL
выбирает последний *выпуск*, а не ветку, и коммит всё равно проверяется.
