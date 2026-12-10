# Hostinger API: домен `vell-serv.xyz`

Утилита `scripts/hostinger_domains.py` управляет доменами и DNS через официальный
Hostinger REST API. Токен не хранится в репозитории, не попадает в аргументы команд
и не печатается. Все запросы идут на `https://developers.hostinger.com`.

Токен из чата считать скомпрометированным: его нужно **отозвать и создать новый**
в hPanel → API. Новый токен передавайте только через защищённый ввод, не в chat.

## Безопасная передача токена

В git-bash, в своём терминале (значение не печатается и не попадает в историю):

```sh
mkdir -p "$LOCALAPPDATA/hermes/secrets"
umask 077
read -rs HOSTINGER_API_TOKEN; echo
printf '%s' "$HOSTINGER_API_TOKEN" > "$LOCALAPPDATA/hermes/secrets/hostinger.token"
unset HOSTINGER_API_TOKEN
```

Сообщите агенту только путь к файлу. Скрипт откажется читать файл, если он
доступен группе или другим пользователям. Альтернатива — экспортировать
`HOSTINGER_API_TOKEN` в окружении, из которого запускается агент.

## Согласованный план DNS

| Имя | Тип | Значение | TTL | Роль |
| --- | --- | --- | --- | --- |
| `@` | A | `48.103.254.105` | 300 | сайт vell-serv |
| `my` | A | `48.103.254.105` | 300 | кабинет |
| `admin` | A | `48.103.254.105` | 300 | админка |
| `entry` | A | `153.52.77.182` | 300 | вход каскада (VLESS/AWG), **не** интернет-выход |
| `exit` | A | `212.193.0.141` | 300 | зарубежная выходная нода каскада |

`entry` и `exit` созданы 10.12.2026 через `set-record`, проверены запросом к
авторитативным NS зоны и к `1.1.1.1`. Имена хостов `rg2`/`rg3` живут в своих
провайдерских зонах и этой утилитой не управляются. MX, TXT, NS, SOA и любые
другие записи не изменяются. `apply-plan` сначала сохраняет текущую зону в `.json`
с режимом `0600`, затем вызывает endpoint валидации, и только потом — обновление.

## Использование

```sh
python scripts/hostinger_domains.py domains
python scripts/hostinger_domains.py records vell-serv.xyz
python scripts/hostinger_domains.py diff vell-serv.xyz
python scripts/hostinger_domains.py snapshots vell-serv.xyz
python scripts/hostinger_domains.py plan
python scripts/hostinger_domains.py apply-plan vell-serv.xyz --confirm
```

Только для чтения: `domains`, `domain-info`, `records`, `snapshots`, `snapshot`,
`plan`, `diff`. Запись: `apply-plan`, `set-record`, `delete-record`. Удаление
требует `--confirm --i-understand`.

## Проверка

```sh
python -m unittest discover -s scripts/tests -v
```

Тесты используют локальный поддельный HTTP-сервер и фиктивный токен; к Hostinger
они не обращаются.

## Ограничения

- `entry.vell-serv.xyz` указывает на московский вход, который **не является
  публичным интернет-выходом**: правило маршрутизации решает, что уходит через
  выходную ноду, а что — через провайдера. Сама DNS-запись этого не гарантирует.
- Проверка валидации записей API не заменяет публичный DNS-опрос после применения.
- Hostinger MCP (`https://mcp.hostinger.com`) в этой среде не подключён как
  нативный инструмент: менеджер connections принимает только каталог MCP-серверов,
  а Hostinger там отсутствует. Прямой REST-клиент не требует установки npm.
- Cloudflare на `developers.hostinger.com` отклоняет дефолтный User-Agent Python
  (`urllib`) кодом 1010 `browser_signature_banned` ещё до API. Клиент шлёт обычный
  browser-like User-Agent; его можно заменить через `HOSTINGER_USER_AGENT`.
