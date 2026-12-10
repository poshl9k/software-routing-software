# Почта мастера: включение регистрации и писем

Без SMTP все почтовые ручки отвечают `503 portal.email_unavailable`:
регистрация по email, восстановление пароля, подтверждение адреса,
уведомления абонентам и доставка ответов поддержки.

## Что нужно

На мастере (`/etc/vs-router/master.env`) шесть переменных. `VS_MASTER_PUBLIC_URL`
обязателен всегда — из него берётся база ссылок в письмах и проверяется, что
адрес публичный и по https.

```sh
VS_MASTER_PUBLIC_URL=https://my.vell-serv.xyz
VS_MASTER_SMTP_HOST=mail.example.ru      # hostname или публичный IP Postfix
VS_MASTER_SMTP_PORT=587                  # 587 для starttls, 465 для tls
VS_MASTER_SMTP_SECURITY=starttls         # только starttls или tls — plain запрещён
VS_MASTER_SMTP_FROM=no-reply@example.ru  # домен должен быть ваш и с SPF/DKIM
VS_MASTER_SMTP_USERNAME=no-reply@example.ru
VS_MASTER_SMTP_PASSWORD=…                # вводится только на сервере, не в чате
```

Логин и пароль задаются вместе или не задаются вовсе: если у Postfix открыт
только relay по IP мастера, обе строки опускаются.

## Порядок на сервере

1. Добавить строки в `master.env` (пароль — через `read -s`, чтобы он не попал
   в history):

```sh
ssh -i ~/.ssh/vs-router-fleet root@48.103.254.105
cat >> /etc/vs-router/master.env <<'EOF'
VS_MASTER_PUBLIC_URL=https://my.vell-serv.xyz
VS_MASTER_SMTP_HOST=mail.example.ru
VS_MASTER_SMTP_PORT=587
VS_MASTER_SMTP_SECURITY=starttls
VS_MASTER_SMTP_FROM=no-reply@example.ru
VS_MASTER_SMTP_USERNAME=no-reply@example.ru
EOF
read -rsp 'SMTP password: ' P; printf 'VS_MASTER_SMTP_PASSWORD=%s\n' "$P" >> /etc/vs-router/master.env; unset P
chmod 600 /etc/vs-router/master.env
systemctl restart vs-master-web vs-master-worker
```

2. Проверить, что конфигурация принимается (не 503):

```sh
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Host: my.vell-serv.xyz' \
  -H 'content-type: application/json' \
  -d '{"email":"probe@example.invalid","display_name":"probe","password":"Str0ng-passphrase-9x"}' \
  http://127.0.0.1:8440/api/portal/email/register
```

`202` — письмо поставлено в очередь, `503` — конфигурация всё ещё неполная,
`429` — сработал лимит (3/час на адрес, 10/час на IP), подождите.

3. Посмотреть очередь и результат доставки:

```sh
set -a; . /etc/vs-router/master.env; set +a
/opt/vs-master/venv/bin/python - <<'PY'
import sqlite3
db = sqlite3.connect('/var/lib/vs-router/master/vs-master.db')
print(db.execute('select id,status,attempts,last_error from master_email_outbox order by id desc limit 5').fetchall())
PY
journalctl -u vs-master-worker -n 30 --no-pager | grep -i mail
```

4. Сквозная проверка: зарегистрироваться на `https://my.vell-serv.xyz/portal/register`
   на реальный ящик, перейти по ссылке из письма — аккаунт появится, вход по
   почте и паролю (`/portal/login?method=password`). Заодно проверяется, что
   ссылка одноразовая и живёт 30 минут.

## Postfix: что должно быть настроено на его стороне

- Приём на 587 (submission) с `smtpd_tls_security_level = encrypt`, либо 465
  (smtps). Обычный 25/tcp для мастера не используется: клиент требует TLS.
- Аутентификация: либо SASL-логин (тогда `USERNAME`/`PASSWORD` в env), либо
  `mynetworks`/`smtpd_client_restrictions` с IP мастера — тогда без логина.
- Сертификат должен быть валидным: клиент использует стандартный
  `ssl.create_default_context()`, самоподписанный сертификат не примет.
- SPF/DKIM/DMARC для домена отправителя: без них письма регистрации уходят в
  спам, а Gmail/Yandex могут их молча отбрасывать.
- PTR записи VPS совпадает с forward-зоной `VS_MASTER_SMTP_HOST` — иначе часть
  принимающих серверов отсеет письма.

## Откат

Удалить блок `VS_MASTER_SMTP_*` из `master.env`, `systemctl restart
vs-master-web vs-master-worker`. Почтовые ручки снова начнут отвечать 503,
учётки и данные не затрагиваются.
