# Установка Argentum

Argentum — один статический бинарник (`argentum`) без зависимостей. Ставится тремя способами:
скриптом с systemd, вручную из релиза или в Docker.

- [1. Требования](#1-требования)
- [2. Быстрая установка (скрипт + systemd)](#2-быстрая-установка-скрипт--systemd)
- [3. Вручную из релиза](#3-вручную-из-релиза)
- [4. Docker](#4-docker)
- [5. Первый сайт](#5-первый-сайт)
- [6. Сертификаты](#6-сертификаты)
- [7. VPN-нода (Xray / Remnawave)](#7-vpn-нода-xray--remnawave)
- [8. Переход с nginx, Caddy или HAProxy](#8-переход-с-nginx-caddy-или-haproxy)
- [9. Управление](#9-управление)
- [10. Обновление и удаление](#10-обновление-и-удаление)
- [11. Сборка из исходников](#11-сборка-из-исходников)
- [12. Если что-то не так](#12-если-что-то-не-так)

## 1. Требования

- Linux x86_64 или aarch64 (бинарник статический, musl: подходит любой дистрибутив).
- Свободные порты 443/tcp и 80/tcp (80 — редирект на https и выпуск сертификатов
  Let's Encrypt по HTTP-01). UDP 443 занимается, только если включён HTTP/3.
- Для сертификатов Let's Encrypt — A/AAAA-запись домена на этот сервер (HTTP-01) или
  домен в Cloudflare (DNS-01, wildcard).

## 2. Быстрая установка (скрипт + systemd)

```bash
curl -fsSL https://raw.githubusercontent.com/wasteprince/argentum/main/install.sh | sudo sh
```

Скрипт:

1. скачивает последний релиз под архитектуру сервера и сверяет SHA-256;
2. кладёт бинарник в `/usr/local/bin/argentum`;
3. создаёт `/etc/argentum/settings.conf` (все настройки с пояснениями), пример
   `/etc/argentum/argentum.conf` и `/etc/argentum/.env.example` — существующие файлы не трогает;
4. ставит юнит `argentum.service`.

Дальше поправьте `/etc/argentum/argentum.conf` ([раздел 5](#5-первый-сайт)) и запустите:

```bash
argentum validate && systemctl enable --now argentum
```

Конкретная версия: `ARGENTUM_VERSION=v0.2.0` перед `sh`
(`curl … | sudo ARGENTUM_VERSION=v0.2.0 sh`).

## 3. Вручную из релиза

Скачайте `argentum-linux-x86_64.tar.gz` (или `-aarch64`) и `SHA256SUMS` со страницы
[Releases](https://github.com/wasteprince/argentum/releases):

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf argentum-linux-x86_64.tar.gz
sudo install -m 755 argentum /usr/local/bin/argentum
sudo mkdir -p /etc/argentum /data/acme
sudo install -m 644 settings.conf /etc/argentum/settings.conf
sudo install -m 644 argentum.service /etc/systemd/system/argentum.service
sudo systemctl daemon-reload
```

Напишите `/etc/argentum/argentum.conf`, затем `argentum validate && systemctl enable --now argentum`.

## 4. Docker

Образ: `ghcr.io/wasteprince/argentum` (amd64 и arm64): бинарник и `settings.conf` по умолчанию,
без оболочки и пакетов. Теги: `0.2.2` — эта версия, `0.2` — последняя 0.2.x, `latest` — последняя.
Каждый образ подписан сборкой релиза (cosign, без ключа) и несёт SBOM и происхождение сборки:

```bash
cosign verify ghcr.io/wasteprince/argentum:0.2.2 \
  --certificate-identity-regexp '^https://github.com/wasteprince/argentum/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/wasteprince/argentum:0.2.2 --repo wasteprince/argentum
```

Пример — [deploy/docker-compose.yml](deploy/docker-compose.yml):

```bash
mkdir -p /opt/argentum/argentum && cd /opt/argentum
curl -fsSLO https://raw.githubusercontent.com/wasteprince/argentum/main/deploy/docker-compose.yml
nano argentum/argentum.conf          # сайты, см. раздел 5
docker compose run --rm argentum argentum validate
docker compose up -d
```

- `./argentum` монтируется в `/etc/argentum` (argentum.conf, settings.conf, .env);
- `./data` — в `/data`, там выпущенные сертификаты (`/data/acme`);
- сеть хоста (`network_mode: host`): реальные адреса клиентов, без NAT.

Перечитать конфиг: `docker kill -s HUP argentum` (или `docker exec argentum argentum reload`).

## 5. Первый сайт

`/etc/argentum/argentum.conf`:

```
look nginx                          # снаружи выглядит как nginx (или caddy, haproxy, argentum)

site example.com www.example.com {
    tls letsencrypt                 # сертификат выпустит и будет продлевать сам
    root /var/www/html
    index index.html
    files
}

site app.example.com {
    tls letsencrypt
    proxy 127.0.0.1:3000            # приложение за прокси
}
```

Проверка и запуск:

```bash
argentum validate          # ошибка — с файлом и строкой; ничего не запускает
systemctl restart argentum
argentum certs             # какие сертификаты выпущены и сколько дней им осталось
```

Порт 80 сам отвечает редиректом на https. Весь синтаксис — [ДОКУМЕНТАЦИЯ.md](ДОКУМЕНТАЦИЯ.md).

## 6. Сертификаты

| Строка `tls` | Что делает |
|---|---|
| `tls /path/fullchain.pem /path/privkey.pem` | Свои файлы. Argentum перечитывает их сам, когда они меняются (certbot, acme.sh и т. п.). |
| `tls letsencrypt` | Let's Encrypt по HTTP-01 для имён сайта. Нужен порт 80 из интернета. |
| `tls cloudflare [ДОМЕН]` | Let's Encrypt по DNS-01 через API Cloudflare: `ДОМЕН` и `*.ДОМЕН` (wildcard). |

Строка `tls` на верхнем уровне действует на все сайты.

**Cloudflare (wildcard).** Создайте токен: dash.cloudflare.com → My Profile → API Tokens →
Create Token → шаблон «Edit zone DNS» (Zone → DNS → Edit, Zone → Zone → Read), зоны — ваши
домены. Положите его в `/etc/argentum/.env`:

```bash
sudo install -m 600 /dev/null /etc/argentum/.env
echo 'CLOUDFLARE_API_TOKEN=ваш_токен' | sudo tee /etc/argentum/.env >/dev/null
```

```
tls cloudflare example.com

site example.com *.example.com {
    proxy 127.0.0.1:8080
}
```

**Продление.** Проверка — каждые 10 минут и сразу после `argentum reload`; продлевается за
`acme_renew_days` дней до конца (по умолчанию 30, но не больше трети срока). Новый сертификат
подхватывается без перезапуска. Пока первый не выпущен, сайт отдаёт временный самоподписанный.

Настройки в `settings.conf`: `acme_email` (почта для писем Let's Encrypt), `acme_ca`
(`letsencrypt`, `staging` — для проверки без лимитов, или URL своего ACME-центра),
`acme_dir` (по умолчанию `/data/acme`), `acme_renew_days`, `env_file`.

Совет: сначала проверьте на `acme_ca staging`, затем верните `letsencrypt` и удалите
`/data/acme/certs/…` — у боевого Let's Encrypt есть лимиты на число выпусков.

## 7. VPN-нода (Xray / Remnawave)

В `settings.conf` — `mode node` (по умолчанию): долгие туннели, много потоков, Xray на этой
машине. Сайт-приманка и пути Xray:

```
look caddy
tls cloudflare example.com
compress zstd gzip

site vpn.example.com {
    route /api/video/ { grpc h2c://127.0.0.1:7443 }                         # gRPC
    route = /api/v1/sync /api/v1/sync/* { proxy h2c://127.0.0.1:10443 }     # XHTTP
    route = /assets/v3/connect { proxy 127.0.0.1:1443 }                     # WebSocket
    proxy 127.0.0.1:8088                                                    # сайт-приманка
}
```

UDP 443 Argentum не занимает (без `http3 on` / `listen 443 quic`), так что Hysteria может
работать на том же порту. Подробнее — раздел 30 документации.

## 8. Переход с nginx, Caddy или HAProxy

Argentum читает только argentum.conf, но умеет то же, что эти серверы вместе:
`location` → `route`, `upstream` → `group`, `grpc_pass` → `grpc`, `proxy_set_header` →
`request-header`, `add_header` → `header`, `map`/`geo` — как в nginx. Сопоставление директив —
в [ДОКУМЕНТАЦИЯ.md](ДОКУМЕНТАЦИЯ.md).

Порядок перехода:

1. Остановите старый сервер **после** проверки нового конфига: `argentum validate`.
2. `systemctl disable --now nginx` (или caddy, haproxy), затем `systemctl enable --now argentum`.
3. Если что-то не так — `systemctl stop argentum && systemctl start nginx`: старые конфиги
   никуда не делись.

## 9. Управление

| Команда | Что |
|---|---|
| `argentum validate` | проверить settings.conf и argentum.conf |
| `argentum reload` / `systemctl reload argentum` | проверить и применить без обрыва соединений (SIGHUP) |
| `argentum certs` | выпущенные сертификаты: имена, срок, когда продление |
| `argentum settings` | действующие режимы и значения всех настроек |
| `argentum modes` | значения настроек всех режимов рядом |
| `argentum defaults` | settings.conf со всеми значениями по умолчанию |
| `argentum adapt` | хосты сайтов в JSON |
| `argentum version` | версия |

Логи — только ошибки: `journalctl -u argentum -f` (или `docker logs -f argentum`).

## 10. Обновление и удаление

Обновление — тот же скрипт: он заменит бинарник и перезапустит службу, конфиги не тронет.

```bash
curl -fsSL https://raw.githubusercontent.com/wasteprince/argentum/main/install.sh | sudo sh
```

Docker: `docker compose pull && docker compose up -d`.

Удаление:

```bash
sudo systemctl disable --now argentum
sudo rm -f /usr/local/bin/argentum /etc/systemd/system/argentum.service
sudo rm -rf /etc/argentum /data/acme      # конфиги и выпущенные сертификаты
```

## 11. Сборка из исходников

```bash
git clone https://github.com/wasteprince/argentum && cd argentum
cargo build --release            # target/release/argentum
cargo test                       # модульные и сквозные тесты по TLS
docker build -t argentum .       # статический бинарник (musl) в образе Alpine
```

Нужен свежий stable Rust; для статической сборки — `musl-dev gcc g++ make cmake perl` (Alpine).

## 12. Если что-то не так

- **`argentum validate` ругается** — в сообщении файл и строка; конфиг никогда не применяется
  наполовину, старый продолжает работать.
- **Сертификат не выпускается** — `argentum certs` и `journalctl -u argentum`: для HTTP-01
  домен должен указывать на сервер, порт 80 — быть открыт; для Cloudflare — проверьте права
  токена. Повторные попытки идут сами: через 10 минут, дальше реже (до 12 часов).
- **Порт занят** — `ss -ltnp | grep -E ':(80|443) '`: остановите старый веб-сервер.
- **Нужно больше подробностей** — [ДОКУМЕНТАЦИЯ.md](ДОКУМЕНТАЦИЯ.md), раздел 33 «Диагностика».
