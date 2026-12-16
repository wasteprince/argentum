<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img src=".github/assets/banner-light.svg" alt="Argentum — TLS reverse proxy для VPN-нод и сайтов" width="100%">
</picture>

[![Релиз](https://img.shields.io/github/v/release/wasteprince/argentum?label=релиз&color=555)](https://github.com/wasteprince/argentum/releases/latest)
[![Тесты](https://img.shields.io/github/actions/workflow/status/wasteprince/argentum/ci.yml?branch=main&label=тесты)](https://github.com/wasteprince/argentum/actions/workflows/ci.yml)
[![Лицензия](https://img.shields.io/badge/лицензия-MIT-555)](LICENSE)

**Русский** · [English](README.en.md)

Argentum — reverse proxy с TLS для VPN-нод и сайтов. Один статический бинарник, свой формат
конфига (`argentum.conf`) и встроенный выпуск сертификатов Let's Encrypt, включая wildcard через
Cloudflare.

- [Установка](#установка)
- [Пример](#пример)
- [Сертификаты](#сертификаты)
- [VPN-нода](#vpn-нода)
- [Возможности](#возможности)
- [Производительность](#производительность)
- [Команды](#команды)
- [Сборка](#сборка)
- [Документация](#документация)

## Установка

Linux x86_64 или aarch64, с systemd:

```bash
curl -fsSL https://raw.githubusercontent.com/wasteprince/argentum/main/install.sh | sudo sh
```

Скрипт ставит бинарник в `/usr/local/bin`, создаёт `/etc/argentum/settings.conf` и юнит
`argentum.service`. Повторный запуск обновляет бинарник, конфиги не трогает.

Docker (amd64, arm64):

```bash
docker run -d --name argentum --network host \
  -v ./argentum:/etc/argentum -v ./data:/data \
  ghcr.io/wasteprince/argentum
```

Архивы под каждую архитектуру — в [Releases](https://github.com/wasteprince/argentum/releases).
Установка вручную, Docker Compose, переход с nginx и Caddy — в [INSTALL.md](INSTALL.md).

## Пример

`/etc/argentum/argentum.conf`:

```nginx
look nginx

site example.com www.example.com {
    tls letsencrypt
    root /var/www/html
    files
}

site app.example.com {
    tls letsencrypt
    proxy 127.0.0.1:3000
}
```

```bash
argentum validate && sudo systemctl enable --now argentum
```

Порт 80 отвечает редиректом на HTTPS, сертификаты выпускаются и продлеваются сами.

## Сертификаты

| `tls` | |
|---|---|
| `tls /path/fullchain.pem /path/privkey.pem` | Свои файлы. Перечитываются при изменении. |
| `tls letsencrypt` | Let's Encrypt, HTTP-01. Нужен доступный порт 80. |
| `tls cloudflare example.com` | Let's Encrypt, DNS-01 через API Cloudflare: `example.com` и `*.example.com`. Токен — `CLOUDFLARE_API_TOKEN` в `/etc/argentum/.env`. |

Продление — за 30 дней до истечения (не больше трети срока); проверка каждые 10 минут и сразу
после `argentum reload`. Новый сертификат подменяется без перезапуска. До первого выпуска сайт
отдаёт временный самоподписанный. Состояние — `argentum certs`.

## VPN-нода

Режим `node` рассчитан на Xray на той же машине: долгие туннели, много потоков в одном соединении.

```nginx
look caddy
tls cloudflare example.com
compress zstd gzip

site vpn.example.com {
    route /api/video/ { grpc h2c://127.0.0.1:7443 }                       # gRPC
    route = /api/v1/sync /api/v1/sync/* { proxy h2c://127.0.0.1:10443 }   # XHTTP
    route = /assets/v3/connect { proxy 127.0.0.1:1443 }                   # WebSocket
    proxy 127.0.0.1:8088
}
```

Потоки XHTTP и gRPC передаются без буферизации, с трейлерами. UDP 443 занимается только при
включённом HTTP/3, поэтому на том же порту может работать Hysteria.

## Возможности

**TLS и протоколы.** TLS 1.3 и 1.2 (rustls, aws-lc), выбор сертификата по SNI, клиентские
сертификаты; HTTP/1.1, HTTP/2, HTTP/3.

**Маршрутизация.** Сайты и маршруты `=`, `^`, регулярные выражения и префиксы в порядке nginx;
`match` по методу, заголовку, хосту и пути; `set`, `if`, `rewrite`, `return`, `map`, `geo`,
`split`; переменные nginx.

**Проксирование.** HTTP/1.1, h2c, TLS, unix-сокеты, WebSocket, gRPC. Группы серверов с
балансировкой NGINX Plus (round-robin, least-conn, least-time, ip-hash, consistent hash,
random-two), health checks, sticky cookies, очереди, повторы, лимиты частоты и соединений, API и
метрики Prometheus. PROXY protocol v1/v2 в обе стороны.

**Файлы и приложения.** `root`, `alias`, `try`, `browse`, `error-page`; FastCGI/PHP, SCGI, uwsgi;
дисковый кэш, basic auth, `auth-request`, `mirror`, `replace`, сжатие zstd и gzip.

**Stream.** TCP и UDP, маршрутизация по имени из TLS ClientHello без расшифровки.

**Внешний вид.** `look caddy | nginx | haproxy` — заголовки и страницы ошибок как у выбранного
сервера.

**Режимы.** `node`, `site`, `balancer`, `stream` — у каждого свои значения настроек; несколько
режимов на одном сервере задаются строками `<режим>_hosts`.

**Эксплуатация.** Ошибка в конфиге сообщается с файлом и строкой, наполовину конфиг не
применяется. `reload` без обрыва соединений. Воркер на ядро с собственными сокетами
(SO_REUSEPORT). В лог пишутся только ошибки.

## Производительность

6 ядер, каждому прокси выделено 2 CPU, одинаковые конфигурация и upstream.

| | Caddy 2.11 | Argentum |
|---|---:|---:|
| 4 ГБ через 200 потоков HTTP/2 | 2470 Мбит/с | 3236 Мбит/с |
| CPU на передачу | 21.6 с | 13.6 с |
| Новые TLS-соединения | 1346/с | 1873/с |
| CPU на рукопожатие | ~10 мс | ~5.7 мс |
| Память | 760–860 МБ | 27–30 МБ |

Бенчмарк: `cargo run --release --example bench -- sink|streams|handshakes`.

## Команды

```
argentum run        запуск
argentum validate   проверить конфиги
argentum reload     проверить и применить без обрыва соединений
argentum certs      выпущенные сертификаты и сроки
argentum settings   действующие режимы и значения настроек
argentum defaults   settings.conf со значениями по умолчанию
argentum adapt      хосты сайтов в JSON
argentum version    версия
```

## Сборка

```bash
cargo build --release      # target/release/argentum
cargo test                 # модульные и сквозные тесты
docker build -t argentum . # статический бинарник (musl) в образе Alpine
```

## Документация

- [INSTALL.md](INSTALL.md) — установка и первые шаги
- [ДОКУМЕНТАЦИЯ.md](ДОКУМЕНТАЦИЯ.md) — полный справочник по `argentum.conf`
- [settings.conf](settings.conf) — все настройки с пояснениями

## Лицензия

[MIT](LICENSE)
