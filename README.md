<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
    <img src=".github/assets/banner-light.svg" alt="Argentum — reverse proxy с TLS для VPN-нод и сайтов" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/wasteprince/argentum/releases/latest"><img alt="Релиз" src="https://img.shields.io/github/v/release/wasteprince/argentum?label=%D1%80%D0%B5%D0%BB%D0%B8%D0%B7&color=38bdf8&style=flat-square"></a>
  <a href="https://github.com/wasteprince/argentum/actions/workflows/ci.yml"><img alt="Тесты" src="https://img.shields.io/github/actions/workflow/status/wasteprince/argentum/ci.yml?branch=main&label=%D1%82%D0%B5%D1%81%D1%82%D1%8B&style=flat-square"></a>
  <a href="https://github.com/wasteprince/argentum/pkgs/container/argentum"><img alt="Docker" src="https://img.shields.io/badge/ghcr.io-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white&style=flat-square"></a>
  <a href="INSTALL.md#4-docker"><img alt="Sigstore" src="https://img.shields.io/badge/%D0%BF%D0%BE%D0%B4%D0%BF%D0%B8%D1%81%D1%8C-Sigstore-7c3aed?style=flat-square"></a>
  <img alt="Rust" src="https://img.shields.io/badge/Rust-static%20musl-dea584?logo=rust&logoColor=black&style=flat-square">
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/%D0%BB%D0%B8%D1%86%D0%B5%D0%BD%D0%B7%D0%B8%D1%8F-MIT-6e7681?style=flat-square"></a>
</p>

<p align="center">
  <b>Один статический бинарник</b> · <b>свой понятный конфиг</b> · <b>Let's Encrypt из коробки</b>
  <br>
  <a href="#установка">Установка</a> ·
  <a href="#пример">Пример</a> ·
  <a href="#vpn-нода">VPN-нода</a> ·
  <a href="#возможности">Возможности</a> ·
  <a href="#производительность">Производительность</a> ·
  <a href="ДОКУМЕНТАЦИЯ.md">Документация</a> ·
  <a href="README.en.md">English</a>
</p>

Argentum — reverse proxy с TLS для VPN-нод и сайтов. Один статический бинарник, свой формат
конфига (`argentum.conf`) и встроенный выпуск сертификатов Let's Encrypt, включая wildcard через
Cloudflare.

<table>
<tr>
<td width="33%" valign="top">

**🔐 TLS без забот**<br>
Let's Encrypt по HTTP-01 и wildcard через Cloudflare. Продление и подмена сертификата — без
перезапуска.

</td>
<td width="33%" valign="top">

**🛰️ Для VPN-нод**<br>
XHTTP, gRPC и WebSocket к Xray без буферизации; HTTP/3 с BBR; режим `node` для долгих туннелей.

</td>
<td width="33%" valign="top">

**⚡ Быстрый**<br>
На тех же CPU — в 1.5–2 раза больше потоков и рукопожатий, чем у nginx и Caddy. Воркер на ядро.

</td>
</tr>
<tr>
<td valign="top">

**🧭 Маршруты как в nginx**<br>
`=`, `^`, регулярки, `map`, `geo`, `rewrite`, переменные nginx — в коротком конфиге.

</td>
<td valign="top">

**🛡️ Без сюрпризов**<br>
Ошибка — с файлом и строкой, конфиг не применяется наполовину. `reload` без обрыва соединений.

</td>
<td valign="top">

**📦 Подписанные релизы**<br>
Образ amd64/arm64 без оболочки, подпись Sigstore, SBOM и происхождение сборки.

</td>
</tr>
</table>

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
  ghcr.io/wasteprince/argentum:0.2
```

Образ — только бинарник, подписан сборкой релиза (Sigstore); как проверить — в
[INSTALL.md](INSTALL.md#4-docker).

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
`match` по методу, заголовку, хосту и пути; `set`, `if`, `rewrite`, `return`, `count`, `map`, `geo`,
`split`; переменные nginx.

**Проксирование.** HTTP/1.1, h2c, TLS, unix-сокеты, WebSocket, gRPC. Группы серверов с
балансировкой NGINX Plus (round-robin, least-conn, least-time, ip-hash, consistent hash,
random-two), health checks, sticky cookies, очереди, повторы, лимиты частоты и соединений, API и
метрики Prometheus. PROXY protocol v1/v2 в обе стороны. Сайты слушают TCP-порты и unix-сокеты
(`listen unix:/run/argentum/site.sock proxy-protocol` — для fallback REALITY).

> `proxy-protocol` у `listen` делает заголовок обязательным. Unix-сокет без этой пометки или с
> `optional`, как и порт с `optional`, берёт заголовок, если он есть, — в том числе присланный самим
> клиентом. За тем, кто передаёт байты как есть и своего заголовка не ставит (REALITY с `xver: 0`),
> клиент может назвать любой адрес. Ставьте `proxy-protocol`, а впереди — того, кто шлёт заголовок
> (`xver: 1` или `2`).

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

Argentum 0.2.1, Caddy 2.11.9 и nginx 1.31.11 перед одним и тем же upstream, каждый в Docker на
тех же двух CPU (AMD EPYC, виртуальная машина на 8 vCPU), со своими настройками по умолчанию и
минимальным конфигом: TLS 1.3 и HTTP/2 на 9443, upstream по h2c. Медиана 5 прогонов.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/bench-dark.svg">
  <img src=".github/assets/bench-light.svg" alt="Argentum, Caddy и nginx: скорость, рукопожатия, CPU, память" width="100%">
</picture>

<details>
<summary>Цифры</summary>

| | nginx 1.31 | Caddy 2.11 | Argentum 0.2.1 |
|---|---:|---:|---:|
| 4 ГБ через 200 потоков HTTP/2 | 8750 Мбит/с | 6826 Мбит/с | **13678 Мбит/с** |
| CPU на передачу 4 ГБ | 6.6 с | 8.3 с | **3.7 с** |
| Новые TLS-соединения | 3919/с | 3091/с | **6444/с** |
| CPU на соединение (рукопожатие и запрос) | 0.50 мс | 0.61 мс | **0.27 мс** |
| Память процесса на потоках, пик | **239 МБ** | 982 МБ | 288 МБ |
| Вся память на потоках, с буферами сокетов | **344 МБ** | 986 МБ | **344 МБ** |

CPU и память — из cgroup контейнера. Память на потоках в основном — данные в пути: окна HTTP/2
режима `node` (2 МБ на поток).

</details>

Повторить: `cargo build --release --example bench && bench/run.sh 5` — конфиги всех трёх в
[bench/run.sh](bench/run.sh).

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
