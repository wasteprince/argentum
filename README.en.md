<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.en.svg">
  <img src=".github/assets/banner-light.en.svg" alt="Argentum — TLS reverse proxy for VPN nodes and websites" width="100%">
</picture>

[![Release](https://img.shields.io/github/v/release/wasteprince/argentum?color=555)](https://github.com/wasteprince/argentum/releases/latest)
[![Tests](https://img.shields.io/github/actions/workflow/status/wasteprince/argentum/ci.yml?branch=main&label=tests)](https://github.com/wasteprince/argentum/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-555)](LICENSE)

[Русский](README.md) · **English**

Argentum is a TLS reverse proxy for VPN nodes and websites. One static binary, a config format of
its own (`argentum.conf`), and built-in Let's Encrypt certificates, wildcards through Cloudflare
included.

- [Install](#install)
- [Example](#example)
- [Certificates](#certificates)
- [VPN node](#vpn-node)
- [Features](#features)
- [Performance](#performance)
- [Commands](#commands)
- [Building](#building)
- [Documentation](#documentation)

## Install

Linux x86_64 or aarch64, with systemd:

```bash
curl -fsSL https://raw.githubusercontent.com/wasteprince/argentum/main/install.sh | sudo sh
```

The script puts the binary in `/usr/local/bin` and creates `/etc/argentum/settings.conf` and an
`argentum.service` unit. Running it again updates the binary and leaves the configs alone.

Docker (amd64, arm64):

```bash
docker run -d --name argentum --network host \
  -v ./argentum:/etc/argentum -v ./data:/data \
  ghcr.io/wasteprince/argentum
```

Archives for each architecture are on [Releases](https://github.com/wasteprince/argentum/releases).
Manual installation, Docker Compose and moving over from nginx or Caddy are covered in
[INSTALL.md](INSTALL.md) (Russian).

## Example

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

Port 80 redirects to HTTPS; certificates are issued and renewed automatically.

## Certificates

| `tls` | |
|---|---|
| `tls /path/fullchain.pem /path/privkey.pem` | Your own files, re-read when they change. |
| `tls letsencrypt` | Let's Encrypt, HTTP-01. Port 80 must be reachable. |
| `tls cloudflare example.com` | Let's Encrypt, DNS-01 through the Cloudflare API: `example.com` and `*.example.com`. The token is `CLOUDFLARE_API_TOKEN` in `/etc/argentum/.env`. |

Certificates are renewed 30 days before they expire (at most a third of their lifetime), checked
every 10 minutes and right after `argentum reload`, and swapped in without a restart. Until the
first one is issued, the site serves a temporary self-signed certificate. `argentum certs` shows
their state.

## VPN node

`node` mode is meant for Xray running on the same machine: long-lived tunnels with many streams per
connection.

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

XHTTP and gRPC streams pass through unbuffered, trailers included. UDP 443 is only bound when
HTTP/3 is enabled, so Hysteria can share the port.

## Features

**TLS and protocols.** TLS 1.3 and 1.2 (rustls, aws-lc), certificate selection by SNI, client
certificates; HTTP/1.1, HTTP/2, HTTP/3.

**Routing.** Sites and routes with `=`, `^`, regular expressions and prefixes, matched in nginx's
order; `match` on method, header, host and path; `set`, `if`, `rewrite`, `return`, `map`, `geo`,
`split`; nginx variables.

**Proxying.** HTTP/1.1, h2c, TLS, unix sockets, WebSocket, gRPC. Server groups with NGINX Plus load
balancing (round-robin, least-conn, least-time, ip-hash, consistent hash, random-two), health
checks, sticky cookies, queues, retries, rate and connection limits, an API and Prometheus metrics.
PROXY protocol v1/v2 in both directions.

**Files and applications.** `root`, `alias`, `try`, `browse`, `error-page`; FastCGI/PHP, SCGI,
uwsgi; disk cache, basic auth, `auth-request`, `mirror`, `replace`, zstd and gzip compression.

**Stream.** TCP and UDP, routing by the TLS ClientHello server name without decryption.

**Appearance.** `look caddy | nginx | haproxy` — headers and error pages of the chosen server.

**Modes.** `node`, `site`, `balancer`, `stream`, each with its own setting values; several modes on
one server via `<mode>_hosts` lines.

**Operations.** Config errors are reported with file and line, and a config is never half-applied.
`reload` without dropping connections. One worker per core with its own sockets (SO_REUSEPORT).
Only errors are logged.

## Performance

6 cores, 2 CPUs allotted to each proxy, identical configuration and upstream.

| | Caddy 2.11 | Argentum |
|---|---:|---:|
| 4 GB over 200 HTTP/2 streams | 2470 Mbit/s | 3236 Mbit/s |
| CPU for the transfer | 21.6 s | 13.6 s |
| New TLS connections | 1346/s | 1873/s |
| CPU per handshake | ~10 ms | ~5.7 ms |
| Memory | 760–860 MB | 27–30 MB |

Benchmark: `cargo run --release --example bench -- sink|streams|handshakes`.

## Commands

```
argentum run        start
argentum validate   check the configs
argentum reload     check and apply without dropping connections
argentum certs      issued certificates and their expiry
argentum settings   active modes and setting values
argentum defaults   settings.conf with all defaults
argentum adapt      site hosts as JSON
argentum version    version
```

## Building

```bash
cargo build --release      # target/release/argentum
cargo test                 # unit and end-to-end tests
docker build -t argentum . # static (musl) binary in an Alpine image
```

## Documentation

- [INSTALL.md](INSTALL.md) — installation and first steps (Russian)
- [ДОКУМЕНТАЦИЯ.md](ДОКУМЕНТАЦИЯ.md) — full `argentum.conf` reference (Russian)
- [settings.conf](settings.conf) — every setting, explained

## License

[MIT](LICENSE)
