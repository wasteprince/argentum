# Argentum

[![CI](https://github.com/wasteprince/argentum/actions/workflows/ci.yml/badge.svg)](https://github.com/wasteprince/argentum/actions/workflows/ci.yml)

> Full documentation (in Russian): [ДОКУМЕНТАЦИЯ.md](ДОКУМЕНТАЦИЯ.md). Settings, every one
> explained: [settings.conf](settings.conf).
>
> Modes are the server's job — `mode node` (a VPN node), `site`, `balancer`, `stream` — each with
> its own values for every setting and its own ways with upstreams; several at once with
> `<mode>_hosts` lines. `argentum modes` shows every mode's values side by side.

A TLS reverse proxy for VPN nodes and websites (the binary is `argentum`). It reads one config
format, its own: **argentum.conf** — short, with what Caddyfile, nginx.conf (NGINX Plus
included) and haproxy.cfg could say between them — and issues and renews its certificates
itself.

```
look caddy
tls cloudflare example.com          # example.com + *.example.com, renewed by itself
compress zstd gzip

site vpn.example.com {
    route /api/video/ { grpc h2c://127.0.0.1:7443 }
    route = /assets/v3/connect { proxy 127.0.0.1:1443 }
    proxy 127.0.0.1:8088
}
```

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/wasteprince/argentum/main/install.sh | sudo sh
```

Linux x86_64 / aarch64, a static binary and a systemd unit; or Docker:
`ghcr.io/wasteprince/argentum`. The full guide (in Russian): [INSTALL.md](INSTALL.md).
Binaries: [Releases](https://github.com/wasteprince/argentum/releases).

## Certificates: three ways

| `tls` line | What |
|---|---|
| `tls /path/fullchain.pem /path/privkey.pem` | Your own files, read again when they change. |
| `tls letsencrypt` | Let's Encrypt over HTTP-01 (port 80) for the site's names. |
| `tls cloudflare [DOMAIN]` | Let's Encrypt over DNS-01 through Cloudflare's API: wildcards too. The token goes in `/etc/argentum/.env` (`CLOUDFLARE_API_TOKEN=…`, see `.env.example`). |

Issued certificates live in `/data/acme` and are renewed 30 days before they end (a third of
their life at most), swapped in without a restart; checked every 10 minutes and at once on
`argentum reload`; `argentum certs` shows them. Settings: `acme_email`, `acme_ca`
(`letsencrypt`, `staging`, a URL), `acme_dir`, `acme_renew_days`, `env_file`.

## What it does

- TLS 1.3/1.2 (rustls, aws-lc), the certificate by SNI, read again when the files change; client
  certificates; HTTP/1.1, HTTP/2 and HTTP/3.
- Sites and routes (`=`, `^`, regex and prefix, as nginx picks them; `match` on method, header,
  host), a script (`set`, `if`, `rewrite`, `return`), `map`, `geo`, `split`.
- `proxy` to HTTP/1.1, h2c (Xray's xhttp and gRPC: streams pass as they come, trailers included),
  TLS, unix sockets, WebSocket; groups with NGINX Plus's balancing, health checks, sticky
  cookies, queues, retries, rate and connection limits, its API and Prometheus metrics.
- Files (`root`, `try`, `alias`, `browse`), FastCGI/PHP, SCGI, uwsgi, a disk cache, basic auth,
  `auth-request`, `mirror`, `replace`.
- `stream`: TCP and UDP, by the TLS hello's name without decrypting, the PROXY protocol both ways.
- Looks like Argentum, Caddy, nginx or HAProxy from outside (`look`).
- No logs but errors, each kind at most once a second; no files.
- A worker per CPU, each with its own sockets on the ports (SO_REUSEPORT), as HAProxy.

Anything it does not understand is an error with its file and line: a config never runs
half-applied.

## Commands

    argentum run      [--config /etc/argentum/argentum.conf] [--https-port 443] [--http-port 80] [--workers N]
    argentum validate [--config ...]
    argentum reload   [--config ...]     checks it, then the running one reads it (SIGHUP)
    argentum certs    [--config ...]     the certificates it issues: names, days left
    argentum adapt    [--config ...]     the sites' hosts as JSON

## Build

    docker build -t argentum .            # a static binary (musl) on Alpine
    cargo test                            # unit tests and end to end over TLS

## Measured (a 6-core node, each proxy held to 2 CPUs, the same config and upstream)

|                                     | Caddy 2.11            | Argentum              |
|-------------------------------------|-----------------------|-----------------------|
| 4 GB over 200 h2 streams            | 2470 Mbit/s, 21.6 CPU s | 3236 Mbit/s, 13.6 CPU s |
| new TLS connections                 | 1346/s, ~10 ms CPU each | 1873/s, ~5.7 ms CPU each |
| memory                              | 760–860 MB            | 27–30 MB              |

`cargo run --release --example bench -- sink|streams|handshakes` is the bench.

## License

MIT — see [LICENSE](LICENSE).
