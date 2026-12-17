<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.en.svg">
    <img src=".github/assets/banner-light.en.svg" alt="Argentum — a TLS reverse proxy for VPN nodes and websites" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/wasteprince/argentum/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/wasteprince/argentum?label=release&color=38bdf8&style=flat-square"></a>
  <a href="https://github.com/wasteprince/argentum/actions/workflows/ci.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/wasteprince/argentum/ci.yml?branch=main&label=tests&style=flat-square"></a>
  <a href="https://github.com/wasteprince/argentum/pkgs/container/argentum"><img alt="Docker" src="https://img.shields.io/badge/ghcr.io-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white&style=flat-square"></a>
  <a href="INSTALL.md#4-docker"><img alt="Sigstore" src="https://img.shields.io/badge/signed-Sigstore-7c3aed?style=flat-square"></a>
  <img alt="Rust" src="https://img.shields.io/badge/Rust-static%20musl-dea584?logo=rust&logoColor=black&style=flat-square">
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-6e7681?style=flat-square"></a>
</p>

<p align="center">
  <b>One static binary</b> · <b>a config of its own</b> · <b>Let's Encrypt built in</b>
  <br>
  <a href="#install">Install</a> ·
  <a href="#example">Example</a> ·
  <a href="#vpn-node">VPN node</a> ·
  <a href="#features">Features</a> ·
  <a href="#performance">Performance</a> ·
  <a href="ДОКУМЕНТАЦИЯ.md">Docs</a> ·
  <a href="README.md">Русский</a>
</p>

Argentum is a TLS reverse proxy for VPN nodes and websites. One static binary, a config format of
its own (`argentum.conf`), and built-in Let's Encrypt certificates, wildcards through Cloudflare
included.

<table>
<tr>
<td width="33%" valign="top">

**🔐 TLS that looks after itself**<br>
Let's Encrypt over HTTP-01, wildcards through Cloudflare. Renewed and swapped in without a
restart.

</td>
<td width="33%" valign="top">

**🛰️ Made for VPN nodes**<br>
XHTTP, gRPC and WebSocket to Xray unbuffered; HTTP/3 with BBR; a `node` mode for long tunnels.

</td>
<td width="33%" valign="top">

**⚡ Fast and light**<br>
Faster than Caddy on streams and handshakes, with a small fraction of its memory. A worker per
core.

</td>
</tr>
<tr>
<td valign="top">

**🧭 nginx-style routing**<br>
`=`, `^`, regexes, `map`, `geo`, `rewrite`, nginx variables — in a short config.

</td>
<td valign="top">

**🛡️ No surprises**<br>
Errors come with file and line; a config is never half-applied. `reload` keeps connections.

</td>
<td valign="top">

**📦 Signed releases**<br>
An amd64/arm64 image without a shell, signed with Sigstore, with an SBOM and build provenance.

</td>
</tr>
</table>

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
  ghcr.io/wasteprince/argentum:0.2
```

The image is the binary alone, signed by the release build (Sigstore); how to check it is in
[INSTALL.md](INSTALL.md#4-docker).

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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/bench-dark.en.svg">
  <img src=".github/assets/bench-light.en.svg" alt="Argentum and Caddy 2.11: throughput, handshakes, CPU, memory" width="100%">
</picture>

<details>
<summary>The numbers</summary>

| | Caddy 2.11 | Argentum |
|---|---:|---:|
| 4 GB over 200 HTTP/2 streams | 2470 Mbit/s | 3236 Mbit/s |
| CPU for the transfer | 21.6 s | 13.6 s |
| New TLS connections | 1346/s | 1873/s |
| CPU per handshake | ~10 ms | ~5.7 ms |
| Memory | 760–860 MB | 27–30 MB |

</details>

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
