#!/usr/bin/env bash
# Argentum, Caddy and nginx in front of the same upstream (examples/bench.rs), each in Docker on
# the same two CPUs, with its defaults and the least config that does the job: TLS on 9443 with
# h2, an h2c upstream. For each: 200 HTTP/2 streams of 20 MB (4 GB), then new TLS connections
# for 20 s. The proxy's CPU comes from its cgroup, and so does its memory during the streams: the
# peak of the process's own (anon) and the peak of all it held, socket buffers included.
#   cargo build --release --example bench
#   bench/run.sh [rounds] [argentum|caddy|nginx ...]
# Needs Linux with cgroup v2, Docker and openssl, 6 CPUs or more. The CPUs: PROXY_CPUS (2),
# SINK_CPUS, CLIENT_CPUS; the images: ARGENTUM, CADDY, NGINX.
set -euo pipefail
cd "$(dirname "$0")/.."
rounds=${1:-3}
shift || true
proxies=${*:-argentum caddy nginx}
: "${PROXY_CPUS:=2,3}" "${SINK_CPUS:=4,5}" "${CLIENT_CPUS:=6,7}"
: "${ARGENTUM:=ghcr.io/wasteprince/argentum:0.2}" "${CADDY:=caddy:2}" "${NGINX:=nginx:1.31}"
bin=target/release/examples/bench
[ -x "$bin" ] || { echo "no $bin: cargo build --release --example bench" >&2; exit 1; }
work=$(mktemp -d)
sink=
cleanup() { docker rm -f bench-proxy >/dev/null 2>&1 || true; [ -z "$sink" ] || kill "$sink" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=a.test \
    -addext subjectAltName=DNS:a.test -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
chmod 644 "$work"/*.pem

cat >"$work/argentum.conf" <<'CONF'
site a.test {
    listen 9443
    tls /certs/cert.pem /certs/key.pem
    proxy h2c://127.0.0.1:18080
}
CONF
printf 'mode node\nhttp_port 0\nargentum_config /etc/argentum/argentum.conf\n' >"$work/settings.conf"
cat >"$work/Caddyfile" <<'CONF'
{
    auto_https off
    admin off
}
https://a.test:9443 {
    tls /certs/cert.pem /certs/key.pem
    reverse_proxy h2c://127.0.0.1:18080
}
CONF
cat >"$work/nginx.conf" <<'CONF'
worker_processes auto;
events { worker_connections 65536; }
http {
    access_log off;
    upstream sink { server 127.0.0.1:18080; keepalive 64; }
    server {
        listen 9443 ssl;
        http2 on;
        server_name a.test;
        ssl_certificate /certs/cert.pem;
        ssl_certificate_key /certs/key.pem;
        location / { grpc_pass grpc://sink; }
    }
}
CONF

taskset -c "$SINK_CPUS" "$bin" sink --port 18080 --threads 2 &
sink=$!

start() {
    local run=(docker run -d --name bench-proxy --network host --cpuset-cpus "$PROXY_CPUS" --ulimit nofile=1048576:1048576 -v "$work:/certs:ro")
    case $1 in
    argentum) "${run[@]}" -v "$work/argentum.conf:/etc/argentum/argentum.conf:ro" -v "$work/settings.conf:/etc/argentum/settings.conf:ro" "$ARGENTUM" argentum run ;;
    caddy) "${run[@]}" -v "$work/Caddyfile:/etc/caddy/Caddyfile:ro" "$CADDY" caddy run --config /etc/caddy/Caddyfile ;;
    nginx) "${run[@]}" -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" "$NGINX" ;;
    esac >/dev/null
    for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/9443) 2>/dev/null && return; sleep 0.2; done
    docker logs bench-proxy >&2; return 1
}
cg() { echo "/sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' bench-proxy).scope"; }
cpu() { awk '/^usage_usec/ {print $2}' "$(cg)/cpu.stat"; }
# The highest anon memory of the cgroup while $1 runs, in MB.
anon_peak() {
    local f
    f="$(cg)/memory.stat"
    (while :; do awk '/^anon / {print $2}' "$f"; sleep 0.1; done) >"$work/anon" &
    local w=$!
    "${@}"
    kill "$w"
    wait "$w" 2>/dev/null || true
    sort -n "$work/anon" | tail -1 | awk '{printf "%d", $1 / 1000000}' >"$work/anon.max"
}
client() { taskset -c "$CLIENT_CPUS" "$bin" "$@" --threads 2; }

printf '%-9s %6s %10s %8s %10s %8s %8s %8s\n' proxy round Mbit/s cpu_s conn/s ms/conn anon_MB all_MB
for r in $(seq "$rounds"); do
    for p in $proxies; do
        docker rm -f bench-proxy >/dev/null 2>&1 || true
        start "$p"
        client streams --conns 10 --streams 1 --bytes 1000 >/dev/null # warm up
        c0=$(cpu)
        anon_peak client streams --conns 10 --streams 20 --bytes 20000000 >"$work/streams"
        mbit=$(sed -n 's/.*: \([0-9]*\) Mbit\/s/\1/p' "$work/streams")
        c1=$(cpu)
        mem=$(($(cat "$(cg)/memory.peak") / 1000000))
        hs=$(client handshakes --secs 20 --par 64 | sed -n 's/handshakes: \([0-9]*\) connections.*/\1/p')
        c2=$(cpu)
        printf '%-9s %6s %10s %8.1f %10s %8.2f %8s %8s\n' "$p" "$r" "$mbit" "$(echo "($c1-$c0)/1000000" | bc -l)" "$hs" \
            "$(echo "($c2-$c1)/1000/($hs*20)" | bc -l)" "$(cat "$work/anon.max")" "$mem"
    done
done
docker rm -f bench-proxy >/dev/null 2>&1 || true
