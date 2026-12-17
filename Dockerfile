# The build: a static binary (musl), so the image is Alpine like Caddy's.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev gcc g++ make cmake perl
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY vendor ./vendor
COPY examples ./examples
COPY settings.conf ./
RUN cargo build --release --bin argentum

# Argentum on Alpine, wget and sh for scripts too.
FROM alpine:3.22
RUN apk add --no-cache ca-certificates && mkdir -p /etc/argentum /data /config
COPY --from=build /src/target/release/argentum /usr/bin/argentum
# Every setting with its default and what it does; the mode (one, or several at once) is here too.
COPY settings.conf /etc/argentum/settings.conf
EXPOSE 80 443
# The modes come from /etc/argentum/settings.conf, the sites from /etc/argentum/argentum.conf,
# the Cloudflare token from /etc/argentum/.env; issued certificates go to /data/acme (a volume).
VOLUME /data
CMD ["argentum", "run"]
