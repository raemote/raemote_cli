# syntax=docker/dockerfile:1
#
# Raemote daemon image. State lives in the /data volume (HOME=/data), so the
# identity, config, authorized devices and logs survive container replacement.
#
# Linux only for app discovery: use `network_mode: host` (compose) so the
# daemon sees the host's loopback listeners, or put apps on the container's
# loopback. On macOS/Windows Docker Desktop the VM's loopback is not the
# host's, so Docker is not a useful server target there.

FROM rust:1-bookworm AS build

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bins

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --system --home-dir /data --create-home \
       --shell /usr/sbin/nologin raemote

COPY --from=build /src/target/release/raemote /usr/local/bin/raemote
COPY --from=build /src/target/release/raemoted /usr/local/bin/raemoted

ENV HOME=/data \
    RAEMOTE_NO_UPDATE_CHECK=1

USER 10001:10001
VOLUME ["/data"]

# No inbound port: the daemon dials out to the iroh relay and serves over iroh.
ENTRYPOINT ["raemoted"]
