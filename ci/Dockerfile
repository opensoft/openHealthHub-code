FROM rust:1.93-bookworm@sha256:7c4ae649a84014c467d79319bbf17ce2632ae8b8be123ac2fb2ea5be46823f31 AS build
WORKDIR /build
RUN rustup component add rustfmt clippy
COPY Cargo.toml Cargo.lock ./
COPY route-authorization/Cargo.toml route-authorization/Cargo.lock route-authorization/
RUN mkdir src route-authorization/src && touch src/main.rs route-authorization/src/lib.rs \
    && cargo fetch --locked && cargo fetch --locked --manifest-path route-authorization/Cargo.toml

COPY src/ src/
COPY route-authorization/src/ route-authorization/src/
COPY route-authorization/tests/ route-authorization/tests/
COPY ci/compile.py ci/
ENV CARGO_TARGET_DIR=/build/target
RUN --network=none python3 ci/compile.py

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
COPY --from=build /suite /suite
COPY ci/preflight.py /preflight.py
USER 65534:65534
