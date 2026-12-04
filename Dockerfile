# Stage 1: Build embedded Web Console
FROM node:22-bookworm-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Stage 2: Build Rust single binary
FROM rust:1.92-bookworm AS rust-builder
ARG CARGO_MIRROR=rsproxy
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/*
RUN if [ "$CARGO_MIRROR" = "rsproxy" ]; then \
      mkdir -p /usr/local/cargo && \
      printf '[source.crates-io]\nreplace-with = "rsproxy-sparse"\n[source.rsproxy-sparse]\nregistry = "sparse+https://rsproxy.cn/index/"\n' > /usr/local/cargo/config.toml; \
    fi
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/
COPY --from=web-builder /src/web/dist ./web/dist
RUN cargo build --release --locked --bin rustsbc

# Stage 3: Minimal runtime image
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=rust-builder /src/target/release/rustsbc /usr/local/bin/rustsbc
COPY rustsbc.example.toml /etc/rustsbc/rustsbc.toml
RUN mkdir -p /var/lib/rustsbc
EXPOSE 8080 5060/udp 5060/tcp 5061/tcp 8443/tcp
ENTRYPOINT ["/usr/local/bin/rustsbc"]
CMD ["serve", "-c", "/etc/rustsbc/rustsbc.toml"]
