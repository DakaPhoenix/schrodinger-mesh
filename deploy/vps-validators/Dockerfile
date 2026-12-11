# Multi-stage static Rust + AVX-512 build for validator VPS (x86-64-v4)
FROM rust:1-bookworm AS builder

WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates

ENV RUSTFLAGS="-C target-cpu=x86-64-v4"
RUN cargo build --release --bin schrodinger-node --bin redteam-36

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 validator \
    && useradd -u 10001 -g 10001 -M -s /sbin/nologin validator
COPY --from=builder /src/target/release/schrodinger-node /usr/local/bin/schrodinger-node
COPY --from=builder /src/target/release/redteam-36 /usr/local/bin/redteam-36

USER 10001:10001
ENTRYPOINT ["/usr/local/bin/schrodinger-node"]
