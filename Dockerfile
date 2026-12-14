# ── Stage 1: build ───────────────────────────────────────────────────────────
# Base images pinned by digest (reproducible, supply-chain safe). Bump deliberately.
FROM rust:1.100.1-slim@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder
WORKDIR /build

# Cache the dependency layer: manifests first, a stub target, then real source.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && touch src/lib.rs \
    && cargo build --release

# Real source; bust the stub mtime so cargo rebuilds (COPY preserves context mtimes).
COPY src src
RUN find src -name '*.rs' -exec touch {} + \
    && cargo build --release

# ── Stage 2: minimal runtime ─────────────────────────────────────────────────
FROM debian:stable-slim@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab AS runtime
RUN useradd --system --no-create-home --shell /sbin/nologin relay
COPY --from=builder /build/target/release/ws-relay /usr/local/bin/ws-relay
USER relay
ENV RELAY_BIND=0.0.0.0:8081
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["ws-relay", "--health"]
CMD ["ws-relay"]
