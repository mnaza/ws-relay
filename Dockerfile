# ── Stage 1: build ───────────────────────────────────────────────────────────
FROM rust:1-slim AS builder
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
FROM debian:stable-slim AS runtime
RUN useradd --system --no-create-home --shell /sbin/nologin relay
COPY --from=builder /build/target/release/ws-relay /usr/local/bin/ws-relay
USER relay
ENV RELAY_BIND=0.0.0.0:8081
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["ws-relay", "--health"]
CMD ["ws-relay"]
