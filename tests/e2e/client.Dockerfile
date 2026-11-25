# E2E test client — multi-stage build
# Stage 1: build
FROM rust:1.97.1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y cmake golang-go clang libclang-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Dependency caching layer. Cargo validates every declared target before it
# builds the selected package, so sibling workspace targets are stubbed here.
COPY Cargo.toml Cargo.lock ./
COPY crates/masque-wire/Cargo.toml crates/masque-wire/Cargo.toml
COPY tools/masque-e2e/Cargo.toml tools/masque-e2e/Cargo.toml
COPY tools/masque-probe/Cargo.toml tools/masque-probe/Cargo.toml
RUN mkdir -p src benches crates/masque-wire/src tools/masque-e2e/src tools/masque-probe/src \
    && echo "fn main() {}" > src/main.rs \
    && echo "" > src/lib.rs \
    && echo "" > crates/masque-wire/src/lib.rs \
    && echo "fn main() {}" > benches/core.rs \
    && echo "fn main() {}" > tools/masque-e2e/src/main.rs \
    && echo "fn main() {}" > tools/masque-probe/src/main.rs \
    && cargo build --release -p masque-e2e 2>/dev/null || true \
    && rm -f target/release/masque-e2e target/release/deps/libmasque* target/release/deps/masque* \
    && rm -rf crates/masque-wire/src tools/masque-e2e/src

# Copy real source and build.
COPY crates/masque-wire/ crates/masque-wire/
COPY tools/masque-e2e/ tools/masque-e2e/
RUN touch crates/masque-wire/src/lib.rs tools/masque-e2e/src/main.rs \
    && cargo build --release --locked -p masque-e2e

# Stage 2: minimal runtime
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/masque-e2e /usr/local/bin/masque-e2e

ENTRYPOINT ["masque-e2e"]
