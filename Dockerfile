# MASQUE server — multi-stage build
# Stage 1: build
FROM rust:1.97.1-bookworm AS builder

# cmake and go build BoringSSL; clang/libclang-dev are for the bindgen step in
# boring-sys, which fails with "Unable to find libclang" without them.
RUN apt-get update \
    && apt-get install -y cmake golang-go clang libclang-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Dependency caching layer: copy manifests + stub sources, build deps first.
#
# All workspace members and the bench target declared in Cargo.toml have to
# exist as stub files for Cargo to parse the workspace; only crates/masque-wire
# and src are replaced below for the production server binary.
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
    && cargo build --release -p masque-server 2>/dev/null || true \
    && rm -f target/release/masque-server target/release/deps/libmasque* target/release/deps/masque* \
    && rm -rf src crates/masque-wire/src

# Copy real source and build.
COPY crates/masque-wire/ crates/masque-wire/
COPY src/ src/
RUN touch crates/masque-wire/src/lib.rs src/main.rs src/lib.rs \
    && cargo build --release --locked -p masque-server --bin masque-server

# Stage 2: minimal runtime
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates iproute2 iptables && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/masque-server /usr/local/bin/masque-server

EXPOSE 4433/udp

ENTRYPOINT ["masque-server"]
