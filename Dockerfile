FROM rust:latest AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs && cargo build --release

COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/shopify-validator /app/shopify-validator
COPY --from=builder /app/Cargo.toml /app/Cargo.toml
COPY sites.txt ./sites.txt
EXPOSE 10000
CMD ["./shopify-validator"]
