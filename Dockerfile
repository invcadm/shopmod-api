FROM rust:latest AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake perl build-essential pkg-config clang libclang-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY captured_checkout_flow.rs ./
COPY sites.txt ./
RUN cargo build --release --bin shopify-checker

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libstdc++6 libgcc-s1 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/shopify-checker /app/shopify-checker
COPY --from=builder /app/sites.txt /app/sites.txt
ENV PORT=10000
EXPOSE 10000
CMD ["./shopify-checker"]
