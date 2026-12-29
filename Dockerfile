FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY client/ client/
COPY protocol/ protocol/
RUN cargo build --release --locked -p outbound-client --no-default-features --features container --bin outbound-container

FROM debian:bookworm-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /src/target/release/outbound-container /usr/local/bin/outbound
RUN install -d -m 0700 -o 10001 -g 10001 /data
USER 10001:10001
VOLUME ["/data"]
STOPSIGNAL SIGINT
ENTRYPOINT ["/usr/local/bin/outbound"]
CMD ["run"]
