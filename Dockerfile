# Build
# rust:alpine compiles natively to musl, so the release binary is static
# and runs on `FROM scratch` without a libc.
FROM rust:alpine AS build
WORKDIR /build
COPY . .
RUN cargo build --release

# Run
FROM scratch
EXPOSE 8080

COPY --from=build /build/target/release/echoip /opt/echoip/
COPY html /opt/echoip/html

WORKDIR /opt/echoip
ENTRYPOINT ["/opt/echoip/echoip"]
