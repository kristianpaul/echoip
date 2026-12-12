# Build
FROM rust:1.97 AS build

ARG TARGETPLATFORM
RUN set -eux; \
    case "${TARGETPLATFORM:-}" in \
      linux/amd64)   rustup target add x86_64-unknown-linux-musl ;; \
      linux/arm64)   rustup target add aarch64-unknown-linux-musl ;; \
      *) : ;; \
    esac

WORKDIR /build
COPY . .

# Static (musl) release binary — musl is what makes `FROM scratch` viable.
RUN set -eux; \
    case "${TARGETPLATFORM:-}" in \
      linux/amd64) \
        cargo build --release --target x86_64-unknown-linux-musl; \
        cp target/x86_64-unknown-linux-musl/release/echoip /build/echoip ;; \
      linux/arm64) \
        cargo build --release --target aarch64-unknown-linux-musl; \
        cp target/aarch64-unknown-linux-musl/release/echoip /build/echoip ;; \
      *) \
        cargo build --release; \
        cp target/release/echoip /build/echoip ;; \
    esac

# Run
FROM scratch
EXPOSE 8080

COPY --from=build /build/echoip /opt/echoip/
COPY html /opt/echoip/html

WORKDIR /opt/echoip
ENTRYPOINT ["/opt/echoip/echoip"]
