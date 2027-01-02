# syntax=docker/dockerfile:1

# OpenROS-Rust container runtime image.
# Build from the repository root:
#   docker build -f contrib/docker/Dockerfile -t openros-rust .
# Multi-architecture: BuildKit TARGETARCH selects amd64 or arm64 Rust target.

ARG RUST_IMAGE=rust:1.90-bookworm
FROM ${RUST_IMAGE} AS builder

ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*

RUN case "${TARGETARCH}" in \
        amd64) target=x86_64-unknown-linux-musl ;; \
        arm64) target=aarch64-unknown-linux-musl ;; \
        *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && printf '%s\n' "${target}" > /tmp/rust-target \
    && rustup target add "${target}"

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY bin ./bin

RUN target="$(cat /tmp/rust-target)" \
    && cargo build --locked --release --target "${target}" -p openrosd \
    && cp "/src/target/${target}/release/openrosd" /tmp/openrosd

FROM debian:bookworm-slim

ENV OPENROS_CONFIG=/rw/etc/openros/config.json \
    OPENROS_IPC_SOCKET=/run/openrosd.sock \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        dropbear-bin \
        iproute2 \
        iputils-ping \
        nftables \
        openssl \
        procps \
        psmisc \
        traceroute \
        udhcpc \
        wireguard-tools \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /tmp/openrosd /bin/openrosd
COPY contrib/docker/openrosd-ssh-shell /bin/openrosd-ssh-shell
COPY contrib/docker/entrypoint.sh /usr/local/bin/openros-entrypoint

RUN chmod 0755 /bin/openrosd /bin/openrosd-ssh-shell /usr/local/bin/openros-entrypoint \
    && mkdir -p /rw /run/openros-ssh/admin/.ssh /etc/openros/packages.d \
    && ln -s /rw/etc/dropbear /etc/dropbear \
    && (grep -qx '/bin/openrosd-ssh-shell' /etc/shells 2>/dev/null \
        || printf '%s\n' '/bin/openrosd-ssh-shell' >> /etc/shells)

EXPOSE 22 53/udp 80 443 8291 8728 8729

ENTRYPOINT ["/usr/local/bin/openros-entrypoint"]
CMD ["openrosd", "serve"]
