# syntax=docker/dockerfile:1
#
# Builds the PKCS#11 module and the baohsm command for Linux and packages them
# as .deb and .rpm. Run it through scripts/package.sh, which passes the
# version and maintainer and writes the packages to dist/.
#
# The build runs on AlmaLinux 8, so the programs need only glibc 2.28 or
# later: RHEL 8 and its rebuilds, Debian 11, Ubuntu 20.04 and anything newer.
# Everything else is linked in.

ARG RUST_VERSION=1.98.0
ARG NFPM_VERSION=v2.49.1

FROM almalinux:8.10 AS build
ARG RUST_VERSION
ARG TARGETARCH
RUN dnf -y install gcc binutils && dnf clean all
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
    sh -s -- -y --no-modify-path --profile minimal --default-toolchain "$RUST_VERSION"
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY proto proto
COPY device/core device/core
COPY device/emu device/emu
COPY host host
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=baohsm-target-${TARGETARCH} \
    cargo build --locked --release -p baohsm-pkcs11 -p baohsm-tool \
      --config profile.release.strip=true && \
    mkdir -p /out && \
    cp target/release/libbaohsm_pkcs11.so target/release/baohsm /out/
# Fails the build if anything needs a newer glibc than the one it was
# built against, and records what it does need.
RUN newest="$(objdump -T /out/* | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1)" && \
    echo "newest glibc symbol: $newest" && \
    [ "$(printf '%s\nGLIBC_2.28\n' "$newest" | sort -V | tail -1)" = GLIBC_2.28 ] && \
    ! objdump -p /out/* | grep -qE 'RPATH|RUNPATH'

FROM goreleaser/nfpm:${NFPM_VERSION} AS package
ARG TARGETARCH
ARG VERSION
ARG MAINTAINER
ARG HOMEPAGE=
WORKDIR /pkg
COPY --from=build /out/ build/
COPY README.md LICENSE ./
COPY docs docs
COPY packaging/nfpm.yaml ./
# Debian puts PKCS#11 modules under the multiarch directory, Fedora and RHEL
# under lib64.
RUN case "$TARGETARCH" in \
      amd64) triplet=x86_64-linux-gnu ;; \
      arm64) triplet=aarch64-linux-gnu ;; \
      *) echo "no package layout for $TARGETARCH" >&2; exit 1 ;; \
    esac && \
    sed -i "s|@DEB_LIBDIR@|/usr/lib/$triplet|" nfpm.yaml && \
    mkdir -p /dist && \
    for format in deb rpm; do \
      ARCH="$TARGETARCH" VERSION="$VERSION" MAINTAINER="$MAINTAINER" HOMEPAGE="$HOMEPAGE" \
        nfpm package --config nfpm.yaml --packager "$format" --target /dist/; \
    done

FROM scratch AS packages
COPY --from=package /dist/ /
