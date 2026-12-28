# What the shim and the guest agent are built with. Debian trixie has glibc
# 2.41, older than that of the guest image (Ubuntu resolute): an agent built
# against a newer one would not start there.
ARG RUST_VERSION
FROM public.ecr.aws/docker/library/rust:${RUST_VERSION}-trixie
RUN apt-get -qq update && apt-get -qq install -y --no-install-recommends \
    protobuf-compiler libseccomp-dev cmake clang e2fsprogs musl-tools \
    erofs-utils fdisk zstd >/dev/null
ARG RUST_VERSION
RUN rustup toolchain install ${RUST_VERSION} --profile minimal \
    -c rustfmt -c clippy -t x86_64-unknown-linux-musl
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}
