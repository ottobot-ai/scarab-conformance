# SPDX-License-Identifier: Apache-2.0
# Builds the adapter against TurboCardano at a pinned commit, with the system libraries its own Dockerfile.test uses.
#   docker build -t crypto-conformance-turbocardano crypto/adapters/turbocardano
#   docker run --rm -v "$PWD/crypto/dataset:/dataset:ro" -v "$PWD/out:/out" crypto-conformance-turbocardano \
#     /dataset /out/turbocardano.jsonl
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential pkg-config libsodium-dev libboost1.83-all-dev libfmt-dev libspdlog-dev && rm -rf /var/lib/apt/lists/*
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libzstd-dev && rm -rf /var/lib/apt/lists/*
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
ARG TURBOCARDANO=dc98cdc1c3763ec1428d29e3a5367584ecf08818
# Only the library and the vendored VRF code: the repository's other third-party trees are large and unused here.
RUN git clone --filter=blob:none --no-checkout https://github.com/r2rationality/turbocardano.git /turbo \
 && git -C /turbo sparse-checkout set lib 3rdparty/vrf03 \
 && git -C /turbo checkout -q "$TURBOCARDANO" \
 && git -C /turbo submodule update --init --depth 1 lib/turbo/common
COPY adapter.cpp build.sh /src/
RUN mkdir -p /out && sh /src/build.sh && mv /out/crypto-conformance-turbocardano /usr/local/bin/ && rm -rf /out
# TurboCardano's logger writes under /tmp/log.
WORKDIR /tmp
ENTRYPOINT ["sh", "-c", "mkdir -p /tmp/log && exec crypto-conformance-turbocardano \"$@\"", "--"]
