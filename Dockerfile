# syntax=docker/dockerfile:1.19
# check=skip=InvalidDefaultArgInFrom
# (A no-default ARG in FROM is intentional: a missing RATTLE_BUILD_IMAGE must fail the build.)
# linux/amd64 only.
#   builder — build on a toolchain image; it runs no test (run `bazel test //...` before a release)
#   runtime — /usr/local/bin/exodes, non-root; the last stage, so no --target is needed
#
# RATTLE_BUILD_IMAGE is a toolchain image with Bazel, a C toolchain and a Rattle checkout with
# its built compiler; RATTLE_ROOT is the path of the checkout's rattle/ module inside it.
# The context is this folder and needs no .git: the commit comes in the build arguments.
# .bazelrc keeps the resolver's address order, so the downloads work on an IPv4-only and on an
# IPv6-only build network.
#
# docker build --platform linux/amd64 --build-arg RATTLE_BUILD_IMAGE=<image:tag> --build-arg BUILD_ID=local \
#   --build-arg CI_COMMIT_SHORT_SHA=<sha> --build-arg CI_COMMIT_REF_NAME=<branch> \
#   --build-arg CI_COMMIT_TIMESTAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ) -t exodes .

ARG RATTLE_BUILD_IMAGE
FROM ${RATTLE_BUILD_IMAGE} AS builder
ARG RATTLE_ROOT=/opt/rattle/rattle
WORKDIR /src
COPY . .
RUN test -f "$RATTLE_ROOT/MODULE.bazel" && ln -sfn "$RATTLE_ROOT" rattle
RUN bazel build //:exodes \
    && install -D -m 755 bazel-bin/exodes /out/exodes

# Use the distribution release of the toolchain image: the binary may link its libraries.
FROM ubuntu:26.04 AS runtime
# The TLS and SQLite libraries that the binary loads.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3t64 libsqlite3-0 libcurl4t64 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin nonroot
# The directory of the default database paths. A volume mounted here keeps the data.
RUN install -d -o 65532 -g 65532 -m 700 /var/lib/exodes
WORKDIR /app
COPY --from=builder /out/exodes /usr/local/bin/exodes
# Fails the build on a shared library that the binary loads and the image lacks.
RUN ldd /usr/local/bin/exodes > /tmp/ldd.txt && cat /tmp/ldd.txt \
    && ! grep -q 'not found' /tmp/ldd.txt && rm /tmp/ldd.txt
ARG BUILD_ID
ARG CI_COMMIT_SHORT_SHA
ARG CI_COMMIT_REF_NAME
ARG CI_COMMIT_TIMESTAMP
RUN test -n "$BUILD_ID" && test -n "$CI_COMMIT_SHORT_SHA" && test -n "$CI_COMMIT_REF_NAME" && test -n "$CI_COMMIT_TIMESTAMP" \
    || { echo "build-args BUILD_ID and CI_COMMIT_* are required" >&2; exit 1; }
RUN printf 'version: %s\ntimestamp: %s\ncommitHash: %s\nbranch: %s\nbinary: %s\n' \
    "$BUILD_ID" "$CI_COMMIT_TIMESTAMP" "$CI_COMMIT_SHORT_SHA" "$CI_COMMIT_REF_NAME" exodes > /app/version.txt
USER nonroot:nonroot
EXPOSE 8443 8444
ENTRYPOINT ["/usr/local/bin/exodes"]
