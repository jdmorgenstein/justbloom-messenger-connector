# The Messenger connector image (justbloom-messenger-connector). Built and
# pushed by the release stage only; nothing here deploys it.
#
# This folder is the whole build context: nothing outside it is copied.
#
# Hardening (T120 edge cases section 3, SEC-6): both base images are pinned
# by digest; the binary is static (CGO_ENABLED=0), owned by root and
# read-only; the runtime image has no shell or package manager and runs as a
# non-root user.
#
# Digests read on 2026-11-30 (T120 adapter step): golang:1.27.4 (the toolchain
# mautrix-meta v0.2611.0 names) and gcr.io/distroless/static-debian12:nonroot,
# each the multi-platform index digest; the image is built for linux/amd64.

# The build stage runs on the builder's own platform and cross-compiles for the
# target (Cloudflare Containers run linux/amd64): Go's runtime is not reliable
# under emulation. BuildKit sets BUILDPLATFORM and TARGETARCH, so build with it:
#   docker buildx build --platform linux/amd64 .
FROM --platform=$BUILDPLATFORM golang:1.27.4@sha256:5f1b98fa02fe396ebce2a0227a0e08309e11792915b9dd2e1f71053d7e7e6666 AS build
ARG TARGETARCH
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH GOFLAGS=-mod=readonly
COPY go.mod go.sum ./
# go.mod replaces mautrix-meta with this folder's copy (T216), so the download needs its go.mod too.
COPY third_party/mautrix-meta/go.mod third_party/mautrix-meta/go.sum ./third_party/mautrix-meta/
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w -buildid=" -o /out/messenger-connector ./cmd/connector \
	&& chmod 0555 /out/messenger-connector

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
# COPY --from leaves the file owned by root:root with the 0555 mode set above.
COPY --from=build /out/messenger-connector /usr/local/bin/messenger-connector
# 65532 is distroless's nonroot user.
USER 65532:65532
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/messenger-connector"]
