# syntax=docker/dockerfile:1.7
#
# Images for the demo. dyokto projects come from their signed GitHub releases,
# pinned by version and SHA-256 per architecture (the digests GitHub records
# for each release asset); omega has no dyokto release binary yet, so compose
# builds it from its v0.16.0 tag with omega's own Dockerfile.

ARG GO_IMAGE=golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
ARG ALPINE_IMAGE=alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
ARG CC_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
ARG STATIC_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# ---- release downloads -------------------------------------------------------
FROM ${ALPINE_IMAGE} AS releases
ARG TARGETARCH
RUN apk add --no-cache curl
WORKDIR /dl
COPY images/releases.txt /dl/releases.txt
# releases.txt: <name> <arch> <url> <sha256>. Fetch the rows for this arch,
# check each digest, unpack the binary to /out/<name>.
RUN set -eu; mkdir -p /out; \
    grep -v '^#' releases.txt | awk -v a="${TARGETARCH}" '$2 == a' | \
    while read -r name arch url sum; do \
      curl -fsSL -o "$name.tgz" "$url"; \
      echo "$sum  $name.tgz" | sha256sum -c -; \
      mkdir -p "x/$name" && tar -xzf "$name.tgz" -C "x/$name"; \
      find "x/$name" -type f -name "$name" -exec install -m 0755 {} "/out/$name" \; ; \
      test -x "/out/$name"; \
    done; ls -l /out

FROM ${CC_IMAGE} AS portero
COPY --from=releases /out/portero /usr/local/bin/portero
ENTRYPOINT ["/usr/local/bin/portero"]
CMD ["/etc/portero/portero.toml"]

FROM ${CC_IMAGE} AS visado
COPY --from=releases /out/visado /usr/local/bin/visado
ENTRYPOINT ["/usr/local/bin/visado"]
CMD ["/etc/visado/visado.toml"]

FROM ${STATIC_IMAGE} AS laissez
COPY --from=releases /out/laissez /usr/local/bin/laissez
ENTRYPOINT ["/usr/local/bin/laissez"]
CMD ["run", "--config", "/etc/laissez/laissez.toml"]

# ---- the demo's own pieces ---------------------------------------------------
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS apps-build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY apps/ ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags "-s -w" -o /out/demoapp .

# The agents call the omega CLI to talk to their omega agent over the SPIFFE
# Workload API, so the image carries the same omega binary as the `omega`
# service (the `omega` build context is that service's image).
FROM ${STATIC_IMAGE} AS apps
COPY --from=apps-build /out/demoapp /usr/local/bin/demoapp
COPY --from=omega /usr/local/bin/omega /usr/local/bin/omega
ENTRYPOINT ["/usr/local/bin/demoapp"]

# The runner plays the person (curl) and runs mustbreak.
FROM ${ALPINE_IMAGE} AS runner
RUN apk add --no-cache bash curl jq
COPY --from=releases /out/mustbreak /usr/local/bin/mustbreak
COPY scripts/ /demo/
WORKDIR /demo
ENTRYPOINT ["/demo/demo.sh"]
