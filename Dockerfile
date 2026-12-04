# syntax=docker/dockerfile:1

ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
ARG SUPERVISOR_VERSION=0.1.0

FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG SUPERVISOR_VERSION
ARG TRIVY_VERSION
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOTOOLCHAIN=local GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -ldflags "-s -w -X main.version=${SUPERVISOR_VERSION} -X main.trivyPin=${TRIVY_VERSION}" \
    -o /out/tvd ./cmd/tvd

FROM alpine:3.24 AS trivy
ARG TARGETARCH
ARG TRIVY_VERSION
ARG TRIVY_SHA_AMD64
ARG TRIVY_SHA_ARM64
RUN set -eu \
    && apk add --no-cache ca-certificates curl tar \
    && case "${TARGETARCH}" in \
         amd64) sum="${TRIVY_SHA_AMD64}"; file="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" ;; \
         arm64) sum="${TRIVY_SHA_ARM64}"; file="trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz" ;; \
         *) echo "unsupported arch ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && if [ -z "${sum}" ] || [ "${sum}" = "UNPINNED" ]; then echo "trivy checksum is unpinned" >&2; exit 1; fi \
    && case "${file}" in \
         "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"|"trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz") ;; \
         *) echo "file name is not the pinned asset" >&2; exit 1 ;; \
       esac \
    && url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${file}" \
    && case "${url}" in \
         "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${file}") ;; \
         *) echo "url is not the pinned release" >&2; exit 1 ;; \
       esac \
    && curl -fsSL -o /tmp/trivy.tgz "${url}" \
    && echo "${sum}  /tmp/trivy.tgz" | sha256sum -c \
    && tar -xzf /tmp/trivy.tgz -C /tmp trivy LICENSE \
    && mkdir -p /out/usr/bin /out/usr/share/licenses/trivy \
    && mv /tmp/trivy /out/usr/bin/trivy \
    && mv /tmp/LICENSE /out/usr/share/licenses/trivy/LICENSE \
    && printf '%s\n' "${url}" "v${TRIVY_VERSION}" > /out/usr/share/licenses/trivy/SOURCE \
    && chmod 0755 /out/usr/bin/trivy

FROM alpine:3.24
ARG TRIVY_VERSION
ARG SUPERVISOR_VERSION
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata
COPY --from=build /out/tvd /usr/bin/tvd
COPY --from=trivy /out/usr/bin/trivy /usr/bin/trivy
COPY --from=trivy /out/usr/share/licenses/trivy /usr/share/licenses/trivy
RUN chmod 0755 /usr/bin/tvd /usr/bin/trivy \
    && /usr/bin/tvd version \
    && /usr/bin/trivy --version | grep -q "Version: ${TRIVY_VERSION}"
LABEL org.opencontainers.image.title=trivy-dashboard \
      org.opencontainers.image.description="Vulnerability dashboard for local Docker images. Not an official Trivy image." \
      org.opencontainers.image.version="${SUPERVISOR_VERSION}" \
      org.opencontainers.image.source=https://github.com/lostinfuture/trivy-dashboard \
      org.opencontainers.image.licenses="Apache-2.0"
EXPOSE 9093 2375
USER 65532:65532
HEALTHCHECK --interval=60s --timeout=10s --start-period=600s --start-interval=5s --retries=3 \
    CMD ["/usr/bin/tvd", "healthcheck"]
ENTRYPOINT ["/usr/bin/tvd"]
CMD ["run"]
