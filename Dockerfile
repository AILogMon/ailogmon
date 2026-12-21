# SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
# SPDX-License-Identifier: BUSL-1.1

FROM --platform=$BUILDPLATFORM golang:1.24-bookworm AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOTOOLCHAIN=local \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ailogmon ./cmd/ailogmon \
 && mkdir -p /out/data /out/profiles

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="AILogMon" \
      org.opencontainers.image.description="Security logging and misbehavior monitoring for AI agents" \
      org.opencontainers.image.source="https://github.com/AILogMon/ailogmon" \
      org.opencontainers.image.licenses="BUSL-1.1"
COPY --from=build /out/ailogmon /usr/local/bin/ailogmon
COPY --from=build --chown=65532:65532 /out/data /var/lib/ailogmon
COPY --from=build --chown=65532:65532 /out/profiles /etc/ailogmon/profiles
COPY LICENSE /usr/share/doc/ailogmon/LICENSE
USER 65532:65532
WORKDIR /var/lib/ailogmon
VOLUME ["/var/lib/ailogmon"]
EXPOSE 4317 4318
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/local/bin/ailogmon", "health"]
ENTRYPOINT ["/usr/local/bin/ailogmon"]
CMD ["serve", "-http", "0.0.0.0:4318", "-grpc", "0.0.0.0:4317", \
     "-profiles", "/etc/ailogmon/profiles", \
     "-baseline-file", "/var/lib/ailogmon/baseline.json", \
     "-cloudwatch-checkpoint", "/var/lib/ailogmon/cloudwatch-checkpoint.json"]
