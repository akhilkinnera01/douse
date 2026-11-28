# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/capgate ./cmd/capgate

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="capgate" \
      org.opencontainers.image.description="Zero-wait capability-delta security proxy for npm and MCP packages" \
      org.opencontainers.image.source="https://github.com/akhilkinnera01/capgate"

USER nonroot:nonroot
WORKDIR /var/lib/capgate

COPY --from=builder /out/capgate /capgate

EXPOSE 4873
VOLUME ["/var/lib/capgate"]

ENTRYPOINT ["/capgate"]
CMD ["start", "--addr", "0.0.0.0:4873", "--data-dir", "/var/lib/capgate", "--fail-mode", "closed", "--log-format", "json"]
