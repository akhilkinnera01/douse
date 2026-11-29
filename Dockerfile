# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM golang:1.26-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS builder
WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/capgate ./cmd/capgate

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.title="capgate" \
      org.opencontainers.image.description="Zero-wait capability-delta security proxy for npm and MCP packages" \
      org.opencontainers.image.source="https://github.com/akhilkinnera01/capgate"

USER nonroot:nonroot
WORKDIR /var/lib/capgate
ENV GOMEMLIMIT=384MiB

COPY --from=builder /out/capgate /capgate

EXPOSE 4873
VOLUME ["/var/lib/capgate"]

ENTRYPOINT ["/capgate"]
CMD ["start", "--addr", "0.0.0.0:4873", "--data-dir", "/var/lib/capgate", "--fail-mode", "closed", "--log-format", "json"]
