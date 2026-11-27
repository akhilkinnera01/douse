# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/capgate ./cmd/capgate

FROM gcr.io/distroless/static-debian12:nonroot
USER nonroot:nonroot
WORKDIR /var/lib/capgate

COPY --from=builder /out/capgate /capgate

EXPOSE 4873
VOLUME ["/var/lib/capgate"]

ENTRYPOINT ["/capgate", "start", "--addr", "0.0.0.0:4873", "--data-dir", "/var/lib/capgate", "--log-format", "json"]
