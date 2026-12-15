# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder
WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/douse ./cmd/douse

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.title="douse" \
      org.opencontainers.image.description="Zero-wait capability-delta security proxy for npm and MCP packages" \
      org.opencontainers.image.source="https://github.com/akhilkinnera01/douse"

USER nonroot:nonroot
WORKDIR /var/lib/douse
ENV GOMEMLIMIT=384MiB

COPY --from=builder /out/douse /douse

EXPOSE 4873
VOLUME ["/var/lib/douse"]

ENTRYPOINT ["/douse"]
CMD ["start", "--addr", "0.0.0.0:4873", "--data-dir", "/var/lib/douse", "--fail-mode", "closed", "--log-format", "json"]
