# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM capgate:local AS cg
FROM python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217

# Hardened, zero-Node/zero-npm evaluator container for air-gapped benchmarking.
RUN useradd -m -u 10001 -s /usr/sbin/nologin evaluator && \
    pip install --no-cache-dir \
      guarddog==3.2.0 \
      pyzipper==0.3.6 \
      requests==2.32.3 && \
    mkdir -p /corpus /bench && \
    chown 10001:10001 /corpus /bench

COPY --from=cg /capgate /usr/local/bin/capgate
COPY manifest.json fetch_corpus.py run_benchmark.py /bench/

USER 10001:10001
WORKDIR /tmp
