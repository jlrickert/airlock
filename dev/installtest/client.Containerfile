# Install test client: where the owner runs the airlock CLI. The CLI comes
# from the release tarball (copied in by scripts/install-test.sh) and trusts
# the test's CA through SSL_CERT_FILE.
FROM docker.io/library/debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl jq openssh-client openssl \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
