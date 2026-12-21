# Rehearsal client: where the owner runs the airlock CLI. The CLI comes
# from the release tarball (copied in by scripts/rehearse.sh) and trusts
# the rehearsal CA through SSL_CERT_FILE.
FROM docker.io/library/debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl jq openssh-client openssl \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
