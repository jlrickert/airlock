# airlockd image. Builds the runner for linux/amd64 and linux/arm64, embeds
# both into airlockd, and ships airlockd on a slim Debian base.
#
#   $ENGINE build -t airlockd .
#   $ENGINE run -v airlock-state:/state -v ./airlockd.json:/etc/airlock/airlockd.json:ro airlockd
#
# The dev-client stage is the dev stack's shell (see compose.yml).

FROM docker.io/library/golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    scripts/build.sh

FROM docker.io/library/debian:trixie-slim AS dev-client
RUN apt-get update && apt-get install -y --no-install-recommends \
      bash-completion ca-certificates curl jq openssh-client vim-tiny less postgresql-client \
    && rm -rf /var/lib/apt/lists/*
# Claude Code for the dev shells (mise run shell:admin, shell:agent), from
# Anthropic's native installer on the stable channel. It lands in
# /root/.local; sign-in and settings go to the /claude volume of each
# shell, never into the image. Dev image only: nothing here ships.
RUN curl -fsSL https://claude.ai/install.sh | bash -s stable \
    && /root/.local/bin/claude --version
ENV PATH=/root/.local/bin:$PATH DISABLE_AUTOUPDATER=1 CLAUDE_CONFIG_DIR=/claude
COPY --from=build /src/bin/airlock /usr/local/bin/airlock
COPY dev/client/bashrc /etc/airlock-dev.bashrc
COPY dev/client/entrypoint.sh /usr/local/bin/airlock-dev-entrypoint
COPY --chmod=755 dev/client/statusline.sh /usr/local/bin/airlock-dev-statusline
ENV EDITOR=vi XDG_CONFIG_HOME=/config
ENTRYPOINT ["/bin/sh", "/usr/local/bin/airlock-dev-entrypoint"]

FROM docker.io/library/debian:trixie-slim AS airlockd
# The programs airlockd dumps and loads databases with, from each project's
# own repository: a dump program should be no older than the server it reads.
ARG MARIADB_VERSION=13.1
ARG POSTGRES_VERSION=19
ADD --chmod=644 https://mariadb.org/mariadb_release_signing_key.pgp /etc/apt/keyrings/mariadb.pgp
ADD --chmod=644 https://www.postgresql.org/media/keys/ACCC4CF8.asc /etc/apt/keyrings/postgresql.asc
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && echo "deb [signed-by=/etc/apt/keyrings/mariadb.pgp] https://mirror.mariadb.org/repo/${MARIADB_VERSION}/debian trixie main" \
         > /etc/apt/sources.list.d/mariadb.list \
    && echo "deb [signed-by=/etc/apt/keyrings/postgresql.asc] https://apt.postgresql.org/pub/repos/apt trixie-pgdg main" \
         > /etc/apt/sources.list.d/postgresql.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends mariadb-client "postgresql-client-${POSTGRES_VERSION}" \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --home-dir /state --shell /usr/sbin/nologin airlock \
    && mkdir -p /state /etc/airlock && chown airlock:airlock /state && chmod 700 /state
COPY --from=build /src/bin/airlockd /usr/local/bin/airlockd
USER airlock
ENV AIRLOCK_CONFIG=/etc/airlock/airlockd.json
VOLUME /state
EXPOSE 8443
ENTRYPOINT ["airlockd"]
CMD ["serve"]
