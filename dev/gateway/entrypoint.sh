#!/bin/sh
# Dev gateway: initialize the vault on first start, then serve.
# The vault key comes from AIRLOCK_VAULT_KEY (compose env_file .dev/gateway.env).
set -eu
if [ ! -s /state/airlock.db ]; then
  airlockd init
fi
exec airlockd serve
