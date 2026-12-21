#!/bin/sh
# footprint.sh: a read-only snapshot of what airlock could change on a
# server, to compare before and after using it. Run it as the account
# airlock logs in with, through your own SSH access (not airlock's):
#
#   ssh ops@server.example.com sh -s < scripts/footprint.sh > before.txt
#
# Where sshd keeps keys outside home and the account cannot read
# sshd_config (RHEL's sshd_config.d is root-only), name the file:
#
#   ssh ops@server.example.com sh -s -- /etc/ssh/authorized_keys/%u < scripts/footprint.sh
#   ... tool calls through airlock, then: airlock connection uninstall NAME
#   ssh ops@server.example.com sh -s < scripts/footprint.sh > after.txt
#   diff before.txt after.txt          # prints nothing when nothing changed
#
# It lists the home folder (type, mode, owner, and for files their size and
# sha256; files over 10 MiB by size only; no times), hashes every
# authorized_keys file sshd may read for the account, hashes the crontab,
# and counts the account's processes that run anything under .airlock.
# Nothing is written on the server.
set -eu
extra="$*"
set -f
LC_ALL=C
export LC_ALL
user=$(id -un)
cd "$HOME"

sha() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | cut -d' ' -f1
  else
    openssl dgst -sha256 | sed 's/^.*= *//'
  fi
}

echo "# airlock footprint: $user, home $HOME"

# Home. Names with a newline in them would be split; such files are rare
# enough to ignore here.
find . 2>/dev/null | sort | while IFS= read -r p; do
  # shellcheck disable=SC2046
  set -- $(ls -ldn -- "$p" 2>/dev/null) || continue
  [ $# -ge 5 ] || continue
  if [ -L "$p" ]; then
    echo "link $1 $3:$4 $p -> $(readlink -- "$p")"
  elif [ -d "$p" ]; then
    echo "dir $1 $3:$4 $p"
  elif [ -f "$p" ]; then
    h=-
    if [ "$5" -le 10485760 ] && [ -r "$p" ]; then
      h=$(sha < "$p")
    fi
    echo "file $1 $3:$4 $5 $h $p"
  else
    echo "other $1 $3:$4 $p"
  fi
done

# authorized_keys: what sshd_config names (when readable), the files given
# as arguments, and the usual places. %u, %h and %% are expanded as sshd does; relative paths are from
# home.
set +f
names=$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null |
  awk 'tolower($1) == "authorizedkeysfile" { for (i = 2; i <= NF; i++) print $i }')
set -f
for f in $names $extra .ssh/authorized_keys .ssh/authorized_keys2; do
  f=$(printf '%s\n' "$f" | sed -e "s|%%|%|g" -e "s|%u|$user|g" -e "s|%h|$HOME|g")
  case "$f" in
    /*) ;;
    *) f="$HOME/$f" ;;
  esac
  echo "$f"
done | sort -u | while IFS= read -r f; do
  if [ -r "$f" ]; then
    echo "authorized_keys $f $(sha < "$f")"
  elif [ -e "$f" ]; then
    echo "authorized_keys $f unreadable"
  else
    echo "authorized_keys $f absent"
  fi
done

if c=$(crontab -l 2>/dev/null); then
  echo "crontab $(printf '%s\n' "$c" | sha)"
else
  echo "crontab none"
fi
# ps rather than pgrep: minimal servers may lack pgrep.
# shellcheck disable=SC2009
echo "processes running from .airlock: $(ps -u "$user" -o args= 2>/dev/null | grep -c '[.]airlock' || true)"
