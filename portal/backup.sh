#!/bin/sh
# Saves the database to portal/backups.  Usage: portal/backup.sh [hardened|vulnerable]
set -eu
cd "$(dirname "$0")"
compose() { if docker compose version >/dev/null 2>&1; then docker compose "$@"; else docker-compose "$@"; fi; }

umask 077
mkdir -p backups
stamp=$(date +%Y%m%d-%H%M%S)
if [ "${1:-hardened}" = vulnerable ]; then
    out="backups/portal-$stamp.sql" # FLAW (D6): anyone holding the file can read everything
    compose -f compose.vulnerable.yaml exec -T db pg_dump -U postgres portal > "$out"
else
    # D6: encrypted and tamper-evident before it leaves the database container, which has no key to open it
    out="backups/portal-$stamp.sql.cms"
    compose -f compose.yaml exec -T db bash -o pipefail -c \
        'pg_dump -U postgres portal | openssl cms -encrypt -binary -aes-256-gcm -outform DER /certs/backup.crt' > "$out"
fi
echo "$out"
