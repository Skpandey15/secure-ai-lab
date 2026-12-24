#!/bin/sh
# A separate service that reads the audit trail and prints each new alert. It has its own database
# account and certificate, so a broken-into API cannot read or silence it.
set -eu
install -m 600 /certs/auditor.key /tmp/auditor.key
PGPASSWORD=$(cat /run/secrets/auditor_password)
export PGPASSWORD
target="host=db dbname=portal user=auditor sslmode=verify-full sslrootcert=/certs/ca.crt sslcert=/certs/auditor.crt sslkey=/tmp/auditor.key"

previous=""
while true; do
    if found=$(psql "$target" -tAF' ' -c "select 'ALERT', kind, actor from alerts order by 2, 3"); then
        # Only lines that were not there a moment ago
        printf '%s\n' "$found" | grep -vxF -e "$previous" | grep . || true
        previous=$found
    else
        echo "MONITOR cannot read the audit trail"
    fi
    sleep 3
done
