#!/bin/sh
# PostgreSQL refuses a key that others can read, so keep a private copy before starting.
set -eu
install -d -o postgres -g postgres -m 700 /var/lib/postgresql/tls
for f in db.crt db.key ca.crt; do
    install -o postgres -g postgres -m 600 "/certs/$f" "/var/lib/postgresql/tls/$f"
done
exec docker-entrypoint.sh postgres \
    -c ssl=on \
    -c ssl_min_protocol_version=TLSv1.3 \
    -c ssl_cert_file=/var/lib/postgresql/tls/db.crt \
    -c ssl_key_file=/var/lib/postgresql/tls/db.key \
    -c ssl_ca_file=/var/lib/postgresql/tls/ca.crt \
    -c hba_file=/etc/portal/pg_hba.conf
