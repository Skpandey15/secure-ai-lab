#!/bin/sh
# Creates random passwords once. The folder is git-ignored and readable only by you (D5, I3).
set -eu
cd "$(dirname "$0")"
mkdir -p secrets
chmod 700 secrets
for name in postgres_password app_password migrator_password keycloak_db_password \
    keycloak_admin_password client_secret user_password auditor_password courier_key; do
    # Files are 644 so the non-root container users can read them; the 700 folder keeps others out
    [ -f "secrets/$name" ] || openssl rand -hex 24 | tr -d '\n' > "secrets/$name"
    chmod 644 "secrets/$name"
done
