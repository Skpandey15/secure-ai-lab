#!/bin/bash
# Secrets arrive as files; Keycloak reads them from the environment. The database key needs a private copy.
set -eu
umask 077
mkdir -p /tmp/tls
cp /certs/keycloak-db.pk8 /tmp/tls/
export KC_DB_PASSWORD="$(< /run/secrets/keycloak_db_password)"
export KC_BOOTSTRAP_ADMIN_PASSWORD="$(< /run/secrets/keycloak_admin_password)"
export PORTAL_CLIENT_SECRET="$(< /run/secrets/client_secret)"
export LAB_USER_PASSWORD="$(< /run/secrets/user_password)"
exec /opt/keycloak/bin/kc.sh start --optimized --import-realm
