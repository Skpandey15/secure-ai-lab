#!/bin/sh
# Runs once, when the database volume is first created. Passwords come from Docker secrets.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
    -v app="$(cat /run/secrets/app_password)" -v migrator="$(cat /run/secrets/migrator_password)" <<'SQL'
create role migrator login password :'migrator';
create role app login password :'app';
grant create, usage on schema public to migrator;
grant usage on schema public to app;
SQL
