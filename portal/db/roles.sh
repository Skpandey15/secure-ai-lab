#!/bin/sh
# Runs once, when the database volume is first created. Passwords come from Docker secrets.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
    -v app="$(cat /run/secrets/app_password)" -v migrator="$(cat /run/secrets/migrator_password)" \
    -v keycloak="$(cat /run/secrets/keycloak_db_password)" \
    -v auditor="$(cat /run/secrets/auditor_password)" <<'SQL'
-- needs the administrator, so it cannot be a migration
create extension vector;
create role migrator login password :'migrator';
create role app login password :'app';
grant create, usage on schema public to migrator;
grant usage on schema public to app;
-- I8: one expensive query cannot hold the database for long
alter role app set statement_timeout = '5s';
-- reads the audit trail and nothing else; used by the monitor
create role auditor login password :'auditor';
grant usage on schema public to auditor;
-- Keycloak gets its own database and cannot see ours
create role keycloak login password :'keycloak';
create database keycloak owner keycloak;
SQL
