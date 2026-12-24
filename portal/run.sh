#!/bin/sh
# Builds both stacks, attacks each one, then removes them.  Usage: portal/run.sh
set -eu
cd "$(dirname "$0")"
compose() { if docker compose version >/dev/null 2>&1; then docker compose "$@"; else docker-compose "$@"; fi; }

./setup-secrets.sh
./setup-certs.sh
(cd .. && ./gradlew :portal-api:bootJar -q)
(cd ui && npm ci && npm run build)

for mode in vulnerable hardened; do
    if [ "$mode" = vulnerable ]; then file=compose.vulnerable.yaml; else file=compose.yaml; fi
    compose -f "$file" down -v
    compose -f "$file" up -d --build --wait
    status=0
    MODE=$mode NODE_EXTRA_CA_CERTS="$PWD/secrets/certs/ca.crt" node --test tests/attacks.test.mjs || status=$?
    [ "$status" -eq 0 ] || compose -f "$file" logs --tail 40
    compose -f "$file" down -v
    [ "$status" -eq 0 ] || exit "$status"
done
