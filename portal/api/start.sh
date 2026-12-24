#!/bin/sh
# The database driver refuses a key that others can read, so use a private copy.
set -eu
if [ -d /certs ]; then
    umask 077
    mkdir -p /tmp/tls
    cp /certs/*.pk8 /tmp/tls/
fi
exec java -jar /app/api.jar
