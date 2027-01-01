#!/bin/sh
# A small local certificate authority for the lab. Each service gets its own identity.
# Everything lands in secrets/certs, which is git-ignored. Run with --force to issue new ones.
set -eu
cd "$(dirname "$0")"
mkdir -p secrets/certs
chmod 700 secrets
cd secrets/certs
[ "${1:-}" != "--force" ] && [ -f done-v5 ] && exit 0
rm -f ./*

ca() { # name
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 90 -subj "/CN=$1" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -keyout "$1.key" -out "$1.crt" 2>/dev/null
}
issue() { # file, common name, ca, serverAuth|clientAuth, [subjectAltName]
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$1.key" -out "$1.csr" 2>/dev/null
    {
        echo "basicConstraints=CA:FALSE"
        echo "keyUsage=critical,digitalSignature,keyEncipherment"
        echo "extendedKeyUsage=$4"
        [ -z "${5:-}" ] || echo "subjectAltName=$5"
    } > "$1.ext"
    openssl x509 -req -sha256 -days 30 -in "$1.csr" -CA "$3.crt" -CAkey "$3.key" -CAcreateserial \
        -extfile "$1.ext" -out "$1.crt" 2>/dev/null
    rm "$1.csr" "$1.ext"
}

ca ca
ca rogue-ca # an attacker's authority, used only by the tests
issue ui localhost ca serverAuth "DNS:localhost,IP:127.0.0.1"
issue api api ca serverAuth "DNS:api"
issue db db ca serverAuth "DNS:db"
issue keycloak keycloak ca serverAuth "DNS:keycloak"
issue courier courier ca serverAuth "DNS:courier" # the partner's server
issue api-client api ca clientAuth # the API calling Keycloak
issue keycloak-db keycloak ca clientAuth
issue proxy proxy ca clientAuth
# PostgreSQL matches the common name against the database user
issue app app ca clientAuth
issue migrator migrator ca clientAuth
issue auditor auditor ca clientAuth
# D6: backups are encrypted to this certificate; only the private key can open them
issue backup backup ca emailProtection
issue rogue proxy rogue-ca clientAuth
# The PostgreSQL JDBC driver wants the key in PKCS#8 DER form
for n in app migrator keycloak-db; do
    openssl pkcs8 -topk8 -inform PEM -outform DER -nocrypt -in "$n.key" -out "$n.pk8"
done

# Readable by the non-root container users; the 700 folder keeps other host users out.
# The authority keys are mounted nowhere.
chmod 644 ./*.crt ./*.key ./*.pk8
chmod 600 ca.key rogue-ca.key
touch done-v5
