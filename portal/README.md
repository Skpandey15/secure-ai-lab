# Order support portal: phase 1

React UI, Spring Boot API and PostgreSQL, in a hardened and a deliberately vulnerable version.
There is no login yet (phase 2), so phase 1 exposes only a public product search.

## Run

Needs Docker with Compose, JDK 26 and Node 26.

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 26)
portal/run.sh
```

This builds both stacks, runs the attacks against each and removes them.

To explore by hand, run `portal/run.sh` once, then:

```bash
docker-compose -f portal/compose.vulnerable.yaml up -d --build --wait
```

The vulnerable UI is on http://127.0.0.1:8081 and the hardened one (`portal/compose.yaml`) on
http://127.0.0.1:8080. Stop with `down -v`. Never deploy the vulnerable stack.

## Attacks

| ID | Vulnerable | Hardened |
| --- | --- | --- |
| D1 | Search text and sort are pasted into SQL | Bound parameter; sort from a fixed list |
| D2 | API runs as the database superuser | `app` may only read `products`; `migrator` owns the schema |
| D4 | Database port published | Database on an internal network |
| D5 | Password `postgres`, committed | Random secrets in a git-ignored folder |
| B8 | (not attacked) | `.npmrc` blocks install scripts and very new packages; lock file |
| I3 | (not attacked) | gitleaks in CI |
| I5 | (not attacked) | OSV-Scanner and CodeQL in CI |
| I6 | (not attacked) | Gradle checksum verification; images and actions pinned by digest |

B8, I3, I5 and I6 are protections, not demonstrated attacks.

## Limits

- Gradle checksums were recorded from the first download, so they detect later changes only.
- No TLS yet, and containers are not yet hardened (phase 7).
- Updating a dependency needs `./gradlew --write-verification-metadata sha256 build`.
