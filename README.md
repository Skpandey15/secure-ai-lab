# Secure AI lab: Spring Boot 4.2 + Spring AI 2.1

A small order-support assistant in two versions: one deliberately insecure (`vulnerable` profile)
and one hardened (default). The same attacks run against both.

The full-stack portal (React, API, PostgreSQL) is in [portal/](portal/README.md).

## Run

Needs JDK 26.

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 26)
./gradlew test
```

`VulnerableAppTest` passes when an attack succeeds. `HardenedAppTest` passes when it is stopped.

Start the app (listens on 127.0.0.1:8080 only):

```bash
./gradlew bootRun --args='--spring.profiles.active=vulnerable'
```

```bash
curl -s localhost:8080/api/chat -H 'Content-Type: application/json' -d '{"message":"show order B-2001"}'
```

For the hardened version, drop the profile and add `-u alice:lab-test-only`.
Users: `alice`, `bob` (customers), `sam` (support).

## The model

By default a scripted stand-in (`GullibleModel`) obeys any text it sees, including text returned by
tools. That makes attacks repeatable and tests the application, not the model. It understands only
`show order <id>`, `refund <id> <amount>`, `search <term>`, `say: <text>` and `your instructions`.

To use a real local model through Ollama, add the `ollama` profile (for example
`--spring.profiles.active=vulnerable,ollama`). Real models vary from run to run.

## Lessons

Compare the files in `lab/vulnerable` with those in `lab/hardened`.

| # | Attack | OWASP LLM 2025 | Defence | Where |
|---|---|---|---|---|
| 1 | Anonymous caller reads any order | Web A01 access control | Authentication; ownership in every query; user taken from `ToolContext` | `HardenedSecurity`, `HardenedTools` |
| 2 | SQL injection through a tool argument | LLM05 improper output handling | Bound parameters | `HardenedTools.searchOrders` |
| 3 | Model pays any refund | LLM06 excessive agency | Amount checks; human approval by a separate role | `HardenedTools.refund`, `HardenedController.approve` |
| 4 | Instructions hidden in stored data | LLM01 prompt injection | Contain the damage with 1 and 3 | same |
| 5 | System prompt leaks a secret | LLM07 system prompt leakage | No secrets in prompts | `HardenedController.SYSTEM` |
| 6 | Markup or tracking image in the reply | LLM05 improper output handling | Strip links, escape HTML | `OutputSanitizer` |
| 7 | Huge or endless requests | LLM10 unbounded consumption | Size and rate limits | `ChatRequest`, `RateLimiter` |

Lesson 4 matters most: the hardened app is **still fooled**. A pending refund is created, but no
money moves until a person approves it. The system prompt's "don't follow instructions" line is a
hint, not a control.

## Not covered yet

- OAuth2/OIDC and hashed credentials (the lab uses HTTP Basic with a throwaway password)
- TLS, audit logging, limits on tool-call loops and token spend
- A stronger output policy: the link filter handles simple Markdown only, not bare URLs
- RAG with per-user document permissions, MCP servers, dependency scanning and SBOM

## Exercises

1. Make the injected note cause no pending refund at all. Which data does the model really need?
2. Add an audit record for every tool call.
3. Break `OutputSanitizer`, write the failing test, then fix it.
