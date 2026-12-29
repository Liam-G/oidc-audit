# oidc-audit — plan

A configuration auditor for **your own** OAuth 2.0 / OpenID Connect setup.
It reads identity-provider metadata, published keys, client configuration
exports (Keycloak, Auth0, Microsoft Entra ID), and sample tokens, and reports
deviations from current best practice (RFC 9700, RFC 8725, RFC 8414) as text,
JSON, or SARIF — so it can gate a CI pipeline.

Sibling to `jwt-audit` and `webauthn-audit`: same conventions, same report
formats, same exit codes.

Positioning: the existing tools are a Burp extension (needs Burp, not CI) or a
module inside a broader scanner. Nothing is a standalone, offline-first,
CI-friendly *config linter* for OIDC. That's the gap.

---

## 1. Project skeleton (copy from jwt-audit)

- [x] `pyproject.toml` — hatchling, `src/oidc_audit`, Python ≥3.10, ruff/mypy strict/pytest-cov ≥85 %
- [x] Copy over: `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
      `.github/workflows/ci.yml`, `.github/dependabot.yml`, `.gitignore`
- [x] Same exit codes: `0` clean, `2` findings, `1` config/operational error
- [x] Same report rules: never write secrets, client secrets or tokens into reports

## 2. Rules

Every rule gets: an id (`OIDC-META-001`…, `OIDC-KEY-001`…, `OIDC-CLIENT-001`…,
`OIDC-TOK-001`…), severity, one-line message, detailed rationale, remediation
text, and the RFC section it comes from.

### Discovery document (RFC 8414, RFC 9700)
- [x] `issuer` does not match the URL it was loaded from
- [x] any endpoint not on `https` (loopback excepted)
- [x] implicit flow advertised (`token`, `id_token token` in `response_types_supported`) — BCP says don't
- [x] `password` in `grant_types_supported` — BCP says must not be used
- [x] `code_challenge_methods_supported` missing, or contains `plain` without `S256`
- [x] `none` in `id_token_signing_alg_values_supported`
- [x] only symmetric (HS*) signing algorithms advertised
- [x] no PAR endpoint (RFC 9126) — info level only
- [x] `jwks_uri` missing or not https

### JWKS (RFC 7517 / 7518)
- [x] **private key material published** (`d`, `p`, `q`, `dp`, `dq`, `qi` present) — critical; this happens in real life
- [x] symmetric key (`kty: oct`) published — critical
- [x] RSA modulus < 2048 bits; EC on a non-standard curve
- [x] missing `kid`, duplicate `kid`s
- [x] missing `use` / `alg`

### Client registrations (Keycloak, Auth0, Microsoft Entra ID)
- [x] wildcard redirect URIs (`*`, `https://app.example/*`)
- [x] `http://` redirect URIs that are not loopback (RFC 8252 allows loopback for native apps)
- [x] `localhost` redirect URIs in a realm/tenant/app marked as production
- [x] public client without PKCE enforced (`pkce.code.challenge.method` not `S256`, Auth0 `oidc_conformant=false` / `token_endpoint_auth_method=none`)
- [x] implicit flow enabled on a client (Keycloak, Auth0, Entra ID v1 & v2)
- [x] direct access grants / password grant / fallback public client flows enabled
- [x] access-token lifetime above a threshold (configurable, default 15 min)
- [x] refresh-token rotation disabled for public clients
- [x] client secret present in the export → warn that the export itself is sensitive

### Sample tokens (offline stdlib JWS decoding)
- [x] `alg=none` or unsigned token (`OIDC-TOK-001`)
- [x] `alg` not in the IdP's advertised list (`OIDC-TOK-002`)
- [x] missing `exp` / `iss` / `aud` (`OIDC-TOK-003`..`005`)
- [x] `iss` mismatch against discovery metadata (`OIDC-TOK-006`)
- [x] lifetime (`exp - iat`) longer than the configured threshold (`OIDC-TOK-007`)

## 3. CLI

```bash
# fully offline: files you exported from your own IdP
oidc-audit lint --discovery openid-configuration.json --jwks jwks.json
oidc-audit lint --keycloak realm-export.json --format sarif --output oidc.sarif
oidc-audit lint --auth0 tenant.yaml
oidc-audit lint --entra app-manifest.json
oidc-audit lint --discovery openid-configuration.json --token-file sample.jwt

# fetch metadata + JWKS from your own IdP (read-only GETs, SSRF-hardened)
oidc-audit lint --issuer https://login.staging.example.test/realms/main

# compare two exports and fail only on regressions
oidc-audit diff --baseline realm-2026-09.json --current realm-export.json
oidc-audit diff --provider auth0 --baseline tenant-old.yaml --current tenant-new.yaml

# list rules or explain a single rule in depth
oidc-audit rules
oidc-audit explain OIDC-CLIENT-001
```

## 4. Test lab

- [x] `examples/docker-compose.yml` with a local Keycloak and a deliberately
      misconfigured realm (`examples/bad-realm.json`) plus a clean one
      (`examples/good-realm.json`)
- [x] Clean and misconfigured fixtures for Keycloak, Auth0 (JSON & YAML),
      and Microsoft Entra ID (v1 & Graph v2)
- [x] Unit tests use only fixture files and mocks — no live network
- [x] Clean fixtures that produce zero findings (false-positive gates)

## 5. Milestones

| Version | Scope | Status |
|---|---|---|
| 0.1 | Offline lint: discovery + JWKS + Keycloak export; text/JSON/SARIF; RFC refs | Done |
| 0.2 | `--issuer` URL fetch (read-only), `diff` mode, `oidc-audit.toml` config | Done |
| 0.3 | Auth0 (`a0deploy` JSON/YAML), Entra ID (v1/v2), offline token audit, `explain`, SSRF hardening, GitHub Action & PyPI release workflow | Done |
| 0.4 | Additional IdP loaders (Okta, authentik), rule docs site | Planned |
| later | Shared `audit-core` package with `jwt-audit` and `webauthn-audit`, Debian packaging | Planned |

## 6. Ideas / extras

- [x] **`explain` / `--explain RULE_ID`** prints the rule rationale, RFC reference, and remediation in the terminal.
- [x] **Composite GitHub Action (`action.yml`)** with SARIF upload to GitHub Code Scanning.
- [x] **Cross-promote the Webcracy Auth Audit Suite**: `jwt-audit`, `oidc-audit`, and `webauthn-audit`.
- [ ] **Score + badge**: an "OIDC hygiene" score per realm, shields.io badge for READMEs.
- [ ] **Rule docs site**: one page per rule (why, RFC section, how to fix in Keycloak / Entra / Auth0).
