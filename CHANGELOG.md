# Changelog

All notable changes to this project will be documented in this file.

## 0.3.0 - 2026-12-29

- Add Auth0 (`--auth0`) loader and client checks supporting `a0deploy` tenant
  JSON/YAML exports (zero mandatory runtime dependencies), client lists, and
  single client objects.
- Add Microsoft Entra ID (`--entra`) loader and client checks supporting both
  v1 Azure AD manifests (`replyUrlsWithType`, `oauth2AllowImplicitFlow`,
  `oauth2AllowIdTokenImplicitFlow`, `allowPublicClient`, `passwordCredentials`)
  and Microsoft Graph v2 manifests (`web`, `spa`, `publicClient`,
  `implicitGrantSettings`, `isFallbackPublicClient`), plus Graph list wrappers.
- Add `--provider keycloak|auth0|entra` to `oidc-audit diff` so regression
  diffing works across all supported IdP exports.
- Add offline sample JWT auditing (`--token` and `--token-file`) using stdlib
  base64/JSON without signature verification, with seven new rules
  (`OIDC-TOK-001` through `OIDC-TOK-007`).
- Add `oidc-audit explain <RULE_ID>` (and top-level `--explain <RULE_ID>`)
  printing rule severity, RFC reference, rationale, and remediation steps.
- Harden `fetching.py` with DNS/IP-level SSRF protection blocking loopback,
  private, link-local/cloud metadata, multicast, unspecified, and IPv4-mapped
  IPv6 addresses for remote issuers across discovery redirects and `jwks_uri`
  (over HTTP and HTTPS), with explicit `--allow-private-ips` opt-out; replace
  runtime `assert` with `ConfigurationError`.
- Add composite GitHub Action (`action.yml`) with SARIF upload to GitHub Code
  Scanning and `.github/workflows/release.yml` for PyPI Trusted Publishing.
- Update CI workflows to `actions/checkout@v7` and `actions/setup-python@v7`,
  and widen `pytest` dev constraint to `>=8.3,<10`.

## 0.2.0 - 2026-10-20

- Add bounded, TLS-verified `lint --issuer` discovery and JWKS fetching.
- Add Keycloak `diff` mode that reports only newly introduced findings.
- Add stable per-client diff identities so export reordering is ignored.
- Add strict `[oidc-audit]` TOML policy configuration.
- Add `--fail-on` (default `low`) so info-level findings no longer fail CI.
- Report Keycloak's realm-wide implicit and password-grant metadata as
  info-level `OIDC-META-010` and `OIDC-META-011`, since only the realm export
  shows which clients enable them.
- Report every wildcard redirect URI, including `*` on its own and relative
  paths such as `/*`, which were previously skipped.
- Fetch and audit an `http://` JWKS on loopback issuers, and stop reporting it
  as `OIDC-META-009`. Plain-HTTP loopback endpoints and keys are accepted only
  when the issuer itself is on loopback; a remote issuer cannot make the audit
  fetch from the machine running it.
- Resolve relative redirect URIs against an absolute client `rootUrl`, so
  `/callback` under an `http://` root is reported as `OIDC-CLIENT-002`.
- Ignore masked client secrets (`**********`) from admin-console exports.
- Apply `OIDC-CLIENT-004` only to clients with the browser (standard) flow.
- Lower `OIDC-META-006` to medium and cite OpenID Connect Discovery §3 for
  `OIDC-META-006` and `OIDC-META-007`.
- Fix the lab: Keycloak 26 imports a realm only from `<realm>-realm.json`.

## 0.1.0 - 2026-10-18

- Add fully offline discovery metadata, JWKS, and Keycloak realm checks.
- Add text, JSON, and SARIF output with stable rule IDs and RFC references.
- Add a local two-realm Keycloak lab and clean false-positive gate.
- Skip Keycloak-managed built-in clients by default, with an explicit opt-in.
- Emit GitHub-compatible numeric security severity scores in SARIF.
- Add a fresh Keycloak 26 realm-export regression fixture.
