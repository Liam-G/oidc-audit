# oidc-audit

`oidc-audit` is an offline-first OAuth 2.0 and OpenID Connect configuration
linter. It audits provider metadata, published JSON Web Keys, client exports
from **Keycloak**, **Auth0**, and **Microsoft Entra ID (Azure AD)**, and
offline sample JWTs against current security guidance (RFC 9700, RFC 8725,
RFC 8414, RFC 7517/7518), then emits text, JSON, or SARIF for humans and CI.

It never writes input values, client secrets, raw tokens, or private key
material into reports. Local-file auditing is fully offline with zero mandatory
third-party runtime dependencies on Python 3.11+; URL mode performs bounded,
SSRF-hardened, read-only GET requests for discovery metadata and its advertised
JWKS.

## Quick start

Requires Python 3.10 or newer. The package is not on PyPI yet; install it from the
release tag:

```console
python -m pip install "git+https://github.com/Liam-G/oidc-audit@v0.3.2"
```

The examples below use files from this repository:

```console
git clone https://github.com/Liam-G/oidc-audit && cd oidc-audit

# Keycloak realm export
oidc-audit lint --keycloak examples/bad-realm.json
echo $?  # 2: findings were reported
oidc-audit lint --keycloak examples/good-realm.json
echo $?  # 0: clean

# Auth0 a0deploy tenant export (JSON or YAML), client list, or single client
oidc-audit lint --auth0 examples/bad-auth0.json
oidc-audit lint --auth0 examples/good-auth0.json

# Microsoft Entra ID (Azure AD) v1 or Microsoft Graph v2 app manifest
oidc-audit lint --entra examples/bad-entra.json
oidc-audit lint --entra examples/good-entra.json
```

YAML exports are read by a small built-in parser that rejects syntax it does not
support, such as block strings and anchors. Install PyYAML (the `yaml` extra) to
read those files.

Audit multiple artifacts together and create a SARIF report:

```console
oidc-audit lint \
  --discovery tests/fixtures/bad-discovery.json \
  --expected-issuer https://login.example.test/realms/bad \
  --jwks tests/fixtures/bad-jwks.json \
  --keycloak examples/bad-realm.json \
  --format sarif --output oidc-audit.sarif
```

## Offline sample token audit

Inspect a sample ID token or access token offline (compact 3-part JWS decoded
using stdlib base64/JSON, without signature verification) either standalone or
alongside `--discovery` / `--issuer`:

```console
oidc-audit lint \
  --discovery tests/fixtures/good-discovery.json \
  --token-file sample.jwt

# Or pass a token directly on the CLI (reported under redacted source <cli-token>)
oidc-audit lint --token "$SAMPLE_JWT" --max-access-token-lifetime 900
```

Checks include `alg=none` or unsigned tokens (`OIDC-TOK-001`), signing
algorithm mismatch against `id_token_signing_alg_values_supported`
(`OIDC-TOK-002`), missing `exp`/`iss`/`aud` claims (`OIDC-TOK-003`..`005`),
issuer mismatch (`OIDC-TOK-006`), excessive token lifetime
(`OIDC-TOK-007`), and a lifetime that cannot be checked (`OIDC-TOK-008`).

## Live issuer discovery (read-only & SSRF-hardened)

Audit a live issuer using only its public metadata and keys:

```console
oidc-audit lint --issuer https://login.example.test/realms/main
```

- The issuer and its `jwks_uri` must use HTTPS. Plain HTTP is accepted only
  when the initial issuer is on `localhost` or a loopback address.
- TLS verification is always enabled, responses are limited to 2 MiB, redirects
  are capped at 3, and HTTPS redirects cannot downgrade to HTTP.
- **SSRF protection**: for remote (non-loopback) issuers, resolved DNS
  addresses are checked before every connection and redirect (for both
  discovery and `jwks_uri`, over HTTP and HTTPS). Loopback, private RFC 1918 /
  ULA, link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), multicast,
  unspecified, and IPv4-mapped IPv6 restricted addresses are blocked by
  default. Pass `--allow-private-ips` (or set `allow-private-ips = true` in
  `oidc-audit.toml`) only when intentionally auditing an internal corporate
  IdP on a private network. The request then goes to the address that was checked,
  not to a second DNS answer.

Keycloak advertises the implicit response types and the password grant for
every realm, whatever its clients allow. For a Keycloak issuer (a path ending
in `/realms/<name>`) these are reported as info-level findings `OIDC-META-010`
and `OIDC-META-011`; audit a realm export with `--keycloak` to see which
clients actually enable them.

## Diff mode

Compare a committed baseline export with a new export and report only newly
introduced findings (supports `keycloak`, `auth0`, and `entra`):

```console
oidc-audit diff \
  --baseline realm-baseline.json \
  --current realm-current.json \
  --format sarif --output oidc-regressions.sarif

oidc-audit diff \
  --provider auth0 \
  --baseline tenant-baseline.yaml \
  --current tenant-current.yaml
```

Existing findings do not fail the diff. A newly introduced finding returns
exit code `2`. Client-based identities prevent array reordering from appearing
as configuration drift.

## Listing and explaining rules

List every check and its normative RFC reference:

```console
oidc-audit rules
```

Show detailed rationale, RFC reference, and concrete remediation steps for any
rule (accepts both subcommand and top-level flag):

```console
oidc-audit explain OIDC-CLIENT-001
oidc-audit explain OIDC-TOK-001 --format json
oidc-audit --explain OIDC-META-005
```

## GitHub Action

Use the bundled composite action in CI to gate OIDC configurations and upload
SARIF results directly to GitHub Code Scanning:

```yaml
name: OIDC Audit

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  oidc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Liam-G/oidc-audit@v0.3.2
        with:
          keycloak: examples/good-realm.json
          format: sarif
          output: oidc-audit.sarif
          fail-on: medium
          upload-sarif: "true"
```

The action supports `keycloak`, `auth0`, `entra`, `discovery`, `jwks`,
`issuer`, `token-file`, and `mode: diff` (`baseline`, `current`, `provider`).
Without `fail-on`, the `config` file decides, and without either the threshold is `low`.

## Exit codes & policy configuration

| Code | Meaning |
|---:|---|
| `0` | No reported finding is at or above the `--fail-on` severity. |
| `1` | The command or input was invalid, or an operational error occurred. A file that is not the kind of export the option expects is an error, not a clean result. |
| `2` | At least one reported finding is at or above the `--fail-on` severity. |

`--fail-on` defaults to `low`, so info-level findings are reported without
failing CI; use `--fail-on info` to fail on those too. `--min-severity` controls
which findings are reported at all, and repeated `--disable RULE_ID` options
record reviewed exceptions. The default maximum access-token lifetime is 900
seconds; change it with `--max-access-token-lifetime`.

Shared policy can be stored in TOML and used by both `lint` and `diff`:

```toml
[oidc-audit]
format = "sarif"
min-severity = "medium"
fail-on = "medium"
disable = ["OIDC-META-008"]
max-access-token-lifetime = 900
include-keycloak-builtins = false
timeout = 10.0
allow-private-ips = false
```

```console
oidc-audit lint --config oidc-audit.toml --issuer https://login.example.test/realms/main
```

Explicit CLI options override their config-file equivalents. Repeated
`--disable` options are combined with configured exceptions.

Keycloak-managed clients (`account`, `account-console`, `admin-cli`, `broker`,
`realm-management`, and `security-admin-console`) are skipped by default.
Use `--include-keycloak-builtins` only when deliberately auditing Keycloak's
own internal client registrations. Every wildcard redirect URI on any other
client is reported, including `*` on its own and relative paths such as `/*`,
which Keycloak resolves against the client's root URL.

## Local Keycloak lab

The examples contain a deliberately vulnerable realm and a clean realm:

```console
docker compose -f examples/docker-compose.yml up -d
```

Keycloak then listens only on `127.0.0.1:8080` and imports two realms,
`good-realm` and `bad-realm`. Keycloak requires each import file to be named
`<realm>-realm.json`, which the compose file handles. The bundled credentials
are for this disposable local lab only.

Audit both realms through their live metadata:

```console
oidc-audit lint --issuer http://127.0.0.1:8080/realms/good-realm
oidc-audit lint --issuer http://127.0.0.1:8080/realms/bad-realm
```

Live metadata cannot show per-client settings, so both realms report the same
info-level Keycloak findings. The difference between them shows up in their
exports: `oidc-audit lint --keycloak examples/bad-realm.json`.

## Webcracy Auth Audit Suite

`oidc-audit` is part of the **Webcracy Auth Audit Suite** — offline-first,
CI-ready security linters that exit with `2` for findings, keep secrets out of
reports, and write SARIF 2.1.0:

- **[jwt-audit](https://github.com/Liam-G/jwt-audit)** — Static and runtime JWT
  security auditor (algorithms, claims, key confusion, and verifier checks).
- **[oidc-audit](https://github.com/Liam-G/oidc-audit)** — OAuth 2.0 and OpenID
  Connect metadata, JWKS, Keycloak / Auth0 / Entra ID export, and sample token
  auditor.
- **[webauthn-audit](https://github.com/Liam-G/webauthn-audit)** — WebAuthn and
  passkey options, credential response, CBOR attestation, and ceremony auditor.

## Scope

Version 0.3 supports offline discovery, JWKS, Keycloak, Auth0, and Microsoft
Entra ID exports, offline sample JWT auditing, SSRF-hardened read-only issuer
discovery, and regression diffing. It does not attempt authentication, dynamic
client registration, token issuance, or active security probing. See
[PLAN.md](PLAN.md) for the roadmap.
