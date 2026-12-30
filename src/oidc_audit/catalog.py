"""The public rule catalogue, including normative references, rationale, and remediation."""

from __future__ import annotations

from .models import Rule, Severity


def _r(
    rule_id: str,
    severity: Severity,
    title: str,
    message: str,
    remediation: str,
    reference: str,
    rationale: str,
    reference_url: str | None = None,
) -> Rule:
    if reference_url is None:
        rfc, section = reference.split(" §", 1)
        reference_url = f"https://www.rfc-editor.org/rfc/{rfc.lower()}.html#section-{section}"
    return Rule(rule_id, severity, title, message, remediation, reference, reference_url, rationale)


OIDC_DISCOVERY_METADATA = (
    "https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata"
)


RULES = {
    rule.id: rule
    for rule in (
        _r(
            "OIDC-META-001",
            Severity.HIGH,
            "Issuer mismatch",
            "The metadata issuer does not match the expected issuer.",
            "Publish metadata under the exact issuer URL and configure clients "
            "to require that value.",
            "RFC8414 §3.3",
            "RFC 8414 requires the metadata issuer value to match the exact URL from which the "
            "document was retrieved. A mismatch breaks issuer identification and can facilitate "
            "mix-up attacks or cause clients to validate tokens against the wrong authority.",
        ),
        _r(
            "OIDC-META-002",
            Severity.HIGH,
            "Insecure endpoint",
            "An advertised endpoint does not use HTTPS.",
            "Serve authorization-server endpoints over HTTPS; only loopback "
            "development endpoints are exempted by this audit.",
            "RFC8414 §3.1",
            "OAuth 2.0 and OpenID Connect endpoints carry authorization codes, tokens, and "
            "credentials. Plain HTTP exposes them to passive interception and active tampering "
            "by any on-path network attacker.",
        ),
        _r(
            "OIDC-META-003",
            Severity.MEDIUM,
            "Implicit flow advertised",
            "A response type that issues an access token from the authorization "
            "endpoint is advertised.",
            "Disable implicit and hybrid response types that include token; use "
            "authorization code with PKCE.",
            "RFC9700 §2.1.2",
            "The implicit grant returns access tokens directly in the browser redirect URI "
            "fragment, exposing them to browser history, referrer headers, open redirectors, "
            "and token injection without sender constraint or client authentication.",
        ),
        _r(
            "OIDC-META-004",
            Severity.HIGH,
            "Password grant advertised",
            "The resource owner password credentials grant is advertised.",
            "Disable the password grant and use a redirect-based authorization code flow.",
            "RFC9700 §2.4",
            "The resource owner password credentials grant requires clients to collect raw user "
            "passwords, expanding the attack surface for credential theft and bypassing phishing-"
            "resistant MFA, SSO, and consent flows.",
        ),
        _r(
            "OIDC-META-005",
            Severity.HIGH,
            "Strong PKCE support not advertised",
            "The metadata does not advertise S256 PKCE support.",
            "Enable PKCE with S256 and advertise it in code_challenge_methods_supported.",
            "RFC9700 §2.1.1",
            "PKCE with the S256 challenge method binds an authorization code to the client "
            "instance that initiated the flow, preventing authorization code interception and "
            "CSRF injection attacks. The plain method offers no protection when an attacker can "
            "observe the authorization request.",
        ),
        _r(
            "OIDC-META-006",
            Severity.MEDIUM,
            "Unsigned ID tokens advertised",
            "The none ID-token signing algorithm is advertised. OpenID Connect allows "
            "this only for response types that return no ID token from the "
            "authorization endpoint.",
            "Remove none unless it is required, and confirm that no client can "
            "receive an unsigned ID token from the authorization endpoint.",
            "OIDC Discovery §3",
            "Advertising alg=none signals support for unsigned ID tokens. If a relying party "
            "accepts alg=none or misconfigures token verification, an attacker can forge "
            "arbitrary identity assertions without possessing any signing key.",
            OIDC_DISCOVERY_METADATA,
        ),
        _r(
            "OIDC-META-007",
            Severity.HIGH,
            "Only symmetric ID-token signing advertised",
            "All advertised ID-token signing algorithms use shared secrets, so RS256 "
            "is missing although OpenID Connect requires it.",
            "Advertise RS256, and prefer an asymmetric algorithm for ID tokens.",
            "OIDC Discovery §3",
            "Symmetric HMAC algorithms (HS256/HS384/HS512) use the same secret for signing and "
            "verification, allowing any party with the verification secret to forge tokens. "
            "OpenID Connect Discovery also mandates RS256 support for interoperability.",
            OIDC_DISCOVERY_METADATA,
        ),
        _r(
            "OIDC-META-008",
            Severity.INFO,
            "PAR not advertised",
            "No pushed authorization request endpoint is advertised.",
            "Consider enabling PAR and advertising pushed_authorization_request_endpoint.",
            "RFC9126 §2",
            "Pushed Authorization Requests (PAR) move authorization parameters from browser "
            "redirects to a direct, authenticated back-channel POST, preventing parameter "
            "tampering, leakage through browser history, and request URI spoofing.",
        ),
        _r(
            "OIDC-META-009",
            Severity.HIGH,
            "JWKS URI missing or insecure",
            "jwks_uri is missing or does not use HTTPS.",
            "Publish the public JWK Set at an HTTPS URL in jwks_uri.",
            "RFC8414 §2",
            "Clients rely on jwks_uri to retrieve the provider's public signing keys. If the "
            "URI is absent or served over plain HTTP, an on-path attacker can substitute rogue "
            "keys and forge valid signatures for any user.",
        ),
        _r(
            "OIDC-META-010",
            Severity.INFO,
            "Implicit response types advertised by Keycloak",
            "Keycloak advertises token-issuing response types for every realm; whether "
            "a client can use them is a per-client setting.",
            "Audit the realm export with --keycloak; OIDC-CLIENT-005 reports any "
            "client that has the implicit flow enabled.",
            "RFC9700 §2.1.2",
            "Keycloak includes implicit response types in realm discovery metadata regardless "
            "of individual client settings. Inspecting the realm export is necessary to confirm "
            "no client actually permits the implicit flow.",
        ),
        _r(
            "OIDC-META-011",
            Severity.INFO,
            "Password grant advertised by Keycloak",
            "Keycloak advertises the password grant for every realm; whether a client "
            "can use it is a per-client setting.",
            "Audit the realm export with --keycloak; OIDC-CLIENT-006 reports any "
            "client that has direct access grants enabled.",
            "RFC9700 §2.4",
            "Keycloak includes password in grant_types_supported for every realm even when all "
            "clients disable direct access grants. Auditing the realm export verifies per-client "
            "enforcement.",
        ),
        _r(
            "OIDC-KEY-001",
            Severity.CRITICAL,
            "Private key material published",
            "A published JWK contains private-key parameters.",
            "Rotate the affected key immediately and publish only its public parameters.",
            "RFC7517 §9.2",
            "Publishing private key components (d, p, q, dp, dq, qi, oth) in a public JWKS "
            "endpoint hands every observer the ability to sign arbitrary tokens and impersonate "
            "any user or service trusted by the issuer.",
        ),
        _r(
            "OIDC-KEY-002",
            Severity.CRITICAL,
            "Shared-secret key published",
            "A symmetric oct key appears in the published JWK Set.",
            "Remove and rotate the shared secret; publish asymmetric public keys only.",
            "RFC7518 §6.4",
            "An oct JWK represents a symmetric secret key. Exposing it in a public JWKS allows "
            "any attacker to compute valid HMAC signatures or decrypt protected payloads.",
        ),
        _r(
            "OIDC-KEY-003",
            Severity.HIGH,
            "Weak RSA key",
            "An RSA key has a modulus shorter than 2048 bits.",
            "Generate and rotate to an RSA key of at least 2048 bits.",
            "RFC7518 §3.3",
            "RFC 7518 mandates a minimum RSA modulus size of 2048 bits for RSASSA-PKCS1-v1_5 "
            "and RSASSA-PSS signatures. Shorter moduli provide inadequate cryptographic margin "
            "against factorization.",
        ),
        _r(
            "OIDC-KEY-004",
            Severity.HIGH,
            "Non-standard EC curve",
            "An EC key uses a curve outside the JWA registered curves.",
            "Use P-256, P-384, or P-521 for an EC JWK.",
            "RFC7518 §6.2.1.1",
            "Non-standard or legacy elliptic curves may lack security review or consistent "
            "implementation across OIDC libraries, leading to verification failures or subtle "
            "cryptographic weaknesses.",
        ),
        _r(
            "OIDC-KEY-005",
            Severity.MEDIUM,
            "Key ID missing",
            "A published JWK has no non-empty kid.",
            "Assign every published key a stable, unique kid to support safe rotation.",
            "RFC7517 §4.5",
            "Without a kid parameter, relying parties cannot deterministically select the right "
            "key during key rotation, forcing fallback heuristics that increase downtime and "
            "signature verification bugs.",
        ),
        _r(
            "OIDC-KEY-006",
            Severity.HIGH,
            "Duplicate key ID",
            "More than one published JWK uses the same kid.",
            "Give each key in the JWK Set a distinct kid.",
            "RFC7517 §4.5",
            "Duplicate kid values create ambiguity when verifying tokens, which can break "
            "verification or allow unexpected key selection across different JWT libraries.",
        ),
        _r(
            "OIDC-KEY-007",
            Severity.LOW,
            "Key use missing",
            "A published JWK has no use or key_ops declaration.",
            "Declare the intended signing or encryption use for the key.",
            "RFC7517 §4.2",
            "Explicitly marking whether a key is intended for signature (sig) or encryption "
            "(enc) prevents cross-protocol key reuse where a signing key is mistakenly used for "
            "encryption or vice versa.",
        ),
        _r(
            "OIDC-KEY-008",
            Severity.LOW,
            "Key algorithm missing",
            "A published JWK has no alg declaration.",
            "Declare the algorithm intended for the key.",
            "RFC7517 §4.4",
            "Binding a published JWK to an explicit alg reduces the risk of algorithm confusion "
            "attacks where a verifier accepts a different algorithm than the issuer intended.",
        ),
        _r(
            "OIDC-CLIENT-001",
            Severity.CRITICAL,
            "Wildcard redirect URI",
            "A client redirect URI contains a wildcard.",
            "Register every redirect URI explicitly and require exact matching.",
            "RFC9700 §2.1",
            "Wildcard redirect URIs allow attackers to redirect authorization codes or tokens "
            "to open redirectors, user-controlled subpaths, or attacker-controlled subdomains "
            "within the wildcard pattern.",
        ),
        _r(
            "OIDC-CLIENT-002",
            Severity.HIGH,
            "Insecure redirect URI",
            "A non-loopback client redirect URI uses HTTP.",
            "Use HTTPS redirect URIs outside native-app loopback callbacks.",
            "RFC8252 §7.3",
            "Redirecting authorization responses over plain HTTP exposes authorization codes "
            "and state parameters in cleartext on the network, enabling session hijacking and "
            "token theft.",
        ),
        _r(
            "OIDC-CLIENT-003",
            Severity.MEDIUM,
            "Localhost redirect in production",
            "A production client redirects to localhost or a loopback address.",
            "Remove development redirect URIs from production clients.",
            "RFC9700 §2.1",
            "Leaving development localhost callbacks on a production web client lets a local "
            "unprivileged process or malicious local listener capture authorization codes "
            "intended for the production application.",
        ),
        _r(
            "OIDC-CLIENT-004",
            Severity.HIGH,
            "Public client does not enforce S256 PKCE",
            "A public client does not require the S256 PKCE method.",
            "Enforce PKCE with S256 (Keycloak: set pkce.code.challenge.method=S256; "
            "Auth0: enable oidc_conformant and avoid token_endpoint_auth_method=none on "
            "confidential web apps).",
            "RFC9700 §2.1.1",
            "Public clients cannot keep a client secret confidential. Without S256 PKCE "
            "enforcement, any party that intercepts an authorization code can exchange it at "
            "the token endpoint for access and refresh tokens.",
        ),
        _r(
            "OIDC-CLIENT-005",
            Severity.HIGH,
            "Implicit flow enabled",
            "A client has the implicit flow enabled.",
            "Disable implicit flow (Keycloak: implicitFlowEnabled=false; Auth0: remove "
            "implicit from grant_types; Entra ID: disable implicitGrantSettings / "
            "oauth2AllowImplicitFlow) and use authorization code with PKCE.",
            "RFC9700 §2.1.2",
            "Issuing tokens directly from the authorization endpoint leaks bearer tokens into "
            "browser history, proxies, and scripts, and lacks token endpoint authentication "
            "and PKCE binding.",
        ),
        _r(
            "OIDC-CLIENT-006",
            Severity.HIGH,
            "Direct access grants enabled",
            "A client has the password grant or legacy public-client fallback enabled.",
            "Disable password grants (Keycloak: directAccessGrantsEnabled=false; Auth0: "
            "remove password and password-realm grants; Entra ID: set "
            "isFallbackPublicClient=false) and use a redirect-based flow.",
            "RFC9700 §2.4",
            "Direct password grants expose user credentials to the client application, "
            "undermine phishing-resistant MFA, and increase credential-stuffing exposure.",
        ),
        _r(
            "OIDC-CLIENT-007",
            Severity.MEDIUM,
            "Long access-token lifetime",
            "A client's effective access-token lifetime exceeds the configured maximum.",
            "Reduce the realm, API, or client access-token lifetime to limit replay impact.",
            "RFC9700 §2.2.1",
            "Bearer access tokens are typically validated statelessly and cannot be easily "
            "revoked. Shorter lifetimes shrink the window in which a leaked token can be "
            "replayed against resource servers.",
        ),
        _r(
            "OIDC-CLIENT-008",
            Severity.HIGH,
            "Refresh-token rotation disabled",
            "A public client can receive refresh tokens without refresh-token rotation.",
            "Enable refresh-token rotation (Keycloak: revokeRefreshToken=true; Auth0: "
            "refresh_token.rotation_type=rotating) with reuse detection.",
            "RFC9700 §2.2.2",
            "Public clients have no client secret to protect refresh tokens at the token "
            "endpoint. Rotating refresh tokens on every use allows the IdP to detect replay "
            "of a stolen refresh token and revoke the entire session family.",
        ),
        _r(
            "OIDC-CLIENT-009",
            Severity.MEDIUM,
            "Client secret present in export",
            "The client export contains embedded client secret material.",
            "Treat the export as sensitive, redact secrets before committing or sharing, "
            "and prefer secret-free exports or placeholder variables.",
            "RFC6749 §2.3.1",
            "Client secrets stored in version control, CI artifacts, or shared exports can be "
            "harvested to impersonate confidential clients at the token endpoint.",
        ),
        _r(
            "OIDC-TOK-001",
            Severity.CRITICAL,
            "Unsigned token",
            "The sample token uses alg=none, omits alg, or has an empty signature.",
            "Configure the issuer to sign all tokens with an asymmetric algorithm such as "
            "RS256 or ES256 and reject unsigned tokens in every relying party.",
            "RFC8725 §3.2",
            "An unsigned JWT provides zero cryptographic integrity or authenticity. Any "
            "attacker can alter claims such as sub, aud, or roles and present the forged "
            "token to relying parties.",
        ),
        _r(
            "OIDC-TOK-002",
            Severity.HIGH,
            "Token algorithm not advertised by IdP",
            "The sample token's signing algorithm is not listed in the provider's "
            "id_token_signing_alg_values_supported metadata.",
            "Align token signing configuration with the algorithms advertised in the "
            "provider's discovery document and restrict verifiers to an explicit allowlist.",
            "RFC8725 §3.1",
            "Tokens signed with an algorithm outside the provider's advertised set indicate "
            "configuration drift, a rogue issuer, or a potential algorithm-confusion vector "
            "such as substituting HS256 for RS256.",
        ),
        _r(
            "OIDC-TOK-003",
            Severity.HIGH,
            "Missing expiration claim",
            "The sample token does not contain a valid numeric exp claim.",
            "Ensure every issued ID token and access token includes an exp claim with a "
            "short, bounded expiration timestamp.",
            "RFC7519 §4.1.4",
            "Without an exp claim, a captured token remains valid indefinitely unless "
            "explicitly revoked on every resource server.",
        ),
        _r(
            "OIDC-TOK-004",
            Severity.HIGH,
            "Missing issuer claim",
            "The sample token does not contain a non-empty iss claim.",
            "Include the exact provider issuer URL in the iss claim and require relying "
            "parties to validate it strictly.",
            "RFC7519 §4.1.1",
            "The iss claim identifies the authorization server that minted the token. Omitting "
            "it prevents verifiers from binding tokens to the intended tenant or provider.",
        ),
        _r(
            "OIDC-TOK-005",
            Severity.HIGH,
            "Missing audience claim",
            "The sample token does not contain a non-empty aud claim.",
            "Set aud to the specific client or resource server identifier intended to "
            "consume the token, and validate it on every verifier.",
            "RFC7519 §4.1.3",
            "Without a specific audience claim, a token minted for one application or API can "
            "be replayed against a different service trusting the same issuer (confused "
            "deputy / token replay).",
        ),
        _r(
            "OIDC-TOK-006",
            Severity.HIGH,
            "Token issuer mismatch",
            "The sample token's iss claim does not match the expected provider issuer.",
            "Verify that the token was issued by the audited provider and that discovery "
            "issuer and token iss values match byte-for-byte.",
            "RFC8725 §3.8",
            "An issuer mismatch between discovery metadata and issued tokens signals a "
            "misconfigured external URL, proxy rewrite bug, or cross-tenant token mix-up.",
        ),
        _r(
            "OIDC-TOK-007",
            Severity.MEDIUM,
            "Long token lifetime",
            "The sample token's lifetime (exp - iat) exceeds the configured maximum.",
            "Reduce token TTL in the identity provider configuration to limit the replay "
            "window of compromised bearer tokens.",
            "RFC9700 §2.2.1",
            "Long-lived bearer tokens amplify the blast radius of credential leakage, XSS, "
            "or log exposure because stateless verification honors the token until exp.",
        ),
        _r(
            "OIDC-TOK-008",
            Severity.LOW,
            "Token lifetime cannot be checked",
            "The sample token's iat claim is missing, is not a usable number, or is not "
            "earlier than exp.",
            "Include a numeric iat claim in every issued token and set exp after it.",
            "RFC7519 §4.1.6",
            "Without a consistent issue time, neither this audit nor a verifier can tell how "
            "long the token was meant to live or limit the age of a token it accepts.",
        ),
    )
}
