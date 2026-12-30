"""Client registration checks for Keycloak, Auth0, and Microsoft Entra ID exports."""

from __future__ import annotations

import math
import re
import sys
from typing import Any

from ..catalog import RULES
from ..loaders import ConfigurationError
from ..models import Finding
from ..urls import is_loopback, split_url

KEYCLOAK_BUILTIN_CLIENT_IDS = frozenset(
    {
        "account",
        "account-console",
        "admin-cli",
        "broker",
        "realm-management",
        "security-admin-console",
    }
)

AUTH0_PASSWORD_GRANTS = frozenset(
    {
        "password",
        "http://auth0.com/oauth/grant-type/password-realm",
    }
)

AUTH0_CLIENT_KEYS = frozenset(
    {
        "client_id",
        "callbacks",
        "grant_types",
        "app_type",
        "token_endpoint_auth_method",
        "client_secret",
        "jwt_configuration",
        "refresh_token",
    }
)

ENTRA_APP_KEYS = frozenset(
    {
        "allowPublicClient",
        "appId",
        "displayName",
        "identifierUris",
        "isFallbackPublicClient",
        "oauth2AllowIdTokenImplicitFlow",
        "oauth2AllowImplicitFlow",
        "passwordCredentials",
        "publicClient",
        "replyUrls",
        "replyUrlsWithType",
        "signInAudience",
        "spa",
        "web",
    }
)

PRODUCTION_MARKERS = frozenset(
    {
        "prod",
        "production",
        "env:prod",
        "env:production",
        "environment:prod",
        "environment:production",
    }
)

TIMESPAN_PATTERN = re.compile(r"^(?:(\d{1,9})\.)?(\d{1,2}):(\d{2}):(\d{2})$", re.ASCII)


def _object(value: Any, source: str, path: str) -> dict[str, Any]:
    """An optional object. Anything else is an error: skipping it would hide findings."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigurationError(f"{source}: {path} must be an object")
    return value


def _objects(value: Any, source: str, path: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigurationError(f"{source}: {path} must be an array")
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise ConfigurationError(f"{source}: {path}[{index}] must be an object")
    return value


def _strings(value: Any, source: str, path: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigurationError(f"{source}: {path} must be an array of strings")
    return value


def _env_is_production(marker: Any) -> bool:
    return isinstance(marker, str) and marker.strip().lower() in PRODUCTION_MARKERS


def _is_production(realm: dict[str, Any]) -> bool:
    attributes = realm.get("attributes", {})
    marker = attributes.get("environment") if isinstance(attributes, dict) else None
    return _env_is_production(marker)


def _resolve_redirect(redirect: str, root_url: Any) -> str:
    """Keycloak resolves a relative redirect URI against the client's root URL;
    without an absolute one it stays on Keycloak's own origin."""
    parsed = split_url(redirect)
    if parsed is None or parsed.scheme or parsed.netloc or not isinstance(root_url, str):
        return redirect
    root = split_url(root_url)
    if root is None or root.scheme not in {"http", "https"}:
        return redirect
    return root_url.rstrip("/") + "/" + redirect.lstrip("/")


def _seconds(value: Any, source: str, path: str, *, minimum: int = 0) -> int | None:
    """Read a lifetime. One that cannot be read is an error, or it would pass unchecked."""
    if value is None or value == "":
        return None
    seconds = _parse_seconds(value)
    if seconds is None or seconds < minimum:
        raise ConfigurationError(f"{source}: {path} must be a number of seconds")
    return seconds


def _parse_seconds(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, float) and not math.isnan(value):
        return int(value) if math.isfinite(value) else sys.maxsize
    if isinstance(value, str):
        text = value.strip()
        if re.fullmatch(r"\+?[0-9]+|-1", text):
            # int() refuses very long strings; any of them is far over every limit.
            return int(text) if len(text) <= 1000 else sys.maxsize
        match = TIMESPAN_PATTERN.match(text)
        if match:
            days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
            return days * 86400 + hours * 3600 + minutes * 60 + seconds
    return None


def _keycloak_session_lifetime(
    realm: dict[str, Any], attributes: dict[str, Any], source: str, path: str
) -> int:
    """How long an access token with lifespan -1 is valid: until the session has to end."""

    def positive(container: dict[str, Any], key: str, location: str) -> int:
        # Keycloak writes 0 or -1 for "not set".
        return max(_seconds(container.get(key), source, location, minimum=-1) or 0, 0)

    session = positive(realm, "ssoSessionMaxLifespan", "$.ssoSessionMaxLifespan") or 36000
    session = max(
        session,
        positive(realm, "ssoSessionMaxLifespanRememberMe", "$.ssoSessionMaxLifespanRememberMe"),
    )
    client_session = positive(
        attributes, "client.session.max.lifespan", f"{path}.attributes.client.session.max.lifespan"
    ) or positive(realm, "clientSessionMaxLifespan", "$.clientSessionMaxLifespan")
    return min(session, client_session or session)


def _is_embedded_secret(value: Any) -> bool:
    """Detect literal secret material while ignoring masked asterisks and deploy placeholders."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped or not stripped.strip("*"):
        return False
    if (stripped.startswith("##") and stripped.endswith("##")) or (
        stripped.startswith("@@") and stripped.endswith("@@")
    ):
        return False
    return True


def _check_redirect_uri(
    findings: list[Finding],
    *,
    source: str,
    redirect_path: str,
    redirect: str,
    resolved: str,
    production: bool,
    client_identity: str,
) -> None:
    parsed = split_url(resolved)
    if "*" in redirect:
        findings.append(
            Finding(
                RULES["OIDC-CLIENT-001"],
                source,
                redirect_path,
                identity=f"{client_identity}:redirect:{redirect}",
            )
        )
    if parsed is None:
        findings.append(
            Finding(
                RULES["OIDC-CLIENT-002"],
                source,
                redirect_path,
                "A client redirect URI cannot be parsed as a URL.",
                identity=f"{client_identity}:redirect:{redirect}",
            )
        )
        return
    loopback = is_loopback(parsed.hostname)
    if parsed.scheme == "http" and not loopback:
        findings.append(
            Finding(
                RULES["OIDC-CLIENT-002"],
                source,
                redirect_path,
                identity=f"{client_identity}:redirect:{redirect}",
            )
        )
    if production and loopback:
        findings.append(
            Finding(
                RULES["OIDC-CLIENT-003"],
                source,
                redirect_path,
                identity=f"{client_identity}:redirect:{redirect}",
            )
        )


def audit_keycloak(
    realm: dict[str, Any],
    source: str,
    max_access_token_lifetime: int = 900,
    *,
    include_builtin_clients: bool = False,
) -> list[Finding]:
    if not isinstance(realm.get("clients"), list):
        raise ConfigurationError(
            f"{source} is not a Keycloak realm export with clients: it has no clients array"
        )
    clients = _objects(realm["clients"], source, "$.clients")
    findings: list[Finding] = []
    production = _is_production(realm)
    realm_lifetime = _seconds(
        realm.get("accessTokenLifespan"), source, "$.accessTokenLifespan", minimum=-1
    )
    if realm_lifetime is None:
        realm_lifetime = 300
    rotate_refresh = realm.get("revokeRefreshToken") is True
    for index, client in enumerate(clients):
        path = f"$.clients[{index}]"
        raw_client_id = client.get("clientId")
        if (
            not include_builtin_clients
            and isinstance(raw_client_id, str)
            and raw_client_id in KEYCLOAK_BUILTIN_CLIENT_IDS
        ):
            continue
        client_identity = raw_client_id if isinstance(raw_client_id, str) else f"index:{index}"
        attributes = _object(client.get("attributes"), source, f"{path}.attributes")
        redirects = _strings(client.get("redirectUris"), source, f"{path}.redirectUris")
        for redirect_index, redirect in enumerate(redirects):
            _check_redirect_uri(
                findings,
                source=source,
                redirect_path=f"{path}.redirectUris[{redirect_index}]",
                redirect=redirect,
                resolved=_resolve_redirect(redirect, client.get("rootUrl")),
                production=production,
                client_identity=client_identity,
            )
        public = client.get("publicClient") is True
        browser_flow = client.get("standardFlowEnabled", True) is True
        if public and browser_flow and attributes.get("pkce.code.challenge.method") != "S256":
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-004"],
                    source,
                    f"{path}.attributes.pkce.code.challenge.method",
                    identity=client_identity,
                )
            )
        if client.get("implicitFlowEnabled") is True:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-005"],
                    source,
                    f"{path}.implicitFlowEnabled",
                    identity=client_identity,
                )
            )
        if client.get("directAccessGrantsEnabled") is True:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-006"],
                    source,
                    f"{path}.directAccessGrantsEnabled",
                    identity=client_identity,
                )
            )
        lifetime = _seconds(
            attributes.get("access.token.lifespan"),
            source,
            f"{path}.attributes.access.token.lifespan",
            minimum=-1,
        )
        if lifetime is None:
            lifetime = realm_lifetime
        if lifetime == -1:
            lifetime = _keycloak_session_lifetime(realm, attributes, source, path)
        if lifetime > max_access_token_lifetime:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-007"],
                    source,
                    f"{path}.attributes.access.token.lifespan",
                    f"Effective access-token lifetime is {lifetime} seconds; "
                    f"configured maximum is {max_access_token_lifetime} seconds.",
                    identity=client_identity,
                )
            )
        scopes = _strings(client.get("defaultClientScopes"), source, f"{path}.defaultClientScopes")
        can_refresh = browser_flow or "offline_access" in scopes
        if public and can_refresh and not rotate_refresh:
            findings.append(
                Finding(RULES["OIDC-CLIENT-008"], source, path, identity=client_identity)
            )
        secret = client.get("secret")
        # Admin-console partial exports replace secrets with asterisks.
        if isinstance(secret, str) and secret.strip("*"):
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-009"],
                    source,
                    f"{path}.secret",
                    identity=client_identity,
                )
            )
    return findings


def _auth0_is_production(document: dict[str, Any]) -> bool:
    if _env_is_production(document.get("environment")):
        return True
    tenant = document.get("tenant")
    if isinstance(tenant, dict):
        if _env_is_production(tenant.get("environment")) or _env_is_production(tenant.get("tag")):
            return True
    return False


def audit_auth0(
    document: Any,
    source: str,
    max_access_token_lifetime: int = 900,
) -> list[Finding]:
    """Audit an Auth0 a0deploy tenant export (JSON/YAML), client list, or single client object."""
    production = False
    resource_servers: list[dict[str, Any]] = []
    if isinstance(document, list):
        clients = _objects(document, source, "$")
        indexed = True
        prefix = "$"
    elif isinstance(document, dict):
        production = _auth0_is_production(document)
        resource_servers = _objects(document.get("resourceServers"), source, "$.resourceServers")
        if "clients" in document:
            clients = _objects(document["clients"], source, "$.clients")
            indexed = True
            prefix = "$.clients"
        elif AUTH0_CLIENT_KEYS.intersection(document):
            clients = [document]
            indexed = False
            prefix = "$"
        elif "resourceServers" in document:
            clients = []
            indexed = True
            prefix = "$.clients"
        else:
            raise ConfigurationError(
                f"{source} is not an Auth0 export: it has no clients or resourceServers, "
                "and it is not a single client"
            )
    else:
        raise ConfigurationError(
            f"{source}: Auth0 export must be a JSON/YAML object or array of clients"
        )

    findings: list[Finding] = []
    for index, client in enumerate(clients):
        if "name" not in client and not AUTH0_CLIENT_KEYS.intersection(client):
            raise ConfigurationError(f"{source}: {prefix}[{index}] is not an Auth0 client")
        if client.get("global") is True and client.get("name") == "All Applications":
            continue
        path = f"{prefix}[{index}]" if indexed else "$"
        raw_id = client.get("client_id") or client.get("name")
        client_identity = raw_id if isinstance(raw_id, str) and raw_id else f"index:{index}"

        callbacks = _strings(client.get("callbacks"), source, f"{path}.callbacks")
        for cb_index, callback in enumerate(callbacks):
            _check_redirect_uri(
                findings,
                source=source,
                redirect_path=f"{path}.callbacks[{cb_index}]",
                redirect=callback,
                resolved=callback,
                production=production,
                client_identity=client_identity,
            )

        auth_method = client.get("token_endpoint_auth_method")
        app_type = client.get("app_type")
        is_public = auth_method == "none" or (
            app_type in ("spa", "native") and auth_method in (None, "none")
        )
        grants = _strings(client.get("grant_types"), source, f"{path}.grant_types")
        uses_auth_code = "authorization_code" in grants or (not grants and bool(callbacks))
        pkce_method = client.get("code_challenge_method") or client.get(
            "pkce_code_challenge_method"
        )

        if app_type == "regular_web" and auth_method == "none":
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-004"],
                    source,
                    f"{path}.token_endpoint_auth_method",
                    "Regular web client disables client authentication "
                    "(token_endpoint_auth_method=none).",
                    identity=client_identity,
                )
            )
        elif is_public and uses_auth_code:
            if isinstance(pkce_method, str) and pkce_method != "S256":
                findings.append(
                    Finding(
                        RULES["OIDC-CLIENT-004"],
                        source,
                        f"{path}.code_challenge_method",
                        identity=client_identity,
                    )
                )
            elif client.get("oidc_conformant") is not True or client.get("pkce_required") is False:
                findings.append(
                    Finding(
                        RULES["OIDC-CLIENT-004"],
                        source,
                        f"{path}.oidc_conformant",
                        "Public Auth0 client does not enforce OIDC-conformant S256 PKCE.",
                        identity=client_identity,
                    )
                )

        if "implicit" in grants:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-005"],
                    source,
                    f"{path}.grant_types",
                    identity=client_identity,
                )
            )
        if AUTH0_PASSWORD_GRANTS.intersection(grants):
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-006"],
                    source,
                    f"{path}.grant_types",
                    identity=client_identity,
                )
            )

        jwt_config = _object(client.get("jwt_configuration"), source, f"{path}.jwt_configuration")
        jwt_lifetime = _seconds(
            jwt_config.get("lifetime_in_seconds"),
            source,
            f"{path}.jwt_configuration.lifetime_in_seconds",
        )
        client_token_lifetime = _seconds(
            client.get("token_lifetime"), source, f"{path}.token_lifetime"
        )
        if client_token_lifetime is not None and client_token_lifetime > max_access_token_lifetime:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-007"],
                    source,
                    f"{path}.token_lifetime",
                    f"Effective token lifetime is {client_token_lifetime} seconds; "
                    f"configured maximum is {max_access_token_lifetime} seconds.",
                    identity=f"{client_identity}:token_lifetime",
                )
            )
        elif jwt_lifetime is not None and jwt_lifetime > max_access_token_lifetime:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-007"],
                    source,
                    f"{path}.jwt_configuration.lifetime_in_seconds",
                    f"Effective token lifetime is {jwt_lifetime} seconds; "
                    f"configured maximum is {max_access_token_lifetime} seconds.",
                    identity=f"{client_identity}:jwt_lifetime",
                )
            )

        if is_public and "refresh_token" in grants:
            refresh_token = client.get("refresh_token")
            if not isinstance(refresh_token, dict) or refresh_token.get("rotation_type") != (
                "rotating"
            ):
                findings.append(
                    Finding(
                        RULES["OIDC-CLIENT-008"],
                        source,
                        f"{path}.refresh_token",
                        identity=client_identity,
                    )
                )

        if _is_embedded_secret(client.get("client_secret")):
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-009"],
                    source,
                    f"{path}.client_secret",
                    identity=client_identity,
                )
            )

    for api_index, api in enumerate(resource_servers):
        api_id = api.get("identifier") or api.get("name") or f"index:{api_index}"
        for field in ("token_lifetime", "token_lifetime_for_web"):
            lifetime = _seconds(api.get(field), source, f"$.resourceServers[{api_index}].{field}")
            if lifetime is not None and lifetime > max_access_token_lifetime:
                findings.append(
                    Finding(
                        RULES["OIDC-CLIENT-007"],
                        source,
                        f"$.resourceServers[{api_index}].{field}",
                        f"Resource server {field} is {lifetime} seconds; "
                        f"configured maximum is {max_access_token_lifetime} seconds.",
                        identity=f"api:{api_id}:{field}",
                    )
                )
    return findings


def _entra_is_production(app: dict[str, Any], top_production: bool) -> bool:
    if top_production or _env_is_production(app.get("environment")):
        return True
    tags = app.get("tags")
    if isinstance(tags, list) and any(_env_is_production(tag) for tag in tags):
        return True
    return False


def audit_entra(
    document: Any,
    source: str,
    max_access_token_lifetime: int = 900,
) -> list[Finding]:
    """Audit Microsoft Entra ID (Azure AD) v1 or Microsoft Graph v2 app registration manifests."""
    top_production = False
    if isinstance(document, list):
        apps = _objects(document, source, "$")
        indexed = True
        prefix = "$"
    elif isinstance(document, dict):
        top_production = _env_is_production(document.get("environment"))
        if isinstance(document.get("value"), list):
            apps = _objects(document["value"], source, "$.value")
            indexed = True
            prefix = "$.value"
        else:
            apps = [document]
            indexed = False
            prefix = "$"
    else:
        raise ConfigurationError(
            f"{source}: Entra ID manifest must be a JSON object or array of applications"
        )

    findings: list[Finding] = []
    for index, app in enumerate(apps):
        base = f"{prefix}[{index}]" if indexed else "$"
        if not ENTRA_APP_KEYS.intersection(app):
            raise ConfigurationError(f"{source}: {base} is not an Entra ID application manifest")
        raw_id = app.get("appId") or app.get("displayName") or app.get("name")
        app_identity = raw_id if isinstance(raw_id, str) and raw_id else f"index:{index}"
        production = _entra_is_production(app, top_production)

        # v1 replyUrlsWithType and legacy replyUrls
        typed_path = f"{base}.replyUrlsWithType"
        redirects = [
            (f"{typed_path}[{uri_index}].url", entry.get("url"))
            for uri_index, entry in enumerate(
                _objects(app.get("replyUrlsWithType"), source, typed_path)
            )
        ]
        legacy_path = f"{base}.replyUrls"
        redirects += [
            (f"{legacy_path}[{uri_index}]", url)
            for uri_index, url in enumerate(_strings(app.get("replyUrls"), source, legacy_path))
        ]

        # v2 web / spa / publicClient redirectUris
        for section_name in ("web", "spa", "publicClient"):
            section_path = f"{base}.{section_name}"
            raw_section = app.get(section_name)
            if section_name == "publicClient" and isinstance(raw_section, bool):
                # Azure AD Graph used this name for a flag.
                continue
            section = _object(raw_section, source, section_path)
            uris = _strings(section.get("redirectUris"), source, f"{section_path}.redirectUris")
            redirects += [
                (f"{section_path}.redirectUris[{uri_index}]", url)
                for uri_index, url in enumerate(uris)
            ]

        for redirect_path, url in redirects:
            if not isinstance(url, str):
                raise ConfigurationError(f"{source}: {redirect_path} must be a string")
            _check_redirect_uri(
                findings,
                source=source,
                redirect_path=redirect_path,
                redirect=url,
                resolved=url,
                production=production,
                client_identity=app_identity,
            )

        # v1 implicit grant flags
        if app.get("oauth2AllowImplicitFlow") is True:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-005"],
                    source,
                    f"{base}.oauth2AllowImplicitFlow",
                    "Implicit access-token issuance is enabled (oauth2AllowImplicitFlow=true).",
                    identity=f"{app_identity}:implicit:access_token",
                )
            )
        if app.get("oauth2AllowIdTokenImplicitFlow") is True:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-005"],
                    source,
                    f"{base}.oauth2AllowIdTokenImplicitFlow",
                    "Implicit ID-token issuance is enabled (oauth2AllowIdTokenImplicitFlow=true).",
                    identity=f"{app_identity}:implicit:id_token",
                )
            )

        # v2 web.implicitGrantSettings
        web = _object(app.get("web"), source, f"{base}.web")
        implicit_path = f"{base}.web.implicitGrantSettings"
        implicit_settings = _object(web.get("implicitGrantSettings"), source, implicit_path)
        if implicit_settings.get("enableAccessTokenIssuance") is True:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-005"],
                    source,
                    f"{implicit_path}.enableAccessTokenIssuance",
                    "Implicit access-token issuance is enabled in implicitGrantSettings.",
                    identity=f"{app_identity}:implicit:access_token",
                )
            )
        if implicit_settings.get("enableIdTokenIssuance") is True:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-005"],
                    source,
                    f"{implicit_path}.enableIdTokenIssuance",
                    "Implicit ID-token issuance is enabled in implicitGrantSettings.",
                    identity=f"{app_identity}:implicit:id_token",
                )
            )

        # Fallback public client / legacy ROPC flows
        if app.get("isFallbackPublicClient") is True:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-006"],
                    source,
                    f"{base}.isFallbackPublicClient",
                    "Fallback public client flows (including ROPC) are enabled "
                    "(isFallbackPublicClient=true).",
                    identity=f"{app_identity}:fallback_public_client",
                )
            )
        if app.get("allowPublicClient") is True:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-006"],
                    source,
                    f"{base}.allowPublicClient",
                    "Legacy public client flows (including ROPC) are enabled "
                    "(allowPublicClient=true).",
                    identity=f"{app_identity}:allow_public_client",
                )
            )

        # Embedded credentials in passwordCredentials
        credentials_path = f"{base}.passwordCredentials"
        credentials = _objects(app.get("passwordCredentials"), source, credentials_path)
        for cred_index, credential in enumerate(credentials):
            cred_id = credential.get("keyId") or cred_index
            for field in ("secretText", "value"):
                if _is_embedded_secret(credential.get(field)):
                    findings.append(
                        Finding(
                            RULES["OIDC-CLIENT-009"],
                            source,
                            f"{credentials_path}[{cred_index}].{field}",
                            identity=f"{app_identity}:passwordCredentials:{cred_id}:{field}",
                        )
                    )

        # Optional accessTokenLifetime
        lifetime = _seconds(app.get("accessTokenLifetime"), source, f"{base}.accessTokenLifetime")
        if lifetime is not None and lifetime > max_access_token_lifetime:
            findings.append(
                Finding(
                    RULES["OIDC-CLIENT-007"],
                    source,
                    f"{base}.accessTokenLifetime",
                    f"Effective access-token lifetime is {lifetime} seconds; "
                    f"configured maximum is {max_access_token_lifetime} seconds.",
                    identity=f"{app_identity}:accessTokenLifetime",
                )
            )
    return findings
