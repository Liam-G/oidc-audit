"""Client registration checks for Keycloak, Auth0, and Microsoft Entra ID exports."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from ..catalog import RULES
from ..loaders import ConfigurationError
from ..models import Finding
from ..urls import is_loopback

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

TIMESPAN_PATTERN = re.compile(r"^(?:(\d+)\.)?(\d{1,2}):(\d{2}):(\d{2})$")


def _env_is_production(marker: Any) -> bool:
    return isinstance(marker, str) and marker.strip().lower() in PRODUCTION_MARKERS


def _is_production(realm: dict[str, Any]) -> bool:
    attributes = realm.get("attributes", {})
    marker = attributes.get("environment") if isinstance(attributes, dict) else None
    return _env_is_production(marker)


def _resolve_redirect(redirect: str, root_url: Any) -> str:
    """Keycloak resolves a relative redirect URI against the client's root URL;
    without an absolute one it stays on Keycloak's own origin."""
    parsed = urlsplit(redirect)
    if parsed.scheme or parsed.netloc or not isinstance(root_url, str):
        return redirect
    if urlsplit(root_url).scheme not in {"http", "https"}:
        return redirect
    return root_url.rstrip("/") + "/" + redirect.lstrip("/")


def _integer(value: Any, fallback: int) -> int:
    if isinstance(value, bool):
        return fallback
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


def _optional_seconds(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            return int(stripped)
        match = TIMESPAN_PATTERN.match(stripped)
        if match:
            days = int(match.group(1) or 0)
            hours, minutes, seconds = int(match.group(2)), int(match.group(3)), int(match.group(4))
            return days * 86400 + hours * 3600 + minutes * 60 + seconds
    return None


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
    parsed = urlsplit(resolved)
    if "*" in redirect:
        findings.append(
            Finding(
                RULES["OIDC-CLIENT-001"],
                source,
                redirect_path,
                identity=f"{client_identity}:redirect:{redirect}",
            )
        )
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
    clients = realm.get("clients")
    if not isinstance(clients, list):
        return []
    findings: list[Finding] = []
    production = _is_production(realm)
    realm_lifetime = _integer(realm.get("accessTokenLifespan"), 300)
    rotate_refresh = realm.get("revokeRefreshToken") is True
    for index, raw_client in enumerate(clients):
        if not isinstance(raw_client, dict):
            continue
        client: dict[str, Any] = raw_client
        if not include_builtin_clients and client.get("clientId") in KEYCLOAK_BUILTIN_CLIENT_IDS:
            continue
        path = f"$.clients[{index}]"
        raw_client_id = client.get("clientId")
        client_identity = raw_client_id if isinstance(raw_client_id, str) else f"index:{index}"
        attributes = client.get("attributes", {})
        if not isinstance(attributes, dict):
            attributes = {}
        redirects = client.get("redirectUris", [])
        if isinstance(redirects, list):
            for redirect_index, redirect in enumerate(redirects):
                if not isinstance(redirect, str):
                    continue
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
        lifetime = _integer(attributes.get("access.token.lifespan"), realm_lifetime)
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
        offline_access = client.get("defaultClientScopes", [])
        can_refresh = browser_flow or (
            isinstance(offline_access, list) and "offline_access" in offline_access
        )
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
    resource_servers: list[Any] = []
    if isinstance(document, list):
        clients: list[Any] = document
        indexed = True
        prefix = "$"
    elif isinstance(document, dict):
        production = _auth0_is_production(document)
        raw_apis = document.get("resourceServers")
        if isinstance(raw_apis, list):
            resource_servers = raw_apis
        if "clients" in document:
            raw_clients = document.get("clients")
            clients = raw_clients if isinstance(raw_clients, list) else []
            indexed = True
            prefix = "$.clients"
        elif AUTH0_CLIENT_KEYS.intersection(document):
            clients = [document]
            indexed = False
            prefix = "$"
        else:
            clients = []
            indexed = True
            prefix = "$.clients"
    else:
        raise ConfigurationError("Auth0 export must be a JSON/YAML object or array of clients")

    findings: list[Finding] = []
    for index, raw_client in enumerate(clients):
        if not isinstance(raw_client, dict):
            continue
        client: dict[str, Any] = raw_client
        if client.get("global") is True and client.get("name") == "All Applications":
            continue
        path = f"{prefix}[{index}]" if indexed else "$"
        raw_id = client.get("client_id") or client.get("name")
        client_identity = raw_id if isinstance(raw_id, str) and raw_id else f"index:{index}"

        callbacks = client.get("callbacks", [])
        if isinstance(callbacks, list):
            for cb_index, callback in enumerate(callbacks):
                if not isinstance(callback, str):
                    continue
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
            app_type in {"spa", "native"} and auth_method in {None, "none"}
        )
        raw_grants = client.get("grant_types", [])
        grants = (
            [item for item in raw_grants if isinstance(item, str)]
            if isinstance(raw_grants, list)
            else []
        )
        uses_auth_code = "authorization_code" in grants or (
            not grants and isinstance(callbacks, list) and bool(callbacks)
        )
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

        jwt_config = client.get("jwt_configuration")
        jwt_lifetime = (
            _optional_seconds(jwt_config.get("lifetime_in_seconds"))
            if isinstance(jwt_config, dict)
            else None
        )
        client_token_lifetime = _optional_seconds(client.get("token_lifetime"))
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

    for api_index, raw_api in enumerate(resource_servers):
        if not isinstance(raw_api, dict):
            continue
        api: dict[str, Any] = raw_api
        api_id = api.get("identifier") or api.get("name") or f"index:{api_index}"
        for field in ("token_lifetime", "token_lifetime_for_web"):
            lifetime = _optional_seconds(api.get(field))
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
        apps: list[Any] = document
        indexed = True
        prefix = "$"
    elif isinstance(document, dict):
        top_production = _env_is_production(document.get("environment"))
        if isinstance(document.get("value"), list):
            apps = document["value"]
            indexed = True
            prefix = "$.value"
        else:
            apps = [document]
            indexed = False
            prefix = "$"
    else:
        raise ConfigurationError("Entra ID manifest must be a JSON object or array of applications")

    findings: list[Finding] = []
    for index, raw_app in enumerate(apps):
        if not isinstance(raw_app, dict):
            continue
        app: dict[str, Any] = raw_app
        base = f"{prefix}[{index}]" if indexed else "$"
        raw_id = app.get("appId") or app.get("displayName") or app.get("name")
        app_identity = raw_id if isinstance(raw_id, str) and raw_id else f"index:{index}"
        production = _entra_is_production(app, top_production)

        # v1 replyUrlsWithType and legacy replyUrls
        reply_urls_with_type = app.get("replyUrlsWithType", [])
        if isinstance(reply_urls_with_type, list):
            for uri_index, entry in enumerate(reply_urls_with_type):
                if isinstance(entry, dict) and isinstance(entry.get("url"), str):
                    url = entry["url"]
                    _check_redirect_uri(
                        findings,
                        source=source,
                        redirect_path=f"{base}.replyUrlsWithType[{uri_index}].url",
                        redirect=url,
                        resolved=url,
                        production=production,
                        client_identity=app_identity,
                    )
        legacy_reply_urls = app.get("replyUrls", [])
        if isinstance(legacy_reply_urls, list):
            for uri_index, url in enumerate(legacy_reply_urls):
                if isinstance(url, str):
                    _check_redirect_uri(
                        findings,
                        source=source,
                        redirect_path=f"{base}.replyUrls[{uri_index}]",
                        redirect=url,
                        resolved=url,
                        production=production,
                        client_identity=app_identity,
                    )

        # v2 web / spa / publicClient redirectUris
        for section_name in ("web", "spa", "publicClient"):
            section = app.get(section_name)
            if not isinstance(section, dict):
                continue
            redirects = section.get("redirectUris", [])
            if isinstance(redirects, list):
                for uri_index, url in enumerate(redirects):
                    if isinstance(url, str):
                        _check_redirect_uri(
                            findings,
                            source=source,
                            redirect_path=f"{base}.{section_name}.redirectUris[{uri_index}]",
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
        web = app.get("web")
        if isinstance(web, dict):
            implicit_settings = web.get("implicitGrantSettings")
            if isinstance(implicit_settings, dict):
                if implicit_settings.get("enableAccessTokenIssuance") is True:
                    findings.append(
                        Finding(
                            RULES["OIDC-CLIENT-005"],
                            source,
                            f"{base}.web.implicitGrantSettings.enableAccessTokenIssuance",
                            "Implicit access-token issuance is enabled in implicitGrantSettings.",
                            identity=f"{app_identity}:implicit:access_token",
                        )
                    )
                if implicit_settings.get("enableIdTokenIssuance") is True:
                    findings.append(
                        Finding(
                            RULES["OIDC-CLIENT-005"],
                            source,
                            f"{base}.web.implicitGrantSettings.enableIdTokenIssuance",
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
        password_credentials = app.get("passwordCredentials", [])
        if isinstance(password_credentials, list):
            for cred_index, raw_cred in enumerate(password_credentials):
                if not isinstance(raw_cred, dict):
                    continue
                cred_id = raw_cred.get("keyId") or cred_index
                for field in ("secretText", "value"):
                    if _is_embedded_secret(raw_cred.get(field)):
                        findings.append(
                            Finding(
                                RULES["OIDC-CLIENT-009"],
                                source,
                                f"{base}.passwordCredentials[{cred_index}].{field}",
                                identity=f"{app_identity}:passwordCredentials:{cred_id}:{field}",
                            )
                        )

        # Optional accessTokenLifetime
        lifetime = _optional_seconds(app.get("accessTokenLifetime"))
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
