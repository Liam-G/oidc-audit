"""Command-line interface for offline and read-only OIDC configuration auditing."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, NoReturn

from . import __version__
from .catalog import RULES
from .config import AuditConfig, load_config
from .diffing import regressions
from .fetching import fetch_issuer
from .loaders import (
    ConfigurationError,
    load_json_object,
    load_json_value,
    load_structured_file,
    load_text_file,
    parse_jwt,
)
from .models import AuditReport, Finding, Severity
from .reporting import render_report
from .rules.clients import audit_auth0, audit_entra, audit_keycloak
from .rules.keys import audit_jwks
from .rules.metadata import audit_metadata
from .rules.tokens import audit_token


class _ArgumentParser(argparse.ArgumentParser):
    """Exit 1 on usage errors: argparse uses 2, which here means that findings exist."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _add_policy_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", type=Path, help="TOML policy configuration")
    parser.add_argument("--max-access-token-lifetime", type=int, metavar="SECONDS")
    parser.add_argument(
        "--include-keycloak-builtins",
        action="store_true",
        default=None,
        help="Audit Keycloak-managed clients, which are skipped by default",
    )
    parser.add_argument("--format", choices=("text", "json", "sarif"))
    parser.add_argument("--output", type=Path, help="Write the report instead of stdout")
    parser.add_argument(
        "--min-severity",
        choices=tuple(str(item) for item in Severity),
        help="Only report findings at or above this severity",
    )
    parser.add_argument(
        "--fail-on",
        choices=tuple(str(item) for item in Severity),
        help="Exit with status 2 only for findings at or above this severity (default: low)",
    )
    parser.add_argument("--disable", action="append", default=None, metavar="RULE_ID")


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="oidc-audit",
        description="Audit OAuth 2.0 and OpenID Connect configurations.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--explain",
        metavar="RULE_ID",
        help="Show detailed rationale, RFC reference, and remediation for a rule",
    )
    commands = parser.add_subparsers(dest="command")

    lint = commands.add_parser("lint", help="Audit local exports or a read-only issuer URL")
    lint.add_argument("--discovery", type=Path, help="OIDC discovery/authorization metadata JSON")
    lint.add_argument("--expected-issuer", help="Expected issuer URL for discovery validation")
    lint.add_argument("--jwks", type=Path, help="Published JWK Set JSON")
    lint.add_argument("--keycloak", type=Path, help="Keycloak realm export JSON")
    lint.add_argument(
        "--auth0",
        type=Path,
        help="Auth0 a0deploy tenant export (JSON/YAML), client list, or client JSON",
    )
    lint.add_argument(
        "--entra",
        type=Path,
        help="Microsoft Entra ID (Azure AD) v1 or Microsoft Graph v2 app manifest JSON",
    )
    lint.add_argument(
        "--token",
        help="Sample compact JWT to audit offline without signature verification",
    )
    lint.add_argument(
        "--token-file",
        type=Path,
        help="File containing a sample compact JWT to audit offline",
    )
    lint.add_argument(
        "--issuer",
        help="Issuer URL; fetch discovery metadata and its advertised JWKS using GET only",
    )
    lint.add_argument("--timeout", type=float, help="Network timeout in seconds")
    lint.add_argument(
        "--allow-private-ips",
        action="store_true",
        default=None,
        help="Allow remote --issuer fetches to resolve private, loopback, or link-local IPs",
    )
    _add_policy_options(lint)

    diff = commands.add_parser("diff", help="Report only findings added since a baseline export")
    diff.add_argument("--baseline", type=Path, required=True, help="Baseline IdP export")
    diff.add_argument("--current", type=Path, required=True, help="Current IdP export")
    diff.add_argument(
        "--provider",
        choices=("keycloak", "auth0", "entra"),
        default="keycloak",
        help="IdP export format to compare (default: keycloak)",
    )
    _add_policy_options(diff)

    commands.add_parser("rules", help="List rules and RFC references")

    explain = commands.add_parser(
        "explain", help="Show detailed rationale, RFC reference, and remediation for a rule"
    )
    explain.add_argument("rule_id", metavar="RULE_ID", help="Rule ID (e.g. OIDC-CLIENT-001)")
    explain.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def _resolved_config(args: argparse.Namespace) -> AuditConfig:
    stored = load_config(args.config)
    disabled = tuple(dict.fromkeys((*stored.disabled_rules, *(args.disable or ()))))
    unknown = sorted(set(disabled).difference(RULES))
    if unknown:
        raise ConfigurationError(f"unknown rule ID: {', '.join(unknown)}")
    max_lifetime = (
        stored.max_access_token_lifetime
        if args.max_access_token_lifetime is None
        else args.max_access_token_lifetime
    )
    if max_lifetime < 1:
        raise ConfigurationError("--max-access-token-lifetime must be greater than zero")
    timeout_arg = getattr(args, "timeout", None)
    timeout = stored.timeout if timeout_arg is None else timeout_arg
    if not 0 < timeout <= 3600:
        raise ConfigurationError("--timeout must be greater than zero and at most 3600 seconds")
    allow_private_arg = getattr(args, "allow_private_ips", None)
    allow_private = stored.allow_private_ips if allow_private_arg is None else allow_private_arg
    return AuditConfig(
        output_format=args.format or stored.output_format,
        min_severity=args.min_severity or stored.min_severity,
        fail_on=args.fail_on or stored.fail_on,
        disabled_rules=disabled,
        max_access_token_lifetime=max_lifetime,
        include_keycloak_builtins=(
            stored.include_keycloak_builtins
            if args.include_keycloak_builtins is None
            else args.include_keycloak_builtins
        ),
        timeout=timeout,
        allow_private_ips=allow_private,
    )


def _filter_findings(findings: list[Finding], policy: AuditConfig) -> list[Finding]:
    minimum = Severity.parse(policy.min_severity)
    return [
        finding
        for finding in findings
        if finding.rule.severity >= minimum and finding.rule.id not in policy.disabled_rules
    ]


def _exit_status(findings: list[Finding], policy: AuditConfig) -> int:
    threshold = Severity.parse(policy.fail_on)
    return 2 if any(finding.rule.severity >= threshold for finding in findings) else 0


def _write_report(report: AuditReport, output_format: str, output: Path | None) -> None:
    rendered = render_report(report, output_format)
    if output is None:
        sys.stdout.write(rendered)
    else:
        output.write_text(rendered, encoding="utf-8")


def _audit_keycloak(path: Path, policy: AuditConfig) -> list[Finding]:
    return audit_keycloak(
        load_json_object(path),
        str(path),
        policy.max_access_token_lifetime,
        include_builtin_clients=policy.include_keycloak_builtins,
    )


def _audit_auth0(path: Path, policy: AuditConfig) -> list[Finding]:
    return audit_auth0(
        load_structured_file(path),
        str(path),
        policy.max_access_token_lifetime,
    )


def _audit_entra(path: Path, policy: AuditConfig) -> list[Finding]:
    return audit_entra(
        load_json_value(path),
        str(path),
        policy.max_access_token_lifetime,
    )


def _audit_provider(provider: str, path: Path, policy: AuditConfig) -> list[Finding]:
    if provider == "auth0":
        return _audit_auth0(path, policy)
    if provider == "entra":
        return _audit_entra(path, policy)
    return _audit_keycloak(path, policy)


def _lint(args: argparse.Namespace) -> int:
    policy = _resolved_config(args)
    local_paths = [
        path
        for path in (
            args.discovery,
            args.jwks,
            args.keycloak,
            args.auth0,
            args.entra,
            args.token_file,
        )
        if path is not None
    ]
    has_token = args.token is not None or args.token_file is not None
    if args.issuer is None and not local_paths and not has_token:
        raise ConfigurationError(
            "at least one of --issuer, --discovery, --jwks, --keycloak, --auth0, "
            "--entra, --token, or --token-file is required"
        )
    if args.issuer is not None and (args.discovery is not None or args.jwks is not None):
        raise ConfigurationError("--issuer cannot be combined with --discovery or --jwks")
    if args.issuer is not None and args.expected_issuer is not None:
        raise ConfigurationError("--expected-issuer is inferred when --issuer is used")
    if args.token is not None and args.token_file is not None:
        raise ConfigurationError("--token cannot be combined with --token-file")

    findings: list[Finding] = []
    inputs = [str(path) for path in local_paths]
    discovery_doc: dict[str, Any] | None = None
    expected_issuer: str | None = args.expected_issuer

    if args.issuer is not None:
        documents = fetch_issuer(
            args.issuer, timeout=policy.timeout, allow_private_ips=policy.allow_private_ips
        )
        discovery_doc = documents.discovery
        expected_issuer = documents.issuer
        inputs.append(documents.discovery_url)
        findings.extend(
            audit_metadata(
                documents.discovery, documents.discovery_url, expected_issuer=documents.issuer
            )
        )
        if documents.jwks is not None and documents.jwks_url is not None:
            inputs.append(documents.jwks_url)
            findings.extend(audit_jwks(documents.jwks, documents.jwks_url))
    if args.discovery is not None:
        discovery_doc = load_json_object(args.discovery)
        findings.extend(audit_metadata(discovery_doc, str(args.discovery), args.expected_issuer))
    if args.jwks is not None:
        findings.extend(audit_jwks(load_json_object(args.jwks), str(args.jwks)))
    if args.keycloak is not None:
        findings.extend(_audit_keycloak(args.keycloak, policy))
    if args.auth0 is not None:
        findings.extend(_audit_auth0(args.auth0, policy))
    if args.entra is not None:
        findings.extend(_audit_entra(args.entra, policy))
    if args.token is not None:
        inputs.append("<cli-token>")
        findings.extend(
            audit_token(
                parse_jwt(args.token),
                "<cli-token>",
                discovery=discovery_doc,
                expected_issuer=expected_issuer,
                max_access_token_lifetime=policy.max_access_token_lifetime,
            )
        )
    if args.token_file is not None:
        findings.extend(
            audit_token(
                parse_jwt(load_text_file(args.token_file)),
                str(args.token_file),
                discovery=discovery_doc,
                expected_issuer=expected_issuer,
                max_access_token_lifetime=policy.max_access_token_lifetime,
            )
        )

    selected = _filter_findings(findings, policy)
    report = AuditReport.create(selected, inputs)
    _write_report(report, policy.output_format, args.output)
    return _exit_status(selected, policy)


def _diff(args: argparse.Namespace) -> int:
    policy = _resolved_config(args)
    baseline = _filter_findings(_audit_provider(args.provider, args.baseline, policy), policy)
    current = _filter_findings(_audit_provider(args.provider, args.current, policy), policy)
    added = regressions(baseline, current)
    report = AuditReport.create(added, [str(args.baseline), str(args.current)], mode="diff")
    _write_report(report, policy.output_format, args.output)
    return _exit_status(added, policy)


def _rules() -> int:
    for rule in RULES.values():
        print(f"{rule.id}\t{str(rule.severity)}\t{rule.title}\t{rule.reference}")
    return 0


def _explain(rule_id: str, output_format: str = "text") -> int:
    normalized = rule_id.strip().upper()
    rule = RULES.get(normalized)
    if rule is None:
        raise ConfigurationError(f"unknown rule ID: {rule_id}")
    if output_format == "json":
        sys.stdout.write(json.dumps(rule.as_dict(), indent=2) + "\n")
        return 0
    lines = [
        f"{rule.id}: {rule.title}",
        f"Severity:    {rule.severity}",
        f"Reference:   {rule.reference} ({rule.reference_url})",
        "",
        "Summary:",
        f"  {rule.message}",
        "",
        "Rationale:",
        f"  {rule.rationale}",
        "",
        "Remediation:",
        f"  {rule.remediation}",
    ]
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def run(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.explain is not None:
            if args.command is not None:
                raise ConfigurationError("--explain cannot be combined with a subcommand")
            return _explain(args.explain)
        if args.command is None:
            parser.error("the following arguments are required: command")
        if args.command == "lint":
            return _lint(args)
        if args.command == "diff":
            return _diff(args)
        if args.command == "explain":
            return _explain(args.rule_id, args.format)
        return _rules()
    except (OSError, ValueError) as exc:
        print(f"oidc-audit: error: {exc}", file=sys.stderr)
        return 1


def main() -> None:
    raise SystemExit(run())
