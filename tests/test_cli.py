from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any

from oidc_audit import cli
from oidc_audit.fetching import IssuerDocuments

ROOT = Path(__file__).parents[1]


def _make_jwt(header: dict[str, Any], payload: dict[str, Any], signature: str = "sig") -> str:
    def encode(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{encode(header)}.{encode(payload)}.{signature}"


def test_bad_realm_end_to_end_json(capsys: object) -> None:
    result = cli.run(
        ["lint", "--keycloak", str(ROOT / "examples" / "bad-realm.json"), "--format", "json"]
    )
    assert result == 2
    output = json.loads(capsys.readouterr().out)  # type: ignore[union-attr]
    assert output["summary"]["findings"] >= 9
    assert "deliberately-redacted-by-oidc-audit" not in json.dumps(output)


def test_good_realm_end_to_end_is_clean(capsys: object) -> None:
    result = cli.run(["lint", "--keycloak", str(ROOT / "examples" / "good-realm.json")])
    assert result == 0
    assert "findings: 0" in capsys.readouterr().out  # type: ignore[union-attr]


def test_auth0_and_entra_cli_end_to_end(capsys: object) -> None:
    assert cli.run(["lint", "--auth0", str(ROOT / "examples" / "bad-auth0.json")]) == 2
    out = capsys.readouterr().out  # type: ignore[union-attr]
    assert "OIDC-CLIENT-001" in out
    assert "deliberately-redacted-auth0-secret" not in out

    assert cli.run(["lint", "--auth0", str(ROOT / "examples" / "good-auth0.json")]) == 0
    assert "findings: 0" in capsys.readouterr().out  # type: ignore[union-attr]

    assert cli.run(["lint", "--auth0", str(ROOT / "tests" / "fixtures" / "good-auth0.yaml")]) == 0
    capsys.readouterr()  # type: ignore[union-attr]

    assert cli.run(["lint", "--entra", str(ROOT / "examples" / "bad-entra.json")]) == 2
    out = capsys.readouterr().out  # type: ignore[union-attr]
    assert "OIDC-CLIENT-005" in out
    assert "deliberately-redacted-entra-secret" not in out

    assert cli.run(["lint", "--entra", str(ROOT / "examples" / "good-entra.json")]) == 0
    assert "findings: 0" in capsys.readouterr().out  # type: ignore[union-attr]


def test_token_and_token_file_cli(tmp_path: Path, capsys: object) -> None:
    bad_jwt = _make_jwt(
        {"alg": "HS256"},
        {
            "iss": "https://wrong.example.test",
            "sub": "secret-user-id-value",
            "aud": "client-1",
            "iat": 1000,
            "exp": 5000,
        },
    )
    assert (
        cli.run(
            [
                "lint",
                "--discovery",
                str(ROOT / "tests" / "fixtures" / "good-discovery.json"),
                "--token",
                bad_jwt,
                "--format",
                "json",
            ]
        )
        == 2
    )
    raw = capsys.readouterr().out  # type: ignore[union-attr]
    assert bad_jwt not in raw
    assert "secret-user-id-value" not in raw
    report = json.loads(raw)
    assert "<cli-token>" in report["inputs"]
    rule_ids = {item["rule_id"] for item in report["findings"]}
    assert rule_ids == {"OIDC-TOK-002", "OIDC-TOK-006", "OIDC-TOK-007"}

    good_jwt = _make_jwt(
        {"alg": "RS256"},
        {
            "iss": "https://login.example.test/realms/good",
            "aud": "client-1",
            "iat": 1000,
            "exp": 1600,
        },
    )
    token_file = tmp_path / "sample.jwt"
    token_file.write_text(good_jwt + "\n", encoding="utf-8")
    assert (
        cli.run(
            [
                "lint",
                "--discovery",
                str(ROOT / "tests" / "fixtures" / "good-discovery.json"),
                "--token-file",
                str(token_file),
            ]
        )
        == 0
    )
    assert "findings: 0" in capsys.readouterr().out  # type: ignore[union-attr]


def test_explain_subcommand_and_flag(capsys: object) -> None:
    assert cli.run(["explain", "oidc-client-001"]) == 0
    output = capsys.readouterr().out  # type: ignore[union-attr]
    assert "OIDC-CLIENT-001: Wildcard redirect URI" in output
    assert "RFC9700" in output
    assert "Rationale:" in output
    assert "Remediation:" in output

    assert cli.run(["explain", "OIDC-TOK-001", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)  # type: ignore[union-attr]
    assert payload["id"] == "OIDC-TOK-001"
    assert payload["severity"] == "critical"
    assert payload["rationale"]

    assert cli.run(["--explain", "OIDC-META-005"]) == 0
    assert "OIDC-META-005" in capsys.readouterr().out  # type: ignore[union-attr]

    assert cli.run(["explain", "NOPE-999"]) == 1
    assert "unknown rule ID" in capsys.readouterr().err  # type: ignore[union-attr]

    assert cli.run(["--explain", "OIDC-META-001", "rules"]) == 1
    assert "cannot be combined" in capsys.readouterr().err  # type: ignore[union-attr]


def test_all_inputs_sarif_and_output_file(tmp_path: Path) -> None:
    output = tmp_path / "report.sarif"
    result = cli.run(
        [
            "lint",
            "--discovery",
            str(ROOT / "tests" / "fixtures" / "bad-discovery.json"),
            "--expected-issuer",
            "https://login.example.test/realms/bad",
            "--jwks",
            str(ROOT / "tests" / "fixtures" / "bad-jwks.json"),
            "--keycloak",
            str(ROOT / "examples" / "bad-realm.json"),
            "--format",
            "sarif",
            "--output",
            str(output),
        ]
    )
    document = json.loads(output.read_text(encoding="utf-8"))
    assert result == 2
    assert document["version"] == "2.1.0"
    assert len(document["runs"][0]["results"]) >= 26


def test_filter_disable_and_rules(capsys: object) -> None:
    bad_realm = str(ROOT / "examples" / "bad-realm.json")
    assert cli.run(["lint", "--keycloak", bad_realm, "--min-severity", "critical"]) == 2
    output = capsys.readouterr().out  # type: ignore[union-attr]
    assert "OIDC-CLIENT-001" in output
    assert "OIDC-CLIENT-004" not in output
    assert (
        cli.run(
            [
                "lint",
                "--keycloak",
                bad_realm,
                "--disable",
                "OIDC-CLIENT-001",
                "--min-severity",
                "critical",
            ]
        )
        == 0
    )
    capsys.readouterr()  # type: ignore[union-attr]
    assert cli.run(["rules"]) == 0
    rules_output = capsys.readouterr().out  # type: ignore[union-attr]
    assert "RFC9700" in rules_output
    assert "OIDC-TOK-001" in rules_output


def test_keycloak_builtins_can_be_included(capsys: object) -> None:
    fresh = str(ROOT / "tests" / "fixtures" / "keycloak-26-fresh.json")
    assert cli.run(["lint", "--keycloak", fresh]) == 0
    capsys.readouterr()  # type: ignore[union-attr]
    assert cli.run(["lint", "--keycloak", fresh, "--include-keycloak-builtins"]) == 2
    assert "OIDC-CLIENT" in capsys.readouterr().out  # type: ignore[union-attr]


def test_issuer_mode_audits_fetched_documents_and_allow_private_ips(
    monkeypatch: object, capsys: object
) -> None:
    discovery = json.loads(
        (ROOT / "tests" / "fixtures" / "bad-discovery.json").read_text(encoding="utf-8")
    )
    jwks = json.loads((ROOT / "tests" / "fixtures" / "good-jwks.json").read_text(encoding="utf-8"))
    observed: dict[str, Any] = {}

    def fake_fetch(
        issuer: str, *, timeout: float, allow_private_ips: bool = False
    ) -> IssuerDocuments:
        observed["issuer"] = issuer
        observed["timeout"] = timeout
        observed["allow_private_ips"] = allow_private_ips
        return IssuerDocuments(
            issuer,
            f"{issuer}/.well-known/openid-configuration",
            discovery,
            "https://login.example.test/jwks",
            jwks,
        )

    monkeypatch.setattr(cli, "fetch_issuer", fake_fetch)  # type: ignore[union-attr]
    assert (
        cli.run(
            [
                "lint",
                "--issuer",
                "https://login.example.test/realms/bad",
                "--timeout",
                "1.5",
                "--allow-private-ips",
                "--format",
                "json",
            ]
        )
        == 2
    )
    assert observed == {
        "issuer": "https://login.example.test/realms/bad",
        "timeout": 1.5,
        "allow_private_ips": True,
    }
    report = json.loads(capsys.readouterr().out)  # type: ignore[union-attr]
    assert report["mode"] == "lint"
    assert report["summary"]["inputs"] == 2


def test_diff_provider_auth0_and_entra(capsys: object) -> None:
    assert (
        cli.run(
            [
                "diff",
                "--provider",
                "auth0",
                "--baseline",
                str(ROOT / "examples" / "good-auth0.json"),
                "--current",
                str(ROOT / "examples" / "bad-auth0.json"),
            ]
        )
        == 2
    )
    assert "OIDC-CLIENT-001" in capsys.readouterr().out  # type: ignore[union-attr]

    assert (
        cli.run(
            [
                "diff",
                "--provider",
                "entra",
                "--baseline",
                str(ROOT / "examples" / "good-entra.json"),
                "--current",
                str(ROOT / "examples" / "bad-entra.json"),
            ]
        )
        == 2
    )
    assert "OIDC-CLIENT-005" in capsys.readouterr().out  # type: ignore[union-attr]


def test_configuration_errors(capsys: object, tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.json"
    invalid.write_text("[]", encoding="utf-8")
    token_file = tmp_path / "t.jwt"
    token_file.write_text("a.b.c", encoding="utf-8")
    cases = [
        ["lint"],
        ["lint", "--keycloak", str(invalid)],
        [
            "lint",
            "--issuer",
            "https://id.test",
            "--discovery",
            str(ROOT / "tests" / "fixtures" / "good-discovery.json"),
        ],
        ["lint", "--issuer", "https://id.test", "--expected-issuer", "https://id.test"],
        ["lint", "--issuer", "https://id.test", "--timeout", "0"],
        ["lint", "--token", "a.b.c", "--token-file", str(token_file)],
        ["lint", "--token", "not-a-jwt"],
        ["lint", "--keycloak", str(ROOT / "examples" / "good-realm.json"), "--disable", "NOPE"],
        [
            "lint",
            "--keycloak",
            str(ROOT / "examples" / "good-realm.json"),
            "--max-access-token-lifetime",
            "0",
        ],
    ]
    for arguments in cases:
        assert cli.run(arguments) == 1
    assert "oidc-audit: error:" in capsys.readouterr().err  # type: ignore[union-attr]


def test_fail_on_threshold_controls_exit_status(tmp_path: Path, capsys: object) -> None:
    discovery = json.loads(
        (ROOT / "tests" / "fixtures" / "good-discovery.json").read_text(encoding="utf-8")
    )
    del discovery["pushed_authorization_request_endpoint"]
    path = tmp_path / "info-only.json"
    path.write_text(json.dumps(discovery), encoding="utf-8")
    assert cli.run(["lint", "--discovery", str(path)]) == 0
    assert "OIDC-META-008" in capsys.readouterr().out  # type: ignore[union-attr]
    assert cli.run(["lint", "--discovery", str(path), "--fail-on", "info"]) == 2
    config = tmp_path / "policy.toml"
    config.write_text('[oidc-audit]\nfail-on = "info"\n', encoding="utf-8")
    assert cli.run(["lint", "--discovery", str(path), "--config", str(config)]) == 2
    config.write_text('[oidc-audit]\nfail-on = "severe"\n', encoding="utf-8")
    assert cli.run(["lint", "--discovery", str(path), "--config", str(config)]) == 1


def test_lab_import_files_match_keycloak_naming_rule() -> None:
    compose = (ROOT / "examples" / "docker-compose.yml").read_text(encoding="utf-8")
    mounts = re.findall(r"- \./(\S+\.json):/opt/keycloak/data/import/(\S+\.json):ro", compose)
    assert len(mounts) == 2
    for source, target in mounts:
        realm = json.loads((ROOT / "examples" / source).read_text(encoding="utf-8"))["realm"]
        assert target == f"{realm}-realm.json"
