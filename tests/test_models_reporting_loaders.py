from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from oidc_audit.catalog import RULES
from oidc_audit.loaders import (
    ConfigurationError,
    load_json_object,
    load_json_value,
    load_structured_file,
    parse_jwt,
)
from oidc_audit.loaders.yaml_loader import _parse_yaml_subset
from oidc_audit.models import AuditReport, Finding, Severity
from oidc_audit.reporting import SARIF_SECURITY_SEVERITY, render_report


def test_severity_and_models() -> None:
    assert Severity.parse("HIGH") is Severity.HIGH
    assert str(Severity.INFO) == "info"
    with pytest.raises(ValueError):
        Severity.parse("unknown")
    finding = Finding(RULES["OIDC-META-008"], "input.json", "$.par")
    report = AuditReport.create([finding], ["input.json"])
    assert report.as_dict()["summary"]["info"] == 1
    assert finding.rule.as_dict()["severity"] == "info"
    assert finding.as_dict()["rule_id"] == "OIDC-META-008"


def test_every_rule_has_non_empty_rationale() -> None:
    for rule in RULES.values():
        assert rule.rationale.strip()
        assert rule.reference.strip()
        assert rule.reference_url.startswith("https://")


def test_renderers_are_valid_and_secret_free() -> None:
    findings = [
        Finding(RULES["OIDC-KEY-001"], "keys.json", "$.keys[0]"),
        Finding(RULES["OIDC-META-008"], "metadata.json", "$.par", "Custom safe message"),
    ]
    report = AuditReport.create(findings, ["keys.json", "metadata.json"])
    text = render_report(report, "text")
    raw_json = render_report(report, "json")
    sarif = render_report(report, "sarif")
    assert "RFC7517" in text
    assert json.loads(raw_json)["summary"]["findings"] == 2
    sarif_run = json.loads(sarif)["runs"][0]
    levels = {result["level"] for result in sarif_run["results"]}
    assert levels == {"error", "note"}
    severities = {
        rule["id"]: rule["properties"]["security-severity"]
        for rule in sarif_run["tool"]["driver"]["rules"]
    }
    assert severities == {"OIDC-KEY-001": "9.1", "OIDC-META-008": "0.0"}
    assert all(float(value) >= 0 for value in severities.values())


def test_sarif_security_severity_uses_numeric_scores() -> None:
    assert SARIF_SECURITY_SEVERITY == {
        Severity.CRITICAL: "9.1",
        Severity.HIGH: "7.0",
        Severity.MEDIUM: "4.0",
        Severity.LOW: "1.0",
        Severity.INFO: "0.0",
    }


def test_loader_rejects_bad_inputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    valid = tmp_path / "valid.json"
    valid.write_text('{"ok": true}', encoding="utf-8")
    assert load_json_object(valid) == {"ok": True}
    array_json = tmp_path / "arr.json"
    array_json.write_text("[1, 2]", encoding="utf-8")
    assert load_json_value(array_json) == [1, 2]
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_json_object(broken)
    with pytest.raises(ConfigurationError):
        load_structured_file(broken)
    with pytest.raises(ConfigurationError):
        load_json_object(tmp_path / "missing.json")
    monkeypatch.setattr(
        Path, "stat", lambda self: type("Stat", (), {"st_size": 11 * 1024 * 1024})()
    )
    with pytest.raises(ConfigurationError):
        load_json_object(valid)


def test_yaml_subset_parser_handles_structures_and_errors() -> None:
    parsed = _parse_yaml_subset(
        """
---
# comment
tenant:
  name: "Acme #1" # inline comment
  tag: 'prod''s'
  enabled: true
  disabled: false
  nothing: null
  timeout: 1.5
  empty_list: []
  empty_map: {}
  inline_list: [a, "b,c", 3]
  inline_map: {k: "v", n: 2}
clients:
  - name: spa
    callbacks:
      - https://app.example.test/cb
  -
    name: nested
"""
    )
    assert parsed["tenant"]["name"] == "Acme #1"
    assert parsed["tenant"]["tag"] == "prod's"
    assert parsed["tenant"]["enabled"] is True
    assert parsed["tenant"]["disabled"] is False
    assert parsed["tenant"]["nothing"] is None
    assert parsed["tenant"]["timeout"] == 1.5
    assert parsed["tenant"]["empty_list"] == []
    assert parsed["tenant"]["empty_map"] == {}
    assert parsed["tenant"]["inline_list"] == ["a", "b,c", 3]
    assert parsed["tenant"]["inline_map"] == {"k": "v", "n": 2}
    assert parsed["clients"][0]["callbacks"] == ["https://app.example.test/cb"]
    assert parsed["clients"][1]["name"] == "nested"
    assert _parse_yaml_subset("# empty only") == {}

    with pytest.raises(ConfigurationError, match="tabs"):
        _parse_yaml_subset("\tbad: 1")
    with pytest.raises(ConfigurationError, match="invalid YAML"):
        _parse_yaml_subset("a: 1\n  b: 2")
    with pytest.raises(ConfigurationError, match="invalid YAML"):
        _parse_yaml_subset("not-a-mapping")


def test_parse_jwt_valid_and_invalid_inputs() -> None:
    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = b64(b'{"alg":"RS256"}')
    payload = b64(b'{"sub":"1"}')
    valid = f"{header}.{payload}.sig"
    parsed = parse_jwt(valid)
    assert parsed.header == {"alg": "RS256"}
    assert parsed.payload == {"sub": "1"}
    assert parsed.signature_present is True

    bad_cases = [
        "",
        "only-two.parts",
        f".{b64(b'{}')}.sig",
        f"{b64(b'{}')}.bad base64.sig",
        f"!!!.{b64(b'{}')}.sig",
        f"{b64(b'not-json')}.{b64(b'{}')}.sig",
        f"{b64(b'[]')}.{b64(b'{}')}.sig",
        f"{b64(b'{}')}.{b64(b'{}')}.bad sig",
    ]
    for bad in bad_cases:
        with pytest.raises(ConfigurationError, match="invalid JWT"):
            parse_jwt(bad)
