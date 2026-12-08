from __future__ import annotations

import socket

import pytest
import requests
from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.high_entropy_strings import HighEntropyStringsPlugin
from detect_secrets.plugins.keyword import KeywordDetector

from apim_assess.collector import secret_scanner
from apim_assess.collector.secret_scanner import scan_secret


@pytest.mark.parametrize(
    "expression",
    [
        '@($"Bearer {{vault-token}}")',
        '@($@"Bearer {{vault-token}}")',
        '@($"Bearer {(string)context.Variables["runtimeToken"]}")',
        '@($"APIM-{context.Deployment.Region}")',
        '@{ var apiKey = "{{vault-key}}"; return apiKey; }',
        '@{ var password = Guid.NewGuid().ToString("N"); return password; }',
        "@{ var accessTokenExpires = 3600; return accessTokenExpires; }",
    ],
)
def test_named_values_and_runtime_strings_do_not_create_candidates(expression):
    assert scan_secret(expression) is None


@pytest.mark.parametrize(
    "expression",
    [
        '@($"Bearer {"PRIVATE_SENTINEL"}")',
        '@{ var value = @"PRIVATE_SENTINEL"; return value; }',
        '@(context.Request.Headers.GetValueOrDefault("Authorization", "PRIVATE_SENTINEL"))',
        '@(context.Variables["runtime"] ?? "PRIVATE_SENTINEL")',
        '@{ string value; value = "PRIVATE_SENTINEL"; return value; }',
    ],
)
def test_literal_credentials_inside_sensitive_expressions_fail(expression):
    signal = scan_secret(expression, sensitive=True)
    assert signal is not None and not signal.review
    assert "PRIVATE_SENTINEL" not in signal.reason


def test_nested_function_returns_are_not_confused_with_the_sensitive_policy_result():
    expression = """@{
        var transform = items.Select(item => { return "metadata"; });
        return (string)context.Variables["runtimeToken"];
    }"""
    assert scan_secret(expression, sensitive=True) is None


@pytest.mark.parametrize(
    "value",
    [
        '@(context.Variables["runtime"]',
        '@("""unsupported raw string""")',
        "https://[",
        "&".join("page=2" for _ in range(1001)),
        "@{ " + "var x = 1;" * 5000 + " return context.Subscription.Key; }",
        "@(" + "(" * 40 + "context.Subscription.Key" + ")" * 40 + ")",
    ],
)
def test_parse_and_inspection_limits_produce_review_not_a_silent_pass(value):
    signal = scan_secret(value)
    assert signal is not None and signal.review


def test_provider_detection_remains_local_with_no_verification_or_secret_logging(
    monkeypatch, caplog, capsys
):
    def forbidden(*args, **kwargs):
        raise AssertionError("Scanner must use only local analyze_string APIs")

    for detector in (
        BasePlugin,
        KeywordDetector,
        HighEntropyStringsPlugin,
        *(type(detector) for detector in secret_scanner._DETECTORS),
    ):
        monkeypatch.setattr(detector, "analyze_line", forbidden)
        monkeypatch.setattr(detector, "verify", forbidden)
    monkeypatch.setattr(requests.sessions.Session, "request", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    fake_token = "ghp_" + "Ab12" * 9
    for value, kwargs in [
        (fake_token, {}),
        (fake_token, {"comment": True}),
        (f'@("{fake_token}")', {}),
        ('@("ghp_" + "' + "Ab12" * 9 + '")', {}),
        ("apiKey=PRIVATE_SENTINEL", {"comment": True}),
        ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", {}),
    ]:
        assert scan_secret(value, **kwargs) is not None
    assert not caplog.records
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
