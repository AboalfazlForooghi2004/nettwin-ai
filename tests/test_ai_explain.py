"""No real network access, credentials or customer data in tests."""
import io
import json
import urllib.error
from unittest.mock import MagicMock

from nettwin.ai_explain import MODEL, explain, minimal_summary


def test_minimal_summary_excludes_network_data():
    report = {
        "status": "candidate_blockers", "routing": {"route": "private address"},
        "findings": [{"code": "FILTER_BLOCKER", "reason": "secret rule", "rule_handle": 123}],
        "advisories": [{"code": "private interface"}],
        "unknown_checks": ["routing", "private host"],
    }
    assert minimal_summary(report) == {
        "status": "candidate_blockers", "codes": ["FILTER_BLOCKER"],
        "unknown_checks": ["routing"],
    }


def test_explain_uses_fixed_model_and_minimal_payload(monkeypatch):
    opener = MagicMock()
    opener.open.return_value.__enter__.return_value.read.return_value = json.dumps({
        "choices": [{"message": {"content": "Check the modeled route."}}],
    }).encode()
    monkeypatch.setattr("nettwin.ai_explain.urllib.request.build_opener", lambda *_: opener)
    report = {"status": "candidate_blockers", "findings": [{"code": "ROUTING_BLOCKER"}],
              "private": "do-not-send"}
    result = explain(report, language="fa", env={
        "CLOUDFLARE_ACCOUNT_ID": "a" * 32, "CLOUDFLARE_API_TOKEN": "fake-token",
    })
    request = opener.open.call_args.args[0]
    payload = json.loads(request.data)
    assert payload["model"] == MODEL
    assert "do-not-send" not in request.data.decode()
    assert result["status"] == "generated"
    assert report["status"] == "candidate_blockers"


def test_api_failure_preserves_diagnosis(monkeypatch):
    opener = MagicMock()
    opener.open.side_effect = TimeoutError
    monkeypatch.setattr("nettwin.ai_explain.urllib.request.build_opener", lambda *_: opener)
    report = {"status": "incomplete"}
    assert explain(report, env={})["status"] == "unavailable"
    assert explain(report, env={
        "CLOUDFLARE_ACCOUNT_ID": "a" * 32, "CLOUDFLARE_API_TOKEN": "fake",
    })["status"] == "unavailable"
    assert report == {"status": "incomplete"}


def test_invalid_token_does_not_make_request(monkeypatch):
    opener = MagicMock()
    monkeypatch.setattr("nettwin.ai_explain.urllib.request.build_opener", opener)
    result = explain({"status": "incomplete"}, env={
        "CLOUDFLARE_ACCOUNT_ID": "a" * 32, "CLOUDFLARE_API_TOKEN": "bad\nheader",
    })
    assert result["status"] == "unavailable"
    opener.assert_not_called()


def test_oversized_response_rejected(monkeypatch):
    opener = MagicMock()
    opener.open.return_value.__enter__.return_value.read.return_value = b" " * 262145
    monkeypatch.setattr("nettwin.ai_explain.urllib.request.build_opener", lambda *_: opener)
    result = explain({"status": "incomplete"}, env={
        "CLOUDFLARE_ACCOUNT_ID": "a" * 32, "CLOUDFLARE_API_TOKEN": "fake",
    })
    assert result["status"] == "unavailable"


def test_timeout_has_safe_reason_and_longer_deadline(monkeypatch):
    opener = MagicMock()
    opener.open.side_effect = TimeoutError("private transport details")
    monkeypatch.setattr("nettwin.ai_explain.urllib.request.build_opener", lambda *_: opener)
    result = explain({"status": "incomplete"}, env={
        "CLOUDFLARE_ACCOUNT_ID": "a" * 32, "CLOUDFLARE_API_TOKEN": "fake",
    })
    assert result == {"status": "unavailable", "reason": "client_timeout"}
    assert opener.open.call_args.kwargs["timeout"] == 120
    assert opener.open.call_count == 1


def test_http_error_returns_only_safe_numeric_codes(monkeypatch):
    opener = MagicMock()
    opener.open.side_effect = urllib.error.HTTPError(
        "https://example.invalid/private", 429, "private message", {},
        io.BytesIO(b'{"errors":[{"code":3036,"message":"private data"}]}'),
    )
    monkeypatch.setattr("nettwin.ai_explain.urllib.request.build_opener", lambda *_: opener)
    result = explain({"status": "incomplete"}, env={
        "CLOUDFLARE_ACCOUNT_ID": "a" * 32, "CLOUDFLARE_API_TOKEN": "fake",
    })
    assert result == {"status": "unavailable", "reason": "daily_free_quota_exhausted",
                      "http_status": "429", "provider_code": "3036"}
    assert opener.open.call_count == 1


def test_empty_completion_distinguishes_token_limit(monkeypatch):
    opener = MagicMock()
    opener.open.return_value.__enter__.return_value.read.return_value = json.dumps({
        "choices": [{"message": {"content": ""}, "finish_reason": "length"}],
    }).encode()
    monkeypatch.setattr("nettwin.ai_explain.urllib.request.build_opener", lambda *_: opener)
    result = explain({"status": "incomplete"}, env={
        "CLOUDFLARE_ACCOUNT_ID": "a" * 32, "CLOUDFLARE_API_TOKEN": "fake",
    })
    assert result["reason"] == "output_token_limit"
