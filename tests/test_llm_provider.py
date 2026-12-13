"""Offline provider configuration tests; no credentials or network calls."""
import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "llm_check", Path(__file__).resolve().parents[1] / "scripts" / "llm_check.py",
)
assert SPEC is not None and SPEC.loader is not None
llm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(llm)


def test_cloudflare_uses_fixed_endpoint_and_token():
    result = llm.resolve_provider({
        "LLM_PROVIDER": "cloudflare",
        "CLOUDFLARE_ACCOUNT_ID": "a" * 32,
        "CLOUDFLARE_API_TOKEN": "fake-token",
        "LLM_BASE_URL": "https://example.invalid/v1",
        "LLM_API_KEY": "other-token",
    })
    assert result["LLM_BASE_URL"] == "https://api.cloudflare.com/client/v4/accounts/" + "a" * 32 + "/ai/v1"
    assert result["LLM_API_KEY"] == "fake-token"
    assert result["LLM_DEFAULT_MODEL"] == llm.CLOUDFLARE_MODEL


@pytest.mark.parametrize("account", ["", "../other", "x" * 32])
def test_invalid_account_rejected(account):
    with pytest.raises(ValueError):
        llm.resolve_provider({"CLOUDFLARE_ACCOUNT_ID": account})


def test_missing_token_rejected():
    with pytest.raises(ValueError):
        llm.resolve_provider({"CLOUDFLARE_ACCOUNT_ID": "a" * 32})


def test_legacy_gateway_preserved():
    result = llm.resolve_provider({"LLM_BASE_URL": "https://example.invalid/v1", "LLM_API_KEY": "fake"})
    assert result["LLM_PROVIDER"] == "openai-compatible"
    assert result["LLM_API_KEY"] == "fake"


def test_redirect_is_rejected():
    assert llm._NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid") is None


def test_default_is_gpt_oss_120b():
    assert llm.CLOUDFLARE_MODEL == "@cf/openai/gpt-oss-120b"
