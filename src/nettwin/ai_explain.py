"""Optional Cloudflare explanation of a minimal, allowlisted diagnosis summary."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

MODEL = "@cf/openai/gpt-oss-120b"
REQUEST_TIMEOUT = 120
_MAX_RESPONSE_BYTES = 262144
_CODES = {
    "ROUTING_BLOCKER", "FILTER_BLOCKER", "REVERSE_ROUTE_BLOCKER",
    "RETURN_INTERFACE_MISMATCH", "NAT_CONTEXT_REQUIRED",
}
_STATUSES = {"incomplete", "candidate_blockers", "no_blocker_in_modeled_checks"}
_CHECKS = {"routing", "filtering", "reverse_routing", "interface_context_conflict", "nat_translation", "nat_inventory"}
_SYSTEM = (
    "Explain the supplied deterministic network diagnostic codes to an operator. "
    "They are conditional model results, not proof of actual packet delivery or failure. "
    "Suggest only read-only verification steps, do not invent facts or change the verdict. "
    "Use the requested language. No configuration changes."
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def minimal_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Never include addresses, interface names, rule text, handles or error strings."""
    status = report.get("status")
    if status not in _STATUSES:
        raise ValueError("unsupported diagnostic status")
    return {
        "status": status,
        "codes": sorted({
            item["code"] for key in ("findings", "advisories")
            for item in report.get(key, [])
            if isinstance(item, dict) and isinstance(item.get("code"), str)
            and item["code"] in _CODES
        }),
        "unknown_checks": sorted({
            item for item in report.get("unknown_checks", [])
            if isinstance(item, str) and item in _CHECKS
        }),
    }


def explain(report: dict[str, Any], *, language: str = "en",
            env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Make one explicit, bounded request; failure cannot change the diagnosis."""
    if language not in {"en", "fa"}:
        raise ValueError("unsupported language")
    config = os.environ if env is None else env
    account = config.get("CLOUDFLARE_ACCOUNT_ID", "")
    token = config.get("CLOUDFLARE_API_TOKEN", "")
    if len(account) != 32 or any(c not in "0123456789abcdefABCDEF" for c in account) or not token or any(ord(c) < 33 or ord(c) > 126 for c in token):
        return {"status": "unavailable", "reason": "Cloudflare credentials not configured"}
    try:
        summary = minimal_summary(report)
    except (ValueError, TypeError, KeyError, AttributeError):
        return {"status": "unavailable", "reason": "Invalid diagnostic summary"}
    payload = {
        "model": MODEL, "max_tokens": 1024,
        "messages": [
            {"role": "system", "content": _SYSTEM},
            {"role": "user", "content": json.dumps({"language": language, "diagnosis": summary})},
        ],
    }
    request = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}/ai/v1/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=REQUEST_TIMEOUT) as response:
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        # Never return the body, headers, URL or exception text. Only numeric
        # provider error identifiers and locally defined categories are safe.
        category = {
            400: "bad_request", 401: "authentication", 403: "permission_or_plan",
            404: "not_found", 408: "provider_timeout", 429: "quota_or_capacity",
            504: "provider_timeout",
        }.get(exc.code, "provider_error")
        result = {"status": "unavailable", "reason": category,
                  "http_status": str(exc.code)}
        try:
            body = json.loads(exc.read(8192))
            errors = body.get("errors", []) if isinstance(body, dict) else []
            if isinstance(errors, list):
                codes = [
                    str(item["code"]) for item in errors
                    if isinstance(item, dict) and type(item.get("code")) is int
                    and 0 <= item["code"] <= 999999
                ]
                if codes:
                    result["provider_code"] = codes[0]
                    if codes[0] == "3036":
                        result["reason"] = "daily_free_quota_exhausted"
                    elif codes[0] == "3040":
                        result["reason"] = "provider_capacity"
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        finally:
            exc.close()
        return result
    except TimeoutError:
        return {"status": "unavailable", "reason": "client_timeout"}
    except urllib.error.URLError as exc:
        reason = "client_timeout" if isinstance(exc.reason, TimeoutError) else "transport_error"
        return {"status": "unavailable", "reason": reason}
    except OSError:
        return {"status": "unavailable", "reason": "transport_error"}
    if len(raw) > _MAX_RESPONSE_BYTES:
        return {"status": "unavailable", "reason": "response_too_large"}
    try:
        data = json.loads(raw)
        choice = data["choices"][0]
        content = choice["message"]["content"]
        if not isinstance(content, str) or not content.strip():
            reason = "output_token_limit" if choice.get("finish_reason") == "length" else "empty_response"
            return {"status": "unavailable", "reason": reason}
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        return {"status": "unavailable", "reason": "invalid_response"}
    return {"status": "generated", "model": MODEL, "text": content[:16000]}
