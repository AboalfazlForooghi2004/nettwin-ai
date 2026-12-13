"""Optional Cloudflare explanation of a minimal, allowlisted diagnosis summary."""
from __future__ import annotations

import json
import os
import urllib.request
from collections.abc import Mapping
from typing import Any

MODEL = "@cf/openai/gpt-oss-120b"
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
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
            raw = response.read(262145)
            if len(raw) > 262144:
                raise ValueError("AI response exceeds limit")
            data = json.loads(raw)
        content = data["choices"][0]["message"]["content"]
        if not isinstance(content, str) or not content.strip():
            raise ValueError("empty response")
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return {"status": "unavailable", "reason": "AI request failed or returned invalid data"}
    return {"status": "generated", "model": MODEL, "text": content[:16000]}
