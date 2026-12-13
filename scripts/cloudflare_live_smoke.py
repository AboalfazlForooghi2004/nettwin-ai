"""Explicit live smoke: fixed synthetic codes, no secret or model text logging."""
from __future__ import annotations

import os

from nettwin.ai_explain import MODEL, explain


def main() -> int:
    if not os.environ.get("CLOUDFLARE_ACCOUNT_ID") or not os.environ.get("CLOUDFLARE_API_TOKEN"):
        print("FAIL: Cloudflare credentials are not configured")
        return 1
    result = explain({
        "status": "candidate_blockers",
        "findings": [{"code": "FILTER_BLOCKER"}],
        "unknown_checks": [],
    })
    if result.get("status") != "generated" or result.get("model") != MODEL:
        print("FAIL: Cloudflare inference unavailable")
        return 1
    print("PASS: Cloudflare GPT-OSS-120B synthetic inference")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
