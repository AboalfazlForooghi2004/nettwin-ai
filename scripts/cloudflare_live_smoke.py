"""Explicit live smoke: fixed synthetic codes, no secret or model text logging."""
from __future__ import annotations

import os
import time

from nettwin.ai_explain import MODEL, explain


def main() -> int:
    if not os.environ.get("CLOUDFLARE_ACCOUNT_ID") or not os.environ.get("CLOUDFLARE_API_TOKEN"):
        print("FAIL: Cloudflare credentials are not configured")
        return 1
    started = time.monotonic()
    result = explain({
        "status": "candidate_blockers",
        "findings": [{"code": "FILTER_BLOCKER"}],
        "unknown_checks": [],
    })
    if result.get("status") != "generated" or result.get("model") != MODEL:
        print("FAIL: Cloudflare inference unavailable")
        print(f"reason={result.get('reason', 'unknown')}")
        for key in ("http_status", "provider_code"):
            if key in result:
                print(f"{key}={result[key]}")
        print(f"elapsed_seconds={time.monotonic() - started:.1f}")
        return 1
    print("PASS: Cloudflare GPT-OSS-120B synthetic inference")
    print(f"elapsed_seconds={time.monotonic() - started:.1f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
