# NetTwin AI v0.2.0-beta.2 — Linux Network Doctor

Maintenance prerelease of the Linux beta (Python version 0.2.0b2).

## Changes
- Increase the Cloudflare inference socket timeout from 30 to 120 seconds.
- Report sanitized HTTP/provider codes and failure categories without logging secrets, response bodies or network evidence.
- Distinguish empty responses, token limits, transport failures and quota errors.
- Preserve the GPT-OSS-120B model, explicit opt-in and no automatic retries or paid fallback.

## Validation
The live synthetic inference on the merged fix succeeded in 23 seconds:
https://github.com/AboalfazlForooghi2004/nettwin-ai/actions/runs/49123486169
This demonstrates inference availability, not general model accuracy or account billing status.
The release workflow reruns full CI before publication.

## Install
Download the wheel and SHA256SUMS, verify with `sha256sum -c SHA256SUMS`,
then use Python 3.12+:
`python -m pip install nettwin_ai-0.2.0b2-py3-none-any.whl`.

The beta.1 scope and limitations remain unchanged. Multi-vendor integration
is not included. No PyPI publication or production configuration changes.
