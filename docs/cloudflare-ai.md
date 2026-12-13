# Optional Cloudflare Workers AI

NetTwin's deterministic network engine does not require an external model.
Cloudflare Workers AI is the default provider for the optional fixture demo and
LLM helper and optional Linux diagnostic explanation.

1. In Cloudflare, obtain your account ID and an account-scoped API token for
   Workers AI inference (Workers AI Read and Edit per the REST getting-started
   guide). Do not use a global API key.
2. Copy `env.example` to `.env`, set the account ID and token locally.
3. Run `python scripts/llm_check.py` to verify the configured model.
4. Run `python scripts/lab_demo.py --no-llm` for entirely offline analysis.
   The normal fixture demo may send synthetic diagnostic reports to Cloudflare.

The endpoint is fixed to HTTPS on api.cloudflare.com in Cloudflare mode:
`/client/v4/accounts/<account_id>/ai/v1/chat/completions`.
The default model is `@cf/openai/gpt-oss-120b`; change the model via
LLM_MODELS and LLM_DEFAULT_MODEL. The list command shows configured IDs, not
a live Workers AI catalog. No network snapshot is uploaded automatically.
Do not transmit real IPs, configurations, credentials or customer evidence
without explicit authorization and an approved data-handling policy.
Quota or API failures must never change deterministic findings.
Other OpenAI-compatible providers remain opt-in with LLM_PROVIDER=openai-compatible.

Official documentation:
- https://developers.cloudflare.com/workers-ai/get-started/rest-api/
- https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/
- https://developers.cloudflare.com/workers-ai/platform/pricing/

## Model selection

GPT-OSS-120B is the default reasoning model (128K context, function calling).
Its quality on NetTwin's networking scenarios must be measured against the
deterministic engine; model size is not a correctness guarantee. The provider
uses the model's default reasoning effort. Do not silently downgrade models
or use paid-only alternatives when inference fails.

Model documentation: https://developers.cloudflare.com/workers-ai/models/gpt-oss-120b/


## Free-plan policy

GPT-OSS-120B is available within the Workers Free allocation according to the
Cloudflare pricing documentation updated December 9, 2026. Free allocation is
10,000 Neurons per day, resetting at 00:00 UTC. On the Free plan, requests stop
when the allocation is exhausted; paid accounts may incur overage charges.
Keep the account on Workers Free if zero charges are required. NetTwin cannot
verify the account's billing plan, shared quota or availability from model ID.
No paid model fallback or automatic plan upgrade is performed.

## Linux diagnostic explanations

`nettwin diagnose ... --explain --language fa` explicitly requests one optional
Cloudflare explanation using environment variables (not automatic .env loading).
Only a fixed status and allowlisted finding/check codes are transmitted. No IPs,
interfaces, rule text, handles or error messages are sent. Output is advisory and
untrusted; it never replaces deterministic findings or executes commands.
The request uses GPT-OSS-120B, a 120-second socket timeout, and no retry/fallback.
API errors do not change the diagnosis or its exit code. This is not a guarantee
of anonymization: even the minimal diagnostic codes may be sensitive.

## Manual live acceptance

Configure repository Actions secrets `CLOUDFLARE_ACCOUNT_ID` and
`CLOUDFLARE_API_TOKEN` in GitHub Settings. Confirm the account is on Workers
Free, then run **Cloudflare live smoke** on `main` with the confirmation
input enabled. One bounded synthetic request is made. Pass/fail, elapsed time, safe error categories and numeric HTTP/provider codes are logged;
no credentials, real snapshots or model text are printed. No retries.
Success establishes inference availability, not model accuracy.

If the smoke fails, distinguish `client_timeout`, `provider_timeout`,
`authentication`, `permission_or_plan`, `daily_free_quota_exhausted`,
`provider_capacity`, `output_token_limit`, and other transport/response errors.
No automatic retry, model fallback or plan upgrade is performed. See
https://developers.cloudflare.com/workers-ai/platform/errors/ for provider codes.
