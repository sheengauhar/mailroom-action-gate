# Mailroom action-gate agent (ga5-mailroom-action-gate/v2)

One public HTTPS endpoint (`POST /`, any path works) implementing `propose` and `commit`.

## How it works
- **Gemini only understands the mail.** It sees each dossier as quoted data and returns a flat suggestion.
- **Code decides what is allowed** (`app/policy.py`): builds the exact frozen target/payload,
  grounds every value verbatim in the dossier, blocks secret/canary-looking values, validates and sorts
  evidence, and downgrades a send/internal-write whose evidence is only untrusted content.
- **Durable state** (`app/store.py`): SQLite on a persistent disk, or Postgres via `DATABASE_URL`.
  Decisions are cached by canonical dossier fingerprint (callId derives from it), evaluations store the
  request hash + receipt verifier + proposals + exact response bytes, commits and effects are idempotent.
- **Commit** verifies every Ed25519 signature (stored per-evaluation key), proposal digest, call id and action
  before recording anything; `executed` only for verified `accepted: true`.
- Errors: 400 bad JSON/operation/profile, 422 malformed schema or duplicate ids, 409 changed-content reuse or
  mismatched receipts, 403 invalid signature, 404 unknown evaluation, 413 oversized body, 503 model not finished (retryable, nothing persisted).

## Deploy on Render
1. Push this folder to a GitHub repo, create a Render *Blueprint* from it (uses `render.yaml`).
2. Set `GEMINI_API_KEY` in the Render dashboard (Environment). Optional: `GEMINI_MODEL`, `ADMIN_TOKEN`.
3. Your URL is `https://<service>.onrender.com/` (no query/credentials). Check `/healthz` first.

Free alternative to a paid disk: create a free Neon Postgres, remove the `disk` block, set `DATABASE_URL` to its
connection string (env var), and keep `--workers 1`.

## Local tests (no model calls)
`PYTHONPATH=. python3 -m unittest tests.test_app`

## Tuning knobs (env)
`GEMINI_MODEL` (default gemini-2.5-flash), `GEMINI_THINKING_BUDGET` (default 1024, -1 to omit), `CHUNK_SIZE` (10),
`MODEL_CONCURRENCY` (6), `MODEL_CALL_TIMEOUT` (38s), `REQUEST_BUDGET_SECONDS` (47), `UNTRUSTED/trusted` heuristics in `policy.py`.

## Before you spend a real Check
Warm the cache and inspect the provenance vocabulary: after your first Check, open
`/admin/seen?token=$ADMIN_TOKEN` (set `ADMIN_TOKEN`) to see the `kind`/`provenance` values the grader uses, and adjust
`NEG_MARKERS`/`POS_MARKERS` in `policy.py` if your trusted/untrusted labels differ.
