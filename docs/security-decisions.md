# Security decisions — openscaffold-oauth

Dated, append-only log. Newest entries go at the bottom.

## 2026-12-04 — No default cookie secret outside dev; degraded mode; strict write inputs (implements STD-62 draft, docs #55)

Status: proposed in a PR. Needs Dale's merge OK. The standard it implements is a draft and not adopted.

### Problem

`src/config.js` fell back to a literal, published secret (`dev-cookie-secret-…`) when `COOKIE_SECRET` was unset. A deploy that forgot the variable
would have signed session cookies with a value anyone can read in this repository, so anyone could forge a session cookie. The CTO sign-in
audit (2026-12-04) listed it as a secret fallback on a login surface.

### Decision

1. **No fallback outside dev.** `src/secret.js` decides. The published dev secret is used only when `NODE_ENV` is exactly `development` or `test`,
   or when `OAUTH_ALLOW_INSECURE_DEV_SECRET` is `1`, `true` or `yes`. Unset, empty, `production`, `staging`, a typo like `Development` or anything
   else is not dev. When the fallback is used it logs a banner warning and `/health` reports `cookie_secret: dev_fallback` and `status: warning`.
2. **A usable secret is at least 32 characters** with at least 12 distinct characters, not a short repeating pattern, not the old dev value, and
   not containing a placeholder marker (`change-me`, `do-not-use`, `dev-cookie`, `dev-openscaffold`, `example`, `password`, …). That also rejects the value the old
   `.env.example` suggested. In dev a weak value is used with a warning; elsewhere it is treated as missing.
3. **Missing or weak outside dev is degraded mode, not a crash.** The process starts so a deploy that lacks the variable does not crash-loop
   and unauthenticated routes keep working. Provider cookies are signed with random per-process keys that are never logged or exposed, so nothing
   can be forged and nothing survives a restart. An allow-list lets only `GET /health`, `GET /jwks` and `GET /.well-known/*` through. Every other
   request, including `/auth`, `/token`, `/me`, `/session/*`, `/token/introspection`, `/token/revocation` and `/interaction/*`, answers
   `503 {"error":"service_unavailable"}` with `Retry-After: 300`, `Cache-Control: no-store` and no `Set-Cookie`. The allow-list means a route added later is closed by default.
4. **/health reports it.** Always HTTP 200 (a platform health check must not restart a degraded instance). Body fields: `status` (`ok`, `warning`,
   `degraded`), `sign_in` (`enabled`, `disabled`), `cookie_secret` (`configured`, `dev_fallback`, `dev_weak`, `degraded`), `problem` (a reason code such as
   `missing`, `too_short`, `placeholder`) and `warnings`. It never includes a secret or any part of one. Monitors should alert on `status != "ok"`.
5. **Strict write inputs** (`src/schemas.js`, zod `.strict()`): `POST /interaction/:uid/login` accepts exactly `username` (1–254) and `password`
   (1–1024) and nothing else; `confirm` and `abort` accept an empty body only; `:uid` must match `[A-Za-z0-9_-]{1,128}`. Anything else is a `400`
   `{"error":"invalid_request"}` that does not echo the input. Unknown keys, including `__proto__` and `constructor`, are rejected, not merged.

### Tests (`src/__tests__/attack-harness.test.js`)

Missing secret in production (every non-dev `NODE_ENV`, empty, whitespace); short, repeating, low-variety, placeholder, old-dev-value and
`.env.example` secrets; a session cookie forged with the old dev secret (rejected when a real secret is set, shown to work against the old
fallback); the 503 gate across every sign-in and session route with no cookie issued; `/health` contents and no secret leakage in logs, warnings or
responses; extra fields, wrong types, oversize values, prototype keys and a bad `uid` on the write routes, each paired with a clean positive baseline.

### Operational notes

- A deploy with a missing or weak `COOKIE_SECRET` now comes up degraded. Sign-in is down until the variable is set and the service restarts. That is
  the intended failure mode. This change sets no env value anywhere.
- Rotating the secret signs everyone out (sessions are in memory in v0.1 anyway).
- `OAUTH_ALLOW_INSECURE_DEV_SECRET` exists for local and CI use. If it is ever set in a production environment the warning banner is logged on every start and `/health` shows `status: warning`.

### Known gaps (not changed here)

- The login page still lacks `autocomplete` attributes, a rate limit and 2FA (README TODO). These belong to the planned shared auth module.
- Sessions, grants and JWKS are still in memory (README checklist).
- `src/config.js` now exports `{ buildConfig }` instead of the config object. It is an internal module of this application (nothing else imports it).
