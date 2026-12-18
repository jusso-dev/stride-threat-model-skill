---
id: "frameworks/cloudflare-workers"
category: "framework"
title: "Cloudflare Workers, Pages, D1, KV, R2 & Durable Objects"
applies_to: ["wrangler.toml", "wrangler.json", "wrangler.jsonc", "@cloudflare/workers-types", "wrangler"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Cloudflare Workers & Edge Platform Overlay

## Entry Points & Attack Surface

- Worker `fetch(request, env, ctx)`, `scheduled(event, env, ctx)`, `queue(batch, env, ctx)`, `email(...)`, and RPC/Service Binding methods (`WorkerEntrypoint`).
- Bindings declared in `wrangler.jsonc`/`wrangler.toml`: `d1_databases`, `kv_namespaces`, `r2_buckets`, `durable_objects`, `queues`, `services`, `ai`, `vars`, and Secrets (`env.*`).
- Public `*.workers.dev` preview URLs alongside custom routes, plus Cloudflare Access headers (`Cf-Access-Jwt-Assertion`).

## STRIDE Failure Modes

- **Spoofing:** Trusting `Cf-Access-Authenticated-User-Email` or `Cf-Connecting-IP` without cryptographically verifying `Cf-Access-Jwt-Assertion` against the Access team's JWKS (if `workers.dev` or direct Worker URL is still enabled, attackers can hit the Worker directly and forge headers!); leaving `workers_dev = true` bypassing Cloudflare Access/WAF rules attached only to the custom domain.
- **Tampering:** D1 SQL injection via template strings in `env.DB.prepare(\`SELECT ... ${input}\`)` instead of `.bind(...)`; R2/KV key injection via unvalidated user segments (`${tenantId}/${key}` with `../` or prefix collisions); Durable Object ID derivation from untrusted input allowing callers to target another tenant's DO instance (`idFromName(userInput)`).
- **Repudiation:** Relying only on ephemeral `console.log` without Logpush/Analytics Engine/durable audit writes for privileged mutations.
- **Information Disclosure:** Storing secrets in `[vars]` inside `wrangler.jsonc`/`wrangler.toml` (committed to git and visible in dashboard config) instead of encrypted Secrets (`wrangler secret put`); leaking cross-request state via module-level global variables/caches shared across isolate requests; public R2 buckets or unauthenticated presigned URL endpoints.
- **Denial of Service:** Unbounded `fetch()` fan-out, missing Cloudflare Rate Limiting / Turnstile on public write/AI endpoints, or hot-sharding a single global Durable Object causing contention/timeouts.
- **Elevation of Privilege:** Unauthenticated Service Binding RPC methods or internal Worker endpoints exposed on a public route; overly permissive CORS or missing tenant checks before `env.R2.get(key)` / `env.KV.get(key)` / `env.DO.get(id)`.

## Dangerous Sinks & Grep Patterns

```text
\.prepare\(\s*`[^`]*\$\{
idFromName\(|idFromString\(
Cf-Access-Authenticated-User-Email|Cf-Connecting-IP
workers_dev\s*[:=]\s*true
\[vars\]|"vars"\s*:
env\.[A-Z0-9_]+\.(get|put|delete)\(
new Response\(.*Access-Control-Allow-Origin.*\*
```

- **Module-level mutable globals**: V8 isolates handle multiple users' requests concurrently/sequentially—storing user session or tenant context in module scope causes cross-user data leaks!
- **`workers_dev = true`**: Exposes `*.workers.dev` bypassing custom-domain WAF, Access, and rate-limit rules.
- **`env.DB.prepare(\`...\${x}\`)`**: Direct SQLite injection in D1; always use `?` placeholders with `.bind(...)`.

## Expected Secure Patterns

- Disable `workers_dev: false` on production Workers protected by custom-domain WAF/Access rules, AND verify `Cf-Access-Jwt-Assertion` (signature, `aud`, `iss`, `exp`) inside the Worker itself.
- Keep all credentials out of `vars` in `wrangler.*`—bind them via Worker Secrets or Secrets Store.
- Parameterize every D1 query with `.prepare("... WHERE id = ? AND tenant_id = ?").bind(id, tenantId)`.
- Namespace KV, R2, and Durable Object keys with authenticated `tenantId` (`tenant:${tenantId}:${safeId}`) and validate segments against `/` and `..`.
- Keep all per-request state strictly inside request/execution scope (never module globals).

## Verification Checks

- [ ] `wrangler.jsonc`/`wrangler.toml` contains zero secrets under `vars` and sets `workers_dev: false` (or Worker enforces independent auth on all routes).
- [ ] Every D1 `prepare()` call uses `.bind()` placeholders with zero template interpolation.
- [ ] No request-scoped auth, session, or tenant data is stored in module-level variables.
- [ ] All KV, R2, and Durable Object lookups derive tenant prefixes from verified auth claims, never raw request parameters.
- [ ] If behind Cloudflare Access, the Worker cryptographically validates `Cf-Access-Jwt-Assertion` (or mark `UNCLEAR` if enforced externally without verification code).
