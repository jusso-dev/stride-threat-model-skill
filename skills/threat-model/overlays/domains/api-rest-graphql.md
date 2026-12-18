---
id: "domains/api-rest-graphql"
category: "domain"
title: "REST, GraphQL, tRPC & Webhook APIs (OWASP API Top 10)"
applies_to: ["graphql", "apollo-server", "openapi", "swagger", "@trpc/*", "*.graphql", "*.proto"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# REST, GraphQL, tRPC & Webhook API Overlay

## Entry Points & Attack Surface

- REST endpoints (`/api/v1/**`), GraphQL single endpoint (`/graphql`) with queries/mutations/subscriptions, tRPC procedures (`publicProcedure` vs `protectedProcedure`), gRPC services, file upload/export endpoints, and inbound/outbound webhook receivers/dispatchers.
- OpenAPI/Swagger specs, GraphQL SDL schemas, API versioning paths (`/api/v1` vs deprecated `/api/v0`), and reverse-proxy routing rules.

## STRIDE Failure Modes

- **Spoofing:** Unverified inbound webhooks (missing HMAC signature check or missing timestamp replay window); API keys passed in query strings (`?api_key=...`, leaked in proxy/CDN logs and browser history); shadow/legacy API versions (`/v1/admin`) missing auth middleware enforced on `/v2`.
- **Tampering:** **BOPLA / Mass Assignment** (accepting undeclared fields like `isAdmin`, `verified`, `planTier`, `price` in JSON/GraphQL input types); **BFLA (Broken Function Level Authorization)** where regular users invoke admin HTTP methods (`DELETE`, `PATCH`, `PUT`) or GraphQL mutations because authz is checked only in the UI or only on `GET`; race conditions / TOCTOU on financial, coupon, or quota endpoints lacking DB transactions/idempotency keys.
- **Repudiation:** Missing request IDs, actor attribution, and immutable logs on sensitive mutations, bulk exports, and webhook failures.
- **Information Disclosure:** **Excessive Data Exposure** (returning full model objects instead of explicit response schemas); **GraphQL introspection** enabled in production revealing internal/admin schema fields, or field-level resolvers lacking authz (`user { privateNotes }` reachable through nested relationships!); **SSRF via outbound webhooks / URL previews / PDF generators** allowing callers to probe internal IPs or cloud metadata (`169.254.169.254`).
- **Denial of Service:**
  - **REST:** Unbounded pagination (`?limit=1000000`), expensive unindexed search/filter parameters, missing rate limiting on public/auth/export routes.
  - **GraphQL:** Deeply nested circular queries (`user { friends { friends { ... } } }`), alias-based query batching (`a1: login(...) a2: login(...)` bypassing HTTP-level rate limits!), or array batching exhausting CPU/DB.
- **Elevation of Privilege:** **BOLA/IDOR** on predictable numeric IDs or unverified UUIDs across REST routes and GraphQL `node(id: ...)` resolvers; tRPC endpoints accidentally using `publicProcedure` instead of `protectedProcedure` / `adminProcedure`.

## Dangerous Sinks & Grep Patterns

```text
introspection:\s*true|playground:\s*true|graphiql:\s*true
publicProcedure|AllowAny|permitAll
webhook|signature|x-hub-signature|stripe-signature
req\.body|input\b.*update\(|patch\(
limit|pageSize|perPage|take:\s*
fetch\(\s*(req\.|input\.|body\.|url)|axios\.(get|post)\(\s*(req\.|input\.)
```

- **GraphQL alias batching**: Sending 500 aliased `login` or `verifyOtp` mutations in a single `POST /graphql` bypasses standard per-HTTP-request rate limiters.
- **GraphQL nested field resolvers**: Checking auth only on root `Query.me` still allows data leaks if `Query.post { author { email, billing } }` resolves unchecked.
- **Webhook verification**: Must hash the **raw** request bytes, compare with constant-time equality, and reject timestamps older than ~5 minutes.

## Expected Secure Patterns

- Enforce fail-closed auth & function-level authorization per route/procedure/resolver, plus object-level ownership checks on every resource ID.
- Define explicit input and output schemas (strip unknown properties on write; project explicit allowlisted fields on read) and enforce hard pagination caps (e.g., `max <= 100`).
- For GraphQL: enforce query depth limits, query complexity/cost analysis, alias/batch limits, disable introspection in production (if private API), and enforce field-level authz on sensitive types.
- For webhooks: verify HMAC signatures over raw request bytes with replay-window timestamps; for outbound webhooks/URL fetches, validate scheme (`https` only), block RFC1918/loopback/link-local IPs after DNS resolution, and disable unsafe redirects.
- Protect balance/quota/redemption mutations with atomic DB transactions, `SELECT ... FOR UPDATE` or optimistic locking, and idempotency keys.

## Verification Checks

- [ ] Every REST route, tRPC procedure, and GraphQL query/mutation enforces authentication, function-level role checks, and object-level ownership checks.
- [ ] All write endpoints reject or strip unexpected fields (no mass assignment of `role`, `tenantId`, `status`, or billing fields) and cap list pagination limits.
- [ ] GraphQL servers enforce depth/complexity limits, batching/alias limits, and field-level authorization on sensitive nested objects.
- [ ] Inbound webhooks validate HMAC signatures over raw payloads with constant-time compare + replay window; outbound webhook/URL fetchers enforce SSRF IP blocking.
- [ ] Sensitive financial/quota/redeem mutations use atomic transactions or idempotency keys to prevent race conditions.
