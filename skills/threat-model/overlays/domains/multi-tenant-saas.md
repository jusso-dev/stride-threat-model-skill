---
id: "domains/multi-tenant-saas"
category: "domain"
title: "Multi-Tenant SaaS & Object-Level Authorization (STRIDE+)"
applies_to: ["tenantId", "tenant_id", "organizationId", "org_id", "workspaceId", "stripe", "ROW LEVEL SECURITY"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Multi-Tenant SaaS & Object-Level Authorization Overlay (STRIDE+)

## Entry Points & Attack Surface

- Every tenant-scoped API route, GraphQL resolver, Server Action, webhook receiver, background worker/queue consumer, file export/download endpoint, search index, and cache lookup.
- Tenant onboarding, user invitation, role/membership management, SSO/SAML domain claiming, billing/subscription webhooks, and admin impersonation flows.

## STRIDE Failure Modes

- **Spoofing:** Accepting `tenantId` / `orgId` from HTTP headers (`X-Tenant-Id`), query params, URL path, or request body without verifying the authenticated user holds an active membership in that tenant; weak domain-based SSO auto-join allowing an attacker to claim a tenant's domain.
- **Tampering:** Cross-tenant write BOLA/IDOR (`UPDATE items SET ... WHERE id = $1` without `AND tenant_id = $2`); mass assignment allowing a user to change `record.tenantId` to move objects across tenants; unverified Stripe/billing webhooks allowing plan/seat tampering.
- **Repudiation:** Missing tenant-scoped audit trails for membership changes, role grants, API key rotation, SSO configuration edits, and support-staff impersonation (must log both `actorUserId` and `impersonatedUserId`).
- **Information Disclosure:** Cross-tenant read BOLA/IDOR on single-resource fetches (`/api/invoices/:id`), file downloads, or presigned S3/R2 URLs; shared Redis/CDN cache keys lacking `tenantId` prefix (Tenant A's cached response served to Tenant B); shared vector DB / RAG search index queries omitting metadata `tenant_id` filter; background jobs reusing a previous tenant's DB connection (`SET app.current_tenant` leaking across pooled connections!).
- **Denial of Service:** Noisy-neighbor exhaustion—one tenant flooding shared queues, DB connections, exports, or LLM quotas without per-tenant rate limits and concurrency caps.
- **Elevation of Privilege:** Horizontal escalation across tenants (BOLA) or vertical escalation within a tenant (member invoking org-admin routes like invite/billing/SSO config); stale JWT `org_role` or `org_id` claims remaining valid after a user is removed from a tenant.

## Dangerous Sinks & Grep Patterns

```text
findUnique\(\s*\{\s*where:\s*\{\s*id\b|findById\(|getById\(
WHERE\s+id\s*=\s*(\$1|\?|:[a-zA-Z]+)
req\.(headers|query|body|params)\[?['"]?(tenant|org|workspace)
redis\.(get|set)\(|cache\.(get|set)\(
SET\s+(LOCAL\s+)?app\.|ROW\s+LEVEL\s+SECURITY
stripe\.webhooks\.constructEvent|impersonat
```

- **`findUnique({ where: { id } })` / `WHERE id = $1`**: Primary cause of cross-tenant BOLA/IDOR when `tenantId` is not enforced in the `WHERE` clause or DB RLS policy.
- **Pooled PostgreSQL `SET app.current_tenant` (without `LOCAL`)**: Session-level GUCs persist when a connection returns to the pool, leaking Tenant A's RLS context into Tenant B's query!
- **Cache keys without `tenantId`**: `cache.get("dashboard:summary")` serves one tenant's data to another.

## Expected Secure Patterns

- Derive `tenantId` strictly from the verified session/token + active membership check (never trust unverified client-supplied tenant IDs).
- Enforce defense-in-depth tenant isolation: scope EVERY query with `WHERE id = $1 AND tenant_id = $2` AND enable PostgreSQL Row-Level Security (`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`) using transaction-scoped `SET LOCAL app.current_tenant = ...`.
- Prefix all Redis cache keys, S3/R2 object paths, queue payloads, and vector/search index filters with authenticated `tenantId`.
- Enforce both tenant membership AND role/permission checks on every admin/billing/invite route; revoke or re-check membership on sensitive mutations rather than blindly trusting long-lived JWT org claims.
- Verify billing webhook signatures (`stripe.webhooks.constructEvent`) with raw request bodies and enforce idempotency keys.

## Verification Checks

- [ ] Every single-record read/update/delete query filters by both resource `id` AND authenticated `tenantId` (or enforces `FORCE ROW LEVEL SECURITY` with `SET LOCAL`).
- [ ] All Redis/memory cache keys, object-storage keys, and vector/search queries include verified `tenantId` scoping.
- [ ] Tenant-switching or `X-Tenant-Id` headers verify active membership and role in the database/session store.
- [ ] Removed tenant members lose access promptly (short token TTL or live membership check on sensitive operations).
- [ ] Per-tenant quotas/rate limits exist on expensive jobs, exports, and API endpoints (or mark `UNCLEAR` if enforced at API gateway outside repo).
