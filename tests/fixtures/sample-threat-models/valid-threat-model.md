# Threat Model: Fixture Next.js AI SaaS

- **Version / Commit:** `fixture`
- **Last Updated:** `2026-12-18`
- **Mode:** `init`

## Scope

Covers the Next.js API route handler, Prisma PostgreSQL schema, container runtime, and GitHub Actions CI workflow in `package.json`, `prisma/schema.prisma`, `src/app/api/chat/route.ts`, `Dockerfile`, and `.github/workflows/ci.yml`.

## Assets

| Asset ID | Asset | Classification | Storage / Location | Security Objective |
| --- | --- | --- | --- | --- |
| A-01 | Tenant Documents | Confidential | PostgreSQL (`prisma/schema.prisma`) | Tenant Isolation, Confidentiality |
| A-02 | OpenAI API Key | Secret | Runtime env (`src/app/api/chat/route.ts`) | Confidentiality |

## Trust Boundaries

| Boundary ID | Boundary | From -> To | Controls Expected |
| --- | --- | --- | --- |
| TB-1 | Internet -> Next.js API | Untrusted Client -> `src/app/api/chat/route.ts` | Session Auth, Tenant Check, Rate Limit |
| TB-2 | App -> LLM Provider | API Handler -> OpenAI API | Input Validation, Output Sanitization, Token Caps |

## Data Flow Diagram

```mermaid
flowchart LR
  subgraph TB1["TB-1: Public Internet"]
    Client["Browser / API Client"]
  end

  subgraph TB2["TB-2: Next.js Runtime"]
    ChatAPI["POST /api/chat"]
  end

  subgraph TB3["TB-3: Data & External APIs"]
    PG[("PostgreSQL (Prisma)")]
    OpenAI["OpenAI API"]
  end

  Client -->|"HTTPS JSON"| ChatAPI
  ChatAPI -->|"Tenant Query"| PG
  ChatAPI -->|"Prompt Request"| OpenAI
```

## STRIDE Matrix

| STRIDE Category | Applicable Threat IDs | STRIDE+ Overlays Triggered | Summary / N/A Rationale |
| --- | --- | --- | --- |
| Spoofing | `TM-001` | Auth / Multi-Tenancy | Unauthenticated caller supplies arbitrary `tenantId` |
| Tampering | `TM-002` | AI/LLM | Unvalidated prompt input reaches LLM endpoint |
| Repudiation | `TM-003` | Multi-Tenancy | No audit logging on chat requests |
| Information Disclosure | `TM-001` | Multi-Tenancy / AI | Potential cross-tenant exposure once retrieval is wired |
| Denial of Service | `TM-004` | AI/LLM & API | Unbounded LLM calls enable Denial of Wallet |
| Elevation of Privilege | `TM-001` | Multi-Tenancy (BOLA) | Caller controls `tenantId` in JSON body without session check |

## Threat Register

### TM-001: Unauthenticated Access and Client-Controlled Tenant ID on Chat Endpoint

- **STRIDE:** Spoofing, Elevation of Privilege
- **STRIDE+:** Multi-Tenancy
- **Trust Boundary:** TB-1: Internet -> Next.js API
- **Likelihood:** high
- **Impact:** critical
- **Status:** open
- **Attacker Control & Prerequisites:** Any unauthenticated internet caller controls the JSON body (`prompt`, `tenantId`).
- **Attack Chain:** Standalone; chains directly into cross-tenant BOLA once `tenantId` is used to query `Document` rows in `prisma/schema.prisma`.
- **Evidence:** `src/app/api/chat/route.ts:3-10` (`POST` reads `tenantId` directly from `req.json()` without verifying a `next-auth` session).
- **Mitigation:** Verify the authenticated session via `next-auth` inside `src/app/api/chat/route.ts`, derive `tenantId` strictly from the user's verified tenant membership, and reject unauthenticated requests with HTTP 401.

### TM-002: Unvalidated Prompt Input Sent Directly to LLM Provider

- **STRIDE:** Tampering
- **STRIDE+:** AI/LLM & Agentic
- **Trust Boundary:** TB-2: App -> LLM Provider
- **Likelihood:** high
- **Impact:** medium
- **Status:** open
- **Attacker Control & Prerequisites:** Any caller controls `prompt` with no schema or length validation.
- **Attack Chain:** Standalone; escalates to data exfiltration if tools or RAG context are added without output controls.
- **Evidence:** `src/app/api/chat/route.ts:4-9` (`POST` passes raw `prompt` directly to `client.responses.create`).
- **Mitigation:** Validate `req.json()` with a strict Zod schema enforcing string type and max length, and sanitize/encode any rendered LLM output on the client.

### TM-003: Missing Audit Trail for LLM API Invocations

- **STRIDE:** Repudiation
- **STRIDE+:** Multi-Tenancy
- **Trust Boundary:** TB-1: Internet -> Next.js API
- **Likelihood:** medium
- **Impact:** low
- **Status:** open
- **Attacker Control & Prerequisites:** Any caller can invoke the endpoint without an attributed actor record.
- **Attack Chain:** Standalone.
- **Evidence:** `src/app/api/chat/route.ts:3-11` emits no structured audit log containing user ID, tenant ID, or token usage.
- **Mitigation:** Emit structured audit logs (actor ID, verified tenant ID, request ID, model, token usage) to a durable log sink without logging raw secrets.

### TM-004: Unthrottled OpenAI Endpoint Enables Token Exhaustion (Denial of Wallet)

- **STRIDE:** Denial of Service
- **STRIDE+:** AI/LLM & Agentic
- **Trust Boundary:** TB-1: Internet -> Next.js API
- **Likelihood:** high
- **Impact:** high
- **Status:** open
- **Attacker Control & Prerequisites:** Unauthenticated caller can send unlimited concurrent requests with arbitrarily long prompts.
- **Attack Chain:** Combines with `TM-001` (missing auth) to exhaust the `OPENAI_API_KEY` billing quota.
- **Evidence:** `src/app/api/chat/route.ts:5-9` sets no `max_output_tokens` cap and enforces no rate limit.
- **Mitigation:** Enforce per-user and per-tenant rate limits plus `max_output_tokens` caps and hard input size limits on `src/app/api/chat/route.ts`.

## Assumptions & Out of Scope

- **Assumptions:**
  - TLS termination and upstream DDoS mitigation are provided by the hosting platform (`UNCLEAR` — infrastructure config lives outside this repo).
  - Container runs as non-root `USER node` per `Dockerfile`, and CI runs with read-only `GITHUB_TOKEN` per `.github/workflows/ci.yml`.
- **Out of Scope:**
  - OpenAI internal infrastructure security and PostgreSQL host OS administration.
