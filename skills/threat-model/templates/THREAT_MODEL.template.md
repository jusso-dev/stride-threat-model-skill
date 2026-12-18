# Threat Model: <System / Repository Name>

- **Version / Commit:** `<git-sha-or-tag>`
- **Last Updated:** `<YYYY-MM-DD>`
- **Mode:** `init` | `update`
- **Loaded Overlays:** `<comma-separated overlays from detect-stack.mjs>`
- **Companion Machine Spec:** `threat-model.json`

## Scope

Describe the exact services, packages, and runtime boundaries covered by this threat model. State the repository root and any modules intentionally excluded.

- **In Scope:** `<services, APIs, workers, IaC, CI workflows present in repo>`
- **Primary Deployment Target:** `<e.g. Cloudflare Workers, AWS Lambda, Kubernetes, Vercel/Next.js>`
- **Audit Integration:** Structured for downstream automated security review (e.g., Cloudflare `security-audit-skill` can consume the Entry Points, Trust Boundaries, and Open Threats below directly).

## Assets

| Asset ID | Asset | Classification | Storage / Location | Security Objective |
| --- | --- | --- | --- | --- |
| A-01 | `<e.g. Tenant Customer Records>` | Confidential / PII | `<e.g. PostgreSQL via prisma/schema.prisma>` | Confidentiality, Integrity, Tenant Isolation |
| A-02 | `<e.g. Session / Signing Keys>` | Secret | `<e.g. Runtime env / KMS — UNCLEAR if rotated>` | Confidentiality |

### Actors & Entry Points

| Actor | Privilege Level | Entry Points (Code Paths) | Auth Mechanism |
| --- | --- | --- | --- |
| `<e.g. Anonymous Internet User>` | Unauthenticated | `<e.g. POST /api/auth/login (src/routes/auth.ts)>` | None |
| `<e.g. Authenticated Tenant User>` | Tenant Member | `<e.g. POST /api/chat (src/app/api/chat/route.ts)>` | `<e.g. JWT / OIDC Session>` |

### Data Stores & External Dependencies

| Component | Type | Trust Level | Code Reference |
| --- | --- | --- | --- |
| `<e.g. Primary DB>` | PostgreSQL | Trusted internal | `<e.g. prisma/schema.prisma>` |
| `<e.g. LLM Provider API>` | External HTTPS API | Untrusted output / third-party | `<e.g. src/lib/llm.ts>` |

## Trust Boundaries

| Boundary ID | Boundary | From -> To | Controls Expected |
| --- | --- | --- | --- |
| TB-1 | Public Internet -> Application Edge | Untrusted Client -> API Handler | TLS, AuthN, Rate Limiting, Input Validation |
| TB-2 | Application -> Data Store | App Service -> Database / Cache | Parameterized Queries, Tenant Scoping / RLS |
| TB-3 | Untrusted Content -> LLM / Tool Layer | User/RAG Input -> Model & Tools | Prompt Isolation, Output Validation, Least-Privilege Tools |

## Data Flow Diagram

```mermaid
flowchart LR
  subgraph TB1["TB-1: Public Internet"]
    User["User / Client"]
  end

  subgraph TB2["TB-2: Application Runtime"]
    API["API / Route Handlers"]
    Auth["Auth Middleware"]
  end

  subgraph TB3["TB-3: Data & External Services"]
    DB[("Primary Database")]
    Ext["External API / LLM"]
  end

  User -->|"HTTPS Request"| API
  API -->|"Verify Token"| Auth
  API -->|"Scoped Query"| DB
  API -->|"Outbound API Call"| Ext
```

## STRIDE Matrix

Every STRIDE category must map to at least one `TM-NNN` threat ID or state `N/A` with a concrete technical rationale.

| STRIDE Category | Applicable Threat IDs | STRIDE+ Overlays Triggered | Summary / N/A Rationale |
| --- | --- | --- | --- |
| Spoofing | `TM-001` | Auth / OIDC | `<Brief summary of identity risks or N/A rationale>` |
| Tampering | `TM-002` | API / Supply Chain | `<Brief summary>` |
| Repudiation | `TM-003` | Multi-Tenancy | `<Brief summary>` |
| Information Disclosure | `TM-004` | AI/LLM / Cloud | `<Brief summary>` |
| Denial of Service | `TM-005` | API / Edge | `<Brief summary>` |
| Elevation of Privilege | `TM-006` | Multi-Tenancy (BOLA/IDOR) | `<Brief summary>` |

## Threat Register

Preserve stable Threat IDs (`TM-001`, `TM-002`, ...) across updates. Never renumber or reuse retired IDs.

### TM-001: <Concise Threat Title>

- **STRIDE:** `<Spoofing | Tampering | Repudiation | Information Disclosure | Denial of Service | Elevation of Privilege>`
- **STRIDE+:** `<Optional: Multi-Tenancy | AI/LLM & Agentic | Supply Chain & CI/CD | Cloud/IAM & Edge | None>`
- **Trust Boundary:** `<TB-1: ...>`
- **Likelihood:** `<low | medium | high | critical>`
- **Impact:** `<low | medium | high | critical>`
- **Status:** `<open | mitigated | accepted | unclear>`
- **Attacker Control & Prerequisites:** `<Who controls which input, required auth/role, and preconditions>`
- **Attack Chain:** `<Describe how primitives chain into higher impact, or "Standalone">`
- **Evidence:** `<Cite verified repo-relative path(s) and symbol(s), e.g. src/app/api/chat/route.ts:42 (POST), or UNCLEAR with reason>`
- **Mitigation:** `<Concrete code, config, or architectural control with target file/layer>`

## Assumptions & Out of Scope

- **Assumptions:**
  - `<e.g. TLS termination and DDoS protection are handled by the upstream edge proxy (UNCLEAR — config outside repo).>`
- **Out of Scope:**
  - `<e.g. Physical host security, endpoint compromise of developer workstations, third-party SaaS internal infrastructure.>`
- **Open Verification Items (`UNCLEAR`):**
  - `<List anything that could not be confirmed from repository source code alone.>`
