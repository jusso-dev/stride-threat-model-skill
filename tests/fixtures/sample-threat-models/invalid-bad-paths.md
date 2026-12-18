# Hallucinated Path Threat Model

## Scope

References a path that does not exist: `src/app/api/nonexistent/route.ts`.

## Assets

- Tenant records (`prisma/schema.prisma`)

## Trust Boundaries

- TB-1: Internet -> API

## Data Flow Diagram

```mermaid
flowchart LR
  subgraph TB1["TB-1"]
    User --> API
  end
```

## STRIDE Matrix

| Category | Threat IDs | Rationale |
| --- | --- | --- |
| Spoofing | `TM-001` | Covered |
| Tampering | N/A | Read-only static service without mutable payloads |
| Repudiation | N/A | No state-changing operations exist in this fixture |
| Information Disclosure | N/A | No confidential data handled in this synthetic test |
| Denial of Service | N/A | Managed upstream by CDN edge throttling in test |
| Elevation of Privilege | `TM-001` | Covered |

## Threat Register

### TM-001: Hallucinated Evidence Threat

- **STRIDE:** Spoofing
- **Trust Boundary:** TB-1
- **Likelihood:** high
- **Impact:** high
- **Status:** open
- **Evidence:** `src/app/api/nonexistent/route.ts:99`
- **Mitigation:** Enforce authentication middleware on the route.

### TM-001: Duplicate ID Threat

- **STRIDE:** Elevation of Privilege
- **Trust Boundary:** TB-1
- **Likelihood:** low
- **Impact:** medium
- **Status:** unclear
- **Evidence:** `package.json`
- **Mitigation:** Verify permissions against backend policy.

## Assumptions & Out of Scope

- Synthetic invalid test fixture.
