# Broken Threat Model

## Scope

Minimal broken doc missing Assets, Trust Boundaries, and Assumptions.

## Data Flow Diagram

```mermaid
flowchart LR
  subgraph TB1["Unclosed boundary"]
    A --> B
```

## STRIDE Matrix

| STRIDE Category | Threat IDs | Notes |
| --- | --- | --- |
| Spoofing | `TM-001` | Only one category evaluated |
| Tampering | N/A | |

## Threat Register

### TM-001: Incomplete Threat

- **STRIDE:** Spoofing
- **Status:** maybe
