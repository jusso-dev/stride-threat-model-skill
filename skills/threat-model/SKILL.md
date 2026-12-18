---
name: threat-model
description: Evidence-backed STRIDE and STRIDE+ software threat modelling across languages, frameworks, and cloud platforms. Generates and maintains THREAT_MODEL.md, threat-model.json, and PR-level threat diffs with deterministic stack detection and validation.
argument-hint: "[init|diff|verify|update] [target-path-or-git-ref]"
version: "1.0.0"
license: MIT
---

# STRIDE & STRIDE+ Threat Modelling Orchestrator

Produce rigorous, evidence-backed, continuously maintainable threat models grounded strictly in code observed in the target repository. Output is structured for both human review and downstream security auditors (such as Cloudflare's `security-audit-skill`).

## Modes

Select the mode from the user's request (default to `init` if no `THREAT_MODEL.md` exists, or `update` if one already exists):

- **`init`**: Build a full initial `THREAT_MODEL.md` and `threat-model.json` from the repository.
- **`diff [git-ref]`**: Run an incremental STRIDE review on staged changes, a branch diff (`git diff main...HEAD`), or a PR. Flag only newly introduced or modified entry points, trust-boundary crossings, auth/authz changes, data flows, or broken assumptions. Output a concise PR Threat Diff report and list any existing `TM-NNN` IDs affected.
- **`verify`**: Audit every `mitigated` and `accepted` threat in `THREAT_MODEL.md` against current code paths. Flag mitigation drift, removed guards, newly bypassed routes, or dead file citations without silently rewriting history.
- **`update`**: Refresh `THREAT_MODEL.md` and `threat-model.json` after architectural or code changes. **Preserve all existing stable Threat IDs (`TM-001`, `TM-002`, ...)**; never renumber or reuse retired IDs. Mark obsolete threats as `mitigated` or `accepted` with rationale, and assign the next sequential ID for new threats.

## Hard Rules

1. **No hallucinated components or file paths.** Every component, route, datastore, and symbol must be verified in the repository.
2. **Lazy overlay loading.** Read ONLY the overlay files returned by `scripts/detect-stack.mjs` (plus any overlay explicitly requested by the user). Never preload unrelated overlays.
3. **Mark uncertainty explicitly.** If a deployment control, WAF rule, IAM policy, or external IdP config lives outside the repo and cannot be confirmed, mark status or evidence as `UNCLEAR` with what needs verification—never guess.
4. **Hard validation gate.** Do not finish `init` or `update` until `scripts/validate-threat-model.mjs` exits `0` with zero `FAIL` items.

---

## 6-Phase Workflow

Resolve `<skill-dir>` as the directory containing this `SKILL.md` file.

### Phase 1: Discovery & Stack Detection

1. Run the deterministic stack detector on the target repository:
   ```bash
   node <skill-dir>/scripts/detect-stack.mjs <repo-path>
   ```
2. Parse the JSON output (`detected`, `overlays`, `overlayPaths`, `evidence`).
3. Confirm key manifests, entry-point routers, auth middleware, IaC files, and CI workflows by reading them directly.
4. In `diff` mode, also run `git diff --stat <base>...HEAD` and read the changed hunks before proceeding.

### Phase 2: System Decomposition

Catalogue only what exists in the repository:

1. **Assets**: sensitive data (PII, credentials, session tokens, API keys, tenant data, billing state, LLM prompts/RAG corpora) and critical capabilities (admin actions, tool execution, CI secrets, deploy pipelines).
2. **Actors**: unauthenticated users, authenticated users, tenant admins, service accounts, third-party webhooks, CI runners, autonomous agents/LLM callers.
3. **Entry Points**: HTTP/GraphQL/RPC routes, Server Actions, CLI args, message queues, webhook receivers, scheduled triggers, MCP tools, CI triggers.
4. **Data Stores & External Dependencies**: databases, caches, object stores, IdPs, LLM APIs, payment providers, third-party APIs.
5. **Trust Boundaries**: numbered boundaries (`TB-1`, `TB-2`, ...) wherever privilege level, network zone, tenant context, or data trustworthiness changes (e.g., Internet -> Edge/API, App -> DB, Untrusted Data -> LLM Context, PR Fork -> CI Runner).
6. **Mermaid Data Flow Diagram (DFD)**: draw a `flowchart LR` or `flowchart TD` grouping components into `subgraph` trust boundaries with labelled data-flow edges.

### Phase 3: STRIDE-per-Boundary & STRIDE-per-Interaction Analysis

1. Load **only** the overlay files listed in `overlayPaths` from Phase 1.
2. For each loaded overlay, run targeted grep/code searches using its **Dangerous Sinks & Grep Patterns** and evaluate its **STRIDE Failure Modes** and **Verification Checks** against the codebase.
3. Evaluate every trust-boundary crossing and critical interaction across all six STRIDE categories:
   - **Spoofing** (identity forgery, session/JWT/OIDC/webhook auth flaws)
   - **Tampering** (integrity violations, SQL/command/template injection, mass assignment, unsigned webhooks)
   - **Repudiation** (missing tamper-evident audit logs for auth, admin, billing, or destructive actions)
   - **Information Disclosure** (cross-tenant leaks, SSRF, verbose errors, secret exposure, PII in logs)
   - **Denial of Service** (unbounded queries/uploads, ReDoS, missing rate/cost limits, GraphQL depth/batching, LLM token exhaustion)
   - **Elevation of Privilege** (broken RBAC/ABAC, BOLA/IDOR, path traversal, sandbox/container escape, CI privilege escalation)
4. Every STRIDE category must appear in the **STRIDE Matrix** with linked `TM-NNN` IDs—or `N/A` with a specific technical rationale.

### Phase 4: STRIDE+ Extensions

Layer modern threat classes onto STRIDE findings wherever the detected stack or codebase exhibits the surface:

- **Multi-Tenancy & Object-Level Authorization**: BOLA/IDOR, missing `tenant_id` scoping in queries/caches/storage keys, cross-tenant webhook or background-job confusion, missing PostgreSQL RLS or broken tenant context propagation.
- **AI/LLM & Agentic Surfaces**: direct and indirect prompt injection, untrusted RAG/web/email content entering system prompts, MCP/tool-call abuse, excessive agency (write/delete/shell tools without human approval or least privilege), system prompt / PII / tool-secret exfiltration.
- **Supply Chain & CI/CD**: GitHub Actions `pull_request_target` with untrusted checkout, `${{ github.event.* }}` script injection, unpinned third-party actions, overly broad `GITHUB_TOKEN` permissions, lockfile/postinstall trust, secret leakage in build artifacts.
- **Cloud, IAM & Edge Misconfiguration**: wildcard IAM policies, SSRF to IMDSv1/metadata endpoints, public storage buckets, permissive CORS/host-header trust, unauthenticated Cloudflare Worker/Lambda internal endpoints, privileged containers.

### Phase 5: Evidence & Attack Chaining

For every candidate threat:

1. **Cite real evidence**: exact repo-relative file path(s) and function/symbol names (e.g., `` `src/app/api/chat/route.ts:42` `` (`POST`)).
2. **State attacker control & prerequisites**: who controls the input, what authentication/role is required, and what conditions must hold.
3. **Chain primitives**: when two lower-severity weaknesses combine into a higher-impact path (e.g., SSRF + IMDSv1 -> AWS IAM credential theft, or indirect prompt injection + unguarded MCP tool -> RCE/data exfiltration), link them into a single concrete attack scenario and note the chained primitives.
4. **Rate realistically**: assign `Likelihood` and `Impact` (`low` | `medium` | `high` | `critical`) and `Status` (`open` | `mitigated` | `accepted` | `unclear`).
5. **Write actionable mitigations**: reference exact files, middleware, or config changes—never generic advice.

### Phase 6: Output & Validation

1. In `init` / `update` mode:
   - Write `THREAT_MODEL.md` following [templates/THREAT_MODEL.template.md](templates/THREAT_MODEL.template.md).
   - Write companion `threat-model.json` matching the schema below so CI and downstream tools can diff threats deterministically.
   - Run the validator:
     ```bash
     node <skill-dir>/scripts/validate-threat-model.mjs THREAT_MODEL.md <repo-path> --json threat-model.json
     ```
   - Fix **every** `FAIL` item and re-run until exit code is `0`. Address `WARN` items where practical.
2. In `diff` mode:
   - Output the PR Threat Diff summary (Changed Trust Boundaries, New/Modified Threats, Broken Assumptions, Verification Checklist) directly in the response (or to the requested output path).
3. In `verify` mode:
   - Report `VERIFIED`, `DRIFT`, or `UNCLEAR` for each existing threat in `THREAT_MODEL.md` with exact code-path evidence, and run `validate-threat-model.mjs` to catch stale file references.

---

## Companion `threat-model.json` Schema

```json
{
  "schemaVersion": "1.0.0",
  "generatedAt": "2026-12-18T00:00:00Z",
  "scope": { "repository": "<name>", "commit": "<sha-or-unknown>", "overlays": ["overlays/..."] },
  "trustBoundaries": [{ "id": "TB-1", "name": "...", "description": "..." }],
  "threats": [
    {
      "id": "TM-001",
      "title": "...",
      "stride": "Elevation of Privilege",
      "stridePlus": ["multi-tenancy"],
      "trustBoundary": "TB-1",
      "likelihood": "high",
      "impact": "critical",
      "status": "open",
      "attackerControl": "...",
      "prerequisites": "...",
      "evidence": ["src/api/orders.ts:48"],
      "chainedWith": [],
      "mitigation": "..."
    }
  ]
}
```
