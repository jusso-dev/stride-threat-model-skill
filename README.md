# STRIDE Threat Model — Agent Skills Repository

A modular, open-source Agent Skills repository for evidence-backed **STRIDE** and **STRIDE+** software threat modelling across languages, web frameworks, cloud platforms, and modern threat surfaces (multi-tenancy, AI/LLM/MCP, and CI/CD supply chain).

Designed for standard coding-agent harnesses (**Claude Code**, **Cursor**, **Codex CLI**, **OpenCode**) with **zero external runtime dependencies** (Node 20+ ESM built-ins only).

## Why This Repo

- **Evidence over guesswork:** Every threat cites verified file paths and symbols on disk; external controls outside the repo are marked `UNCLEAR` instead of invented.
- **Lean agent context via lazy overlays:** A deterministic detector ([detect-stack.mjs](skills/threat-model/scripts/detect-stack.mjs)) inspects manifests and tells the agent the exact language, framework, and domain overlays to read—nothing else.
- **Hard quality floor:** [validate-threat-model.mjs](skills/threat-model/scripts/validate-threat-model.mjs) verifies required sections, complete STRIDE coverage, Mermaid DFD structure, threat metadata, companion JSON sync, and real file paths before the agent finishes.
- **Living artifact:** Stable Threat IDs (`TM-001`, `TM-002`, ...) survive updates, drift verification, and PR-level diffs.

## Quick Start & Installation

Install into Claude Code, Cursor, Codex CLI, or OpenCode using the Agent Skills CLI:

```bash
npx skills add jusso-dev/stride-threat-model-skill
```

Or clone directly and point your agent at [skills/threat-model/SKILL.md](skills/threat-model/SKILL.md).

**Requirements:** Node.js `>=20.0.0` (no `npm install` needed).

## Usage Modes

Invoke the `/threat-model` skill (or ask your coding agent to run `threat-model`) in one of four explicit modes:

| Mode | Example Prompt | Output |
| --- | --- | --- |
| **`init`** | `/threat-model init` | Full initial `THREAT_MODEL.md` + `threat-model.json`, validated against the codebase |
| **`diff`** | `/threat-model diff main...HEAD` | Incremental PR STRIDE review flagging new entry points, trust boundaries, auth changes, or broken assumptions |
| **`verify`** | `/threat-model verify` | Audits `mitigated`/`accepted` threats against current code paths and flags mitigation drift or dead citations |
| **`update`** | `/threat-model update` | Refreshes `THREAT_MODEL.md` & `threat-model.json` while preserving all existing stable Threat IDs (`TM-001`, ...) |

## Architecture & Lazy Overlays

```text
skills/threat-model/
├── SKILL.md                          # Core 6-phase orchestrator
├── scripts/
│   ├── detect-stack.mjs              # Deterministic stack & overlay detector
│   ├── validate-threat-model.mjs     # Hard quality-floor validator for THREAT_MODEL.md
│   └── validate-repo.mjs             # CI linter for this skills repo
├── templates/
│   ├── THREAT_MODEL.template.md      # Human + machine-friendly output template
│   └── OVERLAY.template.md           # Schema template for new overlays
└── overlays/
    ├── languages/                    # typescript, python, go, rust, csharp, java
    ├── frameworks/                   # nextjs, express-fastify-hono, fastapi-django,
    │                                 # aspnet-core, spring-boot, cloudflare-workers,
    │                                 # aws-serverless, kubernetes-docker
    └── domains/                      # auth-oidc-jwt, multi-tenant-saas, ai-llm-mcp,
                                      # cicd-supply-chain, api-rest-graphql
```

### 6-Phase Workflow

1. **Discovery & Stack Detection:** Runs `node skills/threat-model/scripts/detect-stack.mjs <repo-path>` to identify languages, frameworks, auth, datastores, IaC, and AI/LLM surfaces.
2. **System Decomposition:** Catalogues assets, actors, entry points, data stores, external dependencies, trust boundaries (`TB-1`, ...), and produces a Mermaid Data Flow Diagram (DFD).
3. **STRIDE Analysis:** Evaluates Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege per trust boundary using **only** the detected overlays.
4. **STRIDE+ Extensions:** Layers multi-tenancy (BOLA/IDOR, RLS), AI/LLM/MCP (prompt injection, excessive agency, exfiltration), CI/CD supply chain (`pull_request_target`, script injection, action pinning), and cloud/edge misconfigurations.
5. **Evidence & Attack Chaining:** Grounds every threat in verified repo paths/symbols, attacker input control, prerequisites, and chained attack scenarios.
6. **Output & Validation:** Writes `THREAT_MODEL.md` + `threat-model.json` and runs `validate-threat-model.mjs` until zero `FAIL` checks remain.

## Running the Deterministic Scripts Directly

```bash
# Detect stack and required overlays for any target repo
node skills/threat-model/scripts/detect-stack.mjs /path/to/target-repo

# Validate a generated THREAT_MODEL.md (and optional threat-model.json)
node skills/threat-model/scripts/validate-threat-model.mjs \
  /path/to/target-repo/THREAT_MODEL.md \
  /path/to/target-repo \
  --json /path/to/target-repo/threat-model.json

# Lint this skills repository and run tests
node skills/threat-model/scripts/validate-repo.mjs .
node --test tests/*.test.mjs
```

## Pairing with CI & Downstream Security Auditors

`THREAT_MODEL.md` and `threat-model.json` are structured so downstream security-review skills (such as Cloudflare's `security-audit-skill`) can ingest your **Entry Points**, **Trust Boundaries**, **Assumptions**, and **Open Threats** as high-signal context before deep code auditing.

Add a lightweight CI gate in your target repository so `THREAT_MODEL.md` never drifts out of date when routes or files move:

```yaml
- name: Validate THREAT_MODEL.md
  run: |
    node path/to/validate-threat-model.mjs THREAT_MODEL.md . --json threat-model.json
```

Pair this with `/threat-model diff origin/main...HEAD` during PR review to catch new unauthenticated routes, missing tenant filters, or unsafe workflow triggers before merge.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the overlay schema, context budgets, and pull request checklist.

## License

[MIT](LICENSE)
