# Contributing to STRIDE Threat Model Skill

Contributions of new overlays, sharper grep sinks, stronger detection heuristics, and validator improvements are welcome.

## Design Principles

1. **Zero external runtime dependencies:** Scripts under [skills/threat-model/scripts/](skills/threat-model/scripts) must use Node 20+ ESM built-ins only (`node:*`).
2. **Concrete code checks over generic advice:** Every overlay must cite real APIs, config flags, grep patterns, and idiomatic fixes—never filler checklists.
3. **Lean context budgets:** Every overlay must stay at or below **200 lines** and **14,000 bytes** so agents stay sharp without context bloat.

## Adding or Improving an Overlay

1. Copy [skills/threat-model/templates/OVERLAY.template.md](skills/threat-model/templates/OVERLAY.template.md) into the matching directory:
   - `skills/threat-model/overlays/languages/<slug>.md` (`category: "language"`)
   - `skills/threat-model/overlays/frameworks/<slug>.md` (`category: "framework"`)
   - `skills/threat-model/overlays/domains/<slug>.md` (`category: "domain"`)
2. Populate required YAML frontmatter:
   - `id`: must match `<dir>/<slug>` (for example, `frameworks/sveltekit`).
   - `category`: `language` | `framework` | `domain`.
   - `title`: concise human-readable title.
   - `applies_to`: non-empty list of manifests, packages, or file signals.
   - `stride_focus`: non-empty list of applicable STRIDE categories.
3. Include all five required H2 sections in exact order:
   1. `## Entry Points & Attack Surface`
   2. `## STRIDE Failure Modes`
   3. `## Dangerous Sinks & Grep Patterns`
   4. `## Expected Secure Patterns`
   5. `## Verification Checks`
4. Register the new overlay in `OVERLAY_CATALOG` and add manifest detection rules in [skills/threat-model/scripts/detect-stack.mjs](skills/threat-model/scripts/detect-stack.mjs).
5. Add or update fixture coverage in [tests/detect-stack.test.mjs](tests/detect-stack.test.mjs).

## Local Validation Checklist

Run both commands before opening a pull request (enforced by [.github/workflows/ci.yml](.github/workflows/ci.yml)):

```bash
node skills/threat-model/scripts/validate-repo.mjs .
node --test tests/*.test.mjs
```

`validate-repo.mjs` checks:
- YAML frontmatter on [skills/threat-model/SKILL.md](skills/threat-model/SKILL.md) and every overlay
- Overlay section schema, ordering, and non-empty bodies
- Context size/line budgets
- 1:1 parity between `OVERLAY_CATALOG` in `detect-stack.mjs` and files on disk
- Broken internal markdown links
- Zero external runtime dependencies
