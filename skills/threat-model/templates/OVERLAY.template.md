---
id: "<languages|frameworks|domains>/<slug>"
category: "<language|framework|domain>"
title: "<Concise Overlay Title>"
applies_to: ["<manifest-or-signal-1>", "<manifest-or-signal-2>"]
stride_focus: ["Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# <Concise Overlay Title>

Keep overlays concise (under 200 lines) and grounded in concrete APIs, sinks, and code checks.

## Entry Points & Attack Surface

- List the exact ingress points, configuration files, middleware layers, or execution triggers introduced by this technology or domain.
- Note implicit trust boundaries (e.g., serialization boundaries, SSR/client hydration, build-time vs runtime, tenant boundaries).

## STRIDE Failure Modes

- **Spoofing:** Concrete failure mode specific to this stack.
- **Tampering:** Concrete failure mode specific to this stack.
- **Repudiation:** Concrete failure mode specific to this stack.
- **Information Disclosure:** Concrete failure mode specific to this stack.
- **Denial of Service:** Concrete failure mode specific to this stack.
- **Elevation of Privilege:** Concrete failure mode specific to this stack.

## Dangerous Sinks & Grep Patterns

Provide exact APIs, config flags, and ripgrep-friendly patterns to locate high-risk code paths:

```text
# Example patterns (replace with real stack-specific patterns)
pattern_one|pattern_two
```

- **`<sink-or-flag>`**: Why it is dangerous and what attacker control turns it exploitable.

## Expected Secure Patterns

- Concrete, idiomatic secure alternative for each major failure mode above.
- Reference exact APIs, middleware, or compiler/framework defaults that enforce the control.

## Verification Checks

- [ ] Concrete yes/no check an agent can verify directly in repository code.
- [ ] Second concrete check tied to config or route handlers.
- [ ] Mark as `UNCLEAR` if `<external control>` cannot be verified in-repo.
