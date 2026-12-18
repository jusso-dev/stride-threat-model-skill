---
id: "languages/typescript"
category: "language"
title: "TypeScript & JavaScript (Node.js / Edge Runtimes)"
applies_to: ["package.json", "tsconfig.json", "*.ts", "*.tsx", "*.js", "*.mjs"]
stride_focus: ["Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# TypeScript & JavaScript Security Overlay

## Entry Points & Attack Surface

- HTTP/RPC payloads parsed via `JSON.parse`, `req.json()`, `URLSearchParams`, `FormData`, and dynamic property access (`obj[key]`).
- TypeScript types are erased at runtime: `as MyType` casts provide zero validation against attacker-controlled JSON or headers.
- Server-side rendering, template engines, child-process invocations, dynamic `import()` / `require()`, and filesystem helpers (`node:fs`).
- Package lifecycle hooks (`preinstall`, `postinstall`) and transitive dependency resolution in `package.json` and lockfiles.

## STRIDE Failure Modes

- **Spoofing:** Non-constant-time secret comparison (`===` on HMAC/API keys) enabling timing leaks; trusting `req.headers['x-forwarded-for']` or unsigned cookies as identity.
- **Tampering:** Prototype pollution via recursive merge/clone helpers (`__proto__`, `constructor`, `prototype`); command injection through `child_process.exec` / `shell: true`; SQL injection via template literals (`\`SELECT ... ${id}\``); DOM/SSR XSS via raw HTML sinks.
- **Repudiation:** Unstructured `console.log` without actor ID, request ID, or action result; swallowing exceptions in empty `catch {}` blocks around auth or payment logic.
- **Information Disclosure:** Returning `err.stack` or raw ORM/SQL errors in HTTP responses; serializing full DB rows (`...user`) including `passwordHash` or internal tokens; SSRF via `fetch(userUrl)` to internal/metadata endpoints.
- **Denial of Service:** Catastrophic backtracking (ReDoS) in hand-written regexes on untrusted input; unbounded `JSON.parse` / body buffering; blocking the single-threaded event loop with synchronous crypto/fs or `zlib` zip-bombs.
- **Elevation of Privilege:** Path traversal via `path.join(base, userInput)` without `path.resolve` containment checks; dynamic `eval` / `new Function` / `vm.runInNewContext` (Node `vm` is not a security sandbox).

## Dangerous Sinks & Grep Patterns

```text
child_process|execSync|exec\(|spawn\(.*shell:\s*true
eval\(|new Function\(|vm\.runIn
dangerouslySetInnerHTML|innerHTML|outerHTML|document\.write
\.__proto__|constructor\.prototype|Object\.assign\(|_.merge\(|lodash\.merge
\$queryRawUnsafe|\$executeRawUnsafe|SELECT\s+.*\$\{
path\.join\(|fs\.(read|write|unlink|rm)
rejectUnauthorized:\s*false|NODE_TLS_REJECT_UNAUTHORIZED
```

- **`vm` module**: Documented as non-isolated; attacker-controlled code escapes the context to `process`.
- **`as Type` / `JSON.parse(...)` without schema validation**: Lets extra fields (mass assignment) or unexpected types bypass downstream checks.
- **`fetch(url)` without egress allowlist/IP check**: Enables SSRF to RFC1918 or `169.254.169.254`.

## Expected Secure Patterns

- Validate every external boundary at runtime with a strict schema library (`zod`, `valibot`, `typebox`, `ajv`) using `.strict()` or explicit field picking—never rely on TypeScript types alone.
- Use `crypto.timingSafeEqual` for HMAC/token comparisons and `crypto.randomBytes` / `crypto.randomUUID` for secrets and nonces (never `Math.random()`).
- Prefer `execFile` / `spawn` with `shell: false` and static argument arrays; use parameterized queries (`$1`, `?`, or ORM query builders).
- Guard file operations with `const resolved = path.resolve(baseDir, input); if (!resolved.startsWith(baseDir + path.sep)) throw ...`.
- Store untrusted key-value maps in `new Map()` or `Object.create(null)` to eliminate prototype key collisions.

## Verification Checks

- [ ] Every external JSON/query/header payload is runtime-validated before reaching business logic or ORM calls.
- [ ] Zero occurrences of `eval`, `new Function`, `vm.runIn*`, `shell: true`, or `rejectUnauthorized: false` in production code.
- [ ] All secret/HMAC comparisons use `crypto.timingSafeEqual` on equal-length buffers.
- [ ] Outbound `fetch`/`axios` calls using user-supplied URLs enforce scheme, host allowlist, and resolved-IP blocking.
- [ ] Error handlers strip stack traces and internal DB error details before responding to clients.
