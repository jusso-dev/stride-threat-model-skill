---
id: "frameworks/express-fastify-hono"
category: "framework"
title: "Express, Fastify & Hono (Node / Edge HTTP Frameworks)"
applies_to: ["express", "fastify", "hono", "@nestjs/core"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Express, Fastify & Hono Security Overlay

## Entry Points & Attack Surface

- Route handlers (`app.get/post/put/delete/all`), sub-routers (`express.Router`, `fastify.register`, `app.route`), global/scoped middleware, static file servers (`express.static`, `serveStatic`), and WebSocket upgrade handlers.
- Request parsing surfaces: `req.params`, `req.query` (can be arrays/objects with Express `qs` parser!), `req.body`, `req.headers`, `req.cookies`, `c.req.valid(...)`.

## STRIDE Failure Modes

- **Spoofing:** Overly permissive CORS (`origin: true` / reflecting `Origin` header with `credentials: true`); trusting `X-Forwarded-For` when `app.set('trust proxy', true)` is overly broad (allowing rate-limit and IP-allowlist spoofing); missing CSRF protection on cookie-authenticated state-changing routes.
- **Tampering:** HTTP Parameter Pollution (Express `req.query.id` arriving as `string[]` or `{ $ne: null }` breaking string checks or MongoDB queries); mass assignment via `Model.update(req.body)`; route/middleware ordering bugs where a route is registered before auth middleware.
- **Repudiation:** Missing request correlation IDs and structured audit logs for auth failures, admin mutations, and webhook deliveries.
- **Information Disclosure:** Default Express `X-Powered-By` header or dev error middleware returning stack traces; `express.static` serving dotfiles (`.env`, `.git`) if `dotfiles: 'allow'`; `res.sendFile(req.params.file)` path traversal without `{ root }`.
- **Denial of Service:** Unbounded body parser limits (`express.json({ limit: '50mb' })` or missing Fastify `bodyLimit`), missing rate limiting on auth/expensive routes, unhandled async promise rejections in Express 4 routes (crashing or hanging requests).
- **Elevation of Privilege:** Auth middleware mounted on a sub-path with mismatched prefix or regex bypass (e.g., `/admin` vs `/ADMIN` or trailing slash differences in Hono/Express); Fastify plugin encapsulation accidentally scoping auth hooks only to one child plugin instead of sibling routes.

## Dangerous Sinks & Grep Patterns

```text
trust proxy.*true|origin:\s*true|origin:\s*['"]\*['"]
credentials:\s*true
express\.static\(|serveStatic\(|sendFile\(
req\.body\b|req\.query\b|req\.params\b
app\.use\(|fastify\.register\(|addHook\(
\$ne|\$gt|\$where|\$regex
```

- **`cors({ origin: true, credentials: true })`**: Reflects any attacker origin with cookies attached—full cross-origin authenticated read/write.
- **`app.set('trust proxy', true)`**: Lets any client spoof `req.ip` via `X-Forwarded-For` to bypass IP rate limits or allowlists.
- **Fastify `addHook` without `fastify-plugin`**: Encapsulated hooks do not protect parent or sibling route plugins.

## Expected Secure Patterns

- Configure explicit CORS origin allowlists; never combine wildcard/reflected origin with `credentials: true`.
- Set `trust proxy` to the exact hop count or trusted proxy CIDR (e.g., `app.set('trust proxy', 1)`).
- Enforce schema validation per route (Fastify JSON Schema with `additionalProperties: false`, Hono `zValidator`, Express + Zod middleware) and set conservative body limits (`100kb`–`1mb`) plus rate limiting.
- Apply `helmet()` / Hono `secureHeaders()` and register auth middleware fail-closed (default deny, explicit public allowlist).
- Centralize error handling to return generic 5xx messages while logging structured error details server-side.

## Verification Checks

- [ ] Every state-changing and private route is demonstrably covered by auth middleware (verify middleware registration order and Fastify plugin scope).
- [ ] CORS configuration uses an explicit origin allowlist whenever `credentials: true` is enabled.
- [ ] `trust proxy` is bounded to known proxy hops/subnets rather than `true`.
- [ ] Request body size limits, security headers, and rate limits on auth/expensive routes are configured.
- [ ] Cookie-based sessions enforce `HttpOnly`, `Secure`, `SameSite=Lax|Strict`, and CSRF protection on mutating endpoints.
