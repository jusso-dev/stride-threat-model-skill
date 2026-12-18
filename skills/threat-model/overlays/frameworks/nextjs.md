---
id: "frameworks/nextjs"
category: "framework"
title: "Next.js (App Router, Server Actions & Edge Middleware)"
applies_to: ["next", "next.config.js", "next.config.mjs", "next.config.ts"]
stride_focus: ["Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Next.js Security Overlay

## Entry Points & Attack Surface

- App Router route handlers (`app/**/route.ts`), Pages Router API routes (`pages/api/**`), and React Server Actions (`'use server'`).
- Edge Middleware (`middleware.ts` / `proxy.ts`), dynamic route segments (`[id]`, `[...slug]`), `searchParams`, cookies, and `headers()`.
- Image optimization (`/_next/image`), rewrites/redirects in `next.config.*`, and RSC (React Server Components) serialization across the Server -> Client boundary.

## STRIDE Failure Modes

- **Spoofing:** Relying solely on `middleware.ts` for authentication without enforcing auth inside every Server Action and Route Handler (middleware matcher gaps or header-spoofing bypasses like CVE-2025-29927 `x-middleware-subrequest`); trusting `x-forwarded-host` or `Origin` without validation.
- **Tampering:** Server Actions (`'use server'`) are public POST endpoints—accepting unvalidated arguments or hidden form fields (`userId`, `role`, `price`) enables parameter tampering and BOLA; open redirects via unvalidated `callbackUrl` passed to `redirect()`.
- **Repudiation:** Server Actions mutating state without recording authenticated actor ID and action metadata in a server-side audit log.
- **Information Disclosure:** Passing full ORM objects from Server Components into `'use client'` props (RSC payload serializes every property directly into the HTML/RSC flight stream, leaking `passwordHash`, tokens, or private fields); prefixing secrets with `NEXT_PUBLIC_` (bundled into client JS); SSRF via overly broad `images.remotePatterns` (`hostname: '**'`).
- **Denial of Service:** Unbounded Server Action body limits (`serverActions.bodySizeLimit`), uncached expensive RSC renders, missing rate limits on `/api/**` and Server Actions, or unbounded `next/image` remote fetches.
- **Elevation of Privilege:** Missing authorization checks inside `'use server'` functions (assuming only the UI calls them); stale or cross-user cached responses via `unstable_cache` / `fetch(..., { cache: 'force-cache' })` lacking user/tenant cache keys.

## Dangerous Sinks & Grep Patterns

```text
['"]use server['"]
NEXT_PUBLIC_.*(SECRET|KEY|TOKEN|PASSWORD|PRIVATE)
dangerouslySetInnerHTML
remotePatterns|domains:\s*\[
x-middleware-subrequest|x-forwarded-host
redirect\(\s*(searchParams|req\.|formData)
serverActions:\s*\{|allowedOrigins
```

- **`'use server'` functions**: Every exported function in a `'use server'` file is directly callable over HTTP; treat each one like a public POST API endpoint.
- **`NEXT_PUBLIC_*` env vars**: Inlined into browser bundles at build time—never store private API keys or signing secrets there.
- **RSC -> Client Component props**: Everything serialized across `'use client'` boundaries is readable by the browser.

## Expected Secure Patterns

- Enforce authentication and object-level authorization inside a shared Data Access Layer (DAL) invoked by every Server Component, Server Action, and Route Handler—treat `middleware.ts` only as defense-in-depth/routing.
- Validate all Server Action and Route Handler inputs with Zod/Valibot and derive `userId`/`tenantId` strictly from the verified session, never from form/action arguments.
- Return narrow DTO projections from Server Components to Client Components (`import 'server-only'` in secret/DB modules).
- Restrict `images.remotePatterns` to explicit trusted hostnames and set strict CSP + `X-Frame-Options` / `frame-ancestors` headers in `next.config.*`.
- Validate `redirect()` targets against relative paths (`startsWith('/') && !startsWith('//')`) or an explicit host allowlist.

## Verification Checks

- [ ] Every `'use server'` function and `app/**/route.ts` handler performs session auth and resource-level authorization independently of `middleware.ts`.
- [ ] No private keys, DB URLs, or signing secrets use the `NEXT_PUBLIC_` prefix.
- [ ] Server-only modules importing secrets/DB clients include `import 'server-only'` and pass only minimal DTOs to `'use client'` components.
- [ ] `next.config.*` does not use wildcard `images.remotePatterns` (`**`) and sets `serverActions.allowedOrigins` when behind reverse proxies.
- [ ] Next.js version is patched against known middleware/RSC auth bypass advisories (check `package.json` / lockfile).
