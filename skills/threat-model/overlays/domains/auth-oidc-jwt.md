---
id: "domains/auth-oidc-jwt"
category: "domain"
title: "Authentication, OIDC, OAuth 2.0, Sessions & JWT"
applies_to: ["jsonwebtoken", "jose", "next-auth", "passport", "pyjwt", "openid-client", "JwtBearer", "oauth2"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Elevation of Privilege"]
---

# Auth, OIDC, OAuth 2.0 & JWT Overlay

## Entry Points & Attack Surface

- Login, registration, password reset, magic-link, MFA enrollment/verification, OAuth2/OIDC callback endpoints (`/callback`, `/oauth/*`), token refresh/revocation, and API key issuance endpoints.
- Token verification middleware (`Authorization: Bearer`, session cookies, JWKS fetchers, webhook HMAC verifiers).

## STRIDE Failure Modes

- **Spoofing:**
  - **JWT verification flaws**: using `jwt.decode()` instead of `jwt.verify()`; accepting `alg: none`; RS256 -> HS256 algorithm confusion (verifying HMAC using the public RSA key); omitting `iss`, `aud`, or `exp` checks; trusting unvalidated `jku` / `x5u` / `kid` SQL/path-injectable headers.
  - **OAuth/OIDC flaws**: missing `state` parameter validation (login CSRF / account linking takeover); missing PKCE (`S256`) on public clients; unvalidated `redirect_uri` prefix/open-redirect leaking authorization codes; missing `nonce` check on ID tokens.
  - **Account linking / pre-hijacking**: auto-merging OAuth accounts by unverified `email` claim (`email_verified !== true`), letting an attacker register or claim a victim's email before SSO login.
  - **Weak session/password flows**: predictable reset tokens, non-expiring sessions after password change/logout, missing account lockout / rate limits on login & MFA OTP.
- **Tampering:** Unsigned or weakly signed cookies (hardcoded default secret like `"secret"` or `"changeme"`); mutable JWT claims trusted for authorization after role revocation when token TTL is days/weeks long.
- **Repudiation:** Missing audit logs for login failures, MFA resets, password resets, API key creation, and OAuth account links.
- **Information Disclosure:** Returning different responses/timings for existing vs non-existing emails (account enumeration); logging `Authorization` headers, refresh tokens, or password reset links; storing JWTs/refresh tokens in `localStorage` exposed to any XSS.
- **Denial of Service:** Uncached JWKS remote fetches on every request or attacker-triggered `kid` cache misses causing upstream IdP hammering; slow password hashing (bcrypt/Argon2) without rate limiting on `/login`.
- **Elevation of Privilege:** Confusing ID tokens with Access tokens, accepting tokens issued for another client (`aud` mismatch), or trusting client-supplied `role` / `scope` / `x-user-id` headers.

## Dangerous Sinks & Grep Patterns

```text
jwt\.decode\(|algorithms:\s*\[.*none|ignoreExpiration:\s*true
verify_signature.*False|verify_aud.*False|verify_exp.*False
jku|x5u|localStorage\.(setItem|getItem).*token
email_verified|redirect_uri|callbackUrl
createHash\(['"](md5|sha1|sha256)['"]\).*password
```

- **`jwt.decode(token)`**: Parses payload with ZERO signature verification—never use for auth decisions.
- **Missing `algorithms` allowlist**: Passing a public key to `jwt.verify(token, pubKey)` without restricting `algorithms: ['RS256']` risks HS256 key confusion in older libraries.
- **Unchecked `email_verified`**: OAuth providers may return unverified emails; auto-linking enables silent account takeover.

## Expected Secure Patterns

- Pin explicit asymmetric verification algorithms (`algorithms: ['RS256']` or `['EdDSA']`), verify `iss`, `aud`, `exp`, `nbf`, and resolve signing keys strictly from a trusted, cached JWKS URI—never from token `jku`/`x5u`.
- Enforce OAuth2 Authorization Code Flow + PKCE (`S256`), cryptographically bound `state` + `nonce`, exact `redirect_uri` allowlisting, and require `email_verified === true` before linking accounts.
- Hash passwords with Argon2id or bcrypt (appropriate cost), store sessions in `HttpOnly; Secure; SameSite=Lax` cookies, rotate session IDs on login/privilege change, and invalidate sessions/refresh tokens on password reset or logout.
- Keep access tokens short-lived (5–15 min) and implement refresh token rotation with reuse detection.

## Verification Checks

- [ ] Every JWT validation call verifies signature, pinned `algorithms`, `iss`, `aud`, and `exp` (zero `jwt.decode` on auth paths).
- [ ] OAuth/OIDC callbacks validate `state`, PKCE, exact `redirect_uri`, and `email_verified === true` prior to account linking.
- [ ] Session cookies enforce `HttpOnly`, `Secure`, `SameSite`, and rotate/revoke on logout and password/MFA change.
- [ ] Login, password reset, and MFA verification endpoints enforce rate limiting and constant-time comparisons.
- [ ] No hardcoded fallback JWT/session signing secrets exist (e.g., `process.env.JWT_SECRET || 'dev-secret'`).
