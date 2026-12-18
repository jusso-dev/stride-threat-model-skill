---
id: "frameworks/aspnet-core"
category: "framework"
title: "ASP.NET Core (Minimal APIs, MVC & Blazor)"
applies_to: ["Microsoft.NET.Sdk.Web", "Microsoft.AspNetCore", "Program.cs"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# ASP.NET Core Security Overlay

## Entry Points & Attack Surface

- MVC/API controllers (`[ApiController]`, `[HttpGet/Post/Put/Delete]`), Minimal API endpoints (`app.MapGet/MapPost`), Razor Pages, Blazor Server SignalR circuits, and middleware (`app.Use*`).
- Model binding (`[FromBody]`, `[FromQuery]`, `[FromRoute]`, `[FromForm]`), Data Protection keys, CORS policies, and `ForwardedHeadersMiddleware`.

## STRIDE Failure Modes

- **Spoofing:** Misordered middleware (`app.UseAuthorization()` before `app.UseAuthentication()` or `app.UseCors()` after endpoints); CORS `.SetIsOriginAllowed(_ => true).AllowCredentials()`; `ForwardedHeadersOptions` clearing `KnownNetworks`/`KnownProxies` without upstream network isolation (spoofing client IP/scheme); cookie auth without `[ValidateAntiForgeryToken]` on MVC/Razor form posts.
- **Tampering:** Over-posting (mass assignment) when binding HTTP payloads directly to EF Core entity classes instead of dedicated input DTOs; unvalidated redirect URLs passed to `Redirect(returnUrl)` instead of `LocalRedirect(returnUrl)`; Razor `@Html.Raw(userInput)` XSS.
- **Repudiation:** Missing audit logging on `[Authorize(Roles = "Admin")]` operations or authentication/authorization failure handlers.
- **Information Disclosure:** Enabling `app.UseDeveloperExceptionPage()` or exposing Swagger UI (`/swagger`) in non-development environments; returning raw EF Core entities containing navigation properties or password hashes; unencrypted Data Protection key ring persisted to shared storage.
- **Denial of Service:** Missing `[RequestSizeLimit]` / Kestrel `MaxRequestBodySize` limits on upload endpoints; missing `AddRateLimiter` on login/expensive endpoints; synchronous `.Result`/`.Wait()` exhausting the ASP.NET Core thread pool.
- **Elevation of Privilege:** Missing `FallbackPolicy` (routes without `[Authorize]` default to anonymous!); stray `[AllowAnonymous]` attributes on admin/internal endpoints; missing resource-based authorization (`IAuthorizationService.AuthorizeAsync(User, resource, policy)`) causing BOLA/IDOR.

## Dangerous Sinks & Grep Patterns

```text
\[AllowAnonymous\]|AllowAnyOrigin\(\)|SetIsOriginAllowed\(
UseDeveloperExceptionPage|UseSwaggerUI
Html\.Raw\(|Redirect\(\s*(returnUrl|url|model\.)
KnownNetworks\.Clear\(\)|KnownProxies\.Clear\(\)
UseAuthorization\(\)|UseAuthentication\(\)
FallbackPolicy|RequireAuthorization\(
MaxRequestBodySize|DisableRequestSizeLimit
```

- **No `FallbackPolicy`**: Any new controller or Minimal API route missing `[Authorize]` / `.RequireAuthorization()` is publicly accessible by default.
- **`AllowCredentials()` + `SetIsOriginAllowed(_ => true)`**: Reflects arbitrary origins with cookies/auth headers.
- **Middleware ordering**: `UseRouting` -> `UseCors` -> `UseAuthentication` -> `UseAuthorization` -> endpoint mapping.

## Expected Secure Patterns

- Configure a fail-closed `FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build()` so public endpoints must opt in explicitly via `[AllowAnonymous]`.
- Bind requests to dedicated immutable input DTOs (records) and map allowed fields explicitly; enforce resource ownership via `IAuthorizationService` handlers.
- Guard `UseDeveloperExceptionPage()` and `UseSwagger()` with `app.Environment.IsDevelopment()`; configure `UseHsts()` and `UseExceptionHandler("/error")` in production.
- Enforce `AddRateLimiter(...)` on auth and high-cost endpoints, restrict CORS to named origins, and use `LocalRedirect(returnUrl)` for post-login redirects.
- Persist Data Protection keys encrypted at rest (KMS/Key Vault/X.509 cert) when running multi-instance deployments.

## Verification Checks

- [ ] `Program.cs` registers `UseAuthentication()` before `UseAuthorization()`, and sets a fail-closed `FallbackPolicy` (or every endpoint explicitly requires auth).
- [ ] Every `[AllowAnonymous]` endpoint is intentionally public and reviewed.
- [ ] Controllers/Minimal APIs bind to DTOs rather than EF Core domain entities directly.
- [ ] `UseDeveloperExceptionPage` and Swagger UI are gated to Development environments only.
- [ ] Resource-level endpoints verify ownership/tenant via `IAuthorizationService` or scoped EF queries.
