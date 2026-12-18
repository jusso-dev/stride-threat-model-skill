---
id: "languages/go"
category: "language"
title: "Go (Backend Services, CLIs & Microservices)"
applies_to: ["go.mod", "*.go"]
stride_focus: ["Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Go Security Overlay

## Entry Points & Attack Surface

- `net/http` handlers (`http.Handler`, `http.ServeMux`, Gin/Echo/Fiber/Chi), gRPC services, CLI flags, `io.Reader` streams, and reverse-proxy/middleware chains.
- `database/sql` / GORM / `pgx` queries, `os/exec` subprocess calls, `html/template` vs `text/template`, and `filepath` / `archive/tar` / `archive/zip` operations.
- Goroutine concurrency boundaries, shared maps/slices, and `cgo` / `unsafe` FFI bridges.

## STRIDE Failure Modes

- **Spoofing:** Comparing secrets with `==` instead of `crypto/subtle.ConstantTimeCompare`; using `math/rand` instead of `crypto/rand` for tokens/session IDs; setting `tls.Config{InsecureSkipVerify: true}`.
- **Tampering:** SQL injection via `fmt.Sprintf` passed to `db.Query`/`db.Exec` or GORM `Raw`/`Where(fmt.Sprintf(...))`; XSS from using `text/template` instead of `html/template` or casting untrusted strings to `template.HTML`; command injection via `exec.Command("sh", "-c", ...)`.
- **Repudiation:** Ignoring returned `error` values (`_ = auditLog.Write(...)`), silently dropping security telemetry or auth verification errors.
- **Information Disclosure:** SSRF via `http.Client` following redirects or resolving attacker hostnames to internal/link-local IPs (`169.254.169.254`); directory listing or symlink traversal via `http.Dir` / `http.FileServer`; leaking credentials in `fmt.Printf("%+v", cfg)` logs.
- **Denial of Service:** Missing `http.Server` timeouts (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`) enabling Slowloris; unbounded `io.ReadAll(r.Body)` causing OOM; goroutine leaks or unbounded fan-out per request; `nil` pointer panic or concurrent map read/write crashing the process.
- **Elevation of Privilege:** Path traversal via `filepath.Join(root, filepath.Clean(userPath))` when root check is omitted (or `strings.HasPrefix` without trailing separator allowing `/app/uploads2` to match `/app/uploads`); memory corruption in `unsafe` or `cgo` blocks.

## Dangerous Sinks & Grep Patterns

```text
InsecureSkipVerify:\s*true
text/template|template\.HTML\(|template\.JS\(|template\.URL\(
exec\.Command\(\s*"(sh|bash|cmd)"
fmt\.Sprintf\(.*(SELECT|INSERT|UPDATE|DELETE)
io\.ReadAll\(\s*r\.Body
math/rand
unsafe\.Pointer|import "C"
filepath\.Join\(|http\.FileServer\(
```

- **`http.ListenAndServe(addr, h)`**: Creates a server with zero timeouts (Slowloris risk on internet-facing services).
- **`io.ReadAll(r.Body)` without `http.MaxBytesReader`**: Single request can exhaust container memory.
- **`strings.HasPrefix(p, base)`**: Bypassable by sibling prefix (`/srv/data-secret` matches `/srv/data`) unless separator-checked or `os.Root` (Go 1.24+) is used.

## Expected Secure Patterns

- Configure explicit `http.Server{ReadHeaderTimeout, ReadTimeout, WriteTimeout, IdleTimeout}` and wrap request bodies with `http.MaxBytesReader(w, r.Body, limit)`.
- Use `crypto/rand` for secrets and `crypto/subtle.ConstantTimeCompare` for MAC/token comparisons.
- Use `html/template` for HTML rendering and parameterized SQL (`$1` / `?`) for every query.
- Enforce SSRF protections in a custom `net.Dialer.Control` callback on `http.Transport` (checking resolved IP after DNS resolution) and validate redirects in `CheckRedirect`.
- Confine filesystem access with `os.Root` (Go 1.24+) or `filepath.Rel(base, target)` checking `!strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel)`.

## Verification Checks

- [ ] Every internet-facing `http.Server` defines `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `MaxBytesReader` on bodies.
- [ ] Zero `InsecureSkipVerify: true` in non-test code; all TLS clients verify hostnames and certificates.
- [ ] All SQL queries use placeholders; zero `fmt.Sprintf` or string concatenation in query builders.
- [ ] Outbound `http.Client` calls using user-influenced URLs validate resolved IPs in `DialContext`/`Control` and block redirects to internal hosts.
- [ ] No `math/rand` used for security tokens, nonces, or keys; all `error` returns on auth/crypto paths are handled.
