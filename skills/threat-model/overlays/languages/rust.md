---
id: "languages/rust"
category: "language"
title: "Rust (Backend Services, Systems & WebAssembly)"
applies_to: ["Cargo.toml", "*.rs"]
stride_focus: ["Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Rust Security Overlay

## Entry Points & Attack Surface

- HTTP/RPC handlers (`axum`, `actix-web`, `rocket`, `tonic`), `serde` deserialization boundaries, CLI arguments, FFI/C bindings (`extern "C"`), and `wasm-bindgen` boundaries.
- `unsafe` blocks, raw pointer arithmetic, `transmute`, `std::process::Command`, `std::fs` path joins, and SQL crates (`sqlx`, `diesel`, `sea-orm`).
- Build scripts (`build.rs`) and proc-macro crates that execute arbitrary code at compile time.

## STRIDE Failure Modes

- **Spoofing:** Comparing secrets/HMACs with `==` instead of constant-time comparison (`subtle::ConstantTimeEq`); using non-CSPRNG (`rand::rngs::SmallRng`) for tokens/keys; disabling TLS verification (`danger_accept_invalid_certs(true)`).
- **Tampering:** SQL injection via `format!` passed to `sqlx::query(&sql)` instead of bind parameters; command injection via `Command::new("sh").arg("-c").arg(format!(...))`; integer wraparound in release builds (`--release` wraps arithmetic instead of panicking), altering sizes/balances/offsets.
- **Repudiation:** Silencing `Result` errors with `.ok()` or `let _ = ...` on audit logging, signature verification, or permission checks.
- **Information Disclosure:** Printing secrets via `#[derive(Debug)]` on structs holding tokens/keys/PII; SSRF via `reqwest::Client` following redirects to internal hosts; uninitialized memory disclosure in `unsafe` code (`MaybeUninit::assume_init`).
- **Denial of Service:** Unchecked `.unwrap()` / `.expect()` or slice indexing (`buf[i]`) on attacker-controlled input panicking worker threads/tasks; unbounded `serde` deserialization or missing `DefaultBodyLimit` in Axum/Actix; zip/compression bombs or regex/parser recursion blowups; blocking Tokio async runtime threads with sync locks/IO.
- **Elevation of Privilege:** Memory corruption (UAF, OOB write, data race) inside `unsafe` blocks or FFI wrappers; path traversal via `Path::join` (in Rust, `base.join("/etc/passwd")` replaces `base` completely!).

## Dangerous Sinks & Grep Patterns

```text
\bunsafe\s*\{|unsafe\s+fn|std::mem::transmute|from_raw_parts
danger_accept_invalid_certs|danger_accept_invalid_hostnames
Command::new\(\s*"(sh|bash|cmd)"
sqlx::query\(&?format!|raw_sql\(&?format!
\.unwrap\(\)|\.expect\(
Path::new\(.*\)\.join\(|\.join\(
```

- **`base.join(user_path)`**: Silently discards `base` if `user_path` is absolute (`/etc/passwd`) and allows `..` traversal.
- **Release-mode integer overflow**: `u64` / `usize` arithmetic wraps silently in `--release` unless `checked_*` / `saturating_*` is used.
- **`#[derive(Debug)]` on config/auth structs**: Easily leaks secrets into `tracing` / panic logs.

## Expected Secure Patterns

- Minimize and isolate `unsafe`; document safety invariants (`// SAFETY:`) and audit every FFI boundary for length/alignment/lifetime checks.
- Use `checked_add`/`checked_sub`/`checked_mul` (or `overflow-checks = true` in `[profile.release]`) for financial, quota, and buffer-size math.
- Wrap secret types with `secrecy::SecretString` / `zeroize` and implement custom `Debug` redaction; compare MACs with `subtle::ConstantTimeEq`.
- Enforce request body limits (`DefaultBodyLimit::max(...)` in Axum, `JsonConfig::default().limit(...)` in Actix) and avoid `.unwrap()` on untrusted input.
- Canonicalize paths with `std::fs::canonicalize` (or `cap-std`) and verify `canonical.starts_with(&canonical_base)` before file access.

## Verification Checks

- [ ] Every `unsafe` block and FFI binding is audited for memory safety and documented with `// SAFETY:` invariants.
- [ ] No `unwrap()`/`expect()` or unchecked indexing reachable from untrusted network or file inputs.
- [ ] Zero `danger_accept_invalid_certs(true)` or `danger_accept_invalid_hostnames(true)` in production code.
- [ ] All SQL queries use compile-time `sqlx::query!` or `.bind(...)` parameters, never `format!`.
- [ ] Path joins with user input reject absolute paths and `..` components and verify canonical prefix containment.
