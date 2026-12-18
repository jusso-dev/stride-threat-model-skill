---
id: "languages/csharp"
category: "language"
title: "C# & .NET (Core / 8+ Runtimes)"
applies_to: ["*.csproj", "*.sln", "*.cs"]
stride_focus: ["Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# C# & .NET Security Overlay

## Entry Points & Attack Surface

- ASP.NET Core controllers/Minimal APIs, gRPC services, SignalR hubs, Azure Functions/Lambda handlers, message consumers, and file/XML/JSON parsers.
- Serialization engines (`Newtonsoft.Json`, `System.Text.Json`, `BinaryFormatter`, `XmlSerializer`, `DataContractSerializer`).
- Database access (EF Core, Dapper, ADO.NET), `Process.Start`, `Path.Combine`, and reflection (`Type.GetType`, `Activator.CreateInstance`).

## STRIDE Failure Modes

- **Spoofing:** Using `==` on token/HMAC byte arrays instead of `CryptographicOperations.FixedTimeEquals`; using `System.Random` for security tokens; bypassing TLS via `ServerCertificateCustomValidationCallback = (_, _, _, _) => true`.
- **Tampering:** Arbitrary code execution via `BinaryFormatter` or `Newtonsoft.Json` with `TypeNameHandling != TypeNameHandling.None`; SQL injection via EF Core `FromSqlRaw($"...")` or string-interpolated `SqlCommand`; LDAP/XPath injection; mass assignment when binding request DTOs directly to EF entities.
- **Repudiation:** Missing structured audit logs for auth/role/sensitive changes or swallowing exceptions in catch blocks without correlation IDs.
- **Information Disclosure:** XXE via `XmlDocument` / `XmlReader` with `DtdProcessing.Parse` and non-null `XmlResolver`; exposing `DeveloperExceptionPage` or inner SQL exceptions in production; SSRF via `HttpClient` to cloud metadata (`169.254.169.254`).
- **Denial of Service:** ReDoS in `System.Text.RegularExpressions.Regex` without a `matchTimeout` (or `RegexOptions.NonBacktracking`); unbounded `JsonSerializer` depth/size or multipart upload limits; sync-over-async (`.Result` / `.Wait()`) causing thread-pool starvation.
- **Elevation of Privilege:** Path traversal via `Path.Combine(baseDir, userInput)` (if `userInput` is rooted, `Path.Combine` silently drops `baseDir`!); OS command injection via `ProcessStartInfo { UseShellExecute = true }` or unescaped `Arguments`.

## Dangerous Sinks & Grep Patterns

```text
BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter
TypeNameHandling\.(All|Auto|Objects|Arrays)
FromSqlRaw\(\s*\$"|ExecuteSqlRaw\(\s*\$"|new SqlCommand\(\s*\$"
ServerCertificateCustomValidationCallback|DangerousAcceptAnyServerCertificateValidator
Process\.Start\(|UseShellExecute\s*=\s*true
DtdProcessing\.Parse|XmlUrlResolver
Path\.Combine\(
new Regex\((?!.*TimeSpan)
```

- **`TypeNameHandling.All/Auto`**: Direct gadget-chain RCE when deserializing untrusted JSON with `Newtonsoft.Json`.
- **`Path.Combine(root, userInput)`**: Drops `root` whenever `userInput` starts with `/` or `\` or a drive letter.
- **`FromSqlRaw($"...")` vs `FromSql($"...")`**: `FromSql` parameterizes `FormattableString`; `FromSqlRaw` with `$""` is SQL injection.

## Expected Secure Patterns

- Prefer `System.Text.Json` (no polymorphic type execution by default); if using `Newtonsoft.Json`, keep `TypeNameHandling.None` and forbid `BinaryFormatter`.
- Use EF Core LINQ, `FromSql($"...")` (interpolated `FormattableString`), or parameterized `SqlParameter` / Dapper `@Param`.
- Use `RandomNumberGenerator.GetBytes` and `CryptographicOperations.FixedTimeEquals` for secrets and signatures.
- Validate paths with `Path.GetFullPath(Path.Combine(baseDir, input))` and verify `fullPath.StartsWith(fullBase + Path.DirectorySeparatorChar, StringComparison.Ordinal)`.
- Always set `TimeSpan` timeouts or `RegexOptions.NonBacktracking` on `Regex` operating on untrusted input, and use `ArgumentList.Add(...)` with `UseShellExecute = false` on `ProcessStartInfo`.

## Verification Checks

- [ ] Zero `BinaryFormatter` or `TypeNameHandling` != `None` on untrusted input paths.
- [ ] All `FromSqlRaw` / `ExecuteSqlRaw` / ADO.NET queries use parameters—no string interpolation or concatenation.
- [ ] Zero `DangerousAcceptAnyServerCertificateValidator` or `return true` certificate callbacks in production code.
- [ ] All `XmlReader` / `XmlDocument` usages set `DtdProcessing = DtdProcessing.Prohibit` and `XmlResolver = null`.
- [ ] Every `Path.Combine` with user input checks `Path.GetFullPath` containment against the normalized base directory.
