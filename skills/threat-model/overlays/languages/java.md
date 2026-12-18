---
id: "languages/java"
category: "language"
title: "Java (JVM / Enterprise Services)"
applies_to: ["pom.xml", "build.gradle", "build.gradle.kts", "*.java"]
stride_focus: ["Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Java Security Overlay

## Entry Points & Attack Surface

- Servlet/Spring/JAX-RS HTTP endpoints, JMS/Kafka consumers, gRPC handlers, RMI/JMX interfaces, and file/XML/YAML/archive parsers.
- Deserialization sinks (`ObjectInputStream`, Jackson polymorphic typing, SnakeYAML, XStream, Kryo) and expression languages (SpEL, OGNL, MVEL, JNDI).
- JDBC / JPA / Hibernate queries, `Runtime.exec` / `ProcessBuilder`, and `java.nio.file.Path` resolution.

## STRIDE Failure Modes

- **Spoofing:** Comparing secrets with `String.equals`/`Arrays.equals` instead of `MessageDigest.isEqual`; using `java.util.Random` instead of `SecureRandom`; custom `X509TrustManager` with empty `checkServerTrusted` disabling TLS validation.
- **Tampering:** Deserialization RCE via `ObjectInputStream.readObject`, Jackson `enableDefaultTyping()` / `@JsonTypeInfo(use = CLASS)`, or SnakeYAML `new Yaml().load(...)`; Expression Language / JNDI injection (SpEL `SpelExpressionParser`, `InitialContext.lookup(userInput)`); SQL/JPQL injection via string concatenation in `Statement.executeQuery` or `entityManager.createQuery`.
- **Repudiation:** Log forging (CRLF injection into plain-text logs) or missing security audit events for auth/admin mutations.
- **Information Disclosure:** XXE in `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, or `TransformerFactory` without disabling external entities/DTDs; SSRF via `HttpClient`/`URL.openConnection`/`RestTemplate`; leaking stack traces in default error handlers.
- **Denial of Service:** Zip Slip and zip bombs in `ZipInputStream`; ReDoS in `java.util.regex.Pattern`; deserialization hash-collision / deep-nesting OOM; unbounded thread pools or upload sizes.
- **Elevation of Privilege:** OS command injection via `Runtime.getRuntime().exec(String)` or `ProcessBuilder("sh", "-c", ...)`; path traversal via `base.resolve(userInput)` without `normalize().startsWith(base.normalize())` (if `userInput` is absolute, `Path.resolve` returns it directly).

## Dangerous Sinks & Grep Patterns

```text
ObjectInputStream|readObject\(|enableDefaultTyping|activateDefaultTyping
new Yaml\(\)|XStream\(
SpelExpressionParser|parseExpression\(|InitialContext.*lookup\(
Runtime\.getRuntime\(\)\.exec|ProcessBuilder\(.*/bin/(ba)?sh
createStatement\(|createQuery\([^)]*\+|createNativeQuery\([^)]*\+
DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory
checkServerTrusted|HostnameVerifier.*return true
java\.util\.Random\b
```

- **`ObjectInputStream` / SnakeYAML default constructor**: Classic JVM gadget-chain RCE on untrusted payloads.
- **`Path.resolve(userPath)`**: Returns `userPath` verbatim when `userPath` is absolute; must `normalize()` and check `.startsWith(base)`.
- **`SpelExpressionParser` on user input**: Arbitrary Java method invocation unless `SimpleEvaluationContext` is enforced.

## Expected Secure Patterns

- Avoid Java native serialization completely; use JSON with Jackson default typing disabled, and SnakeYAML `new Yaml(new SafeConstructor(new LoaderOptions()))`.
- Use `PreparedStatement` or JPA/JPQL named parameters (`:param`) for all queries.
- Harden all XML parsers with `disallow-doctype-decl=true`, `external-general-entities=false`, `external-parameter-entities=false`, and `ACCESS_EXTERNAL_DTD=""`.
- Use `SecureRandom` for secrets/tokens and `MessageDigest.isEqual` for constant-time byte comparisons.
- Confine file access with `Path target = base.resolve(input).normalize(); if (!target.startsWith(base)) throw ...` and check `ZipEntry` names before extraction.

## Verification Checks

- [ ] Zero `ObjectInputStream`, Jackson `enableDefaultTyping`, unsafe SnakeYAML, or XStream deserialization on untrusted data.
- [ ] No user-controlled strings passed into SpEL/OGNL evaluators, `InitialContext.lookup`, or `Runtime.exec`/`ProcessBuilder` shell commands.
- [ ] All XML factories explicitly disable DOCTYPE declarations and external entities.
- [ ] Zero trust-all `X509TrustManager` or permissive `HostnameVerifier` implementations outside tests.
- [ ] All JDBC/JPA queries use bind parameters; all file/archive writes validate canonical path containment.
