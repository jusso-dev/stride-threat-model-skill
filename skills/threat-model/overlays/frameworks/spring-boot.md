---
id: "frameworks/spring-boot"
category: "framework"
title: "Spring Boot & Spring Security (JVM Web & Microservices)"
applies_to: ["org.springframework.boot", "spring-boot-starter", "application.yml", "application.properties"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Spring Boot & Spring Security Overlay

## Entry Points & Attack Surface

- `@RestController` / `@Controller` HTTP mappings, WebFlux routers, Spring GraphQL, Spring Batch/Scheduled jobs, Kafka/RabbitMQ listeners (`@KafkaListener`, `@RabbitListener`), and Spring Boot Actuator (`/actuator/**`).
- `SecurityFilterChain` configuration, `@PreAuthorize`/`@PostAuthorize` method security, `@InitBinder` / DTO binding, and `application.yml` / Spring Cloud Config properties.

## STRIDE Failure Modes

- **Spoofing:** Disabling CSRF (`csrf.disable()`) on stateful cookie/session applications; overly broad `allowedOriginPatterns("*")` with `allowCredentials(true)`; trusting `X-Forwarded-*` headers when `server.forward-headers-strategy=native|framework` is exposed directly without a trusted proxy.
- **Tampering:** Mass assignment via Spring Data `@ModelAttribute` / `@RequestBody` binding directly to `@Entity` JPA classes; SpEL injection in `@Value`, custom `@PreAuthorize` dynamic expressions, or Spring Data queries; Thymeleaf SSTI (`__${...}__` preprocessing on user input).
- **Repudiation:** Missing Spring Security audit listeners (`AuthenticationFailureBadCredentialsEvent`, `AuthorizationDeniedEvent`) or unlogged privileged controller actions.
- **Information Disclosure:** Exposing sensitive Spring Boot Actuator endpoints (`/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, `/actuator/beans`, `/actuator/configprops`) via `management.endpoints.web.exposure.include=*`—`/actuator/heapdump` dumps in-memory DB passwords and JWT signing keys! Returning stack traces via `server.error.include-stacktrace=always` or `include-message=always`.
- **Denial of Service:** Unbounded `spring.servlet.multipart.max-file-size` / `max-request-size`, missing pagination caps on `Pageable` (`?size=1000000`), or missing rate limits on auth endpoints.
- **Elevation of Privilege:** `SecurityFilterChain` rules using `.anyRequest().permitAll()` instead of `.anyRequest().authenticated()`; missing `@EnableMethodSecurity` (causing `@PreAuthorize` annotations to silently do nothing!); path-matching mismatches (`requestMatchers("/admin/**")` vs trailing slashes or dispatch types like `ERROR`/`ASYNC`).

## Dangerous Sinks & Grep Patterns

```text
management\.endpoints\.web\.exposure\.include\s*[:=]\s*\*
csrf\s*\(.*disable|csrf\(\)\.disable\(\)
anyRequest\(\)\.permitAll\(\)|permitAll\(\)
allowedOrigins\s*\(\s*"\*"|allowedOriginPatterns\s*\(\s*"\*"
include-stacktrace\s*[:=]\s*always|include-message\s*[:=]\s*always
@PreAuthorize|@Secured|@EnableMethodSecurity
__\$|th:utext
```

- **`management.endpoints.web.exposure.include=*`**: High-severity secret/credential disclosure if `/actuator/heapdump` or `/actuator/env` is reachable.
- **`@PreAuthorize` without `@EnableMethodSecurity`**: Method-level security annotations are silently ignored!
- **JPA `@Entity` in `@RequestBody`**: Lets callers overwrite privileged fields (`role`, `tenantId`, `balance`).

## Expected Secure Patterns

- Restrict Actuator to `health,info` only (`management.endpoints.web.exposure.include=health,info`), bind management port internally, and require admin auth on any other actuator endpoint.
- Configure `SecurityFilterChain` fail-closed: explicit `permitAll()` allowlist first, `.anyRequest().authenticated()` last; enable `@EnableMethodSecurity` whenever `@PreAuthorize` is used.
- Keep CSRF enabled for cookie-session apps; only disable CSRF on stateless Bearer-token APIs (`SessionCreationPolicy.STATELESS`).
- Bind request bodies to dedicated DTO records with Bean Validation (`@Valid`) and enforce `spring.data.web.pageable.max-page-size`.
- Set `server.error.include-stacktrace=never` and `server.error.include-message=never`.

## Verification Checks

- [ ] `application.yml`/`.properties` does NOT expose `*`, `heapdump`, `env`, or `beans` Actuator endpoints publicly.
- [ ] `SecurityFilterChain` ends with `.anyRequest().authenticated()` (or explicit deny) and `@EnableMethodSecurity` is present if `@PreAuthorize` is used.
- [ ] CSRF is only disabled when `SessionCreationPolicy.STATELESS` with non-cookie Bearer auth is enforced.
- [ ] No `@RestController` accepts a JPA `@Entity` directly in `@RequestBody` without DTO projection.
- [ ] `Pageable` endpoints cap maximum page size and error responses suppress stack traces and internal messages.
