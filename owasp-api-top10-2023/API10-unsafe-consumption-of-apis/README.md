# API10:2023 Unsafe Consumption of APIs

**Maturity level:** `L2` (static SAST baseline + `code inventory` audit confirming no external upstream API or webhook consumption surface on `main`).
**Evidence log:** [evidence.md](evidence.md)

## Core idea

API10:2023 occurs when an application treats data or behavior from external APIs, webhooks, identity providers, or partner services as implicitly trusted. TLS and peer authentication verify the transport channel, not payload safety or correctness. Unvalidated upstream values can trigger second-order injection (SQLi, XSS, SSTI, path traversal), blind redirect-following can lead to SSRF, unbounded responses or missing timeouts can exhaust heap and threads, and unverified webhooks allow spoofed or replayed side effects. Preventing API10:2023 requires treating every upstream integration as untrusted input with strict DTO validation, sink-safe encoding, explicit destination/redirect policies, response size caps, timeouts, and webhook signature plus idempotency verification.

## Code example

Both custom `alams3c` checks ran against `springboot-appsec-blueprint` (`main`):

* **`alams3c code sast`** (`rules/api10-unsafe-consumption/api10-unsafe-consumption.yml`, run `20270102-173118`): **`0` findings** (`3,884 ms`).
* **`alams3c code inventory`** (`rules/inventory/api10-unsafe-consumption.yml`, run `20270102-173139`, `2027-01-02T17:31:39.485204040Z`): `58` source files, `199` methods, `0` diagnostics, `2463` relationships, **`12` queries / `135` matches** (`Truncated: false`).

On `main`, the application **does not consume third-party upstream APIs or receive incoming webhooks**:

* **Outbound HTTP clients:** `0` real clients (`SecurityConfig.java:122` matched only `UrlBasedCorsConfigurationSource`, a CORS configuration bean).
* **Incoming webhook receivers:** `0` receivers (query hits matched only `Instant.now()` and `ObjectOptimisticLockingFailureException`).
* **JSON mapping:** `tools.jackson.databind.ObjectMapper` is used only to serialize `ApiError` responses in `RateLimitFilter.java:89`, `RestAccessDeniedHandler.java:50`, and `RestAuthenticationEntryPoint.java:52` — not to deserialize untrusted external payloads into raw maps.
* **Client redirects:** Frontend `window.location.href` assignments in `app.js`, `invoices.js`, `login.js`, and `profile.js` target hardcoded relative same-origin paths (`/login.html`, `/index.html`).

Strong local boundary hygiene already in place (baseline relevant if upstream integrations are added later):

```java
// ProfilePhotoService.java:132-138 — UUID allowlist + normalized base-directory boundary
Path target = baseDirectory.resolve(storageKey).normalize();
if (!target.startsWith(baseDirectory)) {
    throw new InvalidParameterException("Invalid storage path");
}
```

* **Strict DTO validation:** `@Validated` / `@Valid` with `@NotBlank`, `@Size`, `@Email`, `@Min`/`@Max`, `@DecimalMin`, and `@Pattern` across request DTOs (`InvoiceRequest`, `UserRequest`, `UserUpdateRequest`, `LoginRequest`, `ChangeEmailRequest`, `ChangePasswordRequest`, `JwtProperties`).
* **Safe sinks:** `LogSanitizer.clean(...)` / `maskEmail(...)` in exception handlers, filters, and audit listeners; `InvoicePdfService.sanitize(...)` strips ISO control and non-printable ASCII characters (`< 0x20` or `> 0x7e`); `ProfilePhotoService` enforces UUID storage keys and normalized path confinement.
* **Resource caps:** `application.properties:31-35` limits multipart uploads to `2MB` and pagination `max-page-size=100`.
* **Minor DTO inconsistency caught during audit:** `UserRequest.java:23` used `@Size(max = 255)` for `phone` while `UserUpdateRequest.java:13` used `@Size(max = 30)`. The user aligned `UserUpdateRequest` afterward (post-edit re-scan not yet captured in this log).

## Fix

No `API10:2023` vulnerability fix is required on `main` today because no outbound third-party HTTP clients or incoming webhooks exist. When future integrations are introduced:

1. Use `RestClient`/`WebClient` with explicit base-URL allowlists, disabled automatic redirects, connect/read timeouts, and streaming response byte caps.
2. Validate deserialized upstream DTOs explicitly via Jakarta `Validator` and encode values for each downstream sink (HTML, SQL, logs, PDF, filesystem).
3. For incoming webhooks, verify vendor HMAC signatures over raw request bytes with constant-time comparison (`MessageDigest.isEqual`), enforce timestamp skew tolerance, and deduplicate event IDs atomically.
4. Add Resilience4j `CircuitBreaker`, `Bulkhead`, and `TimeLimiter` isolation with fail-closed fallbacks.

## Scope boundaries

* Static `L2` verification only; no mock upstream server or webhook replay harness was created on `main` because the lab exposes no integration surface.
* Raising `API10:2023` to `L3` would require an isolated `vuln/api10-*` lab branch demonstrating unverified webhook/upstream consumption vs verified remediation.
* Re-run of `code inventory` after the `UserUpdateRequest` `phone` size alignment is pending.

## References

* [OWASP API Security Top 10:2023 — API10:2023 Unsafe Consumption of APIs](https://www.google.com/search?q=https%3A%2F%2Fowasp.org%2FAPI-Security%2Feditions%2F2023%2Fen%2F0xa10-unsafe-consumption-of-apis%2F)
* Companion lab: `springboot-appsec-blueprint` (`SecurityConfig`, `UserRequest`, `UserUpdateRequest`, `ProfilePhotoService`, `InvoicePdfService`, `LogSanitizer`, `RateLimitFilter`, `GlobalExceptionHandler`, `application.properties`)
* Companion scanner: `alams3c` (`code sast` run `20270102-173118`; `code inventory` run `20270102-173139`)
