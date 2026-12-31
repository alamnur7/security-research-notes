# A09:2025 Logging and Alerting Failures
> Level: L3 | Status: verified (`BEFORE` audit: `CWE-117` duplicate raw `log.error`, `CWE-778` missing audit events, bearer-token `LOGIN_FAILED` noise; `AFTER` sanitized `LogSanitizer`, `AUTH_FAILED`/`PASSWORD_CHANGED`/`USER_CREATED`, `SecurityAuditListener` filtered to `UsernamePasswordAuthenticationToken`, `prod` structured JSON config, `SecurityMatrixTests` `29/29`) | Tested version: Java 25.0.5, Spring Boot 4.x (`springboot-appsec-blueprint` `main`), PostgreSQL `18` (`pg-test`/`appsec_test`)

## 1. One-sentence core idea

Logging and alerting failures represent the **absence of detection controls** — attacks go unnoticed for weeks or years when security-relevant events are missing, unsanitized, noisy, unmonitored, or never wired to actionable alerts.

## 2. Root cause

Audit of `springboot-appsec-blueprint` (`main`, `BEFORE`) confirmed a solid baseline — **zero** `CWE-532` sensitive-data hits in logs, working `MDC` correlation (`traceId`, `tenantId`, `userId`) with `finally` cleanup, and dedicated `AUDIT` logger events for login, logout, access denied, rate limiting, invoice lifecycle, role changes, and user deletion — while uncovering five concrete `A09:2025` gaps:

- **Duplicate unsanitized error log (`CWE-117`, `GlobalExceptionHandler.java:119`):** Line `119` logged raw `req.getRequestURI()` directly above the sanitized line `120` (`LogSanitizer.clean(...)`), writing every unhandled exception twice with the first entry exposed to CRLF log forging.
- **Control-character sanitization gap (`LogSanitizer.java:9`):** Replaced only `[\\r\\n\\t]`, leaving other ASCII control characters (such as ESC `\u001b` used in ANSI escape injection) intact.
- **Missing security audit events (`CWE-778`):** `RestAuthenticationEntryPoint` (`401` / invalid bearer token), `UserService` password changes (`PASSWORD_CHANGED` / `PASSWORD_CHANGE_FAILED`), and user creation (`USER_CREATED`) emitted no `AUDIT` entries.
- **Alert-fatigue noise in `SecurityAuditListener`:** Listening to all `AbstractAuthenticationFailureEvent` instances caused a single invalid bearer-token request to emit **`2x LOGIN_FAILED` + `1x AUTH_FAILED`**, inflating brute-force metrics with non-password token failures.
- **Plain-text `prod` logging & missing append-only/alerting layer:** `logback-spring.xml` used a plain-text `<pattern>` even under `prod,default`, and Flyway migrations had no append-only `audit_logs` table (the only `audit` match was `'AUDITOR'` in `V3__add_auth_security_and_invoices.sql:47`).

## 3. How the attack works (prerequisites, impact)

- **Log injection / forging (`CWE-117`):** Sending CR/LF or control sequences in logged fields (such as request URIs) lets attackers forge fake log entries or corrupt terminal/log-viewer output during incident response.
- **Unmonitored critical actions (`CWE-778`):** Silent account creation, password changes, or repeated `401` token-probing requests leave no forensic trail to scope account takeover or brute-force activity.
- **Alert fatigue:** Mixing expired/invalid JWT rejections into `LOGIN_FAILED` counters causes false-positive spikes that mask genuine credential-stuffing attacks.
- **Ephemeral local plain-text logs:** Plain-text console logs without structured JSON formatting or centralized SIEM shipping complicate automated correlation, detection, and incident response.

## 4. Vulnerable / baseline code (`BEFORE`)

- `GlobalExceptionHandler.java:119–120` (duplicate raw line above sanitized line):
```java
log.error("Unhandled exception path={}", req.getRequestURI(), ex);
log.error("Unhandled exception path={}", LogSanitizer.clean(req.getRequestURI()), ex);
```
- `LogSanitizer.java:8–10`:
```java
public static String clean(String s) {
    return s == null ? null : s.replaceAll("[\\r\\n\\t]", "_");
}
```
- `SecurityAuditListener` fired `LOGIN_FAILED` for every `AbstractAuthenticationFailureEvent`, producing on one invalid bearer-token request (`trace=3fc562dd-cf2a-4fde-9637-9a51c77a97f0`):
```text
AUDIT - event=LOGIN_FAILED user=*** reason=ProviderNotFoundException
AUDIT - event=LOGIN_FAILED user=*** reason=InvalidBearerTokenException
AUDIT - event=AUTH_FAILED path=/api/invoices reason=InvalidBearerTokenException
```

## 5. Fix and trade-offs (`AFTER` applied on `main`)

- **Removed duplicate raw log (`GlobalExceptionHandler.java:119`):** Only the `LogSanitizer.clean(...)` call remains.
- **Tightened `LogSanitizer.clean()` (`LogSanitizer.java`):** Changed regex from `[\\r\\n\\t]` to `\\p{Cntrl}` to neutralize all ASCII control characters including ESC (`\u001b`).
- **Added missing `AUDIT` events (`CWE-778`):**
  - `RestAuthenticationEntryPoint`: `AUDIT.warn("event=AUTH_FAILED path={} reason={}", LogSanitizer.clean(request.getRequestURI()), LogSanitizer.clean(authException.getClass().getSimpleName()))` (uses exception class name only — never logs headers, tokens, or raw messages).
  - `UserService.changeMyPassword`: emits `PASSWORD_CHANGE_FAILED` (`reason=INVALID_OLD_PASSWORD`) and `PASSWORD_CHANGED` with `actorId` only (never logs passwords).
  - `UserService` user creation: emits `USER_CREATED` with `actorId`, `targetUserId`, and `role`.
- **Eliminated bearer-token alert noise (`SecurityAuditListener.java`):** Added `if (!(e.getAuthentication() instanceof UsernamePasswordAuthenticationToken)) { return; }` so `LOGIN_FAILED` strictly tracks username/password authentication attempts while `AUTH_FAILED` tracks bearer-token failures once per request.
- **Enabled structured JSON config for `prod`:** Added `logging.structured.format.console=logstash` in `application-prod.properties` and switched `<springProfile name="prod,default">` in `logback-spring.xml` to include Spring Boot's default `defaults.xml` and `console-appender.xml` so the custom text `<encoder>` does not override JSON formatting.
  - *Trade-off:* `dev` and `test` profiles keep readable plain-text console output for local debugging, while `prod` switches to Logstash JSON format ready for ELK/SIEM ingestion without adding external dependencies.

## 6. Proof tests (negative, regression)

### `BEFORE` vs `AFTER` verification (`2026-12-30` / `2026-12-31`)

| Check | `BEFORE` | `AFTER` |
| --- | --- | --- |
| `CWE-532` (sensitive data in log calls) | `0` hits | `0` hits |
| Duplicate raw `log.error` (`GlobalExceptionHandler.java:119`) | Present (logs twice, first raw) | Removed |
| `LogSanitizer.clean()` regex | `[\\r\\n\\t]` | `\\p{Cntrl}` |
| Missing `AUDIT` events (`AUTH_FAILED`, `PASSWORD_CHANGE*`, `USER_CREATED`) | Absent | All emitted in `SecurityMatrixTests` with `trace`/`tenant`/`user` MDC |
| Invalid bearer-token audit events | `2x LOGIN_FAILED` + `1x AUTH_FAILED` (`trace=3fc562dd-cf2a-4fde-9637-9a51c77a97f0`) | **`1x AUTH_FAILED` only** (`trace=dcb60c1a-c97b-4727-8794-87c6fcfe024f`) |
| 5× wrong-password login attempts | `5x LOGIN_FAILED` + `RATE_LIMITED` | **`5x LOGIN_FAILED` + `RATE_LIMITED`** (signal preserved) |
| `SecurityMatrixTests` | `29/29` | **`29/29`** (`0` failures, `17.23 s` before listener filter; re-run green after filter) |

## 7. Detection and logging

- Dedicated `AUDIT` logger cleanly separates security events from framework logs.
- Every `AUDIT` event carries `[trace=...] [tenant=...] [user=...]` from `RequestIdFilter` and `TenantFilter` MDC (both cleaned in `finally`).
- `LOGIN_FAILED` is now cleanly scoped to `BadCredentialsException` / password logins, making threshold-based brute-force alerting accurate without expired-JWT noise.

## 8. Residual risk and edge cases

- **No live SIEM/alerting pipeline:** Threshold alerts (spikes in `LOGIN_FAILED`, `ACCESS_DENIED`, `RATE_LIMITED`, `500` errors) and incident playbooks are not wired in this local lab environment.
- **No `sourceIp` in MDC across all `AUDIT` events:** Currently only `RATE_LIMITED` logs `ip={}`; forensic correlation across login/access-denied events would benefit from adding sanitized client IP to MDC.
- **Append-only `audit_logs` DB sink not wired yet:** Logging goes to stdout/console; centralizing into a tamper-evident store or append-only PostgreSQL table remains a production deployment step.
- **`prod` JSON output not runtime smoke-tested here:** Configuration (`logging.structured.format.console=logstash` + Spring Boot Logback defaults) is applied on `main`, awaiting a live `prod`-profile startup check.
- **Optional `SecurityAuditListener` parity:** Confirm `AuthenticationSuccessEvent` applies the same `UsernamePasswordAuthenticationToken` guard if additional auth providers are introduced later.

## 9. Lab evidence

See [evidence.md](evidence.md) for the exact `BEFORE` audit grep outputs, `LogSanitizer.java` inspection, `SecurityMatrixTests` `AUDIT` event traces (`trace=3fc562dd-...` vs `trace=dcb60c1a-...`), and `MDC` verification.

## 10. What I misunderstood at first

- **Thinking `AUDIT` logging was "already done" because login/invoice events existed:** Inspecting `SecurityMatrixTests` logs revealed gaps on `401` (`RestAuthenticationEntryPoint`), password changes, and user creation — plus a leftover duplicate unsanitized `log.error` line right above the sanitized one.
- **Not realizing `AbstractAuthenticationFailureEvent` catches bearer-token failures too:** Without filtering to `UsernamePasswordAuthenticationToken`, expired/invalid JWTs polluted `LOGIN_FAILED` counters with `ProviderNotFoundException` and `InvalidBearerTokenException`, creating classic alert fatigue.
- **Assuming `logging.structured.format.console=logstash` works automatically with any custom `logback-spring.xml`:** A custom `<encoder><pattern>` overrides Spring Boot's structured console formatter unless `prod,default` delegates to Spring Boot's `defaults.xml` and `console-appender.xml`.

## 11. References and license

- OWASP Top 10:2025 — A09:2025 Logging and Alerting Failures: `https://top10.owasp.org/2025/`
- Documentation license: CC BY 4.0; code/labs license: MIT (see root `LICENSE`).
