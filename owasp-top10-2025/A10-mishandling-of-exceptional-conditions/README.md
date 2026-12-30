# A10:2025 Mishandling of Exceptional Conditions
> Level: L3 | Status: verified (`BEFORE` audit + `alams3c code sast` `2` `MEDIUM` → `1` `MEDIUM` → `0` findings, `AFTER` `InvalidInvoiceStateException`, `LogSanitizer.clean(...)`, `AesGcmConverter` narrow catches + length guard, `InternalAuthErrorTests` `2/2`, full suite **`33/33 BUILD SUCCESS`**) | Tested version: Java 25.0.5, Spring Boot 4.x (`springboot-appsec-blueprint` `main`), PostgreSQL `18` (`pg-test`/`appsec_test`), `alams3c` `1.0.0`

## 1. One-sentence core idea

Mishandling of exceptional conditions happens when applications fail open, swallow errors silently, leak internals, or misclassify exceptions into misleading HTTP responses — and reliable defense requires **fail-closed defaults**, **domain-specific exception types**, **narrow `catch` blocks**, **sanitized error logs**, and **guaranteed request-scoped cleanup (`finally`)**.

## 2. Root cause

Audit of `springboot-appsec-blueprint` (`main`, `BEFORE`) across `GlobalExceptionHandler.java`, `TenantFilter.java`, `AesGcmConverter.java`, and `src/main/java/` `catch`/`finally` blocks confirmed a solid fail-closed baseline (`TenantFilter` clears `TenantContext` and MDC in `finally`; `InternalAuthErrorTests` already proved `500` on DB/auth failure), while surfacing three concrete issues:

- **Over-broad exception misclassification (`GlobalExceptionHandler.java:72–79`):** Catching generic `IllegalStateException` mapped *every* illegal state in the JVM to `409 "Perubahan status invoice tidak diizinkan"` — including unrelated cryptographic failures thrown by `AesGcmConverter` (`IllegalStateException("Encryption/Decryption failed")`).
- **Missing log sanitization (`GlobalExceptionHandler.java:86,128`):** Logged request values without passing through `LogSanitizer.clean(...)`, leaving a log-forging/CRLF hygiene gap.
- **Broad `catch (Exception e)` in crypto converter (`AesGcmConverter.java:38,56`):** Flagged by `alams3c code sast` (`spring-security-2.yml`, rule `home.squi7.portfolio.alams3c.rules.local.spring.generic-exception-catch`, `2` `MEDIUM`). Although both blocks rethrew fail-closed (`IllegalStateException`), catching `Exception` collapsed distinct failure modes (`AEADBadTagException`, malformed Base64, short ciphertext, unexpected runtime bugs) and skipped an explicit `all.length <= IV_BYTES` check before slicing.

## 3. How the attack works (prerequisites, impact)

- **Misleading error classification (`409` instead of `500`):** When a cryptographic or infrastructure failure surfaces as a `409` business-state conflict, operators miss real incidents/tampering alerts and callers get inaccurate retry semantics.
- **Log injection (CRLF / forged entries):** Unsanitized request paths or parameters written to error logs let attackers inject newline characters and spoof log entries during incident response.
- **Masked root causes in cryptography:** Collapsing `GeneralSecurityException`, `IllegalArgumentException`, and unexpected runtime exceptions under `catch (Exception e)` hampers incident triage when distinguishing corrupted/tampered ciphertext (`AEADBadTagException`) from programming bugs.
- **Regression risk when tightening exception handlers:** Removing framework-level exception mappings without checking all callers can accidentally convert expected `400` client errors into `500` server errors.

## 4. Vulnerable / baseline code (`BEFORE`)

- `GlobalExceptionHandler.java:72–79` caught generic `IllegalStateException` and returned `409 "Perubahan status invoice tidak diizinkan"`.
- `GlobalExceptionHandler.java:86,128` logged error context without `LogSanitizer.clean(...)`.
- `AesGcmConverter.java:38` (`convertToDatabaseColumn`) and `:56` (`convertToEntityAttribute`) caught broad `Exception`:
```java
        } catch (Exception e) {
            throw new IllegalStateException("Decryption failed", e);
        }
```
  without checking `all.length <= IV_BYTES` prior to `Arrays.copyOfRange`.

## 5. Fix and trade-offs (`AFTER` applied on `main`)

- **Separated domain exception (`InvalidInvoiceStateException`):**
  - Replaced the generic `IllegalStateException` handler with `InvalidInvoiceStateException` so only true invoice state-transition violations return `409`.
  - Unrelated `IllegalStateException` (including `AesGcmConverter` failures) now falls through to `500 INTERNAL_ERROR` (fail-closed, zero internal leak).
- **Consistent `ApiError` handling & log sanitization (`GlobalExceptionHandler.java`):**
  - Applied `LogSanitizer.clean(...)` at the previously unsanitized log lines (`:86,128`).
  - Refactored `onInternalAuthError` to reuse `build(...)` and broadened `onDataIntegrity` error messaging to avoid exposing schema specifics.
- **Retained `org.apache.tomcat.util.http.InvalidParameterException` in `onBadRequest`:**
  - Confirmed that Tomcat's malformed query-string handling (`RealServerQueryStringTests`) and `SecurityMatrixTests.s22_changeMyPasswordDenganPasswordLamaSalah_400` both require this mapping to return `400` rather than `500`.
- **Narrowed `catch` blocks & added ciphertext length guard (`AesGcmConverter.java`):**
  - `convertToDatabaseColumn`: `catch (Exception e)` → `catch (GeneralSecurityException e)`.
  - `convertToEntityAttribute`: added explicit `if (all.length <= IV_BYTES) { throw new IllegalArgumentException("Ciphertext too short"); }` and changed `catch (Exception e)` → `catch (GeneralSecurityException | IllegalArgumentException e)`.
  - *Trade-off:* Both blocks still wrap the cause in `IllegalStateException("Encryption/Decryption failed", e)` so JPA `AttributeConverter` contracts stay intact and no sensitive crypto details leak to HTTP clients, while server-side stack traces preserve exact root causes.

## 6. Proof tests (negative, regression)

### `BEFORE` vs `AFTER` verification (`2026-12-30`)

| Check | `BEFORE` | `AFTER` |
| --- | --- | --- |
| Generic `IllegalStateException` response | `409 "Perubahan status invoice tidak diizinkan"` (misclassified) | **`500 INTERNAL_ERROR`** (`InternalAuthErrorTests.genericIllegalState_returns500Not409InvoiceMessage`) |
| `InternalAuthenticationServiceException` | `500` without leak | **`500` without leak** (`InternalAuthErrorTests.internalAuthFailure_returns500Not401WithoutLeak`) |
| `TenantFilter` cleanup (`finally`) | Clears `TenantContext`, `MDC("tenantId")`, `MDC("userId")`, `SecurityContextHolder` on reject | Verified unchanged |
| Full Maven test suite (`./mvnw test` vs `pg-test`) | `33` tests: `2` failures when `InvalidParameterException` was removed | **`Tests run: 33, Failures: 0, Errors: 0, Skipped: 0`** (`BUILD SUCCESS`, `40.486 s`) |
| `alams3c code sast` (`spring-security-2.yml`) | `2` `MEDIUM` (`AesGcmConverter.java:38,56`) → `1` `MEDIUM` (`:57`) | **`0 SAST findings`** (`CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 0 | INFO: 0`) |

### Intermediate failures caught and fixed during rollout
1. **Removing `org.apache.tomcat.util.http.InvalidParameterException` broke `2` tests (`31/33`):** `RealServerQueryStringTests` (`400` → `500`) and `SecurityMatrixTests.s22_changeMyPasswordDenganPasswordLamaSalah_400` (`400` → `500`) both failed until that single class was restored in `GlobalExceptionHandler.onBadRequest`, immediately restoring **`33/33 BUILD SUCCESS`**.
2. **Partial `AesGcmConverter` update left `1` `MEDIUM` finding:** After updating `convertToDatabaseColumn`, re-running `alams3c code sast` caught `convertToEntityAttribute` still using `catch (Exception e)` (shifted from line `56` to `57` by the new `import java.security.GeneralSecurityException;`). Fixing that block + adding the `all.length <= IV_BYTES` guard dropped findings to **`0`**.
3. **Test DB password mismatch (`pg-test`):** Synced `pg-test` PostgreSQL password with `.env` `DB_PASSWORD` via `ALTER USER postgres` so `./mvnw test` could authenticate cleanly against `127.0.0.1:5434/appsec_test`.

## 7. Detection and logging

- `alams3c code sast` with custom Semgrep rule `spring-security-2.yml` (`generic-exception-catch`) provided repeatable detection and verified regression to **`0 findings`** (`6,154 ms`).
- `GlobalExceptionHandler` logs sanitized exception paths via `LogSanitizer.clean(...)` while returning generic client-facing `ApiError` messages with `traceId`.
- `InternalAuthErrorTests` protects both `500` fail-closed authentication errors and generic `IllegalStateException` handling in CI/local Maven runs.

## 8. Residual risk and edge cases

- **No automated test for corrupted `AesGcmConverter` ciphertext round-trip:** While `InternalAuthErrorTests` verifies generic `IllegalStateException` → `500`, adding a dedicated unit test asserting `AEADBadTagException` and short-ciphertext `IllegalArgumentException` paths would strengthen regression coverage.
- **Minor `SecurityMatrixTests` cleanup:** `s19_tokenLamaSetelahRoleDiturunkan_401` contains a duplicated role-patch call without the trailing `oldToken -> 401` assertion (noted for future test hygiene).
- **Legacy plaintext `users.phone` rows in `pg-dev`:** Rows `id=7, 8` (`0544203342403`, length `13`) remain plaintext in local dev DB (already tracked under `A04:2025` residual risk).

## 9. Lab evidence

See [evidence.md](evidence.md) for the exact `alams3c code sast` progression (`2` → `1` → `0` findings with finding IDs and timestamps), Maven test results (`31/33` intermediate failure → **`33/33 BUILD SUCCESS`**), and the `AesGcmConverter.java` remediation snippet.

## 10. What I misunderstood at first

- **Assuming `org.apache.tomcat.util.http.InvalidParameterException` was safe to remove:** Thought it was an unused/incidental Tomcat import, but removing it immediately broke both `RealServerQueryStringTests` and `SecurityMatrixTests.s22_changeMyPasswordDenganPasswordLamaSalah_400` (`400` → `500`). Restoring only that class fixed both without touching `UserService.java`.
- **Treating every `generic-exception-catch` SAST hit as purely cosmetic:** Even when an exception is rethrown fail-closed (no silent swallow), catching `Exception` still hides distinct root causes (`AEADBadTagException` vs `IllegalArgumentException`) and obscures missing boundary checks like `all.length <= IV_BYTES`.
- **Mixing up `IndexOutOfBoundsException` vs `IllegalArgumentException` on `Arrays.copyOfRange`:** When `from > to` (`IV_BYTES > all.length`), Java's `Arrays.copyOfRange` throws `IllegalArgumentException` (and zero-pads the first slice silently if unchecked), making an explicit `if (all.length <= IV_BYTES)` guard much clearer.

## 11. References and license

- OWASP Top 10:2025 — A10:2025 Mishandling of Exceptional Conditions: `https://top10.owasp.org/2025/`
- Documentation license: CC BY 4.0; code/labs license: MIT (see root `LICENSE`).
