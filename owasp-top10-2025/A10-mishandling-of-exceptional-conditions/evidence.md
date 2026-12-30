# A10:2025 — Lab Evidence

Verified outputs from `springboot-appsec-blueprint` (`main`) and `alams3c` `1.0.0` (`2026-12-30`). Zero real credentials, tokens, or `.env` values are included.

## 1. Baseline Audit (`BEFORE`)

- `GlobalExceptionHandler.java:72–79` caught generic `IllegalStateException` and returned `409 "Perubahan status invoice tidak diizinkan"` — misclassifying unrelated failures such as `AesGcmConverter` (`IllegalStateException("Encryption/Decryption failed")`).
- `GlobalExceptionHandler.java:86,128` lacked `LogSanitizer.clean(...)`.
- `TenantFilter.java:38–70` verified fail-closed baseline: `finally` clears `TenantContext`, `MDC("tenantId")`, and `MDC("userId")`; `reject(...)` clears `SecurityContextHolder`.
- `InternalAuthErrorTests.internalAuthFailure_returns500Not401WithoutLeak` verified `InternalAuthenticationServiceException` returns `500` without leaking internals.

## 2. Intermediate Test Failure (`InvalidParameterException` Removal)

After refactoring `GlobalExceptionHandler` (`InvalidInvoiceStateException`, `LogSanitizer.clean(...)`, `onInternalAuthError` using `build(...)`, broader `onDataIntegrity` message) and temporarily removing `org.apache.tomcat.util.http.InvalidParameterException`:

- `InternalAuthErrorTests`: **`2/2` PASS** (`internalAuthFailure_returns500Not401WithoutLeak`, `genericIllegalState_returns500Not409InvoiceMessage`).
- `SecurityMatrixTests.s22_changeMyPasswordDenganPasswordLamaSalah_400`: **`FAILURE`** — `Status expected:<400> but was:<500>`.
- `RealServerQueryStringTests`: **`FAILURE`** — `400` → `500`.

### Final Maven Test Run (After Restoring Only `InvalidParameterException`)

```text
[INFO] Tests run: 1, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 3.651 s -- in com.user.api.enterprise_appsec_lab.security.RealServerQueryStringTests
[INFO]
[INFO] Results:
[INFO]
[INFO] Tests run: 33, Failures: 0, Errors: 0, Skipped: 0
[INFO]
[INFO] ------------------------------------------------------------------------
[INFO] BUILD SUCCESS
[INFO] ------------------------------------------------------------------------
[INFO] Total time:  40.486 s
[INFO] Finished at: 2026-12-30T11:01:30-06:00
```

## 3. `alams3c code sast` Progression (`spring-security-2.yml`)

Rule triggered: `home.squi7.portfolio.alams3c.rules.local.spring.generic-exception-catch` (`severity: MEDIUM`, `confidence: HIGH`, `source: semgrep oss`).

| Run | Timestamp (UTC) | Report Folder | Summary | Findings |
| --- | --- | --- | --- | --- |
| 1 (`BEFORE`) | `2026-12-30T17:25:57.764592646Z` | `local-code/20261230-172553` | `CRITICAL: 0 | HIGH: 0 | MEDIUM: 2 | LOW: 0 | INFO: 0` (`3,837 ms`) | `ec25e3b7ff12c6da36739ff4` (`AesGcmConverter.java:38`), `b08b7da932428b5504aa60a8` (`AesGcmConverter.java:56`) |
| 2 (partial) | `2026-12-30T17:37:03.644932507Z` | `local-code/20261230-173657` | `CRITICAL: 0 | HIGH: 0 | MEDIUM: 1 | LOW: 0 | INFO: 0` (`5,840 ms`) | `c4d24d74b97fb453834eb574` (`AesGcmConverter.java:57`) |
| 3 (`AFTER`) | `2026-12-30T17:47:13Z` | `local-code/20261230-174707` | **`0 SAST findings`** (`0 items, 0 findings`, `6,154 ms`) | None |

### Applied Fix (`AesGcmConverter.java`)

- Added `import java.security.GeneralSecurityException;`.
- `convertToDatabaseColumn`: narrowed `catch (Exception e)` → `catch (GeneralSecurityException e)`.
- `convertToEntityAttribute`:

```java
            byte[] all = Base64.getDecoder().decode(dbData.substring(3));
            if (all.length <= IV_BYTES) {
                throw new IllegalArgumentException("Ciphertext too short");
            }
            byte[] iv = Arrays.copyOfRange(all, 0, IV_BYTES);
            byte[] ct = Arrays.copyOfRange(all, IV_BYTES, all.length);
            Cipher cipher = Cipher.getInstance(ALGO);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("Decryption failed", e);
        }
```

## 4. Database Sanity Check (`pg-dev` / `appsec`)

Verified that `AesGcmConverter` did not alter digits (`08...` test numbers exist only in `SecurityMatrixTests.java:91,299`, which targets `pg-test`/`appsec_test`):

```text
 id |                            phone                            | length
----+-------------------------------------------------------------+--------
  1 |                                                             |
  2 |                                                             |
  4 | v1:65Dz0GRLe8I2qUKT+g/mVYtm/q30yOa+YN1gTB+8cVdY6wkgN4M/dA== |     59
  6 |                                                             |
  7 | 0544203342403                                               |     13
  8 | 0544203342403                                               |     13
(6 rows)
```

Row `id=4` holds a `59`-character `v1:`-prefixed AES-256-GCM payload (`56` Base64 chars ending in `==` = `40` raw bytes: `12`-byte IV + `12`-byte plaintext + `16`-byte GCM tag). Legacy plaintext rows `id=7, 8` remain tracked under `A04:2025`.
