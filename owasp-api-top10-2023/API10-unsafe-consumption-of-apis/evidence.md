# API10:2023 Evidence Log

**Audit date:** `2027-01-03` (timestamps in UTC `2027-01-02`)
**Maturity level:** `L2` (static SAST + inventory baseline confirming no upstream API or webhook surface on `main`)
**Repo 1:** `springboot-appsec-blueprint` (`main`)
**Repo 2:** `alams3c` (custom `api10-unsafe-consumption.yml` SAST & inventory configs)

## 1. Custom SAST Scan (`alams3c code sast`)

* **Rule config:** `~/portfolio/alams3c/rules/api10-unsafe-consumption/api10-unsafe-consumption.yml`
* **Results folder:** `/home/squi7/portfolio/alams3c/workspace/springboot-appsec-blueprint/local-code/20270102-173118`
* **Status:** `SUCCESS (0 items, 0 findings, 3,884 ms)`
* **Findings:** **`0`** (SARIF stored in `semgrep.sarif`)

## 2. Static Inventory Run (`alams3c code inventory`)

* **Search config:** `~/portfolio/alams3c/rules/inventory/api10-unsafe-consumption.yml`
* **Generated:** `2027-01-02T17:31:39.485204040Z`
* **Reports:** `/home/squi7/portfolio/springboot-appsec-blueprint/workspace/code-inventory/20270102-173139/search-results.md`
* **Source metrics:** `58` files, `63` types, `199` methods, `31` constructors, `115` fields, `306` annotations, `0` diagnostics, `2463` relationships
* **Search metrics:** `12` queries, **`135` matches**, `Truncated: false`

Scanner diagnostics recorded honestly (Repo 2 tooling polish items, not Repo 1 vulnerabilities):

* `Could not read data/profile-photos/85004f1b-0154-4966-9e8c-766ed5bc26f5.jpg: Input length = 1`
* `Could not read data/profile-photos/d475feca-5eab-4e97-a3be-9143d09511a9.jpg: Input length = 1`
* `Could not read data/profile-photos/fd1bc072-4f9b-4a10-a43f-3c596846118e.jpg: Input length = 1`

## 3. Triage Summary (135 Matches)

| Query Category | Representative Match(es) | Real API10 Surface? | Assessment |
| --- | --- | --- | --- |
| `outbound-http-clients` | `SecurityConfig.java:122` (`UrlBasedCorsConfigurationSource`) | No | CORS bean only; zero outbound HTTP clients on `main` |
| `webhook-signature-verification` | `ApiError.java:20`, `Invoice.java:96,112`, `JwtService.java:29`, `GlobalExceptionHandler.java:80,82,136` | No | Hits matched `Instant.now()` and `ObjectOptimisticLockingFailureException`; zero webhook receivers |
| `upstream-response-mapping` | `RateLimitFilter.java:89`, `RestAccessDeniedHandler.java:50`, `RestAuthenticationEntryPoint.java:52` | No | `tools.jackson.databind.ObjectMapper` serializes `ApiError` responses only |
| `redirect-and-destination-policy` | `app.js`, `invoices.js`, `login.js`, `profile.js` (`window.location.href = "/login.html"` / `"/index.html"`); `SortAllowlist.java:9-14` | No | Hardcoded relative same-origin paths and sort allowlist |
| `strict-dto-validation` | `InvoiceRequest`, `UserRequest`, `UserUpdateRequest`, `LoginRequest`, `ChangeEmailRequest`, `ChangePasswordRequest`, `JwtProperties` | Defensive baseline | Explicit Jakarta Bean Validation constraints |
| `sink-safe-processing` | `LogSanitizer.java:3-9`, `InvoicePdfService.java:130-135`, `ProfilePhotoService.java:47,132-139` | Defensive baseline | Control-char stripping for logs/PDF and normalized UUID path check for photo storage |
| `timeout-and-response-limits` | `application.properties:31-35` | Defensive baseline | `2MB` multipart limits and `max-page-size=100` |
| `replay-and-idempotency` | `Invoice.java:17-18`, `V2__add_tenants_and_tenant_id.sql:18` | Defensive baseline | DB uniqueness constraints (`uq_invoices_tenant_number`, `ON CONFLICT (code) DO NOTHING`) |

## 4. Minor Finding & Follow-Up

* During the scan, `UserRequest.java:23` had `@Size(max = 255)` on `phone` while `UserUpdateRequest.java:13` had `@Size(max = 30)`.
* The user reported aligning `UserUpdateRequest` afterward. Post-edit re-scan status: **`unverified`** until the next `mvn test` / `code inventory` run.

## 5. Remediation Status

* Status: **`L2` audit complete** (`0` SAST findings, no external upstream API or webhook surface present on `main`).
