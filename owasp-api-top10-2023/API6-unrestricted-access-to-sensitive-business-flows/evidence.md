# API6:2023 Evidence Log

Every claim in [README.md](README.md) maps directly to the `alams3c code inventory` output generated on `springboot-appsec-blueprint`.

## 1. Source Inventory Search (`alams3c code inventory`)

* **Project:** `/home/squi7/portfolio/springboot-appsec-blueprint`
* **Generated:** `2027-01-02T08:58:02.873357043Z`
* **Queries:** `7`
* **Matches:** `136`
* **Truncated:** `false`

## 2. Mapped Mutating Endpoints (`12` total)

* **Auth (`2`):**
  * `POST /login` — `AuthController.java:46`
  * `POST /logout` — `AuthController.java:72`
* **Invoices (`4`):**
  * `POST` — `InvoiceController.java:31`
  * `PUT /{id}` — `InvoiceController.java:68`
  * `PATCH /{id}/pay` — `InvoiceController.java:77`
  * `DELETE /{id}` — `InvoiceController.java:85`
* **Users (`6`):**
  * `POST` — `UserController.java:30`
  * `PATCH /{id}` — `UserController.java:61`
  * `PATCH /me/password` — `UserController.java:70`
  * `PATCH /me/email` — `UserController.java:81`
  * `PATCH /{id}/role` — `UserController.java:91`
  * `DELETE /{id}` — `UserController.java:100`

## 3. Existing Controls Verified

* **Unique DB constraints:**
  * `Invoice.java:17-18` — `@UniqueConstraint(name = "uq_invoices_tenant_number", columnNames = {"tenant_id", "invoice_number"})`.
  * `V1__create_users_table.sql:12-13` — `CREATE UNIQUE INDEX uk_users_email_lower ON users (LOWER(email));`.
* **Optimistic locking & conflict translation:**
  * `Invoice.java:54-56` — `@Version Long version`.
  * `GlobalExceptionHandler.java:73-79` — handles `InvalidInvoiceStateException` and `ObjectOptimisticLockingFailureException` with `409 Conflict`.
* **Server-side state transition & password re-verification:**
  * `InvoiceService.java:126-131` — `@Transactional payInvoice(Long id)` invokes `invoice.markPaid()` and emits `AUDIT` event `INVOICE_PAID`.
  * `UserService.java:102-107` — `changeMyPassword` checks `passwordEncoder.matches(request.currentPassword(), user.getPasswordHash())`.
  * `UserService.java:114-119` — `changeMyEmail` checks `passwordEncoder.matches(request.currentPassword(), user.getPasswordHash())`.
* **Rate limiting & brute-force lockout:**
  * `SecurityConfig.java:47,75` — `RateLimitFilter` registered before `BearerTokenAuthenticationFilter`.
  * `RateLimitFilter.java:86-87` — returns `429` with `Retry-After: 60` and logs `event=RATE_LIMITED` (`RateLimitFilter.java:73-75`).
  * `AuthController.java:54-69` — resets `failedAttempts`/`lockedUntil` on success and increments on `BadCredentialsException`.

## 4. Gaps & Observations

* **Check-then-act reads:**
  * `UserService.java:53-55` — `userRepository.existsByEmailIgnoreCase(normalizedEmail)` (backed by `uk_users_email_lower`).
  * `UserService.java:121-123` — `userRepository.existsByEmailIgnoreCaseAndIdNot(email, userId)` (backed by `uk_users_email_lower`).
  * `AuthController.java:64-67` — `failedAttempts` incremented via read-modify-write `findByEmailIgnoreCase` + `save(user)` (no atomic SQL update).
* **No `Idempotency-Key` matches:** The `idempotency-and-replay-protection` query matched only `Retry-After: 60` (`RateLimitFilter.java:87`); no client idempotency key implementation exists.
* **No per-account/tenant velocity quota or CAPTCHA:** `RateLimitFilter` uses IP-based Bucket4j limiting on `POST /api/auth/login` only (per `API4:2023` inspection).

## 5. Not Audited / Out of Scope in This Pass

* Live concurrency or race-condition testing (no parallel requests sent).
* Anti-bot / CAPTCHA / device fingerprinting (not implemented in this lab API).
