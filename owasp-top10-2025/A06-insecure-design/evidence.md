# A06:2025 Insecure Design Evidence Log

All static design checks performed on `2026-12-29` against `springboot-appsec-blueprint` (`main`). No secrets, tokens, or `.env` values are recorded.

## 1. Locking, idempotency & rate-limiting search (`src/`)

```
grep -rnE "@Version|LockModeType|PESSIMISTIC|OPTIMISTIC|Idempotency|idempotency|Bucket4j|RateLimit|rateLimit|RateLimiter" src/
```

Output:

```
src/test/java/com/user/api/enterprise_appsec_lab/security/SecurityMatrixTests.java:211:    // 11. Login salah berulang -> 401 lalu 429 (RateLimitFilter)
src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java:4:import com.user.api.enterprise_appsec_lab.security.RateLimitFilter;
src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java:44:        RateLimitFilter rateLimitFilter = new RateLimitFilter(objectMapper);
src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java:68:                .addFilterBefore(rateLimitFilter, BearerTokenAuthenticationFilter.class)
src/main/java/com/user/api/enterprise_appsec_lab/security/RateLimitFilter.java:26:public class RateLimitFilter extends OncePerRequestFilter {
src/main/java/com/user/api/enterprise_appsec_lab/security/RateLimitFilter.java:32:    public RateLimitFilter(ObjectMapper objectMapper) {
```

Observation: `RateLimitFilter` is present and tested (`401` → `429`), while `@Version`, `LockModeType`, `PESSIMISTIC`, `OPTIMISTIC`, and `Idempotency` have **`0`** matches.

## 2. Lockout, password hashing, JWT TTL & token revocation (`src/main/`)

```
src/main/java/com/user/api/enterprise_appsec_lab/entity/User.java:35:    private int failedAttempts = 0;
src/main/java/com/user/api/enterprise_appsec_lab/entity/User.java:38:    private OffsetDateTime lockedUntil;
src/main/java/com/user/api/enterprise_appsec_lab/entity/User.java:60:    private int tokenVersion = 0;
src/main/java/com/user/api/enterprise_appsec_lab/entity/User.java:63:        this.tokenVersion++;
src/main/java/com/user/api/enterprise_appsec_lab/entity/User.java:131:        return this.lockedUntil != null && this.lockedUntil.isAfter(now);
src/main/java/com/user/api/enterprise_appsec_lab/entity/User.java:135:        this.failedAttempts++;
src/main/java/com/user/api/enterprise_appsec_lab/entity/User.java:136:        if (this.failedAttempts >= maxAttempts) {
src/main/java/com/user/api/enterprise_appsec_lab/entity/User.java:137:            this.lockedUntil = now.plusMinutes(lockMinutes);
src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java:88:    public PasswordEncoder passwordEncoder() {
src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java:89:        return new BCryptPasswordEncoder();
src/main/java/com/user/api/enterprise_appsec_lab/security/TenantFilter.java:55:                        || activeUser.getTokenVersion() != tokenVersion.intValue()
src/main/resources/application.properties:38:app.jwt.ttl=${JWT_TTL:15m}
```

## 3. Verified `InvoiceService.java` excerpts

* `createInvoice()` (`L40–58`): sets `tenantId` (`TenantContext.require()`) and `createdBy` (`CurrentUser.id()`) server-side, but passes `request.status().trim().toUpperCase()` straight from the client (`L53`). No `AUDIT.info(...)`.

* `updateInvoice()` (`L102–114`): calls `loadAccessible(id)` (which uses `isPrivilegedReader()`, `L143–147`, including `AUDITOR`) and passes `request.status().trim().toUpperCase()` straight to `invoice.updateDetails(...)` (`L111`). No `AUDIT.info(...)`.

* `payInvoice()` (`L116–121`): calls `loadAccessible(id)` then `invoice.markPaid()`. No `AUDIT.info(...)`.

* `deleteInvoice()` (`L123–130`): logs `AUDIT.info("event=INVOICE_DELETED actorId={} invoiceId={}", CurrentUser.id(), id)`.

## 4. Verified `Invoice.java` excerpts

* `@UniqueConstraint(name = "uq_invoices_tenant_number", columnNames = {"tenant_id", "invoice_number"})` (`L17`).

* `tenant_id` (`L26`) and `created_by` (`L29`) are `nullable = false, updatable = false`.

* No `@Version` field anywhere on `Invoice`.

* `updateDetails()` (`L116–134`): overwrites `amount`, `taxRate`, `dueDate`, and `status` without checking current `this.status`.

* `markPaid()` (`L136–138`): unconditionally sets `this.status = "PAID"`.

## 5. Verified `InvoiceRequest.java` excerpts

* `amount` (`L20`): `@DecimalMin(value = "0.00", inclusive = true, message = "Amount must not be negative")` (permits `0.00`).

* `taxRate` (`L23–24`): `0.00` to `100.00`.

* `status` (`L31–34`): `@Pattern(regexp = "DRAFT|SENT|PAID|OVERDUE|CANCELLED")` (allows client to send `"PAID"` directly on create/update).

## 6. Dynamic misuse-case verification (`BEFORE`, `main`, `2026-12-29`)

Executed against `http://localhost:8080` using a bearer token read interactively via `read -rs` (no tokens, credentials, or `.env` values recorded). All five misuse cases reproduced live under `tenantId: 3`, `createdBy: 1`.

| Case | Request | HTTP Status | Observed Response / Impact | `X-Request-Id` / `traceId` | 
| ----- | ----- | ----- | ----- | ----- | 
| 1\. Direct `PAID` bypass | `POST /api/invoices` (`invoiceNumber: "A06-BYPASS-001"`, `amount: 100.00`, `taxRate: 10.00`, `"status": "PAID"`) | **`201`** | Created `id: 5` directly in `"status": "PAID"`, `totalAmount: 110.00` (skipped `DRAFT -> SENT -> PAID`). | — | 
| 2\. Post-payment tampering | `PUT /api/invoices/5` (`amount: 1.00`, `taxRate: 0.00`, `"status": "DRAFT"`) | **`200`** | Overwrote a `PAID` invoice to `totalAmount: 1.00` and reverted `status` to `"DRAFT"`. | `605784b8-4cb0-44b4-8e9d-bfb8be1f40d2` | 
| 3\. `CANCELLED -> PAID` | `PATCH /api/invoices/6/pay` (`invoiceNumber: "A06-CANCEL-001"`, created as `"CANCELLED"`) | **`200`** | Transitioned `CANCELLED` invoice directly to `"status": "PAID"` (`totalAmount: 55.00`). | `5d0c57eb-1014-4ba5-a22e-3c7bd829cae6` | 
| 4\. Zero-amount boundary | `POST /api/invoices` (`invoiceNumber: "A06-ZERO-001"`, `amount: 0.00`, `taxRate: 0.00`) | **`201`** | Created `id: 7` with `amount: 0.00`, `totalAmount: 0.00`, `"status": "DRAFT"`. | `66b022f0-c2b0-4341-b6c7-d652a3b9c296` | 
| 5\. Concurrent double-pay | Two parallel `PATCH /api/invoices/{raceId}/pay` on `A06-RACE-001` (`"status": "SENT"`) | **`200` / `200`** | Both `REQ1` and `REQ2` returned `HTTP 200` — no `@Version` / state-transition conflict (`409`). | — | 

### Additional live control observations

* **RBAC negative control (unauthorized role):** Re-running Cases 1 & 4 with a non-privileged token returned **`403 FORBIDDEN`** (`"code": "FORBIDDEN"`, `"message": "Akses ditolak"`):

  * `POST /api/invoices` (`status=PAID`): `traceId: f67be04e-3f93-4a7a-97d1-cb80acef9068`

  * `POST /api/invoices` (`amount=0.00`): `traceId: 4a0e9539-be20-4dd5-af24-ebba59de5323`

* **Unique constraint positive check (`uq_invoices_tenant_number`):** Re-running Cases 1 & 4 with the same `invoiceNumber` values on `tenantId: 3` returned **`409 CONFLICT`** (`"code": "CONFLICT"`, `"message": "Data tidak dapat dihapus atau diubah karena masih terkait dengan data lain"`):

  * Duplicate `A06-BYPASS-001`: `traceId: ac37c4d9-f70e-43af-8c48-ff5ecc5a3d24`

  * Duplicate `A06-ZERO-001`: `traceId: 68ccdca6-0663-4da7-8500-09756505caa2`

  * Note: the generic conflict message implies a relational delete/update issue rather than a duplicate `invoiceNumber`.

## 7. `AFTER` verification — state-machine guard, `@Version`, `409` mapping & `AUDIT.info` (`2026-12-29`)

Patch applied on `springboot-appsec-blueprint` (`main`) and verified with both automated regression tests and live parallel HTTP requests.

### Automated regression suite (`SecurityMatrixTests`)

```
./mvnw test -Dtest=SecurityMatrixTests
Tests run: 29, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 13.44 s
BUILD SUCCESS (Total time: 21.301 s)

```

New `A06:2025` regression tests added and passing:

* `s25_createInvoiceStatusPaid_dipaksaDraft` — `POST /api/invoices` with `"status": "PAID"` creates invoice in `"status": "DRAFT"`.

* `s26_updateInvoicePaid_ditolak_409` — `PUT /api/invoices/{id}` on a `PAID` invoice returns `409 Conflict`.

* `s27_payInvoiceCancelled_ditolak_409` — `PATCH /api/invoices/{id}/pay` on a `CANCELLED` invoice returns `409 Conflict`.

* `s28_doublePayInvoice_kedua409` — sequential second `PATCH /api/invoices/{id}/pay` returns `409 Conflict`.

* `s29_auditLogInvoiceMutations_tercatat` — verified `event=INVOICE_CREATED`, `event=INVOICE_UPDATED`, and `event=INVOICE_PAID` in captured logs.

(Earlier intermediate run caught two missing pieces before the final green build: `s26` returned `200` before adding the terminal-state guard in `Invoice.updateDetails()`, and `s27`/`s28` returned `500` before mapping `IllegalStateException` and `ObjectOptimisticLockingFailureException` to `409 Conflict` in `GlobalExceptionHandler`.)

### Live concurrent double-pay verification (`http://localhost:8080`)

Executed with a bearer token read interactively via `read -rs` (no secrets recorded):

```
CREATED status=DRAFT id=13
MOVE SENT HTTP 200
REQ2 HTTP 200
REQ1 HTTP 409

```

Observation: submitting `"status": "PAID"` on `POST /api/invoices` initialized `id: 13` as `"DRAFT"`; moving to `"SENT"` succeeded (`200`); two parallel `PATCH /api/invoices/13/pay` calls resulted in exactly one **`200`** and one **`409`**.