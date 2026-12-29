# A06:2025 Insecure Design
> Level: L3 | Status: verified (`BEFORE` static audit + live dynamic misuse-case probes, `AFTER` state-machine/`@Version`/`AUDIT.info` patch, `SecurityMatrixTests` `29/29`, and live concurrent `200`/`409` on `main`) | Tested version: Java 25.0.5, Spring Boot 4.x (`springboot-appsec-blueprint` `main`), Hibernate ORM `7.4.15.Final`

## 1. One-sentence core idea

Insecure design happens when an application's business rules, state transitions, or trust boundaries are flawed at the architectural level — meaning the code compiles cleanly, passes happy-path tests, and still allows workflow bypass or integrity violations.

## 2. Root cause

- **Client-controlled workflow state (`CWE-501` Trust Boundary Violation):** `InvoiceRequest` allowed the client to submit any value matching `DRAFT|SENT|PAID|OVERDUE|CANCELLED`. Both `InvoiceService.createInvoice()` (`L53`) and `updateInvoice()` (`L111`) copied `request.status()` directly into the entity with no server-side state-machine enforcement.
- **Missing state-transition invariants on `Invoice`:** `updateDetails()` (`L116–134`) allowed mutating `amount`, `taxRate`, and `status` even when the invoice was already `PAID` or `CANCELLED`. `markPaid()` (`L136–138`) unconditionally set `this.status = "PAID"` without checking preconditions (e.g., rejecting `CANCELLED -> PAID` or double-payment `PAID -> PAID`).
- **No concurrency control or idempotency:** `Invoice` had no `@Version` (optimistic locking), no pessimistic lock or atomic conditional SQL update, and no idempotency key (`0` matches for `@Version|LockModeType|PESSIMISTIC|OPTIMISTIC|Idempotency` across `src/`).
- **Incomplete audit coverage:** Only `deleteInvoice()` logged `event=INVOICE_DELETED`, whereas `createInvoice()`, `updateInvoice()`, and `payInvoice()` emitted no audit events.

## 3. How the attack works (prerequisites, impact)

- **Prerequisites:** Any authenticated user permitted to create/update invoices (`ADMIN`, `MANAGER`, or `USER` within their tenant).
- **Misuse cases confirmed live (`BEFORE`, `tenantId: 3`, `createdBy: 1`):**
  1. **Payment workflow bypass (`POST /api/invoices`):** Returned `201` creating `id: 5` directly with `"status": "PAID"`, skipping `DRAFT -> SENT -> PAID`.
  2. **Post-payment financial tampering (`PUT /api/invoices/5`):** Returned `200`, modifying `amount` from `100.00` to `1.00`, `taxRate` from `10.00` to `0.00`, and reverting `status` from `PAID` back to `DRAFT`, skewing `getSummary()` totals.
  3. **Invalid transition (`PATCH /api/invoices/6/pay`):** Returned `200`, marking a `CANCELLED` invoice as `PAID` with no `409 Conflict`.
  4. **Lost update / duplicate payment race:** Two concurrent `PATCH /api/invoices/{raceId}/pay` requests both returned `HTTP 200` with no `@Version` conflict detection.
  5. **Zero-amount invoice:** `POST /api/invoices` with `"amount": 0.00` returned `201` (`id: 7`, `totalAmount: 0.00`) due to `@DecimalMin(value = "0.00", inclusive = true)`.

## 4. Vulnerable code (`BEFORE`)

### `InvoiceRequest.java` (`L20–35`) — permitted client-supplied `status` including `PAID`
```java
@NotNull(message = "Amount is required")
@DecimalMin(value = "0.00", inclusive = true, message = "Amount must not be negative")
BigDecimal amount,
...
@NotBlank(message = "Status is required")
@Size(max = 32, message = "Status must not exceed 32 characters")
@Pattern(
        regexp = "DRAFT|SENT|PAID|OVERDUE|CANCELLED",
        message = "Status must be one of DRAFT, SENT, PAID, OVERDUE, CANCELLED"
)
String status
```

### `InvoiceService.java` (`L40–58`, `L102–121`) — trusted `request.status()` directly
```java
Invoice invoice = new Invoice(
        tenantId, createdBy, request.invoiceNumber().trim(),
        trimOrDefault(request.customerName(), "General Client"),
        trimOrNull(request.description()), request.amount(),
        request.taxRate(), request.dueDate(),
        request.status().trim().toUpperCase()
);

// updateInvoice: no check whether invoice is already PAID/CANCELLED
invoice.updateDetails(..., request.status().trim().toUpperCase());

// payInvoice: calls unconditional markPaid()
invoice.markPaid();
```

### `Invoice.java` (`L116–138`) — no state-transition checks, no `@Version`
```java
public void updateDetails(String customerName, String description,
                          BigDecimal amount, BigDecimal taxRate,
                          LocalDate dueDate, String status) {
    ...
    this.amount = Objects.requireNonNull(amount, "amount must not be null");
    this.taxRate = taxRate != null ? taxRate : BigDecimal.ZERO;
    this.dueDate = dueDate;
    if (status != null && !status.isBlank()) {
        this.status = status;
    }
}

public void markPaid() {
    this.status = "PAID";
}
```

## 5. Fix and trade-offs (`AFTER` applied on `main`)

- **Server-enforced lifecycle & terminal-state guards:**
  - `createInvoice()` forces initial status to `DRAFT` server-side regardless of client input.
  - `Invoice.updateDetails()` throws `IllegalStateException` when current status is `PAID` or `CANCELLED`.
  - `Invoice.markPaid()` allows only `SENT` or `OVERDUE` → `PAID`, rejecting `DRAFT`, `PAID`, or `CANCELLED`.
- **Optimistic locking (`@Version`):** Added version column via Flyway migration and `@Version` on `Invoice`, plus mapped both `IllegalStateException` and `ObjectOptimisticLockingFailureException` to **`409 Conflict`** in `GlobalExceptionHandler`.
- **Audit logging:** Added `AUDIT.info(...)` events for `event=INVOICE_CREATED`, `event=INVOICE_UPDATED`, and `event=INVOICE_PAID` alongside `event=INVOICE_DELETED`.
- **Remaining optional hardening / trade-offs:**
  - Separate `InvoiceCreateRequest` / `InvoiceUpdateRequest` DTOs (removing `status` from create) are cleaner for external API contracts.
  - An `Idempotency-Key` header is still recommended for retry-safe real-world payment endpoints.
  - Separate read vs. write helpers instead of reusing `isPrivilegedReader()` inside `updateInvoice()` / `payInvoice()`.

## 6. Proof tests (negative, regression)

Static audit commands executed against `springboot-appsec-blueprint` (`main`, `BEFORE`):
```bash
grep -rnE "@Version|LockModeType|PESSIMISTIC|OPTIMISTIC|Idempotency|idempotency|Bucket4j|RateLimit|rateLimit|RateLimiter" src/
grep -rnE "failedAttempts|lockedUntil|maxFailed|BCrypt|PasswordEncoder|jwt\.ttl|JWT_TTL|tokenVersion" src/main/
```

`BEFORE` vs `AFTER` verification summary (`2026-12-29`):

| Case | Test | `BEFORE` (`main`) | `AFTER` (patched `main`) |
| --- | --- | --- | --- |
| 1 | `POST /api/invoices` with `"status": "PAID"` | **`201`** (`id: 5`, `status: "PAID"`) | **`201` forced `"DRAFT"`** (`s25` + live `id: 13`) |
| 2 | `PUT /api/invoices/{paidId}` modifying `amount` / `status` | **`200`** (`totalAmount: 1.00`, `DRAFT`) | **`409 Conflict`** (`s26`) |
| 3 | `PATCH /api/invoices/{cancelledId}/pay` | **`200`** (`status: "PAID"`) | **`409 Conflict`** (`s27`) |
| 4 | Sequential double `PATCH /api/invoices/{id}/pay` | No guard | **`200` / `409 Conflict`** (`s28`) |
| 5 | Concurrent double `PATCH /api/invoices/{id}/pay` (live) | **`200` / `200`** | **`REQ2 200` / `REQ1 409`** (`id: 13`) |
| 6 | Audit events on create / update / pay | Missing (`delete` only) | **`INVOICE_CREATED`, `INVOICE_UPDATED`, `INVOICE_PAID`** (`s29`) |
| 7 | `POST /api/invoices` with `"amount": 0.00` | **`201`** (`id: 7`, `totalAmount: 0.00`) | Business-rule decision (left open) |

Full regression suite after patch:
```text
./mvnw test -Dtest=SecurityMatrixTests
Tests run: 29, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 13.44 s
BUILD SUCCESS (Total time: 21.301 s)
```

## 7. Detection and logging

### Design controls verified on `main` (checklist mapping)

| Checklist Area | Current State in `springboot-appsec-blueprint` | Status |
| --- | --- | --- |
| Multi-tenant isolation (#14) | `TenantContext.require()` + `findByIdAndTenantId` + `updatable = false` on `tenant_id`, `created_by` | Good |
| Server-side total calculation (#9) | `Invoice.calculateTotalAmount()` (`HALF_UP`) computed server-side | Good |
| Duplicate invoice number guard | `@UniqueConstraint(name = "uq_invoices_tenant_number", columnNames = {"tenant_id", "invoice_number"})` (live `409`) | Good |
| Rate limiting (#7, `CWE-799`) | `RateLimitFilter` wired before `BearerTokenAuthenticationFilter` (`SecurityConfig.java:68`; tested `401` → `429`) | Good |
| Account lockout (#7) | `User.java:35–38, 131–143` (`failedAttempts`, `lockedUntil`) | Good |
| Credential hashing (#12) | `BCryptPasswordEncoder` (`SecurityConfig.java:88–89`) | Good |
| Session/token lifetime & revocation (#13) | `app.jwt.ttl=${JWT_TTL:15m}` + `tokenVersion` check in `TenantFilter.java:55` | Good |
| Business-logic state validation (#4) | Fixed: forced `DRAFT`, `409` on `PAID`/`CANCELLED` edit and invalid `/pay` (`s25`–`s28`) | **Fixed** |
| Race condition protection (#5) | Fixed: `@Version` + `ObjectOptimisticLockingFailureException` → `409` (live `200`/`409`) | **Fixed** |
| Audit logging on financial mutations | Fixed: `INVOICE_CREATED`, `INVOICE_UPDATED`, `INVOICE_PAID`, `INVOICE_DELETED` (`s29`) | **Fixed** |
| Idempotency (#6) | No `Idempotency-Key` header yet (replay rejected as `409`, not cached replay) | Partial |

## 8. Residual risk and edge cases

- **Zero-amount invoices (`0.00`):** `@DecimalMin(value = "0.00", inclusive = true)` still permits `0.00`; clarify business rules before changing to `> 0.00`.
- **No `Idempotency-Key` header:** Concurrent retries are safely prevented from double-applying (`409`), but clients retrying timed-out requests do not receive the original `200` payload.
- **Read-side vs write-side helper coupling:** `InvoiceService.isPrivilegedReader()` includes `AUDITOR`; currently blocked on write routes by `@PreAuthorize` at `InvoiceController`, but remains a fragile design dependency.
- **Generic `409 CONFLICT` error message:** Duplicate `invoiceNumber` currently returns a message phrased for relational delete/update conflicts.
- **Minor test cleanup noted:** `SecurityMatrixTests.s19_tokenLamaSetelahRoleDiturunkan_401` had a duplicated role-patch call without the trailing `oldToken -> 401` assertion.

## 9. Lab evidence

See [evidence.md](evidence.md) for verified source-line extracts, `grep` outputs, live `BEFORE` HTTP misuse-case results, `SecurityMatrixTests` `29/29` output, and live `AFTER` concurrent double-pay (`200`/`409`) evidence (`2026-12-29`).

## 10. What I misunderstood at first

- **Thinking clean DTOs + `SecurityMatrixTests` `24/24` meant business logic was safe:** Even though `tenantId` and `createdBy` were properly locked server-side, leaving `status` writable with zero state-transition checks allowed full payment-workflow bypass (`201` direct `PAID`, `200` `PAID` tampering, `200` `CANCELLED -> PAID`, and `200`/`200` double-pay).
- **Assuming `IllegalStateException` automatically maps to `409`:** The first post-patch run returned `500` on `s27` and `s28` until `GlobalExceptionHandler` explicitly mapped `IllegalStateException` and `ObjectOptimisticLockingFailureException` to `409 Conflict`.
- **Assuming `A06:2025` is something a scanner can catch:** Neither `alams3c code.deps` nor `semgrep p/default` flags missing `@Version` or missing `PAID -> DRAFT` state-transition rules — only reading the domain model and testing misuse cases surfaces them.

## 11. References and license

- OWASP Top 10:2025 — A06:2025 Insecure Design: `https://top10.owasp.org/2025/`
- OWASP API Security Top 10:2023 — API6:2023 Unrestricted Access to Sensitive Business Flows: `https://api-security.owasp.org/editions/2023/en/0x11-t10/`
- Documentation license: CC BY 4.0; code/labs license: MIT (see root `LICENSE`).