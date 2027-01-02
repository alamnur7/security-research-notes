# API6:2023 Unrestricted Access to Sensitive Business Flows

**Maturity level:** `L2` (static flow inventory and gap triage via `alams3c code inventory`; no code changes required for this pass).
**Evidence log:** [evidence.md](evidence.md)

## Core idea (in my own words)

API6:2023 occurs when legitimate, authenticated, schema-valid API calls can be automated or repeated in ways that violate business intent—such as credential brute-forcing, duplicate state transitions, or bypassing multi-step workflow rules. Unlike `API4:2023` (which protects CPU, memory, and database capacity), `API6:2023` protects business invariants through server-side eligibility checks, state transitions, database uniqueness constraints, locking, idempotency, and entity-based velocity limits.

## Code example

Running `alams3c code inventory` with a `7`-query `API6` search config (`136` matches, `Truncated: false`, `2027-01-02T08:58:02Z`) mapped `12` mutating endpoints across `AuthController`, `InvoiceController`, and `UserController`.

Existing protections already in place:

* **Database invariants:** `uq_invoices_tenant_number` on `(tenant_id, invoice_number)` (`Invoice.java:17-18`) and `uk_users_email_lower` on `users (LOWER(email))` (`V1__create_users_table.sql:12-13`).
* **Optimistic locking & conflict handling:** `@Version` on `Invoice` (`Invoice.java:54-56`), mapped alongside `InvalidInvoiceStateException` to HTTP `409 Conflict` (`GlobalExceptionHandler.java:73-79`).
* **Server-side state transition & re-authentication:** `PATCH /{id}/pay` calls `invoice.markPaid()` inside `@Transactional` with audit logging (`InvoiceService.java:126-131`), while `changeMyPassword` and `changeMyEmail` verify `currentPassword` (`UserService.java:105,117`).
* **Login brute-force controls:** `failedAttempts`/`lockedUntil` tracking (`AuthController.java:54-69`) and `RateLimitFilter` returning `429` with `Retry-After: 60` (`RateLimitFilter.java:86-87`).

Concrete `L2` gaps identified:

```java
// AuthController.java:64-67 — read-modify-write counter without atomic SQL increment
userRepository.findByEmailIgnoreCase(request.email()).ifPresent(user -> {
    user.incrementFailedAttempts(MAX_FAILED_ATTEMPTS, LOCK_MINUTES, OffsetDateTime.now());
    userRepository.save(user);
});
```

1. **IP-only rate limit limited to login:** No per-account or per-tenant business velocity quotas on non-login mutating flows (`createInvoice`, `payInvoice`, `changeMyPassword`, `changeMyEmail`).
2. **Read-modify-write login failure counter (`AuthController.java:64-67`):** Concurrent invalid-login requests could race `failedAttempts` updates because it uses read-then-save instead of an atomic conditional SQL update.
3. **No `Idempotency-Key` support:** `POST /api/invoices` and `PATCH /api/invoices/{id}/pay` rely on DB uniqueness (`uq_invoices_tenant_number`) or state checks + `@Version` rather than client-supplied idempotency keys.
4. **Java check-then-act reads:** `UserService.java:53,121` (`existsByEmailIgnoreCase`, `existsByEmailIgnoreCaseAndIdNot`) serve as fast-fail checks backed by `uk_users_email_lower` at the database layer.

## Fix

Recommended hardening roadmap (deferred from this `L2` pass):

1. Replace `AuthController.java:64-67` read-modify-write with an atomic SQL `UPDATE` incrementing `failed_attempts` and setting `locked_until` when the threshold is reached.
2. Add per-account/per-tenant velocity limits for sensitive non-login mutations (e.g., `changeMyPassword`, `changeMyEmail`, `createInvoice`).
3. Add optional durable `Idempotency-Key` handling scoped to `(userId, operation, key)` for side-effecting invoice mutations.
4. Document anti-bot/CAPTCHA controls as **not implemented** (out of scope for this internal lab API).

## Scope boundaries

* No live concurrency / Single-Packet Attack testing or load testing was executed in this pass.
* `RateLimitFilter.shouldNotFilter` was previously verified in the `API4:2023` audit as scoping limiting to `POST /api/auth/login`.
* No application code was modified in this `L2` documentation pass.

## References

* [OWASP API Security Top 10:2023 — API6:2023 Unrestricted Access to Sensitive Business Flows](https://api-security.owasp.org/editions/2023/en/0x11-t10/)
* Companion lab: `springboot-appsec-blueprint` (`AuthController`, `InvoiceController`, `UserController`, `InvoiceService`, `UserService`, `RateLimitFilter`, `GlobalExceptionHandler`)
* Companion scanner: `alams3c` (`code inventory --search-config` -> `search-results.md`, `2027-01-02T08:58:02Z`)
