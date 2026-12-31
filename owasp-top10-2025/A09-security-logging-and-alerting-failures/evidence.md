# A09:2025 — Lab Evidence

Verified outputs from `springboot-appsec-blueprint` (`main`) collected during the `A09:2025` audit and remediation (`2026-12-30` / `2026-12-31`). Zero real credentials, tokens, or `.env` values are included.

## 1. Static Baseline Audit (`BEFORE`)

- **`CWE-532` check** (`grep -rniE "(AUDIT\.|log\.).*(password|token|secret|authorization|cookie|phone)" src/main/java/`): `(tidak ada hit)` — `0` hits.
- **Flyway audit table check** (`grep -rni "audit" src/main/resources/db/migration/`):
  - Only hit: `V3__add_auth_security_and_invoices.sql:47`: `ADD CONSTRAINT chk_users_role_valid CHECK (role IN ('ADMIN', 'MANAGER', 'USER', 'AUDITOR'));` (no `audit_logs` table).
- **Duplicate unsanitized `log.error` (`CWE-117`)** in `GlobalExceptionHandler.java`:
```java
119: log.error("Unhandled exception path={}", req.getRequestURI(), ex);
120: log.error("Unhandled exception path={}", LogSanitizer.clean(req.getRequestURI()), ex);
```
- **`MDC` correlation verified**:
  - `RequestIdFilter.java:27`: `MDC.put("traceId", id);` / `:32`: `MDC.clear();`
  - `TenantFilter.java:62–63`: `MDC.put("tenantId", ...)` / `MDC.put("userId", ...)` / `:68–69`: `MDC.remove(...)`
- **`LogSanitizer.java:9` (`BEFORE`)**:
```java
return s == null ? null : s.replaceAll("[\\r\\n\\t]", "_");
```

## 2. `SecurityMatrixTests` Audit Trail — Intermediate Run (Before `SecurityAuditListener` Filter)

Result: **`Tests run: 29, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 17.23 s`**.

Selected lines showing new `AUDIT` events AND the duplicate bearer-token `LOGIN_FAILED` noise (`trace=3fc562dd-cf2a-4fde-9637-9a51c77a97f0`):

```text
2026-12-30 20:19:47,132 INFO  [trace=6364e8a3-7c8b-49c0-850c-91876731f34c] [tenant=1475] [user=2947] AUDIT - event=INVOICE_PAID actorId=2947 tenantId=1475 invoiceId=1444 total=100.00
2026-12-30 20:19:47,805 WARN  [trace=2e5a32cb-9727-46d7-b73b-97c38ede10e6] [tenant=1477] [user=2949] AUDIT - event=PASSWORD_CHANGE_FAILED actorId=2949 reason=INVALID_OLD_PASSWORD
2026-12-30 20:19:48,513 WARN  [trace=31f9b662-dcda-4c1e-bf17-547731bb86cc] [tenant=] [user=] AUDIT - event=AUTH_FAILED path=/api/invoices reason=InsufficientAuthenticationException
2026-12-30 20:19:50,539 WARN  [trace=3fc562dd-cf2a-4fde-9637-9a51c77a97f0] [tenant=] [user=] AUDIT - event=LOGIN_FAILED user=*** reason=ProviderNotFoundException
2026-12-30 20:19:50,539 WARN  [trace=3fc562dd-cf2a-4fde-9637-9a51c77a97f0] [tenant=] [user=] AUDIT - event=LOGIN_FAILED user=*** reason=InvalidBearerTokenException
2026-12-30 20:19:50,540 WARN  [trace=3fc562dd-cf2a-4fde-9637-9a51c77a97f0] [tenant=] [user=] AUDIT - event=AUTH_FAILED path=/api/invoices reason=InvalidBearerTokenException
2026-12-30 20:19:51,800 INFO  [trace=cf4de8d7-87ee-4515-a6dc-afaa00febf3e] [tenant=1493] [user=2981] AUDIT - event=PASSWORD_CHANGED actorId=2981
2026-12-30 20:19:57,675 INFO  [trace=ae051546-d249-44da-b5b1-3b30ef31f7bd] [tenant=1513] [user=3024] AUDIT - event=USER_CREATED actorId=3024 targetUserId=3026 role=USER
2026-12-30 20:20:00,610 INFO  [trace=1dc87228-3d8f-49d3-9034-93fa2c4bbb0b] [tenant=] [user=] AUDIT - event=LOGIN_SUCCESS user=a***@a.test
```

## 3. `SecurityMatrixTests` Audit Trail — After `SecurityAuditListener` Filter (`AFTER`)

After restricting `LOGIN_FAILED` in `SecurityAuditListener` to `UsernamePasswordAuthenticationToken`:

```text
2026-12-30 20:27:19,922 WARN  [trace=dcb60c1a-c97b-4727-8794-87c6fcfe024f] [tenant=] [user=] AUDIT - event=AUTH_FAILED path=/api/invoices reason=InvalidBearerTokenException
```

Key verification points in the same run (`2026-12-30 20:27:16`–`20:27:30`):

- Invalid bearer token emits **1 `AUTH_FAILED`** line only (zero `LOGIN_FAILED` noise).
- Password login failures remain intact: `5x` `event=LOGIN_FAILED user=u***@a.test reason=BadCredentialsException` followed immediately by `event=RATE_LIMITED ip=10.0.0.99 path=/api/auth/login`.
- `PASSWORD_CHANGE_FAILED`, `PASSWORD_CHANGED`, `USER_CREATED`, `USER_DELETED`, `ROLE_CHANGED`, `ACCESS_DENIED`, `INVOICE_CREATED/UPDATED/PAID`, and `LOGIN_SUCCESS` all emit cleanly with `trace`, `tenant`, and `user` MDC fields.
