# API3:2023 Broken Object Property Level Authorization — Lab Evidence Log

> Date: `2026-12-26` | Scope: local isolated environment (`127.0.0.1:8080`, `pg-dev` `127.0.0.1:5433/appsec`) | Secrets policy: no real tokens, passwords, or `.env` values recorded.

## 1. Static Code Review Evidence (`main`)

### 1.1 DTO vs `@Entity` Check (`alams3c code inventory` — `inventory.md`)

Command:

```bash
cat "$INV_DIR/inventory.md" | grep "Entity"
```

Key verified lines:
- `InvoiceController`: `createInvoice`, `getInvoices`, `getInvoiceById`, `getSummary`, `updateInvoice`, `payInvoice`, `deleteInvoice` return `ResponseEntity<InvoiceResponse>`, `ResponseEntity<Page<InvoiceResponse>>`, `ResponseEntity<InvoiceSummaryResponse>`, or `ResponseEntity<Void>` and accept `InvoiceRequest`.
- `UserController`: `createUser`, `getUsers`, `getUserById`, `updateUser`, `changeMyPassword`, `changeMyEmail`, `updateUserRole`, `deleteUser` return `ResponseEntity<UserResponse>`, `ResponseEntity<Page<UserResponse>>`, or `ResponseEntity<Void>` and accept DTOs (`UserRequest`, `UserUpdateRequest`, `ChangePasswordRequest`, `ChangeEmailRequest`, `UserRoleUpdateRequest`).
- `GlobalExceptionHandler`: all handlers return `ResponseEntity<ApiError>`.
- Entities annotated with `@Entity` (all class-level `@Getter` only):
  - `com.user.api.enterprise_appsec_lab.entity.Invoice` (`12:1`) — `Annotations: Entity, Getter, Table`
  - `com.user.api.enterprise_appsec_lab.entity.Tenant` (`8:1`) — `Annotations: Entity, Getter, Table`
  - `com.user.api.enterprise_appsec_lab.entity.User` (`10:1`) — `Annotations: Getter, Entity, Table`

### 1.2 Sensitive Fields in `@Entity` (`inventory.json`)

```text
Invoice.java:L27 Long tenantId anns=['Column']
User.java:L22 Long tenantId anns=['Column']
User.java:L26 Role role anns=['Enumerated', 'Column']
User.java:L29 String passwordHash anns=['Column']
User.java:L60 int tokenVersion anns=['Column']
```

Defense-in-depth note: `User.passwordHash` and `User.tokenVersion` do not have `@JsonIgnore`.

### 1.3 Reflective Property Copy & Jackson Config (`grep`)

```text
/home/squi7/portfolio/springboot-appsec-blueprint/src/main/resources/application.properties:20:spring.jackson.deserialization.fail-on-unknown-properties=true
```

No matches for `BeanUtils.copyProperties`, `ModelMapper`, or `updateValue` under `src/`.

## 2. Dynamic Evidence — `AFTER` (`main`)

### 2.1 `--dry-run` validation

```text
[DRY-RUN] web.mass-assignment
  base-url=http://127.0.0.1:8080, configured-targets=1, write-tests=disabled
  Modul: web.mass-assignment
No request was sent and no folder was created.
```

*(Note: initial `--dry-run` without `ALAMS3C_USER_A_TOKEN` set exited safely with `Mass-assignment setup failed safely (IllegalArgumentException).`)*

### 2.2 Active run on `main` (`workspace/api3-after/findings-web.mass-assignment.json`)

```text
INFO: Modul web.mass-assignment: SUCCESS (3 item, 0 temuan, 307 ms)
[SUCCESS] web.mass-assignment: Configured fixtures tested; manually reset changed resources (3 item, 0 Findings)
```

`summary.total: 0`, `moduleStatus.SUCCESS: 1`, `itemCount: 3`, `findingCount: 0`.

### 2.3 Database integrity verification (`pg-dev`)

```text
 id | tenant_id |          email           | role | enabled 
----+-----------+--------------------------+------+---------
  2 |         3 | userlab@updateemail.test | USER | t
(1 row)
```

## 3. Dynamic Evidence — `BEFORE` (`vuln/api3-bopla-lab`)

### 3.1 Pre-patch `alams3c` run (False Negative discovered)

```text
INFO: Modul web.mass-assignment: SUCCESS (3 item, 0 temuan, 246 ms)
[SUCCESS] web.mass-assignment: Configured fixtures tested; manually reset changed resources (3 item, 0 Findings)
```

Immediate `pg-dev` verification proved the mutation **did** succeed and persisted via Hibernate Dirty Checking:

```text
 id | tenant_id |          email           | role  | enabled | token_version 
----+-----------+--------------------------+-------+---------+---------------
  2 |         3 | userlab@updateemail.test | ADMIN | t       |             7
(1 row)
```

Root cause of false negative: `User.assignRole()` invoked `revokeTokens()`, incrementing `token_version` to `7` and immediately invalidating `ALAMS3C_USER_A_TOKEN`, so the read-back `GET /api/users/2` returned `401`.

### 3.2 Post-patch `alams3c` re-run (`workspace/api3-before/findings-web.mass-assignment.json`)

Fresh token fetched (`TOKEN_A len=260`):

```text
INFO: Modul web.mass-assignment: PARTIAL (3 item, 1 temuan, 352 ms)
[PARTIAL] web.mass-assignment: A successful write could not be verified; it may have revoked the session/token. The fixture may have changed, so reset it manually before reuse (3 item, 1 Findings)
CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 1 | INFO: 0
```

Verbatim finding excerpt:

```json
{
  "id": "b20f704cb9f45846d943c1ed",
  "ruleId": "MA-001",
  "title": "Potential mass-assignment change indicated by write response",
  "severity": "LOW",
  "confidence": "LOW",
  "category": "A04:2021 - Insecure Design",
  "cwe": "CWE-915",
  "location": "PATCH /api/users/{userId}",
  "description": "The successful write response contained the configured test value, but the read-back returned 401, so persistence could not be confirmed. The write may have revoked the test session/token; manually verify and reset the fixture.",
  "remediation": "Allowlist writable fields in request binding and enforce authorization and business rules server-side. Verify the configured fixture independently and reset it.",
  "references": [],
  "source": "web.mass-assignment",
  "foundAt": "2026-12-26T04:44:27.702388453Z",
  "evidence": {
    "request": "PATCH /api/users/{userId} (configured field only; request sha256:3c63b2e7f26c)",
    "response": "baseline-status=200; write-status=200; verification-status=401; verification-length=222; verification-sha256=512d4498f8263d76; field=role; write-response-matched-test-value=true; changed-and-persisted=unconfirmed",
    "snippet": null,
    "file": null,
    "line": 0
  }
}
```

## 4. Observed Tooling Notes (`alams3c 1.0.0`)

- **Fixed in same-day patch:** `web.mass-assignment` no longer reports `SUCCESS (0 temuan)` when a `2xx` write is followed by a failed `401` read-back; it now reports `PARTIAL` with finding `MA-001` (`CWE-915`, `LOW` confidence) and explicitly warns about possible token/session revocation.
- **Minor polish item:** `MA-001` currently sets `"category": "A04:2021 - Insecure Design"` instead of `API3:2023` (or dual mapping). **Status:Fixed**

## 5. Dynamic Read-Side Evidence (`alams3c web data-exposure`)

### 5.1 Fixture (`test-lab/data-exposure-local.yml`, unstaged)

```yaml
version: 1
targets:
  - path: /api/users/2
    headers:
      Authorization: "Bearer ${ALAMS3C_USER_A_TOKEN}"

```

### 5.2 Scan output (`workspace/data-exposure/findings-web.data-exposure.json`)

```text
INFO: Modul web.data-exposure: SUCCESS (1 item, 1 temuan, 147 ms)
[SUCCESS] web.data-exposure: 1 configured GET targets checked; response values were not recorded (1 item, 1 Findings)
CRITICAL: 0 | HIGH: 0 | MEDIUM: 1 | LOW: 0 | INFO: 0

```

Verbatim finding excerpt:

```json
{
  "id": "89fb520f7e9e801162af64a1",
  "ruleId": "API3-001",
  "title": "Potentially sensitive API response properties",
  "severity": "MEDIUM",
  "confidence": "LOW",
  "category": "API3:2023",
  "cwe": "CWE-200",
  "location": "/api/users/2",
  "description": "The configured GET response contains property names commonly associated with sensitive data. The response values are intentionally excluded; verify that these properties are authorized and necessary for this consumer.",
  "remediation": "Return only properties required by the caller and enforce property-level authorization and response DTO allowlists.",
  "references": [],
  "source": "web.data-exposure",
  "foundAt": "2026-12-26T06:26:17.032459805Z",
  "evidence": {
    "request": "GET /api/users/2",
    "response": "Sensitive key paths: key passwordHash at /passwordHash",
    "snippet": null,
    "file": null,
    "line": 0
  }
}

```

### 5.3 Server trace & SQL excerpt (`GET /api/users/2`)

```text
Authorized method invocation ReflectiveMethodInvocation: public java.util.Optional com.user.api.enterprise_appsec_lab.controller.UserController.getUserById(java.lang.Long)
org.hibernate.SQL - select u1_0.id,u1_0.age,u1_0.department,u1_0.email,u1_0.enabled,u1_0.failed_attempts,u1_0.full_name,u1_0.gender,u1_0.job_title,u1_0.locked_until,u1_0.password_hash,u1_0.phone,u1_0.role,u1_0.tenant_id,u1_0.token_version from users u1_0 where u1_0.id=?
Completed 200 OK

```

Notes:

* `@PreAuthorize("@authz.canAccessUser(#id, authentication)")` passed, yet returning `Optional<User>` leaked `/passwordHash` in the JSON response.
* Calling `userRepository.findById(id)` directly bypassed query-level `tenant_id` filtering (`where u1_0.id=?`).
* `API3-001` flagged `/passwordHash` only; `tokenVersion`, `failedAttempts`, and `lockedUntil` were not flagged in this run.
* `HstsHeaderWriter` skipped HSTS injection as expected on plain local HTTP (`127.0.0.1:8080`).