# API3:2023 Broken Object Property Level Authorization (BOPLA)
> Level: L3 | Status: verified (read-side Excessive Data Exposure & write-side Mass Assignment) | Tested version: Java 25.0.5, Spring Boot 4.x (`springboot-appsec-blueprint` `main` vs `vuln/api3-bopla-lab`), Hibernate ORM 7.4.15.Final, Tomcat 11.0.27, PostgreSQL 18.7, `alams3c` 1.0.0

## 1. One-sentence core idea

BOPLA occurs when an API fails to enforce property-level allowlists on input (**Mass Assignment**, write-side) or output (**Excessive Data Exposure**, read-side), allowing callers to overwrite privileged fields or read internal properties they should not access.

## 2. Root cause

- **Write-side (Mass Assignment, `CWE-915`):** Frameworks such as Jackson bind JSON request keys directly onto DTOs or JPA entities. On the vulnerable branch `vuln/api3-bopla-lab`, `UserUpdateRequest` exposes an optional `Role role` field, and `UserService.updateUser` applies `user.assignRole(request.role())` when present. Because `updateUser` runs inside `@Transactional`, **Hibernate Dirty Checking** automatically executes an `SQL UPDATE` and persists the role escalation **even without calling `userRepository.save(user)`**.
- **Read-side (Excessive Data Exposure):** Returning raw `@Entity` objects directly from controllers can leak internal fields (`passwordHash`, `tokenVersion`, internal metadata). On `main`, all controllers return explicit DTO `record` types (`UserResponse`, `InvoiceResponse`, `InvoiceSummaryResponse`) and error handlers return `ApiError`.

## 3. How the attack works (prerequisites, impact)

### Write-side Mass Assignment (`PATCH /api/users/{userId}`)
- **Prerequisites:** Valid JWT for a user permitted to update profile fields (`userlab@updateemail.test`, `id=2`, `tenant_id=3`, `role=USER`, `enabled=true`), plus an endpoint whose request DTO or entity binds a privileged field (`role`).
- **Impact:** Sending `"role": "ADMIN"` in `PATCH /api/users/2` silently escalates the account from `USER` to `ADMIN` in PostgreSQL (`pg-dev`: `role = ADMIN`, `token_version = 7`).
- **Session side effect discovered during testing:** `User.assignRole()` invokes `revokeTokens()`, incrementing `token_version`. Immediately after the write succeeds, the caller's existing JWT becomes invalid (`401 Unauthorized` from `TenantFilter`), creating a **scanner blind spot** when a read-back check reuses the same token.

## 4. Vulnerable code

Planted on isolated branch `vuln/api3-bopla-lab` in `springboot-appsec-blueprint` (`main` remains clean):

### `UserUpdateRequest.java`
```java
public record UserUpdateRequest(
        @Size(max = 120, message = "Full name must not exceed 120 characters")
        String fullName,
        @Min(value = 17, message = "Age must be at least 17")
        @Max(value = 120, message = "Age must not exceed 120")
        Integer age,
        @Size(max = 30, message = "Phone must not exceed 30 characters")
        String phone,
        @Size(max = 80, message = "Department must not exceed 80 characters")
        String department,
        @Size(max = 80, message = "Job title must not exceed 80 characters")
        String jobTitle,

        // VULN LAB (API3 / Mass Assignment): sensitive field exposed in update DTO
        Role role
) {
}
```

### `UserService.java` (`updateUser`, lines 78–92)
```java
@Transactional
public UserResponse updateUser(Long id, UserUpdateRequest request) {
    User user = findUserOrThrow(id);

    user.setProfile(
            request.fullName() != null ? trimOrNull(request.fullName()) : null,
            request.age(),
            request.phone() != null ? trimOrNull(request.phone()) : null,
            request.department() != null ? trimOrNull(request.department()) : null,
            request.jobTitle() != null ? trimOrNull(request.jobTitle()) : null
    );

    // VULN LAB (API3 / Mass Assignment): Hibernate dirty checking persists this even without save()!
    if (request.role() != null) {
        user.assignRole(request.role());
    }

    return userMapper.toResponse(user);
}
```
### Read-side — `UserController.java` (lab simulation returning raw `@Entity`)
```java
@GetMapping("/{id}")
@PreAuthorize("@authz.canAccessUser(#id, authentication)")
public Optional<User> getUserById(@PathVariable @Positive Long id) {
    return userRepository.findById(id);
}
```
*Note: calling `userRepository.findById(id)` directly also skips query-level `tenant_id` filtering (`where u1_0.id=?`).*

## 5. Fix and trade-offs

- **Explicit Java `record` DTO allowlists (`main`):** `UserUpdateRequest` permits only `fullName`, `age`, `phone`, `department`, and `jobTitle`. Role changes live on a separate endpoint (`PATCH /api/users/{id}/role`, `UserRoleUpdateRequest`), and email/password changes live on dedicated self-service endpoints.
- **Strict Jackson deserialization (`application.properties:20`):** `spring.jackson.deserialization.fail-on-unknown-properties=true` rejects unexpected JSON properties with `400 Bad Request` instead of silently ignoring them.
- **No `@Setter`/`@Data` on JPA entities:** `Invoice`, `Tenant`, and `User` use class-level `@Getter` only, limiting reflective autobinding.
- **Explicit output DTOs (`UserResponse`, `InvoiceResponse`, `ApiError`):** None of the controller methods or exception handlers serialize raw `@Entity` types.
- **Trade-off:** `fail-on-unknown-properties=true` increases safety against typoed or injected keys, but requires coordinated API versioning because older clients sending deprecated fields will receive `400 Bad Request`.

## 6. Proof tests (negative, regression)

### Prerequisites & fixtures
- `pg-dev` (`127.0.0.1:5433/appsec`) containing `userlab@updateemail.test` (`id=2`, `tenant_id=3`, `role=USER`, `enabled=t`).
- Local-only unstaged files in `alams3c/test-lab/`: `scope-local.txt` (`127.0.0.1`), `mass-assignment-openapi.yaml` (`GET` + `PATCH /api/users/{userId}`), and `mass-assignment-local.yml` (`version: 1`, `safety.environment: local`, `safety.allow_write_tests: true`, `safety.require_manual_reset: true`, testing `role`, `tenantId`, and `enabled`).

### Step 1 — Static audit (`alams3c code inventory` + `grep`)
```bash
INV_DIR=$(ls -dt workspace/a01-inventory-update/code-inventory/*/ | head -n 1)
grep "Entity" "$INV_DIR/inventory.md"

grep -rnE "BeanUtils\.copyProperties|ModelMapper|updateValue|fail-on-unknown-properties" \
  ~/portfolio/springboot-appsec-blueprint/src/ || true
```

### Step 2 — Dry-run & active check on `main` (`AFTER`)
```bash
export ALAMS3C_USER_A_TOKEN=$(curl -sS -X POST http://127.0.0.1:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"userlab@updateemail.test","password":"<LAB_PASSWORD>"}' \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("token") or d.get("accessToken") or "")')

java -jar target/alams3c.jar web mass-assignment \
  --base-url http://127.0.0.1:8080 \
  --spec test-lab/mass-assignment-openapi.yaml \
  --test-config test-lab/mass-assignment-local.yml \
  --scope test-lab/scope-local.txt \
  --workspace workspace/api3-dryrun \
  --dry-run

java -jar target/alams3c.jar web mass-assignment \
  --base-url http://127.0.0.1:8080 \
  --spec test-lab/mass-assignment-openapi.yaml \
  --test-config test-lab/mass-assignment-local.yml \
  --scope test-lab/scope-local.txt \
  --workspace workspace/api3-after \
  --allow-write-tests
```

### Step 3 — Verify `pg-dev` integrity (`AFTER`) or mutation (`BEFORE` on `vuln/api3-bopla-lab`)
```bash
docker exec -it pg-dev psql -U postgres -d appsec -P pager=off -c \
  "SELECT id, tenant_id, email, role, enabled, token_version FROM users WHERE id = 2;"
```

### Step 4 — Manual fixture reset after `BEFORE` run
```bash
docker exec -i pg-dev psql -U postgres -d appsec \
  -c "UPDATE users SET role = 'USER', token_version = token_version + 1 WHERE id = 2;" \
  -c "SELECT id, tenant_id, email, role, enabled, token_version FROM users WHERE id = 2;"
```

## 7. Detection and logging

- **Static triage (`code inventory` + `grep`):** Confirmed all `InvoiceController` (`7/7`), `UserController` (`8/8`), and `GlobalExceptionHandler` methods return DTOs or `ApiError`, zero reflective copy helpers (`BeanUtils.copyProperties`, `ModelMapper`, `updateValue`) exist, and `fail-on-unknown-properties=true` is enabled.
- **Dynamic verification (`alams3c web mass-assignment`):**
  - Initial run on `vuln/api3-bopla-lab` hit a real **false negative** (`SUCCESS`, `3 item, 0 temuan`, `246 ms`) because `User.assignRole()` revoked the caller's token (`token_version = 7`), causing read-back `GET /api/users/2` to fail with `401`.
  - After patching `MassAssignmentChecker.java`, re-running on `vuln/api3-bopla-lab` reported **`PARTIAL`** (`3 item, 1 temuan`, `352 ms`, rule **`MA-001`**, `LOW` confidence, `CWE-915`) with redacted evidence noting `baseline-status=200; write-status=200; verification-status=401; field=role; write-response-matched-test-value=true; changed-and-persisted=unconfirmed`.
- **Observed tooling polish note:** `MA-001` currently tags `"category" : "A04:2021 - Insecure Design"`; mapping/cross-referencing to `API3:2023` remains a minor future polish item.
- **Dynamic read-side detection (`alams3c web data-exposure`):** Checks configured `GET` endpoints for sensitive JSON property names without recording response values. Flagged **`API3-001`** (`MEDIUM`, `LOW` confidence, `API3:2023`, `CWE-200`) on `GET /api/users/2` in `147 ms` (`Sensitive key paths: key passwordHash at /passwordHash`).
- **Keyword gap noted:** `User` also exposes `tokenVersion`, `failedAttempts`, and `lockedUntil` in the SQL query, which were not flagged by `API3-001` in this run.

## 8. Residual risk and edge cases

- **Defense-in-depth `@JsonIgnore` missing on `@Entity` fields:** `User.java` declares `passwordHash` (`L29`) and `tokenVersion` (`L60`) without `@JsonIgnore`. Current REST endpoints are safe because controllers return `UserResponse`, but adding `@JsonIgnore` would prevent accidental exposure if an entity were ever serialized directly.
- **GraphQL field security (`N/A`):** `springboot-appsec-blueprint` is REST-only (no GraphQL endpoints).
- **Separate read-back account:** `web.mass-assignment` currently reuses the write account's token for read-back; when a write revokes that session, persistence stays `unconfirmed` (`PARTIAL`) until verified with a separate observer account or directly in the database.

## 9. Lab evidence

| Check | `BEFORE` (`vuln/api3-bopla-lab`) | `AFTER` (`main`) |
| --- | --- | --- |
| `pg-dev` row `users.id=2` | `role = ADMIN`, `token_version = 7` (persisted via Hibernate Dirty Checking without `save()`) | `role = USER`, `tenant_id = 3`, `enabled = t` |
| `alams3c web mass-assignment` (pre-patch) | `SUCCESS` (`3 item, 0 temuan`, `246 ms`) — **false negative** due to token revocation on `role` change | `SUCCESS` (`3 item, 0 temuan`, `307 ms`) |
| `alams3c web mass-assignment` (post-patch) | `PARTIAL` (`3 item, 1 temuan`, `352 ms`, `MA-001`, `CWE-915`, `verification-status=401`) | *(verified clean pre-patch on `main`)* |
| Static DTO / Entity check (`inventory.md`) | — | `InvoiceController` `7/7`, `UserController` `8/8`, `GlobalExceptionHandler` return DTOs/`ApiError`; entities use `@Getter` only |
| Reflective copy / Jackson config (`grep`) | — | `0` hits for `BeanUtils.copyProperties`, `ModelMapper`, `updateValue`; `fail-on-unknown-properties=true` (`application.properties:20`) |
| `alams3c web data-exposure` (`GET /api/users/2`) | `MEDIUM: 1` (`API3-001`, `CWE-200`, `API3:2023`, `147 ms`) — `key passwordHash at /passwordHash` (value excluded) | Controlled by `UserResponse` DTO on `main` (not re-run dynamically against `main` in this log) |

## 10. What I misunderstood at first

- **Confusing read-side and write-side BOPLA:** My first guess was to replace `return userMapper.toResponse(user);` in `UserService`, which would simulate read-side Excessive Data Exposure rather than the write-side Mass Assignment tested by `web.mass-assignment`.
- **Trusting substring matching in quick Python audits:** Matching `"Invoice"` / `"User"` as plain substrings flagged DTOs (`InvoiceResponse`, `UserUpdateRequest`) as raw `@Entity` types; inspecting exact types (or `grep "Entity"` in `inventory.md`) confirmed zero raw entities are exposed.
- **Assuming `0 Findings` on a patched lab means no mutation occurred:** Querying `pg-dev` directly revealed `role = ADMIN` and `token_version = 7`, exposing how an existing security control (`token_version` revocation) caused a false negative in read-back verification.

## 11. References and license

- OWASP API Security Top 10:2023 — API3:2023 Broken Object Property Level Authorization: `https://api-security.owasp.org/editions/2023/en/0x11-t10/`
- Related repositories: `springboot-appsec-blueprint` (`main` and `vuln/api3-bopla-lab`) and `alams3c` `1.0.0` (`io.github.alamnur7.alams3c`)
- **License:** Documentation and research notes under Creative Commons Attribution 4.0 International (CC BY 4.0); code snippets under MIT License. See [../../LICENSE](https://www.google.com/search?q=..%2F..%2FLICENSE).
