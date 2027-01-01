# A05:2025 Injection
> Level: L4 | Status: verified (`main`: `SortAllowlist` + `InvalidSortParameterException`, `web.injection` `5` → `2` → **`0`**, `code.sast` `4` → `2` → **`0`**; isolated branch `vuln/a05-injection`: `web.injection` **`1 HIGH` `sql-confirmed=true`** + `code.sast` **`1 HIGH` `java-a05-jdbc-taint`**) | Tested version: Java `25.0.5`, Spring Boot 4.x (`springboot-appsec-blueprint` `main` & `vuln/a05-injection`), PostgreSQL `18` (`pg-dev`/`appsec`), `alams3c` `1.0.0`

## 1. One-sentence core idea

Injection happens whenever **untrusted data crosses into an interpreter's control plane** (SQL, JPQL, SpEL, templates, OS commands, DOM) without context-aware parameterization, strict allowlists, and least-privilege execution — and a single unparameterized query can bypass RBAC, multi-tenant isolation, and DTO protections all at once.

## 2. Root cause

Two distinct `A05:2025` layers were tested and verified in `springboot-appsec-blueprint`:

- **Layer A — Hardened `main` baseline (`Pageable` sort allowlist gap + DB superuser):**
  - Static audit confirmed **zero** classic injection sinks (`@Query`, `createQuery`, `createNativeQuery`, `JdbcTemplate`, `Statement`, SpEL/SSTI, OS command/`ScriptEngine`, XXE/LDAP/XPath, and DOM XSS sinks `innerHTML`/`eval`/`document.write`).
  - However, `GET /api/invoices` and `GET /api/users` accepted arbitrary Spring Data `Pageable` `sort=` expressions without an explicit allowlist:
    - Malformed sort expressions threw `InvalidDataAccessApiUsageException` (`QueryUtils.checkSortExpression:807`), bypassing `GlobalExceptionHandler`'s `PropertyReferenceException` handler and returning **`500`** instead of `400`.
    - Private JPA fields (`passwordHash`, `tokenVersion`) returned **`200`** while unknown field names returned `400` — a *schema disclosure* and *blind property-sorting oracle* (values remained hidden by `UserResponse`, but row order changed).
  - `pg-dev` runtime account is still `DB_USER=postgres` (`rolsuper = t`, `rolcreaterole = t`, `rolcreatedb = t`), violating Layer 4 least privilege.
- **Layer B — Deliberately vulnerable branch (`vuln/a05-injection`, `@Profile("dev")`, localhost-only):**
  - Added `LabInjectionController.java:29` concatenating request parameter `invoiceNumber` directly into a `JdbcTemplate.queryForList(sql)` string to validate dual-engine detection in `alams3c` (`CWE-89`).

## 3. How the attack works (prerequisites, impact)

- **Classic SQL injection (`CWE-89`, `vuln/a05-injection`):** Unparameterized string concatenation merges user input directly into SQL syntax. Even with `@PreAuthorize`, `TenantContext`, and `UserResponse` DTO protections active elsewhere in the app, a single raw query broke out of the `invoices` lookup and returned rows from `users` across **multiple tenants** (including legacy BCrypt hashes — redacted in evidence).
- **Blind property-sorting oracle (`main` before fix):** Sorting by unexposed JPA fields (`passwordHash`, `tokenVersion`) did not leak field values in JSON, but distinct `response-sha256` digests at identical response length (`1058` bytes) proved row order changed, confirming private field names and relative ordering.
- **Amplified blast radius with superuser DB role:** Running the app as `postgres` (`rolsuper = t`) elevates any potential SQLi from table-level read/write toward full database/host compromise.

## 4. Vulnerable / baseline code (`BEFORE`)

- **On `main` (`BEFORE` `SortAllowlist`):** `InvoiceService.getInvoices(Pageable pageable)` and `UserService.getUsers(Pageable pageable)` forwarded `pageable` straight to Spring Data repositories, and `GlobalExceptionHandler.onBadRequest` listed only `HttpMessageNotReadableException`, `MethodArgumentTypeMismatchException`, `PropertyReferenceException`, and `InvalidParameterException` (missing domain sort validation).
- **On isolated branch `vuln/a05-injection` ONLY (`LabInjectionController.java`, `@Profile("dev")`, never merged to `main`):**
```java
@GetMapping("/search")
public List<Map<String, Object>> searchByNumber(@RequestParam String invoiceNumber) {
    String sql = "SELECT id, invoice_number, status FROM invoices WHERE invoice_number = '"
            + invoiceNumber + "'";
    return jdbcTemplate.queryForList(sql);
}
```

## 5. Fix and trade-offs (`AFTER` applied on `main`)

- **Strict `SortAllowlist.java` helper (`security/SortAllowlist.java`):**
  - Validates every `Sort.Order` property against an explicit `Set<String>` allowlist before calling the repository.
  - Wired into `InvoiceService.getInvoices(...)` (`id`, `invoiceNumber`, `status`, `createdAt`, `updatedAt`) and `UserService.getUsers(...)` (`id`, `email`, `fullName`, `role`, `createdAt`) — single enforcement point in the service layer.
- **Dedicated domain exception (`InvalidSortParameterException.java`):**
  - Following the `A10:2025` exception-separation pattern, `SortAllowlist` throws `InvalidSortParameterException` instead of generic `IllegalArgumentException`.
  - Added `InvalidSortParameterException.class` to `GlobalExceptionHandler.onBadRequest` (`400 BAD_REQUEST`) so malformed or disallowed sort fields never produce `500` or mask unrelated bugs.
- **Custom `alams3c` detection (Repo 2):**
  - Added `--auth-bearer-env` and `Pageable` sort-allowlist differential checks (`INJ-SORT-DUPLICATE`, `INJ-SORT-INTERNAL-PASSWORD`, `INJ-SORT-INTERNAL-TOKEN`) to `alams3c web.injection`.
  - Added service-scoped Semgrep rule `spring-pageable-without-sort-allowlist` (`paths: include: ["**/service/*.java"]`) in `rules/a05-injection/a05-injection-springboot.yml` and taint rule `java-a05-jdbc-taint` in `rules/a05-injection/a05-injection.yml`.
  - *Trade-off:* Read-only `web.injection` tests `GET`/`HEAD` query and path parameters declared in OpenAPI; JSON request bodies on `POST`/`PUT`/`PATCH` remain covered by parameterized JPA queries, `@Valid` DTOs, and `fail-on-unknown-properties=true`.

## 6. Proof tests (negative, regression)

### `main` remediation progression (`2027-01-01`)

| Engine / Check | `BEFORE` (`main`) | Intermediate | `AFTER` (`main`) |
| --- | --- | --- | --- |
| `alams3c web.injection` (`8` params, `--auth-bearer-env`) | **`5 MEDIUM`** (`3` sort oracles + `2` `INJ-SQL` `500` diff) | **`2 MEDIUM`** (`INJ-SQL` `500` left before `InvalidSortParameterException`) | **`0 findings`** (`11,250 ms`) |
| `alams3c code.sast` (`a05-injection-springboot.yml`) | **`4 MEDIUM`** (`2` controllers + `2` services) | **`2 MEDIUM`** (controllers only after `SortAllowlist`) | **`0 findings`** (`5,440 ms`, scoped to `**/service/*.java`) |
| `GET /api/users?sort=passwordHash,desc` | `200` (`sha256=0946bcd3a88b18fe`) | `400` | **`400`** |
| `GET /api/users?sort=tokenVersion,desc` | `200` (`sha256=aae725a2352bff46`) | `400` | **`400`** |
| `GET /api/invoices/<non-numeric>` | `400` | `400` | **`400`** |

### Dual-engine validation on isolated branch `vuln/a05-injection` (`2027-01-01`)

| Engine | Result on `vuln/a05-injection` | Result on `main` |
| --- | --- | --- |
| `alams3c web.injection` (`9` params, `73` items) | **`1 HIGH` / `confidence: HIGH`** (`INJ-SQL`, `sql-differential=true`, **`sql-confirmed=true`**) on `GET /api/lab/invoices/search [invoiceNumber]` (`0` FPs on the other `8` params) | **`0 findings`** |
| `alams3c code.sast` (`a05-injection.yml`) | **`1 HIGH` / `confidence: HIGH`** (`java-a05-jdbc-taint`) on `LabInjectionController.java:29` | **`0 findings`** |

## 7. Detection and logging

- `alams3c web.injection` retains zero raw payloads, zero raw response bodies, zero bearer tokens, and zero canary markers — storing only HTTP statuses, response lengths, short SHA-256 digests, and boolean evidence flags (`negative-control-rejected`, `sql-differential`, `sql-confirmed`).
- On `GET /api/users [sort]`, three different short SHA-256 hashes (`e9fec4cbdc05244c`, `0946bcd3a88b18fe`, `aae725a2352bff46`) at equal response length (`1058`) proved ordering changes cryptographically without exposing sensitive data.
- Both `GlobalExceptionHandler` and `RestAuthenticationEntryPoint` sanitize logged paths (`LogSanitizer.clean(...)`) and avoid leaking SQL stack traces to clients.

## 8. Residual risk and edge cases

- **PostgreSQL superuser account (`DB_USER=postgres`, `rolsuper = t`):** Local `pg-dev` still runs with full superuser privileges. Production deployments must use a dedicated non-superuser role (`SELECT`/`INSERT`/`UPDATE`/`DELETE` on application tables only).
- **Read-only `web.injection` scope:** Covers `GET`/`HEAD` OpenAPI query and path parameters only; authenticated JSON request-body testing remains outside v1 workflow support.
- **Legacy BCrypt cost-`10` hashes in `pg-dev`:** Observed during redacted manual verification of `vuln/a05-injection` (already tracked under `A04:2025` residual risk for old rows without `{bcrypt}` cost-`12`).
- **Keep `vuln/a05-injection` strictly isolated:** Local `@Profile("dev")` branch only; never merge to `main` or deploy.

## 9. Lab evidence

See [evidence.md](evidence.md) for the exact `alams3c web.injection` (`5` → `2` → `0` on `main`, `1 HIGH` on `vuln/a05-injection`) and `alams3c code.sast` (`4` → `2` → `0` on `main`, `1 HIGH` on `vuln/a05-injection`) reports, DB role check, and redacted cross-tenant impact summary (zero raw hashes, zero tokens, zero weaponized payloads).

## 10. What I misunderstood at first

- **Thinking "we use Spring Data JPA, so `A05` is just zero hits":** Even with zero raw SQL concatenation on `main`, unallowlisted `Pageable` `sort=` still caused `500` errors on malformed expressions (`InvalidDataAccessApiUsageException`) and allowed blind sorting on `passwordHash` and `tokenVersion`.
- **Thinking `200` on `?sort=passwordHash` was a false positive because JSON hid the hash:** While no hash values leaked, distinct `response-sha256` hashes proved row order changed and confirmed private JPA field names against a `400` negative control.
- **Forgetting `InvalidSortParameterException` separation:** Catching generic `IllegalArgumentException` in `GlobalExceptionHandler.onBadRequest` would have undone the `A10:2025` exception-separation discipline; introducing `InvalidSortParameterException` kept error handling clean.

## 11. References and license

- OWASP Top 10:2025 — A05:2025 Injection: `https://top10.owasp.org/2025/`
- Documentation license: CC BY 4.0; code/labs license: MIT (see root `LICENSE`).
