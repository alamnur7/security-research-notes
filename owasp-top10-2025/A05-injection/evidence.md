# A05:2025 — Lab Evidence

Verified outputs from `springboot-appsec-blueprint` (`main` and isolated branch `vuln/a05-injection`) and `alams3c` `1.0.0` (`2027-01-01`). **Redaction guarantee:** zero raw password hashes, zero bearer tokens, zero `.env` values, and zero weaponized injection payloads are included.

## 1. Static Baseline Audit (`main`, `BEFORE`)

- SQL / JPQL / `@Query` / `JdbcTemplate` / `EntityManager` / `createStatement`: `(tidak ada hit)`
- SpEL / SSTI / Template / Expression: `(tidak ada hit)`
- OS Command / `ScriptEngine`: `(tidak ada hit)`
- XML / XXE / LDAP / XPath: `(tidak ada hit)` (only Jackson 3 `tools.jackson.databind.ObjectMapper` for JSON error responses)
- Frontend DOM XSS sinks (`innerHTML`, `outerHTML`, `document.write`, `eval`): `(tidak ada hit)` (`window.location.href` uses hardcoded literals `"/login.html"` and `"/index.html"` only)
- Database least-privilege check (`pg-dev` / `appsec`):

```text
 rolname  | rolsuper | rolcreaterole | rolcreatedb
----------+----------+---------------+-------------
 postgres | t        | t             | t
(1 row)

DB_USER=postgres
```

## 2. `alams3c web.injection` Progression on `main`

Command (`--auth-bearer-env ALAMS3C_TOKEN`, `8` OpenAPI query/path params, `test-lab/openapi.yaml`, `127.0.0.1:8080`):

| Run | Timestamp (UTC) | Report Folder | Summary | Findings |
| --- | --- | --- | --- | --- |
| 1 (`BEFORE`) | `2027-01-01T07:50:36.399952658Z` | `workspace/web.injection/20270101-075023` | `66 items, 5 findings` (`MEDIUM: 5`, `12,015 ms`) | `INJ-SORT-DUPLICATE` (`12d23cf7456301e9d501b867`, `sha256=e9fec4cbdc05244c`), `INJ-SORT-INTERNAL-PASSWORD` (`c6981efbda2d0227b6925f8d`, `sha256=0946bcd3a88b18fe`), `INJ-SORT-INTERNAL-TOKEN` (`8227a0afb5dc3c14c19ae7a2`, `sha256=aae725a2352bff46`), `INJ-SQL` `/api/invoices [sort]` (`b69f01e6c20d82c890a92aa2`, `200`→`500`, `sql-confirmed=false`), `INJ-SQL` `/api/users [sort]` (`692a09aaa1c39cd10c1766e0`, `200`→`500`, `sql-confirmed=false`) |
| 2 (after `SortAllowlist`, before `InvalidSortParameterException` handler) | `2027-01-01T07:58:35.292995037Z` | `workspace/web.injection/20270101-075823` | `66 items, 2 findings` (`MEDIUM: 2`, `11,267 ms`) | `INJ-SQL` `/api/invoices [sort]` (`200`→`500`), `INJ-SQL` `/api/users [sort]` (`200`→`500`) — all 3 sort oracles resolved |
| 3 (`AFTER` `InvalidSortParameterException`) | `2027-01-01T08:06:06Z` | `workspace/web.injection/20270101-080555` | **`66 items, 0 findings`** (`No findings.`, `11,250 ms`) | None |

Notice in Run 1 that all three `GET /api/users [sort]` oracle findings returned `probe-status=200` and `response-length=1058` with **three distinct `response-sha256` digests** (`e9fec4cbdc05244c`, `0946bcd3a88b18fe`, `aae725a2352bff46`), proving row order changed when sorting by internal fields without leaking field values.

## 3. `alams3c code.sast` Progression on `main`

Rule file: `rules/a05-injection/a05-injection-springboot.yml` (`spring-pageable-without-sort-allowlist`, `CWE-89`, `A05:2025`):

| Run | Timestamp (UTC) | Report Folder | Summary | Locations |
| --- | --- | --- | --- | --- |
| 1 (baseline rules, before rule added) | `2027-01-01T07:08:03Z` | `local-code/20270101-070757` | `0 findings` (`6,346 ms`) | None |
| 2 (`BEFORE`, rule added) | `2027-01-01T07:09:13.745924578Z` | `local-code/20270101-070909` | **`4 MEDIUM`** (`4,517 ms`) | `InvoiceController.java:46` (`a95e3a5c524b31ae64e6c3ee`), `UserController.java:45` (`2e148c124dc4f622a41e03b8`), `InvoiceService.java:68` (`bf4d281ccad24f455d8ef66d`), `UserService.java:68` (`230dccbaf3444d8b211c5b0c`) |
| 3 (after `SortAllowlist`, before path scope) | `2027-01-01T08:09:05.273232549Z` | `local-code/20270101-080855` | **`2 MEDIUM`** (`9,582 ms`) | `InvoiceController.java:46`, `UserController.java:45` (both services resolved) |
| 4 (`AFTER`, scoped to `**/service/*.java`) | `2027-01-01T08:11:45Z` | `local-code/20270101-081140` | **`0 findings`** (`No findings.`, `5,440 ms`) | None |

Generic rule file `rules/a05-injection/a05-injection.yml` on `main` (`local-code/20270101-070823`, `2027-01-01T07:08:27Z`): **`0 findings`** (`3,679 ms`).

## 4. Dual-Engine Validation on Isolated Branch `vuln/a05-injection`

Deliberately vulnerable endpoint: `LabInjectionController.java:29` (`@Profile("dev")`, `GET /api/lab/invoices/search?invoiceNumber=...`, unparameterized `JdbcTemplate.queryForList(sql)`).

### `alams3c web.injection` (`2027-01-01T08:27:11.518539302Z`, `workspace/web.injection/20270101-082658`)
- `9 OpenAPI query/path parameters checked with unique canaries (73 items, 1 finding, 12,684 ms)`
- Finding ID: `157a5dc3998bc5b9395ba062`
- Rule / Severity / Confidence: `INJ-SQL` / **`HIGH`** / **`HIGH`** (`CWE-89`, `A05:2025`)
- Location: `GET /api/lab/invoices/search [invoiceNumber]`
- Evidence: `baseline-status=200; probe-status=500; response-length=220; response-sha256=d11d41897729e2bf; reflected=false; error-signature=false; sql-differential=true; sql-confirmed=true; command-executed=false`
- Zero false positives on the other `8` hardened parameters inherited from `main`.

### `alams3c code.sast` (`2027-01-01T09:13:15.038112654Z`, `local-code/20270101-091304`)
- Rule file: `rules/a05-injection/a05-injection.yml`
- Finding ID: `77ad422e9ea569a22d6ed382`
- Rule / Severity / Confidence: `java-a05-jdbc-taint` / **`HIGH`** / **`HIGH`** (`CWE-89`, `A05:2025`)
- Location: `src/main/java/com/user/api/enterprise_appsec_lab/controller/LabInjectionController.java:29`
- Snippet: `return jdbcTemplate.queryForList(sql);`

### Redacted Cross-Tenant Impact Observation (`vuln/a05-injection` only)
Manual verification confirmed that the single unparameterized query bypassed `@PreAuthorize` RBAC, `TenantContext` tenant isolation, and `UserResponse` DTO filtering, returning rows from `users` across multiple tenants (`6` synthetic accounts observed, including `tenant2.user@lab.test`, with legacy BCrypt hashes redacted as `$2a$10$<REDACTED>`). No raw hashes or exploit payloads are stored in this repository.
