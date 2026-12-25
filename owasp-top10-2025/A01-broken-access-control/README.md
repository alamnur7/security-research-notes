# A01:2025 Broken Access Control

> Level: L3 | Status: verified (Z2, Z3) / partial (full A01:2025 taxonomy) | Tested version: Java 25.0.5, Spring Boot 4.x (`springboot-appsec-blueprint` `main` vs `vuln/a01-bac-lab`), Hibernate ORM 7.4.15.Final, Tomcat 11.0.27, PostgreSQL 18.7, `alams3c` 1.0.0

## 1. One-sentence core idea

Authentication proves who a caller is, and RBAC proves which role they hold, but broken access control happens whenever a system skips **object-level ownership, tenant isolation, or deny-by-default path enforcement** on the server side.

## 2. Root cause

Two distinct failure modes were reproduced and verified in `springboot-appsec-blueprint`:

* **Node Z3 — Missing object-level and tenant-level authorization (Horizontal IDOR / Cross-Tenant BOLA, `CWE-639`, `API1:2023`):** `InvoiceController.getInvoiceById` keeps `@PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')")`, so RBAC passes for every authenticated caller. On the vulnerable branch `vuln/a01-bac-lab`, `InvoiceService.getInvoiceById` calls `invoiceRepository.findById(id)` directly instead of `loadAccessible(id)`, bypassing both `tenant_id` filtering and `created_by` ownership checks.

* **Node Z2 — Broad `permitAll()` matcher shadowing (`SecurityFilterChain` first-match-wins):** Spring Security evaluates `requestMatchers` rules in declaration order. Placing `.requestMatchers("/actuator/**").permitAll()` before `.requestMatchers("/actuator/env").hasRole("ADMIN")` causes the broad rule to match first, letting unauthenticated requests bypass the security filter before reaching handler dispatch.

```mermaid
flowchart TD
    A["Client Request"] --> B{"API Gateway / Proxy (Z1 - unverified)"}
    B --> C["Authentication Filter (JWT + TenantFilter)"]
    C -->|Invalid| E["401 Unauthorized"]
    C -->|Valid| F{"SecurityFilterChain Matcher Order"}
    F -->|"Z2: /actuator/** permitAll before /actuator/env"| Z2["Unauthenticated request passes filter"]
    F -->|Order correct| H["@PreAuthorize (RBAC Check)"]
    H -->|Role mismatch| J["403 Forbidden"]
    H -->|Role matches| K{"Ownership & Tenant Check"}
    K -->|"Z3: findById(id) skips loadAccessible(id)"| Z3["IDOR / Cross-Tenant BOLA (200 OK)"]
    K -->|"findByIdAndTenantId + createdBy"| L["Service Layer Execution"]
    L --> M["200 OK (Authorized) or 404 Not Found"]

```

*Note: Node Z1 (reverse-proxy header bypasses such as `X-Original-URL` / `X-Rewrite-URL`) is marked `unverified` in this lab because tests ran directly against embedded Tomcat on `127.0.0.1:8080`.*

## 3. How the attack works (prerequisites, impact)

### Scenario A — Horizontal IDOR & Cross-Tenant BOLA (Z3)

* **Prerequisites:** Any valid low-privilege JWT (`ROLE_USER` or `ROLE_ADMIN` in another tenant) and a target invoice `id` (sequential `bigint` identity column).

* **Impact:** A caller in the same tenant (`userlab@updateemail.test`, Tenant `3`) can read another user's invoice (`INV-A2` / `INV-LAB-003`), and a caller in a separate tenant (`tenant2.user@lab.test`, Tenant `2`) can read Tenant `3`'s invoice (`INV-LAB-002`) — full cross-tenant data disclosure.

### Scenario B — Filter-chain shadowing on Actuator (Z2)

* **Prerequisites:** Unauthenticated network access to the application port (`http://127.0.0.1:8080`).

* **Impact:** `GET /actuator` returns `200 OK` with the Actuator discovery index (`_links` listing `self`, `health`, and `health-path`). `GET /actuator/env` returned `404 NOT_FOUND` instead of `401 Unauthorized` — proving the unauthenticated request passed Spring Security and was stopped only by `management.endpoints.web.exposure.include=health`. If `env` (or `*`) is later added to `exposure.include`, `/actuator/env` becomes immediately unauthenticated.

## 4. Vulnerable code

Both defects were planted on an isolated branch (`vuln/a01-bac-lab`) in `springboot-appsec-blueprint` so `main` stays clean.

### Z3 — `InvoiceService.java` (`getInvoiceById`, lines 60–66)

```
// VULN LAB (A01 / Z3 - IDOR/BOLA): bypasses loadAccessible(id) (no tenantId or createdBy check)
@Transactional(readOnly = true)
public InvoiceResponse getInvoiceById(Long id) {
    Invoice invoice = invoiceRepository.findById(id)
            .orElseThrow(() -> new ResourceNotFoundException("Invoice", id));
    return invoiceMapper.toResponse(invoice);
}

```

### Z2 — `SecurityConfig.java` (`securityFilterChain`, lines 58–65)

```
.authorizeHttpRequests(auth -> auth
        .requestMatchers("/api/auth/login", "/actuator/health", "/v3/api-docs/**").permitAll()
        // VULN LAB (A01 / Z2): broad permitAll shadows specific rule (first-match-wins)
        .requestMatchers("/actuator/**").permitAll()
        .requestMatchers("/actuator/env").hasRole("ADMIN")
        .requestMatchers("/", "/login.html", "/index.html", "/invoices.html", "/profile.html", "/css/**", "/js/**", "/favicon.ico").permitAll()
        .anyRequest().authenticated()
)

```

## 5. Fix and trade-offs

### Z3 Fix (`main` branch — `InvoiceService.java`)

```
@Transactional(readOnly = true)
public InvoiceResponse getInvoiceById(Long id) {
    return invoiceMapper.toResponse(loadAccessible(id));
}

private Invoice loadAccessible(Long id) {
    Long tenantId = TenantContext.require();
    Invoice invoice = invoiceRepository.findByIdAndTenantId(id, tenantId)
            .orElseThrow(() -> new ResourceNotFoundException("Invoice", id));

    if (!isPrivilegedReader() && !invoice.getCreatedBy().equals(CurrentUser.id())) {
        throw new ResourceNotFoundException("Invoice", id);
    }
    return invoice;
}

```

* **Why `404` instead of `403`:** Returning `404 Not Found` for both non-existent IDs and IDs owned by another user/tenant avoids creating a status-code enumeration oracle.

* **Query-level tenant scoping:** `findByIdAndTenantId(id, tenantId)` filters at the database layer before loading the entity into Java memory, rather than fetching globally and post-filtering.

* **Trade-off:** Returning `404` hides whether an ID exists from attackers, which is safer externally, while internal audit/debug logs must rely on server-side context rather than client-facing error codes.

### Z2 Fix (`main` branch — `SecurityConfig.java`)

Remove the broad `.requestMatchers("/actuator/**").permitAll()` and `.requestMatchers("/actuator/env").hasRole("ADMIN")` rules so only `/actuator/health` is explicitly permitted, and `.anyRequest().authenticated()` catches everything else:

```
.authorizeHttpRequests(auth -> auth
        .requestMatchers("/api/auth/login", "/actuator/health", "/v3/api-docs/**").permitAll()
        .requestMatchers("/", "/login.html", "/index.html", "/invoices.html", "/profile.html", "/css/**", "/js/**", "/favicon.ico").permitAll()
        .anyRequest().authenticated()
)

```

* **Defense in depth:** Keep `management.endpoints.web.exposure.include=health` and `management.endpoint.health.show-details=never` in `application.properties` so sensitive Actuator endpoints stay disabled even if a filter-chain rule regresses.

## 6. Proof tests (negative, regression)

### Prerequisites & reproducible setup

* Docker containers running: `pg-dev` (`127.0.0.1:5433/appsec`) and `pg-test` (`127.0.0.1:5434/appsec_test`).

* Synthetic test fixtures in `pg-dev`:

  * Tenant `2` (`PT Berkah Abadi`): `tenant2.user@lab.test` (`USER`, `id=6`) owning invoice `INV-T2-001` (`id=4`, amount `320.00`).

  * Tenant `3` (`Tenant Lab`): `userlab@updateemail.test` (`USER`, `id=2`) owning invoice `INV-LAB-002` (`id=2`, amount `750.00`), and `user-alpha@test.com` (`USER`, `id=4`) owning invoice `INV-LAB-003` (`id=3`, amount `175.00`).

* Local-only CLI files in `alams3c/test-lab/` (kept unstaged, never committed): `scope-local.txt` (`127.0.0.1`), `web-alive-8080.txt` (`http://127.0.0.1:8080`), `enterprise-invoices-openapi.yaml`, and `authz-invoices-local.yml`.

### Step 1 — Automated integration tests (`springboot-appsec-blueprint`)

Note: `application-test.properties` still points to port `5433`, so pass the isolated `pg-test` port (`5434`) explicitly:

```
# BEFORE (on vuln/a01-bac-lab) -> expected 2 failures (s04, s05)
git checkout vuln/a01-bac-lab
./mvnw -Dtest=SecurityMatrixTests \
  -Dspring.datasource.url=jdbc:postgresql://127.0.0.1:5434/appsec_test test

# AFTER (on main) -> expected 24 run, 0 failures, 0 errors
git checkout main
./mvnw -Dtest=SecurityMatrixTests \
  -Dspring.datasource.url=jdbc:postgresql://127.0.0.1:5434/appsec_test test

```

### Step 2 — Manual Actuator checks (Z2)

Restart the `dev` app after each branch switch so port `8080` serves the active branch:

```
curl -s -o /dev/null -w "GET /actuator        -> %{http_code}\n" http://127.0.0.1:8080/actuator
curl -s -o /dev/null -w "GET /actuator/health -> %{http_code}\n" http://127.0.0.1:8080/actuator/health
curl -s -o /dev/null -w "GET /actuator/env    -> %{http_code}\n" http://127.0.0.1:8080/actuator/env

```

### Step 3 — Dynamic checks with `alams3c` 1.0.0

Obtain fresh JWTs into environment variables (do not hardcode tokens in YAML or commit them):

```
# Replace <LAB_PASSWORD> locally; never commit real credentials
export ALAMS3C_USER_A_TOKEN=$(curl -sS -X POST http://127.0.0.1:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"userlab@updateemail.test","password":"<LAB_PASSWORD>"}' \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("token") or d.get("accessToken") or "")')

export ALAMS3C_USER_B_TOKEN=$(curl -sS -X POST http://127.0.0.1:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"tenant2.user@lab.test","password":"<LAB_PASSWORD>"}' \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("token") or d.get("accessToken") or "")')

# Run against BEFORE (workspace/a01-before) and AFTER (workspace/a01-after)
java -jar target/alams3c.jar web authz \
  --base-url http://127.0.0.1:8080 \
  --spec test-lab/enterprise-invoices-openapi.yaml \
  --auth-config test-lab/authz-invoices-local.yml \
  -s test-lab/scope-local.txt \
  -w workspace/a01-before

java -jar target/alams3c.jar web exposure \
  -i test-lab/web-alive-8080.txt \
  -s test-lab/scope-local.txt \
  -w workspace/a01-before

```

### Step 4 — Static endpoint review with `alams3c code inventory`

```
java -jar target/alams3c.jar code inventory \
  -p ~/portfolio/springboot-appsec-blueprint \
  -w workspace/a01-inventory

```

```
python3 - << 'EOF'
import json, glob

inv_path = sorted(glob.glob("workspace/a01-inventory/code-inventory/*/inventory.json"))[-1]
data = json.load(open(inv_path))
http_ann = {"GetMapping", "PostMapping", "PutMapping", "PatchMapping", "DeleteMapping", "RequestMapping"}

for f in data["files"]:
    if "controller" not in f["packageName"]:
        continue
    print(f"\n=== {f['sourceFile'].split('/')[-1]} ===")
    for e in f["executables"]:
        anns = e.get("annotations", [])
        if any(a in http_ann for a in anns):
            has_pre = "PreAuthorize" in anns or "PostAuthorize" in anns
            status = "OK" if has_pre else "REVIEW!"
            print(f"  [{status}] L{e['line']:>3} {e['name']}()  annotations={anns}")
EOF

```

## 7. Detection and logging

* **Dynamic BOLA/IDOR detection (`alams3c web authz`):** compares owner baseline (`A->A`), non-owner control (`B->B`), and cross-account replay (`B->A`) by HTTP status, body length, and SHA-256 hash. Flagged `AUTHZ-001` (`HIGH`, `CWE-639`, `API1:2023`) on `vuln/a01-bac-lab` in `247 ms`.

* **Exposure detection (`alams3c web exposure`):** checks 34 sensitive paths per host. Flagged `EXP-ACT-INDEX` (`MEDIUM`, `CWE-200`) for `/actuator` and `EXP-API-DOCS-V3` (`LOW`, `CWE-200`) for `/v3/api-docs` on `vuln/a01-bac-lab`.

* **Static inventory (`alams3c code inventory`):** parses `52` Java source files (`53` types, `155` methods, `25` constructors, `89` fields, `250` annotations, `0` diagnostics) into `0700`/`0600` reports (`diagnostics.json`, `inventory.json`, `inventory.md`). Triage found `16` controller endpoints: `AuthController.login()` (`[REVIEW!]`, expected public), `InvoiceController` (`7/7 [OK]`), and `UserController` (`8/8 [OK]`).

* **Observed `alams3c 1.0.0` limitations (initial run → resolved in same-day patch):**

  * **Fixed (`AuthzMatrixChecker.java`):** `AUTHZ-001` now tests both directions (`A->B` and `B->A`), records resolved IDs (`GET /api/invoices/2 (B -> A)` and `GET /api/invoices/4 (A -> B)`), and fixed the `"Do notrely"` spacing typo.

  * **Fixed (`SensitivePathChecker.java`):** `web.exposure` now maps findings to `A02:2025` (Security Misconfiguration) with consistent English output.

  * **Fixed (`JavaAstExtractor.java`, `InventoryMarkdownWriter.java`):** `code inventory` now populates annotation `qualifiedName` from qualified syntax or explicit imports (remaining unqualified only when unresolvable syntactically) and notes security annotations are metadata, not proof of effective authorization.

  * *Minor cosmetic note:* `web.exposure` summary reads `"1 hosts checked"` (singular/plural formatting).

  * **Key insight:** `InvoiceController.getInvoiceById()` (`L54`) stayed `[OK]` in static triage even on `vuln/a01-bac-lab` because `@PreAuthorize` remained present while the ownership bypass lived in `InvoiceService`. Static inventory alone cannot catch Z3.

## 8. Residual risk and edge cases

* **Shared `isPrivilegedReader()` helper (`main`):** `InvoiceService.isPrivilegedReader()` (lines `143–147`) returns `true` for `ADMIN`, `MANAGER`, and `AUDITOR`, and `loadAccessible()` is reused by `GET`, `PUT`, and `PATCH`. Today `PUT` and `PATCH` remain safe because `@PreAuthorize` excludes `AUDITOR`, but a future controller annotation drift would silently grant `AUDITOR` write access. Consider splitting read vs write authorization checks.

* **OpenAPI exposure in `dev`:** `GET /v3/api-docs` returned `200 OK` (`9955` chars, OpenAPI `3.1.0`) in both `BEFORE` and `AFTER` runs (`EXP-API-DOCS-V3`, `LOW`). Ensure `springdoc.api-docs.enabled=false` remains default outside local `dev` profiles.

* **Mass Assignment note (verified contrast):** generic Spring Boot guides state Jackson ignores unknown JSON properties by default (`FAIL_ON_UNKNOWN_PROPERTIES = false`), whereas `springboot-appsec-blueprint` sets `spring.jackson.deserialization.fail-on-unknown-properties=true` (rejecting unknown fields with `400 Bad Request`).

* **A01:2025 sub-classes not yet lab-verified (`unverified`):**

  * Reverse-proxy / gateway header bypass (`Z1`: `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`)

  * HTTP method switching (`GET` vs `POST`/`PUT`/`PATCH`/`DELETE`/`X-HTTP-Method-Override`)

  * Path Traversal (`CWE-22`)

  * SSRF-related access control (`CWE-918`, merged into A01 in OWASP Top 10:2025)

  * Race conditions and multi-step workflow bypasses

## 9. Lab evidence

| Check | `BEFORE` (`vuln/a01-bac-lab`) | `AFTER` (`main`) | 
| ----- | ----- | ----- | 
| `SecurityMatrixTests` | `24 run, 2 failures, 0 errors` (`s04` & `s05` returned `200`, expected `404`) | `24 run, 0 failures, 0 errors` (`BUILD SUCCESS`, `38.516 s`) | 
| `alams3c web authz` (`GET /api/invoices/{id}`) | `HIGH: 1` (`AUTHZ-001`, `CWE-639`, `API1:2023`, `247 ms`) — `A->A: 200, 309 chars, sha256:6a54aafe`; `B->B (control): 200, 288 chars, sha256:3926b37a`; `B->A: 200, 309 chars, sha256:6a54aafe` | `0 candidate findings` (`224 ms`, fresh tokens `len=260` / `len=256`) | 
| `GET /actuator` | `200 OK` (`243 bytes`, `_links`: `self`, `health`, `health-path`) | `401 Unauthorized` | 
| `GET /actuator/health` | `200 OK` (`{"groups":["liveness","readiness"],"status":"UP"}`) | `200 OK` | 
| `GET /actuator/env` | `404 NOT_FOUND` (passed `SecurityConfig`, blocked by `exposure.include=health`) | `401 Unauthorized` (rejected before handler dispatch) | 
| `alams3c web exposure` (34 paths) | `2 findings` (`MEDIUM: 1` `EXP-ACT-INDEX`, `LOW: 1` `EXP-API-DOCS-V3`, `4,833 ms`) | `1 finding` (`LOW: 1`, `0 MEDIUM`, `4,819 ms`) | 
| `alams3c code inventory` | `52` files, `53` types, `155` methods, `25` constructors, `89` fields, `250` annotations, `0` diagnostics | Controller triage: `AuthController.login()` `[REVIEW!]`, `InvoiceController` `7/7 [OK]`, `UserController` `8/8 [OK]` | 

## 10. What I misunderstood at first

* **Trusting a `0 findings` scan without checking server state and positive controls:** After switching from `vuln/a01-bac-lab` to `main`, an initial `alams3c web authz` run reported `0 candidate findings`, but `GET /actuator` still returned `200` because the old JVM build on port `8080` had not been restarted yet. Always confirm a known positive control (`GET /actuator -> 401`, fresh JWTs) before accepting a green `AFTER` scan.

* **Confusing `404` on `/actuator/env` with proper authorization:** A `404 NOT_FOUND` response proved that Spring Security *let the unauthenticated request pass* under the shadowed `/actuator/**` rule, whereas the fixed `main` branch rejected it earlier with `401 Unauthorized`.

* **Mistaking `web.exposure` connection failure for a scanner bug:** Running `web.exposure` against the stale `test-lab/web-alive.txt` (`http://127.0.0.1:8000`) failed because the app runs on port `8080`. `alams3c`'s `NetworkStatusTracker` correctly reported `FAILED (1 item gagal koneksi)` instead of a misleading `SUCCESS` with zero findings.

* **Assuming static `@PreAuthorize` coverage implies no IDOR:** `InvoiceController.getInvoiceById()` passed static annotation triage on both branches, proving static inventory, dynamic two-account testing, and config checks are complementary layers.

## 11. References and license

* OWASP Top 10:2025 — A01:2025 Broken Access Control: `https://top10.owasp.org/2025/`

* OWASP API Security Top 10:2023 — API1:2023 Broken Object Level Authorization: `https://api-security.owasp.org/editions/2023/en/0x11-t10/`

* Related repositories: `springboot-appsec-blueprint` (branches `main` and `vuln/a01-bac-lab`) and `alams3c` `1.0.0` (`io.github.alamnur7.alams3c`)

* **License:** Documentation and research notes under Creative Commons Attribution 4.0 International (CC BY 4.0); code snippets under MIT License. See [../../LICENSE](https://www.google.com/search?q=..%2F..%2FLICENSE).
