# A01:2025 Broken Access Control — Lab Evidence Log

> Date: `2026-12-25` | Scope: local isolated environment (`127.0.0.1:8080`, `pg-dev` `127.0.0.1:5433/appsec`, `pg-test` `127.0.0.1:5434/appsec_test`) | Secrets policy: no real tokens, passwords, or `.env` values recorded.

## 1. Environment and Test Fixtures

* **Application (`springboot-appsec-blueprint`):**

  * Java `25.0.5`, Spring Boot `4.x`, Hibernate ORM `7.4.15.Final`, Hibernate Validator `9.1.6.Final`, Apache Tomcat `11.0.27`, PostgreSQL `18.7`, Flyway schema version `6`

  * Branches compared: `vuln/a01-bac-lab` (`BEFORE`) vs `main` (`AFTER`)

  * Actuator exposure config (`src/main/resources/application.properties`):

    * `management.endpoints.web.exposure.include=health` (line 23)

    * `management.endpoint.health.show-details=never` (line 24)

* **CLI Scanner (`alams3c`):** version `1.0.0` (`io.github.alamnur7.alams3c`)

* **Synthetic `pg-dev` rows (`tenants`, `users`, `invoices`):**

  * Tenants: `1` (`PT Maju Jaya`), `2` (`PT Berkah Abadi`), `3` (`Tenant Lab`)

  * Users:

    * `id=1`, `tenant_id=3`, `admin@lab.test`, `ADMIN`, `enabled=t`

    * `id=2`, `tenant_id=3`, `userlab@updateemail.test`, `USER`, `enabled=t`

    * `id=4`, `tenant_id=3`, `user-alpha@test.com`, `USER`, `enabled=t`

    * `id=6`, `tenant_id=2`, `tenant2.user@lab.test`, `USER`, `enabled=t`

  * Invoices:

    * `id=4`, `tenant_id=2`, `created_by=6`, `INV-T2-001`, `amount=320.00`, `DRAFT`

    * `id=1`, `tenant_id=3`, `created_by=1`, `INV-LAB-001`, `amount=1500.00`, `DRAFT`

    * `id=2`, `tenant_id=3`, `created_by=2`, `INV-LAB-002`, `amount=750.00`, `DRAFT`

    * `id=3`, `tenant_id=3`, `created_by=4`, `INV-LAB-003`, `amount=175.00`, `DRAFT`

## 2. Planted Diff (`vuln/a01-bac-lab`)

### 1. `SecurityConfig.java`
**Path:** `src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java`  
**Catatan:** Penambahan celah *Broken Access Control* (A01 / Z2) akibat aturan `permitAll()` yang terlalu luas menimpa aturan spesifik (*first-match-wins*).

```diff
diff --git a/src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java b/src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java
index 56a6398..f165d1a 100644
--- a/src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java
+++ b/src/main/java/com/user/api/enterprise_appsec_lab/config/SecurityConfig.java
@@ -57,6 +57,9 @@ public class SecurityConfig {
                 )
                 .authorizeHttpRequests(auth -> auth
                         .requestMatchers("/api/auth/login", "/actuator/health", "/v3/api-docs/**").permitAll()
+                        // VULN LAB (A01 / Z2): broad permitAll shadows specific rule (first-match-wins)
+                        .requestMatchers("/actuator/**").permitAll()
+                        .requestMatchers("/actuator/env").hasRole("ADMIN")
                         .requestMatchers("/", "/login.html", "/index.html", "/invoices.html", "/profile.html", "/css/**", "/js/**", "/favicon.ico").permitAll()
                         .anyRequest().authenticated()
                 )
```

---

### 2. `InvoiceService.java`
**Path:** `src/main/java/com/user/api/enterprise_appsec_lab/service/InvoiceService.java`  
**Catatan:** Penambahan celah *IDOR / BOLA* (A01 / Z3) dengan melewati validasi kepemilikan (`tenantId` / `createdBy`) pada `loadAccessible(id)`.

```diff
diff --git a/src/main/java/com/user/api/enterprise_appsec_lab/service/InvoiceService.java b/src/main/java/com/user/api/enterprise_appsec_lab/service/InvoiceService.java
index 18a6e3d..3cfbadb 100644
--- a/src/main/java/com/user/api/enterprise_appsec_lab/service/InvoiceService.java
+++ b/src/main/java/com/user/api/enterprise_appsec_lab/service/InvoiceService.java
@@ -57,9 +57,12 @@ public class InvoiceService {
         return invoiceMapper.toResponse(saved);
     }
 
+    // VULN LAB (A01 / Z3 - IDOR/BOLA): bypasses loadAccessible(id) (no tenantId or createdBy check)
     @Transactional(readOnly = true)
     public InvoiceResponse getInvoiceById(Long id) {
-        return invoiceMapper.toResponse(loadAccessible(id));
+        Invoice invoice = invoiceRepository.findById(id)
+                .orElseThrow(() -> new ResourceNotFoundException("Invoice", id));
+        return invoiceMapper.toResponse(invoice);
     }
```

## 3. BEFORE Evidence (`vuln/a01-bac-lab`)

### 3.1 `SecurityMatrixTests` (Z3 regression failure)

Command:

```
./mvnw -Dtest=SecurityMatrixTests -Dspring.datasource.url=jdbc:postgresql://127.0.0.1:5434/appsec_test test

```

Summary output:

```
[ERROR] Tests run: 24, Failures: 2, Errors: 0, Skipped: 0, Time elapsed: 18.40 s <<< FAILURE! -- in com.user.api.enterprise_appsec_lab.security.SecurityMatrixTests
[ERROR] Failures:
[ERROR]   SecurityMatrixTests.s04_userBacaInvoiceUserLainTenantSama_404:151 Status expected:<404> but was:<200>
[ERROR]   SecurityMatrixTests.s05_adminTenantABacaInvoiceTenantB_404:158 Status expected:<404> but was:<200>
[INFO] Total time:  26.641 s

```

Captured leaked responses:

* `GET /api/invoices/552` (`s05`, cross-tenant): `Status = 200`, `{"id":552,"tenantId":566,"createdBy":1150,"invoiceNumber":"INV-B1","customerName":"General Client","description":null,"amount":250.00,"taxRate":0.00,"totalAmount":250.00,"dueDate":null,"status":"DRAFT","createdAt":"2026-12-25T04:12:06.191146Z","updatedAt":"2026-12-25T04:12:06.191146Z"}`

* `GET /api/invoices/563` (`s04`, same-tenant horizontal): `Status = 200`, `{"id":563,"tenantId":577,"createdBy":1173,"invoiceNumber":"INV-A2","customerName":"General Client","description":null,"amount":150.00,"taxRate":0.00,"totalAmount":150.00,"dueDate":null,"status":"DRAFT","createdAt":"2026-12-25T04:12:07.281646Z","updatedAt":"2026-12-25T04:12:07.281646Z"}`

### 3.2 `alams3c web authz` (Z3 dynamic detection)

Output summary:

```
INFO: Modul web.authz: SUCCESS (1 item, 1 temuan, 247 ms)
[SUCCESS] web.authz: 1 operations tested, 1 candidate findings (1 item, 1 Findings)
CRITICAL: 0 | HIGH: 1 | MEDIUM: 0 | LOW: 0 | INFO: 0

```

Relevant excerpt from `workspace/a01-before/findings-web.authz.json`:

```
{
  "id": "55f957f44f8b10592e727b57",
  "ruleId": "AUTHZ-001",
  "title": "Potential BOLA/IDOR: account B can read account A's resource",
  "severity": "HIGH",
  "confidence": "HIGH",
  "category": "API1:2023",
  "cwe": "CWE-639",
  "location": "GET /api/invoices/{id}",
  "description": "Account B (not the owner) received a successful response that was identical to the owner's response. This is a candidate; manually verify that the returned data actually belongs to account A.",
  "remediation": "Enforce server-side object ownership checks on every access, not authentication alone. Do notrely on unguessable IDs.",
  "references": ["OWASP API Security Top 10 2023: API1 Broken Object Level Authorization"],
  "source": "web.authz",
  "foundAt": "2026-12-25T06:14:27.034504126Z",
  "evidence": {
    "request": "GET /api/invoices/{id} (IDs from template)",
    "response": "A->A: 200, 309 characters, sha256:6a54aafe\nB->B (control): 200, 288 characters, sha256:3926b37a\nB->A: 200, 309 characters, sha256:6a54aafe",
    "snippet": null,
    "file": null,
    "line": 0
  }
}

```

### 3.3 Manual `curl` Actuator checks (Z2)

```
GET /actuator        -> HTTP/1.1 200 (Content-Length: 243, application/vnd.spring-boot.actuator.v3+json)
{"_links":{"self":{"href":"http://127.0.0.1:8080/actuator","templated":false},"health":{"href":"http://127.0.0.1:8080/actuator/health","templated":false},"health-path":{"href":"http://127.0.0.1:8080/actuator/health/{*path}","templated":true}}}

GET /actuator/health -> HTTP/1.1 200
{"groups":["liveness","readiness"],"status":"UP"}

GET /actuator/env    -> HTTP/1.1 404
{"timestamp":"2026-12-25T06:24:21.538930696Z","status":404,"code":"NOT_FOUND","message":"Endpoint tidak ditemukan","path":"/actuator/env","traceId":"c3ed64fe-276e-48c0-a59d-79571a3bd580","issues":[]}

```

### 3.4 `alams3c web exposure` (Z2 dynamic detection)

* Run against stale `test-lab/web-alive.txt` (`http://127.0.0.1:8000`) — confirms fail-honest `NetworkStatusTracker` behavior:

```
INFO: Modul web.exposure: FAILED (1 item, 0 temuan, 37,027 ms)
[FAILED] web.exposure: 1 host diperiksa (34 path per host), 0 temuan; 1 item gagal koneksi (1 item, 0 Findings)

```

* Run against `test-lab/web-alive-8080.txt` (`http://127.0.0.1:8080`):

```
INFO: Modul web.exposure: SUCCESS (1 item, 2 temuan, 4,833 ms)
[SUCCESS] web.exposure: 1 host diperiksa (34 path per host), 2 temuan (1 item, 2 Findings)
CRITICAL: 0 | HIGH: 0 | MEDIUM: 1 | LOW: 1 | INFO: 0

```

Findings from `workspace/a01-before/findings-web.exposure.json`:

* `EXP-ACT-INDEX` (`MEDIUM`, `CWE-200`, `A05:2021`): `GET http://127.0.0.1:8080/actuator` → `HTTP 200, 243 karakter, tipe application/vnd.spring-boot.actuator.v3+json`

* `EXP-API-DOCS-V3` (`LOW`, `CWE-200`, `A05:2021`): `GET http://127.0.0.1:8080/v3/api-docs` → `HTTP 200, 9955 karakter, tipe application/json` (`openapi: 3.1.0`)

## 4. AFTER Evidence (`main`)

### 4.1 `SecurityMatrixTests`

```
[INFO] Tests run: 24, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 14.39 s -- in com.user.api.enterprise_appsec_lab.security.SecurityMatrixTests
[INFO] Results:
[INFO] Tests run: 24, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS
[INFO] Total time:  38.516 s

```

### 4.2 Manual `curl` Actuator checks (after restarting `main` via IntelliJ IDEA)

```
GET /actuator        -> 401
GET /actuator/health -> 200
GET /actuator/env    -> 401

```

### 4.3 `alams3c web authz` and `web exposure` (`workspace/a01-after`)

Tokens refreshed prior to scan (`TOKEN_A len=260 | TOKEN_B len=256`):

```
INFO: Modul web.authz: SUCCESS (1 item, 0 temuan, 224 ms)
[SUCCESS] web.authz: 1 operations tested, 0 candidate findings (1 item, 0 Findings)
No findings.

INFO: Modul web.exposure: SUCCESS (1 item, 1 temuan, 4,819 ms)
[SUCCESS] web.exposure: 1 host diperiksa (34 path per host), 1 temuan (1 item, 1 Findings)
CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 1 | INFO: 0

```

## 5. Static Code Inventory (`alams3c code inventory`)

Output directory: `workspace/a01-inventory/code-inventory/20261225-064358/` (permissions: directory `drwx------`, files `-rw-------`: `diagnostics.json` `234 B`, `inventory.json` `302,815 B`, `inventory.md` `126,437 B`).

Summary from `inventory.json` and `diagnostics.json`:

```
{
  "fileCount": 52,
  "typeCount": 53,
  "methodCount": 155,
  "constructorCount": 25,
  "fieldCount": 89,
  "annotationCount": 250,
  "diagnosticCount": 0
}

```

Controller endpoint `@PreAuthorize` triage output (Python script against `inventory.json`):

```
=== AuthController.java ===
  [REVIEW!] L 41 login()  annotations=['PostMapping']

=== InvoiceController.java ===
  [OK] L 31 createInvoice()  annotations=['PostMapping', 'PreAuthorize']
  [OK] L 46 getInvoices()  annotations=['GetMapping', 'PreAuthorize']
  [OK] L 54 getInvoiceById()  annotations=['GetMapping', 'PreAuthorize']
  [OK] L 62 getSummary()  annotations=['GetMapping', 'PreAuthorize']
  [OK] L 68 updateInvoice()  annotations=['PutMapping', 'PreAuthorize']
  [OK] L 77 payInvoice()  annotations=['PatchMapping', 'PreAuthorize']
  [OK] L 85 deleteInvoice()  annotations=['DeleteMapping', 'PreAuthorize']

=== UserController.java ===
  [OK] L 30 createUser()  annotations=['PostMapping', 'PreAuthorize']
  [OK] L 45 getUsers()  annotations=['GetMapping', 'PreAuthorize']
  [OK] L 53 getUserById()  annotations=['GetMapping', 'PreAuthorize']
  [OK] L 61 updateUser()  annotations=['PatchMapping', 'PreAuthorize']
  [OK] L 70 changeMyPassword()  annotations=['PatchMapping', 'PreAuthorize']
  [OK] L 81 changeMyEmail()  annotations=['PatchMapping', 'PreAuthorize']
  [OK] L 91 updateUserRole()  annotations=['PatchMapping', 'PreAuthorize']
  [OK] L100 deleteUser()  annotations=['DeleteMapping', 'PreAuthorize']

```

## 6. Observed Tooling Notes (`alams3c 1.0.0`)

* **Fixed (post-patch verified):** `AUTHZ-001` remediation text typo (`"Do notrely"`) reported resolved by user after inspecting initial re-run output.

* **Fixed (post-patch verified):** `AUTHZ-001` now tests both `B->A` and `A->B`, reporting resolved IDs (`GET /api/invoices/2 (B -> A)` and `GET /api/invoices/4 (A -> B)`) and all four hashes in `evidence.response`.

* **Fixed (post-patch verified):** `web.exposure` maps `EXP-ACT-INDEX` and `EXP-API-DOCS-V3` to `A02:2025` with consistent English output (`"Content validation matched"`). Minor cosmetic note: `"1 hosts checked"`.

* **Fixed (post-patch verified):** `code inventory` populates `qualifiedName` from qualified syntax or explicit imports (e.g., `org.springframework.boot.autoconfigure.SpringBootApplication`, `org.springframework.data.web.config.EnableSpringDataWebSupport`).

* Static `@PreAuthorize` check marked `InvoiceController.getInvoiceById()` (`L54`) as `[OK]` even when `InvoiceService.getInvoiceById()` bypassed ownership/tenant filtering — confirming static inventory must be paired with dynamic 2-account authorization checks.

## 7. Post-Patch `alams3c` Re-Verification (`2026-12-25`)

Runs executed after patching `AuthzMatrixChecker.java`, `SensitivePathChecker.java`, `JavaAstExtractor.java`, and `InventoryMarkdownWriter.java`:

- **`web.authz` (`workspace/a01-before-update/findings-web.authz.json`):**
  - `SUCCESS` — `1 operations tested, 2 candidate findings (HIGH: 2, 160 ms)`
  - Finding 1: `GET /api/invoices/2 (B -> A)` (`A->A: 200, 309 chars, sha256:6a54aafe`; `B->B: 200, 288 chars, sha256:3926b37a`; `A->B: 200, 288 chars, sha256:3926b37a`; `B->A: 200, 309 chars, sha256:6a54aafe`)
  - Finding 2: `GET /api/invoices/4 (A -> B)` (same 4-check response block)
- **`web.exposure` (`workspace/a01-before-update/findings-web.exposure.json`):**
  - `SUCCESS` — `1 hosts checked (34 paths per host), 2 findings (MEDIUM: 1, LOW: 1, 4,831 ms)`
  - Both `EXP-ACT-INDEX` and `EXP-API-DOCS-V3` tagged `"category" : "A02:2025"` with English descriptions and `"Content validation matched"`.
- **`code inventory` (`workspace/a01-inventory-update/code-inventory/20261225-130619/inventory.md`):**
  - `52` source files, `53` types, `155` methods, `25` constructors, `89` fields, `250` annotation usages, `0` diagnostics
  - Verified resolved annotation names in `inventory.md`: `org.springframework.boot.autoconfigure.SpringBootApplication`, `org.springframework.data.web.config.EnableSpringDataWebSupport`.
