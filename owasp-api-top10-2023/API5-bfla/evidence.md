# API5:2023 Evidence Log

All runs performed on `2026-12-26` against local `springboot-appsec-blueprint` (`main`) at `http://127.0.0.1:8080`. Tokens, passwords, and `.env` values are intentionally omitted.

## 1. Test identity & environment

* Target: `http://127.0.0.1:8080` (`springboot-appsec-blueprint`, branch `main`)

* Caller identity: `userlab@updateemail.test` (`id=2`, `tenant_id=3`, `role=USER`, synthetic lab account)

* Token acquisition: `POST /api/auth/login` → `TOKEN_A len=261` (value redacted)

* Scope file: `test-lab/scope-local.txt` (local, unstaged)

## 2. `alams3c web authz-headers` (`GET /api/invoices/2`)

Command:

```
java -jar target/alams3c.jar web authz-headers \
  --url http://127.0.0.1:8080/api/invoices/2 \
  --scope test-lab/scope-local.txt \
  --workspace workspace/api5-authz-headers


```

Output:

```
Results folder: /home/squi7/portfolio/alams3c/workspace/api5-authz-headers
Dec 26, 2026 7:55:31 AM io.github.alamnur7.alams3c.core.module.ModuleRegistry run
INFO: Modul web.authz-headers: SUCCESS (7 item, 0 temuan, 182 ms)
[SUCCESS] web.authz-headers: - (7 item, 0 Findings)
No findings.
JSON report: /home/squi7/portfolio/alams3c/workspace/api5-authz-headers/findings-web.authz-headers.json


```

Result: `SUCCESS` (`7 items`, `0 Findings`, `182 ms`).

## 3. Manual BFLA checks (`USER` → `ADMIN` / `AUDITOR` endpoints)

### `DELETE /api/invoices/2` (`@PreAuthorize("hasRole('ADMIN')")`)

```
=== USER -> DELETE /api/invoices/2 ===
403


```

### `PATCH /api/users/2/role` (`@PreAuthorize("hasRole('ADMIN')")`, body `{"role":"ADMIN"}`)

```
=== USER -> PATCH /api/users/2/role ===
403


```

### `GET /api/users` (`@PreAuthorize("hasAnyRole('ADMIN', 'AUDITOR')")`)

```
=== USER -> GET /api/users ===
403


```

### `POST /api/users` with empty body `{}` (`@Valid` runs before `@PreAuthorize`)

```
{"timestamp":"2026-12-26T13:58:23.551128007Z","status":400,"code":"VALIDATION_FAILED","message":"Input tidak valid","path":"/api/users","traceId":"f1b78883-5727-41aa-8710-dbb4aab5f1a7","issues":[{"field":"email","message":"Email is required"},{"field":"gender","message":"Gender is required"},{"field":"password","message":"Password is required"}]}


```

Observed status: `400`. Required fields disclosed to an unauthorized `USER` caller: `email`, `gender`, `password`.

### `POST /api/users` with valid synthetic body

Request payload used synthetic non-real values (`bfla.probe@lab.test`, `gender: "MALE"`, dummy password redacted).

```
{"timestamp":"2026-12-26T13:59:16.523480653Z","status":403,"code":"FORBIDDEN","message":"Akses ditolak","path":"/api/users","traceId":"eb511c4b-c5cf-40cd-b7a8-25b609d75ddc","issues":[]}


```

Observed status: `403`. Function-level authorization blocked the request once argument validation passed.

## 4. Static `@PreAuthorize` inventory extract (`inventory.json`)

* `AuthController.java`: `L41 login()` `PostMapping("/login")` → `MISSING` (public via `SecurityConfig.java`).

* `InvoiceController.java`:

  * `L31 createInvoice()`: `PostMapping()` → `PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'USER')")`

  * `L46 getInvoices()`: `GetMapping()` → `PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')")`

  * `L54 getInvoiceById()`: `GetMapping("/{id}")` → `PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')")`

  * `L62 getSummary()`: `GetMapping("/summary")` → `PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')")`

  * `L68 updateInvoice()`: `PutMapping("/{id}")` → `PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'USER')")`

  * `L77 payInvoice()`: `PatchMapping("/{id}/pay")` → `PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'USER')")`

  * `L85 deleteInvoice()`: `DeleteMapping("/{id}")` → `PreAuthorize("hasRole('ADMIN')")`

* `UserController.java`:

  * `L30 createUser()`: `PostMapping()` → `PreAuthorize("hasRole('ADMIN')")`

  * `L45 getUsers()`: `GetMapping()` → `PreAuthorize("hasAnyRole('ADMIN', 'AUDITOR')")`

  * `L53 getUserById()`: `GetMapping("/{id}")` → `PreAuthorize("@authz.canAccessUser(#id, authentication)")`

  * `L61 updateUser()`: `PatchMapping("/{id}")` → `PreAuthorize("@authz.canUpdateUser(#id, authentication)")`

  * `L70 changeMyPassword()`: `PatchMapping("/me/password")` → `PreAuthorize("isAuthenticated()")`

  * `L81 changeMyEmail()`: `PatchMapping("/me/email")` → `PreAuthorize("isAuthenticated()")`

  * `L91 updateUserRole()`: `PatchMapping("/{id}/role")` → `PreAuthorize("hasRole('ADMIN')")`

  * `L100 deleteUser()`: `DeleteMapping("/{id}")` → `PreAuthorize("hasRole('ADMIN')")`

## 5. Vulnerable `BEFORE` reproduction (`vuln/api5-bfla-lab`)

Planted change: commented out `@PreAuthorize("hasAnyRole('ADMIN', 'AUDITOR')")` on `UserController.getUsers()` (`L45`) so the route fell back to `.anyRequest().authenticated()` in `SecurityConfig.java`.

### Dynamic check (`USER` → `GET /api/users`)

```
=== BEFORE: USER -> GET /api/users (expected vuln: 200) ===
HTTP_STATUS=200
type= dict count= 3

```

Compare with `main` (`AFTER`): `403`.

### Static check (`alams3c code inventory` on `vuln/api5-bfla-lab`)

```
=== AuthController.java ===
  L 41 login(): PostMapping("/login")  =>  MISSING (cek filter-chain)

=== InvoiceController.java ===
  L 31 createInvoice(): PostMapping()  =>  PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'USER')")
  L 46 getInvoices(): GetMapping()  =>  PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')")
  L 54 getInvoiceById(): GetMapping("/{id}")  =>  PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')")
  L 62 getSummary(): GetMapping("/summary")  =>  PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')")
  L 68 updateInvoice(): PutMapping("/{id}")  =>  PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'USER')")
  L 77 payInvoice(): PatchMapping("/{id}/pay")  =>  PreAuthorize("hasAnyRole('ADMIN', 'MANAGER', 'USER')")
  L 85 deleteInvoice(): DeleteMapping("/{id}")  =>  PreAuthorize("hasRole('ADMIN')")

=== UserController.java ===
  L 30 createUser(): PostMapping()  =>  PreAuthorize("hasRole('ADMIN')")
  L 45 getUsers(): GetMapping()  =>  MISSING (cek filter-chain)
  L 54 getUserById(): GetMapping("/{id}")  =>  PreAuthorize("@authz.canAccessUser(#id, authentication)")
  L 62 updateUser(): PatchMapping("/{id}")  =>  PreAuthorize("@authz.canUpdateUser(#id, authentication)")
  L 71 changeMyPassword(): PatchMapping("/me/password")  =>  PreAuthorize("isAuthenticated()")
  L 82 changeMyEmail(): PatchMapping("/me/email")  =>  PreAuthorize("isAuthenticated()")
  L 92 updateUserRole(): PatchMapping("/{id}/role")  =>  PreAuthorize("hasRole('ADMIN')")
  L101 deleteUser(): DeleteMapping("/{id}")  =>  PreAuthorize("hasRole('ADMIN')")

```
## 6. Automated dynamic detection (`alams3c web bfla` on `vuln/api5-bfla-lab`)

Config (`test-lab/bfla-user-controller-local.yml`, unstaged, tokens via env vars):
- `ADMIN` (`ALAMS3C_ADMIN_TOKEN`), `AUDITOR` (`ALAMS3C_AUDITOR_TOKEN`), `USER` (`ALAMS3C_USER_TOKEN`)
- Target: `GET /api/users`, `allowed_roles: [ADMIN, AUDITOR]`, `allow_write_tests: false`

Command:
```bash
java -jar target/alams3c.jar web bfla   --base-url http://127.0.0.1:8080   --spec test-lab/bfla-user-controller-openapi.yaml   --test-config test-lab/bfla-user-controller-local.yml   --scope test-lab/scope-local.txt   --workspace workspace/bfla-user-controller
```

Output summary:
```text
INFO: Module web.bfla: SUCCESS (3 items, 1 findings, 149 ms)
[SUCCESS] web.bfla: 3 role/operation checks; 1 candidate findings (3 item, 1 Findings)
CRITICAL: 0 | HIGH: 1 | MEDIUM: 0 | LOW: 0 | INFO: 0
```

Finding (`findings-web.bfla.json`):
- `ruleId`: `BFLA-001`
- `title`: `Role is allowed to access a function it should not use`
- `severity`: `HIGH` | `confidence`: `MEDIUM`
- `category`: `API5:2023 - Broken Function Level Authorization`
- `cwe`: `CWE-863`
- `location`: `GET /api/users`
- `evidence.response`: `role=USER; account=user; status=200; allowed_roles=[AUDITOR, ADMIN]`
