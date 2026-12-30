# API5:2023 Broken Function Level Authorization (BFLA)
> Level: L3 | Status: verified (`BEFORE` on `vuln/api5-bfla-lab` vs `AFTER` on `main`, static + dynamic) | Tested version: Java 25.0.5, Spring Boot 4.x (`springboot-appsec-blueprint` `main` vs `vuln/api5-bfla-lab`), Spring Security method security (`@PreAuthorize`), `alams3c` 1.0.0

## 1. One-sentence core idea

BFLA occurs when an API fails to enforce role or permission checks on individual endpoints or HTTP methods, letting a lower-privileged authenticated user invoke administrative or restricted actions.

## 2. Root cause

- **Missing or inconsistent function-level checks:** APIs that rely only on authentication (`.anyRequest().authenticated()`) or check roles inconsistently across HTTP verbs (`GET` vs `PUT`/`PATCH`/`DELETE`) allow standard users to call privileged routes directly.
- **Filter-chain vs. method-security execution ordering (observed on `main`):** On `POST /api/users`, `@PreAuthorize("hasRole('ADMIN')")` runs via Spring Security's method-level AOP interceptor **after** Spring MVC argument resolution (`@Valid @RequestBody`). As a result, an unprivileged `USER` sending an empty `{}` body receives `400 VALIDATION_FAILED` — disclosing required field names (`email`, `gender`, `password`) — before the `403 FORBIDDEN` authorization check executes.
- **Coupled service-layer helper risk (`main`):** `InvoiceService.isPrivilegedReader()` (lines 143–147) returns `true` for `ADMIN`, `MANAGER`, and `AUDITOR`. It is currently safe for write operations because `@PreAuthorize` on `PUT /api/invoices/{id}` and `PATCH /api/invoices/{id}/pay` excludes `AUDITOR`, but any future controller refactor that drops or loosens that annotation would grant `AUDITOR` write access.

## 3. How the attack works (prerequisites, impact)

- **Prerequisites:** Any valid low-privilege JWT (tested with `userlab@updateemail.test`, `id=2`, `tenant_id=3`, `role=USER`), plus knowledge or discovery of administrative endpoints (`DELETE /api/invoices/{id}`, `PATCH /api/users/{id}/role`, `GET /api/users`, `POST /api/users`).
- **Impact (if unprotected):** Privilege escalation (`PATCH /api/users/{id}/role`), unauthorized user enumeration (`GET /api/users`), unauthorized account provisioning (`POST /api/users`), or destructive deletion (`DELETE /api/invoices/{id}`).
- **Impact (observed `400`-before-`403` ordering on `main`):** An unauthorized `USER` cannot create users (a valid payload returns `403 FORBIDDEN`), **but** sending an invalid body `{}` reveals required DTO fields (`email`, `gender`, `password`) and confirms the route exists and binds JSON validation rules.

## 4. Authorization matrix (`main`, 16 endpoints)

Extracted from `alams3c code inventory` (`inventory.json`):

| Controller | Line | Method & Route | `@PreAuthorize` |
| --- | --- | --- | --- |
| `AuthController` | L41 | `POST /api/auth/login` | `MISSING` (expected: `permitAll()` in `SecurityConfig.java`) |
| `InvoiceController` | L31 | `POST /api/invoices` | `hasAnyRole('ADMIN', 'MANAGER', 'USER')` |
| `InvoiceController` | L46 | `GET /api/invoices` | `hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')` |
| `InvoiceController` | L54 | `GET /api/invoices/{id}` | `hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')` |
| `InvoiceController` | L62 | `GET /api/invoices/summary` | `hasAnyRole('ADMIN', 'MANAGER', 'AUDITOR', 'USER')` |
| `InvoiceController` | L68 | `PUT /api/invoices/{id}` | `hasAnyRole('ADMIN', 'MANAGER', 'USER')` |
| `InvoiceController` | L77 | `PATCH /api/invoices/{id}/pay` | `hasAnyRole('ADMIN', 'MANAGER', 'USER')` |
| `InvoiceController` | L85 | `DELETE /api/invoices/{id}` | `hasRole('ADMIN')` |
| `UserController` | L30 | `POST /api/users` | `hasRole('ADMIN')` |
| `UserController` | L45 | `GET /api/users` | `hasAnyRole('ADMIN', 'AUDITOR')` |
| `UserController` | L53 | `GET /api/users/{id}` | `@authz.canAccessUser(#id, authentication)` |
| `UserController` | L61 | `PATCH /api/users/{id}` | `@authz.canUpdateUser(#id, authentication)` |
| `UserController` | L70 | `PATCH /api/users/me/password` | `isAuthenticated()` |
| `UserController` | L81 | `PATCH /api/users/me/email` | `isAuthenticated()` |
| `UserController` | L91 | `PATCH /api/users/{id}/role` | `hasRole('ADMIN')` |
| `UserController` | L100 | `DELETE /api/users/{id}` | `hasRole('ADMIN')` |

## 5. Defense and trade-offs

- **Deny-by-default baseline (`SecurityConfig.java`):** Only `/api/auth/login`, `/actuator/health`, `/v3/api-docs/**`, and static assets are permitted anonymously; all other requests hit `.anyRequest().authenticated()`.
- **Explicit method-level authorization (`@PreAuthorize`):** All 15 authenticated controller endpoints declare explicit role or SpEL authorization rules.
- **Recommended hardening — enforce coarse role gates in `SecurityFilterChain`:** Adding URL/method matchers *before* `DispatcherServlet` ensures unauthorized callers receive `403 FORBIDDEN` immediately without triggering `@Valid` or leaking DTO validation errors:

```java
// Recommended addition in SecurityConfig.java (defense-in-depth)
.requestMatchers(HttpMethod.POST, "/api/users").hasRole("ADMIN")
.requestMatchers(HttpMethod.GET, "/api/users").hasAnyRole("ADMIN", "AUDITOR")
.requestMatchers(HttpMethod.PATCH, "/api/users/*/role").hasRole("ADMIN")
.requestMatchers(HttpMethod.DELETE, "/api/users/*").hasRole("ADMIN")
.requestMatchers(HttpMethod.DELETE, "/api/invoices/*").hasRole("ADMIN")
```

- **Trade-off — roles vs. fine-grained permissions:** Keeping `hasRole`/`hasAnyRole` matches the small 4-role model (`ADMIN`, `MANAGER`, `AUDITOR`, `USER`) and is easy to audit in a single table. Duplicating rules in both `SecurityFilterChain` and `@PreAuthorize` closes the `400`-before-`403` gap, at the cost of updating two places when routes or role matrices change.
- **Service-layer coupling:** Document or split `InvoiceService.isPrivilegedReader()` so read helpers are never accidentally reused for future write paths that forget `@PreAuthorize`.

## 6. Proof tests (`main`)

### Prerequisites & fixtures
- `springboot-appsec-blueprint` (`main`) running locally at `http://127.0.0.1:8080`.
- Low-privilege JWT in `$ALAMS3C_USER_A_TOKEN` for `userlab@updateemail.test` (`id=2`, `tenant_id=3`, `role=USER`, token length `261` during test run; password never stored in notes).
- Local unstaged `alams3c/test-lab/scope-local.txt` (`127.0.0.1`).

### Step 1 — Automated header-bypass check (`alams3c web authz-headers`)
```bash
java -jar target/alams3c.jar web authz-headers \
  --url http://127.0.0.1:8080/api/invoices/2 \
  --scope test-lab/scope-local.txt \
  --workspace workspace/api5-authz-headers
```

### Step 2 — Manual `USER` → `ADMIN` / `AUDITOR` function-level checks
```bash
# DELETE /api/invoices/2 (ADMIN only -> expect 403)
curl -s -o /dev/null -w "%{http_code}\n" -X DELETE http://127.0.0.1:8080/api/invoices/2 \
  -H "Authorization: Bearer $ALAMS3C_USER_A_TOKEN"

# PATCH /api/users/2/role (ADMIN only -> expect 403)
curl -s -o /dev/null -w "%{http_code}\n" -X PATCH http://127.0.0.1:8080/api/users/2/role \
  -H "Authorization: Bearer $ALAMS3C_USER_A_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"role":"ADMIN"}'

# GET /api/users (ADMIN/AUDITOR only -> expect 403)
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/api/users \
  -H "Authorization: Bearer $ALAMS3C_USER_A_TOKEN"

# POST /api/users with empty body (demonstrates 400 validation disclosure before 403)
curl -sS -X POST http://127.0.0.1:8080/api/users \
  -H "Authorization: Bearer $ALAMS3C_USER_A_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}'

# POST /api/users with valid synthetic body (confirms @PreAuthorize blocks with 403)
curl -sS -w "\nHTTP_STATUS=%{http_code}\n" -X POST http://127.0.0.1:8080/api/users \
  -H "Authorization: Bearer $ALAMS3C_USER_A_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"bfla.probe@lab.test","password":"<LAB_PASSWORD>","gender":"MALE"}'
```

## 7. Observed results

See [evidence.md](evidence.md) for exact HTTP responses, `traceId` values, and scanner output.

| Check | Endpoint | Input / Actor | Observed Status | Assessment |
| --- | --- | --- | --- | --- |
| Header bypass (`alams3c`) | `GET /api/invoices/2` | Unauthenticated + bypass headers | `0 Findings` (`7 items`, `182 ms`) | Pass (`SUCCESS`) |
| Role check | `DELETE /api/invoices/2` | `USER` (`id=2`) | `403` | Pass |
| Role check | `PATCH /api/users/2/role` | `USER` (`id=2`), `{"role":"ADMIN"}` | `403` | Pass |
| Role check (`AFTER`, `main`) | `GET /api/users` | `USER` (`id=2`) | `403` | Pass |
| Role check (`BEFORE`, `vuln/api5-bfla-lab`) | `GET /api/users` | `USER` (`id=2`) | `200` (`dict`, `count=3`) | Vulnerable reproduced |
| Static inventory (`BEFORE`, `vuln/api5-bfla-lab`) | `UserController.getUsers()` (`L45`) | `alams3c code inventory` | `MISSING (cek filter-chain)` | Detected statically |
| Role-matrix scan (`BEFORE`, `vuln/api5-bfla-lab`) | `GET /api/users` | `alams3c web bfla` (`ADMIN`, `AUDITOR`, `USER`) | `BFLA-001` (`HIGH`, `CWE-863`, `149 ms`) | Detected dynamically |
| Validation ordering | `POST /api/users` | `USER` (`id=2`), `{}` | `400 VALIDATION_FAILED` | Minor defense-in-depth gap (discloses required fields) |
| Role check (valid body) | `POST /api/users` | `USER` (`id=2`), valid synthetic JSON | `403 FORBIDDEN` | Pass |

## 8. Detection

- **Inventory / static review (`alams3c code inventory`):** Caught the planted `BEFORE` bug directly — `UserController.java L 45 getUsers(): GetMapping() => MISSING (cek filter-chain)` on `vuln/api5-bfla-lab`, versus `PreAuthorize("hasAnyRole('ADMIN', 'AUDITOR')")` on `main`.
- **Dynamic role-matrix detection (`alams3c web bfla`):** A new `web.bfla` module was added to `alams3c` and verified against `vuln/api5-bfla-lab` (`GET /api/users`, `allowed_roles: [ADMIN, AUDITOR]`), flagging `BFLA-001` (`HIGH`, `MEDIUM` confidence, `CWE-863`) in `149 ms` when `USER` received `200`.
- **Automated header-bypass test:** Run `alams3c web authz-headers` against protected endpoints to detect `HDR1`–`HDR3` header-trust issues.
- **Negative authorization probes:** Always test restricted endpoints with **both** malformed and schema-valid payloads so `@Valid` `400` responses do not mask missing or broken authorization checks.

## 9. Scope limitations & honest gaps

- **Read-only `BEFORE` reproduction:** `vuln/api5-bfla-lab` reproduced BFLA safely on `GET /api/users` (read-only) rather than mutating fixtures on `DELETE /api/invoices/{id}`.
- **Not yet tested:**
  - `AUDITOR` calling `PUT /api/invoices/{id}` or `PATCH /api/invoices/{id}/pay` dynamically (currently verified statically only via `@PreAuthorize`).
  - `DELETE /api/users/{id}` dynamically as `USER`.
  - Reverse-proxy URL-rewrite headers (`X-Original-URL` / `X-Rewrite-URL`) against a real proxy layer (planned for Blok 2 / PortSwigger labs).

## 10. Official references

- OWASP API Security Top 10:2023 — API5:2023 Broken Function Level Authorization: `https://api-security.owasp.org/editions/2023/en/0x11-t10/`
- Spring Security Method Security (`@PreAuthorize`): standard Spring Security documentation (`unverified` live URL in this note).

## 11. License

CC BY 4.0, see [LICENSE](../../LICENSE).
