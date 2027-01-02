# API9:2023 Evidence Log

**Audit date:** `2027-01-02`
**Maturity level:** `L2` (static inventory reconciliation and configuration/spec drift audit)
**Repo 1:** `springboot-appsec-blueprint` (`main`)
**Repo 2:** `alams3c` (`code inventory` + local `test-lab/` OpenAPI fixture check)

## 1. Static Inventory Run (`alams3c code inventory`)

* **Generated:** `2027-01-02T16:10:42.753766236Z`
* **Queries:** `12`
* **Matches:** `277`
* **Truncated:** `false`
* **Project:** `/home/squi7/portfolio/springboot-appsec-blueprint`

Scanner diagnostics recorded honestly (Repo 2 tooling polish items, not Repo 1 vulnerabilities):

* `Could not read data/profile-photos/85004f1b-0154-4966-9e8c-766ed5bc26f5.jpg: Input length = 1`
* `Could not read data/profile-photos/d475feca-5eab-4e97-a3be-9143d09511a9.jpg: Input length = 1`
* `Could not read data/profile-photos/fd1bc072-4f9b-4a10-a43f-3c596846118e.jpg: Input length = 1`
* `Skipped oversized file (>2 MB): workspace/code-inventory/20270102-123431/inventory.json`
* `Skipped oversized file (>2 MB): workspace/code-inventory/20270102-161042/inventory.json`

## 2. Mapped Endpoint Inventory (21 Active Routes)

| Controller | Base Path | Method & Path | Source Line | Notes |
| --- | --- | --- | --- | --- |
| `AuthController` | `/api/auth` | `POST /login` | `AuthController.java:46` | `permitAll()` in `SecurityConfig.java:66` |
| `AuthController` | `/api/auth` | `POST /logout` | `AuthController.java:72` | Calls `user.revokeTokens()` (`line 77`) |
| `InvoiceController` | `/api/invoices` | `POST /` | `InvoiceController.java:37` | `ADMIN`, `MANAGER`, `USER` |
| `InvoiceController` | `/api/invoices` | `GET /` | `InvoiceController.java:52` | Paginated (`size = 20, sort = "id"`) |
| `InvoiceController` | `/api/invoices` | `GET /{id}` | `InvoiceController.java:60` | `ADMIN`, `MANAGER`, `AUDITOR`, `USER` |
| `InvoiceController` | `/api/invoices` | `GET /{id}/pdf` | `InvoiceController.java:68` | New PDF endpoint (`PAID` only) |
| `InvoiceController` | `/api/invoices` | `GET /summary` | `InvoiceController.java:86` | `ADMIN`, `MANAGER`, `AUDITOR`, `USER` |
| `InvoiceController` | `/api/invoices` | `PUT /{id}` | `InvoiceController.java:92` | `ADMIN`, `MANAGER`, `USER` |
| `InvoiceController` | `/api/invoices` | `PATCH /{id}/pay` | `InvoiceController.java:101` | `ADMIN`, `MANAGER`, `USER` |
| `InvoiceController` | `/api/invoices` | `DELETE /{id}` | `InvoiceController.java:109` | `ADMIN` only |
| `UserController` | `/api/users` | `POST /` | `UserController.java:39` | `ADMIN` only |
| `UserController` | `/api/users` | `GET /` | `UserController.java:54` | `ADMIN`, `AUDITOR` |
| `UserController` | `/api/users` | `GET /{id}` | `UserController.java:62` | `@authz.canAccessUser` |
| `UserController` | `/api/users` | `PUT /me/photo` | `UserController.java:70` | New multipart photo upload (`isAuthenticated()`) |
| `UserController` | `/api/users` | `DELETE /me/photo` | `UserController.java:77` | New photo delete (`isAuthenticated()`) |
| `UserController` | `/api/users` | `GET /{id}/photo` | `UserController.java:84` | New photo fetch (`@authz.canAccessUser`) |
| `UserController` | `/api/users` | `PATCH /{id}` | `UserController.java:98` | `@authz.canUpdateUser` |
| `UserController` | `/api/users` | `PATCH /me/password` | `UserController.java:107` | `isAuthenticated()` |
| `UserController` | `/api/users` | `PATCH /me/email` | `UserController.java:118` | `isAuthenticated()` |
| `UserController` | `/api/users` | `PATCH /{id}/role` | `UserController.java:128` | `ADMIN` only |
| `UserController` | `/api/users` | `DELETE /{id}` | `UserController.java:137` | `ADMIN` only |

No `/api/v1`, `/api/v2`, `@Deprecated`, or debug/internal controller routes appeared in the scan output.

## 3. Configuration & Environment Isolation Evidence

| File | Verified Setting | Line(s) | Assessment |
| --- | --- | --- | --- |
| `application.properties` | `management.endpoints.web.exposure.include=health` | `24` | Minimal Actuator exposure |
| `application.properties` | `management.endpoint.health.show-details=never` | `25` | Prevents internal health detail leakage |
| `application.properties` | `springdoc.api-docs.enabled=false` | `47` | OpenAPI docs disabled by default |
| `application.properties` | `DB_URL`, `DB_USER`, `DB_PASSWORD`, `JWT_*`, `APP_DATA_KEY_BASE64` | `5-7, 38-43` | Environment-sourced, no hardcoded prod secrets |
| `application-dev.properties` | `springdoc.api-docs.enabled=true` | `1` | OpenAPI enabled only in `dev` |
| `application-prod.properties` | `logging.level.root=INFO`, `logging.level.org.springframework.security=INFO`, `server.forward-headers-strategy=framework`, `server.ssl.enabled-protocols=TLSv1.2,TLSv1.3`, `logging.structured.format.console=logstash` | full file (`202` bytes) | No `springdoc` or Actuator override; inherits safe defaults (minor note: missing trailing newline) |
| `application-test.properties` | `jdbc:postgresql://127.0.0.1:5434/appsec_test`, `enterprise-appsec-lab-test`, `./target/test-profile-photos` | `2, 7-8, 19` | Isolated test DB, JWT claims, and file storage |
| `logback-spring.xml` | `dev` (`TRACE`/`DEBUG`), `test` (`WARN`), `prod,default` (`INFO`) | `10-36` | Debug/SQL logging confined to `dev` |
| `SecurityConfig.java` | `.requestMatchers("/api/auth/login", "/actuator/health", "/v3/api-docs/**").permitAll()` | `66` | Minor defense-in-depth gap: `/v3/api-docs/**` permitAll is not gated by profile/property |

## 4. OpenAPI Specification & Drift Check

### Repo 1 (`springboot-appsec-blueprint`)

* Command: `find . -maxdepth 4 \( -iname "*openapi*" -o -iname "*swagger*" \) -not -path "./.git/*" -not -path "./workspace/*"`
* Result: **0 files** (no static OpenAPI/Swagger file committed in Repo 1).

### Repo 2 (`alams3c/test-lab/` — local DAST fixtures)

7 OpenAPI YAML files present:

* `./test-lab/authz-openapi.yaml`
* `./test-lab/bfla-openapi.yaml`
* `./test-lab/bfla-user-controller-openapi.yaml`
* `./test-lab/enterprise-invoices-openapi.yaml`
* `./test-lab/enterprise-users-openapi.yaml`
* `./test-lab/mass-assignment-openapi.yaml`
* `./test-lab/openapi.yaml`

Routes listed in `test-lab/openapi.yaml`:

* `GET /api/invoices` (lines `8-9`)
* `GET /api/users` (lines `26-27`)
* `GET /api/invoices/{id}` (lines `44-45`)
* `GET /api/users/{id}` (lines `55-56`)
* `GET /api/lab/invoices/search` (lines `66-67`) — **stale relative to `main`** (isolated lab route)

Drift summary vs `main` (`21` active routes): **`17` live routes absent** from `test-lab/openapi.yaml` (including all 4 newly added photo/PDF routes), and **`1` stale lab route present** (`GET /api/lab/invoices/search`).

## 5. Remediation Status

* Status: **`L2` audit complete** (no code modified on `main`).
* Follow-ups captured in `README.md` under **Fix** and tracked in Repo 2 polish checklist.
