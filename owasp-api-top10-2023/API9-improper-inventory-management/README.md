# API9:2023 Improper Inventory Management

**Maturity level:** `L2` (static route/config inventory reconciliation and documentation-drift audit; no application code modified in this pass).
**Evidence log:** [evidence.md](evidence.md)

## Core idea (in my own words)

API9:2023 occurs when an organization exposes API hosts, versions, debug routes, or undocumented endpoints that are missing from its maintained inventory, or when API documentation drifts from what actually runs in production. Shadow, zombie, and orphaned endpoints frequently bypass updated security controls, monitoring, or deprecation workflows. For a single-service Spring Boot lab, preventing API9:2023 means reconciling every mapped controller route against security rules, environment profiles, and OpenAPI specifications, keeping documentation and operational endpoints disabled by default outside development, and documenting ownership and lifecycle boundaries honestly.

## Code example

Running `alams3c code inventory` with a `12`-query `API9` search config (`277` matches, `Truncated: false`, `2027-01-02T16:10:42.753766236Z`) reconciled **21 active HTTP endpoints** across 3 controllers in `springboot-appsec-blueprint` (`main`), with zero legacy version prefixes (`/v1`, `/v2`), zero `@Deprecated` handlers, and zero debug/internal controllers:

* **`AuthController` (`/api/auth`) — 2 endpoints:** `POST /login` (line `46`), `POST /logout` (line `72`, calling `user.revokeTokens()`).
* **`InvoiceController` (`/api/invoices`) — 8 endpoints:** `POST /` (`37`), `GET /` (`52`), `GET /{id}` (`60`), `GET /{id}/pdf` (`68`), `GET /summary` (`86`), `PUT /{id}` (`92`), `PATCH /{id}/pay` (`101`), `DELETE /{id}` (`109`).
* **`UserController` (`/api/users`) — 11 endpoints:** `POST /` (`39`), `GET /` (`54`), `GET /{id}` (`62`), `PUT /me/photo` (`70`), `DELETE /me/photo` (`77`), `GET /{id}/photo` (`84`), `PATCH /{id}` (`98`), `PATCH /me/password` (`107`), `PATCH /me/email` (`118`), `PATCH /{id}/role` (`128`), `DELETE /{id}` (`137`).

Controls already verified on `main`:

* **OpenAPI / Springdoc default-off:** `application.properties:47` sets `springdoc.api-docs.enabled=false`, while `application-dev.properties:1` enables it (`true`) only for the `dev` profile.
* **Minimal Actuator exposure:** `application.properties:24-25` exposes only `health` with `show-details=never`, matching `SecurityConfig.java:66`.
* **Environment separation:** `application-prod.properties` (`202` bytes) enforces `INFO` logging (root and `org.springframework.security`), `server.forward-headers-strategy=framework`, `TLSv1.2,TLSv1.3`, and `logstash` structured console logs without overriding `springdoc` or Actuator defaults. `application-test.properties` isolates the test database (`127.0.0.1:5434/appsec_test`), JWT issuer/audience (`enterprise-appsec-lab-test`, `enterprise-appsec-lab-test-api`), and photo storage directory (`./target/test-profile-photos`). `logback-spring.xml` restricts `TRACE`/`DEBUG` SQL and security logging to `dev`.

Concrete `L2` gaps and drift identified:

```java
// SecurityConfig.java:66 — /v3/api-docs/** remains in permitAll() regardless of active profile
.requestMatchers("/api/auth/login", "/actuator/health", "/v3/api-docs/**").permitAll()
```

1. **Unconditional `permitAll()` rule for `/v3/api-docs/**` (`SecurityConfig.java:66`):** Although `springdoc.api-docs.enabled=false` prevents the endpoint from being served outside `dev`, gating the `permitAll()` rule behind the same property/profile provides stronger defense-in-depth.
2. **No committed OpenAPI spec in Repo 1:** `springboot-appsec-blueprint` contains zero checked-in OpenAPI/Swagger files; specification exists only dynamically under the `dev` profile.
3. **Two-way lab fixture drift in Repo 2 (`alams3c/test-lab/`):** Local DAST fixtures are split across `7` OpenAPI YAML files. `test-lab/openapi.yaml` lists only `5` operations (`GET /api/invoices`, `GET /api/users`, `GET /api/invoices/{id}`, `GET /api/users/{id}`, and `GET /api/lab/invoices/search` at lines `66-67`): `17` live `main` endpoints are missing (including the 4 newly added photo/PDF endpoints), and `GET /api/lab/invoices/search` is stale relative to `main` (it belongs to the isolated `vuln/a05-injection` scenario). Because `test-lab/` is a gitignored local test fixture rather than a production API gateway spec, this represents lab-fixture drift rather than a production exposure.
4. **No formal API catalog metadata:** Ownership, lifecycle status, criticality, data classification, and deprecation windows are not tracked in a dedicated repository manifest (expected for a single-service lab, documented honestly).

## Fix

Recommended hardening steps (deferred from this `L2` pass):

1. Gate `"/v3/api-docs/**"` in `SecurityConfig.java:66` behind `@Value("${springdoc.api-docs.enabled:false}")` or a `dev`-profile security matcher so authorization config matches endpoint exposure.
2. Export and commit a versioned OpenAPI artifact in Repo 1 (or generate it in CI) and verify route parity against Spring MVC mappings.
3. Separate or label `alams3c/test-lab/` OpenAPI fixtures clearly by target branch (`main` vs `vuln/*`) so stale lab routes are never mistaken for active `main` endpoints.
4. Add a lightweight `API-INVENTORY.md` or catalog table recording owner, auth requirement, data classification, and lifecycle status per controller group.

## Scope boundaries

* No live reverse-proxy/ingress, DNS, or cloud API gateway deployment exists for this local lab.
* No application code was modified in this `L2` documentation pass.
* Scanner signal-to-noise notes for `alams3c` (`workspace/**` artifacts scanned, binary `.jpg` read errors, and broad frontend regex matches) are tracked separately as Repo 2 tooling polish.

## References

* [OWASP API Security Top 10:2023 — API9:2023 Improper Inventory Management](https://api-security.owasp.org/editions/2023/en/0x11-t10/)
* Companion lab: `springboot-appsec-blueprint` (`AuthController`, `InvoiceController`, `UserController`, `SecurityConfig`, `application.properties`, `application-dev.properties`, `application-prod.properties`, `application-test.properties`, `logback-spring.xml`)
* Companion scanner: `alams3c` (`code inventory --search-config` -> `search-results.md`, `2027-01-02T16:10:42.753766236Z`; `test-lab/*.yaml` fixture audit)
