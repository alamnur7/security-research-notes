# A02:2025 Security Misconfiguration (also covers API8:2023)
> Level: L3 | Status: verified (`BEFORE` on `vuln/a02-misconfig-lab` vs `AFTER` on `main` for CSP header & CORS; baseline audit for Actuator, OpenAPI, secrets, static review) | Tested version: Java 25.0.5, Spring Boot 4.x (`springboot-appsec-blueprint` `main` vs `vuln/a02-misconfig-lab`), Spring Security, `alams3c` 1.0.0, Semgrep 1.188.0

## 1. One-sentence core idea

Security misconfiguration happens when built-in security controls across the framework, server, API gateway, or container are left at unsafe defaults, overly permissive settings, or drift across environments — exposing internal endpoints, headers, CORS access, or secrets without requiring a zero-day exploit.

## 2. Root cause

- **Disabled or missing browser security headers:** Commenting out `.headers(headers -> headers.contentSecurityPolicy(...))` removes `Content-Security-Policy` from HTTP responses, weakening defense-in-depth against XSS and resource-loading abuses.
- **Overly permissive CORS configuration:** Replacing an explicit `allowedOrigins` allowlist with `allowedOriginPatterns(List.of("*"))` alongside `allowCredentials(true)` causes Spring Security to reflect arbitrary origins (including `null`) with credentials enabled.
- **Unrestricted dev/documentation endpoints and drift:** Leaving OpenAPI docs (`/v3/api-docs/**`), Actuator endpoints, or dev profiles enabled outside local development expands attack surface across environments.

## 3. How the attack works (prerequisites, impact)

- **Missing CSP (`HDR-010`, `CWE-693`):** If an XSS or HTML injection flaw exists anywhere in the UI, the lack of `Content-Security-Policy` removes browser-level script-source restrictions.
- **Permissive CORS (`CORS-001`, `CORS-005`, `CWE-942`):** When a server reflects an untrusted `Origin` (or `null` from a sandboxed iframe/local document) into `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials: true`, malicious cross-origin sites can issue authenticated browser requests and read responses intended only for the user's session.
- **OpenAPI exposure (`EXP-API-DOCS-V3`, `LOW`):** Exposes route inventory and request/response schemas anonymously (`OpenAPI 3.1.0`, `9955 chars`), reducing reconnaissance effort for attackers.

## 4. Vulnerable code

Planted on isolated local branch `vuln/a02-misconfig-lab` in `springboot-appsec-blueprint` (`main` remains clean):

### 4.1 Disabled `Content-Security-Policy` (`SecurityConfig.java`)
```java
//.headers(headers -> headers
//        .contentSecurityPolicy(csp -> csp
//                .policyDirectives("default-src 'self'; script-src 'self'; style-src 'self'"))
//)
```

### 4.2 Permissive CORS (`SecurityConfig.java`, `CorsConfigurationSource`)
```java
// VULN LAB (A02 / API8 - CORS Misconfiguration): arbitrary origin reflection + credentials
config.setAllowedOriginPatterns(List.of("*"));
config.setAllowCredentials(true);
// config.setAllowedOrigins(allowedOrigins);
```

*(Note: `source.registerCorsConfiguration("/api/**", config);` scopes CORS strictly to `/api/**`, and `config.setAllowedMethods(...)` excludes `HEAD`.)*

## 5. Fix and trade-offs

- **Explicit CSP & security headers (`main`):** Restore `.headers(headers -> headers.contentSecurityPolicy(...))` with `default-src 'self'; script-src 'self'; style-src 'self'`. Default Spring Security already emits `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-cache, no-store, max-age=0, must-revalidate`, and `X-XSS-Protection: 0`.
- **Additional modern browser headers (recommended hardening):** Add `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, and enforce `Strict-Transport-Security` (HSTS) at the HTTPS/reverse-proxy edge.
- **Strict CORS allowlist (`main`):** Keep `config.setAllowedOrigins(allowedOrigins)` driven by environment variable `CORS_ORIGINS` without `setAllowedOriginPatterns(List.of("*"))` or unnecessary `allowCredentials(true)`.
  - *Trade-off:* Explicit origin allowlists require updating env config whenever a new legitimate frontend origin is added, but completely eliminate arbitrary origin reflection.
- **Profile separation & Actuator hardening:** Keep `management.endpoints.web.exposure.include=health` and `show-details=never`, gate `/v3/api-docs/**` off in `prod` (`springdoc.api-docs.enabled=false`), and keep `.env` out of Git (`git ls-files .env` verified empty).

## 6. Proof tests (negative, regression)

```bash
# Security headers (AFTER on main vs BEFORE on vuln/a02-misconfig-lab)
java -jar target/alams3c.jar web headers \
  --input test-lab/web-alive-8080.txt \
  --scope test-lab/scope-local.txt \
  --workspace workspace/a02-headers-root

# CORS (must target /api/** via test-lab/web-alive.txt)
java -jar target/alams3c.jar web cors \
  --input test-lab/web-alive.txt \
  --scope test-lab/scope-local.txt \
  --workspace workspace/a02-cors-before

# Direct GET positive control for CORS (do not rely on HEAD / curl -sI)
curl -i -s -H "Origin: https://evil.example" http://127.0.0.1:8080/api/invoices

# Positive control for security headers
curl -sI http://127.0.0.1:8080/actuator/health

# Secrets scan & Git tracking check
git -C ~/portfolio/springboot-appsec-blueprint ls-files .env
java -jar target/alams3c.jar code secrets \
  --path ~/portfolio/springboot-appsec-blueprint \
  --workspace workspace/a02-secrets

# SAST & static inventory comparison on vuln/a02-misconfig-lab
java -jar target/alams3c.jar code sast \
  --path ~/portfolio/springboot-appsec-blueprint/src/main \
  --semgrep-config p/default \
  --workspace workspace/a02-sast-src

java -jar target/alams3c.jar code inventory \
  --path ~/portfolio/springboot-appsec-blueprint \
  --workspace workspace/a02-inventory-before
```

## 7. Detection and logging

### Detection comparison: SAST vs Inventory vs DAST (`vuln/a02-misconfig-lab`)

| Tool / Module | Scope | Result on `vuln/a02-misconfig-lab` | Caught CSP / CORS? |
| --- | --- | --- | --- |
| `alams3c code sast` (`semgrep 1.188.0`, `p/default`) | Full repo | `249` `MEDIUM` — `249/249` noise (`html.security.plaintext-http-link`) in ZAP HTML reports | No (`0` hits in `SecurityConfig.java`) |
| `alams3c code sast` (`semgrep 1.188.0`, `p/default`) | `src/main` only | `0` findings (`8,802 ms`) | No (generic ruleset lacks Spring DSL rules) |
| `alams3c code inventory` (`security-review.md`) | Full repo | `52` files, `1596` relationships (`-1` vs `1597` on `main`), `0` `SecurityConfig`/CORS/CSP hits | No (focused on `@PreAuthorize` context) |
| `alams3c web headers` (DAST) | `http://127.0.0.1:8080/` | `MEDIUM: 1 \| INFO: 4` (`244 ms`) | **Yes** (`HDR-010`, `CWE-693`) |
| `alams3c web cors` (DAST) | `test-lab/web-alive.txt` (`/api/invoices`) | **`HIGH: 2`** (`210 ms`) | **Yes** (`CORS-001`, `CORS-005`, `CWE-942`) |

### Logging & CI/CD recommendations
- Structured `ApiError` JSON responses already include `traceId` (matching `X-Request-Id` header) without leaking stack traces.
- Add default excludes (`docs/evidence`, `zap-report-*.html`, `target`, `.git`) to `alams3c code.sast` so generated scan artifacts do not drown out real SAST signal.
- In CI/CD, enforce profile separation (`dev` vs `prod`), fail builds if Actuator exposure equals `*`, and pair SCA (`code deps`), targeted SAST rules, container scanning (`Trivy`/`Grype`), and DAST (`web headers`, `web cors`).

## 8. Residual risk and edge cases

- **Local HTTP only:** HSTS, TLS cipher suites, reverse-proxy header forwarding, container hardening (non-root user, base image CVEs), and cloud IAM/storage policies are outside this local Spring Boot lab.
- **OpenAPI remains accessible locally:** `EXP-API-DOCS-V3` (`LOW`, `9955 chars`) is still open on `main` and should be gated off in production profiles.
- **Unverified manual line review:** The 6 `MEDIUM` `SEC-GENERIC-PROPERTY` matches from `code.secrets` (`.env:4`, `.env.example:4`, `AppUserDetails.java:28,32`, `UserService.java:39`, `static/js/app.js:156`) were triaged by file path/metadata only (raw lines intentionally omitted).
- **Scanner category labels:** `web.headers` and `web.cors` currently emit `"category": "A05:2021"` and can be updated to `"A02:2025"` for consistency.

## 9. Lab evidence

See [evidence.md](evidence.md) for complete command outputs, headers, JSON findings, and tool logs.

| Surface | `main` (`AFTER`) | `vuln/a02-misconfig-lab` (`BEFORE`) |
| --- | --- | --- |
| `web.headers` (`http://127.0.0.1:8080/`) | `INFO: 4` (`HDR-040`, `HDR-050`, `HDR-070`, `HDR-071`) | `MEDIUM: 1 \| INFO: 4` (+ `HDR-010`, `CWE-693`, `244 ms`) |
| `web.cors` (`/api/invoices`) | `0 findings` | **`HIGH: 2`** (`CORS-001`, `CORS-005`, `CWE-942`, `210 ms`) |
| `curl -i -s` (`GET /api/invoices`, `Origin: https://evil.example`) | *(verified via `web.cors` `0 findings`)* | `401` with `Access-Control-Allow-Origin: https://evil.example` & `Allow-Credentials: true` |
| `code.secrets` | `6` `MEDIUM` (`SEC-GENERIC-PROPERTY`); `.env` untracked in Git | — |
| `code.sast` (`semgrep p/default`) | — | Full repo: `249` ZAP HTML noise; `src/main`: `0 findings` |
| `code.inventory` (`security-review.md`) | `1597` relationships; `AuthController.java:41` flagged `AUTHZ-REVIEW-0` | `1596` relationships; `0` `SecurityConfig`/CORS/CSP hits |

## 10. What I misunderstood at first

- **Testing CORS with `curl -sI` (`HEAD`) instead of `GET`:** `HEAD` returned `HTTP/1.1 403` without `Access-Control-*` headers only because `HEAD` was missing from `config.setAllowedMethods(...)`, making the endpoint look safe when `GET` was actually reflecting arbitrary origins with credentials enabled.
- **Reusing `--workspace` across runs:** Running two `alams3c` commands into the same `--workspace` folder overwrote the previous `findings-web.headers.json` report.
- **Assuming `semgrep p/default` automatically flags Spring Security misconfigs:** Full-repo SAST returned `249` noise hits inside generated ZAP HTML reports and `0` real hits on `SecurityConfig.java` even when CSP was disabled and CORS was wide open.

## 11. References and license

- OWASP Top 10:2025 — A02:2025 Security Misconfiguration: `https://top10.owasp.org/2025/`
- OWASP API Security Top 10:2023 — API8:2023 Security Misconfiguration: `https://api-security.owasp.org/editions/2023/en/0x11-t10/`
- Documentation license: CC BY 4.0; code/labs license: MIT (see root `LICENSE`).
