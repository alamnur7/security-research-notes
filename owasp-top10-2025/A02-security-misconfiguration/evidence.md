# A02:2025 / API8:2023 Evidence Log

All runs performed on `2026-12-27` against `springboot-appsec-blueprint` (`main`) at `http://127.0.0.1:8080`. No tokens, passwords, `.env` values, or secret snippets are recorded.

## 1. Security headers (`curl -sI` + `alams3c web headers`)

### Positive control: `curl -sI http://127.0.0.1:8080/actuator/health`

```
HTTP/1.1 200 
X-Request-Id: 78456b2d-9caa-4d85-ae28-1b9b64ce93a3
X-Content-Type-Options: nosniff
X-XSS-Protection: 0
Cache-Control: no-cache, no-store, max-age=0, must-revalidate
Pragma: no-cache
Expires: 0
X-Frame-Options: DENY
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'
Content-Type: application/vnd.spring-boot.actuator.v3+json
Date: Sun, 27 Dec 2026 06:12:16 GMT



```

### `alams3c web headers` (`test-lab/web-alive-8080.txt` → `http://127.0.0.1:8080/`)

```
INFO: Module web.headers: SUCCESS (1 items, 4 findings, 107 ms)
[SUCCESS] web.headers: 1 hosts checked, 4 findings (1 item, 4 Findings)
CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 0 | INFO: 4



```

Findings (`workspace/a02-headers-root/findings-web.headers.json`):

```
- [INFO] HDR-040 | http://127.0.0.1:8080/ | Header Referrer-Policy tidak ada
- [INFO] HDR-050 | http://127.0.0.1:8080/ | Header Permissions-Policy tidak ada
- [INFO] HDR-070 | http://127.0.0.1:8080/ | Header Cross-Origin-Resource-Policy tidak ada
- [INFO] HDR-071 | http://127.0.0.1:8080/ | Header Cross-Origin-Opener-Policy tidak ada



```

### `alams3c web headers` (`test-lab/web-alive.txt` — `/actuator/health`, `/api/invoices`)

```
INFO: Module web.headers: SUCCESS (2 items, 0 findings, 104 ms)
[SUCCESS] web.headers: 2 hosts checked, 0 findings (2 item, 0 Findings)
No findings.



```

## 2. CORS (`alams3c web cors` + `curl -sI` positive control)

### `alams3c web cors`

* `test-lab/web-alive-8080.txt`: `INFO: Module web.cors: SUCCESS (1 items, 0 findings, 110 ms)` — `No findings.`

* `test-lab/web-alive.txt`: `INFO: Module web.cors: SUCCESS (2 items, 0 findings, 122 ms)` — `No findings.`

### Positive control: `Origin: https://evil.example` on `HEAD /api/invoices` (`curl -sI`)

```
curl -sI -H "Origin: https://evil.example" http://127.0.0.1:8080/api/invoices \
  | grep -iE "HTTP/|access-control-"



```

```
HTTP/1.1 403 
Vary: Access-Control-Request-Method
Vary: Access-Control-Request-Headers



```

No `Access-Control-Allow-Origin` or `Access-Control-Allow-Credentials` header returned.

## 3. Secrets scan (`alams3c code secrets`) & Git tracking check

```
git -C ~/portfolio/springboot-appsec-blueprint ls-files .env



```

Output: *(empty — `.env` is not tracked by Git)*.

```
java -jar target/alams3c.jar code secrets \
  --path ~/portfolio/springboot-appsec-blueprint \
  --workspace workspace/a02-secrets
[code.secrets] status=SUCCESS, items=83, findings=6
83 scanned file, 6 possible secret; 9 files on allowlist are skipped



```

Metadata summary (snippets/values intentionally excluded):

```
- [MEDIUM] SEC-GENERIC-PROPERTY | src/main/java/com/user/api/enterprise_appsec_lab/security/AppUserDetails.java:28 | Possible secret detected:Kredensial generik (berkas properti/env)
- [MEDIUM] SEC-GENERIC-PROPERTY | src/main/java/com/user/api/enterprise_appsec_lab/security/AppUserDetails.java:32 | Possible secret detected:Kredensial generik (berkas properti/env)
- [MEDIUM] SEC-GENERIC-PROPERTY | src/main/java/com/user/api/enterprise_appsec_lab/service/UserService.java:39 | Possible secret detected:Kredensial generik (berkas properti/env)
- [MEDIUM] SEC-GENERIC-PROPERTY | src/main/resources/static/js/app.js:156 | Possible secret detected:Kredensial generik (berkas properti/env)
- [MEDIUM] SEC-GENERIC-PROPERTY | .env:4 | Possible secret detected:Kredensial generik (berkas properti/env)
- [MEDIUM] SEC-GENERIC-PROPERTY | .env.example:4 | Possible secret detected:Kredensial generik (berkas properti/env)



```

## 4. Static review (`alams3c code inventory` — `security-review.md`)

```
Java source inventory completed.
Project: /home/squi7/portfolio/springboot-appsec-blueprint
Source files: 52
Types: 53
Methods: 155
Constructors: 25
Fields: 89
Annotations: 250
Diagnostics: 0
Relationships: 1597
Reports: /home/squi7/portfolio/alams3c/workspace/a02-inventory/code-inventory/20261227-060710



```

Extract from `security-review.md`:

* `AUTHZ-REVIEW-0` (`POTENTIAL_REVIEW_POINT`, `MEDIUM`, `ANNOTATION_ABSENCE_IN_ANALYZED_SCOPE`): `AuthController.java:41` (`POST /api/auth/login`, expected public via `SecurityConfig.java`).

* `AUTHZ-OBSERVED-1..` (`OBSERVED`, `MEDIUM`, `AUTHORIZATION_ANNOTATION_CONTEXT`): `InvoiceController.java:31`, `:46`, `:54`, etc.

## 5. Cross-referenced evidence from prior sessions (`main`)

* **Actuator (`A01:2025` session):** `management.endpoints.web.exposure.include=health`, `show-details=never`; `/actuator` → `401`, `/actuator/env` → `401`, `/actuator/health` → `200` (`UP`).

* **OpenAPI (`A01:2025` session):** `EXP-API-DOCS-V3` (`LOW`, OpenAPI `3.1.0`, `9955 chars`, mapped to `A02:2025`).

* **Error format (`API5:2023` session):** Structured `ApiError` JSON (`timestamp`, `status`, `code`, `message`, `path`, `traceId`, `issues`), no stack trace leaked.

## 6. Vulnerable `BEFORE` reproduction (`vuln/a02-misconfig-lab`)

### 6.1 Missing Content-Security-Policy (`SecurityConfig.java`)

Commented out `.headers(headers -> headers.contentSecurityPolicy(...))`.

```
INFO: Module web.headers: SUCCESS (1 items, 5 findings, 244 ms)
[SUCCESS] web.headers: 1 hosts checked, 5 findings (1 item, 5 Findings)
CRITICAL: 0 | HIGH: 0 | MEDIUM: 1 | LOW: 0 | INFO: 4


```

New finding detected (`workspace/a02-headers-before/findings-web.headers.json`):

* `HDR-010` (`MEDIUM`, `HIGH` confidence, `CWE-693`, `category: A05:2021`): `Content-Security-Policy tidak ada` at `http://127.0.0.1:8080/` (`content-security-policy: (none)`).

* Plus existing `INFO: 4` (`HDR-040`, `HDR-050`, `HDR-070`, `HDR-071`).

### 6.2 Permissive CORS (`SecurityConfig.java`, `CorsConfigurationSource`)

Replaced `config.setAllowedOrigins(allowedOrigins)` with `config.setAllowedOriginPatterns(List.of("*"))` and `config.setAllowCredentials(true)` on `/api/**`.

`curl -sI` (`HEAD`) positive control:

```
HTTP/1.1 403 
Vary: Access-Control-Request-Method
Vary: Access-Control-Request-Headers


```

(`HEAD` is not in `setAllowedMethods`, so `curl -sI` returned `403`, while `GET` matched CORS.)

`alams3c web cors` (`test-lab/web-alive.txt`, `GET` probes):

```
INFO: Module web.cors: SUCCESS (2 items, 2 findings, 210 ms)
[SUCCESS] web.cors: 2 hosts checked, 2 findings (2 item, 2 Findings)
CRITICAL: 0 | HIGH: 2 | MEDIUM: 0 | LOW: 0 | INFO: 0


```

Findings (`workspace/a02-cors-before/findings-web.cors.json`):

* `CORS-001` (`HIGH`, `HIGH` confidence, `CWE-942`, `category: A05:2021`): `CORS memantulkan origin sembarang dengan credentials` (`GET http://127.0.0.1:8080/api/invoices`, `Origin: https://attacker.example` → `Access-Control-Allow-Origin: https://attacker.example`, `Access-Control-Allow-Credentials: true`).

* `CORS-005` (`HIGH`, `HIGH` confidence, `CWE-942`, `category: A05:2021`): `CORS mengizinkan origin 'null' dengan credentials` (`Origin: null` → `Access-Control-Allow-Origin: null`, `Access-Control-Allow-Credentials: true`).
  `curl -i -s` (`GET`) positive control (confirms `Origin` reflection + credentials even on `401`):

```
curl -i -s -H "Origin: https://evil.example" http://127.0.0.1:8080/api/invoices
HTTP/1.1 401 
X-Request-Id: fd76d19d-90f8-4b0c-8500-88f7f3ef1733
Vary: Origin
Vary: Access-Control-Request-Method
Vary: Access-Control-Request-Headers
Access-Control-Allow-Origin: https://evil.example
Access-Control-Allow-Credentials: true
X-Content-Type-Options: nosniff
X-XSS-Protection: 0
Cache-Control: no-cache, no-store, max-age=0, must-revalidate
Pragma: no-cache
Expires: 0
X-Frame-Options: DENY
Content-Type: application/json;charset=UTF-8
Content-Length: 223
Date: Sun, 27 Dec 2026 06:44:04 GMT

{"timestamp":"2026-12-27T06:44:04.545974053Z","status":401,"code":"UNAUTHORIZED","message":"Autentikasi diperlukan atau token tidak valid","path":"/api/invoices","traceId":"fd76d19d-90f8-4b0c-8500-88f7f3ef1733","issues":[]}

```
## 7. SAST & static inventory comparison on `vuln/a02-misconfig-lab`

### 7.1 `alams3c code sast` (`semgrep 1.188.0`, `p/default`) — full repo
```text
INFO: Module code.sast: SUCCESS (249 items, 249 findings, 11,193 ms)
CRITICAL: 0 | HIGH: 0 | MEDIUM: 249 | LOW: 0 | INFO: 0
```
Breakdown of all `249` findings:
- Rule: `249` × `html.security.plaintext-http-link.plaintext-http-link`
- Paths: `docs/evidence` (`118`), `zap-report-auth.html` (`66`), `zap-report-unauth.html` (`65`)
- `SecurityConfig.java`: `0` hits

### 7.2 `alams3c code sast` (`semgrep 1.188.0`, `p/default`) — `src/main` only
```text
INFO: Module code.sast: SUCCESS (0 items, 0 findings, 8,802 ms)
[SUCCESS] code.sast: 0 SAST findings (SARIF stored in semgrep.sarif) (0 item, 0 Findings)
No findings.
```

### 7.3 `alams3c code inventory` — `vuln/a02-misconfig-lab`
```text
Source files: 52
Types: 53
Methods: 155
Constructors: 25
Fields: 89
Annotations: 250
Diagnostics: 0
Relationships: 1596
```
(Compare with `main`: `Relationships: 1597`.)
- `grep -inE "SecurityConfig|Cors|Header|CSP|allowedOrigin" security-review.md` → no matches (current rules focus on controller `@PreAuthorize` context).
