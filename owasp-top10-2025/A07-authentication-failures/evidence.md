# A07:2025 Authentication Failures Evidence Log (covers API2:2023)

All static reviews and live tests performed on `2026-12-29` against `springboot-appsec-blueprint` (`main`) and `alams3c` `1.0.0`. No secrets, tokens, passwords, or `.env` values are recorded. Incomplete logout invalidation is mapped to **`CWE-1464`** (*Improper Session Invalidation*; MITRE CWE 5.0, Oct 2026, replacing deprecated `CWE-613`).

## 1. Repository auth, JWT, session & password inventory (`src/main/`)

```text
grep -rnE "JwtDecoder|JwtEncoder|NimbusJwt|MacAlgorithm|SignatureAlgorithm|withIssuer|JwtValidators|JwtClaimValidator|jwt\.|JWT_" src/main/
```

Key verified lines:
- `JwtConfig.java:37–38`: `NimbusJwtDecoder.withSecretKey(jwtSecretKey).macAlgorithm(MacAlgorithm.HS256)`
- `JwtConfig.java:41–42`: `JwtValidators.createDefaultWithIssuer(props.issuer())` (`BEFORE`: no `aud` validator)
- `JwtService.java:39`: `JwsHeader.with(MacAlgorithm.HS256).build()`
- `TenantFilter.java:41–44`: reads `jwt.getName()`, `tenant_id`, `ver`, `role`
- `application.properties:36–38`:
  - `app.jwt.secret=${JWT_SECRET}`
  - `app.jwt.issuer=${JWT_ISSUER:enterprise-appsec-lab}`
  - `app.jwt.ttl=${JWT_TTL:15m}`
- `SecurityConfig.java:49`: `SessionCreationPolicy.STATELESS`
- `SecurityConfig.java:59`: `permitAll()` on `/api/auth/login`, `/actuator/health`, `/v3/api-docs/**`
- `SecurityConfig.java:88–89`: `public PasswordEncoder passwordEncoder() { return new BCryptPasswordEncoder(); }`
- Client-side logout listeners found only in static JS: `static/js/app.js:179`, `invoices.js:157`, `profile.js:102` (no backend `logout` endpoint in `BEFORE`)
- Client-side JWT base64 payload decode: `static/js/app.js:7`, `invoices.js:7`, `profile.js:7`

## 2. Verified source excerpts (`BEFORE`, `main`)

### `JwtConfig.java` (`L25–44`)
- `L27`: `new SecretKeySpec(props.secret().getBytes(StandardCharsets.UTF_8), "HmacSHA256")`
- `L38`: `.macAlgorithm(MacAlgorithm.HS256)`
- `L41–42`: `withIssuer = JwtValidators.createDefaultWithIssuer(props.issuer())` — no `aud` claim validator in `BEFORE`.

### `JwtProperties.java` (`L12–18`)
- `@Validated`
- `@ConfigurationProperties(prefix = "app.jwt")`
- `@NotBlank @Size(min = 32, message = "JWT secret minimal 32 karakter") String secret`
- `@NotBlank String issuer`
- `@NotNull Duration ttl`

### `AuthController.java` (`L24–25`, `L41–65`)
- `MAX_FAILED_ATTEMPTS = 5`, `LOCK_MINUTES = 15`
- Resets `failedAttempts` on successful login (`L49–54`)
- Increments `failedAttempts` and locks account on `BadCredentialsException` (`L58–63`)

### `RateLimitFilter.java` (`L29`, `L38–41`, `L46–48`, `L56`, `L62–64`)
- `private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();` (no eviction)
- `.capacity(5).refillIntervally(5, Duration.ofMinutes(1))`
- `shouldNotFilter`: `!(r.getMethod().equals("POST") && r.getRequestURI().equals("/api/auth/login"))`
- Bucket key: `req.getRemoteAddr()` only
- Logs `AUDIT.warn("event=RATE_LIMITED ip={} path={}", ...)` with `LogSanitizer.clean(...)`

### `static/js/app.js` (`L179–182`, `BEFORE`)
```js
document.getElementById("logout-btn").addEventListener("click", () => {
    sessionStorage.removeItem("accessToken");
    window.location.href = "/login.html";
});
```

### `GlobalExceptionHandler.java` (`L121–124`) & `AppUserDetailsService.java` (`L19–23`)
- `GlobalExceptionHandler.onAuth(AuthenticationException)` returns identical response for all subclasses: HTTP `401`, `"code": "UNAUTHORIZED"`, `"message": "Kredensial tidak valid"`.
- `AppUserDetailsService.loadUserByUsername(...)` throws `UsernameNotFoundException("User not found")` internally, which is masked by `onAuth(...)`.

## 3. Live `BEFORE` verification (`2026-12-29`)

### Post-logout JWT replay (`CWE-1464`)
After clicking **Logout** in the UI, sending the previously issued JWT to `GET http://localhost:8080/api/invoices`:

```text
HTTP/1.1 200
X-Request-Id: 34fb058b-4219-46cc-acd1-7478eb9d32ef
Content-Type: application/json
Date: Tue, 29 Dec 2026 08:40:16 GMT

{"content":[{"id":1,"tenantId":3,"createdBy":1,"invoiceNumber":"INV-LAB-001",...
```

Observation: client-side `sessionStorage.removeItem("accessToken")` did not invalidate the JWT server-side.

### `alams3c web jwt` (`BEFORE`)
```text
read -rs "TOKEN?Paste JWT: "; echo
java -jar ~/portfolio/alams3c/target/alams3c.jar web jwt --token "$TOKEN"

2 Findings
[LOW] JWT-007 JWT tidak punya klaim aud
[INFO] JWT-002 JWT memakai algoritma simetris (HS256)
CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 1 | INFO: 1
```

## 4. `AFTER` verification — server-side logout & JWT `aud` validation (`2026-12-29`)

Patch applied on `springboot-appsec-blueprint` (`main`):
- Added `POST /api/auth/logout` (`204 No Content`) incrementing `tokenVersion` and logging `event=LOGOUT actorId={}`.
- Updated frontend `#logout-btn` handlers (`app.js`, `invoices.js`, `profile.js`) to call `POST /api/auth/logout` before clearing `sessionStorage`.
- Added `app.jwt.audience=${JWT_AUDIENCE:enterprise-appsec-lab-api}` (`application.properties`), `@NotBlank String audience` (`JwtProperties`), `.audience(List.of(props.audience()))` (`JwtService`), and `JwtClaimValidator<List<String>>("aud", aud -> aud != null && aud.contains(props.audience()))` (`JwtConfig`).

### Automated regression suite (`SecurityMatrixTests`)
```text
Tests run: 29, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 16.92 s
BUILD SUCCESS (Total time: 29.665 s)
```

### Live logout revocation test (`http://localhost:8080`)
Executed with a fresh JWT read interactively via `read -rs` (no secrets recorded):

```text
=== 1. Sebelum logout ===
HTTP 200
=== 2. Logout (server-side) ===
HTTP 204
=== 3. Pakai token lama setelah logout (target: 401) ===
HTTP/1.1 401
X-Request-Id: 5bc54275-131d-4cd2-b452-41ab3df40a20
Content-Type: application/json;charset=UTF-8
Date: Tue, 29 Dec 2026 09:11:05 GMT

{"timestamp":"2026-12-29T09:11:05.664730927Z","status":401,"code":"UNAUTHORIZED","message":"Autentikasi diperlukan atau token tidak valid","path":"/api/invoices","traceId":"5bc54275-131d-4cd2-b452-41ab3df40a20","issues":[]}
```

### `alams3c web jwt` (`AFTER`)
```text
1 Findings
[INFO] JWT-002 JWT memakai algoritma simetris (HS256)
CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 0 | INFO: 1
```

Observation: `[LOW] JWT-007` is resolved; only the expected `[INFO] JWT-002` (`HS256`) remains.
