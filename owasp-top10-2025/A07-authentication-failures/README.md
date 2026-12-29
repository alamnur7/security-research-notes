# A07:2025 Authentication Failures (covers API2:2023 Broken Authentication)
> Level: L3 | Status: verified (`BEFORE` static code review + live post-logout replay + `alams3c web jwt`, `AFTER` server-side logout + `aud` validation + `SecurityMatrixTests` `29/29`) | Tested version: Java 25.0.5, Spring Boot 4.x (`springboot-appsec-blueprint` `main`), `alams3c` `1.0.0`

## 1. One-sentence core idea

Modern authentication failures rarely come from breaking cryptography (`BCrypt`, `RSA`, or `HMAC`); they come from lifecycle and architecture gaps around the framework — such as client-side-only logout, missing JWT `aud` validation, IP-only rate limiting, or account-lockout DoS.

## 2. Root cause

- **Incomplete session invalidation on logout (`CWE-1464` Improper Session Invalidation; replaces deprecated `CWE-613` as of MITRE CWE 5.0, Oct 2026):** In `BEFORE`, clicking `#logout-btn` (`app.js:179–182`, `invoices.js:157`, `profile.js:102`) only executed `sessionStorage.removeItem("accessToken")` and redirected to `/login.html`. No server-side `/api/auth/logout` endpoint revoked the JWT or incremented `tokenVersion`, leaving any copied bearer token valid for the remainder of its `15m` TTL.
- **Missing JWT audience (`aud`) claim and validation (`CWE-287` / `JWT-007`):** `JwtConfig.java:41–42` applied `JwtValidators.createDefaultWithIssuer(props.issuer())`, validating `iss`, `exp`, and `nbf`, but never checked `aud`. In multi-service deployments sharing an issuer/signing key, a valid token minted for another service could be replayed here.
- **Hardening gaps identified during code review (documented as residual risk):**
  - `RateLimitFilter.java:29, 46–48, 56`: keyed strictly by `req.getRemoteAddr()` (not `username+IP`), uses an unbounded `ConcurrentHashMap<String, Bucket>` with no eviction, and matches only exact `POST /api/auth/login`.
  - `AuthController.java:24–25, 58–64`: `5` failed password attempts lock the victim account for `15` minutes across all IPs (lockout DoS trade-off).
  - `SecurityConfig.java:89`: `new BCryptPasswordEncoder()` uses default strength `10` (below the `>= 12` recommendation).
  - Frontend stores the access JWT in `sessionStorage` and decodes its base64 payload directly (`app.js:7`, `invoices.js:7`, `profile.js:7`), making the token JS-readable if XSS ever occurs (partially mitigated by strict CSP).

## 3. How the attack works (prerequisites, impact)

- **Prerequisites:**
  1. For **`CWE-1464` (post-logout replay):** A copy of the user's JWT captured before logout (e.g., via shared browser tab, proxy log, or XSS).
  2. For **missing `aud` (`JWT-007`):** A validly signed JWT issued by the same `issuer` / secret for a different service/audience.
- **Confirmed live impact (`BEFORE`):**
  - After clicking **Logout** in the UI, replaying the copied JWT against `GET http://localhost:8080/api/invoices` still returned **`HTTP/1.1 200`** (`X-Request-Id: 34fb058b-4219-46cc-acd1-7478eb9d32ef`) with full invoice JSON content.
  - `alams3c web jwt` flagged **`[LOW] JWT-007 JWT tidak punya klaim aud`** on a freshly minted token.

## 4. Vulnerable code (`BEFORE`)

### `static/js/app.js` (`L179–182`) — client-side-only logout (`CWE-1464`)
```js
document.getElementById("logout-btn").addEventListener("click", () => {
    sessionStorage.removeItem("accessToken");
    window.location.href = "/login.html";
});
```

### `JwtConfig.java` (`L36–44`) — `iss` validated, `aud` omitted (`JWT-007`)
```java
@Bean
public JwtDecoder jwtDecoder(SecretKey jwtSecretKey, JwtProperties props) {
    NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(jwtSecretKey)
            .macAlgorithm(MacAlgorithm.HS256)
            .build();

    OAuth2TokenValidator<Jwt> withIssuer = JwtValidators.createDefaultWithIssuer(props.issuer());
    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(withIssuer));
    return decoder;
}
```

## 5. Fix and trade-offs (`AFTER` applied on `main`)

- **Server-side logout (`POST /api/auth/logout`, `CWE-1464`):**
  - Added `@PostMapping("/logout")` returning `204 No Content` inside `AuthController` (not in `permitAll()`, so a valid JWT is required).
  - Increments `user.tokenVersion` in the database and logs `event=LOGOUT actorId={}`; existing `TenantFilter` check (`ver` claim vs. DB) immediately rejects the old token with `401`.
  - Updated `app.js`, `invoices.js`, and `profile.js` to call `POST /api/auth/logout` with the bearer header before clearing `sessionStorage`.
  - *Trade-off:* Incrementing `tokenVersion` revokes **all** active sessions for that user across every device (simple and reliable without Redis). Single-device logout requires a `jti` denylist store.
- **Explicit JWT `aud` claim and validation (`JWT-007`):**
  - Added `app.jwt.audience=${JWT_AUDIENCE:enterprise-appsec-lab-api}` (`application.properties`) and `@NotBlank String audience` (`JwtProperties`).
  - Added `.audience(List.of(props.audience()))` in `JwtService`.
  - Added `JwtClaimValidator<List<String>>("aud", aud -> aud != null && aud.contains(props.audience()))` to `DelegatingOAuth2TokenValidator<>(withIssuer, withAudience)` in `JwtConfig`.

## 6. Proof tests (negative, regression)

### `BEFORE` vs `AFTER` verification (`2026-12-29`)

| Check | `BEFORE` (`main`) | `AFTER` (patched `main`) |
| --- | --- | --- |
| Token replay after logout (`CWE-1464`) | **`HTTP 200`** (full invoice JSON returned, `X-Request-Id: 34fb058b-4219-46cc-acd1-7478eb9d32ef`) | **`HTTP 200` → `POST /api/auth/logout` `204` → `HTTP 401 UNAUTHORIZED`** (`traceId: 5bc54275-131d-4cd2-b452-41ab3df40a20`) |
| `alams3c web jwt --token "$TOKEN"` | **`2 Findings`**: `[LOW] JWT-007`, `[INFO] JWT-002` | **`1 Findings`**: `[INFO] JWT-002` only (`JWT-007` resolved) |
| `SecurityMatrixTests` | `29/29` | **`29/29 BUILD SUCCESS`** (`16.92 s`, total `29.665 s`) |

### Controls already verified strong on `main` (checklist mapping)

| Audit Area | Verified Evidence in `springboot-appsec-blueprint` | Status |
| --- | --- | --- |
| JWT algorithm lock | `MacAlgorithm.HS256` pinned on both `JwtConfig.java:38` and `JwtService.java:39` (blocks `alg: none` & `RS256 -> HS256` confusion) | Good |
| JWT secret management | `app.jwt.secret=${JWT_SECRET}` (`application.properties:36`); `@Validated @NotBlank @Size(min = 32)` (`JwtProperties.java:12–15`) | Good |
| JWT TTL & stateless policy | `app.jwt.ttl=${JWT_TTL:15m}` (`application.properties:38`); `SessionCreationPolicy.STATELESS` (`SecurityConfig.java:49`) | Good |
| `iss`, `exp`, `nbf`, `aud` validation | `JwtValidators.createDefaultWithIssuer(...)` + `JwtClaimValidator("aud", ...)` (`JWT-007` cleared) | **Fixed** |
| Server-side logout (`CWE-1464`) | `POST /api/auth/logout` (`204`) increments `tokenVersion`; replay returns `401` | **Fixed** |
| Error-message user enumeration | `GlobalExceptionHandler.java:121–124` returns identical `401 UNAUTHORIZED` (`"Kredensial tidak valid"`) for all `AuthenticationException` subclasses | Good |
| `ver` revocation on role/pw/email/delete | Checked in `TenantFilter.java:41–44, 55` (tested by `SecurityMatrixTests` `s20`, `s23`, `s24`) | Good |
| Rate limiting (`RateLimitFilter`) | Keyed by `req.getRemoteAddr()` only; `ConcurrentHashMap` has no eviction; exact path match | Partial |
| Account lockout DoS trade-off | `5` failures lock account `15m` regardless of IP (`AuthController.java:24–25, 58–64`) | Partial |
| Password hashing strength | `new BCryptPasswordEncoder()` default strength `10` (`SecurityConfig.java:89`) | Partial |
| Browser token storage | Stored in `sessionStorage` and base64-decoded in JS (`app.js:7`, `invoices.js:7`, `profile.js:7`) | Partial |

## 7. Detection and logging

- `RateLimitFilter.java:62–64` emits `AUDIT.warn("event=RATE_LIMITED ip={} path={}", ...)` with `LogSanitizer.clean(...)`.
- `AuthController.logout()` emits `AUDIT.info("event=LOGOUT actorId={}", userId)`.
- `GlobalExceptionHandler.java:121–124` normalizes all `AuthenticationException` errors to a single generic message (`"Kredensial tidak valid"`), avoiding user-enumeration leakage while keeping `traceId` for server-side correlation.
- `alams3c web jwt` accurately detected the missing `aud` claim (`JWT-007`) and verified its removal after the fix.

## 8. Residual risk and edge cases

- **`@Size(min = 32)` checks characters, not bytes or entropy:** A 32-character ASCII string provides 256 bits of key length, but low-entropy repeated strings would still pass Bean Validation.
- **IP-only rate limit & unbounded bucket map (`RateLimitFilter.java:29, 56`):** Users behind shared NAT can throttle each other (`5 req/min`), distributed IPs bypass it, and old IP entries are never evicted from memory.
- **Lockout DoS risk (`AuthController.java:24–25`):** Knowing a target's email allows locking them out for 15 minutes with 5 failed attempts.
- **BCrypt default strength `10` (`SecurityConfig.java:89`):** Functional, but `12` is recommended for stronger offline cracking resistance.
- **Symmetric `HS256` (`[INFO] JWT-002`):** Acceptable for a single-service lab; migrate to asymmetric `RS256`/`ES256` with JWKS when introducing multiple independent verifying services.
- **CWE taxonomy note:** `CWE-613` is deprecated as of MITRE CWE 5.0 (Oct 2026); this note maps incomplete logout invalidation to **`CWE-1464`** (*Improper Session Invalidation*) under `CWE-1462` (with overly long session timeout mapped to `CWE-1463`).

## 9. Lab evidence

See [evidence.md](evidence.md) for all verified `grep` outputs, exact source excerpts (`JwtConfig.java`, `JwtProperties.java`, `AuthController.java`, `RateLimitFilter.java`, `GlobalExceptionHandler.java`, `AppUserDetailsService.java`, `app.js`), live `BEFORE` post-logout replay (`200`), `alams3c web jwt` (`BEFORE` vs `AFTER`), and `AFTER` logout revocation (`204` → `401`) plus `SecurityMatrixTests` `29/29`.

## 10. What I misunderstood at first

- **Thinking modern Spring Security makes authentication "already solved":** Even with `HS256` pinned, `BCrypt`, `STATELESS`, `tokenVersion` checks, and generic `401` error messages, a simple missing `/api/auth/logout` endpoint left tokens alive after logout (`200 OK`) and a missing `JwtClaimValidator("aud")` left audience enforcement off — proving authentication bugs are mostly lifecycle and configuration choices, not broken math.
- **Assuming `JwtConfig` lacked a secret-length check before reading `JwtProperties`:** Reading `JwtProperties.java` confirmed `@Validated @NotBlank @Size(min = 32)` was already in place, avoiding a false-positive finding.
- **Using `CWE-613` by habit:** Updated to **`CWE-1464`** (*Improper Session Invalidation*) following MITRE CWE 5.0 (Oct 2026).

## 11. References and license

- OWASP Top 10:2025 — A07:2025 Authentication Failures: `https://top10.owasp.org/2025/`
- OWASP API Security Top 10:2023 — API2:2023 Broken Authentication: `https://api-security.owasp.org/editions/2023/en/0x11-t10/`
- Documentation license: CC BY 4.0; code/labs license: MIT (see root `LICENSE`).
