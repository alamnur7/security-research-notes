# A04:2025 Cryptographic Failures
> Level: L3 | Status: verified (`BEFORE` static audit + `code.secrets` triage, `AFTER` `DelegatingPasswordEncoder` + `BCrypt(12)`, HSTS/TLS config, `HS256` → `RS256`, `AES-256-GCM` column encryption, `SecurityMatrixTests` `29/29`, and live `psql` proof) | Tested version: Java 25.0.5, Spring Boot 4.x (`springboot-appsec-blueprint` `main`), PostgreSQL `18` (`pg-dev`/`appsec`), `alams3c` `1.0.0`

## 1. One-sentence core idea

Cryptographic failures happen when sensitive data is left unprotected at rest or in transit, guarded by weak/misused algorithms, or tied to poorly managed keys — and the right fix pairs strong primitives (`AEAD`, `KDF`, `CSPRNG`, asymmetric signing) with **crypto-agility** so algorithms and keys can evolve without breaking existing data.

## 2. Root cause

Initial static audit of `springboot-appsec-blueprint` (`main`, `BEFORE`) confirmed **zero** weak-crypto antipatterns (`MD5`, `SHA-1`, `DES`, `ECB`, `CBC`, static IV, `java.util.Random`, `Math.random()`, permissive `TrustManager`/`HostnameVerifier`, or committed secrets), and surfaced four genuine hardening gaps:
- **Password hashing cost & crypto-agility (`SecurityConfig.java:89`):** `new BCryptPasswordEncoder()` used default strength `10` without `DelegatingPasswordEncoder`, making future migration to `Argon2id` harder.
- **Transport security configuration gap:** No `server.ssl.*` or `Strict-Transport-Security` (HSTS) configuration in the application (`application.properties:27` only holds the local dev CORS default `http://localhost`).
- **Symmetric JWT signing (`HS256`):** Appropriate for a single trusted service, but flagged as `[INFO] JWT-002` by `alams3c web jwt`; asymmetric `RS256` with separate private/public keys removes shared-secret distribution in multi-service architectures.
- **Plaintext PII column at rest (`users.phone`):** Non-searchable PII (`phone`) was stored in plaintext in PostgreSQL (`VARCHAR(30)`), relying solely on database/volume-level encryption.

## 3. How the attack works (prerequisites, impact)

- **Plaintext PII exposure at rest:** If a database backup, snapshot, or SQL dump is exposed, unencrypted columns such as `phone` are immediately readable.
- **Lower password-hashing cost factor:** A lower BCrypt cost factor reduces offline brute-force cost per guess if password hashes are ever leaked.
- **Shared HMAC secret blast radius (`HS256`):** In multi-service architectures, any service that verifies tokens with the same HMAC secret can also forge them.
- **Missing HSTS / TLS policy:** Without HSTS and enforced `TLSv1.2`/`TLSv1.3` at termination, clients risk downgrade or cleartext exposure outside localhost.

## 4. Vulnerable / baseline code (`BEFORE`)

- `SecurityConfig.java:88–89` — raw `BCryptPasswordEncoder()` (default cost `10`), no `DelegatingPasswordEncoder`:
```java
@Bean
public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder();
}
```
- `JwtConfig.java:37–39` & `JwtService.java:39` — symmetric `MacAlgorithm.HS256`.
- `User.java` — `phone` stored as plaintext `VARCHAR(30)` (`0544202403`, length `10`; `0544203342403`, length `13`).
- `SecurityConfig.java` — no explicit HSTS configuration.

## 5. Fix and trade-offs (`AFTER` applied on `main`)

- **`DelegatingPasswordEncoder` + `BCrypt(12)` (`SecurityConfig.java`):**
  - Default encoder uses `"bcrypt"` at strength `12` (`@Value("${app.security.bcrypt-strength:12}")`; `4` allowed in `application-test.properties` for fast JUnit runs).
  - Sets `setDefaultPasswordEncoderForMatches(bcrypt)` so legacy `$2a$10$...` hashes without the `{bcrypt}` prefix continue to authenticate without forcing password resets.
- **HSTS & TLS `1.2/1.3` (`SecurityConfig.java`, `application-prod.properties`):**
  - Enabled `.httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31536000))` (Spring Security sends `Strict-Transport-Security` only over HTTPS, leaving `http://localhost:8080` unaffected).
  - Added `application-prod.properties` with `server.forward-headers-strategy=framework` and `server.ssl.enabled-protocols=TLSv1.2,TLSv1.3`.
- **Asymmetric JWT signing (`HS256` → `RS256`):**
  - Switched `JwtProperties` to `@NotNull RSAPrivateKey privateKey` and `@NotNull RSAPublicKey publicKey` loaded via untracked PEM file paths (`keys/private.pem`, `keys/public.pem`, gitignored).
  - Updated `JwtConfig` to `ImmutableJWKSet` (`RSAKey`) for signing and `NimbusJwtDecoder.withPublicKey(props.publicKey()).signatureAlgorithm(SignatureAlgorithm.RS256).build()` for verification (algorithm pinned, keeping `iss` + `aud` validators).
  - Updated `JwtService` to `SignatureAlgorithm.RS256`.
- **Selective `AES-256-GCM` column encryption (`AesGcmConverter.java` + `V8__update_phone_to_varchar_255.sql`):**
  - Encrypted `User.phone` using `AES/GCM/NoPadding`, 12-byte random `SecureRandom` IV per write, 128-bit GCM auth tag, and 32-byte Base64 key loaded from `APP_DATA_KEY_BASE64` (`.env`, untracked).
  - Prefixed ciphertext with `"v1:"` for backward compatibility (legacy plaintext reads still work) and future key-rotation agility.
  - Widened `users.phone` to `VARCHAR(255)` via Flyway `V8__update_phone_to_varchar_255.sql` and updated `User.java` / `UserRequest.java`.
  - Added `spring.config.import=optional:file:.env[.properties]` in `application.properties` so IDE runs load `.env` automatically.
  - *Trade-off:* Searchable/unique columns like `email` remain unencrypted at the column level (relying on DB/volume encryption) so `findByEmailIgnoreCase` and unique indexes keep working.

## 6. Proof tests (negative, regression)

### `BEFORE` vs `AFTER` verification (`2026-12-30`)

| Check | `BEFORE` | `AFTER` |
| --- | --- | --- |
| Weak hashes / ciphers / ECB / static IV / `Random` | `0` hits (`UUID.randomUUID()` only in `RequestIdFilter.java:26`) | `0` hits |
| `alams3c code.secrets` (`102` files) | `4` `MEDIUM` (all triaged: 1 test JWT fixture, 1 test config, 1 untracked `.env`, 1 `.env.example`) | `0` committed real secrets |
| `alams3c web jwt --token "$TOKEN"` | `2 Findings` (`JWT-007`, `JWT-002`) → `1 Findings` (`JWT-002`) | **`0 Findings`** (`RS256` + `iss` + `aud`) |
| `users.phone` at rest (`pg-dev` / `appsec`, `id=4`) | `0544202403` (`length: 10`, plaintext) | **`v1:65Dz0GRLe8I2`** (`length: 59`, `AES-256-GCM`) |
| `SecurityMatrixTests` | `29/29` | **`29/29 BUILD SUCCESS`** (`33.013 s`) |

### Intermediate failures caught and fixed during rollout
1. **`ERROR: value too long for type character varying(30)`** (`29/29` errors): `v1:` + Base64(12-byte IV + ciphertext + 16-byte tag) produced ~59 chars, exceeding `VARCHAR(30)`. Fixed with `V8__update_phone_to_varchar_255.sql`.
2. **`PlaceholderResolutionException: Could not resolve placeholder 'APP_DATA_KEY_BASE64'`** on IDE startup: Fixed by adding `spring.config.import=optional:file:.env[.properties]` to `application.properties`.

## 7. Detection and logging

- `alams3c code.secrets` masks values (`[REDACTED]`, `sha256=...`) so reports never leak raw secret strings.
- `alams3c web jwt` verified progression across categories: `2 Findings` → `1 Findings` → **`0 Findings`**.
- Direct PostgreSQL inspection (`pg-dev` / `appsec`) verified encrypted storage prefix (`v1:...`) without exposing PII values.

## 8. Residual risk and edge cases

- **Legacy `phone` rows (`id=7, 8`):** Existing rows written before `AesGcmConverter` remain plaintext until updated or backfilled via a one-off migration script.
- **No automated key-rotation / KMS integration:** `APP_DATA_KEY_BASE64` and RSA PEM keys live in untracked local files (`.env`, `keys/`) rather than Vault/KMS/HSM; production deployments should wire a secret manager and support `v2:` decryption fallback.
- **Searchable PII (`email`, `fullName`):** Still stored plaintext in PostgreSQL for lookup/indexing; rely on disk/TDE encryption in production (or blind-index HMAC if column-level encryption is mandated).
- **Localhost HTTP testing:** HSTS applies only over HTTPS; real TLS/HSTS header verification requires an HTTPS reverse proxy or local TLS profile.
- **Git hygiene:** Keep `workspace/` and `keys/` in `.gitignore` so scan outputs and PEM keys are never committed.

## 9. Lab evidence

See [evidence.md](evidence.md) for verified `grep` outputs, the 4-item `alams3c code.secrets` triage table, `alams3c web jwt` `0 Findings`, `SecurityMatrixTests` `29/29`, and live `psql` ciphertext verification (`v1:65Dz0GRLe8I2`, length `59`).

## 10. What I misunderstood at first

- **Assuming `AesGcmConverter` drops cleanly onto an existing `VARCHAR(30)` column:** Base64-encoded `v1:` + IV + ciphertext + GCM tag expands a 12-char phone number to `59` characters, causing immediate `SQLState: 22001` failures until widened to `VARCHAR(255)`.
- **Forgetting Spring Boot doesn't auto-load `.env` in IDE runs:** Required `spring.config.import=optional:file:.env[.properties]` in `application.properties`.
- **Thinking `DelegatingPasswordEncoder` works transparently with old raw BCrypt hashes:** Without `setDefaultPasswordEncoderForMatches(bcrypt)`, existing `$2a$10$...` hashes lacking the `{bcrypt}` prefix fail login.

## 11. References and license

- OWASP Top 10:2025 — A04:2025 Cryptographic Failures: `https://top10.owasp.org/2025/`
- Documentation license: CC BY 4.0; code/labs license: MIT (see root `LICENSE`).
