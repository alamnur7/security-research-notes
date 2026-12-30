# A04:2025 Cryptographic Failures Evidence Log

All static checks, secret triage, patch verifications, and live database checks performed on `2026-12-30` against `springboot-appsec-blueprint` (`main`), PostgreSQL `18` (`pg-dev` / `appsec`), and `alams3c` `1.0.0`. No secrets, private keys, tokens, or `.env` values are recorded.

## 1. Static cryptography audit (`BEFORE`, `main`)

```text
grep -rnE "MessageDigest|Cipher\.getInstance|MD5|SHA-1|SHA1|DES|ECB|CBC|IvParameterSpec|GCMParameterSpec" src/main/
-> (tidak ada hit)

grep -rnE "new Random\(|Math\.random\(|SecureRandom|UUID\.randomUUID" src/main/
-> src/main/java/com/user/api/enterprise_appsec_lab/security/RequestIdFilter.java:26:        String id = UUID.randomUUID().toString();

grep -rnE "TrustManager|HostnameVerifier|checkServerTrusted|enabled-protocols|TLSv1|server\.ssl|http://" src/main/
-> src/main/resources/application.properties:27:app.cors.allowed-origins=${CORS_ORIGINS:http://localhost}

grep -rnE "BCryptPasswordEncoder|Argon2PasswordEncoder|DelegatingPasswordEncoder|NoOpPasswordEncoder|PasswordEncoder" src/main/
-> SecurityConfig.java:88:    public PasswordEncoder passwordEncoder() {
-> SecurityConfig.java:89:        return new BCryptPasswordEncoder();
-> UserService.java:30:    private final PasswordEncoder passwordEncoder;
```

## 2. `alams3c code.secrets` triage (`2026-12-30T03:08:38.779866124Z`)

`102` files scanned, `4` `MEDIUM` findings (`0` `CRITICAL`, `0` `HIGH`, `0` `LOW`, `0` `INFO`):

| Rule ID | Location | Snippet (masked) | Triage |
| --- | --- | --- | --- |
| `SEC-JWT` | `src/test/java/com/user/api/enterprise_appsec_lab/security/SecurityMatrixTests.java:137` | `Bearer [REDACTED]…[len=48,sha256=6f0ad151]` | False positive — synthetic invalid token fixture (`s02_tokenSignatureRusak_401`) |
| `SEC-GENERIC-PROPERTY` | `src/test/resources/application-test.properties:7` | `app.jwt.secret=[REDACTED],sha256=cb48de3a]` | Test-only secret for `@ActiveProfiles("test")` |
| `SEC-GENERIC-PROPERTY` | `.env:4` | `JWT_SECRET=[REDACTED],sha256=bc500d75]` | Expected local env file (untracked in Git) |
| `SEC-GENERIC-PROPERTY` | `.env.example:4` | `JWT_SECRET=[REDACTED],sha256=01258046]` | False positive — template placeholder |

Result: **`0` real secrets committed in Git source code.**

## 3. Patch & intermediate errors caught during rollout

Files changed on `springboot-appsec-blueprint` (`main`):
- `AesGcmConverter.java` (`AES/GCM/NoPadding`, 12-byte `SecureRandom` IV, 128-bit GCM tag, `"v1:"` prefix, `APP_DATA_KEY_BASE64`)
- `V8__update_phone_to_varchar_255.sql` (widens `users.phone` to `VARCHAR(255)`)
- `User.java`, `UserRequest.java`
- `SecurityConfig.java` (`DelegatingPasswordEncoder` + `BCrypt(12)` + `setDefaultPasswordEncoderForMatches`, HSTS `maxAgeInSeconds(31536000)` + `includeSubDomains(true)`)
- `JwtConfig.java`, `JwtProperties.java`, `JwtService.java` (`HS256` → `RS256` via `RSAPrivateKey` / `RSAPublicKey`, keeping `iss` + `aud` validation)
- `application.properties` (`spring.config.import=optional:file:.env[.properties]`), `application-prod.properties` (`TLSv1.2,TLSv1.3`), `application-test.properties`, `.env.example`, `.gitignore`

Intermediate errors resolved:
- `ERROR: value too long for type character varying(30)` (`SQLState: 22001`, `29/29` errors) → resolved by `V8__update_phone_to_varchar_255.sql` + column length update.
- `PlaceholderResolutionException: Could not resolve placeholder 'APP_DATA_KEY_BASE64'` on IDE startup → resolved by `spring.config.import=optional:file:.env[.properties]`.

## 4. `AFTER` verification (`2026-12-30`)

### Automated regression suite (`SecurityMatrixTests`)
```text
Tests run: 29, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS (Total time: 33.013 s)
```

### `alams3c web jwt` (`RS256` + `iss` + `aud`)
```text
read -rs "TOKEN?Paste JWT baru: "; echo
java -jar ~/portfolio/alams3c/target/alams3c.jar web jwt --token "$TOKEN"

0 Findings
```
(Progression: `2 Findings` [`JWT-007`, `JWT-002`] → `1 Findings` [`JWT-002`] → **`0 Findings`**.)

### Live PostgreSQL ciphertext check (`pg-dev` / `appsec`)

**`BEFORE` (legacy plaintext rows created prior to `AesGcmConverter`):**
```text
 id | phone_prefix  | length 
----+---------------+--------
  4 | 0544202403    |     10
  8 | 0544203342403 |     13
  7 | 0544203342403 |     13
```

**`AFTER` (`PATCH /api/users/4` with synthetic `"phone": "081200009999"`):**
```text
PATCH HTTP 200
 id |  phone_prefix   | length 
----+-----------------+--------
  4 | v1:65Dz0GRLe8I2 |     59
(1 row)
```
Observation: `users.phone` for `id=4` is now stored as a version-prefixed `AES-256-GCM` ciphertext (`v1:...`, `length 59`), while existing legacy plaintext rows (`id=7, 8`) remain readable thanks to the `"v1:"` prefix check in `convertToEntityAttribute`.
