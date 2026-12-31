# A08:2025 Software and Data Integrity Failures
> Level: L3 | Status: verified (`BEFORE` 7-check audit: `0` code-level hits, missing CI/CD integrity gate & `CODEOWNERS`; `AFTER` `.github/CODEOWNERS`, `.github/workflows/ci-integrity.yml`, `Dockerfile` `-Djdk.serialFilter=!*`, local `SHA-256` checksum verification) | Tested version: Java `25.0.5` host / `eclipse-temurin:21` Dockerfile, Spring Boot 4.x (`springboot-appsec-blueprint` `main`)

## 1. One-sentence core idea

Software and data integrity failures occur when an application or delivery pipeline **trusts code, updates, artifacts, or serialized data without verifying their origin and integrity** — complementing `A03:2025` (*supply chain / courier security*) by enforcing *seal verification* inside your own trust boundaries.

## 2. Root cause

Audit of `springboot-appsec-blueprint` (`main`, `BEFORE`) confirmed **zero** code-level `A08:2025` antipatterns across all six static checks (`CWE-502` native Java deserialization, Jackson polymorphic typing, dynamic class loading / `ScriptEngine`, `<scope>system</scope>` local JARs, external CDN scripts/CSS without SRI `CWE-830`, and wide-scoped session cookies `CWE-565`/`CWE-784` — auth is stateless `RS256` JWT Bearer), and identified **one real hardening gap**:

- **Missing CI/CD integrity gate and ownership controls:** Neither `.github/workflows/` nor `.github/CODEOWNERS` existed, leaving pipeline/build/security file changes (`pom.xml`, `Dockerfile`, `security/`) without automated system-scope rejection, artifact `SHA-256` checksum generation/verification, or required review rules.
- **No JVM-wide deserialization backstop (`JEP 290`):** `Dockerfile` launched `java -jar /app/app.jar` without `-Djdk.serialFilter=!*` to globally block unexpected native Java deserialization if a transitive dependency ever exposed one.

## 3. How the attack works (prerequisites, impact)

- **Insecure deserialization (`CWE-502`):** Passing untrusted Base64-encoded Java serialized bytes (`rO0...` / `0xACED`) into `ObjectInputStream.readObject()` allows attackers to trigger classpath gadget chains for remote code execution.
- **Untrusted local/system-scope dependencies:** Pointing `pom.xml` to a manually downloaded JAR via `<scope>system</scope>` bypasses official repository controls and checksum/SCA enforcement.
- **Unverified CI/CD & artifact tampering:** Without `CODEOWNERS`, least-privilege workflow permissions, and artifact checksums/signatures, unauthorized edits to build pipelines or tampered build outputs can ship undetected.
- **Boundary vs `A03:2025`:** `A03` secures the external dependency ecosystem (*who shipped the package*), whereas `A08` enforces integrity verification inside the project's own pipeline and runtime (*did we verify the seal before trusting it*).

## 4. Vulnerable / baseline code (`BEFORE`)

- `.github/workflows/` and `.github/CODEOWNERS`: absent (`(tidak ada .github/workflows/)`).
- `Dockerfile:12`:
```dockerfile
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
```

## 5. Fix and trade-offs (`AFTER` applied on `main`)

- **Added `.github/CODEOWNERS`:** Requires review (`@alamnur7`) for changes to `/.github/workflows/`, `/Dockerfile`, `/pom.xml`, and `/src/main/java/com/user/api/enterprise_appsec_lab/security/`.
- **Added `.github/workflows/ci-integrity.yml`:**
  - Enforces least-privilege `permissions: contents: read`.
  - Pins `actions/checkout` to full commit SHA (`11bd71901bbe5b1630ceea73d27597364c9af683`, `v4.2.2`).
  - Fails the build if `<scope>system</scope>` or `<systemPath>` appears in `pom.xml`.
  - Builds the JAR (`./mvnw -B -q clean package -DskipTests`) and generates + verifies `SHA-256` checksums (`sha256sum *.jar > checksums.sha256 && sha256sum -c checksums.sha256`).
- **Added global JEP 290 filter in `Dockerfile:12`:**
```dockerfile
ENTRYPOINT ["java", "-Djdk.serialFilter=!*", "-jar", "/app/app.jar"]
```
  - Blocks all native Java deserialization JVM-wide while leaving Jackson JSON, Spring Boot, and PostgreSQL JDBC unaffected.
  - *Trade-off:* `checksums.sha256` provides tamper detection within the build run, while cryptographic provenance signing (`cosign` / Sigstore keyless OIDC) is deferred to release packaging.

## 6. Proof tests (negative, regression)

### `BEFORE` vs `AFTER` verification (`2026-12-31`)

| Check | `BEFORE` | `AFTER` |
| --- | --- | --- |
| Native Java deserialization (`CWE-502`) | `0` hits | `0` hits + global **`-Djdk.serialFilter=!*`** in `Dockerfile` |
| Jackson polymorphic typing / `ScriptEngine` | `0` hits | `0` hits |
| `<scope>system</scope>` / `<systemPath>` in `pom.xml` | `0` hits (manual check only) | **`OK: no system-scope`** (enforced in CI gate) |
| External CDN scripts/CSS without SRI (`CWE-830`) | `0` hits | `0` hits |
| Wide-scoped session cookies (`CWE-565`/`CWE-784`) | `0` hits (stateless JWT) | `0` hits |
| `.github/CODEOWNERS` & CI integrity workflow | Absent | Added (`ci-integrity.yml`, `CODEOWNERS`) |
| Artifact `SHA-256` checksum verification | Absent | **`spring-boot-enterprise-appsec-lab-0.0.1-SNAPSHOT.jar: OK`** (`0ffc31878561f902e9912dbe8ea7adf8db08e1bd292889d3beb1aa378768bf90`) |
| JVM `JEP 290` flag sanity check | Not set | `java -Djdk.serialFilter='!*' -version` accepted (`openjdk 25.0.5`) |

## 7. Detection and logging

- `ci-integrity.yml` fails closed on `<scope>system</scope>` / `<systemPath>` dependencies and mismatched `SHA-256` checksums.
- `.github/CODEOWNERS` enforces visibility on build, dependency, container, and security package changes.
- In `alams3c` (`IWA-Java` benchmark, `2026-12-31`), using CycloneDX SBOM (`target/sbom.json`) instead of raw `pom.xml` jumped detected vulnerabilities from `15` (`PARTIAL`, `22` deps) to **`259`** (`SUCCESS`, `192` deps) — illustrating why verified artifact metadata matters alongside `A03`/`A08` pipeline gates.

## 8. Residual risk and edge cases

- **No cryptographic artifact signing (`cosign` / Sigstore) yet:** `SHA-256` detects accidental/in-transit corruption relative to the same run, not a compromised registry/pipeline; release workflows should sign JAR/container images via keyless OIDC `cosign` and verify signatures before deploy.
- **Pin `actions/setup-java@v4` to full commit SHA:** Currently `actions/checkout` is SHA-pinned while `actions/setup-java` still uses a mutable major tag (`@v4`).
- **GitHub workflow not yet executed on remote runner:** Checks were verified locally; remote GitHub Actions execution and branch-protection enforcement (`CODEOWNERS` required review) remain to be enabled on GitHub repository settings.
- **Container image build not re-run here:** `Dockerfile` syntax (`-Djdk.serialFilter=!*`) was validated against host `openjdk 25.0.5`, not via a full `docker build` against `eclipse-temurin:21`.

## 9. Lab evidence

See [evidence.md](evidence.md) for the full `7`-check `BEFORE` audit outputs, `Dockerfile` snapshot, `SHA-256` artifact verification output, and `openjdk 25.0.5` JEP 290 flag check.

## 10. What I misunderstood at first

- **Treating `A08` as a duplicate of `A03`:** `A03` covers upstream supply-chain security (dependencies, build ecosystem, registry trust), whereas `A08` focuses on *verification decisions* your own app and pipeline make (signatures, checksums, deserialization filters, cookie boundaries).
- **Thinking "zero `ObjectInputStream` hits" means `A08` is finished:** Even with clean application code, missing CI/CD integrity checks (`CODEOWNERS`, pinned actions, artifact checksums, system-scope blocking) and missing JVM-wide deserialization filters (`JEP 290`) leave pipeline and runtime defense-in-depth gaps.

## 11. References and license

- OWASP Top 10:2025 — A08:2025 Software or Data Integrity Failures: `https://top10.owasp.org/2025/`
- Documentation license: CC BY 4.0; code/labs license: MIT (see root `LICENSE`).
