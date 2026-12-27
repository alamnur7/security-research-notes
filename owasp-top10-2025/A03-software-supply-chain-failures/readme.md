# A03:2025 Software Supply Chain Failures
> Level: L4 | Status: verified (CycloneDX 1.6 SBOM + OSV + Trivy + `CVE-2026-118028` reachability triage + root/build/container/CI audit on `main`) | Tested version: Java 25.0.5 (host) vs `eclipse-temurin:21-jdk`/`21-jre` (Dockerfile), Maven Wrapper `3.3.4` / Maven `3.10.1`, Apache Tomcat `11.0.27` (`BEFORE`) → `11.0.29` (`AFTER`), PostgreSQL `18`, `alams3c` 1.0.0 (`code.deps`), CycloneDX Maven Plugin `2.9.1`, Trivy, `gitleaks` `8.24.3`

## 1. One-sentence core idea

Software supply chain failures occur when an application builds, resolves, packages, or runs untrusted, unpinned, or unverified components — whether direct dependencies, transitive libraries, build wrappers, container base images, or CI/CD workflows — exposing runtime code even when first-party controller logic is clean.

## 2. Root cause

- **Incomplete SCA visibility (BOM blind spot):** `alams3c code deps` parses explicit `<version>` elements in `pom.xml`, missing Spring Boot parent-BOM-managed dependencies and all transitive dependencies. On `springboot-appsec-blueprint` (`main`), `code.deps` checked **`2` of `160`** resolved dependencies (**`1.25%` coverage**, `98.75%` blind spot).
- **Mutable tags & missing checksums:** `Dockerfile` uses mutable tags (`eclipse-temurin:21-jdk`, `eclipse-temurin:21-jre`), `docker-compose.yaml` uses `postgres:18` without a digest, and `.mvn/wrapper/maven-wrapper.properties` omits `distributionSha256Sum`.
- **Environment drift:** Host development runs **Java `25.0.5`**, whereas `Dockerfile` builds and runs on **Java `21`**.
- **Missing automated CI/CD gates in Repo 1:** `springboot-appsec-blueprint` has no `.github/workflows/` directory, so SBOM generation, SCA CVSS gates, container scanning, and secret scanning do not run automatically on push/PR.
- **Narrow CI commit window (observed in `alams3c`):** `gitleaks-action` ran with `--log-opts=-1`, scanning only the most recent commit — causing one commit (`b1d70041...`, `SecretScannerTest.java:83`) to fail red and the next commit to turn green without resolving the earlier history entry.

## 3. How the attack works (prerequisites, impact)

- **Transitive & BOM-hidden vulnerabilities:** Every resolved transitive dependency executes with the same JVM privileges as first-party code. A tool that silently reports `0 Vulnerabilities` while checking only `2` of `160` dependencies creates false confidence (e.g., missing a Log4Shell-class transitive CVE).
- **Unpinned images, wrappers & CI actions:** Mutable tags (`eclipse-temurin:21-jre`, `postgres:18`, `@v4` actions) can change contents upstream without code review. Omitting `distributionSha256Sum` in `maven-wrapper.properties` trusts TLS transport alone without verifying the Maven binary archive digest.
- **Over-exposed local compose bindings:** Binding `"8080:8080"` and `"5433:5432"` without `127.0.0.1:` exposes local dev services to all network interfaces rather than loopback only.
- **Expanded Docker build context:** Because `.dockerignore` excludes only `target/`, `.git/`, `.env`, and `*.pem`, `COPY . .` pulls `docs/`, `baseline/`, and `zap-report-*.html` into the builder stage.

## 4. Vulnerable / risky configuration observed (`main`)

### 4.1 `Dockerfile` (mutable tags, Java `21` vs host `25.0.5` drift, full `COPY . .`)
```dockerfile
FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY . .
RUN chmod +x mvnw && ./mvnw -q -DskipTests package

FROM eclipse-temurin:21-jre
RUN useradd -r -u 1001 appuser
WORKDIR /app
COPY --from=build --chown=1001:1001 /src/target/*.jar app.jar
USER 1001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
```
*(Positive control already present: multi-stage build and non-root runtime user `USER 1001`.)*

### 4.2 `.mvn/wrapper/maven-wrapper.properties` (missing `distributionSha256Sum`)
```properties
wrapperVersion=3.3.4
distributionType=only-script
distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.10.1/apache-maven-3.10.1-bin.zip
```

### 4.3 `docker-compose.yaml` (mutable `postgres:18`, wildcard host port bindings)
```yaml
services:
  app:
    build: .
    env_file: .env
    ports:
      - "8080:8080"
  db:
    image: postgres:18
    ports:
      - "5433:5432"
```

### 4.4 `alams3c` CI log (`gitleaks-action` SHA-pinned, but `--log-opts=-1`)
```text
Run gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7
gitleaks cmd: gitleaks detect --redact -v --exit-code=2 --report-format=sarif --report-path=results.sarif --log-level=debug --log-opts=-1
Finding:     String line = "API_TOKEN=REDACTED"
File:        src/test/java/io/github/alamnur7/alams3c/code/secrets/SecretScannerTest.java
Line:        83
Commit:      b1d700416381390d8ee6299f4e5583d89df449cf
```

## 5. Fix and trade-offs

- **Resolve the full Maven dependency graph / generate CycloneDX SBOM:** Use `mvn dependency:list` / `cyclonedx-maven-plugin` to generate an aggregate `bom.json` covering all `160` resolved dependencies, then feed the SBOM into OSV/Dependency-Track (or `dependency-check-maven` with `<failBuildOnCVSS>7</failBuildOnCVSS>`).
  - *Trade-off:* Full SBOM + NVD/OSV scanning adds build time and requires periodic allowlist/VEX triage for unreachable CVEs, but eliminates the `98.75%` static-`pom.xml` blind spot.
- **Pin digests & checksums:**
  - Add `distributionSha256Sum=<official-sha256>` to `.mvn/wrapper/maven-wrapper.properties`.
  - Pin `Dockerfile` base images and `docker-compose.yaml` `postgres:18` to immutable `@sha256:...` digests (and align container JDK version with host/target runtime).
  - *Trade-off:* Digest pinning requires automated update PRs (e.g., Dependabot/Renovate) so security patches are still rolled in regularly.
- **Harden `docker-compose.yaml` & `.dockerignore`:**
  - Bind local ports to `127.0.0.1:8080:8080` and `127.0.0.1:5433:5432`.
  - Add `zap-report-*.html`, `docs/`, `baseline/`, `.idea/`, and `*.md` to `.dockerignore`.
- **Fix CI `gitleaks` noise properly:** Add a narrow `.gitleaks.toml` allowlist for synthetic fixtures under `src/test/` (or inline `// gitleaks:allow`) and keep `gitleaks-action` pinned to its full commit SHA. Recognize that `--log-opts=-1` only validates the latest commit on push.
- **Add CI/CD gates to Repo 1:** Create `.github/workflows/` with SHA-pinned actions running tests, secret scan, CycloneDX SBOM generation, and SCA/container checks.

## 6. Proof tests (negative, regression)

```bash
# 1. Inventory root/CI/wrapper files in springboot-appsec-blueprint
ls -la ~/portfolio/springboot-appsec-blueprint
ls -la ~/portfolio/springboot-appsec-blueprint/.github/workflows/ 2>/dev/null || echo "(no .github/workflows)"
ls -la ~/portfolio/springboot-appsec-blueprint/.mvn/wrapper/

# 2. Run alams3c code deps (OSV lookup on pom.xml)
java -jar target/alams3c.jar code deps \
  --path ~/portfolio/springboot-appsec-blueprint \
  --workspace workspace/a03-deps

# 3. Compare against actual resolved Maven dependencies (direct + transitive)
cd ~/portfolio/springboot-appsec-blueprint
./mvnw -q dependency:list -DoutputFile=/tmp/deps-resolved.txt \
  && grep -cE "^   [a-zA-Z0-9._-]+:" /tmp/deps-resolved.txt \
  && rm -f /tmp/deps-resolved.txt

# 4. Check floating versions and Jackson polymorphic typing
grep -rnE "<version>.*(\[|,|LATEST|RELEASE|\+)" pom.xml || echo "(none)"
grep -rnE "enableDefaultTyping|activateDefaultTyping|@JsonTypeInfo" src/ || echo "(none)"
```

## 7. Detection and logging

### SCA comparison: `alams3c code.deps` vs `CycloneDX 1.6 SBOM + OSV` vs `Trivy`

| Scanner / Method | Components Checked | Transitive CVE Result |
| --- | --- | --- |
| `alams3c code.deps` (`pom.xml` static XML, pre-upgrade) | `2` / `160` (`1.25%`) | `0 Vulnerabilities` (`PARTIAL` — **missed `CVE-2026-118028`**) |
| `alams3c code.deps --sbom target/bom.json` (`11.0.27`) | `120` runtime/compile | **`CRITICAL: 1`** (`1,286 ms`, matches Trivy & OSV) |
| `alams3c code.deps --generate-sbom` (`BEFORE`, `vuln/a03-sca-tomcat`) | `120` runtime/compile (`target/alams3c-bom.json`) | **`CRITICAL: 1`** (`SCA-GHSA-hjgg-fgrg-v37h`, `154 ms`) |
| `alams3c code.deps --generate-sbom` (`AFTER`, `main`) | `120` runtime/compile (`target/alams3c-bom.json`) | **`0` findings** (`61 ms`) |
| `CycloneDX 1.6 SBOM` (`target/bom.json`) + `OSV` `querybatch` | `120` runtime/compile | **`1 / 120`** — `tomcat-embed-core:11.0.27` → `GHSA-hjgg-fgrg-v37h` |
| `trivy sbom target/bom.json` | `120` runtime/compile | **`CRITICAL: 1`** — `CVE-2026-118028` (fixed in `11.0.29`, `10.1.62`, `9.0.124`) |

### SBOM triage case studies (`target/bom.json`)

- **Rapid Log4j answer (no `log4j-core`):** `target/bom.json` immediately confirmed only `org.apache.logging.log4j:log4j-to-slf4j:2.26.1` and `org.apache.logging.log4j:log4j-api:2.26.1` are present — **not** `log4j-core`.
- **`CVE-2026-118028` / `GHSA-hjgg-fgrg-v37h` (reachability triage):**
  - **CVSS / severity:** `9.1` `CRITICAL` (`CISA-ADP`/NVD), Apache Tomcat rating `Important`, `CWE-698` (Execution After Redirect in `RewriteValve` `[F]`/`[G]`/`[R]` rules).
  - **Reachability check:** `grep -rnE "RewriteValve|rewrite\.config|context\.xml" src/ pom.xml` → **no matches** (`RewriteValve` is off by default).
  - **Actionable priority:** Present in runtime dependency graph (`11.0.27`), **not reachable** under current repo configuration — still recommended to upgrade Tomcat to **`11.0.29`** (`11.0.28` was not released) to close the latent vulnerability.

### Supply-chain control matrix (`springboot-appsec-blueprint` `main`)

| Control | Observed State | Status |
| --- | --- | --- |
| Floating Maven versions (`[`, `,`, `LATEST`, `RELEASE`, `+`) | `0` hits in `pom.xml` | Good |
| Jackson polymorphic deserialization (`enableDefaultTyping`, `activateDefaultTyping`, `@JsonTypeInfo`) | `0` hits in `src/` | Good |
| Docker non-root runtime user | `useradd -r -u 1001 appuser` + `USER 1001` | Good |
| Secrets excluded from Docker context & Git | `.env` in `.dockerignore` and untracked in Git | Good |
| Maven Wrapper HTTPS URL | `https://repo.maven.apache.org/.../apache-maven-3.10.1-bin.zip` | Good (needs `distributionSha256Sum`) |
| `alams3c code deps` coverage | `2` checked, `17` skipped (`PARTIAL`), `0` CVEs reported | **Blind spot** (`2 / 160` = `1.25%`) |
| Actual resolved Maven dependencies | `160` direct + transitive | Unscanned by `code.deps` |
| Container image digest pinning (`Dockerfile` & `docker-compose.yaml`) | Mutable tags (`21-jdk`, `21-jre`, `postgres:18`) | Gap |
| Host vs container JDK alignment | Host `25.0.5` vs Dockerfile `21` | Drift |
| Localhost port binding (`docker-compose.yaml`) | `"8080:8080"`, `"5433:5432"` (all interfaces) | Gap |
| `.dockerignore` cleanliness | Only `target/`, `.git/`, `.env`, `*.pem` | Gap (`zap-report-*.html`, `docs/`) |
| Automated CI/CD security gates (`.github/workflows/`) | Directory absent in Repo 1 | Gap |

## 8. Residual risk and edge cases

- **Test-scope dependencies (`40` of `160`):** `CycloneDX 1.6` (`target/bom.json`) covered the `120` runtime/compile components shipped in production and found `CVE-2026-118028` (`tomcat-embed-core:11.0.27`). The remaining `40` `test`-only dependencies were not included in the runtime SBOM.
- **Patch verified (`AFTER`):** Added `<tomcat.version>11.0.29</tomcat.version>` in `pom.xml:32`; all three `org.apache.tomcat.embed` artifacts (`core`, `el`, `websocket`) resolved to `11.0.29`, and `trivy sbom target/bom.json` dropped from **`1 CRITICAL` (`CVE-2026-118028`)** to **`0` vulnerabilities**.
- **Out-of-scope enterprise controls:** Private artifact repository routing (`exclusive-content` rules against Dependency Confusion), Sigstore/cosign artifact signing, SLSA Level 2–3 provenance, and canary/staged rollouts are not implemented in this single-developer local lab.
- **No offensive PoCs run:** Log4Shell/JNDI exploitation and public registry Dependency Confusion publishing are intentionally excluded; verification focuses on static/build/container hygiene and SCA coverage measurement.

## 9. Lab evidence

See [evidence.md](evidence.md) for exact command outputs, root-file snapshots, and the `alams3c` `gitleaks` CI log excerpt.

| Metric | Result |
| --- | --- |
| `alams3c code deps` (`main`) | `PARTIAL` (`2` checked, `17` skipped without explicit `<version>`, `0` vulns, `921 ms`) |
| `./mvnw dependency:list` (`main`) | **`160`** resolved dependencies (direct + transitive) |
| Effective `code.deps` coverage | **`1.25%`** (`2 / 160` total) / **`1.67%`** (`2 / 120` runtime) |
| CycloneDX 1.6 SBOM (`target/bom.json`) | `120` runtime/compile components (`serialNumber: True`) |
| `OSV` + `trivy sbom` (`BEFORE`, `11.0.27`) | **`1 CRITICAL`** (`CVE-2026-118028` / `GHSA-hjgg-fgrg-v37h`, fixed `11.0.29`) |
| `trivy sbom` (`AFTER`, `pom.xml:32` → `11.0.29`) | **`0` vulnerabilities** (`core`, `el`, `websocket` all at `11.0.29`) |
| `log4j` SBOM check | `log4j-to-slf4j:2.26.1` + `log4j-api:2.26.1` (no `log4j-core`) |
| `RewriteValve` reachability | Not used in `src/` or `pom.xml` (latent, non-reachable on current config) |
| Floating version hits in `pom.xml` | `0` |
| Polymorphic Jackson typing hits in `src/` | `0` |
| `.github/workflows/` in Repo 1 | Absent |

## 10. What I misunderstood at first

- **Trusting `0 Vulnerabilities` from `code.deps` without inspecting `PARTIAL`:** At first glance `0 findings` looks clean, but `17` direct dependencies (plus all transitive libraries) were never checked because Maven resolves their versions via the Spring Boot parent BOM.
- **Why CI `gitleaks` turned red on one commit and green on the next:** The red run did **not** mean the problem was fixed — `--log-opts=-1` scanned only the single latest commit (`b1d70041...`), so any subsequent commit that did not touch `SecretScannerTest.java:83` passed green.
- **Assuming `alams3c` CI lacked action pinning:** Reviewing the CI log confirmed `gitleaks-action` was already pinned to a full commit SHA (`ff98106e4c7b2bc287b24eaf42907196329070c7`).

## 11. References and license

- OWASP Top 10:2025 — A03:2025 Software Supply Chain Failures: `https://top10.owasp.org/2025/`
- Documentation license: CC BY 4.0; code/labs license: MIT (see root `LICENSE`).
