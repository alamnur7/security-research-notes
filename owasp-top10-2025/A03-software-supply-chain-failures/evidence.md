# A03:2025 Software Supply Chain Failures Evidence Log

All local checks performed on `2026-12-27` / `2026-12-28` against `springboot-appsec-blueprint` (`main`). No `.env` contents, tokens, or real secrets are recorded.

## 1. Root-level & CI/CD inventory (`springboot-appsec-blueprint`)

- `.github/workflows/`: *(absent)*
- `.mvn/wrapper/`: `maven-wrapper.properties` (`168` bytes)
- Root files present: `Dockerfile` (`310` B), `.dockerignore` (`24` B), `docker-compose.yaml` (`548` B), `pom.xml` (`5293` B), `mvnw`, `mvnw.cmd`, `baseline/`, `docs/`, `.env` (untracked in Git), `.env.example`, `zap-report-auth.html` (`95212` B), `zap-report-unauth.html` (`94181` B).

## 2. `alams3c code deps` vs actual resolved Maven dependencies

### `alams3c code deps`
```text
Results folder: /home/squi7/portfolio/alams3c/workspace/a03-deps/local-code/20261227-171112
Dec 27, 2026 11:11:13 AM io.github.alamnur7.alams3c.core.module.ModuleRegistry run
INFO: Module code.deps: PARTIAL (2 items, 0 findings, 921 ms)
[PARTIAL] code.deps: 2 dependencies from 1 manifest, 0 Vulnerabilities; 17 dependencies without specific versions could not be checked (2 items, 0 findings)
No findings.
JSON report: /home/squi7/portfolio/alams3c/workspace/a03-deps/local-code/20261227-171112/findings-code.deps.json
```

### Actual resolved dependency count (`./mvnw dependency:list`)
```bash
./mvnw -q dependency:list -DoutputFile=/tmp/deps-resolved.txt \
  && grep -cE "^   [a-zA-Z0-9._-]+:" /tmp/deps-resolved.txt \
  && rm -f /tmp/deps-resolved.txt
```
Output:
```text
160
```

Coverage ratio: `2 / 160` = **`1.25%`** checked (`98.75%` blind spot for static `<version>` XML parsing).

## 3. Floating version & Jackson polymorphic typing checks

```text
grep -rnE "<version>.*(\[|,|LATEST|RELEASE|\+)" ~/portfolio/springboot-appsec-blueprint/pom.xml
(tidak ada floating version di pom.xml)

grep -rnE "enableDefaultTyping|activateDefaultTyping|@JsonTypeInfo" ~/portfolio/springboot-appsec-blueprint/src/
(tidak ada polymorphic typing)
```

## 4. Root configuration snapshots

### `Dockerfile`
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

### `.dockerignore`
```text
target/
.git/
.env
*.pem
```

### `docker-compose.yaml`
```yaml
name: enterprise-appsec-lab
services:
  app:
    build: .
    env_file: .env
    ports:
      - "8080:8080"
    depends_on:
      db:
        condition: service_healthy

  db:
    image: postgres:18
    ports:
      - "5433:5432"
    environment:
      POSTGRES_USER: ${DB_USER}
      POSTGRES_PASSWORD: ${DB_PASSWORD}
      POSTGRES_DB: appsec
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${DB_USER} -d appsec"]
      interval: 5s
      timeout: 5s
      retries: 10
    volumes:
      - dbdata:/var/lib/postgresql

volumes:
  dbdata:
```

### `.mvn/wrapper/maven-wrapper.properties`
```properties
wrapperVersion=3.3.4
distributionType=only-script
distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.10.1/apache-maven-3.10.1-bin.zip
```

## 5. `alams3c` GitHub Actions `gitleaks` CI log excerpt

```text
Run gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7
gitleaks version: 8.24.3
event type: push
gitleaks cmd: gitleaks detect --redact -v --exit-code=2 --report-format=sarif --report-path=results.sarif --log-level=debug --log-opts=-1
Finding:     String line = "API_TOKEN=REDACTED"
Secret:      REDACTED
RuleID:      generic-api-key
Entropy:     3.584963
File:        src/test/java/io/github/alamnur7/alams3c/code/secrets/SecretScannerTest.java
Line:        83
Commit:      b1d700416381390d8ee6299f4e5583d89df449cf
Date:        2026-12-27T08:02:58Z
8:03AM INF 1 commits scanned.
8:03AM WRN leaks found: 1
```
## 6. CycloneDX 1.6 SBOM, OSV, Trivy & Reachability Triage

### 6.1 SBOM generation (`cyclonedx-maven-plugin:2.9.1`)
```text
bomFormat: CycloneDX | specVersion: 1.6
serialNumber present: True
total components: 120

=== Top 10 groups ===
 42  org.springframework.boot
 12  org.springframework
  8  org.springframework.security
  4  io.micrometer
  3  org.glassfish.jaxb
  3  org.apache.tomcat.embed
  3  io.swagger.core.v3
  2  ch.qos.logback
  2  org.apache.logging.log4j
  2  org.slf4j
```

### 6.2 `log4j` quick check & OSV batch scan (`api.osv.dev/v1/querybatch`)
```text
=== Cek komponen log4j dari SBOM ===
- org.apache.logging.log4j:log4j-to-slf4j:2.26.1
- org.apache.logging.log4j:log4j-api:2.26.1

Querying OSV for 120 components...
OSV vulnerable components: 1 / 120
- org.apache.tomcat.embed:tomcat-embed-core:11.0.27 -> GHSA-hjgg-fgrg-v37h
```

### 6.3 `trivy sbom target/bom.json` & reachability check
```text
Target: Java (jar)
Total: 1 (UNKNOWN: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 1)
Library: org.apache.tomcat.embed:tomcat-embed-core
Vulnerability: CVE-2026-118028
Severity: CRITICAL | Status: fixed
Installed Version: 11.0.27
Fixed Version: 11.0.29, 10.1.62, 9.0.124
Title: tomcat: Apache Tomcat: RewriteValve [F]/[G]/[R] rule matches do not stop processing
Ref: https://avd.aquasec.com/nvd/cve-2026-118028
```

Reachability check:
```text
grep -rnE "RewriteValve|rewrite\.config|context\.xml" src/ pom.xml
(tidak ada RewriteValve di repo)
```
## 7. Remediation & re-verification (`BEFORE` `11.0.27` → `AFTER` `11.0.29`)

### `pom.xml:32`
```xml
<tomcat.version>11.0.29</tomcat.version>
```

### Regenerated `target/bom.json` (`org.apache.tomcat.embed`)
```text
- org.apache.tomcat.embed:tomcat-embed-el:11.0.29
- org.apache.tomcat.embed:tomcat-embed-core:11.0.29
- org.apache.tomcat.embed:tomcat-embed-websocket:11.0.29
```

### Re-scan: `trivy sbom target/bom.json`
```text
Target: Java (jar)
Vulnerabilities: 0
```
## 8. `alams3c code deps --sbom` upgrade verification (`tomcat-embed-core:11.0.27`)

After adding `--sbom` CycloneDX support to `alams3c`:

```bash
./mvnw -Dtomcat.version=11.0.27   org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom   -DoutputFormat=json -DoutputName=bom

java -jar ~/portfolio/alams3c/target/alams3c.jar code deps   --path .   --sbom target/bom.json   --workspace /tmp/alams3c-sbom-check
```

Output:
```text
INFO: Module code.deps: SUCCESS (120 items, 1 finding, 1,286 ms)
[SUCCESS] code.deps: 120 dependencies from 1 CycloneDX SBOM, 1 Vulnerabilities (120 items, 1 finding)
1 finding written to /tmp/alams3c-sbom-check/local-code/20261227-180039/findings-code.deps.json
CRITICAL: 1 | HIGH: 0 | MEDIUM: 0 | LOW: 0 | INFO: 0
```
## 9. `alams3c code deps --generate-sbom` (`BEFORE` vs `AFTER`)

### `BEFORE` (`vuln/a03-sca-tomcat`, `tomcat-embed-core:11.0.27`)
```text
INFO: Module code.deps: SUCCESS (120 items, 1 finding, 154 ms)
[SUCCESS] code.deps: 120 dependencies from 1 CycloneDX SBOM, 1 Vulnerabilities (120 items, 1 finding)
CRITICAL: 1 | HIGH: 0 | MEDIUM: 0 | LOW: 0 | INFO: 0
```
Finding (`findings-code.deps.json`):
- `ruleId`: `SCA-GHSA-hjgg-fgrg-v37h`
- `title`: `GHSA-hjgg-fgrg-v37h: org.apache.tomcat.embed:tomcat-embed-core@11.0.27`
- `severity`: `CRITICAL` | `confidence`: `HIGH`
- `location`: `target/alams3c-bom.json (org.apache.tomcat.embed:tomcat-embed-core@11.0.27)`
- `references`: `https://osv.dev/vulnerability/GHSA-hjgg-fgrg-v37h`, `BIT-tomcat-2026-118028`, `CVE-2026-118028`

### `AFTER` (`main`, `tomcat-embed-core:11.0.29`)
```text
INFO: Module code.deps: SUCCESS (120 items, 0 findings, 61 ms)
[SUCCESS] code.deps: 120 dependencies from 1 CycloneDX SBOM, 0 Vulnerabilities (120 items, 0 findings)
No findings.
CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 0 | INFO: 0
```
