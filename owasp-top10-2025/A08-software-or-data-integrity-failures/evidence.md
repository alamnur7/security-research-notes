# A08:2025 — Lab Evidence

Verified outputs from `springboot-appsec-blueprint` (`main`) collected during the `A08:2025` audit and hardening (`2026-12-31`). Zero real credentials, tokens, or `.env` values are included.

## 1. Static Baseline Audit (`BEFORE`)

```text
=== 1. Native Java Deserialization (CWE-502) ===
(tidak ada hit)
=== 2. Jackson Polymorphic Typing ===
(tidak ada hit)
=== 3. Dynamic Class Loading / ScriptEngine ===
(tidak ada hit)
=== 4. System-scope / Local JAR di pom.xml ===
(tidak ada hit)
=== 5. External Script/CSS tanpa SRI (CWE-830) di static/ ===
(tidak ada hit)
=== 6. Cookie Scope / Domain (CWE-565 / CWE-784) ===
(tidak ada hit)
=== 7. CI/CD Workflows & CODEOWNERS ===
(tidak ada .github/workflows/)
```

## 2. Baseline `Dockerfile` (`BEFORE`)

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

Updated line `12` (`AFTER`):

```dockerfile
ENTRYPOINT ["java", "-Djdk.serialFilter=!*", "-jar", "/app/app.jar"]
```

## 3. Local Integrity & Flag Verification (`AFTER`)

Commands executed in `~/portfolio/springboot-appsec-blueprint`:

```bash
grep -qE "<scope>system</scope>|<systemPath>" pom.xml && echo "FAIL" || echo "OK: no system-scope"
./mvnw -B -q -DskipTests package
(cd target && sha256sum *.jar > checksums.sha256 && sha256sum -c checksums.sha256 && cat checksums.sha256)
java -Djdk.serialFilter='!*' -version
```

Observed output:

```text
OK: no system-scope
spring-boot-enterprise-appsec-lab-0.0.1-SNAPSHOT.jar: OK
0ffc31878561f902e9912dbe8ea7adf8db08e1bd292889d3beb1aa378768bf90  spring-boot-enterprise-appsec-lab-0.0.1-SNAPSHOT.jar
openjdk version "25.0.5" 2026-10-20
OpenJDK Runtime Environment (build 25.0.5+8-1-Debian)
OpenJDK 64-Bit Server VM (build 25.0.5+8-1-Debian, mixed mode, sharing)
```

## 4. Files Added on `main` (`springboot-appsec-blueprint`)

- `.github/CODEOWNERS` — requires review (`@alamnur7`) for `/.github/workflows/`, `/Dockerfile`, `/pom.xml`, and `/src/main/java/com/user/api/enterprise_appsec_lab/security/`.
- `.github/workflows/ci-integrity.yml` — `permissions: contents: read`, SHA-pinned `actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683`, system-scope rejection check, Maven build, and `SHA-256` generation + verification (`actions/setup-java@v4` SHA pinning and `cosign` keyless signing tracked as residuals).
