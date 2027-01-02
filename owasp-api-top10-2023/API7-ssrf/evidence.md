# API7:2023 Evidence Log

Every claim in [README.md](README.md) maps directly to the outputs recorded below from `springboot-appsec-blueprint` (`main` and isolated branch `vuln/api7-ssrf`) and `alams3c`.

## 1. `main` Outbound Sink & PDF Library Audit

Command:

```bash
cd ~/portfolio/springboot-appsec-blueprint && \
(grep -rnE "RestTemplate|RestClient|WebClient|HttpURLConnection|HttpClient|openConnection|openStream|URI\.create|new URI|InetAddress\.get|ImageIO\.read\(" src/main/java/ || echo "(0 hits)") && \
(grep -rnE "DocumentBuilder|SAXParser|XMLReader|PDDocument|loadExternal|externalResources" src/main/java/ || echo "(0 hits)") && \
grep -n -C 2 "pdfbox" pom.xml
```

Results:

* Outbound HTTP / URL / `ImageIO.read` sinks: **`(0 hits)`**
* XML / PDF / HTML / SVG: only `InvoicePdfService.java:6,43,56` using Apache PDFBox `PDDocument` (no HTML-to-PDF engine).
* `pom.xml:121-125`: `org.apache.pdfbox:pdfbox:3.0.8`.

## 2. Dependency Check After Adding PDFBox (`20270102-122123`)

Command:

```bash
alams3c code deps \
  --path ~/portfolio/springboot-appsec-blueprint \
  --workspace ~/portfolio/alams3c/workspace/springboot-appsec-blueprint \
  --generate-sbom
```

Results:

* Status: `SUCCESS` (`975 ms`)
* Dependencies: `123` from 1 CycloneDX SBOM
* Vulnerabilities: **`0`** (`0 findings`)

## 3. `alams3c code sast` Baseline on `main` (`20270102-123148`)

* Rule: `~/portfolio/alams3c/rules/api7-ssrf/api7-ssrf.yml` (`java-api7-ssrf-user-controlled-outbound-request`)
* Status: `SUCCESS` (`3,635 ms`)
* Findings: **`0`**

## 4. `alams3c code inventory` Search Diagnostics (`2027-01-02T12:34:31.700319503Z`)

* Queries: `9`, Matches: `376`, Truncated: `false`
* Confirmed `ProfilePhotoService.java:112,135-136` (symlink rejection + path normalization + `startsWith(baseDirectory)`) and `InvoicePdfService.java` (direct PDFBox rendering).
* Observed Repo 2 diagnostic: `Could not read data/profile-photos/*.jpg: Input length = 1` (binary image files read as text during inventory search).

## 5. Isolated Lab Branch `vuln/api7-ssrf` — `BEFORE` (`20270102-123855`)

Added `@Profile("dev")` `LabSsrfController.java` (`GET /api/lab/ssrf/fetch?url=...`) forwarding raw `url` to `HttpClient.newHttpClient().send(...)`.

* Status: `SUCCESS` (`3,762 ms`)
* Findings: **`1`** (`CRITICAL: 0 | HIGH: 0 | MEDIUM: 1 | LOW: 0 | INFO: 0`)
* Finding ID: `047bb4bf6243db6f9bae0ef6`
* Rule ID: `java-api7-ssrf-user-controlled-outbound-request`
* CWE: `CWE-918` | Category: `A01:2025` | Confidence: `HIGH`
* Location: `src/main/java/com/user/api/enterprise_appsec_lab/controller/LabSsrfController.java:28`
* Snippet: `return httpClient.send(request, HttpResponse.BodyHandlers.ofString()).body();`

## 6. Isolated Lab Branch `vuln/api7-ssrf` — `AFTER` (`20270102-124355`)

Added `OutboundUrlPolicy.java` (scheme/host/port/userinfo/fragment validation + all-A/AAAA CIDR check), updated `LabSsrfController.java` (`Redirect.NEVER`, connect/request timeouts, `OutboundUrlPolicy.validate(url)`), and added `OutboundUrlPolicyTest.java`.

* `mvn -q test -Dtest=OutboundUrlPolicyTest`: **PASS** (exit code `0`)
* `alams3c code sast` (`api7-ssrf.yml`): `SUCCESS` (`3,962 ms`), **`1 MEDIUM`** residual review-lead finding (`fba352cc717b764902a4a56b`, `LabSsrfController.java:35`, `CWE-918`), reflecting that `java.net.http.HttpClient` does not provide built-in transport-level DNS pinning.

## 7. Post-Checkout Clean Verification on `main` (`20270102-124837`)

After committing the lab files solely on `vuln/api7-ssrf` and checking out `main`:

* `alams3c code sast` (`api7-ssrf.yml`): `SUCCESS` (`3,606 ms`), **`0 SAST findings`** (`No findings.`).

## 8. Not Audited / Out of Scope in This Pass

* No live HTTP canary SSRF test or DNS-rebinding integration test executed.
* `alams3c` rule remains intentionally conservative (review-lead) until transport-level DNS pinning or egress proxy enforcement is present.
