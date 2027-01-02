# security-research-notes

Evidence-driven application security (AppSec) research notes where every technical claim maps to a reproducible proof. Part of a three-repository AppSec portfolio alongside `springboot-appsec-blueprint` (multi-tenant Spring Boot lab) and `alams3c` (modular Java 25 AppSec CLI toolkit).

**Golden rule:** **one technical claim = one piece of evidence.** Claims that have not yet been verified in a lab are marked **`unverified`** or left out.

## Start reading here

1. [DISCLAIMER.md](DISCLAIMER.md) — ethical and legal scope boundaries.
2. [ATTRIBUTION.md](ATTRIBUTION.md) — official OWASP sources and licensing attribution.
3. Progress tables below — every topic starts as `roadmap` and is promoted to `L2`–`L4` only after lab/test evidence exists.
4. `templates/deep-note.md` (L3–L4) and `templates/lite-note.md` (L2) — standard note templates.
5. [docs/RUBRIC.md](docs/RUBRIC.md) — `L2`–`L4` maturity criteria, [docs/EVIDENCE-MANIFEST.md](docs/EVIDENCE-MANIFEST.md) — companion repo commit SHAs, and [artifacts/README.md](artifacts/README.md) — sanitized scan/test artifacts.
uh
## Progress — OWASP Top 10:2025

| Code | Topic | Target | Level | Verification | Evidence | 
| ----- | ----- | ----- | ----- | ----- | ----- | 
| A01:2025 | Broken Access Control | L3–L4 | L3 | verified (Z2, Z3) / partial | [README](owasp-top10-2025/A01-broken-access-control/README.md), [evidence](owasp-top10-2025/A01-broken-access-control/evidence.md) | 
| A02:2025 | Security Misconfiguration | L2 | L3 | verified (`BEFORE` & `AFTER`: CSP, CORS) | [README](owasp-top10-2025/A02-security-misconfiguration/README.md), [evidence](owasp-top10-2025/A02-security-misconfiguration/evidence.md) | 
| A03:2025 | Software Supply Chain Failures | L2 | L4 | verified & patched (`CVE-2026-118028`: `1` → `0`) | [README](owasp-top10-2025/A03-software-supply-chain-failures/README.md), [evidence](owasp-top10-2025/A03-software-supply-chain-failures/evidence.md) | 
| A04:2025 | Cryptographic Failures | L2 | L3 | verified (`RS256` `0` findings, `AES-GCM` `v1:...`, `29/29`) | [README](owasp-top10-2025/A04-cryptographic-failures/README.md), [evidence](owasp-top10-2025/A04-cryptographic-failures/evidence.md) |
| A05:2025 | Injection | L2 | L4 | verified (`main`: `0`/`0`; `vuln/a05-injection`: `HIGH` confirmed) | [README](owasp-top10-2025/A05-injection/README.md), [evidence](owasp-top10-2025/A05-injection/evidence.md) |  
| A06:2025 | Insecure Design | L2 | L3 | verified (`BEFORE` & `AFTER`: `29/29`, live `200`/`409`) | [README](owasp-top10-2025/A06-insecure-design/README.md), [evidence](owasp-top10-2025/A06-insecure-design/evidence.md) | 
| A07:2025 | Authentication Failures | L2 | L3 | verified (`BEFORE` & `AFTER`: `CWE-1464`, `JWT-007`) | [README](owasp-top10-2025/A07-authentication-failures/README.md), [evidence](owasp-top10-2025/A07-authentication-failures/evidence.md) | 
| A08:2025 | Software and Data Integrity Failures | L2 | L3 | verified (`ci-integrity.yml`, `CODEOWNERS`, `JEP 290`, `SHA-256`) | [README](owasp-top10-2025/A08-software-or-data-integrity-failures/README.md), [evidence](owasp-top10-2025/A08-software-or-data-integrity-failures/evidence.md) | 
| A09:2025 | Logging and Alerting Failures | L3 | L3 | verified (`CWE-117`, `CWE-778`, bearer noise fixed, `29/29`) | [README](owasp-top10-2025/A09-security-logging-and-alerting-failures/README.md), [evidence](owasp-top10-2025/A09-security-logging-and-alerting-failures/evidence.md) | 
| A10:2025 | Mishandling of Exceptional Conditions | L3 | L3 | verified (`33/33`, `code.sast` `2` → `0` findings) | [README](owasp-top10-2025/A10-mishandling-of-exceptional-conditions/README.md), [evidence](owasp-top10-2025/A10-mishandling-of-exceptional-conditions/evidence.md) |  

## Progress — OWASP API Security Top 10:2023

| Code | Topic | Target | Level | Verification | Evidence | 
| ----- | ----- | ----- | ----- | ----- | ----- | 
| API1:2023 | Broken Object Level Authorization (BOLA) | L3 | roadmap | unverified | \- | 
| API2:2023 | Broken Authentication | L2 | L3 | covered by `A07:2025` (`BEFORE` & `AFTER`) | [README](owasp-top10-2025/A07-authentication-failures/README.md), [evidence](owasp-top10-2025/A07-authentication-failures/evidence.md) | 
| API3:2023 | Broken Object Property Level Authorization | L3 | L3 | verified (write-side) / partial | [README](owasp-api-top10-2023/API3_broken_object_property_level_authorization_bopla/README.md), [evidence](owasp-api-top10-2023/API3_broken_object_property_level_authorization_bopla/evidence.md) | 
| API4:2023 | Unrestricted Resource Consumption | L2 | L2 | verified (`BEFORE` & `AFTER`: `33/33`, inventory `42` → `40`) | [README](owasp-api-top10-2023/API4-unrestricted-resource-consumption/README.md), [evidence](owasp-api-top10-2023/API4-unrestricted-resource-consumption/evidence.md) | 
| API5:2023 | Broken Function Level Authorization (BFLA) | L3 | L3 | verified (`BEFORE` & `AFTER`) | [README](owasp-api-top10-2023/API5-bfla/README.md), [evidence](owasp-api-top10-2023/API5-bfla/evidence.md) | 
| API6:2023 | Unrestricted Access to Sensitive Business Flows | L2 | L2 | verified (static inventory: `7` queries, `136` matches) | [README](owasp-api-top10-2023/API6-unrestricted-access-to-sensitive-business-flows/README.md), [evidence](owasp-api-top10-2023/API6-unrestricted-access-to-sensitive-business-flows/evidence.md) | 
| API7:2023 | Server Side Request Forgery (SSRF) | L2 | L3 | verified (`main`: `0` sinks; `vuln/api7-ssrf`: `CWE-918` + `OutboundUrlPolicyTest`) | [README](owasp-api-top10-2023/API7-ssrf/README.md), [evidence](owasp-api-top10-2023/API7-ssrf/evidence.md) | 
| API8:2023 | Security Misconfiguration | L2 | L3 | covered by `A02:2025` (`BEFORE` & `AFTER`) | [README](owasp-top10-2025/A02-security-misconfiguration/README.md), [evidence](owasp-top10-2025/A02-security-misconfiguration/evidence.md) | 
| API9:2023 | Improper Inventory Management | L2 | L2 | verified (static inventory: `21` routes, `12` queries / `277` matches; lab spec drift documented) | [README](owasp-api-top10-2023/API9-improper-inventory-management/README.md), [evidence](owasp-api-top10-2023/API9-improper-inventory-management/evidence.md) |  
| API10:2023 | Unsafe Consumption of APIs | L2 | L2 | verified (`code.sast`: `0` findings; static inventory: `12` queries / `135` matches) | [README](owasp-api-top10-2023/API10-unsafe-consumption-of-apis/README.md), [evidence](owasp-api-top10-2023/API10-unsafe-consumption-of-apis/evidence.md) |

## Running the labs

Folders under `labs/` and `rules/semgrep/` are created only once the first scenario is ready to verify. Every lab must:
- Run strictly inside an isolated local environment that you own.
- Use synthetic data (`example.com` / dummy accounts) with no real tokens or credentials.
- Include tests proving both that the vulnerable version reproduces the issue and that the fixed version blocks it.

## License

- **Code, labs, and Semgrep rules:** MIT License.
- **Written documentation and research notes:** Creative Commons Attribution 4.0 International (CC BY 4.0).

See [LICENSE](LICENSE) for details.