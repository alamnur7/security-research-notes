# API7:2023 Server Side Request Forgery (SSRF)
> Level: L3 | Status: verified (`main`: `0` sinks/findings; isolated `vuln/api7-ssrf`: `CWE-918` confirmed) | Tested version: `springboot-appsec-blueprint` (`main` + `vuln/api7-ssrf`), `alams3c` `1.0.0`

## 1. One-sentence core idea

Server-Side Request Forgery (`CWE-918`) is a **destination-control failure** where an API lets untrusted input steer outbound server-side connections without strict scheme/host allowlisting, all-record IP range checks, DNS pinning, and redirect control.

## 2. Root cause

Apps frequently accept URLs for webhooks, previews, avatar imports, or HTML-to-PDF rendering and forward them straight to an HTTP client. String checks (`startsWith("https://")`, `contains("localhost")`) fail against authority confusion (`user@host`), alternative IP encodings (decimal/hex/IPv6), redirects (`301`/`302`/`307`/`308`), and DNS rebinding (TOCTOU between validation and connection).

## 3. How the attack works (prerequisites, impact)

* **Prerequisites:** Any endpoint or subsystem (HTTP client, webhook worker, HTML-to-PDF renderer, XML/SVG parser) that fetches a destination derived from user input or untrusted stored data.
* **Impact:** Depending on egress reachability and whether response bodies are returned, SSRF spans full-read disclosure, partial fingerprinting, or blind internal probing against private services, control planes, or cloud metadata endpoints.

## 4. Vulnerable code

On the isolated local branch **`vuln/api7-ssrf`** (never merged to `main`), `LabSsrfController` (`@Profile("dev")`, `LabSsrfController.java:28`) forwards a raw query parameter directly into `java.net.http.HttpClient`:

```java
@GetMapping("/fetch")
public String fetch(@RequestParam String url) throws IOException, InterruptedException {
    HttpRequest request = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .GET()
            .build();
    return httpClient.send(request, HttpResponse.BodyHandlers.ofString()).body();
}
```

## 5. Fix and trade-offs

* **`main` architectural defense:** `springboot-appsec-blueprint` has **`0` outbound HTTP/URL fetch sinks** and implements invoice PDF generation (`InvoicePdfService.java`) directly with **Apache PDFBox `3.0.8`** (`PDDocument`) rather than an HTML-to-PDF engine, eliminating PDF renderer SSRF by design.
* **`vuln/api7-ssrf` partial hardening:** Added `OutboundUrlPolicy.java` (strict `http`/`https` scheme, rejects user-info/fragment, exact hostname allowlist via IDN ASCII normalization, ports `80`/`443` only, resolves all A/AAAA records and rejects loopback/private/link-local/unspecified/multicast/CGNAT/IPv6 ULA/mapped CIDRs) and configured `HttpClient` with `Redirect.NEVER` and connect/request timeouts.
* **Trade-off / honest limitation:** `java.net.http.HttpClient` does not expose a built-in DNS pinning resolver hook, so validating `InetAddress.getAllByName(...)` before `httpClient.send(...)` reduces exposure but **does not fully eliminate DNS rebinding (TOCTOU)**. Production outbound fetchers should use a pinned `DnsResolver` (e.g., Apache HttpClient 5) or a dedicated enforcing egress proxy.

## 6. Proof tests (negative, regression)

* **`OutboundUrlPolicyTest` (JUnit 5, `mvn -q test -Dtest=OutboundUrlPolicyTest` — PASS):**
  * Accepts allowlisted HTTPS host (`https://images.partner.example/avatar.png`).
  * Rejects loopback (`127.0.0.1`), decimal IP (`2130706433`), IPv6 loopback (`[::1]`), user-info authority confusion (`images.partner.example@127.0.0.1`), disallowed scheme (`file:///etc/hosts`), and unexpected port (`8443`).
  * Blocks prohibited IP ranges (`127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `192.168.1.1`, `::1`, `fe80::1`) while allowing public IP (`93.184.216.34`).
* **`alams3c code deps --generate-sbom`:** `123` dependencies (including `pdfbox:3.0.8`), **`0` Vulnerabilities** (`975 ms`).

## 7. Detection and logging

Custom Semgrep rule `~/portfolio/alams3c/rules/api7-ssrf/api7-ssrf.yml` (`java-api7-ssrf-user-controlled-outbound-request`, `CWE-918`) intentionally acts as a **review-lead rule** rather than blindly trusting pre-flight URI checks:

* `main` (before & after returning from lab branch): **`0` SAST findings**.
* `vuln/api7-ssrf` `BEFORE`: **`1 MEDIUM`** (`HIGH` confidence, `LabSsrfController.java:28`).
* `vuln/api7-ssrf` `AFTER`: **`1 MEDIUM`** residual finding (`LabSsrfController.java:35`), correctly highlighting that `java.net.http.HttpClient` lacks transport-level DNS pinning.

## 8. Residual risk and edge cases

* No live HTTP canary SSRF test or DNS-rebinding integration test was executed in this pass.
* `alams3c` maps `CWE-918` under `category: A01:2025` (consistent with OWASP Top 10:2025); tracked here under `API7:2023`.
* Minor Repo 2 polish item spotted during `code inventory`: binary files under `data/profile-photos/*.jpg` emitted UTF-8 read diagnostics (`Input length = 1`).

## 9. Lab evidence

Full command transcripts, timestamps, and finding IDs are logged in [evidence.md](evidence.md).

## 10. What I misunderstood at first

Initially I expected adding `OutboundUrlPolicy.validate(...)` before `httpClient.send(...)` to drop the `alams3c` Semgrep rule to `0` findings. Keeping it flagged revealed the real engineering point: pre-flight validation with `java.net.http.HttpClient` does not pin the resolved IP at the socket layer, so treating a static helper alone as a complete SSRF sanitizer would have hidden a real TOCTOU/DNS-rebinding boundary gap.

## 11. References and license

* [OWASP API Security Top 10:2023 — API7: Server Side Request Forgery](https://www.google.com/search?q=https%3A%2F%2Fapi-security.owasp.org%2Feditions%2F2023%2Fen%2F0xa7-server-side-request-forgery%2F)
* [OWASP SSRF Prevention Cheat Sheet](https://www.google.com/search?q=https%3A%2F%2Fcheatsheetseries.owasp.org%2Fcheatsheets%2FServer_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
* [MITRE CWE-918: Server-Side Request Forgery](https://www.google.com/search?q=https%3A%2F%2Fcwe.mitre.org%2Fdata%2Fdefinitions%2F918.html)
* License: documentation under CC BY 4.0; code/rules under MIT (see root `LICENSE`).
