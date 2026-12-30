# Companion Repository Evidence Manifest

Maps each verified research note in `security-research-notes` to the exact branch and commit SHA of the companion repositories so every claim stays traceable over time.

> Run the helper command below locally inside each companion repository, then replace `PENDING_LOCAL_SHA` with the printed short SHA before pushing.

```zsh
# In ~/portfolio/springboot-appsec-blueprint
git log -1 --format="%h %ad %s" --date=short

# In ~/portfolio/alams3c
git log -1 --format="%h %ad %s" --date=short
```

## `springboot-appsec-blueprint`

| Topic / Branch | Purpose | Commit SHA | Verified Date |
| --- | --- | --- | --- |
| `main` | Latest hardened baseline (`A01`–`A07`, `API3`, `API5`, `API8`) | `PENDING_LOCAL_SHA` | `2026-12-30` |
| `vuln/a01-bac-lab` | `A01:2025` `BEFORE` (Z2/Z3) | `PENDING_LOCAL_SHA` | `2026-12-25` |
| `vuln/api3-bopla-lab` | `API3:2023` `BEFORE` (Mass Assignment / BOPLA) | `PENDING_LOCAL_SHA` | `2026-12-26` |
| `vuln/api5-bfla-lab` | `API5:2023` `BEFORE` (BFLA) | `PENDING_LOCAL_SHA` | `2026-12-26` |
| `vuln/a02-misconfig-lab` | `A02:2025` / `API8:2023` `BEFORE` (CSP & CORS) | `PENDING_LOCAL_SHA` | `2026-12-27` |
| `vuln/a03-sca-tomcat` | `A03:2025` `BEFORE` (`tomcat-embed-core:11.0.27`) | `PENDING_LOCAL_SHA` | `2026-12-27` |

## `alams3c`

| Component / Tag | Version | Commit SHA | Notes |
| --- | --- | --- | --- |
| `alams3c` CLI toolkit | `1.0.0` | `PENDING_LOCAL_SHA` | Includes `code.deps --sbom` / `--generate-sbom`, `code.secrets`, `web.headers`, `web.cors`, `web.bfla`, `web.jwt` |
