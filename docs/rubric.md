# Research Maturity Rubric (`L2`–`L4`)

Every topic in `README.md` starts at `roadmap` and moves up only when every criterion for that level is backed by reproducible evidence in its folder (`README.md` + `evidence.md`).

| Level | Template | Required Evidence | Verification Standard |
| --- | --- | --- | --- |
| **`roadmap`** | — | Topic listed in progress table only. | No lab or audit claims (`unverified`). |
| **`L2`** (Foundational Verified) | `templates/lite-note.md` | Core concept, root cause, affected code/config snippet, and at least **one** reproducible check (`grep`, scanner output, or manual HTTP probe). | Single-state verification (`main` baseline or single `BEFORE` proof). Zero secrets or raw tokens. |
| **`L3`** (Applied `BEFORE` / `AFTER`) | `templates/deep-note.md` (all 11 sections) | Static code review **plus** dynamic HTTP/DB/tool verification showing both the vulnerable/baseline behavior (`BEFORE`) and the remediated state (`AFTER`), including residual risks and trade-offs. | Automated regression test (`SecurityMatrixTests` or equivalent) **or** paired `BEFORE`/`AFTER` live captures with timestamps, status codes, and correlation IDs (`X-Request-Id`/`traceId`). |
| **`L4`** (Deep Triage & Tooling Benchmark) | `templates/deep-note.md` (all 11 sections) | Everything required for `L3`, **plus** cross-tool verification (e.g., `alams3c` vs `Trivy`/OSV), explicit **reachability triage**, and documented false-positive/blind-spot analysis. | Exact version/CVE/advisory mapping, dependency or runtime scope accounting (e.g., runtime vs. test-scope), and patch verified down to `0` findings with regression suite green. |

## Cross-cutting rules for all levels

1. **One technical claim = one piece of evidence** recorded in `evidence.md`.
2. **Exact claim boundaries:** State what a test *actually* proves (for example, CORS reflection headers on a `401` response vs. authenticated browser exfiltration, or a latent non-reachable CVE vs. an exploitable path).
3. **No fabricated data or real secrets:** Never record real passwords, `.env` values, private keys, or full live JWTs. Redact tokens and keep only synthetic test accounts.
4. **Companion repo traceability:** Record branch names and commit SHAs in [EVIDENCE-MANIFEST.md](https://www.google.com/search?q=EVIDENCE-MANIFEST.md).
