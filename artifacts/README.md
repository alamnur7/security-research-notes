# Test & Scan Artifacts

This directory stores sanitized, reproducible outputs backing `evidence.md` files (never raw `workspace/` dumps or unredacted reports).

## Evidence Directory Structure

```text
artifacts/
├── A02-security-misconfiguration/
│   ├── web-headers-before.json
│   └── web-cors-before.json
├── A03-software-supply-chain/
│   ├── trivy-sbom-before.txt
│   ├── trivy-sbom-after.txt
│   └── code-deps-after.json
├── A04-cryptographic-failures/
│   ├── code-secrets-sanitized.json
│   ├── web-jwt-after.txt
│   └── security-matrix-29.txt
├── A06-insecure-design/
│   └── security-matrix-29.txt
└── A07-authentication-failures/
    ├── web-jwt-before.txt
    └── web-jwt-after.txt
```

## Sanitization checklist before committing any artifact

1. Confirm **zero** raw JWTs, passwords, API keys, private keys, or `.env` values exist (values must be `[REDACTED]` or omitted).
2. Remove absolute workstation paths containing usernames when not required for reproducibility.
3. Keep only summary JSON/text files needed to verify the exact claims in `evidence.md` — never commit full `alams3c/workspace/` or `test-lab/` folders.
