# API4:2023 Unrestricted Resource Consumption

**Maturity level:** `L2` (baseline controls audited, three concrete gaps fixed and re-verified with `alams3c code inventory` and `mvn test`).
**Evidence log:** [evidence.md](evidence.md)

## Core idea (in my own words)

API4:2023 happens when an API lets clients trigger unbounded CPU, memory, database, storage, or request volume without caps, eviction, or server-side aggregation. Even when basic rate limiting and pagination properties exist, a single unpaged service method (`Pageable.unpaged()`) or an unbounded in-memory rate-limit map (`ConcurrentHashMap` with no eviction) can exhaust heap or database resources under heavy traffic or large datasets.

## Code example

Audit of `springboot-appsec-blueprint` using `alams3c code inventory` with `--search-config rules/inventory/a04-api-unrestricted-resource-consumption.yml` (`4` queries, `42` matches, `0` diagnostics, run `20270102-073145`) confirmed baseline controls were present (`RateLimitFilter` with Bucket4j on `POST /api/auth/login`, `max-file-size=2MB`, `max-request-size=2MB`, `max-page-size=100`, `default-page-size=20`, and `SortAllowlist.validate(...)`), but surfaced three gaps:

1. **Unbounded in-memory aggregation (`InvoiceService.java:89-90`):** `getSummary()` loaded every tenant invoice into Java memory via `Pageable.unpaged().getContent()` and computed totals in a loop.
2. **Unbounded rate-limit bucket map (`RateLimitFilter.java:29`):** `new ConcurrentHashMap<>()` stored a Bucket4j `Bucket` per unique `req.getRemoteAddr()` with no size cap or eviction policy.
3. **Unused unpaged repository overload (`UserRepository.java:16`):** `List<User> findAllByTenantId(Long tenantId)` remained declared with zero callers alongside the paged `Page<User>` overload.

```java
// Before — InvoiceService.java:89-90
List<Invoice> list = isPrivilegedReader()
        ? invoiceRepository.findAllByTenantId(tenantId, Pageable.unpaged()).getContent()
        : invoiceRepository.findAllByTenantIdAndCreatedBy(tenantId, CurrentUser.id(), Pageable.unpaged()).getContent();
```

## Fix

1. **Database-side aggregation (`InvoiceRepository.java`, `InvoiceService.java`):** Replaced `Pageable.unpaged()` in `getSummary()` with two JPQL `@Query` methods (`summarizeByTenantId` and `summarizeByTenantIdAndCreatedBy`) using `COUNT` and `COALESCE(SUM(...), 0)` with `i.amount + ROUND(i.amount * i.taxRate / 100, 2)` matching `Invoice.calculateTotalAmount()` (`RoundingMode.HALF_UP` for non-negative amounts). Mapped the single aggregate row to `InvoiceSummaryResponse` via a `toBigDecimal` helper.
2. **Bounded LRU bucket cache (`RateLimitFilter.java:31-39`):** Replaced the unbounded `ConcurrentHashMap` with `Collections.synchronizedMap(new LinkedHashMap<>(128, 0.75f, true))` capped at `MAX_BUCKETS = 10_000`, wrapping `computeIfAbsent` in `synchronized (buckets)`.
3. **Removed unused unpaged overload (`UserRepository.java`):** Deleted `List<User> findAllByTenantId(Long tenantId)` after verifying zero callers in `src/main/java/`.

Verification (`20270102-074846`): `mvn test` passed (`33/33`, `BUILD SUCCESS`, `46.268 s`) and `alams3c code inventory` dropped from `42` to `40` matches (`0` diagnostics).

## Scope boundaries

* HTTP/Tomcat/HikariCP timeouts, container CPU/memory limits, and live load/stress testing were **not audited in this pass**.
* `RateLimitFilter` remains in-memory per JVM instance and covers `POST /api/auth/login` only; distributed rate limiting (e.g., Redis) is out of scope for this `L2` note.
* Minor cleanup pending: unused `import java.util.concurrent.ConcurrentHashMap;` in `RateLimitFilter.java:26` and `import java.util.List;` in `UserRepository.java:8`.

## References

* [OWASP API Security Top 10:2023 — API4:2023 Unrestricted Resource Consumption](https://api-security.owasp.org/editions/2023/en/0x11-t10/)
* Companion lab: `springboot-appsec-blueprint` (`RateLimitFilter`, `InvoiceRepository`, `InvoiceService`, `UserRepository`, `application.properties`)
* Companion scanner: `alams3c` (`code inventory --search-config rules/inventory/a04-api-unrestricted-resource-consumption.yml`)
