# API4:2023 Evidence Log

Every claim in [README.md](README.md) maps directly to the outputs recorded below from `springboot-appsec-blueprint` and `alams3c`.

## 1. Surface Area Baseline (`alams3c code inventory`)

Command:

```bash
alams3c code inventory \
  --path ~/portfolio/springboot-appsec-blueprint \
  --workspace ~/portfolio/alams3c/workspace/springboot-appsec-blueprint
```

Run `20270102-071912`:

* Source files: `56`
* Types: `57`
* Methods: `165`
* Constructors: `29`
* Fields: `99`
* Annotations: `267`
* Diagnostics: `0`
* Relationships: `1878`

## 2. Targeted Search — `BEFORE` (`20270102-073145`)

Command:

```bash
cd ~/portfolio/springboot-appsec-blueprint && \
alams3c code inventory \
  --path . \
  --search-config ~/portfolio/alams3c/rules/inventory/a04-api-unrestricted-resource-consumption.yml \
  --workspace ~/portfolio/alams3c/workspace
```

Summary (`search-results.md`, generated `2027-01-02T07:31:45.744193846Z`):

* Queries: `4`
* Matches: `42`
* Truncated: `false`
* Diagnostics: `0`

Verified baseline controls:

* `SecurityConfig.java:47,75` — `RateLimitFilter` wired before `BearerTokenAuthenticationFilter`.
* `RateLimitFilter.java:5-6,62-64` — Bucket4j limiter logging `event=RATE_LIMITED` through `LogSanitizer.clean(...)`.
* `application.properties:31-32` — `spring.servlet.multipart.max-file-size=2MB`, `spring.servlet.multipart.max-request-size=2MB`.
* `application.properties:33-34` — `spring.data.web.pageable.max-page-size=100`, `spring.data.web.pageable.default-page-size=20`.
* `InvoiceController.java:49`, `UserController.java:48` — `@PageableDefault(size = 20, sort = "id") Pageable pageable`.
* `InvoiceService.java:75`, `UserService.java:75` — `SortAllowlist.validate(pageable, ALLOWED_SORT)`.

Verified gaps (`BEFORE`):

* `InvoiceService.java:89-90` — `findAllByTenantId(tenantId, Pageable.unpaged()).getContent()` and `findAllByTenantIdAndCreatedBy(tenantId, CurrentUser.id(), Pageable.unpaged()).getContent()` in `getSummary()`.
* `RateLimitFilter.java:29` — `private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();` keyed by `req.getRemoteAddr()` with no size limit or eviction.
* `UserRepository.java:16` — `List<User> findAllByTenantId(Long tenantId);` with `0` callers confirmed via `grep -rn "findAllByTenantId" src/main/java/`.

## 3. Manual Inspection Supporting the Fix

* `RateLimitFilter.java:26-65` confirmed `shouldNotFilter` restricts limiting to `POST /api/auth/login` with capacity `5`, `refillIntervally(5, Duration.ofMinutes(1))`.
* `Invoice.java:115-119` confirmed `calculateTotalAmount()` computes `amount.add(amount.multiply(taxRate).divide(BigDecimal.valueOf(100), 2, RoundingMode.HALF_UP))`.

## 4. Verification — `AFTER` (`20270102-074846`)

Command:

```bash
cd ~/portfolio/springboot-appsec-blueprint && \
mvn test && \
alams3c code inventory \
  --path . \
  --search-config ~/portfolio/alams3c/rules/inventory/a04-api-unrestricted-resource-consumption.yml \
  --workspace ~/portfolio/alams3c/workspace
```

`mvn test`:

* `Tests run: 33, Failures: 0, Errors: 0, Skipped: 0`
* `BUILD SUCCESS`
* Total time: `46.268 s`
* Finished at: `2027-01-02T01:48:44-06:00`

`alams3c code inventory` (`search-results.md`, generated `2027-01-02T07:48:47.060544037Z`):

* Queries: `4`
* Matches: `40` (down from `42`; `-2` from removed `Pageable.unpaged()` calls and deleted unpaged repository overload)
* Truncated: `false`
* Source files: `56`, Types: `57`, Methods: `168` (`+3`), Fields: `100` (`+1`), Annotations: `273` (`+6`), Diagnostics: `0`, Relationships: `1878`

Key `AFTER` matches verified in `search-results.md`:

* `RateLimitFilter.java:31-33` — `MAX_BUCKETS = 10_000` with `Collections.synchronizedMap(new LinkedHashMap<>(128, 0.75f, true))`.
* `InvoiceRepository.java:18-21` — JPQL `@Query` aggregate (`COUNT` and `COALESCE(SUM(...), 0)`).
* `InvoiceService.java:85-86` — no `Pageable.unpaged()` matches remaining.
* `UserRepository.java:17` — only `Page<User> findAllByTenantId(Long tenantId, Pageable pageable)` remains.

## 5. Pending / Not Audited in This Pass

* Unused imports spotted post-fix: `java.util.concurrent.ConcurrentHashMap` (`RateLimitFilter.java:26`) and `java.util.List` (`UserRepository.java:8`).
* Not audited in this pass: HTTP/Tomcat/HikariCP timeouts, container memory/CPU limits, and live load/stress testing.
