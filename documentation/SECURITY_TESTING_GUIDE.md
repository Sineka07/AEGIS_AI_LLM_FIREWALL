# Security Testing & Vulnerability Scanning Guide — AI Security Gateway

This guide documents the automated security testing, dependency vulnerability scanning, and container image scanning framework for the **AI Security Gateway**.

> **Important Security Principle:** Automated tests and vulnerability scanners verify specific controls and known CVEs at a point in time. Passing tests never guarantee complete security against zero-day vulnerabilities, novel prompt-injection obfuscation, or misconfigured production infrastructure.

---

## 1. Security Test Architecture

```text
+-----------------------------------------------------------------------+
| Layer 1: Reactive Unit & Safety Tests (No External Network Calls)     |
|  - SecretScannerTest                                                  |
|  - PromptInjectionTest                                                |
|  - SecurityLoggingAndSecretSafetyTest (Logback appender verification) |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
| Layer 2: Gateway & API Security Integration Tests (SpringBootTest)    |
|  - SecurityWebFluxTests           (JWT signature/exp/claims + RBAC)   |
|  - SecuritySuiteIntegrationTest   (Content-Type 415, Size 413, 502,   |
|                                    RBAC, Log + Redis + Audit DB leak) |
|  - AiGatewayIntegrationTest       (End-to-end redaction + injection)  |
|  - RateLimitAndCacheIntegrationTest / RedisUnavailableIntegrationTest |
|  - AuditDatabaseIntegrationTest / DatabaseUnavailableIntegrationTest  |
|  - LlmProviderIntegrationTest     (Provider timeouts, 401, 429, tokens)|
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
| Layer 3: Supply-Chain & Container Vulnerability Scanning              |
|  - OWASP Dependency-Check 13.0.0  (backend/pom.xml Maven CVEs)        |
|  - npm audit                      (frontend/package-lock.json CVEs)   |
|  - Trivy (v0.36.0 action)         (Backend & Frontend Docker images)  |
+-----------------------------------------------------------------------+
```

All automated tests use **synthetic test secrets**, ephemeral HS256 test keys, in-memory H2 (PostgreSQL compatibility mode), `JedisMock`, and local Netty mock HTTP servers — never real production credentials or live external LLM APIs.

---

## 2. Tools and Purposes

| Tool | Scope | Purpose |
| :--- | :--- | :--- |
| **JUnit 5 + AssertJ + `StepVerifier`** | Backend Java unit & reactive tests | Verifies regex redaction, prompt injection classification, and reactive Mono/Flux behavior. |
| **Spring `WebTestClient`** | Reactive WebFlux & Gateway integration | Exercises JWT validation, RBAC, HTTP `400`/`401`/`403`/`413`/`415`/`429`/`502`/`503` behavior. |
| **Logback `ListAppender`** | Application logging assertions | Proves original secrets and blocked attack prompts never appear in gateway or scanner logs. |
| **`JedisMock` + H2 R2DBC/Flyway + Netty Mock** | Isolated dependency simulation | Tests Redis rate limiting, cache isolation, Flyway migrations, R2DBC audit persistence, and LLM provider errors offline. |
| **OWASP Dependency-Check (`13.0.0`)** | Maven dependencies ([backend/pom.xml](../backend/pom.xml)) | Detects known CVEs across Java runtime and test dependencies; outputs HTML, JSON, and SARIF reports. |
| **`npm audit`** | Node/Vite dependencies (`frontend/`) | Detects vulnerable npm packages using `frontend/package-lock.json` and fails CI on High/Critical findings. |
| **Trivy (`aquasecurity/trivy-action@v0.36.0`)** | Backend & Frontend Docker images | Scans Alpine OS packages and JAR/Node layers across `CRITICAL`, `HIGH`, `MEDIUM`, and `LOW` severities. |

---

## 3. How to Run Each Test and Scan

### Backend Unit & Security Logging Tests (Java 21)
```bash
mvn -B -f backend/pom.xml "-Dtest=SecretScannerTest,PromptInjectionTest,SecurityLoggingAndSecretSafetyTest" test
```

### Full Backend Security & Integration Test Suite (Java 21)
```bash
mvn -B -f backend/pom.xml test
```

### Backend Maven Dependency Vulnerability Scan (OWASP Dependency-Check)
```bash
# Optional NVD API key avoids NVD rate limits:
# export NVD_API_KEY="<your-nvd-api-key>"
mvn -B -f backend/pom.xml org.owasp:dependency-check-maven:check
```
Reports are generated in `backend/target/dependency-check-report/` (`dependency-check-report.html`, `dependency-check-report.json`, `dependency-check-report.sarif`).

### Frontend Dependency Audit
```bash
cd frontend
npm ci
npm audit --json > npm-audit-report.json
npm audit --audit-level=high
```

### Local Docker Image Scan with Trivy
```bash
docker build -f ./backend/Dockerfile -t ai-security-gateway-backend:local ./backend
trivy image --severity CRITICAL,HIGH,MEDIUM,LOW ai-security-gateway-backend:local

docker build -f ./frontend/Dockerfile -t ai-security-gateway-frontend:local ./frontend
trivy image --severity CRITICAL,HIGH,MEDIUM,LOW ai-security-gateway-frontend:local
```

---

## 4. Test Cases and Expected Outcomes

### Authentication, RBAC & API Security
| Test Case | Suite | Expected HTTP / System Outcome |
| :--- | :--- | :--- |
| Missing `Authorization` header | `SecurityWebFluxTests`, `AiGatewayIntegrationTest` | `401 Unauthorized`; downstream provider never invoked. |
| Invalid Bearer / bad HMAC signature / malformed JWT / expired JWT / missing `sub` or `exp` | `SecurityWebFluxTests` | `401 Unauthorized`. |
| `INTERN` or `DEVELOPER` calling `/api/v1/admin/**` | `SecurityWebFluxTests`, `SecuritySuiteIntegrationTest` | `403 Forbidden`. |
| `ADMIN` calling `/api/v1/admin/**` | `SecurityWebFluxTests`, `SecuritySuiteIntegrationTest` | `200 OK` with verified subject identity. |
| Invalid or missing `Content-Type` on `POST /api/v1/ai/chat` | `SecuritySuiteIntegrationTest` | `415 Unsupported Media Type` JSON error; `REQUEST_REJECTED` audit row; provider not called. |
| Oversized request body (`> gateway.ai.max-request-bytes`, default `65536`) | `SecuritySuiteIntegrationTest` | `413 Payload Too Large` JSON error; `REQUEST_REJECTED` audit row; provider not called. |
| Malformed JSON or missing/blank `prompt` | `AiGatewayIntegrationTest` | `400 Bad Request` JSON error; provider not called. |
| 11th request within 60s by same employee + tenant | `RateLimitAndCacheIntegrationTest` | `429 Too Many Requests`, `X-RateLimit-Remaining: 0`, `Retry-After` header. |
| Same employee ID across two tenants / two employees same tenant | `RateLimitAndCacheIntegrationTest` | Independent rate-limit buckets and isolated SHA-256 cache keys. |
| Unexpected upstream provider HTTP 500 with internal trace | `SecuritySuiteIntegrationTest` | `502 Bad Gateway` sanitized JSON; upstream body/API keys never exposed; failed response not cached. |
| Provider timeout / upstream HTTP 401 / upstream HTTP 429 | `LlmProviderIntegrationTest` | Mapped safely without leaking API keys or raw prompts. |

### PII, Secret Scanner & Prompt Injection Safety
| Test Case | Suite | Expected Outcome |
| :--- | :--- | :--- |
| Synthetic AWS access key (`AKIA...`), AWS secret assignment, email, Indian PAN, password assignment, API token, Bearer token | `SecretScannerTest`, `SecurityLoggingAndSecretSafetyTest`, `SecuritySuiteIntegrationTest` | Replaced with descriptive `[REDACTED_*]` placeholders; original values absent from sanitized prompt, LLM body, HTTP response, Redis cache, audit DB, and Logback logs; non-reversible. |
| Invalid AKIA / malformed PAN / prose word `"password"` | `SecretScannerTest` | Not flagged (avoids noisy false positives). |
| Instruction override, system prompt extraction, role manipulation, security bypass, confidential extraction, hidden-instruction reveal | `PromptInjectionTest`, `AiGatewayIntegrationTest` | `403 Forbidden` with `requestId` and structured category metadata; original attack prompt never logged or forwarded. |
| Normal Java development & OWASP cybersecurity prompts | `PromptInjectionTest`, `AiGatewayIntegrationTest` | `200 OK` allowed safely through the gateway. |

---

## 5. Vulnerability Severity Levels

| Severity | CVSS v3 Score | CI Policy in This Project |
| :--- | :--- | :--- |
| **CRITICAL** | `9.0 – 10.0` | **Fails build & blocks release** (`failBuildOnCVSS=7`, `npm audit --audit-level=high`, Trivy `exit-code: 1`). |
| **HIGH** | `7.0 – 8.9` | **Fails build & blocks release** until remediated or formally assessed. |
| **MEDIUM** | `4.0 – 6.9` | **Reported in full** across OWASP/npm/Trivy tables and artifacts; prioritized for scheduled remediation. |
| **LOW** | `0.1 – 3.9` | **Reported in full** for visibility; tracked during routine dependency/base-image updates. |

---

## 6. Safe Dependency Updates & False-Positive Handling

### Updating Vulnerable Dependencies Safely
1. Inspect the exact advisory (`CVE` / `GHSA`), affected artifact, and whether a patched version exists in the Spring Boot BOM (`3.5.4`), Spring Cloud BOM (`2025.0.1`), or npm registry.
2. Never blindly bump major framework versions without reviewing breaking-change notes.
3. Update only the targeted package/version override or base image tag (`eclipse-temurin:21-jre-alpine`, `nginxinc/nginx-unprivileged:1.27-alpine`, `node:22-alpine`), then re-run:
   - Full Maven test suite (`mvn -B -f backend/pom.xml test`)
   - Frontend checks (`npm ci && npm run lint && npx tsc --noEmit && npm run build`)
   - OWASP Dependency-Check / `npm audit` / Trivy scan.

### Handling False Positives (Zero Silent Suppression Policy)
- **Never hide or suppress findings** globally in `pom.xml`, `ci.yml`, or `.trivyignore` without documented justification.
- If a scanner reports an authentic false positive (for example, CPE misidentification in OWASP Dependency-Check or a non-applicable OS binary finding):
  1. Document the CVE ID, package/file, technical rationale proving non-exploitability in Aegis's runtime context, owner, and review expiration date (`until` attribute) in a versioned suppression file or PR review note.
  2. Never suppress `CRITICAL` or `HIGH` application library CVEs without security reviewer sign-off.

---

## 7. Security Test Report Format

GitHub Actions generates structured reports and downloadable artifacts on every run:
- **Backend Tests**: Markdown summary table in `GITHUB_STEP_SUMMARY` + XML artifacts (`backend-surefire-reports`).
- **OWASP Dependency-Check**: Critical/High/Medium/Low summary table + `backend-dependency-check-report` artifact (`HTML`, `JSON`, `SARIF`).
- **Frontend Audit**: Critical/High/Medium/Low summary table + `frontend-npm-audit-report` JSON artifact.
- **Trivy Image Scans**: Critical/High/Medium/Low count tables + `trivy-backend-report` / `trivy-frontend-report` JSON artifacts + console table output for actionable findings.
