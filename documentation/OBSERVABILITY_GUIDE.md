# Enterprise Observability Guide — AI Security Gateway

This guide explains the **Prometheus metrics**, **OpenTelemetry / Grafana Tempo distributed tracing**, **Loki structured JSON logging**, **Grafana dashboards**, and **alert rules** integrated into the **AI Security Gateway**.

> **Privacy & Security Guarantee:** Observability instrumentation strictly records operational metadata (`requestId` / `correlationId`, trace IDs, HTTP status codes, bounded enums, and dependency states). It **never** logs or attaches raw prompts, detected secret values, PII, emails, JWT subjects, JWT tokens, passwords, or API keys to metrics, trace spans, or logs.

---

## 1. Logging vs. Metrics vs. Tracing

| Signal | Backend / Tool | Strength | What Aegis Records |
| :--- | :--- | :--- | :--- |
| **Metrics** | Micrometer + **Prometheus** | Fast time-series aggregation, SLAs, dashboards, alerting | Request rates, HTTP error counts, request/LLM p50/p95/p99 latency, blocked injections, secret counts, rate-limit rejections, cache hit/miss, Redis/PostgreSQL health |
| **Distributed Tracing** | Micrometer Tracing + **OpenTelemetry** + **Tempo** | End-to-end latency breakdown across reactive stages | Parent-child spans for `gateway.request`, `jwt.authentication`, `gateway.rate_limit`, `gateway.pii_scan`, `gateway.prompt_injection`, `gateway.cache_lookup`, `llm.provider.call`, and `audit.persistence` |
| **Centralized Logging** | Spring Boot Logstash JSON + **Promtail** + **Loki** | Searchable structured event timelines linked by `traceId` & `correlationId` | `@timestamp`, `level`, `service`, `eventType`, `traceId`, `correlationId`, `httpStatus`, sanitized diagnostic messages |

---

## 2. Monitoring Architecture

```text
                       +-----------------------------+
                       |   AI Security Gateway       |
                       |   (Spring Boot WebFlux)     |
                       |                             |
  API (:8080) <--------+   /api/v1/** (JWT Auth)     |
                       |   /actuator/prometheus      |
                       |     - Port 8081 internal    |
                       |       (Compose network)     |
                       |     - ADMIN RBAC if on 8080 |
                       +--+-----------+-----------+--+
                          |           |           |
           Scrape /metrics|    OTLP   |     JSON  | stdout
                 (10s)    v    (:4318)|     logs  v
                +---------+--+   +----+-----+   +-+--------+
                | Prometheus |   |  Tempo   |   | Promtail |
                |  (:9090)   |   | (:3200)  |   +----+-----+
                +------+-----+   +----+-----+        | Push (:3100)
                       |              |              v
                       |              |         +----+-----+
                       |              |         |   Loki   |
                       |              |         +----+-----+
                       +--------------+--------------+
                                      |
                                      v
                           +----------+-----------+
                           |  Grafana (:3001)     |
                           |  - Overview Dashboard|
                           |  - Trace-to-Log Links|
                           +----------------------+
```

---

## 3. Prometheus Metrics & Endpoint Security

### Secure Endpoint Exposure
- Exposed Actuator endpoints in [application.yml](../backend/src/main/resources/application.yml): **`health,info,prometheus`** only (`/actuator/env`, `/actuator/heapdump`, `/actuator/beans`, `/actuator/configprops` remain disabled).
- On the public WebFlux port (`8080`), [SecurityConfig.java](../backend/src/main/java/com/zenotech/securitygateway/security/SecurityConfig.java) restricts `/actuator/**` to **`ROLE_ADMIN`**.
- In [docker-compose.yml](../docker-compose.yml), `MANAGEMENT_SERVER_PORT=8081` moves Actuator onto container-internal port `8081` (not published to the host) so Prometheus ([prometheus.yml](../infrastructure/monitoring/prometheus/prometheus.yml)) scrapes `backend:8081/actuator/prometheus` strictly over the private `aegis-internal` bridge network.

### Emitted Prometheus Metrics (Bounded Cardinality)
All custom metrics are emitted by [ObservabilityService.java](../backend/src/main/java/com/zenotech/securitygateway/service/ObservabilityService.java) using only closed enum/constant labels:

| Prometheus Metric | Labels | Description |
| :--- | :--- | :--- |
| `aegis_ai_requests_total` | `endpoint` | Total incoming `/api/v1/ai/chat` requests |
| `aegis_ai_requests_success_total` | `provider`, `cache_status` (`hit`/`miss`) | Successful AI gateway responses |
| `aegis_security_prompt_injection_blocked_total` | `category` (`InjectionType`) | Requests blocked by prompt injection detector |
| `aegis_security_secrets_detected_requests_total` | _(none)_ | Requests where 1+ secret/PII item was redacted |
| `aegis_security_secrets_detected_items_total` | `secret_type` (`SecretType`) | Redacted items per PII/secret category |
| `aegis_security_rate_limit_rejected_total` | `reason` (`exceeded`/`redis_unavailable`) | Rate-limit rejections and Redis fail-closed blocks |
| `aegis_http_errors_total` | `status_family`, `status_code`, `reason` | HTTP 4xx/5xx error counts by bounded reason |
| `aegis_ai_request_duration_seconds` | `outcome` (`success`/`blocked`/`rejected`/`error`) | Histogram of end-to-end AI chat latency |
| `aegis_llm_provider_duration_seconds` | `provider`, `outcome` (`success`/`failure`) | Histogram of upstream Gemini/Groq latency |
| `aegis_llm_provider_failures_total` | `provider`, `error_type` | Upstream failures (`authentication`, `rate_limit`, `timeout`, `configuration`, `upstream_error`) |
| `aegis_ai_cache_events_total` | `result` (`hit`/`miss`/`error`/`disabled`) | Redis cache lookup outcomes |
| `aegis_dependency_up` | `dependency` (`redis`/`postgres`) | Dependency health gauge (`1` = UP, `0` = DOWN) |

---

## 4. OpenTelemetry Tracing & Tempo

- **Spring Boot configuration** ([application.yml](../backend/src/main/resources/application.yml)):
  - `spring.reactor.context-propagation: auto` propagates reactive spans and MDC across Netty/Reactor threads.
  - `management.tracing.propagation.type: w3c` propagates standard `traceparent` headers.
  - `OTEL_TRACING_ENABLED=true` and `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://tempo:4318/v1/traces` send spans to Tempo (`http://127.0.0.1:3200`).
- **Tempo configuration**: [infrastructure/monitoring/tempo/tempo-config.yml](../infrastructure/monitoring/tempo/tempo-config.yml) stores trace blocks in the persistent `tempo_data` Docker volume (`48h` compaction retention).

---

## 5. Loki Structured JSON Log Collection

- Spring Boot outputs native Logstash-formatted JSON logs (`logging.structured.format.console: logstash`, `service: ai-security-gateway`), enriched with MDC keys `correlationId`, `eventType`, `httpStatus`, `traceId`, and `spanId`.
- [promtail-config.yml](../infrastructure/monitoring/promtail/promtail-config.yml) collects stdout logs from container `aegis-backend`, extracts bounded stream labels (`level`, `service`, `eventType`), and ships logs to Loki ([loki-config.yml](../infrastructure/monitoring/loki/loki-config.yml), TSDB v13 schema, `168h` retention).
- Example safe LogQL queries in Grafana Explore:
  - `{service="ai-security-gateway", eventType="GATEWAY_AI_REQUEST"} | json | httpStatus >= 400`
  - `{service="ai-security-gateway"} | json | traceId="<TRACE_ID>"`

---

## 6. Grafana Dashboards

Grafana (`http://127.0.0.1:3001`, credentials from `.env` `GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD`) auto-provisions:
- Datasources ([datasources.yml](../infrastructure/monitoring/grafana/provisioning/datasources/datasources.yml)) linking **Prometheus**, **Loki** (`TraceID` derived field -> Tempo), and **Tempo** (`tracesToLogsV2` -> Loki).
- Dashboard **[AI Security Gateway — Observability & Security Overview](../infrastructure/monitoring/grafana/dashboards/ai-security-gateway-overview.json)** under folder **AI Security Gateway**:
  - Gateway scrape & Redis/PostgreSQL health stats
  - AI request volume & p50/p95/p99 request latency
  - Prompt-injection attack trends & secret detection counts by category
  - Rate-limit rejections & Redis cache hit/miss rates
  - LLM provider p95 latency & error breakdowns

> **Port Binding:** All monitoring UIs/APIs (`Prometheus :9090`, `Loki :3100`, `Tempo :3200`, `Grafana :3001`) bind exclusively to `127.0.0.1` in `docker-compose.yml` so they are never exposed publicly.

---

## 7. Alert Configuration

Alert rules are defined in [infrastructure/monitoring/prometheus/alerts.yml](../infrastructure/monitoring/prometheus/alerts.yml):

| Alert Name | Condition | `for` | Severity | Tuning Guidance |
| :--- | :--- | :--- | :--- | :--- |
| `HighApplicationErrorRate` | 5xx errors / AI requests > `5%` | `2m` | `critical` | Lower threshold (`0.01`) for strict production SLAs |
| `IncreasedAiRequestLatency` | AI p95 latency > `2.0s` | `3m` | `warning` | Adjust upward/downward based on upstream LLM speed |
| `LlmProviderFailureSpike` | Provider failures >= `5` in `5m` | `1m` | `critical` | Inspect `error_type` label (`authentication`, `rate_limit`, `timeout`) |
| `RedisUnavailable` | `aegis_dependency_up{dependency="redis"} == 0` | `30s` | `critical` | Gateway fails closed (`503`) on `/api/v1/ai/**` until recovered |
| `PostgresUnavailable` | `aegis_dependency_up{dependency="postgres"} == 0` | `30s` | `critical` | Gateway fails closed (`503`) so audit events are never dropped |
| `RepeatedPromptInjectionAttempts` | Prompt injection blocks >= `5` in `5m` | `1m` | `warning` | Review safe metadata in `security_events` table |
| `HighRateLimitRejections` | Rate limit rejections >= `10` in `5m` | `1m` | `warning` | Distinguish abusive bursts from under-provisioned quotas |

To adjust thresholds, edit [alerts.yml](../infrastructure/monitoring/prometheus/alerts.yml) and reload Prometheus (`curl -X POST http://127.0.0.1:9090/-/reload` if lifecycle reload is enabled, or restart `aegis-prometheus`).

---

## 8. Troubleshooting Application Failures

1. **Gateway returning HTTP `503 Service Unavailable`**:
   - Check Grafana **Redis & PostgreSQL Health** panel or query `aegis_dependency_up`.
   - Inspect Loki logs filtered by `{service="ai-security-gateway", level="ERROR"}` for connection/timeout reason codes (`fail-closed`).
2. **Gateway returning HTTP `502` or `504` from external LLMs**:
   - Check `aegis_llm_provider_failures_total` grouped by `provider` and `error_type`.
   - Inspect Tempo trace `llm.provider.call` duration and status without inspecting sensitive payloads.
   - Verify `GEMINI_API_KEY` / `GROQ_API_KEY` and outbound TLS access from the container.
3. **High request latency**:
   - Open Grafana **AI Request Latency** -> click an exemplar or match the time window in Tempo -> identify whether time was spent in `gateway.rate_limit`, `gateway.cache_lookup`, `llm.provider.call`, or `audit.persistence`.
4. **Logs missing in Loki or traces missing in Tempo**:
   - Verify `OTEL_TRACING_ENABLED=true` and `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://tempo:4318/v1/traces` in `docker-compose.yml`.
   - Check Promtail target discovery (`aegis-backend` container name and `/var/run/docker.sock` mount).
