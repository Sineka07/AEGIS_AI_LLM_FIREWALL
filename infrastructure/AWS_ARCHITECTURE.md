# AI Security Gateway — AWS Deployment Architecture

This document defines the target AWS deployment architecture for the **AI Security Gateway** using AWS EC2, Docker Compose, AWS IAM Roles, AWS Secrets Manager, AWS CloudWatch, and AWS Security Groups.

> **Scope Note:** This is a deployment architecture and preparation blueprint. No AWS resources have been provisioned yet, and application logic remains unchanged.

---

## 1. Architecture Overview

```mermaid
flowchart TB
    Client["Client / Browser (HTTPS :443)"] --> ALB["AWS Application Load Balancer (ACM TLS 1.3)"]
    Admin["Administrator (SSH :22 restricted /32 or SSM)"] --> EC2

    subgraph VPC["AWS VPC"]
        subgraph PublicSubnet["Public Subnet"]
            ALB
        end

        subgraph AppSubnet["EC2 Host Subnet (SG: ALB-only HTTP, Admin-only SSH)"]
            subgraph EC2["AWS EC2 (Ubuntu + Docker Engine + Docker Compose)"]
                subgraph DockerNet["Docker Bridge Network: aegis-internal"]
                    Frontend["frontend (Nginx unprivileged :8080, mapped :3000)"]
                    Backend["backend (Java 21 Spring Cloud Gateway :8080)"]
                    Redis["redis (Redis 7.4 :6379, internal only)"]
                    Postgres["postgres (PostgreSQL 16 :5432, internal only)"]
                end
            end
        end
    end

    ALB -->|"/api/v1/health & /api/* or /"| Frontend
    Frontend -->|"Internal proxy /api/ -> http://backend:8080"| Backend
    Backend -->|"Reactive Redis (REDIS_HOST=redis:6379)"| Redis
    Backend -->|"R2DBC + Flyway (DB_HOST=postgres:5432)"| Postgres

    EC2 -.->|"IAM Instance Profile (No static AWS keys)"| SecretsMgr["AWS Secrets Manager"]
    EC2 -.->|"Docker awslogs / CloudWatch Agent"| CloudWatch["AWS CloudWatch Logs & Metrics"]
    Backend -->|"HTTPS :443 (Sanitized prompt only)"| Gemini["Google Gemini API"]
    Backend -->|"HTTPS :443 (Sanitized prompt only)"| Groq["Groq API"]
```

---

## 2. AWS Services & Responsibilities

| AWS Service | Responsibility |
| :--- | :--- |
| **AWS Application Load Balancer (ALB) + ACM** | Terminates public **HTTPS (TLS 1.2/1.3)** on port `443` using an ACM certificate, blocks plain HTTP or redirects `80 -> 443`, and forwards traffic to the EC2 frontend (`3000`) / gateway (`8080`) without exposing internal services. |
| **AWS EC2 (Ubuntu LTS)** | Hosts the Docker Engine and Docker Compose stack (`frontend`, `backend`, `redis`, `postgres`) with EBS gp3 encrypted storage for named Docker volumes (`postgres_data`, `redis_data`). |
| **AWS Security Groups** | Enforces network-level ingress/egress allowlists (restricting ALB-to-EC2 traffic, restricting SSH `:22` to the administrator's `/32` IP or replacing SSH with SSM Session Manager, and blocking public access to `5432`, `6379`, and Actuator endpoints). |
| **AWS IAM Role + Instance Profile** | Grants the EC2 instance temporary, auto-rotated STS credentials to read secrets from AWS Secrets Manager and push logs/metrics to CloudWatch—eliminating hardcoded `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` on disk. |
| **AWS Secrets Manager** | Stores encrypted runtime secrets (`JWT_SECRET`, `POSTGRES_PASSWORD`, `GEMINI_API_KEY`, `GROQ_API_KEY`) using KMS; retrieved securely on the EC2 host via the IAM Role at deploy/startup time. |
| **AWS CloudWatch (Logs & Metrics)** | Aggregates container logs (`backend`, `frontend`, `redis`, `postgres`), host CPU/memory/disk metrics, and alarms for error spikes, high latency, or unhealthy containers. Note: `backend` never logs raw prompts, secrets, or JWTs. |

---

## 3. Application Request Flow

1. **Client -> ALB (HTTPS :443)**: Browser or API client sends an HTTPS request; ALB terminates TLS.
2. **ALB -> `frontend` Nginx (`:3000 -> :8080`)**:
   - UI routes (`/`, `/dashboard`, etc.) are served statically by unprivileged Nginx with React Router SPA fallback (`try_files $uri $uri/ /index.html;`).
   - API calls (`/api/*`) are reverse-proxied over Docker's `aegis-internal` bridge network to `http://backend:8080` (matching [nginx.conf](file:///C:/Aegis_ai_llm_firewall/frontend/nginx.conf)).
3. **`backend` Reactive Security & AI Gateway Pipeline (`:8080`)**:
   - **JWT Authentication (`SecurityWebFilterChain`)**: Validates HS256 JWT signature (`JWT_SECRET`), expiration, `sub`, and `roles` (`INTERN`, `DEVELOPER`, `ADMIN`). Public access is allowed only on `GET /api/v1/health`.
   - **Redis Rate Limiting (`RateLimitFilter`, order `-20`)**: Executes an atomic Lua sliding-window check (`10` requests / `60s`) isolated per `(tenantId, employeeId)` against `redis:6379`. Fails closed (`503`) if Redis is unavailable.
   - **Single-Read Body Parsing & Secret Detection (`AiGatewayFilter`, order `-10` + `SecretScannerService`)**: Redacts AWS keys, AWS secrets, emails, Indian PANs, passwords, and API/Bearer tokens non-reversibly (`[REDACTED_*]`).
   - **Prompt Injection Detection (`PromptInjectionService`)**: Blocks known adversarial patterns with HTTP `403`, recording safe metadata (`requestId`, `category`) without forwarding downstream.
   - **Redis Response Cache Lookup (`AiResponseCacheService`)**: Checks `redis:6379` using SHA-256 keys scoped by `(tenantId, employeeId, provider, model, modelConfig, systemPromptVersion, sanitizedPrompt)`.
   - **External LLM Request on Cache Miss (`LlmService` -> `GeminiProvider` / `GroqProvider`)**: Calls external Gemini or Groq APIs over outbound HTTPS (`443`) using **only the sanitized prompt** and backend-only API keys.
   - **Audit Persistence (`AuditService`)**: Persists safe metadata (`audit_logs`, `security_events`, `employee_usage`, `token_usage`) to `postgres:5432` via reactive R2DBC (`V1` and `V2` Flyway migrations applied at startup).

---

## 4. Network Architecture & Security Boundaries

### Security Group Rules (Recommended)

| Security Group | Inbound Rules | Outbound Rules |
| :--- | :--- | :--- |
| **ALB Security Group (`sg-aegis-alb`)** | `443/tcp` from `0.0.0.0/0` (HTTPS); optional `80/tcp` from `0.0.0.0/0` solely to redirect to `443` | `3000/tcp` and `8080/tcp` to `sg-aegis-ec2` |
| **EC2 Security Group (`sg-aegis-ec2`)** | `3000/tcp` (frontend) and `8080/tcp` (API) **only from `sg-aegis-alb`**; `22/tcp` (SSH) **only from Admin `/32` IP** (or omit `22/tcp` completely and use AWS SSM Session Manager) | `443/tcp` outbound (Secrets Manager, CloudWatch, Docker Hub/ECR, Gemini API, Groq API) |

### Ports Explicitly Blocked From Public Access
- **PostgreSQL (`5432`)**: Never published in [docker-compose.yml](file:///C:/Aegis_ai_llm_firewall/docker-compose.yml) and blocked by `sg-aegis-ec2`.
- **Redis (`6379`)**: Never published in [docker-compose.yml](file:///C:/Aegis_ai_llm_firewall/docker-compose.yml) and blocked by `sg-aegis-ec2`.
- **Spring Boot Actuator (`/actuator/**`)**: Requires JWT authentication in [SecurityConfig.java](file:///C:/Aegis_ai_llm_firewall/backend/src/main/java/com/zenotech/securitygateway/security/SecurityConfig.java) and should be blocked at the ALB/reverse proxy path rules (`/actuator/*` -> deny publicly; only `/api/v1/health` is used for health checks).

---

## 5. Service-to-Service & External Communication

1. **Frontend -> Backend**:
   - Browser communicates over HTTPS with ALB -> Nginx (`frontend`).
   - Nginx proxies `/api/` to `http://backend:8080` over the `aegis-internal` Docker network.
   - Frontend build arguments and static bundles contain **zero** API keys, JWT secrets, or database credentials.
2. **Backend -> Redis & PostgreSQL**:
   - `docker-compose.yml` configures `REDIS_HOST=redis` (`6379`) and `DB_HOST=postgres` (`5432`), matching `application.yml` (`spring.data.redis.*`, `spring.r2dbc.*`, `spring.flyway.*`).
   - Only sanitized metadata (`audit_logs`, `security_events`, `employee_usage`, `token_usage`) and redacted cache entries are stored in named volumes (`postgres_data`, `redis_data`).
3. **Backend -> External Gemini / Groq APIs**:
   - Backend initiates outbound HTTPS (`443`) `WebClient` requests to `https://generativelanguage.googleapis.com` (`x-goog-api-key: $GEMINI_API_KEY`) or `https://api.groq.com` (`Authorization: Bearer $GROQ_API_KEY`).
   - Only the redacted `sanitizedPrompt` is transmitted; original secrets are never restored or sent upstream.
