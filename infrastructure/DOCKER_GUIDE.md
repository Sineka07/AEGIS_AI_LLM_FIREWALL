# AI Security Gateway — Local Docker Guide

This guide explains how to containerize and run the **AI Security Gateway** stack locally using Docker and Docker Compose.

---

## 1. Docker Architecture

All four containers run on an isolated Docker bridge network (`aegis-internal`). Only the Nginx frontend (`3000 -> 8080`) and Spring Cloud Gateway backend (`8080 -> 8080`) publish host ports; PostgreSQL (`5432`) and Redis (`6379`) remain internal-only.

```mermaid
flowchart LR
    User["Client / Browser"] -->|":3000"| Frontend["frontend (Nginx unprivileged :8080)"]
    User -->|":8080"| Backend["backend (Java 21 Spring Cloud Gateway :8080)"]
    Frontend -->|"/api/* proxy (http://backend:8080)"| Backend
    Backend -->|"R2DBC + Flyway (postgres:5432)"| Postgres["postgres (PostgreSQL 16)"]
    Backend -->|"Reactive Redis (redis:6379)"| Redis["redis (Redis 7.4)"]
```

---

## 2. Container Responsibilities

| Service | Image / Build | Port (Host -> Container) | Responsibility |
| :--- | :--- | :--- | :--- |
| `frontend` | Multi-stage `node:22-alpine` -> `nginxinc/nginx-unprivileged:1.27-alpine` | `3000 -> 8080` | Serves the compiled React + Vite SPA as non-root `nginx`, provides React Router fallback (`try_files`), and proxies `/api/` to `backend:8080`. |
| `backend` | Multi-stage `maven:3.9-eclipse-temurin-21-alpine` -> `eclipse-temurin:21-jre-alpine` | `8080 -> 8080` | Runs the reactive Java 21 Spring Cloud Gateway (`SecurityWebFilterChain`, Redis rate limiting & caching, secret redaction, prompt injection defense, R2DBC/Flyway audit logging, Gemini/Groq LLM clients) as non-root `appuser`. |
| `postgres` | `postgres:16-alpine` | Internal only (`5432`) | Stores `audit_logs`, `security_events`, `employee_usage`, and `token_usage` (safe metadata only—never raw prompts or secrets) on named volume `postgres_data`. |
| `redis` | `redis:7.4-alpine` | Internal only (`6379`) | Stores rolling-window rate-limit sorted sets and SHA-256 sanitized response cache entries on named volume `redis_data`. |

---

## 3. Prerequisites

- **Docker Engine** and **Docker Compose v2** (`docker compose version`)
- **Populated Frontend App**: Ensure `frontend/` contains `package.json`, Vite configuration, and React source files before building the `frontend` image.
- **Valid API / JWT Secrets**: A 256-bit (32+ byte) `JWT_SECRET` and an API key for your chosen `LLM_PROVIDER` (`GEMINI_API_KEY` or `GROQ_API_KEY`).

---

## 4. Environment Setup

1. Copy the root template to `.env` (never commit `.env`; it is excluded in `.gitignore`):
   ```bash
   cp .env.example .env
   ```
2. Edit `.env` and replace every placeholder value:

| Variable | Description | Mapped Backend Property (`application.yml`) |
| :--- | :--- | :--- |
| `POSTGRES_DB` | PostgreSQL database name | `spring.r2dbc.url` / `spring.flyway.url` (`DB_NAME`) |
| `POSTGRES_USER` | PostgreSQL username | `spring.r2dbc.username` / `spring.flyway.user` (`DB_USERNAME`) |
| `POSTGRES_PASSWORD` | PostgreSQL password | `spring.r2dbc.password` / `spring.flyway.password` (`DB_PASSWORD`) |
| `REDIS_HOST` | Redis hostname inside Docker network (`redis`) | `spring.data.redis.host` (`REDIS_HOST`) |
| `REDIS_PORT` | Redis port (`6379`) | `spring.data.redis.port` (`REDIS_PORT`) |
| `JWT_SECRET` | HS256 HMAC verification secret (>= 32 bytes) | `security.jwt.secret` (`JWT_SECRET`) |
| `LLM_PROVIDER` | Active LLM provider (`gemini` or `groq`) | `llm.provider` (`LLM_PROVIDER`) |
| `LLM_MODEL` | Optional model override (blank uses provider default) | `llm.model` (`LLM_MODEL`) |
| `GEMINI_API_KEY` | Google Gemini API key (backend-only) | `llm.gemini.api-key` (`GEMINI_API_KEY`) |
| `GROQ_API_KEY` | Groq API key (backend-only) | `llm.groq.api-key` (`GROQ_API_KEY`) |

---

## 5. Build and Start Services

Validate Compose configuration before building:
```bash
docker compose config
```

Build images and start all services in detached mode:
```bash
docker compose up -d --build
```

Build individual images if needed:
```bash
docker compose build backend
docker compose build frontend
```

Verify the backend health endpoint after startup:
```bash
curl -fsS http://localhost:8080/api/v1/health
```

---

## 6. Stop Services

Stop and remove containers while preserving PostgreSQL and Redis named volumes:
```bash
docker compose down
```

Stop containers **and delete** persisted PostgreSQL/Redis volumes (destructive):
```bash
docker compose down -v
```

---

## 7. Inspect Logs and Container Status

Check running containers and health status:
```bash
docker compose ps
```

Follow logs for all services or a specific container:
```bash
docker compose logs -f
docker compose logs -f backend
docker compose logs -f postgres redis
```

Check Redis and PostgreSQL connectivity inside the Docker network:
```bash
docker compose exec redis redis-cli ping
docker compose exec postgres pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"
```

---

## 8. Troubleshooting Common Errors

- **`JWT_SECRET must be set` or `JWT_SECRET must be at least 32 bytes`**:
  Ensure `.env` exists in the repository root and `JWT_SECRET` is at least 32 characters/bytes long.
- **Backend fails startup waiting for `postgres` or `redis`**:
  Check `docker compose logs postgres redis` and confirm `POSTGRES_DB`, `POSTGRES_USER`, and `POSTGRES_PASSWORD` are non-empty in `.env`.
- **Frontend Docker build fails on `COPY package*.json` or `npm ci`**:
  `frontend/` must contain a valid React + Vite `package.json`, `package-lock.json`, and buildable source files before `docker compose build frontend` can succeed.
- **Port `8080` or `3000` already in use**:
  Stop any local Spring Boot or Vite dev servers bound to `8080` or `3000`, or adjust the host port mappings in `docker-compose.yml`.
- **LLM requests return `502 Bad Gateway`**:
  Verify `LLM_PROVIDER` matches the configured key (`GEMINI_API_KEY` for `gemini`, `GROQ_API_KEY` for `groq`).
