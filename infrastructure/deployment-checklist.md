# AWS EC2 Deployment Checklist — AI Security Gateway

Use this pre-deployment checklist before provisioning AWS resources or deploying to EC2.

---

## 1. Application & Repository Readiness
- [x] Backend compiles and passes all automated tests (`mvn -f backend/pom.xml -o test`: 72/72 passing).
- [x] Multi-stage [backend/Dockerfile](file:///C:/Aegis_ai_llm_firewall/backend/Dockerfile) configured with Java 21, non-root `appuser`, port `8080`, and `/api/v1/health` healthcheck.
- [x] Multi-stage [frontend/Dockerfile](file:///C:/Aegis_ai_llm_firewall/frontend/Dockerfile) and [frontend/nginx.conf](file:///C:/Aegis_ai_llm_firewall/frontend/nginx.conf) configured with unprivileged Nginx (`8080`), React Router SPA fallback, `/api/` proxy to `backend:8080`, and zero build-time secrets.
- [x] Root [docker-compose.yml](file:///C:/Aegis_ai_llm_firewall/docker-compose.yml), [.env.example](file:///C:/Aegis_ai_llm_firewall/.env.example), and [.gitignore](file:///C:/Aegis_ai_llm_firewall/.gitignore) created; `.env` verified ignored by Git.
- [ ] **Prerequisite Gap:** Implement the React + Vite frontend (`package.json`, `package-lock.json`, `index.html`, `vite.config.*`, `src/`) inside `frontend/`.
- [ ] **Prerequisite Gap:** Run `docker compose config`, `docker compose build`, and `docker compose up -d` in an environment with Docker Engine + Docker Compose v2 installed.

## 2. AWS Networking & Security Groups
- [ ] Create/identify VPC subnets (public subnet for ALB, private or tightly firewalled subnet for EC2).
- [ ] Request/issue an AWS Certificate Manager (ACM) TLS certificate for your domain.
- [ ] Create `sg-aegis-alb`: allow inbound `443/tcp` (`0.0.0.0/0`); redirect `80/tcp` -> `443/tcp`.
- [ ] Create `sg-aegis-ec2`:
  - [ ] Allow inbound `3000/tcp` and `8080/tcp` **only from `sg-aegis-alb`**.
  - [ ] Restrict `22/tcp` SSH **strictly to administrator `/32` IP** (or disable `22/tcp` and use AWS SSM Session Manager).
  - [ ] Confirm `5432/tcp` (PostgreSQL) and `6379/tcp` (Redis) are **not exposed** in Security Groups or `docker-compose.yml`.
  - [ ] Confirm `/actuator/**` paths are blocked at ALB listener rules so Actuator is not publicly reachable.
  - [ ] Allow outbound `443/tcp` for AWS Secrets Manager, CloudWatch, container image pulls, and Gemini/Groq APIs.

## 3. IAM & AWS Secrets Manager
- [ ] Create AWS Secrets Manager secret (`aegis/prod/gateway`) containing `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `JWT_SECRET` (>= 32 bytes), `LLM_PROVIDER`, `LLM_MODEL`, `GEMINI_API_KEY`, and `GROQ_API_KEY`.
- [ ] Create EC2 IAM Role (`role-aegis-ec2`) with least-privilege `secretsmanager:GetSecretValue` (scoped to `aegis/prod/gateway` ARN), CloudWatch Logs write permissions, and `AmazonSSMManagedInstanceCore`.
- [ ] Attach `role-aegis-ec2` instance profile to EC2 (never store static AWS access keys on EC2).

## 4. EC2 Provisioning & CloudWatch Monitoring
- [ ] Launch Ubuntu 24.04 LTS EC2 (`t3.medium`+, 30 GB encrypted `gp3` EBS volume) with `sg-aegis-ec2` and `role-aegis-ec2`.
- [ ] Harden SSH (`PasswordAuthentication no`, `PermitRootLogin no`) or use SSM Session Manager.
- [ ] Install Docker Engine, Docker Compose v2, AWS CLI v2, `jq`, and CloudWatch Agent.
- [ ] Configure CloudWatch Log Groups (`/aegis/backend`, `/aegis/frontend`, `/aegis/postgres`, `/aegis/redis`) and alarms for unhealthy targets, `5xx` spikes, and low disk space.

## 5. Deployment & Post-Deploy Verification
- [ ] Clone repository onto EC2 and verify `git check-ignore -v .env`.
- [ ] Fetch secrets from Secrets Manager into `/opt/aegis-ai-gateway/.env` (`chmod 600`) with `REDIS_HOST=redis` and `REDIS_PORT=6379`.
- [ ] Run `docker compose config` and `docker compose up -d --build`.
- [ ] Confirm all 4 containers are `healthy` (`docker compose ps`).
- [ ] Verify Flyway V1 & V2 migrations succeeded (`docker compose logs backend | grep Flyway`).
- [ ] Verify `GET https://<your-domain>/api/v1/health` returns `200 UP` via ALB.
- [ ] Verify unauthenticated `POST https://<your-domain>/api/v1/ai/chat` returns `401 Unauthorized`.
- [ ] Verify `/actuator/health`, `:5432`, and `:6379` are unreachable from the public internet.
