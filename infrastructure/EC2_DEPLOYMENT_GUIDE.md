# AI Security Gateway — AWS EC2 Deployment Preparation Guide

This guide documents how to prepare an Ubuntu AWS EC2 instance to run the **AI Security Gateway** using the repository's existing [docker-compose.yml](file:///C:/Aegis_ai_llm_firewall/docker-compose.yml), [backend/Dockerfile](file:///C:/Aegis_ai_llm_firewall/backend/Dockerfile), and [frontend/Dockerfile](file:///C:/Aegis_ai_llm_firewall/frontend/Dockerfile).

> **Important:** Do not hardcode credentials or commit `.env` files. Ensure `frontend/` contains the built React + Vite application (`package.json`, `vite.config.*`, `src/`) before building the `frontend` image.

---

## 1. AWS Account Prerequisites

1. **AWS Account & IAM Permissions**: Ability to create IAM Roles, Security Groups, Secrets Manager secrets, CloudWatch log groups, an EC2 instance, and an Application Load Balancer (with ACM certificate for HTTPS).
2. **VPC & Subnets**: A VPC with internet egress (for Docker image pulls and outbound HTTPS calls to Gemini/Groq APIs) and an ALB/NAT topology matching your network policy.
3. **AWS Secrets Manager Secret**: Create a secret (for example, `aegis/prod/gateway`) containing JSON keys for runtime injection (never store real keys in Git):
   - `POSTGRES_DB`
   - `POSTGRES_USER`
   - `POSTGRES_PASSWORD`
   - `JWT_SECRET` (minimum 32 bytes / 256 bits)
   - `LLM_PROVIDER` (`gemini` or `groq`)
   - `LLM_MODEL` (optional override)
   - `GEMINI_API_KEY`
   - `GROQ_API_KEY`
4. **IAM Role for EC2**: Attach an IAM Instance Profile to the EC2 instance allowing:
   - `secretsmanager:GetSecretValue` scoped strictly to the `aegis/prod/gateway` secret ARN.
   - `logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents` for CloudWatch Logs.
   - `AmazonSSMManagedInstanceCore` (recommended for passwordless/portless shell access via SSM Session Manager).

---

## 2. EC2 Instance Requirements

- **OS**: Ubuntu Server 24.04 LTS (64-bit)
- **Instance Type**: `t3.medium` or `t3a.medium` minimum (2 vCPU, 4 GB RAM) to comfortably run multi-stage Maven (Java 21) + Node/Vite builds alongside PostgreSQL, Redis, and JVM runtime.
- **Storage**: 30 GB encrypted `gp3` EBS root volume (holds Docker images, Maven cache during build, and `postgres_data` / `redis_data` volumes).
- **Java 21 / Docker**: The multi-stage [backend/Dockerfile](file:///C:/Aegis_ai_llm_firewall/backend/Dockerfile) uses `maven:3.9-eclipse-temurin-21-alpine` and `eclipse-temurin:21-jre-alpine`, so Java 21 runs inside the container (you only need Docker Engine + Docker Compose v2 on the host, plus optionally `openjdk-21-jdk` if running local Maven checks outside Docker).

---

## 3. Secure SSH Access

- **Restrict Security Group Port `22/tcp`**: Allow inbound SSH **only from the administrator's static `/32` IP address** (for example, `203.0.113.10/32`). Never leave `0.0.0.0/0` open on port `22`.
- **Prefer AWS SSM Session Manager**: Once SSM is verified working, remove inbound `22/tcp` from the EC2 Security Group completely.
- **Harden SSH Daemon** (if SSH is enabled):
  ```bash
  sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
  sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
  sudo systemctl reload ssh
  ```

---

## 4. Ubuntu Setup & Docker Installation

Connect via SSH (using your private key stored locally, never uploaded to the repo) or SSM Session Manager, then update the OS and install prerequisites:

```bash
sudo apt-get update && sudo apt-get upgrade -y
sudo apt-get install -y ca-certificates curl gnupg jq git unzip
```

Install official Docker Engine and Docker Compose v2 on Ubuntu:

```bash
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"
```

Log out and back in so group membership applies, then verify:

```bash
docker --version
docker compose version
```

Install AWS CLI v2 (if not using an AMI that includes it) so the EC2 IAM role can fetch secrets from Secrets Manager:

```bash
curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o /tmp/awscliv2.zip
unzip -q /tmp/awscliv2.zip -d /tmp
sudo /tmp/aws/install
rm -rf /tmp/aws /tmp/awscliv2.zip
aws sts get-caller-identity
```

---

## 5. Environment Configuration & Secrets Retrieval

Clone the repository onto the EC2 host (for example `/opt/aegis-ai-gateway`):

```bash
sudo mkdir -p /opt/aegis-ai-gateway
sudo chown "$USER":"$USER" /opt/aegis-ai-gateway
git clone <your-repo-url> /opt/aegis-ai-gateway
cd /opt/aegis-ai-gateway
```

Verify `.env` is ignored by Git:

```bash
git check-ignore -v .env
```

Retrieve runtime credentials from **AWS Secrets Manager** using the EC2 IAM Role (never hardcode AWS access keys or secret values) and write a `0600` owner-only `.env` file (or keep it on a root/app-only `tmpfs` mount):

```bash
umask 077
aws secretsmanager get-secret-value \
  --secret-id aegis/prod/gateway \
  --region <aws-region> \
  --query SecretString \
  --output text \
  | jq -r 'to_entries | .[] | "\(.key)=\(.value)"' > /opt/aegis-ai-gateway/.env

# Append non-secret Docker internal host settings matching .env.example
{
  echo "REDIS_HOST=redis"
  echo "REDIS_PORT=6379"
} >> /opt/aegis-ai-gateway/.env

chmod 600 /opt/aegis-ai-gateway/.env
```

Confirm all variable names match [.env.example](file:///C:/Aegis_ai_llm_firewall/.env.example) and [docker-compose.yml](file:///C:/Aegis_ai_llm_firewall/docker-compose.yml):
- `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` (mapped to backend `DB_NAME`, `DB_USERNAME`, `DB_PASSWORD`, with `DB_HOST=postgres` and `DB_PORT=5432`)
- `REDIS_HOST`, `REDIS_PORT`
- `JWT_SECRET`
- `LLM_PROVIDER`, `LLM_MODEL`, `GEMINI_API_KEY`, `GROQ_API_KEY`

---

## 6. Build, Start, Stop & Restart Commands

Validate the Compose configuration against `.env`:

```bash
cd /opt/aegis-ai-gateway
docker compose config
```

Build and start all containers in detached mode:

```bash
docker compose up -d --build
```

Check container status and health:

```bash
docker compose ps
```

Stop or restart services:

```bash
docker compose restart backend
docker compose stop
docker compose down          # stops containers; preserves postgres_data and redis_data volumes
```

---

## 7. Log Inspection & Health Checks

Inspect logs (note: backend logs never print raw prompts, secret values, or JWTs):

```bash
docker compose logs -f
docker compose logs -f --tail=100 backend
docker compose logs -f --tail=100 frontend postgres redis
```

Verify service health locally on the EC2 host:

```bash
# Public backend health check
curl -fsS http://localhost:8080/api/v1/health

# Frontend Nginx check
curl -fsSI http://localhost:3000/

# Internal Redis & PostgreSQL connectivity checks
docker compose exec redis redis-cli ping
docker compose exec postgres pg_isready -U "$(grep '^POSTGRES_USER=' .env | cut -d= -f2-)" -d "$(grep '^POSTGRES_DB=' .env | cut -d= -f2-)"
```

> **Security Reminder:** Never expose `/actuator/**`, `:5432`, or `:6379` publicly through the ALB or EC2 Security Group. Route public HTTPS (`443`) traffic through your ALB (ACM TLS certificate) to the EC2 frontend (`3000`) / backend (`8080`), keeping Actuator restricted internally.

---

## 8. Troubleshooting Guidance

- **`docker compose config` complains about missing `POSTGRES_*` or `JWT_SECRET`**:
  Verify `.env` exists in `/opt/aegis-ai-gateway/.env` with permissions `600` and contains all keys from `.env.example`.
- **`frontend` build fails on `COPY package*.json` or `npm ci`**:
  Populate the React + Vite application inside `frontend/` (`package.json`, `package-lock.json`, `vite.config.*`, `src/`) before running `docker compose build frontend`.
- **`backend` stays `unhealthy` or exits on startup**:
  Run `docker compose logs backend`. Common causes: `JWT_SECRET` shorter than 32 bytes, invalid PostgreSQL credentials causing Flyway/R2DBC startup failure, or `redis` not healthy yet.
- **LLM requests return `502 Bad Gateway` or `503 Service Unavailable`**:
  Confirm `LLM_PROVIDER` (`gemini` or `groq`) matches the populated API key (`GEMINI_API_KEY` or `GROQ_API_KEY`) in Secrets Manager and outbound `443/tcp` is allowed in the EC2 Security Group.
- **Database or Redis fail-closed (`503`) errors**:
  `RateLimitFilter` and `AuditService` intentionally fail closed if Redis or PostgreSQL is unreachable. Check `docker compose ps` and `docker compose logs redis postgres`.
