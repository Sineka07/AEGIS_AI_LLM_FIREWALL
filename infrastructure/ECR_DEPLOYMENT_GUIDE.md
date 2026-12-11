# Amazon ECR Deployment Guide — AI Security Gateway

This guide explains how to build, tag, and publish the **AI Security Gateway** Docker images to private **Amazon Elastic Container Registry (ECR)** repositories, and how the EC2 host pulls those images securely using its IAM instance role.

> **Placeholders only:** Replace `<AWS_ACCOUNT_ID>` and `<AWS_REGION>` (for example, `ap-south-1` or `us-east-1`) with your target AWS account ID and region. Never commit real account IDs, secrets, or credentials into version control.

---

## 1. What Amazon ECR Is and Why We Use It

**Amazon ECR** is a fully managed AWS container image registry. Using private ECR repositories for `ai-security-gateway-backend` and `ai-security-gateway-frontend` provides:

- **Private registry isolation:** Images are stored inside your AWS account rather than public registries.
- **IAM-based authentication:** Developers and CI pipelines push via IAM credentials/OIDC, while EC2 pulls images using its attached IAM instance profile — no static Docker Hub passwords or long-lived AWS access keys on servers.
- **Image vulnerability scanning (`scan_on_push = true`):** Automatically inspects OS and language packages on push.
- **Encryption at rest (`AES256`):** Encrypts stored image layers in S3-backed ECR storage.
- **Tag immutability (`IMMUTABLE`):** Prevents silently overwriting an existing version or commit tag.
- **Lifecycle policies:** Automatically expires untagged intermediate images after 7 days and keeps only the 10 most recent images per repository.

### Configured ECR Repositories

Defined in [infrastructure/terraform/ecr.tf](./terraform/ecr.tf):

| Component | ECR Repository Name | Context Path |
| :--- | :--- | :--- |
| Backend (Spring Boot / Java 21) | `ai-security-gateway-backend` | `./backend` |
| Frontend (React + Vite + Nginx) | `ai-security-gateway-frontend` | `./frontend` |

---

## 2. Prerequisites

1. **Docker Engine / Docker CLI** installed locally (or in your CI runner).
2. **AWS CLI v2** installed and authenticated (via AWS SSO profile, IAM Identity Center, or CI OIDC role — never hardcoded keys).
3. **ECR repositories provisioned** in AWS (via Terraform in `infrastructure/terraform/`).
4. **IAM permissions for the publisher** (developer or CI role):
   - `ecr:GetAuthorizationToken` (`*`)
   - `ecr:BatchCheckLayerAvailability`, `ecr:GetDownloadUrlForLayer`, `ecr:BatchGetImage`, `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart`, `ecr:CompleteLayerUpload`, `ecr:PutImage` scoped to the `ai-security-gateway-backend` and `ai-security-gateway-frontend` repository ARNs.
5. **Application build context ready:**
   - `./backend` contains `Dockerfile`, `.dockerignore`, `pom.xml`, and Java source files.
   - `./frontend` contains `Dockerfile` and `.dockerignore` (ensure `package.json`, Vite config, `nginx.conf`, and React source files are present before running the frontend Docker build).

Verify AWS authentication before pushing:

```bash
aws sts get-caller-identity
```

---

## 3. Security Hygiene Before Building

Before running `docker build`, confirm that no sensitive files enter the Docker build context or image layers:

- **No credentials in Dockerfiles:** Neither `backend/Dockerfile` nor `frontend/Dockerfile` accepts API keys (`GEMINI_API_KEY`, `GROQ_API_KEY`, `JWT_SECRET`, `POSTGRES_PASSWORD`) or AWS credentials as `ENV` or `ARG`. Runtime secrets are injected at container startup (e.g., from AWS Secrets Manager into `.env` on EC2).
- **`.dockerignore` enforcement:**
  - [backend/.dockerignore](../backend/.dockerignore) excludes `target/`, `.env`, `.env.*` (keeping only `.env.example`), `.git/`, `.gitignore`, `.mvn/`, `*.log`, `.idea/`, and `.vscode/`.
  - [frontend/.dockerignore](../frontend/.dockerignore) excludes `node_modules/`, `dist/`, `.env`, `.env.*`, `.git/`, `*.log`, `.idea/`, and `.vscode/`.

---

## 4. Docker Image Tagging Strategy

Use a consistent tagging strategy across local builds, CI/CD, and EC2 deployments:

| Tag Type | Example | Purpose | Production Policy |
| :--- | :--- | :--- | :--- |
| **Git Commit SHA** | `sha-a1b2c3d` (or full commit SHA) | Exact traceability from running container back to source commit | **Preferred** |
| **Semantic Version** | `v1.0.0`, `v1.1.0` | Human-readable release milestones | **Preferred** |
| **`latest`** | `latest` | Local/dev convenience only | **Avoid in production** |

> **Important (Tag Immutability):** Both ECR repositories are configured with `image_tag_mutability = "IMMUTABLE"`. Once a tag (such as `v1.0.0`, `sha-a1b2c3d`, or even `latest`) is pushed, ECR rejects any attempt to overwrite that same tag. Always generate a unique commit-SHA or semantic version tag for each push.

Set shell variables for your session from the repository root:

```bash
export AWS_REGION="<AWS_REGION>"
export AWS_ACCOUNT_ID="<AWS_ACCOUNT_ID>"
export ECR_REGISTRY="${AWS_ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com"
export IMAGE_TAG="sha-$(git rev-parse --short HEAD)"
# Or for a tagged release:
# export IMAGE_TAG="v1.0.0"
```

---

## 5. Authenticate Docker to Amazon ECR

ECR authorization tokens expire after **12 hours**. Authenticate Docker using `aws ecr get-login-password`:

```bash
aws ecr get-login-password --region "${AWS_REGION}" \
  | docker login --username AWS --password-stdin "${ECR_REGISTRY}"
```

Expected output:

```text
Login Succeeded
```

---

## 6. Build, Tag, and Push Images

Run all commands from the project root (`c:\Aegis_ai_llm_firewall` / repository root).

### Backend (`ai-security-gateway-backend`)

```bash
# Build using backend/Dockerfile
docker build \
  -f ./backend/Dockerfile \
  -t "ai-security-gateway-backend:${IMAGE_TAG}" \
  ./backend

# Tag for ECR
docker tag \
  "ai-security-gateway-backend:${IMAGE_TAG}" \
  "${ECR_REGISTRY}/ai-security-gateway-backend:${IMAGE_TAG}"

# Push to ECR
docker push "${ECR_REGISTRY}/ai-security-gateway-backend:${IMAGE_TAG}"
```

Optional development-only alias (first push only when tag immutability is enabled):

```bash
docker tag \
  "ai-security-gateway-backend:${IMAGE_TAG}" \
  "${ECR_REGISTRY}/ai-security-gateway-backend:latest"
docker push "${ECR_REGISTRY}/ai-security-gateway-backend:latest"
```

### Frontend (`ai-security-gateway-frontend`)

```bash
# Build using frontend/Dockerfile
docker build \
  -f ./frontend/Dockerfile \
  -t "ai-security-gateway-frontend:${IMAGE_TAG}" \
  ./frontend

# Tag for ECR
docker tag \
  "ai-security-gateway-frontend:${IMAGE_TAG}" \
  "${ECR_REGISTRY}/ai-security-gateway-frontend:${IMAGE_TAG}"

# Push to ECR
docker push "${ECR_REGISTRY}/ai-security-gateway-frontend:${IMAGE_TAG}"
```

---

## 7. Inspect ECR Repositories and Scan Results

List repositories and confirm encryption, immutability, and scan-on-push settings:

```bash
aws ecr describe-repositories \
  --region "${AWS_REGION}" \
  --repository-names ai-security-gateway-backend ai-security-gateway-frontend
```

List pushed image tags and digests:

```bash
aws ecr list-images \
  --region "${AWS_REGION}" \
  --repository-name ai-security-gateway-backend

aws ecr list-images \
  --region "${AWS_REGION}" \
  --repository-name ai-security-gateway-frontend
```

Inspect automated vulnerability scan findings for a pushed tag:

```bash
aws ecr describe-image-scan-findings \
  --region "${AWS_REGION}" \
  --repository-name ai-security-gateway-backend \
  --image-id "imageTag=${IMAGE_TAG}"

aws ecr describe-image-scan-findings \
  --region "${AWS_REGION}" \
  --repository-name ai-security-gateway-frontend \
  --image-id "imageTag=${IMAGE_TAG}"
```

Verify lifecycle cleanup policy:

```bash
aws ecr get-lifecycle-policy \
  --region "${AWS_REGION}" \
  --repository-name ai-security-gateway-backend
```

---

## 8. How EC2 Pulls Images Using Its IAM Instance Role

The EC2 instance runs with an attached IAM instance profile ([infrastructure/terraform/iam.tf](./terraform/iam.tf)) that includes the `ecr-pull` policy:

- `ecr:GetAuthorizationToken` on `*` (required by AWS IAM because ECR auth tokens are account/region-level, not per-repository).
- `ecr:BatchCheckLayerAvailability`, `ecr:GetDownloadUrlForLayer`, and `ecr:BatchGetImage` scoped strictly to the ARNs of `ai-security-gateway-backend` and `ai-security-gateway-frontend` (read-only pull; EC2 cannot push or delete images).

On the EC2 instance (no static AWS keys stored on disk):

```bash
export AWS_REGION="<AWS_REGION>"
export AWS_ACCOUNT_ID="<AWS_ACCOUNT_ID>"
export ECR_REGISTRY="${AWS_ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com"
export IMAGE_TAG="<IMMUTABLE_TAG>"

# Authenticate Docker using the EC2 IAM Instance Profile via IMDSv2
aws ecr get-login-password --region "${AWS_REGION}" \
  | docker login --username AWS --password-stdin "${ECR_REGISTRY}"

# Pull immutable release images
docker pull "${ECR_REGISTRY}/ai-security-gateway-backend:${IMAGE_TAG}"
docker pull "${ECR_REGISTRY}/ai-security-gateway-frontend:${IMAGE_TAG}"
```

You can then tag or reference those pulled images in your EC2 deployment compose workflow without transferring source code or building images on the production host.
