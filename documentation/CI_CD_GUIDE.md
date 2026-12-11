# CI/CD Pipeline Guide — AI Security Gateway

This guide documents the GitHub Actions Continuous Integration (CI) and protected Continuous Delivery (CD) architecture for the **AI Security Gateway** repository.

> **Important Security Note:** These workflows do **not** store long-lived AWS credentials, `.env` files, `JWT_SECRET`, `POSTGRES_PASSWORD`, `GEMINI_API_KEY`, or `GROQ_API_KEY`, do **not** run `terraform apply` or `terraform destroy`, and do **not** deploy automatically to EC2.

---

## 1. CI and CD Concepts

| Stage | Goal | Implementation in This Repo |
| :--- | :--- | :--- |
| **Continuous Integration (CI)** | Automatically validate every code change by compiling, running tests, linting, type-checking, and packaging before merge. | [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| **Container Build Verification** | Verify that production Dockerfiles build cleanly from the exact tested commit without pushing unapproved artifacts. | [.github/workflows/docker-build.yml](../.github/workflows/docker-build.yml) |
| **Protected Continuous Delivery (CD)** | Publish immutable, traceable container images to private Amazon ECR only after explicit human approval. | [.github/workflows/ecr-release.yml](../.github/workflows/ecr-release.yml) |

Separating CI/build verification from ECR release ensures that pull requests and routine development pushes can never publish images to production repositories or assume AWS IAM roles.

---

## 2. Workflow Triggers & Permissions

| Workflow File | Triggers | Permissions | Can Push to ECR? | Requires Approval? |
| :--- | :--- | :--- | :--- | :--- |
| [ci.yml](../.github/workflows/ci.yml) | `pull_request` (`main`), `push` (`main`, `develop`, `dev`, `feature/**`, `bugfix/**`, `hotfix/**`) | `contents: read` | No | No |
| [docker-build.yml](../.github/workflows/docker-build.yml) | `workflow_run` (`CI` completed with `success`), `workflow_dispatch` | `contents: read` | No (`push: false`) | No |
| [ecr-release.yml](../.github/workflows/ecr-release.yml) | `workflow_dispatch` (manual trigger, restricted to `refs/heads/main`) | `contents: read`, `id-token: write` | Yes (via OIDC after Trivy scan) | Yes (`environment: production`) |

> For detailed security test cases, OWASP Dependency-Check, `npm audit`, and Trivy vulnerability reporting rules, see [SECURITY_TESTING_GUIDE.md](./SECURITY_TESTING_GUIDE.md).

---

## 3. Backend and Frontend CI Jobs ([ci.yml](../.github/workflows/ci.yml))

### Backend Job (`backend`)
Matches [backend/pom.xml](../backend/pom.xml) (`Java 21`, Spring Boot `3.5.4`, Spring Cloud `2025.0.1`):
1. **Checkout**: `actions/checkout@v4`.
2. **Java 21 & Maven Cache**: `actions/setup-java@v4` with `distribution: temurin`, `java-version: "21"`, and `cache: maven`.
3. **Maven Tests**: Runs `mvn -B -f backend/pom.xml test`. Tests are never skipped (`-DskipTests` is not used); any test failure fails the workflow.
4. **Workflow Test Reporting**: Runs with `if: always()` to parse `backend/target/surefire-reports/TEST-*.xml` into the GitHub Actions job summary (`GITHUB_STEP_SUMMARY`) and uploads `backend-surefire-reports` as a workflow artifact (`retention-days: 14`).
5. **Maven Package**: Runs `mvn -B -f backend/pom.xml package` to verify executable JAR creation.

### Frontend Job (`frontend`)
Matches [frontend/Dockerfile](../frontend/Dockerfile) (`node:22-alpine`, `npm ci`, `npm run build`):
1. **Checkout**: `actions/checkout@v4`.
2. **Node.js 22 & npm Cache**: `actions/setup-node@v4` with `node-version: "22"`, `cache: npm`, and `cache-dependency-path: frontend/package-lock.json`.
3. **Lockfile Install**: Runs `npm ci` inside `frontend/`.
4. **Lint (if configured)**: Runs `npm run lint --if-present` (passes if no `lint` script exists; fails the workflow if `lint` exists and reports errors).
5. **TypeScript Check (if configured)**: Runs `npm run typecheck --if-present` and executes `npx --no-install tsc --noEmit` when `frontend/tsconfig.json` is present.
6. **Production Build**: Runs `npm run build`.

> **Repository Prerequisite:** Ensure `frontend/package.json` and `frontend/package-lock.json` are committed once the React + Vite application is initialized. Until those files exist, the `frontend` CI job and frontend Docker build are expected to fail cleanly rather than skip.

---

## 4. Docker Build Process ([docker-build.yml](../.github/workflows/docker-build.yml))

1. **Runs only after CI succeeds**: Uses `workflow_run` watching the `CI` workflow (`conclusion == 'success'`) and checks out the exact `github.event.workflow_run.head_sha`.
2. **Uses existing multi-stage Dockerfiles**:
   - Backend: [backend/Dockerfile](../backend/Dockerfile) (`ai-security-gateway-backend`)
   - Frontend: [frontend/Dockerfile](../frontend/Dockerfile) (`ai-security-gateway-frontend`)
3. **Immutable commit SHA tagging**: Tags locally built images as `sha-<commit-sha>` (never `latest`-only).
4. **No PR image publishing**: `push: false` is enforced so pull requests and dev builds never push to Amazon ECR or touch AWS credentials.
5. **Zero secrets in image layers**: Neither workflow passes API keys, JWT secrets, `.env` files, or DB credentials into `build-args` or Dockerfiles, and `.dockerignore` blocks `.env*`, `.git/`, `target/`, and `node_modules/`.

---

## 5. GitHub Actions OIDC Authentication to AWS

This pipeline uses **OpenID Connect (OIDC)** federation instead of long-lived `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` secrets. Short-lived STS credentials are issued dynamically only after the protected `production` environment approves the run.

> **Note:** Create the OIDC identity provider and IAM role manually or via dedicated IAM governance — this pipeline does not create AWS IAM resources automatically.

### Step 1: Create the GitHub OIDC Provider in AWS IAM
- **Provider URL**: `https://token.actions.githubusercontent.com`
- **Audience**: `sts.amazonaws.com`

### Step 2: Configure the IAM Role Trust Policy
Restrict `sts:AssumeRoleWithWebIdentity` strictly to your GitHub organization/repository and the protected `production` environment (replace `<AWS_ACCOUNT_ID>`, `<GITHUB_ORG>`, and `<GITHUB_REPO>`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowGitHubActionsOIDCFromProductionEnv",
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::<AWS_ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:<GITHUB_ORG>/<GITHUB_REPO>:environment:production"
        }
      }
    }
  ]
}
```

### Step 3: Attach Least-Privilege ECR Publishing Permissions
Grant only the ECR push permissions required for `ai-security-gateway-backend` and `ai-security-gateway-frontend` (no wildcard `*` repository access for push/put actions, and no EC2/VPC/Secrets Manager/IAM write permissions):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowEcrAuthToken",
      "Effect": "Allow",
      "Action": [
        "ecr:GetAuthorizationToken"
      ],
      "Resource": "*"
    },
    {
      "Sid": "AllowPushToGatewayRepositories",
      "Effect": "Allow",
      "Action": [
        "ecr:BatchCheckLayerAvailability",
        "ecr:CompleteLayerUpload",
        "ecr:GetDownloadUrlForLayer",
        "ecr:InitiateLayerUpload",
        "ecr:PutImage",
        "ecr:UploadLayerPart",
        "ecr:BatchGetImage"
      ],
      "Resource": [
        "arn:aws:ecr:<AWS_REGION>:<AWS_ACCOUNT_ID>:repository/ai-security-gateway-backend",
        "arn:aws:ecr:<AWS_REGION>:<AWS_ACCOUNT_ID>:repository/ai-security-gateway-frontend"
      ]
    }
  ]
}
```

---

## 6. ECR Publishing Requirements ([ecr-release.yml](../.github/workflows/ecr-release.yml))

Before running **Protected ECR Release**:
1. Provision both private ECR repositories using [infrastructure/terraform/ecr.tf](../infrastructure/terraform/ecr.tf).
2. Configure the following **non-secret GitHub Environment variables** under **Settings → Environments → `production`**:
   - `AWS_ECR_PUBLISH_ROLE_ARN`: ARN of the OIDC IAM role created above.
   - `AWS_REGION`: Target AWS region (for example, `ap-south-1` or `us-east-1`).
3. Do **not** store `JWT_SECRET`, `POSTGRES_PASSWORD`, `GEMINI_API_KEY`, `GROQ_API_KEY`, or `.env` files in GitHub Actions build variables; those stay in **AWS Secrets Manager** and are read at runtime on EC2.
4. **Immutable tagging**: Every release pushes `sha-<commit-sha>` (and optional semantic version `vX.Y.Z` validated against `^v[0-9]+\.[0-9]+\.[0-9]+$`), matching `image_tag_mutability = "IMMUTABLE"` in ECR. `latest` is never used as the production release tag.

---

## 7. Production Approval Process

1. **Configure GitHub Environment Protection**:
   - In GitHub repository **Settings → Environments → New environment**, create `production`.
   - Enable **Required reviewers** and add authorized release approvers.
   - Optionally enable **Prevent self-review** and set **Deployment branches and tags** to `Selected branches and tags` → `main` only.
2. **Verify CI & Docker Build**:
   - Confirm the target commit on `main` passed both `CI` and `Docker Build`.
3. **Trigger Release**:
   - Go to **Actions → Protected ECR Release → Run workflow**, select branch `main`, optionally enter a semantic release version (`vX.Y.Z`), and start the run.
4. **Approve Deployment Gate**:
   - GitHub pauses the `publish-ecr` job before minting any OIDC token. An authorized reviewer inspects the commit SHA/version and clicks **Approve and deploy**.
5. **Controlled Host Rollout**:
   - After images land in ECR and pass push-time scanning, deploy manually on EC2 using its read-only IAM instance role as documented in [ECR_DEPLOYMENT_GUIDE.md](../infrastructure/ECR_DEPLOYMENT_GUIDE.md) and [EC2_DEPLOYMENT_GUIDE.md](../infrastructure/EC2_DEPLOYMENT_GUIDE.md).

---

## 8. Troubleshooting Failed GitHub Actions Runs

| Symptom | Likely Cause | Resolution |
| :--- | :--- | :--- |
| **Backend tests fail or `surefire-reports` shows errors** | Regression in filters, JWT/security config, or unit assertions. | Download the `backend-surefire-reports` artifact from the workflow run or reproduce locally with `mvn -B -f backend/pom.xml test`. Never add `-DskipTests`. |
| **`Dependencies lock file is not found` in Frontend CI** | `frontend/package-lock.json` is missing or not yet initialized. | Initialize the React + Vite frontend in `frontend/` and commit both `package.json` and `package-lock.json`. |
| **`npm run build` or `tsc --noEmit` fails** | Type error, lint violation, or missing dependency in `package-lock.json`. | Run `npm ci`, `npm run lint`, `npx tsc --noEmit`, and `npm run build` locally inside `frontend/`. |
| **`Docker Build` workflow did not trigger** | `CI` workflow failed, or branch name did not match `workflow_run` branch filters. | Fix the failing `CI` check first; `docker-build.yml` only runs when `CI` finishes with `conclusion == 'success'`. |
| **`Not authorized to perform sts:AssumeRoleWithWebIdentity`** | OIDC trust policy `sub` or `aud` mismatch, wrong branch, or `vars.AWS_ECR_PUBLISH_ROLE_ARN` unset. | Verify `production` environment variables (`AWS_ECR_PUBLISH_ROLE_ARN`, `AWS_REGION`), ensure the run is on `main`, and verify `sub` matches `repo:<ORG>/<REPO>:environment:production`. |
| **`ImageTagAlreadyExistsException` during ECR push** | Re-releasing the exact same `vX.Y.Z` or `sha-<commit>` tag against `IMMUTABLE` ECR repos. | Bump the semantic version tag (`vX.Y.Z`) or release from a new tested commit SHA on `main`. |
| **`Cannot perform an interactive login from a non TTY device` or Docker build fails in CI** | Missing `amazon-ecr-login` step or missing files excluded incorrectly in `.dockerignore`. | Inspect [backend/.dockerignore](../backend/.dockerignore) / [frontend/.dockerignore](../frontend/.dockerignore) and ensure `ecr-release.yml` runs on `main` with valid `AWS_REGION`. |
