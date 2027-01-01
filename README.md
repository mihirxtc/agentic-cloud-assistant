Agentic Cloud Assistant (ACA)

An AI-powered AWS infrastructure management platform with an integrated web dashboard and Model Context Protocol (MCP) server.

Agentic Cloud Assistant helps engineers monitor, assess, understand, and manage AWS infrastructure through a combination of deterministic security analysis, AI-powered insights, and controlled infrastructure automation.

It combines multi-service AWS scanning, security and compliance assessments, cost analysis, retrieval-augmented generation (RAG), and human-approved Terraform remediation in a unified platform.

---

Table of Contents

1. "Key Features" (#key-features)
2. "Architecture" (#architecture)
3. "Technology Stack" (#technology-stack)
4. "Supported AWS Services" (#supported-aws-services)
5. "Prerequisites" (#prerequisites)
6. "Getting Started" (#getting-started)
7. "MCP Integration" (#mcp-integration)
8. "Configuration" (#configuration)
9. "Testing" (#testing)
10. "Project Structure" (#project-structure)
11. "Security and Operations" (#security-and-operations)
12. "Documentation" (#documentation)

---

Key Features

1. AWS Infrastructure Discovery

Scan and collect infrastructure information across 13 AWS services.

- Discover cloud resources and configurations.
- Identify potentially insecure configurations.
- Collect infrastructure metadata for security and cost analysis.
- Consolidate findings into a central dashboard.

2. Security Posture Assessment

Evaluate AWS infrastructure using a deterministic, rule-based security assessment engine.

- 28 deterministic security rules.
- Check-based infrastructure health scoring.
- CIS AWS Foundations Benchmark v3.0 control rollups.
- SOC 2 control rollups.
- Security findings and configuration analysis.

3. Cloud Cost Intelligence

Monitor AWS expenditure and identify potential cost optimisation opportunities.

- Month-to-date cost reporting.
- Historical AWS cost analysis.
- Optional cost forecasts and budget monitoring.
- Idle and potentially underutilised resource detection.

4. AI-Powered Security Assistant

Ask natural-language questions about AWS security and infrastructure.

- RAG-powered knowledge retrieval.
- Context-aware security explanations.
- AWS security knowledge base.
- Support for multiple LLM providers.

5. Guarded Infrastructure Remediation

Execute infrastructure remediation through controlled, human-approved workflows.

- 13 predefined remediation playbooks.
- Guardrails around infrastructure changes.
- Terraform-based remediation.
- Isolated Docker execution environments.
- Explicit human approval before applying infrastructure changes.
- Background job execution and status tracking.

No infrastructure changes are applied automatically without human approval.

---

Architecture

The platform follows a modular architecture that separates the frontend, API, background processing, data persistence, and infrastructure execution.

High-Level Architecture

                    Browser
                       |
                       v
                React + Vite
                       |
                       v
                  Nginx
                       |
                       v
              FastAPI Backend
                + FastMCP
                       |
          +------------+------------+
          |            |            |
          v            v            v
      Job Worker    SQLite +      AWS Services
                    ChromaDB      + LLM Providers
          |
          v
    Terraform Runner
          |
          v
   Isolated Docker
    Job Container
          |
          v
       AWS Cloud

Core Components

Component| Responsibility
Frontend| React-based infrastructure dashboard
API Backend| FastAPI application and REST endpoints
MCP Server| Exposes infrastructure capabilities through MCP
Job Worker| Handles asynchronous background operations
SQLite| Stores application state and job information
ChromaDB| Stores and retrieves RAG knowledge
Terraform Runner| Executes infrastructure plans and changes
Docker| Provides isolated Terraform execution environments
AWS Integration| Communicates with supported AWS services
LLM Providers| Powers natural-language interaction and AI assistance

Infrastructure Execution Workflow

1. The user initiates an infrastructure remediation request.
2. The backend processes the request and creates a background job.
3. A Terraform execution plan is generated.
4. Terraform runs inside an isolated, locked-down Docker container.
5. The proposed changes are presented for human review.
6. Infrastructure changes are applied only after explicit approval.
7. Execution results and job status are recorded.

Terraform execution is restricted to the isolated job containers.

---

Technology Stack

Layer| Technologies
Frontend| React, Vite
Backend| Python, FastAPI
AI Integration| FastMCP, Anthropic, Groq, Ollama
Knowledge Retrieval| ChromaDB, RAG
Database| SQLite
Infrastructure as Code| Terraform
Containerisation| Docker, Docker Compose
Cloud Provider| Amazon Web Services (AWS)
Testing| Pytest, npm test, ESLint

Supported LLM Providers

The application supports three LLM provider options:

- Groq – Cloud-hosted LLM inference.
- Anthropic – Claude models.
- Ollama – Locally hosted language models.

---

Supported AWS Services

The platform currently scans and assesses the following 13 AWS services:

#| AWS Service| Assessment Focus
1| EC2| Compute instances and configurations
2| S3| Storage security and access policies
3| IAM| Identity and access management
4| Security Groups| Network access and exposure
5| VPC| Network infrastructure
6| EBS| Block storage configurations
7| RDS / Aurora| Database security
8| CloudTrail| Logging and auditing
9| KMS| Encryption and key management
10| Lambda| Serverless configurations
11| EKS| Kubernetes infrastructure
12| Secrets Manager| Secrets storage and access
13| GuardDuty| Threat detection and security findings

---

Prerequisites

Ensure the following dependencies are installed before setting up the project.

Dependency| Minimum Requirement
Python| 3.11+
Node.js| 22+
Docker Engine| 26+
Docker Compose| Compatible Compose version
AWS Account| Valid AWS credentials
LLM Provider| Groq, Anthropic API key, or local Ollama instance

You will also need:

- AWS credentials configured through environment variables, an AWS profile, or an IAM role.
- Access to the required AWS services and permissions.
- An API key for your selected LLM provider, unless using Ollama.

---

Getting Started

1. Clone the Repository

git clone <repository-url>
cd <repository-directory>

2. Configure Environment Variables

Create your environment configuration file:

cp backend/.env.example backend/.env

Configure the required AWS and LLM credentials in "backend/.env".

3. Install Python Dependencies

Create and activate a virtual environment:

python -m venv .venv
source .venv/bin/activate

Install the backend dependencies:

pip install -r backend/requirements.txt

4. Configure Dashboard Authentication

Generate an operator password hash:

cd backend
python -m services.auth hash-password

Set the following environment variables in "backend/.env":

ACA_OPERATOR_USERNAME=your_username
ACA_OPERATOR_PASSWORD_HASH=your_password_hash

Return to the project root before continuing.

5. Configure the Terraform Runner

Create the runner configuration:

cp backend/runner/config.example.json backend/runner/config.json

Review the "resource_policy" settings in "config.json".

For example, configure "allowed_amis" to restrict the AMIs permitted for EC2 operations.

6. Build and Start with Docker

Docker Compose is the recommended deployment method.

Build the Terraform job image:

docker compose --profile build build terraform-job

Build the Terraform runner:

docker compose build terraform-runner

Initialise the runner token:

docker compose --profile setup run --rm runner-token-init

Set the Terraform job image reference:

export ACA_JOB_IMAGE="$(docker image inspect aca-terraform-job:step7 --format '{{.Id}}')"

Start the application:

docker compose up --build

7. Access the Dashboard

Once the services are running, open:

http://localhost

Log in using the operator credentials configured earlier.

---

Local Development

For development without the full Docker Compose deployment, the project provides dedicated setup and development scripts.

Requirements

- Python 3.11+
- Node.js 22.12+
- "uv" package manager

Setup

./scripts/setup.sh

Start Development Servers

./scripts/dev.sh

The development environment starts:

- FastAPI backend.
- Background job worker.
- React + Vite frontend.

Access the frontend at:

http://localhost:5173

Preflight Validation

Run the development environment checks:

./scripts/dev.sh --check

For additional Terraform runner configuration, refer to "run_instructions.md" and "docs/operations.md".

---

MCP Integration

Agentic Cloud Assistant includes an integrated Model Context Protocol (MCP) server, allowing compatible AI clients to interact with the platform's infrastructure capabilities.

Two connection methods are supported.

1. HTTP Transport

The MCP HTTP endpoint is available at:

http://localhost:8000/mcp

Generate an authentication token:

cd backend
python -m services.auth generate-token

Store the SHA-256 digest of the token in the environment configuration:

ACA_MCP_TOKEN_SHA256=your_token_sha256_digest

Connect using the HTTP endpoint with the following authorisation header:

Authorization: Bearer <token>

2. STDIO Transport

For clients supporting local STDIO-based MCP connections, start the server using:

cd backend
python mcp_server.py --stdio

Refer to:

claude_desktop_config_example.json

for an example Claude Desktop MCP configuration.

---

Configuration

Application settings are managed through:

backend/.env

The complete list of available variables is provided in:

backend/.env.example

Key Environment Variables

Variable| Description
"GROQ_API_KEY"| Groq API authentication
"ANTHROPIC_API_KEY"| Anthropic API authentication
"OLLAMA_BASE_URL"| Local Ollama service endpoint
"AWS_DEFAULT_REGION"| Default AWS region
"AWS_ACCESS_KEY_ID"| AWS access key
"AWS_SECRET_ACCESS_KEY"| AWS secret access key
"ACA_AWS_ACCOUNT_ID"| Restricts operations to a specific AWS account
"ACA_OPERATOR_USERNAME"| Dashboard operator username
"ACA_OPERATOR_PASSWORD_HASH"| Hashed operator password
"ACA_ALLOWED_ORIGINS"| Allowed CORS origins
"ACA_COOKIE_SECURE"| Enables secure cookies behind HTTPS
"ACA_MCP_TOKEN_SHA256"| SHA-256 digest for MCP bearer authentication
"TF_STATE_BUCKET"| S3 bucket for remote Terraform state
"TF_STATE_REGION"| AWS region for remote Terraform state

Note: AWS credentials are optional when using an appropriately configured AWS profile or IAM role.

---

Testing

The project includes an offline-capable automated test suite covering backend services and frontend functionality.

Backend Tests

Run the Python test suite:

cd backend
python -m pytest

The default backend suite is configured in:

backend/pytest.ini

It includes scanner, compliance, and remediation playbook modules from Phases 5.1, 5.2, 6.1, and 6.2.

Backend unit tests run offline without requiring AWS credentials or external LLM API calls.

Frontend Tests

Run frontend linting:

cd frontend
npm run lint

Run frontend tests:

npm test

Build the production frontend:

npm run build

End-to-End Acceptance Tests

For browser-based and ChromaDB acceptance testing, refer to:

docs/operations.md

---

Project Structure

.
├── backend/
│   ├── main.py
│   ├── http_app.py
│   ├── mcp_server.py
│   │
│   ├── services/
│   │   ├── AWS scanners
│   │   ├── security assessment
│   │   ├── compliance
│   │   ├── remediation playbooks
│   │   ├── cost analysis
│   │   ├── authentication
│   │   ├── background jobs
│   │   └── Terraform integration
│   │
│   ├── rag/
│   │   └── Knowledge base and retrieval
│   │
│   ├── runner/
│   │   └── Isolated Terraform execution
│   │
│   └── tests/
│       └── Backend test suite
│
├── frontend/
│   └── src/
│       └── React dashboard
│
├── aca-diagrams/
│   └── Architecture diagrams
│
├── docs/
│   └── operations.md
│
├── scripts/
│   ├── setup.sh
│   └── dev.sh
│
├── run_instructions.md
├── claude_desktop_config_example.json
└── README.md

---

Security and Operations

Security is a core design consideration throughout the platform.

Human-in-the-Loop Execution

- Infrastructure changes require explicit approval before application.
- Terraform plans are generated before execution.
- Remediation is performed through guarded playbooks.
- Failed execution jobs are never automatically retried.

Isolated Terraform Execution

- Terraform runs exclusively inside dedicated Docker job containers.
- Execution environments are isolated from the main application.
- Resource policies can restrict permitted infrastructure operations.

AWS Account Restrictions

Use "ACA_AWS_ACCOUNT_ID" to bind operations to a specific AWS account.

Configure AWS access through environment variables, profiles, or IAM roles with appropriately scoped permissions.

Data Persistence and Backups

Application data is persisted through Docker volumes.

Important operational considerations:

- Back up Docker volumes before upgrading or making significant infrastructure changes.
- Never run "docker compose down -v" in production, as this removes associated volumes and can result in permanent data loss.
- Review runner policies and AWS permissions before enabling remediation operations.

---

Documentation

For additional technical and operational information, refer to the following project resources:

Resource| Description
"docs/operations.md"| Operational procedures, backups, account binding, scan limits, and recovery
"run_instructions.md"| Local development and Terraform runner instructions
"aca-diagrams/"| Detailed system architecture diagrams
"backend/.env.example"| Environment configuration reference
"backend/runner/config.example.json"| Terraform runner policy configuration
"claude_desktop_config_example.json"| Example MCP client configuration

---

Agentic Cloud Assistant (ACA)

Discover. Assess. Understand. Remediate.
