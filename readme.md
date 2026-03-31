# 🛡️ IntelliGuard 360 - AI-Powered DevSecOps Platform

> **Enterprise-grade multi-agent security scanning platform for Azure DevOps with GPT-powered intelligent recommendations**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Microsoft Agent Framework](https://img.shields.io/badge/MAF-1.0.0rc3-green.svg)](https://github.com/microsoft/agent-framework)
[![Azure DevOps](https://img.shields.io/badge/Azure%20DevOps-Integrated-blue.svg)](https://azure.microsoft.com/en-us/products/devops)

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Architecture](#-architecture)
- [Quick Start](#-quick-start)
- [Configuration](#-configuration)
- [Usage](#-usage)
- [API Reference](#-api-reference)
- [Troubleshooting](#-troubleshooting)

---

## 🎯 Overview

**IntelliGuard 360** is an AI-powered DevSecOps platform that integrates with Azure DevOps to provide:

- **Real-time security scanning** of code repositories
- **GPT-powered intelligent analysis** with specific, actionable recommendations
- **OWASP Top 10 & CVE vulnerability detection**
- **Compliance checking** (SOC2, HIPAA, PCI-DSS, GDPR)
- **Developer-friendly web portal** for easy access

The platform uses **Microsoft Agent Framework (MAF)** for AI capabilities and connects directly to your Azure DevOps repositories.

---

## ✨ Features

### 🔍 Security Scanning
| Feature | Description |
|---------|-------------|
| **SAST** | Static Application Security Testing for Python, JavaScript/TypeScript |
| **Secrets Detection** | API keys, passwords, tokens, AWS/Azure credentials, private keys |
| **IaC Security** | Terraform, ARM/Bicep template scanning |
| **Dependency Scan** | Known CVE detection in dependencies |
| **Compliance** | SOC2, HIPAA, PCI-DSS, GDPR policy checks |

### 🤖 AI-Powered Analysis
- **GPT-4.1 Integration** via Microsoft Agent Framework
- **Specific Recommendations** - Not generic advice, but file-specific fixes
- **Attack Vector Analysis** - Explains HOW vulnerabilities can be exploited
- **Code Fix Suggestions** - Shows before/after code examples

### 🎨 Developer Portal
- Modern dark-themed web UI
- Real-time scanning with progress indicators
- Tabbed results view (Findings, Compliance, AI Analysis)
- Direct Azure DevOps repository integration

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        IntelliGuard 360                             │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────────────────┐ │
│  │  Developer  │───▶│   Portal    │───▶│   Orchestrator API      │ │
│  │   Browser   │    │  (FastAPI)  │    │   /api/scan             │ │
│  └─────────────┘    │  Port 8080  │    │   /api/health           │ │
│                     └─────────────┘    └───────────┬─────────────┘ │
│                                                    │               │
│                     ┌──────────────────────────────┼───────────────┤
│                     │                              ▼               │
│                     │    ┌─────────────────────────────────────┐   │
│                     │    │         Code Scanner Service        │   │
│                     │    │  • Pattern-based SAST               │   │
│                     │    │  • Secrets Detection                │   │
│                     │    │  • IaC Security (Terraform/Bicep)   │   │
│                     │    │  • OWASP Top 10 Patterns            │   │
│                     │    └─────────────────────────────────────┘   │
│                     │                              │               │
│                     │    ┌─────────────────────────▼───────────┐   │
│                     │    │       Azure DevOps Service          │   │
│                     │    │  • Repository File Fetching         │   │
│                     │    │  • Branch/PR Integration            │   │
│                     │    │  • REST API Communication           │   │
│                     │    └─────────────────────────────────────┘   │
│                     │                              │               │
│                     │    ┌─────────────────────────▼───────────┐   │
│                     │    │     AI Analysis (GPT-4.1 via MAF)   │   │
│                     │    │  • Risk Assessment                  │   │
│                     │    │  • Specific Recommendations         │   │
│                     │    │  • Attack Vector Analysis           │   │
│                     │    │  • Code Fix Suggestions             │   │
│                     │    └─────────────────────────────────────┘   │
│                     │                                              │
└─────────────────────┴──────────────────────────────────────────────┘
                                       │
                                       ▼
                      ┌────────────────────────────────┐
                      │        Azure DevOps            │
                      │   • ROWSProject Organization   │
                      │   • NR ROWS Project            │
                      │   • Repository: rows-ui        │
                      └────────────────────────────────┘
```

---

## 🚀 Quick Start

### Prerequisites

- **Python 3.10+**
- **Azure DevOps PAT Token** with Code (Read) permissions
- **Azure OpenAI** deployment (for AI analysis)

### 1. Clone & Setup Environment

```powershell
# Navigate to project directory
cd multi_agen_security_guardrail_ado

# Create virtual environment
python -m venv .venv

# Activate virtual environment (Windows)
.\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure Environment Variables

Create a `.env` file (copy from `.env.example`):

```env
# Azure DevOps Configuration
ADO_PAT_TOKEN=your_ado_pat_token_here
ADO_ORGANIZATION=ROWSProject
ADO_PROJECT=NR ROWS Project
ADO_REPOSITORY=rows-ui
ADO_BRANCH=develop

# Azure OpenAI Configuration (for AI Analysis)
AZURE_OPENAI_ENDPOINT=https://your-resource.openai.azure.com/openai/v1
AZURE_OPENAI_DEPLOYMENT_NAME=gpt-4.1
AZURE_API_KEY=your_azure_openai_api_key
```

### 3. Start the Portal

```powershell
# Set PYTHONPATH and run
$env:PYTHONPATH = "."
python -m intelliguard_agents.portal
```

### 4. Access the Application

Open your browser and navigate to:
```
http://127.0.0.1:8080
```

---

## ⚙️ Configuration

### Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `ADO_PAT_TOKEN` | ✅ | Azure DevOps Personal Access Token |
| `ADO_ORGANIZATION` | ✅ | ADO Organization name |
| `ADO_PROJECT` | ✅ | ADO Project name |
| `ADO_REPOSITORY` | ❌ | Default repository name |
| `ADO_BRANCH` | ❌ | Default branch (default: `main`) |
| `AZURE_OPENAI_ENDPOINT` | ❌ | Azure OpenAI endpoint for AI analysis |
| `AZURE_OPENAI_DEPLOYMENT_NAME` | ❌ | Model deployment name (default: `gpt-4.1`) |
| `AZURE_API_KEY` | ❌ | Azure OpenAI API key |

### Scan Types

Configure which scans to run:

```python
scan_types = ["sast", "secrets", "iac", "compliance"]
```

| Scan Type | Description |
|-----------|-------------|
| `sast` | Static Application Security Testing |
| `secrets` | Credential and secret detection |
| `iac` | Infrastructure as Code security |
| `compliance` | Regulatory compliance checks |

### Tracing & Observability

| Variable | Default | Description |
|----------|---------|-------------|
| `ENABLE_TRACING` | `true` | Enable OpenTelemetry tracing |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://localhost:4317` | OTLP collector endpoint |

---

## 🔍 Agent Inspector & DevUI

IntelliGuard 360 includes built-in tracing with the **AI Toolkit Agent Inspector** for monitoring LLM calls, debugging agents, and visualizing traces.

### Starting the DevUI

```powershell
# 1. First, open AI Toolkit Trace Viewer in VS Code (Ctrl+Shift+P)
#    Run: "AI Toolkit: Open Trace Viewer"

# 2. Start DevUI server
cd multi_agen_security_guardrail_ado
$env:PYTHONPATH = "."
python -m devui.server --port 8088

# 3. Restart portal to connect tracing
python -m intelliguard_agents.portal
```

### DevUI Features

| Feature | Description |
|---------|-------------|
| **Trace Visualization** | See all LLM calls with timing |
| **Prompt Inspection** | View actual prompts and responses |
| **Tool Monitoring** | Track agent tool executions |
| **Interactive Testing** | Chat with the security agent |

### Access Points

| Service | URL | Purpose |
|---------|-----|---------|
| Portal | http://127.0.0.1:8080 | Main developer UI |
| DevUI | http://127.0.0.1:8088 | Agent Inspector |
| API Docs | http://127.0.0.1:8080/docs | Swagger documentation |

---

## 📖 Usage

### Web Portal

1. **Enter Repository URL**: Paste your Azure DevOps repository URL
   ```
   https://dev.azure.com/ROWSProject/NR%20ROWS%20Project/_git/rows-ui
   ```

2. **Select Branch**: Choose the branch to scan (default: `develop`)

3. **Click "Start Scan"**: The platform will:
   - Fetch all files from the repository
   - Run security scans (SAST, secrets, IaC)
   - Check compliance policies
   - Generate AI-powered recommendations

4. **View Results**: Navigate through tabs:
   - **Findings**: Security issues with severity, file, and code snippets
   - **Compliance**: Policy violations and compliance score
   - **AI Analysis**: GPT-powered recommendations and fixes

### API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/health` | GET | Health check |
| `/api/scan` | POST | Start a security scan |
| `/api/scan/{scan_id}` | GET | Get scan results |
| `/api/repos` | GET | List available repositories |

#### Example API Request

```bash
curl -X POST http://127.0.0.1:8080/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "repo_url": "https://dev.azure.com/ROWSProject/NR%20ROWS%20Project/_git/rows-ui",
    "branch": "develop",
    "scan_types": ["sast", "secrets", "iac", "compliance"]
  }'
```

---

## 🔍 Security Patterns Detected

### Python (OWASP Top 10)

| CWE | Vulnerability | Severity |
|-----|---------------|----------|
| CWE-95 | Code Injection (eval/exec) | 🔴 Critical |
| CWE-78 | OS Command Injection | 🔴 Critical |
| CWE-89 | SQL Injection | 🔴 Critical |
| CWE-502 | Unsafe Deserialization | 🔴 Critical |
| CWE-798 | Hardcoded Credentials | 🔴 Critical |
| CWE-295 | SSL Verification Disabled | 🔴 Critical |
| CWE-327 | Weak Cryptography | 🟠 High |
| CWE-918 | SSRF | 🟠 High |
| CWE-617 | Assert for Validation | 🟡 Medium |

### JavaScript/TypeScript

| CWE | Vulnerability | Severity |
|-----|---------------|----------|
| CWE-79 | XSS (innerHTML, document.write) | 🟠 High |
| CWE-95 | Code Injection (eval) | 🔴 Critical |
| CWE-922 | Sensitive Data in localStorage | 🟠 High |
| CWE-942 | Permissive CORS | 🟠 High |
| CWE-1321 | Prototype Pollution | 🟡 Medium |

### Infrastructure as Code

| Type | Checks |
|------|--------|
| Terraform | Unrestricted CIDR, encryption disabled, public access |
| ARM/Bicep | HTTPS enforcement, secure defaults |

---

## 🐛 Troubleshooting

### Common Issues

#### 1. Module Not Found Error
```
ModuleNotFoundError: No module named 'intelliguard_agents'
```
**Solution**: Set PYTHONPATH before running:
```powershell
$env:PYTHONPATH = "."
python -m intelliguard_agents.portal
```

#### 2. ADO Authentication Failed
```
401 Unauthorized
```
**Solution**: Verify your PAT token has `Code (Read)` permissions and hasn't expired.

#### 3. AI Analysis Not Working
```
AI analysis skipped: Azure OpenAI not configured
```
**Solution**: Ensure all Azure OpenAI environment variables are set in `.env`.

#### 4. Port Already in Use
```
Address already in use: 8080
```
**Solution**: Kill existing process or use a different port:
```powershell
Get-Process -Name python | Stop-Process -Force
```

---

## 📁 Project Structure

See [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md) for detailed file structure and explanations.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for solution architecture details.

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests
5. Submit a pull request

---

## 📄 License

This project is proprietary software for internal use.

---

## 📞 Support

For issues or questions:
- Create an issue in the repository
- Contact the DevSecOps team

---

**Built with ❤️ using Microsoft Agent Framework and Azure DevOps**
