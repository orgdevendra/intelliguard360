# 🏗️ IntelliGuard 360 - Solution Architecture

> **Technical Architecture Document for the AI-Powered DevSecOps Platform**

---

## 📋 Document Information

| Property | Value |
|----------|-------|
| **Version** | 1.0 |
| **Last Updated** | March 2026 |
| **Status** | Production Ready |

---

## 1. Executive Summary

IntelliGuard 360 is a multi-agent AI-powered security scanning platform that integrates with Azure DevOps to provide automated code security analysis, vulnerability detection, and intelligent remediation recommendations.

### Key Capabilities
- Real-time security scanning of Azure DevOps repositories
- AI-powered analysis using Microsoft Agent Framework (MAF) with GPT-4.1
- OWASP Top 10 and CVE vulnerability detection
- Multi-language support (Python, JavaScript/TypeScript)
- Compliance checking (SOC2, HIPAA, PCI-DSS, GDPR)

---

## 2. High-Level Architecture

```
┌────────────────────────────────────────────────────────────────────────────────┐
│                              PRESENTATION LAYER                                 │
├────────────────────────────────────────────────────────────────────────────────┤
│                                                                                │
│  ┌─────────────────────────────────────────────────────────────────────────┐  │
│  │                     Developer Portal (Web UI)                            │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌──────────────┐   │  │
│  │  │ Repository  │  │   Scan      │  │  Findings   │  │ AI Analysis  │   │  │
│  │  │   Input     │  │  Progress   │  │   Table     │  │   Panel      │   │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘  └──────────────┘   │  │
│  └─────────────────────────────────────────────────────────────────────────┘  │
│                                      │                                         │
│                                      ▼                                         │
├────────────────────────────────────────────────────────────────────────────────┤
│                                API LAYER                                        │
├────────────────────────────────────────────────────────────────────────────────┤
│                                                                                │
│  ┌─────────────────────────────────────────────────────────────────────────┐  │
│  │                    FastAPI Application (Port 8080)                       │  │
│  │                                                                          │  │
│  │   /api/health     /api/scan     /api/scan/{id}     /api/repos           │  │
│  │      GET            POST            GET               GET                │  │
│  │                                                                          │  │
│  └─────────────────────────────────────────────────────────────────────────┘  │
│                                      │                                         │
│                                      ▼                                         │
├────────────────────────────────────────────────────────────────────────────────┤
│                              SERVICE LAYER                                      │
├────────────────────────────────────────────────────────────────────────────────┤
│                                                                                │
│  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────────────┐    │
│  │  Code Scanner    │  │  ADO Service     │  │  AI Analysis Service     │    │
│  │  Service         │  │                  │  │  (MAF + GPT-4.1)         │    │
│  │                  │  │                  │  │                          │    │
│  │ • SAST Scanning  │  │ • File Fetching  │  │ • Risk Assessment        │    │
│  │ • Secret Detect  │  │ • Branch Mgmt    │  │ • Recommendations        │    │
│  │ • IaC Security   │  │ • REST API       │  │ • Attack Vectors         │    │
│  │ • Compliance     │  │ • Auth (PAT)     │  │ • Code Fixes             │    │
│  └──────────────────┘  └──────────────────┘  └──────────────────────────┘    │
│                                      │                                         │
│                                      ▼                                         │
├────────────────────────────────────────────────────────────────────────────────┤
│                           INTEGRATION LAYER                                     │
├────────────────────────────────────────────────────────────────────────────────┤
│                                                                                │
│  ┌──────────────────────────────┐    ┌──────────────────────────────────┐    │
│  │      Azure DevOps            │    │       Azure OpenAI               │    │
│  │                              │    │                                  │    │
│  │  • REST API v7.0             │    │  • GPT-4.1 Deployment           │    │
│  │  • Git Repository API        │    │  • Chat Completions API         │    │
│  │  • Items/Files Endpoint      │    │  • Microsoft Agent Framework    │    │
│  │  • PAT Authentication        │    │  • API Key Authentication       │    │
│  └──────────────────────────────┘    └──────────────────────────────────┘    │
│                                                                                │
└────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Component Architecture

### 3.1 Portal Component (portal.py)

The main entry point providing both the web UI and REST API.

```
┌─────────────────────────────────────────────────────────────┐
│                    Portal Component                          │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌─────────────────┐    ┌─────────────────────────────┐   │
│  │   Static HTML   │    │     REST API Endpoints      │   │
│  │   (Embedded)    │    │                             │   │
│  │                 │    │  POST /api/scan             │   │
│  │  • Bootstrap 5  │    │  GET  /api/scan/{id}        │   │
│  │  • JavaScript   │    │  GET  /api/health           │   │
│  │  • CSS Styling  │    │  GET  /api/repos            │   │
│  └─────────────────┘    └─────────────────────────────┘   │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │              AI Analysis Function                    │   │
│  │                                                      │   │
│  │  • Creates AzureOpenAIChatClient                    │   │
│  │  • Constructs detailed prompt with findings         │   │
│  │  • Streams response via MAF agent.run()             │   │
│  │  • Parses JSON recommendations                      │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

### 3.2 Code Scanner Component (code_scanner.py)

Multi-tool security scanning engine.

```
┌─────────────────────────────────────────────────────────────┐
│                 Code Scanner Component                       │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │              Scan Orchestration                      │   │
│  │                                                      │   │
│  │  scan_code() ──┬──▶ _run_sast_scan()               │   │
│  │                ├──▶ _run_secrets_scan()             │   │
│  │                ├──▶ _run_iac_scan()                 │   │
│  │                └──▶ _run_dependency_scan()          │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │           Pattern-Based Scanners                     │   │
│  │                                                      │   │
│  │  Python:       _pattern_scan_python()               │   │
│  │  JavaScript:   _pattern_scan_javascript()           │   │
│  │  Terraform:    _pattern_scan_terraform()            │   │
│  │  Secrets:      _pattern_scan_secrets()              │   │
│  │  Generic:      _pattern_scan_generic()              │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │           External Tool Integration                  │   │
│  │                                                      │   │
│  │  • Bandit (Python SAST)                             │   │
│  │  • Semgrep (Multi-language SAST)                    │   │
│  │  • detect-secrets (Secret Detection)                │   │
│  │  • Checkov (IaC Security)                           │   │
│  │  • Safety/pip-audit (Dependency Scanning)           │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

### 3.3 Azure DevOps Service (ado_service.py)

Integration layer for Azure DevOps REST API.

```
┌─────────────────────────────────────────────────────────────┐
│                Azure DevOps Service                          │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │                 ADOConfig                            │   │
│  │                                                      │   │
│  │  • organization: str                                │   │
│  │  • project: str                                     │   │
│  │  • pat_token: str                                   │   │
│  │  • repository: str (optional)                       │   │
│  │  • branch: str (default: "main")                    │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │                ADOService                            │   │
│  │                                                      │   │
│  │  • get_repositories() → List[dict]                  │   │
│  │  • get_branches(repo) → List[dict]                  │   │
│  │  • get_items(repo, path, branch) → List[dict]       │   │
│  │  • get_item_content(repo, path, branch) → str       │   │
│  │  • fetch_all_files(repo, branch) → Dict[str, str]   │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │             URL Parser Utility                       │   │
│  │                                                      │   │
│  │  parse_ado_url(url) → ADOConfig                     │   │
│  │  create_ado_service_from_url(url, pat) → ADOService │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

---

## 4. Data Flow Architecture

### 4.1 Scan Request Flow

```
┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
│  User    │    │  Portal  │    │   ADO    │    │ Scanner  │    │   AI     │
│ Browser  │    │  FastAPI │    │ Service  │    │ Service  │    │ Service  │
└────┬─────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘
     │               │               │               │               │
     │ POST /api/scan│               │               │               │
     │──────────────▶│               │               │               │
     │               │               │               │               │
     │               │ fetch_all_files()             │               │
     │               │──────────────▶│               │               │
     │               │               │               │               │
     │               │   ADO REST API (GET items)    │               │
     │               │               │───────────────│               │
     │               │               │               │               │
     │               │  Dict[path, content]          │               │
     │               │◀──────────────│               │               │
     │               │               │               │               │
     │               │         scan_code(files)      │               │
     │               │──────────────────────────────▶│               │
     │               │               │               │               │
     │               │               │  Pattern Matching & Analysis  │
     │               │               │               │───────────────│
     │               │               │               │               │
     │               │    List[Finding], ScanResult  │               │
     │               │◀──────────────────────────────│               │
     │               │               │               │               │
     │               │              run_ai_analysis(findings)        │
     │               │──────────────────────────────────────────────▶│
     │               │               │               │               │
     │               │               │               │   GPT-4.1     │
     │               │               │               │   via MAF     │
     │               │               │               │───────────────│
     │               │               │               │               │
     │               │           AI Recommendations  │               │
     │               │◀──────────────────────────────────────────────│
     │               │               │               │               │
     │ JSON Response │               │               │               │
     │◀──────────────│               │               │               │
     │               │               │               │               │
```

### 4.2 AI Analysis Data Flow

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        AI Analysis Pipeline                              │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│   INPUT                     PROCESSING                      OUTPUT      │
│                                                                         │
│  ┌─────────────┐      ┌─────────────────────┐      ┌─────────────────┐ │
│  │  Findings   │      │  Prompt Construction │      │ Risk Assessment │ │
│  │  - severity │ ───▶ │  - Severity counts   │ ───▶ │ Critical Issues │ │
│  │  - file     │      │  - Code snippets     │      │ Priority Actions│ │
│  │  - line     │      │  - CWE references    │      │ Recommendations │ │
│  │  - message  │      │  - Fix suggestions   │      │ Best Practices  │ │
│  │  - snippet  │      └─────────────────────┘      └─────────────────┘ │
│  └─────────────┘               │                                        │
│                                ▼                                        │
│                    ┌─────────────────────┐                             │
│                    │  MAF Agent Execution │                             │
│                    │                      │                             │
│                    │  AzureOpenAIChatClient                            │
│                    │  └── as_agent()                                   │
│                    │      └── run(prompt, stream=True)                 │
│                    │          └── async for chunk in stream            │
│                    └─────────────────────┘                             │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Observability Architecture

### 5.1 OpenTelemetry Tracing

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     Observability Architecture                           │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  ┌────────────────────┐    ┌────────────────────┐    ┌───────────────┐ │
│  │   Portal App       │    │   OTLP Collector   │    │ AI Toolkit    │ │
│  │   (port 8080)      │───▶│   (port 4317)      │───▶│ Trace Viewer  │ │
│  │                    │    │                    │    │               │ │
│  │ • LLM Calls        │    │ • gRPC Protocol    │    │ • VS Code UI  │ │
│  │ • Tool Executions  │    │ • Trace Batching   │    │ • Timeline    │ │
│  │ • API Requests     │    │ • Export to OTLP   │    │ • Span Detail │ │
│  └────────────────────┘    └────────────────────┘    └───────────────┘ │
│                                                                         │
│  ┌────────────────────┐    ┌────────────────────────────────────────┐  │
│  │   DevUI Server     │    │              Trace Data                │  │
│  │   (port 8088)      │    │                                        │  │
│  │                    │    │ • Span: LLM call to GPT-4.1            │  │
│  │ • Agent Inspector  │    │ • Span: Tool execution                 │  │
│  │ • Interactive Test │    │ • Attributes: prompts, tokens, latency │  │
│  │ • Trace Viewer     │    │ • Context: scan_id, repo_url           │  │
│  └────────────────────┘    └────────────────────────────────────────┘  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### 5.2 Tracing Setup Flow

```
┌──────────────────────────────────────────────────────────────────────────┐
│                         Tracing Initialization                            │
├──────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  1. VS Code: Open AI Toolkit Trace Viewer                                │
│     └──▶ Starts OTLP collector on localhost:4317                         │
│                                                                          │
│  2. Portal Startup                                                       │
│     └──▶ configure_otel_providers(                                       │
│             vs_code_extension_port=4317,                                 │
│             enable_sensitive_data=True                                   │
│         )                                                                │
│                                                                          │
│  3. AI Analysis Call                                                     │
│     └──▶ MAF automatically creates spans:                                │
│           • chat_completion (LLM call)                                   │
│           • agent_run (agent execution)                                  │
│           • tool_call (if tools used)                                    │
│                                                                          │
│  4. Traces appear in AI Toolkit Trace Viewer                             │
│     └──▶ View prompts, responses, timing, tokens                         │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## 6. Security Architecture

### 6.1 Authentication & Authorization

```
┌─────────────────────────────────────────────────────────────────────────┐
│                      Security Architecture                               │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                    Credential Management                         │   │
│  │                                                                  │   │
│  │   .env File (Local Development)                                 │   │
│  │   ├── ADO_PAT_TOKEN          → Azure DevOps authentication     │   │
│  │   ├── AZURE_API_KEY          → Azure OpenAI authentication     │   │
│  │   └── AZURE_OPENAI_ENDPOINT  → Service endpoint                │   │
│  │                                                                  │   │
│  │   Production Recommendations:                                   │   │
│  │   ├── Azure Key Vault        → Secure secret storage           │   │
│  │   ├── Managed Identity       → Azure service authentication    │   │
│  │   └── Environment Variables  → Runtime configuration           │   │
│  └─────────────────────────────────────────────────────────────────┘   │
│                                                                         │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                    API Security                                  │   │
│  │                                                                  │   │
│  │   • CORS: Configured for local development                      │   │
│  │   • Input Validation: Pydantic models                          │   │
│  │   • Error Handling: Structured JSON responses                  │   │
│  │   • Logging: Detailed audit trail                              │   │
│  └─────────────────────────────────────────────────────────────────┘   │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### 6.2 Vulnerability Detection Coverage

```
┌─────────────────────────────────────────────────────────────────────────┐
│                   OWASP Top 10 2021 Coverage                            │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│   A01:2021 – Broken Access Control        ✅ eval/exec detection       │
│   A02:2021 – Cryptographic Failures       ✅ Weak hash/encryption      │
│   A03:2021 – Injection                    ✅ SQL/Command injection     │
│   A04:2021 – Insecure Design              ✅ Unsafe deserialization    │
│   A05:2021 – Security Misconfiguration    ✅ DEBUG mode, SSL bypass    │
│   A06:2021 – Vulnerable Components        ✅ Dependency scanning       │
│   A07:2021 – Auth Failures                ✅ Hardcoded credentials     │
│   A08:2021 – Software Integrity           ✅ Assert validation         │
│   A09:2021 – Logging Failures             ✅ Silent exception catch    │
│   A10:2021 – SSRF                         ✅ Dynamic URL construction  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 6. Deployment Architecture

### 6.1 Local Development

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    Local Development Setup                               │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│   Developer Machine                                                     │
│   ┌─────────────────────────────────────────────────────────────────┐  │
│   │                                                                  │  │
│   │   ┌─────────────────┐    ┌─────────────────┐                   │  │
│   │   │  Python venv    │    │   VS Code       │                   │  │
│   │   │  (.venv)        │    │   + Extensions  │                   │  │
│   │   └────────┬────────┘    └─────────────────┘                   │  │
│   │            │                                                    │  │
│   │   ┌────────▼────────┐                                          │  │
│   │   │ Portal Server   │                                          │  │
│   │   │ localhost:8080  │                                          │  │
│   │   └────────┬────────┘                                          │  │
│   │            │                                                    │  │
│   └────────────┼────────────────────────────────────────────────────┘  │
│                │                                                        │
│                ▼                                                        │
│   ┌─────────────────────────────────────────────────────────────────┐  │
│   │              External Services (Cloud)                          │  │
│   │                                                                  │  │
│   │   Azure DevOps ◀────────────────▶ Azure OpenAI                 │  │
│   │   (REST API)                       (GPT-4.1)                   │  │
│   └─────────────────────────────────────────────────────────────────┘  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### 6.2 Production Deployment (Recommended)

```
┌─────────────────────────────────────────────────────────────────────────┐
│                   Production Architecture (Azure)                        │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│   ┌─────────────────────────────────────────────────────────────────┐  │
│   │                    Azure Container Apps                          │  │
│   │                                                                  │  │
│   │   ┌─────────────────┐    ┌─────────────────┐                   │  │
│   │   │ Portal Container│    │ Auto Scaling    │                   │  │
│   │   │ (FastAPI)       │◀──▶│ 1-10 replicas   │                   │  │
│   │   └────────┬────────┘    └─────────────────┘                   │  │
│   │            │                                                    │  │
│   └────────────┼────────────────────────────────────────────────────┘  │
│                │                                                        │
│   ┌────────────┼────────────────────────────────────────────────────┐  │
│   │            ▼                                                     │  │
│   │   ┌─────────────────┐    ┌─────────────────┐                   │  │
│   │   │ Azure Key Vault │    │ Azure Monitor   │                   │  │
│   │   │ (Secrets)       │    │ (Logging)       │                   │  │
│   │   └─────────────────┘    └─────────────────┘                   │  │
│   │                                                                  │  │
│   │   ┌─────────────────┐    ┌─────────────────┐                   │  │
│   │   │ Azure DevOps    │    │ Azure OpenAI    │                   │  │
│   │   │ (Source)        │    │ (AI Analysis)   │                   │  │
│   │   └─────────────────┘    └─────────────────┘                   │  │
│   │                                                                  │  │
│   └─────────────────────────────────────────────────────────────────┘  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 7. Technology Stack

| Layer | Technology | Purpose |
|-------|------------|---------|
| **Frontend** | HTML5, Bootstrap 5, JavaScript | Web UI |
| **Backend** | Python 3.10+, FastAPI, Uvicorn | REST API Server |
| **AI Framework** | Microsoft Agent Framework (MAF) | AI Agent orchestration |
| **AI Model** | Azure OpenAI GPT-4.1 | Intelligent analysis |
| **Source Control** | Azure DevOps REST API v7.0 | Repository integration |
| **Security Scanning** | Pattern matching, Regex | Vulnerability detection |
| **Package Management** | pip, requirements.txt | Dependency management |

---

## 8. Performance Considerations

| Aspect | Implementation |
|--------|----------------|
| **File Fetching** | Async HTTP calls with connection pooling |
| **Scanning** | Parallel pattern matching across file types |
| **AI Analysis** | Streaming response via MAF for responsiveness |
| **Caching** | In-memory scan result caching |
| **Rate Limiting** | Configurable for ADO API calls |

---

## 9. Future Enhancements

1. **Pipeline Integration** - Embed in Azure DevOps CI/CD pipelines
2. **PR Comments** - Auto-post findings as PR review comments
3. **Historical Tracking** - Trend analysis of security posture
4. **Custom Rules** - User-defined scanning patterns
5. **Multi-Repo Dashboard** - Organization-wide security overview

---

**Document maintained by the DevSecOps Team**
