# 📂 IntelliGuard 360 - Implementation Guide

> **Complete file structure, component explanations, and workflow documentation**

---

## 📋 Document Information

| Property | Value |
|----------|-------|
| **Version** | 1.0 |
| **Last Updated** | March 2026 |

---

## 1. Project File Structure

```
multi_agen_security_guardrail_ado/
│
├── 📄 README.md                    # Main documentation and quick start guide
├── 📄 requirements.txt             # Python dependencies
├── 📄 .env                         # Environment variables (credentials)
├── 📄 .env.example                 # Template for environment variables
├── 📄 .gitignore                   # Git ignore patterns
│
├── 📁 intelliguard_agents/         # ⭐ CORE APPLICATION CODE
│   ├── 📄 __init__.py              # Package initializer
│   ├── 📄 portal.py                # ⭐ Main entry point - Web UI + REST API
│   ├── 📄 orchestrator.py          # Alternative orchestrator (CLI mode)
│   ├── 📄 models.py                # Pydantic data models
│   ├── 📄 workflow_engine.py       # Workflow orchestration logic
│   ├── 📄 enhanced_workflow.py     # Enhanced workflow with AI agents
│   ├── 📄 maf_workflow.py          # Microsoft Agent Framework workflow
│   ├── 📄 agent_inspector_entry.py # MAF Agent Inspector integration
│   │
│   └── 📁 services/                # ⭐ CORE SERVICES
│       ├── 📄 __init__.py          # Services package init
│       ├── 📄 ado_service.py       # ⭐ Azure DevOps REST API integration
│       └── 📄 code_scanner.py      # ⭐ Security scanning engine
│
├── 📁 devui/                       # ⭐ DEVELOPER UI & DEBUGGING
│   ├── 📄 __init__.py              # DevUI package init
│   ├── 📄 server.py                # ⭐ DevUI server - Agent Inspector
│   ├── 📄 agent_entry.py           # ⭐ MAF agent with tools for testing
│   └── 📄 README.md                # DevUI documentation
│
├── 📁 config/                      # Configuration management
│   ├── 📄 __init__.py              # Config package init
│   └── 📄 settings.py              # Application settings
│
├── 📁 services/                    # Supporting services
│   ├── 📄 __init__.py              # Package init
│   └── 📄 prompt_registry.py       # Prompt templates registry
│
├── 📁 tools/                       # Tool integrations
│   ├── 📄 __init__.py              # Package init
│   └── 📄 tool_facade.py           # Tool abstraction layer
│
├── 📁 prompts/                     # AI prompt templates
│   ├── 📄 scan_prompt.md           # Security scan prompt
│   ├── 📄 optimization_prompt.md   # Code optimization prompt
│   ├── 📄 test_prompt.md           # Test generation prompt
│   ├── 📄 scorer_prompt.md         # Risk scoring prompt
│   └── 📄 approval_prompt.md       # Approval workflow prompt
│
├── 📁 docs/                        # Documentation
│   ├── 📄 ARCHITECTURE.md          # Solution architecture
│   ├── 📄 IMPLEMENTATION.md        # This file
│   ├── 📄 FUTURE_ENHANCEMENTS.md   # ⭐ Enhancement roadmap & agent skills
│   └── 📄 setup-guide.md           # Setup instructions
│
├── 📁 pipelines/                   # CI/CD templates
│   └── 📄 template.yml             # Azure DevOps pipeline template
│
├── 📁 .vscode/                     # VS Code configuration
│   └── (launch.json, tasks.json)   # Debug and task configurations
│
└── 📁 .venv/                       # Python virtual environment (generated)
```

---

## 2. Core File Explanations

### 2.1 Main Application Files

| File | Purpose | AI Usage |
|------|---------|----------|
| `intelliguard_agents/portal.py` | **Main entry point** - FastAPI server with embedded HTML UI, REST API endpoints, and AI analysis integration | ✅ Uses MAF `AzureOpenAIChatClient` for GPT-4.1 analysis |
| `intelliguard_agents/orchestrator.py` | Alternative CLI-based orchestrator for pipeline integration | ❌ No AI |
| `intelliguard_agents/models.py` | Pydantic data models for request/response validation | ❌ No AI |
| `intelliguard_agents/workflow_engine.py` | Workflow orchestration for multi-step scan processes | ❌ No AI |
| `intelliguard_agents/enhanced_workflow.py` | Enhanced workflow with additional scan stages | ❌ No AI |
| `intelliguard_agents/maf_workflow.py` | Microsoft Agent Framework multi-agent workflow | ✅ MAF workflow |
| `intelliguard_agents/agent_inspector_entry.py` | Entry point for MAF Agent Inspector DevUI | ✅ MAF DevUI |

### 2.2 Service Files

| File | Purpose | AI Usage |
|------|---------|----------|
| `intelliguard_agents/services/ado_service.py` | **Azure DevOps integration** - REST API client for fetching repository files, branches, and content | ❌ No AI |
| `intelliguard_agents/services/code_scanner.py` | **Security scanning engine** - Pattern-based SAST, secrets detection, IaC security, and compliance checking | ❌ No AI |

### 2.3 Configuration Files

| File | Purpose |
|------|---------|
| `.env` | Environment variables (ADO credentials, Azure OpenAI config) |
| `.env.example` | Template showing required environment variables |
| `requirements.txt` | Python package dependencies |
| `config/settings.py` | Application configuration management |

### 2.4 Documentation Files

| File | Purpose |
|------|---------|
| `README.md` | Main documentation, quick start, and usage guide |
| `docs/ARCHITECTURE.md` | Solution architecture with diagrams |
| `docs/IMPLEMENTATION.md` | This file - file structure and workflow |
| `docs/setup-guide.md` | Detailed setup instructions |

---

## 3. Detailed Component Explanations

### 3.1 Portal (portal.py) - 1800+ lines

The main application file containing:

```python
# Key Components:

0. OpenTelemetry Tracing Setup (Lines 24-45)
   └── Configures trace export to AI Toolkit Agent Inspector
       ├── Uses agent_framework.observability.configure_otel_providers()
       ├── Sends traces to localhost:4317 (gRPC)
       ├── Enables capture of prompts/completions
       └── Integrates with VS Code AI Toolkit Trace Viewer

1. AI Analysis Function (Lines 60-290)
   └── run_ai_analysis()
       ├── Creates AzureOpenAIChatClient with MAF
       ├── Separates critical/high vs medium/low findings
       ├── Constructs detailed prompt with:
       │   ├── Severity breakdown
       │   ├── Code snippets
       │   ├── CWE references
       │   └── Fix suggestions
       ├── Streams response via agent.run(prompt, stream=True)
       └── Parses JSON recommendations

2. Pydantic Models (Lines 290-350)
   ├── ScanRequest      # Scan input validation
   ├── PipelineScanRequest
   └── ScanResponse     # Scan result structure

3. HTML Template (Lines 350-1000)
   └── get_html_template()
       ├── Bootstrap 5 dark theme UI
       ├── Tab-based results view
       ├── Real-time scan progress
       └── JavaScript API client

4. FastAPI Application (Lines 1000-1700)
   ├── GET  /                    # Serve HTML UI
   ├── GET  /api/health          # Health check
   ├── POST /api/scan            # Start security scan
   ├── GET  /api/scan/{scan_id}  # Get scan results
   └── GET  /api/repos           # List repositories
```

### 3.2 DevUI Server (devui/server.py)

Agent Inspector integration for debugging and monitoring:

```python
# Key Components:

1. DevUI Server
   └── Serves Agent Inspector on port 8088
       ├── Native MAF DevUI mode (if available)
       └── Fallback REST API mode (for testing)

2. Features:
   ├── Interactive agent testing
   ├── Trace visualization
   ├── LLM call inspection
   └── Tool execution monitoring
```

### 3.3 DevUI Agent Entry (devui/agent_entry.py)

MAF agent for testing in Agent Inspector:

```python
# Key Components:

1. Agent Tools:
   ├── scan_repository()   # Full ADO repository scan
   ├── analyze_code()      # Code snippet analysis
   └── get_agent_status()  # Agent health check

2. Agent Configuration:
   ├── Uses AzureOpenAIChatClient
   ├── Configured with GPT-4.1
   └── Exports to AI Toolkit tracing
```

### 3.4 Code Scanner (code_scanner.py) - 870+ lines

Multi-tool security scanning engine:

```python
# Key Components:

1. Data Classes
   ├── Finding      # Individual security finding
   └── ScanResult   # Complete scan results with summary

2. CodeScanner Class
   ├── __init__()                    # Detect available external tools
   ├── scan_code()                   # Main orchestration
   │   ├── _run_sast_scan()          # Static analysis
   │   ├── _run_secrets_scan()       # Credential detection
   │   ├── _run_iac_scan()           # Infrastructure security
   │   └── _run_dependency_scan()    # CVE checking
   │
   ├── Pattern Scanners:
   │   ├── _pattern_scan_python()     # Python OWASP patterns
   │   ├── _pattern_scan_javascript() # JS/TS security patterns
   │   ├── _pattern_scan_secrets()    # API keys, tokens
   │   ├── _pattern_scan_terraform()  # Terraform misconfigs
   │   └── _pattern_scan_generic()    # Language-agnostic
   │
   └── External Tool Integrations:
       ├── _run_bandit()       # Python SAST
       ├── _run_semgrep()      # Multi-language SAST
       ├── _run_detect_secrets()
       ├── _run_checkov()      # IaC security
       └── _run_safety()       # Dependency vulnerabilities

3. ComplianceChecker Class
   └── check_compliance()
       ├── SOC2 checks
       ├── HIPAA checks
       ├── PCI-DSS checks
       └── GDPR checks
```

### 3.3 ADO Service (ado_service.py) - 300+ lines

Azure DevOps REST API integration:

```python
# Key Components:

1. ADOConfig (dataclass)
   ├── organization: str
   ├── project: str
   ├── pat_token: str
   ├── repository: str (optional)
   └── branch: str (default: "main")

2. ADOService Class
   ├── __init__(config: ADOConfig)
   ├── _api_call()              # Base REST API caller
   ├── get_repositories()       # List all repos
   ├── get_branches()           # List branches
   ├── get_items()              # List files/folders
   ├── get_item_content()       # Get file content
   └── fetch_all_files()        # Recursively fetch all files

3. Utility Functions
   ├── parse_ado_url()              # Parse ADO URL to config
   └── create_ado_service_from_url() # Factory function
```

---

## 4. Workflow Documentation

### 4.1 Main Scan Workflow

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        SCAN WORKFLOW                                     │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  STEP 1: USER INPUT                                                     │
│  ─────────────────────                                                  │
│  User enters ADO repository URL in web portal                           │
│  Example: https://dev.azure.com/Org/Project/_git/repo                   │
│                                                                         │
│                              ▼                                          │
│                                                                         │
│  STEP 2: URL PARSING                                                    │
│  ─────────────────────                                                  │
│  parse_ado_url() extracts:                                              │
│  ├── Organization: "Org"                                                │
│  ├── Project: "Project"                                                 │
│  └── Repository: "repo"                                                 │
│                                                                         │
│                              ▼                                          │
│                                                                         │
│  STEP 3: FILE FETCHING                                                  │
│  ─────────────────────                                                  │
│  ADOService.fetch_all_files():                                          │
│  ├── GET /items?recursionLevel=Full                                     │
│  ├── For each file: GET /items?path={path}                              │
│  └── Returns: Dict[path, content]                                       │
│                                                                         │
│                              ▼                                          │
│                                                                         │
│  STEP 4: SECURITY SCANNING                                              │
│  ─────────────────────                                                  │
│  CodeScanner.scan_code(files):                                          │
│  ├── SAST Scan (Python, JavaScript patterns)                            │
│  ├── Secrets Scan (API keys, passwords)                                 │
│  ├── IaC Scan (Terraform, ARM/Bicep)                                    │
│  └── Returns: ScanResult with List[Finding]                             │
│                                                                         │
│                              ▼                                          │
│                                                                         │
│  STEP 5: COMPLIANCE CHECK                                               │
│  ─────────────────────                                                  │
│  ComplianceChecker.check_compliance(files, findings):                   │
│  ├── SOC2 policy checks                                                 │
│  ├── HIPAA data protection                                              │
│  ├── PCI-DSS security controls                                          │
│  └── Returns: compliance score and violations                           │
│                                                                         │
│                              ▼                                          │
│                                                                         │
│  STEP 6: AI ANALYSIS (GPT-4.1)                                          │
│  ─────────────────────                                                  │
│  run_ai_analysis(files, findings, compliance):                          │
│  ├── Construct prompt with findings + code snippets                     │
│  ├── Call GPT via MAF: agent.run(prompt, stream=True)                   │
│  ├── Parse JSON response                                                │
│  └── Returns: risk assessment, recommendations, fixes                   │
│                                                                         │
│                              ▼                                          │
│                                                                         │
│  STEP 7: RESPONSE                                                       │
│  ─────────────────────                                                  │
│  Return JSON to UI:                                                     │
│  {                                                                      │
│    "scan_id": "scan_20260326_143022",                                  │
│    "findings": [...],                                                   │
│    "compliance": {...},                                                 │
│    "ai_analysis": {...}                                                 │
│  }                                                                      │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### 4.2 AI Analysis Workflow

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     AI ANALYSIS WORKFLOW                                 │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  INPUT: Security findings from scanner                                  │
│                                                                         │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │  1. FINDING CATEGORIZATION                                       │   │
│  │                                                                  │   │
│  │  critical_high_findings = []                                    │   │
│  │  medium_low_findings = []                                       │   │
│  │                                                                  │   │
│  │  For each finding:                                              │   │
│  │    Extract: severity, file, line, message, code_snippet, CWE    │   │
│  │    Categorize by severity                                       │   │
│  └─────────────────────────────────────────────────────────────────┘   │
│                              ▼                                          │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │  2. PROMPT CONSTRUCTION                                          │   │
│  │                                                                  │   │
│  │  Build structured prompt:                                       │   │
│  │  ├── Repository name and stats                                  │   │
│  │  ├── Severity breakdown table                                   │   │
│  │  ├── Detailed critical/high findings with code                  │   │
│  │  ├── Compliance status                                          │   │
│  │  └── Instructions for specific recommendations                  │   │
│  └─────────────────────────────────────────────────────────────────┘   │
│                              ▼                                          │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │  3. MAF AGENT EXECUTION                                          │   │
│  │                                                                  │   │
│  │  client = AzureOpenAIChatClient(                                │   │
│  │      endpoint=AZURE_OPENAI_ENDPOINT,                            │   │
│  │      deployment_name="gpt-4.1",                                 │   │
│  │      api_key=AZURE_API_KEY,                                     │   │
│  │  )                                                              │   │
│  │                                                                  │   │
│  │  async with client.as_agent(                                    │   │
│  │      name="SecurityAnalyst",                                    │   │
│  │      instructions="Respond only with valid JSON."               │   │
│  │  ) as agent:                                                    │   │
│  │      stream = agent.run(prompt, stream=True)                    │   │
│  │      async for chunk in stream:                                 │   │
│  │          response_text += chunk.text                            │   │
│  │      await stream.get_final_response()                          │   │
│  └─────────────────────────────────────────────────────────────────┘   │
│                              ▼                                          │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │  4. RESPONSE PARSING                                             │   │
│  │                                                                  │   │
│  │  Parse JSON response:                                           │   │
│  │  {                                                              │   │
│  │    "risk_assessment": "...",                                    │   │
│  │    "critical_issues": [                                         │   │
│  │      {                                                          │   │
│  │        "file": "/path/to/file.py",                             │   │
│  │        "line": 42,                                              │   │
│  │        "severity": "CRITICAL",                                  │   │
│  │        "issue": "SQL Injection via f-string",                   │   │
│  │        "attack_vector": "Attacker can inject...",               │   │
│  │        "fix": "Use parameterized queries..."                    │   │
│  │      }                                                          │   │
│  │    ],                                                           │   │
│  │    "priority_actions": [...],                                   │   │
│  │    "best_practices": [...]                                      │   │
│  │  }                                                              │   │
│  └─────────────────────────────────────────────────────────────────┘   │
│                                                                         │
│  OUTPUT: Structured recommendations with file-specific fixes            │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 5. AI/Agent Usage Summary

### 5.1 Where AI is Used

| Component | AI Technology | Purpose |
|-----------|---------------|---------|
| `portal.py` → `run_ai_analysis()` | MAF + GPT-4.1 | Generate intelligent security recommendations |
| `maf_workflow.py` | MAF Workflow | Multi-agent orchestration (experimental) |
| `agent_inspector_entry.py` | MAF DevUI | Debug/inspect agent execution |

### 5.2 AI Agent Configuration

```python
# Microsoft Agent Framework Configuration
from agent_framework.azure import AzureOpenAIChatClient

client = AzureOpenAIChatClient(
    endpoint="https://<resource>.openai.azure.com",
    deployment_name="gpt-4.1",
    api_key="<your-api-key>",
)

# Create agent with context
async with client.as_agent(
    name="SecurityAnalyst",
    instructions="You are a security analyst...",
) as agent:
    # Stream response
    stream = agent.run(prompt, stream=True)
    async for chunk in stream:
        print(chunk.text, end="")
    await stream.get_final_response()
```

---

## 6. Files Safe to Remove

The following files are **NOT used** by the current implementation and can be safely removed:

| File/Folder | Reason |
|-------------|--------|
| `Idea Implementaion.pptx` | Planning document, not code |
| `IDEATION_PLAN.md` | Planning document |
| `IDEATION_SNIPPETS_FOR_PPT.md` | Planning document |
| `IMPLEMENTATION_SUMMARY.md` | Superseded by this document |
| `INDEX.md` | Old index file |
| `QUICKSTART.md` | Merged into README.md |
| `SETUP_COMPLETE.md` | Setup confirmation (one-time use) |
| `MicrosoftTeams-image.png` | Image file not used |
| `NR - NLP query system.pdf` | Unrelated PDF |
| `ui/` folder | Empty/unused (UI is embedded in portal.py) |
| `observability/` folder | Empty/unused |
| `run_devui.py` | Superseded by portal.py |
| `run_server.py` | Superseded by portal.py |
| `run_services.py` | Superseded by portal.py |
| `test_ado_connection.py` | One-time test script |
| `setup.sh` | Linux setup script (if Windows only) |
| `services/prompt_registry.py` | Legacy, prompts in `prompts/` folder |

### Cleanup Command

```powershell
# Files to remove (run from project root)
Remove-Item "Idea Implementaion.pptx" -Force
Remove-Item "IDEATION_PLAN.md" -Force
Remove-Item "IDEATION_SNIPPETS_FOR_PPT.md" -Force
Remove-Item "IMPLEMENTATION_SUMMARY.md" -Force
Remove-Item "INDEX.md" -Force
Remove-Item "QUICKSTART.md" -Force
Remove-Item "SETUP_COMPLETE.md" -Force
Remove-Item "MicrosoftTeams-image.png" -Force
Remove-Item "NR - NLP query system.pdf" -Force
Remove-Item "run_devui.py" -Force
Remove-Item "run_server.py" -Force
Remove-Item "run_services.py" -Force
Remove-Item "test_ado_connection.py" -Force
Remove-Item "setup.sh" -Force
Remove-Item "ui" -Recurse -Force
Remove-Item "observability" -Recurse -Force
```

---

## 7. Dependencies

### Required Packages (requirements.txt)

```
# Core Framework
fastapi>=0.100.0
uvicorn>=0.22.0
pydantic>=2.0.0

# Azure Integration
aiohttp>=3.8.0
python-dotenv>=1.0.0

# Microsoft Agent Framework
agent-framework-azure-ai==1.0.0rc3
agent-framework-core==1.0.0rc3

# Optional: External Scanning Tools
# bandit (Python SAST)
# semgrep (Multi-language SAST)
# detect-secrets (Secret detection)
# checkov (IaC security)
# safety (Dependency vulnerabilities)
```

---

**Document maintained by the DevSecOps Team**
