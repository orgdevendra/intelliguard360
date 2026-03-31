# 🛠️ IntelliGuard 360 - Setup Guide

> **Step-by-step guide to get IntelliGuard 360 running**

---

## Prerequisites

| Requirement | Version | Purpose |
|-------------|---------|---------|
| Python | 3.10+ | Runtime environment |
| VS Code | Latest | IDE (recommended) |
| Azure DevOps PAT | - | Repository access |
| Azure OpenAI | - | AI analysis (optional) |

---

## Quick Setup (5 minutes)

### Step 1: Navigate to Project

```powershell
cd multi_agen_security_guardrail_ado
```

### Step 2: Create Virtual Environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Step 3: Install Dependencies

```powershell
pip install -r requirements.txt
```

### Step 4: Configure Environment

Copy `.env.example` to `.env` and update:

```env
# Required - Azure DevOps
ADO_PAT_TOKEN=your_pat_token_here
ADO_ORGANIZATION=YourOrganization
ADO_PROJECT=Your Project Name

# Optional - AI Analysis
AZURE_OPENAI_ENDPOINT=https://your-resource.openai.azure.com/openai/v1
AZURE_OPENAI_DEPLOYMENT_NAME=gpt-4.1
AZURE_API_KEY=your_api_key_here
```

### Step 5: Run the Application

```powershell
$env:PYTHONPATH = "."
python -m intelliguard_agents.portal
```

You should see:
```
✅ OpenTelemetry tracing enabled - traces will appear in Agent Inspector
INFO:     Uvicorn running on http://127.0.0.1:8080
```

### Step 6: Access the Portal

Open browser: **http://127.0.0.1:8080**

---

## 🔍 Agent Inspector & Tracing (DevUI)

IntelliGuard 360 includes OpenTelemetry tracing integration with the AI Toolkit Agent Inspector for debugging and monitoring AI/LLM calls.

### Starting DevUI for Trace Visualization

#### Step 1: Open AI Toolkit Trace Viewer (Required First!)

In VS Code, press `Ctrl+Shift+P` and run:
```
AI Toolkit: Open Trace Viewer
```
This starts the OTLP collector on port 4317.

#### Step 2: Start the DevUI Server

```powershell
cd multi_agen_security_guardrail_ado
$env:PYTHONPATH = "."
python -m devui.server --port 8088
```

#### Step 3: Restart the Portal (to connect to trace collector)

```powershell
$env:PYTHONPATH = "."
python -m intelliguard_agents.portal
```

#### Step 4: View Traces

- Click **"Agent Inspector"** link in the portal navbar
- Or open **http://127.0.0.1:8088** directly
- Traces appear after running scans with AI Analysis enabled

### What You Can See in Agent Inspector

| Feature | Description |
|---------|-------------|
| **LLM Calls** | See all GPT model invocations |
| **Prompts & Responses** | View actual prompts sent and responses received |
| **Timing** | Measure latency of AI operations |
| **Tool Calls** | Monitor agent tool executions |

---

## Azure DevOps PAT Token

### Create a PAT Token

1. Go to Azure DevOps → User Settings (top right) → Personal Access Tokens
2. Click "New Token"
3. Configure:
   - **Name**: IntelliGuard-ReadAccess
   - **Expiration**: 90 days (or as needed)
   - **Scopes**: 
     - ✅ Code → Read
     - ✅ Project and Team → Read (optional)
4. Click "Create" and **copy the token immediately**

### PAT Token Scopes Required

| Scope | Permission | Purpose |
|-------|------------|---------|
| Code | Read | Fetch repository files |
| Project | Read | List repositories (optional) |

---

## Azure OpenAI Setup (Optional)

For AI-powered recommendations, you need Azure OpenAI access.

### Option A: Use Existing Deployment

If you have an Azure OpenAI resource:

1. Get the endpoint: `https://<your-resource>.openai.azure.com`
2. Get the API key from Azure Portal → Your OpenAI Resource → Keys
3. Note your deployment name (e.g., `gpt-4.1`)

### Option B: Create New Deployment

1. Create Azure OpenAI resource in Azure Portal
2. Go to Azure AI Foundry (https://ai.azure.com)
3. Deploy a GPT model (recommended: `gpt-4.1` or `gpt-4o`)
4. Copy endpoint and key

### Configure in .env

```env
AZURE_OPENAI_ENDPOINT=https://your-resource.openai.azure.com/openai/v1
AZURE_OPENAI_DEPLOYMENT_NAME=gpt-4.1
AZURE_API_KEY=your-api-key-here
```

---

## Troubleshooting

### Module Not Found

```
ModuleNotFoundError: No module named 'intelliguard_agents'
```

**Fix**: Set PYTHONPATH before running:
```powershell
$env:PYTHONPATH = "."
python -m intelliguard_agents.portal
```

### ADO 401 Unauthorized

```
Error: 401 Unauthorized
```

**Fix**: 
- Verify PAT token has "Code (Read)" permission
- Check token hasn't expired
- Ensure organization/project names are correct

### Port Already in Use

```
Address already in use: 8080
```

**Fix**:
```powershell
# Kill existing Python processes
Get-Process -Name python | Stop-Process -Force
```

### AI Analysis Skipped

```
AI analysis skipped: Azure OpenAI not configured
```

**Fix**: Ensure all three environment variables are set:
- `AZURE_OPENAI_ENDPOINT`
- `AZURE_OPENAI_DEPLOYMENT_NAME`
- `AZURE_API_KEY`

---

## VS Code Configuration

### Recommended Extensions

- `ms-python.python` - Python support
- `ms-python.vscode-pylance` - Type checking
- `ms-azuretools.vscode-azure-github-copilot` - Azure Copilot

### Launch Configuration

Create `.vscode/launch.json`:

```json
{
    "version": "0.2.0",
    "configurations": [
        {
            "name": "Run Portal",
            "type": "debugpy",
            "request": "launch",
            "module": "intelliguard_agents.portal",
            "cwd": "${workspaceFolder}",
            "env": {
                "PYTHONPATH": "${workspaceFolder}"
            }
        }
    ]
}
```

---

## Next Steps

1. **Test a Scan**: Enter an ADO repository URL and click "Start Scan"
2. **Review Findings**: Check the Findings tab for security issues
3. **AI Analysis**: View the AI Analysis tab for intelligent recommendations

---

**Need Help?** Contact the DevSecOps team or create an issue in the repository.


====in case server port 8088 is already used ===kill the port 
Get-NetTCPConnection -LocalPort 8088 -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }; Get-Process -Name python -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Write-Host "Ports cleared!"