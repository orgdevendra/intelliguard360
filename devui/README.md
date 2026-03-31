# DevUI - Developer Tools for IntelliGuard 360

This folder contains Developer UI tools for testing, monitoring, and debugging the IntelliGuard 360 agents with **OpenTelemetry tracing** integration.

## Components

| File | Purpose |
|------|---------|
| `server.py` | DevUI server entry point - starts Agent Inspector |
| `agent_entry.py` | MAF agent definition with tools for testing |
| `__init__.py` | Package initialization |

## Quick Start

### Step 1: Start AI Toolkit Trace Viewer (REQUIRED)

In VS Code, press `Ctrl+Shift+P` and run:
```
AI Toolkit: Open Trace Viewer
```
This starts the OTLP collector on port 4317.

### Step 2: Start DevUI Server

```powershell
# From project root
cd multi_agen_security_guardrail_ado
$env:PYTHONPATH = "."
python -m devui.server --port 8088
```

### Step 3: Start the Portal (for tracing)

```powershell
$env:PYTHONPATH = "."
python -m intelliguard_agents.portal
```

You should see:
```
✅ OpenTelemetry tracing enabled - traces will appear in Agent Inspector
```

### Step 4: Access Agent Inspector

Open browser: **http://127.0.0.1:8088**

Or click "Agent Inspector" link in the Portal navbar.

## Available Tools in DevUI

| Tool | Description |
|------|-------------|
| `scan_repository` | Scan ADO repo for security issues |
| `analyze_code` | Analyze code snippets for vulnerabilities |
| `get_agent_status` | Agent health check |

## Features

- **Interactive Testing**: Test agent tools through chat interface
- **Trace Visualization**: View OpenTelemetry traces from Portal scans
- **LLM Inspection**: See GPT calls, prompts, and responses
- **Tool Monitoring**: Track tool executions and timing
- **Fallback Mode**: REST API fallback when full DevUI unavailable

## Tracing Integration

The Portal (`intelliguard_agents/portal.py`) is instrumented with OpenTelemetry:

```python
from agent_framework.observability import configure_otel_providers

configure_otel_providers(
    vs_code_extension_port=4317,  # AI Toolkit gRPC port
    enable_sensitive_data=True,   # Capture prompts and completions
)
```

Traces appear in the AI Toolkit Trace Viewer when you run scans with AI Analysis enabled.

## Requirements

- AI Toolkit extension in VS Code
- Azure OpenAI configuration in `.env`
- Azure DevOps PAT token for scanning
- `agent-framework-core` with observability support

## Configuration

Ensure these are set in `.env`:

```env
# Required for AI Analysis and Tracing
AZURE_OPENAI_ENDPOINT=https://your-resource.openai.azure.com/openai/v1
AZURE_OPENAI_DEPLOYMENT_NAME=gpt-4.1
AZURE_API_KEY=your-api-key

# Required for Repository Scanning
ADO_PAT_TOKEN=your-ado-pat-token

# Optional - Tracing Control
ENABLE_TRACING=true
```

## Troubleshooting

### No Traces Appearing

1. Ensure AI Toolkit Trace Viewer is open **before** starting the Portal
2. Check that `ENABLE_TRACING=true` (default)
3. Run a scan with AI Analysis enabled (requires Azure OpenAI config)

### Port Already in Use

```powershell
# Kill existing processes
Get-NetTCPConnection -LocalPort 8088 -ErrorAction SilentlyContinue | 
  ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
```

### DevUI Not Loading

Try fallback mode:
```powershell
python -m devui.server --port 8088 --fallback
```
