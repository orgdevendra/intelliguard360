#!/usr/bin/env python
"""
IntelliGuard 360 - DevUI Server

This module starts the MAF DevUI server for:
- Agent Inspector playground testing
- OpenTelemetry tracing visualization
- Agent debugging and monitoring
- Development workflow testing

Usage:
    python -m devui.server [--port 8088] [--auto-open]
    
    Or from project root:
    python devui/server.py --port 8088

Features:
    - Interactive agent testing through Agent Inspector
    - Real-time trace visualization
    - Tool execution monitoring
    - LLM call inspection
"""

import argparse
import os
import sys

# Ensure the project root is in the Python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

from dotenv import load_dotenv
load_dotenv()


def _safe_print(text: str = "") -> None:
    """Print safely across Windows console encodings."""
    try:
        print(text)
    except UnicodeEncodeError:
        print(text.encode("ascii", errors="replace").decode("ascii"))


def print_banner(host: str, port: int):
    """Print startup banner with available features."""
    _safe_print("=" * 70)
    _safe_print("IntelliGuard 360 - Agent Inspector DevUI")
    _safe_print("=" * 70)
    _safe_print("")
    _safe_print(f"  DevUI URL:     http://{host}:{port}")
    _safe_print(f"  Health Check:  http://{host}:{port}/health")
    _safe_print("")
    _safe_print("=" * 70)
    _safe_print("")
    _safe_print("  Agent: IntelliGuard360SecurityAnalyst")
    _safe_print("")
    _safe_print("  Available Tools:")
    _safe_print("     - scan_repository    : Full repository security scan")
    _safe_print("     - analyze_findings   : AI-powered finding analysis")
    _safe_print("     - check_compliance   : Compliance policy verification")
    _safe_print("     - get_agent_status   : Agent health and capabilities")
    _safe_print("")
    _safe_print("  Features:")
    _safe_print("     - Interactive agent testing")
    _safe_print("     - OpenTelemetry trace visualization")
    _safe_print("     - LLM call inspection")
    _safe_print("     - Tool execution monitoring")
    _safe_print("")
    _safe_print("=" * 70)
    _safe_print("")


def main():
    """Main entry point for DevUI server."""
    parser = argparse.ArgumentParser(
        description="IntelliGuard 360 Agent Inspector DevUI Server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    python -m devui.server                    # Start on default port 8088
    python -m devui.server --port 9000        # Custom port
    python -m devui.server --auto-open        # Auto-open browser
        """
    )
    parser.add_argument("--port", type=int, default=8088, help="DevUI server port (default: 8088)")
    parser.add_argument("--host", default="127.0.0.1", help="Server host (default: 127.0.0.1)")
    parser.add_argument("--auto-open", action="store_true", help="Auto-open browser on start")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    parser.add_argument("--fallback", action="store_true", help="Use fallback server directly")
    
    args = parser.parse_args()
    
    print_banner(args.host, args.port)
    _safe_print(">>> Loading agent framework...")
    
    # If user requests fallback mode explicitly
    if args.fallback:
        _safe_print(">>> Using fallback server (requested)")
        run_fallback_server(args.host, args.port)
        return
    
    try:
        # Try importing DevUI serve function  
        # Delay the complex import to catch errors
        serve = None
        try:
            # Use lazy import to avoid import chain issues
            import importlib
            devui_module = importlib.import_module("agent_framework.devui")
            serve = getattr(devui_module, "serve", None)
        except Exception as devui_err:
            _safe_print(f"WARNING: DevUI import warning: {devui_err}")
            serve = None
        
        if serve is None:
            _safe_print("WARNING: agent_framework.devui not available")
            _safe_print("   Using fallback test server...")
            _safe_print("")
            run_fallback_server(args.host, args.port)
            return
        
        # Import our agent
        from devui.agent_entry import create_intelliguard_agent
        
        agent = create_intelliguard_agent()
        
        _safe_print(">>> Agent loaded successfully!")
        _safe_print(f">>> Starting DevUI server on http://{args.host}:{args.port}")
        _safe_print("")
        
        # Start the DevUI server
        serve(
            entities=[agent],
            port=args.port,
            host=args.host,
            auto_open=args.auto_open,
            ui_enabled=True,
            instrumentation_enabled=True,
            mode="developer",
        )
        
    except Exception as e:
        _safe_print(f"ERROR: Failed to start DevUI server: {e}")
        import traceback
        traceback.print_exc()
        _safe_print("")
        _safe_print("Trying fallback server...")
        run_fallback_server(args.host, args.port)


def run_fallback_server(host: str = "127.0.0.1", port: int = 8088):
    """
    Run a fallback FastAPI server for testing when DevUI is unavailable.
    Provides basic API endpoints to test the agent.
    """
    from fastapi import FastAPI
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import HTMLResponse
    import uvicorn
    
    app = FastAPI(
        title="IntelliGuard 360 - DevUI Fallback",
        description="Fallback test server when agent_framework.devui is unavailable"
    )
    
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    @app.get("/health")
    async def health():
        return {"status": "healthy", "mode": "fallback"}
    
    @app.get("/", response_class=HTMLResponse)
    async def root():
        return """
<!DOCTYPE html>
<html>
<head>
    <title>IntelliGuard 360 - DevUI Fallback</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; 
               background: #1a1a2e; color: #eee; padding: 40px; }
        .container { max-width: 800px; margin: 0 auto; }
        h1 { color: #00d4aa; }
        .card { background: #16213e; border-radius: 8px; padding: 20px; margin: 20px 0; }
        .warning { background: #ff6b35; color: #fff; padding: 10px 20px; border-radius: 4px; }
        pre { background: #0f0f1a; padding: 15px; border-radius: 4px; overflow-x: auto; }
        code { color: #79c0ff; }
        .tool { background: #1a1a3e; padding: 10px 15px; margin: 5px 0; border-radius: 4px; 
                border-left: 3px solid #00d4aa; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ IntelliGuard 360 - DevUI</h1>
        
        <div class="warning">
            ⚠️ Running in Fallback Mode - Full DevUI not available
        </div>
        
        <div class="card">
            <h2>🤖 Agent: IntelliGuard360SecurityAnalyst</h2>
            <p>The agent is loaded and ready for testing via API.</p>
        </div>
        
        <div class="card">
            <h2>🔧 Available API Endpoints</h2>
            <div class="tool"><strong>GET /health</strong> - Health check</div>
            <div class="tool"><strong>GET /api/tools</strong> - List available tools</div>
            <div class="tool"><strong>POST /api/chat</strong> - Chat with agent</div>
            <div class="tool"><strong>POST /api/tools/{name}</strong> - Call specific tool</div>
            <div class="tool"><strong>GET /api/status</strong> - Get agent status</div>
        </div>
        
        <div class="card">
            <h2>📝 Example Usage</h2>
            <pre><code># Chat with agent
curl -X POST http://localhost:8088/api/chat \\
  -H "Content-Type: application/json" \\
  -d '{"message": "What can you do?"}'

# Get agent status
curl http://localhost:8088/api/status

# Call scan tool
curl -X POST http://localhost:8088/api/tools/scan_repository \\
  -H "Content-Type: application/json" \\
  -d '{"repo_url": "https://dev.azure.com/org/project/_git/repo"}'
</code></pre>
        </div>
        
        <div class="card">
            <h2>💡 To Enable Full DevUI</h2>
            <p>Install agent_framework with DevUI support:</p>
            <pre><code>pip install agent-framework-core[devui]==1.0.0rc3</code></pre>
        </div>
    </div>
</body>
</html>
"""
    
    @app.get("/api/tools")
    async def list_tools():
        return {
            "tools": [
                {"name": "scan_repository", "description": "Scan ADO repository for vulnerabilities"},
                {"name": "analyze_code", "description": "Analyze code snippet for security issues"},
                {"name": "get_agent_status", "description": "Get agent health and capabilities"},
            ]
        }
    
    @app.get("/api/status")
    async def get_status():
        from devui.agent_entry import get_agent_status_impl
        import json
        result = await get_agent_status_impl()
        return json.loads(result)
    
    @app.post("/api/chat")
    async def chat(request: dict):
        message = request.get("message", "")
        try:
            from devui.agent_entry import get_agent
            agent = get_agent()
            
            # Run the agent
            response = await agent.run(message)
            return {"response": str(response), "status": "success"}
        except Exception as e:
            return {"error": str(e), "status": "failed"}
    
    @app.post("/api/tools/{tool_name}")
    async def call_tool(tool_name: str, request: dict):
        from devui.agent_entry import scan_repository_impl, get_agent_status_impl
        import json
        
        try:
            if tool_name == "scan_repository":
                result = await scan_repository_impl(
                    repo_url=request.get("repo_url", ""),
                    branch=request.get("branch", "main"),
                )
            elif tool_name == "get_agent_status":
                result = await get_agent_status_impl()
            else:
                result = json.dumps({"error": f"Unknown tool: {tool_name}"})
            
            return json.loads(result)
        except Exception as e:
            return {"error": str(e), "status": "failed"}
    
    print(f">>> Starting fallback server on http://{host}:{port}")
    print(">>> Open browser to test the API")
    print("")
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()