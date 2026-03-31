"""
IntelliGuard 360 - HTTP Server Entry Point

This module provides the production-ready HTTP server for the IntelliGuard 360
multi-agent security scanning platform.

It uses:
- azure.ai.agentserver.agentframework for HTTP hosting
- Agent Framework workflow wrapped as agent
- OpenTelemetry for tracing

Usage:
    # HTTP Server mode (default - for production)
    python run_server.py --server
    
    # CLI mode (for testing)
    python run_server.py --cli
    
    # With Agent Inspector debugging
    python -m debugpy --listen 127.0.0.1:5679 -m agentdev run run_server.py --verbose --port 8088 -- --server
"""

import asyncio
import argparse
import logging
import os
import sys

from dotenv import load_dotenv

# Load environment variables (override=True for deployed environments)
load_dotenv(override=True)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# =============================================================================
# OPENTELEMETRY TRACING SETUP
# =============================================================================
TRACING_ENABLED = os.getenv("ENABLE_TRACING", "true").lower() == "true"

if TRACING_ENABLED:
    try:
        from agent_framework.observability import configure_otel_providers
        
        configure_otel_providers(
            vs_code_extension_port=4317,
            enable_sensitive_data=True,
        )
        logger.info("✅ OpenTelemetry tracing enabled - traces will appear in Agent Inspector")
    except ImportError as e:
        logger.warning(f"⚠️ Tracing not available: {e}")
        TRACING_ENABLED = False
    except Exception as e:
        logger.warning(f"⚠️ Tracing setup failed: {e}")
        TRACING_ENABLED = False


def create_agent():
    """Create the IntelliGuard 360 workflow agent."""
    from intelliguard_agents.security_workflow import create_intelliguard_workflow_agent
    return create_intelliguard_workflow_agent()


async def run_server_async(host: str = "127.0.0.1", port: int = 8000):
    """Run as HTTP server using azure.ai.agentserver."""
    try:
        from azure.ai.agentserver.agentframework import from_agent_framework
        
        agent = create_agent()
        logger.info(f"🚀 Starting IntelliGuard 360 HTTP Server on {host}:{port}")
        
        await from_agent_framework(agent).run_async(host=host, port=port)
        
    except ImportError:
        logger.warning("azure.ai.agentserver not available, falling back to FastAPI")
        await run_fastapi_server(host, port)


async def run_fastapi_server(host: str = "127.0.0.1", port: int = 8000):
    """Fallback FastAPI server if agentserver is not available."""
    import uvicorn
    from fastapi import FastAPI, HTTPException
    from fastapi.middleware.cors import CORSMiddleware
    from pydantic import BaseModel
    
    app = FastAPI(
        title="IntelliGuard 360",
        description="Multi-Agent Security Scanning Platform",
        version="2.0.0",
    )
    
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    class ScanRequest(BaseModel):
        prompt: str
        repo_url: str = None
        branch: str = "main"
    
    class ScanResponse(BaseModel):
        status: str
        result: str
    
    @app.get("/health")
    async def health():
        return {"status": "healthy", "agent": "IntelliGuard360", "version": "2.0.0"}
    
    @app.post("/scan", response_model=ScanResponse)
    async def scan(request: ScanRequest):
        try:
            from intelliguard_agents.security_workflow import run_workflow
            
            prompt = request.prompt
            if request.repo_url:
                prompt = f"Scan repository {request.repo_url} (branch: {request.branch}). {prompt}"
            
            result = await run_workflow(prompt)
            return ScanResponse(status="success", result=result)
        except Exception as e:
            logger.error(f"Scan failed: {e}")
            raise HTTPException(status_code=500, detail=str(e))
    
    @app.post("/chat")
    async def chat(request: ScanRequest):
        """Chat endpoint for interactive queries."""
        try:
            from intelliguard_agents.security_workflow import run_workflow
            result = await run_workflow(request.prompt)
            return {"response": result}
        except Exception as e:
            logger.error(f"Chat failed: {e}")
            raise HTTPException(status_code=500, detail=str(e))
    
    logger.info(f"🚀 Starting IntelliGuard 360 FastAPI Server on {host}:{port}")
    
    config = uvicorn.Config(app, host=host, port=port, log_level="info")
    server = uvicorn.Server(config)
    await server.serve()


async def run_cli_async():
    """Run in CLI mode for interactive testing."""
    from intelliguard_agents.security_workflow import run_workflow
    
    print("IntelliGuard 360 - Multi-Agent Security Platform (CLI Mode)")
    print("=" * 60)
    print("Type your security queries. Type 'exit' to quit.\n")
    
    while True:
        try:
            prompt = input("You: ").strip()
            if prompt.lower() in ['exit', 'quit', 'q']:
                print("Goodbye!")
                break
            
            if not prompt:
                continue
            
            print("IntelliGuard 360: Analyzing...\n")
            result = await run_workflow(prompt)
            print(f"IntelliGuard 360:\n{result}\n")
            
        except KeyboardInterrupt:
            print("\nGoodbye!")
            break
        except Exception as e:
            print(f"Error: {e}\n")


def main():
    """Main entry point with argument parsing."""
    parser = argparse.ArgumentParser(
        description="IntelliGuard 360 - Multi-Agent Security Scanning Platform"
    )
    parser.add_argument(
        "--server", "-s",
        action="store_true",
        help="Run as HTTP server (default mode)"
    )
    parser.add_argument(
        "--cli", "-c",
        action="store_true",
        help="Run in CLI mode for interactive testing"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Server host (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port", "-p",
        type=int,
        default=8000,
        help="Server port (default: 8000)"
    )
    
    args = parser.parse_args()
    
    # Default to server mode if neither specified
    if not args.cli:
        args.server = True
    
    if args.cli:
        asyncio.run(run_cli_async())
    else:
        asyncio.run(run_server_async(args.host, args.port))


if __name__ == "__main__":
    main()
