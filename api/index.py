"""
FastAPI backend for the DeFi Security Sentinel Agent.
Deployed to Vercel serverless functions via api/index.py.

Endpoints:
  GET  /api/health              - liveness probe
  GET  /api/status              - agent stats + RPC connectivity
  GET  /api/protocols           - list monitored protocols
  POST /api/protocols          - add a protocol to watch
  DELETE /api/protocols/{addr} - stop monitoring a protocol
  GET  /api/alerts             - list recent alerts (optional ?severity=&limit=)
  POST /api/alerts             - create a manual alert
  GET  /api/baselines          - recent block baselines
  GET  /api/runs                - agent run history
  POST /api/demo                - run a full monitoring cycle (the demo endpoint)
  GET  /api/report              - generate markdown security report
  GET  /api/mcp/tools           - list MCP tool schemas
  POST /api/mcp/call            - call an MCP tool by name (REST bridge)
  GET  /                        - web UI dashboard
"""
from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

# Ensure local imports work when run as a Vercel function module
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

import store
from chain import BaseChainClient, KNOWN_PROTOCOLS
import mcp_server

app = FastAPI(
    title="DeFi Security Sentinel Agent",
    description="An AI agent that monitors Base chain DeFi protocols for security anomalies via MCP tools.",
    version="1.0.0",
)


# --- request models ---------------------------------------------------------
class ProtocolIn(BaseModel):
    address: str
    name: str = ""


class AlertIn(BaseModel):
    severity: str = "info"
    title: str = ""
    detector: str = "manual"
    details: dict[str, Any] = {}
    block: int = 0
    tx_hash: str = ""


class McpCallIn(BaseModel):
    tool: str
    arguments: dict[str, Any] = {}


# --- startup ----------------------------------------------------------------
@app.on_event("startup")
async def _startup():
    store.init_db()
    # seed default protocols on cold start
    if not store.list_protocols():
        for name, addr in KNOWN_PROTOCOLS.items():
            if addr.startswith("0x"):
                store.add_protocol(addr, name)


# --- health & status --------------------------------------------------------
@app.get("/api/health")
async def health():
    return {"ok": True, "ts": time.time(), "service": "defi-security-sentinel"}


@app.get("/api/status")
async def status():
    """Agent status: DB stats + live RPC connectivity check."""
    store.init_db()
    stats = store.get_stats()
    rpc_ok = False
    block = None
    rpc_err = None
    try:
        client = BaseChainClient(timeout=10)
        block = await client.get_block_number()
        rpc_ok = True
        await client.close()
    except Exception as e:
        rpc_err = str(e)
    return {
        "agent": "DeFi Security Sentinel",
        "version": "1.0.0",
        "chain": "base",
        "rpc_ok": rpc_ok,
        "latest_block": block,
        "rpc_error": rpc_err,
        "stats": stats,
        "uptime_hint": "serverless",
    }


# --- protocols --------------------------------------------------------------
@app.get("/api/protocols")
async def get_protocols():
    store.init_db()
    return {"protocols": store.list_protocols(), "count": len(store.list_protocols())}


@app.post("/api/protocols")
async def add_protocol(p: ProtocolIn):
    store.init_db()
    rec = store.add_protocol(p.address, p.name or p.address[:10])
    return {"ok": True, "protocol": rec}


@app.delete("/api/protocols/{address}")
async def del_protocol(address: str):
    store.init_db()
    ok = store.remove_protocol(address)
    if not ok:
        raise HTTPException(404, "protocol not found")
    return {"ok": True}


# --- alerts -----------------------------------------------------------------
@app.get("/api/alerts")
async def get_alerts(limit: int = Query(50, ge=1, le=500), severity: str | None = None):
    store.init_db()
    return {"alerts": store.list_alerts(limit=limit, severity=severity), "count": len(store.list_alerts(limit=limit, severity=severity))}


@app.post("/api/alerts")
async def create_alert(a: AlertIn):
    store.init_db()
    aid = store.store_alert(a.model_dump())
    return {"ok": True, "alert_id": aid}


# --- baselines & runs -------------------------------------------------------
@app.get("/api/baselines")
async def get_baselines(limit: int = Query(50, ge=1, le=500)):
    store.init_db()
    return {"baselines": store.get_baselines(limit=limit)}


@app.get("/api/runs")
async def get_runs(limit: int = Query(20, ge=1, le=100)):
    store.init_db()
    return {"runs": store.list_runs(limit=limit)}


# --- demo endpoint: full monitoring cycle -----------------------------------
@app.post("/api/demo")
async def run_demo(block_count: int = Query(10, ge=1, le=50)):
    """Run one full agent monitoring cycle. This is the main demo endpoint."""
    import agent
    result = await agent.run_cycle(block_count=block_count)
    return result


# --- security report --------------------------------------------------------
@app.get("/api/report")
async def get_report(limit: int = Query(50, ge=1, le=500)):
    r = await mcp_server.tool_produce_security_report(limit=limit)
    return r


@app.get("/api/report.md", response_class=PlainTextResponse)
async def get_report_md(limit: int = Query(50, ge=1, le=500)):
    r = await mcp_server.tool_produce_security_report(limit=limit)
    return r["report_markdown"]


# --- MCP REST bridge --------------------------------------------------------
@app.get("/api/mcp/tools")
async def mcp_tools():
    """List the 5 MCP tools with their schemas."""
    return {
        "server": "defi-security-sentinel",
        "tools": [
            {
                "name": "monitor_protocol",
                "description": "Manage the DeFi protocol watch-list (add/remove/list).",
                "schema": {"action": "string(add|remove|list)", "address": "string", "name": "string"},
            },
            {
                "name": "check_large_transfers",
                "description": "Scan recent Base blocks for large ERC-20 transfers.",
                "schema": {"block_count": "int", "threshold_raw": "int"},
            },
            {
                "name": "detect_anomalies",
                "description": "Run the full anomaly detection suite over recent Base blocks.",
                "schema": {"block_count": "int"},
            },
            {
                "name": "generate_alert",
                "description": "Create and persist a manual security alert.",
                "schema": {"severity": "string", "title": "string", "detector": "string", "block": "int", "tx_hash": "string"},
            },
            {
                "name": "produce_security_report",
                "description": "Produce a markdown security report from stored alerts.",
                "schema": {"limit": "int"},
            },
        ],
    }


@app.post("/api/mcp/call")
async def mcp_call(call: McpCallIn):
    """Call an MCP tool by name via REST (bridge for non-MCP clients)."""
    tool = call.tool
    args = call.arguments
    try:
        if tool == "monitor_protocol":
            return await mcp_server.tool_monitor_protocol(**args)
        elif tool == "check_large_transfers":
            return await mcp_server.tool_check_large_transfers(**args)
        elif tool == "detect_anomalies":
            return await mcp_server.tool_detect_anomalies(**args)
        elif tool == "generate_alert":
            return await mcp_server.tool_generate_alert(**args)
        elif tool == "produce_security_report":
            return await mcp_server.tool_produce_security_report(**args)
        else:
            raise HTTPException(404, f"unknown tool: {tool}")
    except TypeError as e:
        raise HTTPException(400, f"bad arguments for {tool}: {e}")


# --- web UI -----------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def ui():
    html_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "index.html")
    if os.path.exists(html_path):
        with open(html_path) as f:
            return f.read()
    return "<h1>DeFi Security Sentinel Agent</h1><p>Web UI not found. See /api/health</p>"
