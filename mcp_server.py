"""
MCP (Model Context Protocol) server for the DeFi Security Sentinel agent.

Exposes 5 tools that an AI agent (or any MCP client) can call to monitor Base
chain DeFi protocols for security anomalies:

  1. monitor_protocol        - add/list/remove protocols to watch
  2. check_large_transfers    - scan recent blocks for whale movements
  3. detect_anomalies         - run full anomaly detection suite on a block range
  4. generate_alert           - create + persist a manual alert
  5. produce_security_report - synthesize a markdown security report from stored alerts

This module is import-safe: `create_mcp_server()` returns a FastMCP instance
that can be served over stdio, SSE, or the in-process transport. The FastAPI
backend also imports the tool implementations directly for its REST endpoints.
"""
from __future__ import annotations

import json
import time
from typing import Any

from chain import BaseChainClient
import detectors
import store

_client: BaseChainClient | None = None


def get_client() -> BaseChainClient:
    global _client
    if _client is None:
        _client = BaseChainClient()
    return _client


# ---------------------------------------------------------------------------
# Tool 1: monitor_protocol
# ---------------------------------------------------------------------------
async def tool_monitor_protocol(action: str, address: str = "", name: str = "") -> dict[str, Any]:
    """
    Manage the protocol watch-list.
    action: "add" | "remove" | "list"
    """
    store.init_db()
    if action == "list":
        protocols = store.list_protocols()
        return {"count": len(protocols), "protocols": protocols}
    elif action == "add":
        if not address:
            return {"error": "address required for add"}
        rec = store.add_protocol(address, name or address[:10])
        return {"ok": True, "protocol": rec}
    elif action == "remove":
        ok = store.remove_protocol(address)
        return {"ok": ok}
    return {"error": f"unknown action: {action}"}


# ---------------------------------------------------------------------------
# Tool 2: check_large_transfers
# ---------------------------------------------------------------------------
async def tool_check_large_transfers(block_count: int = 5, threshold_raw: int = 0) -> dict[str, Any]:
    """Scan the last N blocks for large ERC-20 transfers."""
    client = get_client()
    latest = await client.get_block_number()
    from_block = max(0, latest - block_count + 1)
    all_transfers: list = []
    for blk in range(from_block, latest + 1):
        transfers = await client.get_token_transfers_in_block(blk)
        all_transfers.extend(transfers)
    threshold = threshold_raw or detectors.LARGE_TRANSFER_RAW
    large = detectors.detect_large_transfers(all_transfers, threshold)
    for a in large:
        if a.get("block") == 0:
            a["block"] = latest
        store.store_alert(a)
    return {
        "blocks_scanned": block_count,
        "from_block": from_block,
        "to_block": latest,
        "total_transfers": len(all_transfers),
        "large_transfers_found": len(large),
        "alerts": large,
    }


# ---------------------------------------------------------------------------
# Tool 3: detect_anomalies
# ---------------------------------------------------------------------------
async def tool_detect_anomalies(block_count: int = 10) -> dict[str, Any]:
    """Run the full anomaly detection suite over the last N blocks."""
    client = get_client()
    store.init_db()
    latest = await client.get_block_number()
    from_block = max(0, latest - block_count + 1)

    # Gather block summaries, transfers, and baselines concurrently
    blocks = await client.get_recent_blocks(block_count)
    # extend to cover the full requested range (get_recent_blocks starts at latest)
    all_block_summaries = []
    for blk_num in range(from_block, latest + 1):
        try:
            all_block_summaries.append(await client.get_block_summary(blk_num))
        except Exception:
            continue

    # fetch transfers per block
    per_block_transfers: dict[int, list] = {}
    per_block_token_counts: dict[int, dict[str, int]] = {}
    all_transfers: list = []
    for blk_num in range(from_block, latest + 1):
        transfers = await client.get_token_transfers_in_block(blk_num)
        per_block_transfers[blk_num] = transfers
        all_transfers.extend(transfers)
        tok_counts: dict[str, int] = {}
        for t in transfers:
            tok_counts[t.token] = tok_counts.get(t.token, 0) + 1
        per_block_token_counts[blk_num] = tok_counts
        store.record_block_baseline(blk_num, 0, 0, len(transfers))

    # baselines for gas-spike: use earlier blocks than the window
    baseline_blocks: list = []
    if from_block > 20:
        baseline_blocks = await client.get_recent_blocks(20)

    transfer_count_baseline = [len(per_block_transfers[b]) for b in per_block_transfers]

    known_contracts = {p["address"] for p in store.list_protocols()}

    all_alerts: list[dict[str, Any]] = []
    for blk in all_block_summaries:
        blk_transfers = per_block_transfers.get(blk.number, [])
        alerts = detectors.run_all_detectors(
            block=blk,
            transfers=blk_transfers,
            baseline_blocks=baseline_blocks,
            transfer_count_baseline=transfer_count_baseline,
            per_block_token_counts=per_block_token_counts,
            known_contracts=known_contracts,
            block_txs=None,  # tx fetch is heavy; skip in demo path
        )
        all_alerts.extend(alerts)

    # persist
    for a in all_alerts:
        store.store_alert(a)

    return {
        "blocks_scanned": len(all_block_summaries),
        "from_block": from_block,
        "to_block": latest,
        "total_transfers": len(all_transfers),
        "alerts_found": len(all_alerts),
        "alerts": all_alerts,
        "rpc_stats": {
            "calls": client.stats.calls,
            "failures": client.stats.failures,
            "last_block": client.stats.last_block,
        },
    }


# ---------------------------------------------------------------------------
# Tool 4: generate_alert
# ---------------------------------------------------------------------------
async def tool_generate_alert(
    severity: str = "info",
    title: str = "",
    detector: str = "manual",
    details: dict[str, Any] | None = None,
    block: int = 0,
    tx_hash: str = "",
) -> dict[str, Any]:
    """Create and persist a manual alert (for operator overrides / integrations)."""
    store.init_db()
    alert = {
        "detector": detector,
        "severity": severity,
        "title": title or "Manual alert",
        "details": details or {},
        "block": block,
        "tx_hash": tx_hash,
    }
    aid = store.store_alert(alert)
    alert["id"] = aid
    return {"ok": True, "alert": alert}


# ---------------------------------------------------------------------------
# Tool 5: produce_security_report
# ---------------------------------------------------------------------------
async def tool_produce_security_report(limit: int = 50) -> dict[str, Any]:
    """Synthesize a markdown security report from stored alerts + stats."""
    store.init_db()
    stats = store.get_stats()
    alerts = store.list_alerts(limit=limit)
    protocols = store.list_protocols()

    lines = [
        "# DeFi Security Sentinel — Report",
        "",
        f"**Generated:** {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
        "",
        "## Summary",
        f"- Protocols monitored: **{stats['protocols_monitored']}**",
        f"- Total alerts: **{stats['total_alerts']}**",
        f"- Critical: **{stats['critical_alerts']}**  |  Warning: **{stats['warning_alerts']}**",
        f"- Agent runs: **{stats['agent_runs']}**",
        "",
        "## Monitored Protocols",
    ]
    if protocols:
        for p in protocols:
            lines.append(f"- `{p['address']}` — {p['name']} (added {time.strftime('%Y-%m-%d', time.gmtime(p['added_at']))})")
    else:
        lines.append("_No protocols registered yet._")

    lines += ["", "## Recent Alerts", ""]
    if alerts:
        for a in alerts:
            lines.append(
                f"### [{a['severity'].upper()}] {a['title']}"
            )
            lines.append(f"- **Detector:** {a['detector']}")
            lines.append(f"- **Block:** {a['block']}  |  **Tx:** `{a['tx_hash'] or 'n/a'}`")
            if a.get("details"):
                lines.append(f"- **Details:** `{json.dumps(a['details'])[:200]}`")
            lines.append("")
    else:
        lines.append("_No alerts recorded._")

    lines += [
        "",
        "## Methodology",
        "The Sentinel agent polls Base mainnet public RPCs and applies five detectors:",
        "1. **large_transfer** — ERC-20 whale movements above a raw-value threshold",
        "2. **gas_spike** — block gas usage outliers vs a 20-block rolling mean",
        "3. **transfer_volume_anomaly** — per-block transfer-count z-score (3σ)",
        "4. **velocity_anomaly** — same-token burst transfers (drain / flash-loan pattern)",
        "5. **new_contract_interaction** — first-touch of untracked contracts",
        "",
        "All data comes from public Base RPC endpoints — no paid APIs, no indexer subscriptions.",
        "",
        "---",
        "_Generated by DeFi Security Sentinel Agent — Orion Builder Hackathon entry_",
    ]

    report_md = "\n".join(lines)
    return {
        "report_markdown": report_md,
        "stats": stats,
        "alert_count": len(alerts),
        "protocol_count": len(protocols),
    }


# ---------------------------------------------------------------------------
# MCP server factory (optional - used if run as a standalone MCP process)
# ---------------------------------------------------------------------------
def create_mcp_server():
    """Create a FastMCP server instance exposing the 5 sentinel tools."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError:
        # MCP lib not installed in this env - return None; REST endpoints still work
        return None

    mcp = FastMCP("defi-security-sentinel")

    @mcp.tool()
    async def monitor_protocol(action: str, address: str = "", name: str = "") -> str:
        """Manage the DeFi protocol watch-list (add/remove/list)."""
        result = await tool_monitor_protocol(action, address, name)
        return json.dumps(result, default=str)

    @mcp.tool()
    async def check_large_transfers(block_count: int = 5, threshold_raw: int = 0) -> str:
        """Scan recent Base blocks for large ERC-20 transfers (whale movements)."""
        result = await tool_check_large_transfers(block_count, threshold_raw)
        return json.dumps(result, default=str)

    @mcp.tool()
    async def detect_anomalies(block_count: int = 10) -> str:
        """Run the full anomaly detection suite over recent Base blocks."""
        result = await tool_detect_anomalies(block_count)
        return json.dumps(result, default=str)

    @mcp.tool()
    async def generate_alert(
        severity: str = "info",
        title: str = "",
        detector: str = "manual",
        block: int = 0,
        tx_hash: str = "",
    ) -> str:
        """Create and persist a manual security alert."""
        result = await tool_generate_alert(severity, title, detector, {}, block, tx_hash)
        return json.dumps(result, default=str)

    @mcp.tool()
    async def produce_security_report(limit: int = 50) -> str:
        """Produce a markdown security report from stored alerts and stats."""
        result = await tool_produce_security_report(limit)
        return json.dumps(result, default=str)

    return mcp


if __name__ == "__main__":
    import asyncio

    async def _demo():
        print("=== Tool 1: monitor_protocol(list) ===")
        print(json.dumps(await tool_monitor_protocol("list"), indent=2, default=str))
        print("\n=== Tool 2: check_large_transfers(3) ===")
        r = await tool_check_large_transfers(3)
        print(json.dumps({k: v for k, v in r.items() if k != "alerts"}, indent=2, default=str))
        print(f"  alerts: {len(r['alerts'])}")
        print("\n=== Tool 3: detect_anomalies(5) ===")
        r = await tool_detect_anomalies(5)
        print(json.dumps({k: v for k, v in r.items() if k != "alerts"}, indent=2, default=str))
        print(f"  alerts: {len(r['alerts'])}")
        print("\n=== Tool 5: produce_security_report ===")
        r = await tool_produce_security_report(10)
        print(r["report_markdown"][:500])
        await get_client().close()

    asyncio.run(_demo())
