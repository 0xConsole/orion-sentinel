"""
Sentinel agent loop - the autonomous monitoring cycle.

The agent:
  1. Polls Base RPC for the latest block
  2. Fetches transfers + block metadata
  3. Runs all anomaly detectors
  4. Persists alerts to SQLite
  5. Records run telemetry
  6. (In a long-running deployment) sleeps and repeats

For the Vercel demo, a single `run_cycle()` invocation is triggered by
the /api/demo endpoint or by the MCP detect_anomalies tool.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any

from chain import BaseChainClient
import detectors
import store


async def run_cycle(block_count: int = 10, seed_protocols: bool = True) -> dict[str, Any]:
    """Run one full monitoring cycle. Returns a summary dict."""
    store.init_db()
    client = BaseChainClient()
    run_id = store.start_agent_run()
    started = time.time()

    try:
        # seed default protocols on first run
        if seed_protocols:
            existing = store.list_protocols()
            if not existing:
                from chain import KNOWN_PROTOCOLS
                for name, addr in KNOWN_PROTOCOLS.items():
                    if addr.startswith("0x"):
                        store.add_protocol(addr, name)

        latest = await client.get_block_number()
        from_block = max(0, latest - block_count + 1)

        # gather block summaries
        block_summaries: list = []
        for blk_num in range(from_block, latest + 1):
            try:
                block_summaries.append(await client.get_block_summary(blk_num))
            except Exception:
                continue

        # gather transfers per block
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
            # record baseline (gas filled after we get block summary)
            summary = next((b for b in block_summaries if b.number == blk_num), None)
            gas = summary.gas_used if summary else 0
            txc = summary.tx_count if summary else 0
            store.record_block_baseline(blk_num, gas, txc, len(transfers))

        # baseline for gas-spike detector: fetch older blocks
        baseline_blocks: list = []
        if from_block > 25:
            baseline_blocks = await client.get_recent_blocks(20)

        transfer_count_baseline = [len(per_block_transfers.get(b, [])) for b in range(from_block, latest + 1)]
        known_contracts = {p["address"] for p in store.list_protocols()}

        # run detectors on each block
        all_alerts: list[dict[str, Any]] = []
        for blk in block_summaries:
            blk_transfers = per_block_transfers.get(blk.number, [])
            alerts = detectors.run_all_detectors(
                block=blk,
                transfers=blk_transfers,
                baseline_blocks=baseline_blocks,
                transfer_count_baseline=transfer_count_baseline,
                per_block_token_counts=per_block_token_counts,
                known_contracts=known_contracts,
                block_txs=None,
            )
            all_alerts.extend(alerts)

        # persist alerts
        for a in all_alerts:
            store.store_alert(a)

        elapsed = round(time.time() - started, 2)
        store.finish_agent_run(
            run_id,
            blocks_scanned=len(block_summaries),
            alerts_found=len(all_alerts),
            status="ok",
        )

        return {
            "run_id": run_id,
            "status": "ok",
            "elapsed_sec": elapsed,
            "blocks_scanned": len(block_summaries),
            "from_block": from_block,
            "to_block": latest,
            "total_transfers": len(all_transfers),
            "alerts_found": len(all_alerts),
            "alerts": all_alerts[:20],  # cap for response size
            "rpc_calls": client.stats.calls,
            "rpc_failures": client.stats.failures,
        }
    except Exception as e:
        store.finish_agent_run(run_id, 0, 0, status=f"error: {e}")
        return {"run_id": run_id, "status": "error", "error": str(e)}
    finally:
        await client.close()


async def run_continuous(interval: int = 60, block_count: int = 10):
    """Continuous loop for long-running deployments (not used on Vercel)."""
    while True:
        try:
            result = await run_cycle(block_count=block_count)
            print(f"[{time.strftime('%H:%M:%S')}] cycle: {result['status']} "
                  f"blocks={result.get('blocks_scanned', 0)} "
                  f"alerts={result.get('alerts_found', 0)} "
                  f"elapsed={result.get('elapsed_sec', 0)}s")
        except Exception as e:
            print(f"[{time.strftime('%H:%M:%S')}] cycle error: {e}")
        await asyncio.sleep(interval)


if __name__ == "__main__":
    import sys
    if "--continuous" in sys.argv:
        interval = 60
        for arg in sys.argv:
            if arg.startswith("--interval="):
                interval = int(arg.split("=")[1])
        asyncio.run(run_continuous(interval=interval))
    else:
        r = asyncio.run(run_cycle(block_count=10))
        import json
        print(json.dumps({k: v for k, v in r.items() if k != "alerts"}, indent=2, default=str))
        print(f"\nalerts (first 20): {len(r.get('alerts', []))}")
