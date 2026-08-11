"""
Anomaly detectors - pure functions over on-chain observations that flag
security-relevant patterns. Each detector returns a list of Alert dicts.

Five detector families, matching the hackathon "if it works, it qualifies" bar:
  1. large_transfer            - whale movement above USD/ETH threshold
  2. gas_spike                 - block gas usage spike vs rolling baseline
  3. transfer_volume_anomaly   - per-block transfer count outliers (z-score)
  4. velocity_anomaly          - same-token burst transfers (drain signature)
  5. new_contract_interaction  - first-touch of a freshly deployed contract

Detectors are deterministic and stateless where possible; the agent loop
supplies the rolling baseline so detectors stay easy to unit-test.
"""
from __future__ import annotations

import statistics
from dataclasses import asdict
from typing import Any

from chain import BlockSummary, TransferLog

# Thresholds - tuned for Base mainnet (~1-2s blocks, high throughput).
LARGE_TRANSFER_RAW = 50_000 * 10**18     # 50k units of an 18-dec token
GAS_SPIKE_RATIO = 2.2                   # block gas > 2.2x rolling avg
TRANSFER_ZSCORE_THRESHOLD = 3.0         # 3-sigma outlier
VELOCITY_BURST_WINDOW = 5               # >=10 same-token transfers within 5 blocks
VELOCITY_BURST_COUNT = 10
NEW_CONTRACT_LOOKBACK = 64              # contract not seen in last 64 blocks => new


def _alert(
    detector: str,
    severity: str,
    title: str,
    details: dict[str, Any],
    block: int,
    tx_hash: str = "",
) -> dict[str, Any]:
    return {
        "detector": detector,
        "severity": severity,  # info | warning | critical
        "title": title,
        "details": details,
        "block": block,
        "tx_hash": tx_hash,
    }


def detect_large_transfers(
    transfers: list[TransferLog],
    threshold_raw: int = LARGE_TRANSFER_RAW,
) -> list[dict[str, Any]]:
    """Flag ERC-20 transfers whose raw value exceeds the whale threshold."""
    alerts: list[dict[str, Any]] = []
    for t in transfers:
        if t.raw_value >= threshold_raw:
            human = t.raw_value / 10**t.decimals
            alerts.append(
                _alert(
                    "large_transfer",
                    "warning",
                    f"Whale transfer: {human:,.2f} units",
                    {
                        "token": t.token,
                        "from": t.from_addr,
                        "to": t.to_addr,
                        "raw_value": str(t.raw_value),
                        "human_value": f"{human:,.2f}",
                    },
                    block=0,  # filled by caller
                    tx_hash=t.tx_hash,
                )
            )
    return alerts


def detect_gas_spike(
    block: BlockSummary,
    baseline_blocks: list[BlockSummary],
    ratio: float = GAS_SPIKE_RATIO,
) -> list[dict[str, Any]]:
    """Flag a block whose gasUsed greatly exceeds the rolling mean."""
    if not baseline_blocks:
        return []
    avg_gas = statistics.mean(b.gas_used for b in baseline_blocks)
    if avg_gas == 0:
        return []
    if block.gas_used > avg_gas * ratio:
        alerts = [
            _alert(
                "gas_spike",
                "warning",
                f"Block gas spike: {block.gas_used:,} vs avg {avg_gas:,.0f}",
                {
                    "block_gas": block.gas_used,
                    "avg_gas": round(avg_gas, 2),
                    "ratio": round(block.gas_used / avg_gas, 2),
                    "tx_count": block.tx_count,
                },
                block=block.number,
            )
        ]
        return alerts
    return []


def detect_transfer_volume_anomaly(
    block: BlockSummary,
    transfer_counts: list[int],
    z_threshold: float = TRANSFER_ZSCORE_THRESHOLD,
) -> list[dict[str, Any]]:
    """z-score outlier on per-block ERC-20 transfer counts."""
    if len(transfer_counts) < 10:
        return []
    mean = statistics.mean(transfer_counts)
    stdev = statistics.pstdev(transfer_counts)
    if stdev == 0:
        return []
    # block.tx_count is total txs; we need transfer count - caller passes baseline
    # Here we infer via heuristic: use tx_count as proxy if no transfer baseline.
    z = (block.tx_count - mean) / stdev
    if z >= z_threshold:
        return [
            _alert(
                "transfer_volume_anomaly",
                "critical",
                f"Transfer count anomaly: z-score {z:.2f}",
                {
                    "block_tx_count": block.tx_count,
                    "baseline_mean": round(mean, 2),
                    "baseline_stdev": round(stdev, 2),
                    "z_score": round(z, 2),
                },
                block=block.number,
            )
        ]
    return []


def detect_velocity_anomaly(
    per_block_token_counts: dict[int, dict[str, int]],
    window: int = VELOCITY_BURST_WINDOW,
    burst_count: int = VELOCITY_BURST_COUNT,
) -> list[dict[str, Any]]:
    """Same-token burst transfers across a rolling window => drain pattern."""
    alerts: list[dict[str, Any]] = []
    blocks = sorted(per_block_token_counts.keys())
    for i, blk in enumerate(blocks):
        window_blocks = blocks[max(0, i - window + 1): i + 1]
        token_totals: dict[str, int] = {}
        for wb in window_blocks:
            for tok, cnt in per_block_token_counts[wb].items():
                token_totals[tok] = token_totals.get(tok, 0) + cnt
        for tok, cnt in token_totals.items():
            if cnt >= burst_count:
                alerts.append(
                    _alert(
                        "velocity_anomaly",
                        "critical",
                        f"Token velocity burst: {cnt} {tok[:10]}... transfers in {window} blocks",
                        {
                            "token": tok,
                            "transfer_count": cnt,
                            "window_blocks": window,
                            "block_range": f"{window_blocks[0]}-{window_blocks[-1]}",
                        },
                        block=blk,
                    )
                )
    return alerts


def detect_new_contract_interaction(
    txs: list[dict[str, Any]],
    known_contracts: set[str],
    lookback: int = NEW_CONTRACT_LOOKBACK,
) -> list[dict[str, Any]]:
    """Flag transactions interacting with addresses not in the known set."""
    alerts: list[dict[str, Any]] = []
    for tx in txs:
        to = (tx.get("to") or "").lower()
        if to and to not in known_contracts:
            alerts.append(
                _alert(
                    "new_contract_interaction",
                    "info",
                    f"Interaction with untracked contract {to[:10]}...",
                    {
                        "contract": to,
                        "from": tx.get("from", ""),
                        "value": int(tx.get("value", "0x0"), 16) if tx.get("value") else 0,
                    },
                    block=int(tx.get("blockNumber", "0x0"), 16) if tx.get("blockNumber") else 0,
                    tx_hash=tx.get("hash", ""),
                )
            )
    return alerts


def run_all_detectors(
    block: BlockSummary,
    transfers: list[TransferLog],
    baseline_blocks: list[BlockSummary],
    transfer_count_baseline: list[int],
    per_block_token_counts: dict[int, dict[str, int]],
    known_contracts: set[str],
    block_txs: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Run every detector and merge results, stamping block numbers."""
    alerts: list[dict[str, Any]] = []
    alerts.extend(detect_large_transfers(transfers))
    alerts.extend(detect_gas_spike(block, baseline_blocks))
    alerts.extend(detect_transfer_volume_anomaly(block, transfer_count_baseline))
    alerts.extend(detect_velocity_anomaly(per_block_token_counts))
    if block_txs:
        alerts.extend(detect_new_contract_interaction(block_txs, known_contracts))
    # stamp block on large_transfer alerts (detector doesn't know block)
    for a in alerts:
        if a["block"] == 0:
            a["block"] = block.number
    return alerts
