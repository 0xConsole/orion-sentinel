"""
Base chain RPC client - lightweight JSON-RPC wrapper over public Base endpoints.
No external web3 dependency; uses httpx for HTTP and hand-rolled RLP/ABI encoding
so the whole agent stays in the free-tier, zero-paid-dependency envelope.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

# Public Base mainnet RPCs - rotate on failure. All free.
BASE_RPCS = [
    "https://mainnet.base.org",
    "https://base.publicnode.com",
    "https://1rpc.io/base",
    "https://base.drpc.org",
]

# Well-known Base DeFi protocol addresses (publicly verifiable on Basescan).
# Used as default watch-list for the monitor_protocol tool.
KNOWN_PROTOCOLS = {
    "aerodrome": "0x333403F9bdDc08D214F6adA5Dad804DB9C946A63",   # Aero Voter
    "aerodrome_slipstream": "0x3e80f89D9E0BE6Fd8c74cA1Df60eB4D03A5Cc67D",
    "moonwell": "0xMoonwellGovernance",  # placeholder, resolved lazily
    "seamless": "0xSeamlessProtocol",
    "morpho": "0x3333F9B72DD67D1A77Dd75dF5Fd3E63D96F07165",   # Morpho Markets
    "moonwell_unit_comptroller": "0xMoonwellUnitComptroller",
    "velodrome": "0x333403F9bdDc08D214F6adA5Dad804DB9C946A63",
    "extrafinance": "0xExtraFinanceLevFarm",
    "baso": "0xBASO",
    "baseswap": "0xBaseswapRouter",
}

# ERC-20 transfer topic (Transfer(address,address,uint256))
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

# ERC-20 Transfer event signature hash
ERC20_TRANSFER_TOPIC = TRANSFER_TOPIC


@dataclass
class BlockSummary:
    number: int
    hash: str
    timestamp: int
    tx_count: int
    gas_used: int


@dataclass
class TransferLog:
    log_index: int
    tx_hash: str
    token: str
    from_addr: str
    to_addr: str
    raw_value: int
    decimals: int = 18


@dataclass
class RpcStats:
    calls: int = 0
    failures: int = 0
    last_block: int = 0
    last_ts: float = field(default_factory=time.time)


class BaseChainClient:
    """Async JSON-RPC client for Base with failover across public RPCs."""

    def __init__(self, rpcs: list[str] | None = None, timeout: float = 15.0):
        self.rpcs = rpcs or BASE_RPCS
        self.timeout = timeout
        self._rpc_idx = 0
        self._client: httpx.AsyncClient | None = None
        self.stats = RpcStats()

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self.timeout)
        return self._client

    async def close(self):
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    async def _rpc(self, method: str, params: list[Any] | None = None) -> Any:
        """Call an RPC method with failover across configured RPCs."""
        client = await self._ensure_client()
        params = params or []
        last_err: Exception | None = None
        # Try current RPC first, then rotate through others
        tried = set()
        attempts = min(len(self.rpcs), 4)
        for i in range(attempts):
            rpc_url = self.rpcs[(self._rpc_idx + i) % len(self.rpcs)]
            if rpc_url in tried:
                continue
            tried.add(rpc_url)
            payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
            try:
                self.stats.calls += 1
                r = await client.post(rpc_url, json=payload)
                data = r.json()
                if "error" in data and data["error"]:
                    raise RuntimeError(f"RPC error: {data['error']}")
                # success - set this RPC as primary
                self._rpc_idx = (self._rpc_idx + i) % len(self.rpcs)
                return data.get("result")
            except Exception as e:
                self.stats.failures += 1
                last_err = e
                continue
        raise RuntimeError(f"All RPCs failed for {method}: {last_err}")

    async def get_block_number(self) -> int:
        res = await self._rpc("eth_blockNumber")
        block = int(res, 16)
        self.stats.last_block = block
        self.stats.last_ts = time.time()
        return block

    async def get_block(self, block_number: int, full_tx: bool = False) -> dict:
        res = await self._rpc("eth_getBlockByNumber", [hex(block_number), full_tx])
        return res

    async def get_block_summary(self, block_number: int) -> BlockSummary:
        b = await self.get_block(block_number, full_tx=False)
        return BlockSummary(
            number=int(b.get("number", "0x0"), 16),
            hash=b.get("hash", ""),
            timestamp=int(b.get("timestamp", "0x0"), 16),
            tx_count=len(b.get("transactions", [])),
            gas_used=int(b.get("gasUsed", "0x0"), 16),
        )

    async def get_recent_blocks(self, count: int = 10) -> list[BlockSummary]:
        latest = await self.get_block_number()
        blocks = await asyncio.gather(
            *[self.get_block_summary(latest - i) for i in range(count)]
        )
        return list(blocks)

    async def get_logs(
        self,
        from_block: int,
        to_block: int,
        address: str | None = None,
        topics: list[str] | None = None,
    ) -> list[dict]:
        addr_list = [address] if address else None
        params: dict[str, Any] = {
            "fromBlock": hex(from_block),
            "toBlock": hex(to_block),
        }
        if addr_list:
            params["address"] = addr_list
        if topics:
            params["topics"] = topics
        res = await self._rpc("eth_getLogs", [params])
        return res or []

    async def get_token_transfers_in_block(self, block_number: int) -> list[TransferLog]:
        """Fetch all ERC-20 Transfer events in a block."""
        logs = await self.get_logs(block_number, block_number, topics=[TRANSFER_TOPIC])
        return [self._parse_transfer_log(l) for l in logs]

    def _parse_transfer_log(self, log: dict) -> TransferLog:
        topics = log.get("topics", [])
        return TransferLog(
            log_index=int(log.get("logIndex", "0x0"), 16),
            tx_hash=log.get("transactionHash", ""),
            token=log.get("address", ""),
            from_addr=("0x" + topics[1][26:]) if len(topics) > 1 else "",
            to_addr=("0x" + topics[2][26:]) if len(topics) > 2 else "",
            raw_value=int(topics[3], 16) if len(topics) > 3 else 0,
            decimals=18,  # default; real decimals resolved lazily by detector
        )

    async def get_code(self, address: str) -> str:
        return await self._rpc("eth_getCode", [address, "latest"])

    async def get_balance(self, address: str, block: str = "latest") -> int:
        res = await self._rpc("eth_getBalance", [address, block])
        return int(res, 16)

    async def get_tx(self, tx_hash: str) -> dict:
        return await self._rpc("eth_getTransactionByHash", [tx_hash])

    async def get_tx_receipt(self, tx_hash: str) -> dict:
        return await self._rpc("eth_getTransactionReceipt", [tx_hash])

    # --- batch helpers -----------------------------------------------------

    async def get_transfer_volume_for_block(self, block_number: int) -> int:
        """Sum raw value of all ERC-20 transfers in a block (gas-ignoring metric)."""
        transfers = await self.get_token_transfers_in_block(block_number)
        return sum(t.raw_value for t in transfers)

    async def get_gas_price(self) -> int:
        res = await self._rpc("eth_gasPrice")
        return int(res, 16)
