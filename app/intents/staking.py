"""VALIDATOR_PERFORMANCE_VERIFY_GENERAL (Ethereum beacon-chain validator state) and TOKEN_HOLDER_COUNT_GENERAL (ERC-20 holder count).

Validators: the effective balance, balance, status and slashing flag of one validator index, read from two independent public beacon-node
operators that must agree on the effective balance. Attestation and proposal rates and yield need an indexer with history; they are not
available keyless and the answer says so rather than inventing them.
Holder count: Blockscout's indexed holder count, Ethereum mainnet only (the other chains' explorers refuse unauthenticated clients).
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

from app.intents.common import first, free_text, ok, soft
from app.intents.evm import ADDR, TOKENS, _token_ref
from app.sources.base import Fetcher, SourceError

BEACONS = ["https://ethereum-beacon-api.publicnode.com", "https://lodestar-mainnet.chainsafe.io"]
BLOCKSCOUT = "https://eth.blockscout.com/api/v2/tokens/{addr}"
GWEI = 10 ** 9
FAR = "18446744073709551615"
_INDEX = re.compile(r"(?:index|validator|#)\s*#?\s*(\d{1,9})\b", re.I)  # in free text a number only counts after one of these words
_PUBKEY = re.compile(r"\b0x[0-9a-fA-F]{96}\b")


def parse_validator(params: dict[str, Any]) -> str | None:
    raw = first(params, "validator_index", "validator", "index", "pubkey")
    for text in (raw, free_text(params)):
        if not text:
            continue
        if m := _PUBKEY.search(text):
            return m.group(0).lower()
        if text is raw and text.strip().isdigit():
            return text.strip()
        if m := _INDEX.search(text):
            return m.group(1)
    return None


async def _validator(f: Fetcher, base: str, ref: str, timeout: float, deadline: float | None):
    try:
        status, js = await f.get_json(f"{base}/eth/v1/beacon/states/finalized/validators/{ref}", timeout=timeout, deadline=deadline, soft_statuses=frozenset({400}))
    except SourceError as e:
        return None, e.kind
    if js is None:
        return None, "not_found"
    try:
        d, v = js["data"], js["data"]["validator"]
        return {"index": int(d["index"]), "status": d["status"], "balance_gwei": int(d["balance"]), "effective_balance_gwei": int(v["effective_balance"]), "slashed": bool(v["slashed"]),
                "activation_epoch": int(v["activation_epoch"]), "exit_epoch": None if v["exit_epoch"] == FAR else int(v["exit_epoch"]), "pubkey": v["pubkey"]}, "available"
    except (KeyError, TypeError, ValueError):
        return None, "malformed"


async def validator_performance(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    blank = {"effective_balance": None}
    ref = parse_validator(params)
    if not ref:
        return soft("no_validator", "No validator index or public key was found in the request, so no data is given. Supply validator_index (for example 412903).", **blank)
    res = await asyncio.gather(*(_validator(f, b, ref, timeout, deadline) for b in BEACONS))
    good = [r for r, st in res if r]
    if not good:
        states = {st for _, st in res}
        if states == {"not_found"}:
            return soft("not_found", f"No Ethereum validator matches {ref}, so no data is given.", **blank, validator_index=ref)
        return soft("unavailable", "No beacon-node operator returned this validator, so no data is given rather than a guess.", **blank, validator_index=ref)
    v = good[0]
    agreed = len(good) == 2 and good[0]["effective_balance_gwei"] == good[1]["effective_balance_gwei"] and good[0]["slashed"] == good[1]["slashed"]
    if len(good) == 2 and not agreed:
        return soft("conflicting", "The two beacon-node operators disagree about this validator, so no data is given.", **blank, validator_index=ref)
    eth = v["effective_balance_gwei"] / GWEI
    answer = (f"Ethereum validator {v['index']} is {v['status'].replace('_', ' ')} with an effective balance of {eth:g} ETH (actual balance {v['balance_gwei'] / GWEI:.6f} ETH); "
              f"{'it HAS been slashed' if v['slashed'] else 'it is not slashed'}. " + ("Two beacon-node operators agree. " if agreed else "Only one operator answered. ") +
              "Attestation rate, proposal rate and yield need historical indexer data and are not provided.")
    return ok(answer, 0.95 if agreed else 0.7, effective_balance=v["effective_balance_gwei"], effective_balance_eth=eth, effective_balance_unit="gwei", validator_index=v["index"],
              status=v["status"], slashed=v["slashed"], balance_gwei=v["balance_gwei"], activation_epoch=v["activation_epoch"], exit_epoch=v["exit_epoch"], pubkey=v["pubkey"],
              sources_agreeing=len(good), source="Ethereum beacon nodes (publicnode, ChainSafe)")


async def holder_count(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    blank = {"holders_count": None}
    chain = (first(params, "chain", "network") or "").strip().lower()
    text = free_text(params)
    if not chain:
        chain = "eth"
        for name, key in (("base", "base"), ("arbitrum", "arbitrum"), ("polygon", "polygon"), ("optimism", "optimism"), ("solana", "solana")):
            if re.search(rf"\b{name}\b", text, re.I):
                chain = key
    if chain in ("ethereum", "mainnet", "eth", "1"):
        chain = "eth"
    if chain != "eth":
        return soft("chain_not_supported", f"Holder counts are only available for Ethereum mainnet tokens; '{chain}' is not supported, so no count is given.", **blank, chain=chain)
    raw = first(params, "token", "contract", "address", "symbol", "asset")
    addr, sym = _token_ref(raw, "eth")
    if not addr:
        m = ADDR.search(text)
        addr = m.group(0) if m else None
        if not addr:
            for s, a in TOKENS["eth"].items():
                if re.search(rf"\b{s}\b", text, re.I):
                    addr, sym = a, s
                    break
    if not addr:
        return soft("token_not_identified", "No token contract address was found in the request, so no holder count is given. Supply token (a 0x contract address).", **blank, chain="eth")
    try:
        _, js = await f.get_json(BLOCKSCOUT.format(addr=addr), timeout=timeout, deadline=deadline)
    except SourceError as e:
        return soft("unavailable", f"The explorer was unavailable ({e.kind}), so no holder count is given rather than a guess.", **blank, chain="eth", token=addr)
    if js is None:
        return soft("not_found", f"{addr} is not a token the explorer has indexed on Ethereum, so no holder count is given.", **blank, chain="eth", token=addr)
    try:
        holders = int(js["holders_count"])
    except (KeyError, TypeError, ValueError):
        return soft("not_found", f"The explorer has no holder count for {addr}.", **blank, chain="eth", token=addr)
    symbol = js.get("symbol") or sym
    answer = f"{symbol or 'The token'} ({addr}) on Ethereum has {holders:,} holder addresses according to the Blockscout index (an indexed count that can lag the chain by minutes)."
    return ok(answer, 0.9, token=addr, chain="eth", holders_count=holders, token_symbol=symbol, token_name=js.get("name"), source="Blockscout (eth.blockscout.com)")
