#!/usr/bin/env python3
"""
Bittensor Alpha Token Buy Bot

Two operating modes:
  1. NETUID watcher  — watches .env for NETUID changes and buys immediately.
  2. Copy-trade      — scans mempool + blocks; when a watched address
                       (WATCH_ADDRESSES) buys, this bot buys too; when they
                       unstake (remove_stake), this bot unstakes on that subnet
                       (WATCH_MIRROR_SELL, default on).
                       When a UNSTAKE_ADDRESSES address buys, this bot UNSTAKES
                       its own alpha on the same subnet (full tolerance).
                       When a STAKE_ADDRESSES address unstakes, this bot STAKES
                       STAKE_AMOUNT TAO on the same subnet.

Staking target hotkey = WALLET_HOTKEY from .env (the validator you stake TO).
Signing key           = WALLET_NAME coldkey.
"""

import asyncio
import argparse
import contextlib
import hashlib
import os
import sys
import time
from pathlib import Path
from dotenv import load_dotenv, set_key
from bittensor_wallet import Wallet
from bittensor.core.async_subtensor import AsyncSubtensor

from wire import (
    SUBTENSOR_MODULE,
    extract_fee_meta,
    extrinsic_hash,
    extrinsic_wire_digest,
    extract_era,
    extract_signer_account_id,
    parse_buy_netuids,
    parse_stake_calls,
)

load_dotenv()


# System.Events. Raw bytes avoid the metadata decode, which stalls the poll
# loop for hundreds of milliseconds on the block that has to be sold into.
_SYSTEM_EVENTS_KEY = (
    "0x26aa394eea5630e07c48ae0c9558cef780d41e5e16056765bc8461851072c9d7"
)
# SubtensorModule::StakeAdded is pallet 7, variant 2:
# (coldkey, hotkey, tao, alpha, netuid, fee).
_STAKE_ADDED_TAG = bytes((SUBTENSOR_MODULE, 2))
_STAKE_ADDED_NETUID_AT = 2 + 32 + 32 + 8 + 8


def _scale_compact(value: int) -> bytes:
    if value < 1 << 6:
        return bytes((value << 2,))
    if value < 1 << 14:
        return (value << 2 | 1).to_bytes(2, "little")
    if value < 1 << 30:
        return (value << 2 | 2).to_bytes(4, "little")
    byte_len = (value.bit_length() + 7) // 8
    return bytes(((byte_len - 4) << 2 | 3,)) + value.to_bytes(byte_len, "little")


def _block_hash_from_header(header: dict) -> str | None:
    """Blake2-256 of the SCALE header. The body poll does not return this hash."""
    try:
        parent = bytes.fromhex(header["parentHash"][2:])
        number = header["number"]
        number = int(number, 16) if isinstance(number, str) else int(number)
        state = bytes.fromhex(header["stateRoot"][2:])
        extrinsics_root = bytes.fromhex(header["extrinsicsRoot"][2:])
        logs = header["digest"]["logs"]
        raw_logs = b"".join(
            bytes.fromhex(item[2:] if str(item).startswith("0x") else item)
            for item in logs
        )
        encoded = (
            parent
            + _scale_compact(number)
            + state
            + extrinsics_root
            + _scale_compact(len(logs))
            + raw_logs
        )
        return "0x" + hashlib.blake2b(encoded, digest_size=32).hexdigest()
    except Exception:
        return None


def _stake_added_pairs(data: bytes, coldkeys: set[bytes]) -> set[tuple[int, int]]:
    """(extrinsic index, netuid) for StakeAdded events from `coldkeys`."""
    found: set[tuple[int, int]] = set()
    if not data or not coldkeys:
        return found
    for coldkey in coldkeys:
        needle = _STAKE_ADDED_TAG + coldkey
        start = 0
        while True:
            at = data.find(needle, start)
            if at < 0:
                break
            start = at + 1
            # ApplyExtrinsic phase is 0x00 followed by the u32 extrinsic index.
            if at < 5 or data[at - 5] != 0:
                continue
            index = int.from_bytes(data[at - 4:at], "little")
            net_at = at + _STAKE_ADDED_NETUID_AT
            if net_at + 2 > len(data):
                continue
            netuid = int.from_bytes(data[net_at:net_at + 2], "little")
            found.add((index, netuid))
    return found


def _header_number(header: dict) -> int | None:
    """Block number from an RPC header, which encodes it as a hex string."""
    raw = header.get("number")
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        try:
            return int(raw, 16)
        except ValueError:
            return None
    return None


def _env_watch_mirror_sell() -> bool:
    """WATCH_MIRROR_SELL: when WATCH_ADDRESSES unstake, mirror with our sell. Default True if unset."""
    raw = os.getenv("WATCH_MIRROR_SELL")
    if raw is None or str(raw).strip() == "":
        return True
    return str(raw).strip().lower() in ("1", "true", "yes")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    return str(raw).strip().lower() in ("1", "true", "yes")


def _env_int_csv(name: str, default: tuple[int, ...]) -> tuple[int, ...]:
    out: list[int] = []
    for part in os.getenv(name, "").split(","):
        part = part.strip()
        if part.isdigit():
            out.append(int(part))
    return tuple(dict.fromkeys(out)) or default


ENV_FILE          = Path(os.getenv("ENV_FILE", ".env"))
ENV_POLL_INTERVAL = 0.05   # 50 ms — fast enough to catch a file save within one frame

CHAIN_WS_URL          = os.getenv("CHAIN_WS_URL", "").strip()
DEFAULT_NETWORK       = CHAIN_WS_URL or os.getenv("NETWORK", "finney")
MEMPOOL_POLL_SEC      = max(0.0, float(os.getenv("MEMPOOL_POLL_SEC", "0")))
DEFAULT_WALLET_NAME   = os.getenv("WALLET_NAME", "default")
DEFAULT_WALLET_HOTKEY = os.getenv("WALLET_HOTKEY", "default")
DEFAULT_WALLET_PATH   = os.getenv("WALLET_PATH", "~/.bittensor/wallets")
WALLET_PASSWORD       = os.getenv("WALLET_PASSWORD", "")
DEFAULT_TIP_RAO            = int(os.getenv("TIP_RAO", "0"))
PRICE_TOLERANCE_PCT        = float(os.getenv("PRICE_TOLERANCE_PCT", "2.0"))
COPY_TRADE_TOLERANCE_PCT   = float(os.getenv("COPY_TRADE_TOLERANCE_PCT",
                                              str(PRICE_TOLERANCE_PCT)))

TX_FEE_BUFFER_TAO = 0.005

# Reactive sell tuning (UNSTAKE_ADDRESSES / mirror sell)
SELL_COOLDOWN_BLOCKS = int(os.getenv("SELL_COOLDOWN_BLOCKS", "0"))
SELL_ERA_PERIOD = int(os.getenv("SELL_ERA_PERIOD", "32"))

# The ready queue on this chain orders equal-priority txs by insertion id only.
# Tip does not change priority, and the valid_till comparison is commented out
# in the pool, so era does not change who lands ahead.  A short era is only so a
# sell that misses the next block expires instead of sitting in the pool.
SELL_ERA_MATCH_TARGET = _env_bool("SELL_ERA_MATCH_TARGET", True)
SELL_ERA_CONFIRM_PERIOD = int(os.getenv("SELL_ERA_CONFIRM_PERIOD", "4"))
# Optional extra eras.  Not learned from target txs: each extra era is another
# signature per position per refresh, and that CPU stalls the loop that has to
# submit first.
SELL_ERA_PRESIGN_PERIODS = _env_int_csv("SELL_ERA_PRESIGN_PERIODS", ())
SELL_ERA_MAX_VARIANTS = max(1, int(os.getenv("SELL_ERA_MAX_VARIANTS", "4")))
# Netuids signed concurrently.  Signing resolves the era anchor's block hash over
# RPC, so sequential signing costs one round trip per signature.
PRESIGN_CONCURRENCY = max(1, int(os.getenv("PRESIGN_CONCURRENCY", "16")))
# Defer presign refresh after a block so it never shares the event loop with a
# fire that was just scheduled as a background task (mempool path).
PRESIGN_REFRESH_DELAY_SEC = float(os.getenv("PRESIGN_REFRESH_DELAY_SEC", "0.5"))
# Re-sign this many blocks before the presigned era window closes.
# A margin of 2 on the period-4 era marked a fresh signature stale in the same
# block it was created, so presign ran every block and stalled polls 20–80ms.
PRESIGN_RENEW_MARGIN = max(1, int(os.getenv("PRESIGN_RENEW_MARGIN", "1")))

# Independent mempool pollers, each on its own websocket, started at staggered
# offsets so the worst-case wait for a new tx is cycle/N instead of cycle.
MEMPOOL_POLLERS     = max(1, int(os.getenv("MEMPOOL_POLLERS", "3")))
MEMPOOL_STAGGER_SEC = float(os.getenv("MEMPOOL_STAGGER_SEC", "0.015"))
# The head poll is the whole race: their buy is only readable once it is in a
# block, so this interval is dead time we lose to every rival on every trade.
# `chain_getChainHead` returns 32 bytes, so polling it hard is cheap.
HEAD_POLL_SEC       = float(os.getenv("HEAD_POLL_SEC", "0.015"))
# Interval used once a target tx is sitting in the pool.  MEV-shielded buys hide
# their netuid until they execute, so a mempool sighting cannot be traded on --
# but it does tell us the revealing block is seconds away, and that is exactly
# when the head poll interval is worth spending CPU on.
HEAD_POLL_BURST_SEC   = float(os.getenv("HEAD_POLL_BURST_SEC", "0.004"))
HEAD_BURST_WINDOW_SEC = float(os.getenv("HEAD_BURST_WINDOW_SEC", "24.0"))
# Pipelined head pollers, each on its own websocket.  One sequential poller is
# capped at 1/rtt polls per second however short its sleep is, so the spacing
# floor is rtt/N.  That floor is how late we first see the revealing block, and
# seeing it late is how a rival gets the earlier insertion id.
HEAD_POLLERS        = max(1, int(os.getenv("HEAD_POLLERS", "6")))
# Same signed extrinsic sent on this many idle sockets at once.  The block
# author keeps whichever copy arrives first.  A single submit socket sat at
# ~150ms while the head poll that had the block was ~22ms.
SUBMIT_FANOUT       = max(1, int(os.getenv("SUBMIT_FANOUT", "3")))
# How often to report measured poll RTT / spacing, which is the detection floor.
POLL_STATS_SEC      = float(os.getenv("POLL_STATS_SEC", "30"))
# Report when our own CPU work keeps the event loop from waking on time.
LOOP_LAG_WARN_SEC   = float(os.getenv("LOOP_LAG_WARN_SEC", "0.02"))
# Fall back to StakeAdded events when the block body shows no target buy.  Only
# needed for buys the body cannot attribute (e.g. MEV-shield wrapped).  Off by
# default: decoding a whole block's events is hundreds of milliseconds of
# scalecodec work on the same event loop that has to poll and submit.
CONFIRM_VIA_EVENTS  = _env_bool("CONFIRM_VIA_EVENTS", False)
# A sell that never landed should be retried, but not while it may still be pending.
REFIRE_COOLDOWN_BLOCKS = int(os.getenv("REFIRE_COOLDOWN_BLOCKS", "3"))
SEEN_TTL_BLOCKS        = int(os.getenv("SEEN_TTL_BLOCKS", "10"))
# Post-hoc: report which block/index our sell landed in vs the trigger buy.
AUDIT_SELLS     = _env_bool("AUDIT_SELLS", True)
AUDIT_DELAY_SEC = float(os.getenv("AUDIT_DELAY_SEC", "30"))

# Subtensor charges a flat fee and ignores the tip when ordering, so a tip ladder
# only multiplies signing work. Kept as a single rung for the copy-trade watcher.
_TIP_LADDER_MULTS = (1,)

# Copy-trade: ss58 addresses to mirror (comma-separated in .env)
WATCH_ADDRESSES: list[str] = [
    a.strip() for a in os.getenv("WATCH_ADDRESSES", "").split(",") if a.strip()
]
# Unstake-trigger addresses: when these addresses BUY alpha on a subnet,
# we immediately UNSTAKE our own alpha on that subnet.
UNSTAKE_ADDRESSES: list[str] = [
    a.strip()
    for a in os.getenv("UNSTAKE_ADDRESSES", "").split(",")
    if a.strip()
]
# Stake-trigger addresses: when these addresses UNSTAKE (remove_stake),
# we immediately STAKE STAKE_AMOUNT TAO on the same subnet.
STAKE_ADDRESSES: list[str] = [
    a.strip() for a in os.getenv("STAKE_ADDRESSES", "").split(",") if a.strip()
]
try:
    STAKE_AMOUNT = float(os.getenv("STAKE_AMOUNT", "0") or "0")
except (ValueError, TypeError):
    STAKE_AMOUNT = 0.0


# ── .env helpers ───────────────────────────────────────────────────────────────

def reload_env() -> dict:
    load_dotenv(dotenv_path=ENV_FILE, override=True)
    try:
        netuid = int(os.getenv("NETUID", "0"))
    except (ValueError, TypeError):
        netuid = 0
    try:
        amount = float(os.getenv("AMOUNT", "0"))
    except (ValueError, TypeError):
        amount = 0.0
    try:
        copy_trade_amount = float(os.getenv("COPY_TRADE_AMOUNT", str(amount)))
    except (ValueError, TypeError):
        copy_trade_amount = amount
    try:
        price_tolerance_pct = float(os.getenv("PRICE_TOLERANCE_PCT",
                                               str(PRICE_TOLERANCE_PCT)))
    except (ValueError, TypeError):
        price_tolerance_pct = PRICE_TOLERANCE_PCT
    try:
        copy_trade_tolerance_pct = float(os.getenv("COPY_TRADE_TOLERANCE_PCT",
                                                    str(price_tolerance_pct)))
    except (ValueError, TypeError):
        copy_trade_tolerance_pct = price_tolerance_pct
    watch_addresses = [
        a.strip() for a in os.getenv("WATCH_ADDRESSES", "").split(",") if a.strip()
    ]
    watch_mirror_sell = _env_watch_mirror_sell()
    unstake_addresses = [
        a.strip()
        for a in os.getenv("UNSTAKE_ADDRESSES", "").split(",")
        if a.strip()
    ]
    stake_addresses = [
        a.strip() for a in os.getenv("STAKE_ADDRESSES", "").split(",") if a.strip()
    ]
    try:
        stake_amount = float(os.getenv("STAKE_AMOUNT", "0") or "0")
    except (ValueError, TypeError):
        stake_amount = 0.0
    sell_netuids: list[int] = []
    for x in os.getenv("SELL_NETUIDS", "").split(","):
        x = x.strip()
        if x.isdigit():
            sell_netuids.append(int(x))
    return {
        "netuid":                  netuid,
        "amount":                  amount,
        "copy_trade_amount":       copy_trade_amount,
        "price_tolerance_pct":     price_tolerance_pct,
        "copy_trade_tolerance_pct": copy_trade_tolerance_pct,
        "wallet_hotkey":           os.getenv("WALLET_HOTKEY", DEFAULT_WALLET_HOTKEY).strip(),
        "watch_addresses":         watch_addresses,
        "watch_mirror_sell":       watch_mirror_sell,
        "unstake_addresses":       unstake_addresses,
        "stake_addresses":         stake_addresses,
        "stake_amount":            stake_amount,
        "sell_netuids":            sell_netuids,
    }


# ── Blockchain helpers ─────────────────────────────────────────────────────────

def limit_price_rao(current_price_tao: float, tolerance_pct: float) -> int:
    return int(current_price_tao * (1.0 + tolerance_pct / 100.0) * 1e9)


def is_ss58_address(value: str) -> bool:
    return bool(value) and len(value) >= 47 and value[0].isdigit()


async def resolve_hotkey(subtensor: AsyncSubtensor, netuid: int,
                         wallet: Wallet, wallet_hotkey_name: str | None) -> str:
    if wallet_hotkey_name and wallet_hotkey_name.lower() != "default":
        if is_ss58_address(wallet_hotkey_name):
            print(f"[bot] Staking TO ss58: {wallet_hotkey_name}")
            return wallet_hotkey_name
        try:
            hw  = Wallet(name=wallet.name, hotkey=wallet_hotkey_name, path=wallet.path)
            ss58 = hw.hotkey.ss58_address
            print(f"[bot] Staking TO hotkey '{wallet_hotkey_name}' → {ss58}")
            return ss58
        except Exception as exc:
            print(f"[bot] WARNING: could not load hotkey '{wallet_hotkey_name}': {exc}")
            print(f"[bot] Falling back to top validator …")

    metagraph = await subtensor.metagraph(netuid)
    ranked = sorted(
        ((uid, metagraph.hotkeys[uid], metagraph.stake[uid])
         for uid in range(len(metagraph.hotkeys))
         if metagraph.stake[uid] > 0),
        key=lambda x: x[2], reverse=True,
    )
    if not ranked:
        raise RuntimeError(f"No validators found on subnet {netuid}")
    uid, hotkey, stake = ranked[0]
    print(f"[bot] Auto top validator  uid={uid}  hotkey={hotkey}  stake={stake:.4f}")
    return hotkey


# ── Core buy ───────────────────────────────────────────────────────────────────

async def buy_now(subtensor: AsyncSubtensor, wallet,
                  netuid: int, tao_amount: float,
                  wallet_hotkey_name: str, tip: int,
                  tolerance_pct: float | None = None) -> bool:
    """
    Build, sign, and submit the buy extrinsic immediately.
    No waiting for any block boundary.
    """
    tol = tolerance_pct if tolerance_pct is not None else PRICE_TOLERANCE_PCT
    coldkey_ss58 = wallet.coldkeypub.ss58_address
    t0 = time.time()

    # Fetch balance, block, subnet price, and hotkey all in parallel
    balance, current_block, subnet_info, hotkey = await asyncio.gather(
        subtensor.get_balance(coldkey_ss58),
        subtensor.get_current_block(),
        subtensor.subnet(netuid=netuid),
        resolve_hotkey(subtensor, netuid, wallet, wallet_hotkey_name),
    )
    print(f"[bot] Pre-flight fetched in {time.time()-t0:.3f}s  block=#{current_block}")

    required = tao_amount + TX_FEE_BUFFER_TAO
    if balance.tao < required:
        print(f"[bot] ERROR: insufficient balance — need {required:.6f}, "
              f"have {balance.tao:.6f} TAO")
        return False
    print(f"[bot] Balance: {balance.tao:.6f} TAO")

    cur_price    = float(subnet_info.price.tao)
    lp_rao       = limit_price_rao(cur_price, tol)
    approx_alpha = tao_amount / cur_price if cur_price else 0
    print(f"[bot] Subnet {netuid}  price={cur_price:.9f} TAO/α  "
          f"lp_rao={lp_rao}  ~{approx_alpha:.4f} α  tol={tol}%")
    print(f"[bot] Staking TO hotkey: {hotkey}")

    # Build & sign
    amount_rao = int(tao_amount * 1e9)
    t_sign = time.time()
    stake_call = await subtensor.substrate.compose_call(
        call_module="SubtensorModule",
        call_function="add_stake_limit",
        call_params={
            "hotkey":        hotkey,
            "netuid":        netuid,
            "amount_staked": amount_rao,
            "limit_price":   lp_rao,
            "allow_partial": False,
        },
    )
    batch_call = await subtensor.substrate.compose_call(
        call_module="Utility",
        call_function="force_batch",
        call_params={"calls": [stake_call]},
    )
    extrinsic = await subtensor.substrate.create_signed_extrinsic(
        call=batch_call,
        keypair=wallet.coldkey,
        era={"period": 64, "current": current_block},
        tip=tip,
    )
    print(f"[bot] Signed in {time.time() - t_sign:.3f}s")

    # Submit immediately
    t_submit = time.time()
    print(f"[bot] Submitting now …  t={t_submit:.3f}")
    try:
        receipt = await subtensor.substrate.submit_extrinsic(
            extrinsic,
            wait_for_inclusion=False,
            wait_for_finalization=False,
        )
        elapsed = time.time() - t_submit
        print(f"[bot] ✅  Submitted in {elapsed:.3f}s  "
              f"(total: {time.time() - t0:.3f}s)")
        print(f"[bot]    Netuid  : {netuid}")
        print(f"[bot]    TAO     : {tao_amount}")
        print(f"[bot]    Hotkey  : {hotkey}")
        print(f"[bot]    Hash    : {receipt.extrinsic_hash}")
        return True
    except Exception as exc:
        print(f"[bot] ❌  Submit error: {exc}")
        return False


# ── Core sell ──────────────────────────────────────────────────────────────────

def _unwrap_scale_int(value) -> int:
    """Unwrap SCALE-decoded ints that may arrive as nested tuples/lists."""
    while isinstance(value, (tuple, list)):
        if not value:
            raise ValueError("empty scale int wrapper")
        value = value[0]
    return int(value)


async def _get_stake_positions(subtensor: AsyncSubtensor,
                               coldkey_ss58: str) -> list[dict]:
    """
    Query StakeInfoRuntimeApi to get all actual stake positions for a coldkey.
    Returns list of {hotkey_ss58, netuid, stake_rao} for positions with stake > 0.
    Falls back to empty list on error.
    """
    from substrateinterface.utils.ss58 import ss58_encode
    try:
        result = await subtensor.substrate.runtime_call(
            "StakeInfoRuntimeApi", "get_stake_info_for_coldkey", [coldkey_ss58]
        )
        positions = []
        for entry in result.value:
            stake_rao = _unwrap_scale_int(entry["stake"])
            if stake_rao <= 0:
                continue
            raw = entry["hotkey"]
            # Decode nested tuple format: ((b1,...,b32),) or (b1,...,b32)
            if isinstance(raw, (tuple, list)) and isinstance(raw[0], (tuple, list)):
                raw = bytes(raw[0])
            else:
                raw = bytes(raw)
            positions.append({
                "hotkey_ss58": ss58_encode(raw, ss58_format=42),
                "netuid":      _unwrap_scale_int(entry["netuid"]),
                "stake_rao":   stake_rao,
            })
        return positions
    except Exception as exc:
        print(f"[bot] Warning: get_stake_positions failed: {exc}")
        return []


def _calc_sell_era(current_block: int, period: int | None = None) -> dict:
    """
    Compute a mortal era for sell transactions.
    Default period from SELL_ERA_PERIOD (32) — shorter than 64 for faster signing,
    still enough headroom when using cached stake positions.
    """
    p = period if period is not None else SELL_ERA_PERIOD
    return {"period": p, "current": current_block}


async def sell_all_positions(subtensor: AsyncSubtensor, wallet,
                             netuids: list[int], tip: int,
                             current_block: int | None = None,
                             positions_cache: list[dict] | None = None) -> bool:
    """
    Auto-discover actual (hotkey, netuid) stake positions via StakeInfoRuntimeApi,
    then unstake ALL of them in a single force_batch transaction.

    Uses remove_stake_full_limit (no amount_unstaked parameter needed):
      - limit_price = None  →  no price floor, accepts any execution price
    Era: next block is the LAST valid block in an 8-block window (~96 s).
    """
    if not netuids:
        return False

    t0 = time.time()
    coldkey_ss58 = wallet.coldkeypub.ss58_address
    netuid_set   = set(netuids)

    # Fetch block, nonce, and stake positions (skip stake RPC when cache provided)
    if positions_cache is not None:
        positions = positions_cache
        if current_block is None:
            current_block, nonce = await asyncio.gather(
                subtensor.get_current_block(),
                subtensor.substrate.get_account_nonce(coldkey_ss58),
            )
        else:
            nonce = await subtensor.substrate.get_account_nonce(coldkey_ss58)
    elif current_block is None:
        current_block, nonce, positions = await asyncio.gather(
            subtensor.get_current_block(),
            subtensor.substrate.get_account_nonce(coldkey_ss58),
            _get_stake_positions(subtensor, coldkey_ss58),
        )
    else:
        nonce, positions = await asyncio.gather(
            subtensor.substrate.get_account_nonce(coldkey_ss58),
            _get_stake_positions(subtensor, coldkey_ss58),
        )

    targets = [
        (p["hotkey_ss58"], p["netuid"], p["stake_rao"])
        for p in positions
        if p["netuid"] in netuid_set
    ]

    if not targets:
        print(f"[bot] ⚠️  No stake found on netuids={netuids} — nothing to sell.")
        print(f"[bot]    All positions: {[(p['netuid'], round(p['stake_rao']/1e9, 4)) for p in positions]}")
        return False

    era = _calc_sell_era(current_block)  # period=64 default → ~12.8 min validity window
    print(f"[bot] SELL {len(targets)} position(s)  block=#{current_block}  era={era}")
    for hotkey, netuid, rao in targets:
        print(f"[bot]    netuid={netuid}  hotkey={hotkey}  alpha≈{rao/1e9:.4f}")

    t_sign = time.time()
    # remove_stake_full_limit: no amount_unstaked, limit_price=None means any price
    sell_calls = await asyncio.gather(*[
        subtensor.substrate.compose_call(
            call_module="SubtensorModule",
            call_function="remove_stake_full_limit",
            call_params={
                "hotkey":      hotkey,
                "netuid":      netuid,
                "limit_price": None,
            },
        )
        for hotkey, netuid, _ in targets
    ])

    batch_call = await subtensor.substrate.compose_call(
        call_module="Utility",
        call_function="force_batch",
        call_params={"calls": list(sell_calls)},
    )
    current_tip = tip
    for attempt in range(1, 4):  # up to 3 attempts with escalating tip
        extrinsic = await subtensor.substrate.create_signed_extrinsic(
            call=batch_call,
            keypair=wallet.coldkey,
            era=era,
            tip=current_tip,
            nonce=str(nonce),
        )
        print(f"[bot] Signed in {time.time() - t_sign:.3f}s  (attempt {attempt}, tip={current_tip} RAO)")

        t_submit = time.time()
        print(f"[bot] Submitting SELL now …  t={t_submit:.3f}")
        try:
            receipt = await subtensor.substrate.submit_extrinsic(
                extrinsic,
                wait_for_inclusion=False,
                wait_for_finalization=False,
            )
            elapsed = time.time() - t_submit
            print(f"[bot] ✅  SELL submitted in {elapsed:.3f}s  "
                  f"(total: {time.time() - t0:.3f}s)")
            print(f"[bot]    Hash: {receipt.extrinsic_hash}")
            return True
        except Exception as exc:
            err = str(exc)
            print(f"[bot] ❌  SELL submit error (attempt {attempt}): {err}")
            if "priority is too low" in err.lower() and attempt < 3:
                current_tip = current_tip * 10
                print(f"[bot] ⚡  Retrying with 10× tip = {current_tip} RAO …")
                t_sign = time.time()
                continue
            return False


async def sell_now(subtensor: AsyncSubtensor, wallet,
                   netuid: int, tip: int,
                   hotkey_ss58: str | None = None,
                   current_block: int | None = None,
                   positions_cache: list[dict] | None = None) -> bool:
    """Unstake all alpha on a single netuid. Auto-discovers the correct hotkey."""
    return await sell_all_positions(
        subtensor=subtensor, wallet=wallet,
        netuids=[netuid], tip=tip, current_block=current_block,
        positions_cache=positions_cache,
    )


async def sell_netuids_batch(subtensor: AsyncSubtensor, wallet,
                              netuids: list[int], tip: int,
                              hotkey_ss58: str | None = None,
                              current_block: int | None = None,
                              positions_cache: list[dict] | None = None) -> bool:
    """Unstake all alpha across multiple netuids. Auto-discovers correct hotkeys."""
    return await sell_all_positions(
        subtensor=subtensor, wallet=wallet,
        netuids=netuids, tip=tip, current_block=current_block,
        positions_cache=positions_cache,
    )


def _ss58_to_account_id(addr: str) -> bytes | None:
    """Decode ss58 to raw AccountId bytes for O(1) mempool matching."""
    try:
        from scalecodec.utils.ss58 import ss58_decode
        raw_id = ss58_decode(addr.strip())
        if isinstance(raw_id, str):
            return bytes.fromhex(raw_id)
        if isinstance(raw_id, (bytes, bytearray)):
            return bytes(raw_id)
    except Exception:
        return None
    return None


def _account_id_set(addresses) -> set[bytes]:
    out: set[bytes] = set()
    for a in addresses:
        raw = _ss58_to_account_id(str(a))
        if raw is not None:
            out.add(raw)
    return out


# ── Watcher (pm2 / always-on mode) ────────────────────────────────────────────

class EnvWatcher:
    def __init__(self, wallet, network: str, tip: int):
        self.wallet         = wallet
        self.network        = network
        self.tip            = tip
        self.last_netuid: int | None = None
        self.last_sell_netuids: set[int] = set()
        self.env_mtime: float            = 0.0

    def _env_changed(self) -> bool:
        if not ENV_FILE.exists():
            return False
        mtime = ENV_FILE.stat().st_mtime
        if mtime != self.env_mtime:
            self.env_mtime = mtime
            return True
        return False

    async def run(self):
        print(f"[watcher] Monitoring {ENV_FILE.absolute()} for NETUID / SELL_NETUIDS changes")
        print(f"[watcher] Poll interval: {ENV_POLL_INTERVAL}s — Ctrl+C to stop\n")

        # On startup: always start from 0 so any NETUID the user saves from
        # the dashboard fires a buy regardless of what was in .env previously.
        env = reload_env()
        self.last_netuid: int = 0
        self.last_sell_netuids = set(env["sell_netuids"])
        self._env_changed()   # consume current mtime
        if env["netuid"] > 0:
            print(f"[watcher] Startup — NETUID={env['netuid']} in .env (will buy on next save).")
        else:
            print(f"[watcher] Startup — NETUID not set. Enter a NETUID in .env to buy.")
        if self.last_sell_netuids:
            print(f"[watcher] Startup — SELL_NETUIDS={self.last_sell_netuids} recorded (no sell). "
                  f"Change SELL_NETUIDS to trigger a sell.")

        # Keep a persistent connection so there is zero connection overhead
        # when a NETUID change is detected.  If the connection drops, reconnect
        # immediately and keep watching.
        while True:
            try:
                async with AsyncSubtensor(network=self.network) as subtensor:
                    print(f"[watcher] Connected to {self.network} — ready.\n")
                    while True:
                        await asyncio.sleep(ENV_POLL_INTERVAL)

                        if not self._env_changed():
                            continue

                        env = reload_env()

                        # ── Mode switch: copy-trade vars added → restart ──
                        if (
                            env["watch_addresses"]
                            or env["unstake_addresses"]
                            or env["stake_addresses"]
                        ):
                            print(f"\n[watcher] Copy-trade variables detected in .env — "
                                  f"switching to copy-trade mode (restarting) …")
                            sys.exit(0)  # pm2 restarts; main() will enter copy-trade mode

                        # ── SELL_NETUIDS: any newly added netuid triggers immediate sell ──
                        new_sell = set(env["sell_netuids"]) - self.last_sell_netuids
                        if new_sell:
                            self.last_sell_netuids = set()
                            netuids_to_sell = sorted(new_sell)
                            print(f"\n[watcher] SELL_NETUIDS — {netuids_to_sell} detected, selling now …")
                            # Clear SELL_NETUIDS immediately so a future re-buy of the same
                            # subnet won't auto-sell again.
                            set_key(str(ENV_FILE), "SELL_NETUIDS", "", quote_mode="never")
                            await self._do_sell(subtensor, env, netuids_to_sell)
                        else:
                            self.last_sell_netuids = set(env["sell_netuids"])

                        # ── NETUID buy watcher ────────────────────────────────────────────
                        if env["netuid"] <= 0 or env["amount"] <= 0:
                            print(f"[watcher] .env changed but NETUID={env['netuid']} or "
                                  f"AMOUNT={env['amount']} not valid, skipping.")
                            self.last_netuid = env["netuid"]
                            continue

                        if env["netuid"] == self.last_netuid:
                            if not new_sell:
                                print(f"[watcher] .env changed but NETUID unchanged "
                                      f"({env['netuid']}), skipping.")
                            continue

                        print(f"\n[watcher] NETUID changed: {self.last_netuid} → {env['netuid']}  "
                              f"AMOUNT={env['amount']}  WALLET_HOTKEY={env['wallet_hotkey']}")
                        # Reset to 0 so the same NETUID can trigger again on the next save
                        self.last_netuid = 0
                        # Clear NETUID from .env so bot restarts cleanly and dashboard
                        # shows the field as empty (buy was consumed)
                        set_key(str(ENV_FILE), "NETUID", "", quote_mode="never")
                        await self._do_buy(subtensor, env)

            except asyncio.CancelledError:
                raise
            except Exception as exc:
                print(f"[watcher] Connection lost: {exc} — reconnecting in 2s …")
                await asyncio.sleep(2)

    async def _do_buy(self, subtensor: AsyncSubtensor, env: dict):
        print(f"\n{'='*60}")
        print(f"  BUY  netuid={env['netuid']}  amount={env['amount']} TAO  "
              f"hotkey={env['wallet_hotkey']}  tol={env['price_tolerance_pct']}%")
        print(f"{'='*60}")
        try:
            await buy_now(
                subtensor=subtensor,
                wallet=self.wallet,
                netuid=env["netuid"],
                tao_amount=env["amount"],
                wallet_hotkey_name=env["wallet_hotkey"],
                tip=self.tip,
                tolerance_pct=env["price_tolerance_pct"],
            )
        except Exception as exc:
            print(f"[watcher] Error during buy: {exc}")
            import traceback
            traceback.print_exc()

    async def _do_sell(self, subtensor: AsyncSubtensor, env: dict, netuids: list[int]):
        print(f"\n{'='*60}")
        print(f"  SELL_NETUIDS  netuids={netuids}  (auto-discover hotkeys, full tolerance)")
        print(f"{'='*60}")
        try:
            await sell_all_positions(subtensor=subtensor, wallet=self.wallet,
                                     netuids=netuids, tip=self.tip)
        except Exception as exc:
            print(f"[watcher] Error during sell netuids={netuids}: {exc}")
            import traceback
            traceback.print_exc()



# ── UNSTAKE_ADDRESSES max-speed watcher ───────────────────────────────────────

class _Timing:
    """
    perf_counter marks for a single trigger, so every millisecond between the
    target's tx appearing and our sell being accepted is attributable.

    poll_start → recv   RPC round trip that carried the target's tx to us
    recv       → detect scanning/decoding the response
    detect     → fire   event-loop scheduling delay of the fire task
    fire       → signed presign lookup, or a real signature if we missed
    signed     → submit author_submitExtrinsic round trip
    """

    __slots__ = ("source", "poll_start", "recv", "detect", "fire", "signed", "submitted")

    def __init__(self, source: str, *, poll_start: float, recv: float, detect: float):
        self.source = source
        self.poll_start = poll_start
        self.recv = recv
        self.detect = detect
        self.fire = 0.0
        self.signed = 0.0
        self.submitted = 0.0

    @staticmethod
    def _ms(start: float, end: float) -> str:
        if not start or not end:
            return "-"
        return f"{(end - start) * 1000.0:.1f}"

    def report(self) -> str:
        return (
            f"poll_rtt={self._ms(self.poll_start, self.recv)} "
            f"scan={self._ms(self.recv, self.detect)} "
            f"sched={self._ms(self.detect, self.fire)} "
            f"sign={self._ms(self.fire, self.signed)} "
            f"submit={self._ms(self.signed, self.submitted)} "
            f"DETECT_TO_SELL={self._ms(self.detect, self.submitted)}ms "
            f"RECV_TO_SELL={self._ms(self.recv, self.submitted)}ms"
        )


class UnstakeWatcher:
    """
    Single-purpose hot path: when UNSTAKE_ADDRESSES stake on a subnet where we
    hold alpha, submit a pre-signed remove_stake_full_limit immediately.

    Speed model:
      1) N independent mempool pollers on separate sockets, started at staggered
         offsets and pipelined (next request issued before the last is parsed),
         so a new tx waits at most one poll cycle / N.
      2) substring prefilter on the raw hex before any SCALE decode.
      3) presigned per netuid so the fire path does not sign.
      4) the revealing block is submitted on the socket that just fetched it,
         raced with idle submit sockets.  Pool order is insertion id.
      5) signing and bookkeeping stay off those sockets.
    """

    def __init__(self, wallet: Wallet, network: str, tip: int,
                 unstake_addresses: list[str]):
        self.wallet = wallet
        self.network = network
        self.tip = tip
        self._sell_era_period = SELL_ERA_PERIOD
        # Confirm-path era only in the standing presign set.  Mempool-era variants
        # are learned when we decode a target tx; presigning SELL_ERA_PERIOD for
        # every position every block was ~15 extra signatures that only stalled
        # the block-path submit we actually race on.
        self._base_eras = frozenset({SELL_ERA_CONFIRM_PERIOD})
        # Extra eras worth presigning, learned from target txs we actually decode.
        # Presigning speculative eras costs a signature each, every block, per
        # position — so they are earned by observation rather than guessed.
        self._observed_eras: set[int] = set(SELL_ERA_PRESIGN_PERIODS)
        self._unstake_ids: set[bytes] = set()
        self._unstake_ss58_lower: set[str] = set()
        self._unstake_hex: tuple[str, ...] = ()
        self._env_mtime: float = ENV_FILE.stat().st_mtime if ENV_FILE.exists() else 0.0
        self._load_unstake_addresses(unstake_addresses)
        # netuid → {era_period → raw extrinsic hex}, all bound to _presign_nonce
        self._presigned: dict[int, dict[int, str]] = {}
        self._presign_nonce: int | None = None
        self._presign_block: int = 0
        self._presign_targets_key: tuple = ()
        self._burst_until: float = 0.0
        self._head_rtt: float = 0.0
        self._next_head_at: float = 0.0
        self._head_advanced_at: float = time.monotonic()
        self._presign_task: asyncio.Task | None = None
        self._refresh_task: asyncio.Task | None = None
        self._presign_lock = asyncio.Lock()
        self._sign_traceback_shown = False
        self._last_sign_error: str | None = None
        self._sign_fail_reported: str | None = None
        self._sign_fail_reported_at: float = 0.0
        self._targets: dict[int, list[tuple[str, int]]] = {}
        self._held_netuids: set[int] = set()
        self._current_block: int = 0
        # digest → block first seen; kept across blocks so a tx that stays
        # pending cannot re-trigger and collide with our own in-flight sell.
        self._seen: dict[str, int] = {}
        # digest → block we last logged it, so retried txs don't flood the log.
        self._announced: dict[str, int] = {}
        self._inflight: set[int] = set()
        # netuid → (block fired, monotonic time fired)
        self._fired: dict[int, tuple[int, float]] = {}
        # Strong refs: the loop only weakly references tasks it is not awaiting.
        self._bg_tasks: set[asyncio.Task] = set()
        # Poll pacing + stats.  The detection floor is the gap between successive
        # polls across all pollers, so it is measured rather than assumed.
        self._rtt_avg: float = 0.0
        self._next_poll_at: float = 0.0
        self._cycle_count: int = 0
        self._rtt_sum: float = 0.0
        self._cycle_sum: float = 0.0
        self._rtt_min: float = 0.0
        self._rtt_max: float = 0.0
        self._pending_seen: int = 0
        self._stats_at: float = 0.0
        self._sub_sign: AsyncSubtensor | None = None
        self._sub_submit: AsyncSubtensor | None = None
        self._sub_submits: list[AsyncSubtensor] = []
        self._sub_block: AsyncSubtensor | None = None

    def _load_unstake_addresses(self, unstake_addresses: list[str]) -> None:
        self._unstake_ids.clear()
        self._unstake_ss58_lower.clear()
        for addr in unstake_addresses:
            a = addr.strip()
            if not a:
                continue
            self._unstake_ss58_lower.add(a.lower())
            try:
                from scalecodec.utils.ss58 import ss58_decode
                raw_id = ss58_decode(a)
                if isinstance(raw_id, str):
                    self._unstake_ids.add(bytes.fromhex(raw_id))
                elif isinstance(raw_id, (bytes, bytearray)):
                    self._unstake_ids.add(bytes(raw_id))
            except Exception:
                print(f"[unstake] WARNING: invalid UNSTAKE address {a!r}")
        self._unstake_hex = tuple(a.hex() for a in self._unstake_ids)

    def _is_candidate(self, ext_hex: str) -> bool:
        """Cheap substring gate: the signer AccountId appears verbatim in the hex."""
        for needle in self._unstake_hex:
            if needle in ext_hex:
                return True
        return False

    def _maybe_reload_env(self) -> bool:
        """Reload UNSTAKE_ADDRESSES when .env mtime changes. Returns True if updated."""
        if not ENV_FILE.exists():
            return False
        mtime = ENV_FILE.stat().st_mtime
        if mtime == self._env_mtime:
            return False
        self._env_mtime = mtime
        load_dotenv(dotenv_path=ENV_FILE, override=True)
        prev = set(self._unstake_ss58_lower)
        addresses = [
            a.strip()
            for a in os.getenv("UNSTAKE_ADDRESSES", "").split(",")
            if a.strip()
        ]
        self._load_unstake_addresses(addresses)
        added = self._unstake_ss58_lower - prev
        removed = prev - self._unstake_ss58_lower
        print(f"[unstake] .env changed — watching {len(self._unstake_ids)} trigger address(es)")
        for a in sorted(added):
            print(f"[unstake]   + {a}")
        for a in sorted(removed):
            print(f"[unstake]   - {a}")
        if not self._unstake_ids:
            print("[unstake] WARNING: no valid UNSTAKE_ADDRESSES configured")
        return True

    async def _compose_sell_call(self, subtensor: AsyncSubtensor,
                                 targets: list[tuple[str, int]]):
        """Build remove_stake_full_limit call; skip force_batch when single target."""
        sell_calls = await asyncio.gather(*[
            subtensor.substrate.compose_call(
                call_module="SubtensorModule",
                call_function="remove_stake_full_limit",
                call_params={"hotkey": hk, "netuid": nu, "limit_price": None},
            )
            for hk, nu in targets
        ])
        if len(sell_calls) == 1:
            return sell_calls[0]
        return await subtensor.substrate.compose_call(
            call_module="Utility",
            call_function="force_batch",
            call_params={"calls": list(sell_calls)},
        )

    async def _sell_call(self, netuid: int):
        """
        Composed call for a netuid, built fresh per presign pass.  The era variants
        of one netuid share it — the same reuse the copy-trade watcher already
        relies on — but it is deliberately not cached across passes, since a stale
        or mutated call object here silently disables every sell.
        """
        targets = self._targets.get(netuid)
        if not targets:
            return None
        subtensor = self._sub_sign
        if subtensor is None:
            return None
        return await self._compose_sell_call(subtensor, targets)

    async def _query_positions(self, coldkey_ss58: str) -> list[dict]:
        """
        Stake positions, propagating RPC errors.  `_get_stake_positions` swallows
        failures and returns [], which is indistinguishable from "no stake" — and
        treating a failed query as an empty portfolio silently disables selling.
        """
        from substrateinterface.utils.ss58 import ss58_encode
        subtensor = self._sub_sign
        result = await subtensor.substrate.runtime_call(
            "StakeInfoRuntimeApi", "get_stake_info_for_coldkey", [coldkey_ss58]
        )
        positions: list[dict] = []
        for entry in result.value:
            stake_rao = _unwrap_scale_int(entry["stake"])
            if stake_rao <= 0:
                continue
            raw = entry["hotkey"]
            if isinstance(raw, (tuple, list)) and isinstance(raw[0], (tuple, list)):
                raw = bytes(raw[0])
            else:
                raw = bytes(raw)
            positions.append({
                "hotkey_ss58": ss58_encode(raw, ss58_format=42),
                "netuid": _unwrap_scale_int(entry["netuid"]),
                "stake_rao": stake_rao,
            })
        return positions

    async def _sign_sell_raw(self, call, *, era_period: int, block: int,
                             nonce: int) -> str | None:
        subtensor = self._sub_sign
        if subtensor is None or call is None:
            return None
        try:
            extrinsic = await subtensor.substrate.create_signed_extrinsic(
                call=call,
                keypair=self.wallet.coldkey,
                era={"period": era_period, "current": block},
                tip=self.tip,
                nonce=str(nonce),
            )
            return "0x" + extrinsic.data.data.hex()
        except Exception as exc:
            # Don't log per era: one broken signature is always N broken
            # signatures.  The reason is stashed and reported once per presign
            # pass, so the failure stays visible without flooding the log.
            self._last_sign_error = f"{type(exc).__name__}: {exc}"
            if not self._sign_traceback_shown:
                self._sign_traceback_shown = True
                print(f"[unstake] sign failed era={era_period} anchor=#{block} "
                      f"nonce={nonce}: {self._last_sign_error}")
                import traceback
                traceback.print_exc()
            return None

    async def _refresh_presign(self, block: int) -> None:
        """Re-read the authoritative nonce + positions and rebuild the matrix."""
        subtensor = self._sub_sign
        if subtensor is None:
            return
        coldkey_ss58 = self.wallet.coldkeypub.ss58_address
        async with self._presign_lock:
            try:
                nonce, positions = await asyncio.gather(
                    subtensor.substrate.get_account_nonce(coldkey_ss58),
                    self._query_positions(coldkey_ss58),
                )
            except Exception as exc:
                # Keep the previous targets: a stale target at worst wastes one
                # failed submit, whereas clearing them stops selling entirely.
                print(f"[unstake] presign refresh FAILED ({exc}) — keeping "
                      f"held={sorted(self._held_netuids)} nonce={self._presign_nonce}")
                return

            targets: dict[int, list[tuple[str, int]]] = {}
            for p in positions:
                if p["stake_rao"] <= 0:
                    continue
                targets.setdefault(p["netuid"], []).append(
                    (p["hotkey_ss58"], p["netuid"])
                )
            if self._held_netuids and not targets:
                print(f"[unstake] positions now EMPTY (was "
                      f"{sorted(self._held_netuids)}) — nothing left to sell")
            self._targets = targets
            self._held_netuids = set(targets)

            # A position that vanished was sold, so clear its re-fire guard.
            for netuid in [n for n in self._fired if n not in self._held_netuids]:
                del self._fired[netuid]
            for digest in [d for d, b in self._seen.items()
                           if block - b > SEEN_TTL_BLOCKS]:
                del self._seen[digest]
            for digest in [d for d, b in self._announced.items()
                           if block - b > SEEN_TTL_BLOCKS]:
                del self._announced[digest]

            if self._presign_is_current(block, nonce):
                return
            await self._build_presign(block, nonce)

    def _targets_key(self) -> tuple:
        return tuple(sorted(
            (netuid, tuple(targets)) for netuid, targets in self._targets.items()
        ))

    def _presign_is_current(self, block: int, nonce: int) -> bool:
        """
        True when the existing matrix is still usable, so we can skip re-signing.

        Signatures only go stale for three reasons: the nonce moved, the position
        set changed, or the era window they were anchored in is about to close.
        Re-signing every block regardless burned ~28 signatures per block with
        nothing to show for it, and that CPU/RPC time lands squarely on the poll
        and submit paths we are trying to keep clear.
        """
        if not self._presigned:
            return False
        if self._presign_nonce != nonce:
            return False
        if self._presign_targets_key != self._targets_key():
            return False
        periods = self._era_set()
        if not periods:
            return False
        if SELL_ERA_CONFIRM_PERIOD not in periods:
            return False
        for netuid in self._held_netuids:
            variants = self._presigned.get(netuid)
            if not variants or SELL_ERA_CONFIRM_PERIOD not in variants:
                return False
        # The shortest era dies first; all variants share the anchor block.
        shortest = min(periods)
        anchor = self._presign_block
        death = anchor - (anchor % shortest) + shortest
        return block < death - PRESIGN_RENEW_MARGIN

    async def _refill_presign(self, block: int, nonce: int) -> None:
        async with self._presign_lock:
            # A full refresh may have landed while we waited for the lock; its
            # nonce came from the chain, so don't overwrite it with our guess.
            if nonce != self._presign_nonce:
                return
            await self._build_presign(block, nonce)

    async def _resolve_anchor(self, block: int) -> int | None:
        """
        Highest height at or just below `block` whose hash the signing connection
        can actually resolve.

        Falling back one block is safe: a shorter era window is decided by the
        quantised birth, and one step back at worst costs us the valid_till
        tiebreak for a single block, whereas an unresolvable anchor costs us
        every signature.
        """
        for candidate in (block, block - 1):
            if candidate < 0:
                continue
            try:
                if await self._sub_sign.substrate.get_block_hash(candidate):
                    return candidate
            except Exception as exc:
                self._last_sign_error = f"{type(exc).__name__}: {exc}"
        return None

    async def _build_presign(self, block: int, nonce: int) -> None:
        """Sign every (netuid, era) pair for `nonce`, yielding between signatures."""
        # The era anchor must be a block that already exists: signing resolves it
        # to a block hash and embeds that in the payload, so a future height makes
        # the hash lookup return None and every signature fails.
        #
        # Anchoring at the current head is still the right side of the race.  The
        # target signed their buy at some height <= the head we can see, so their
        # era window starts no later than ours, which means their valid_till is
        # <= ours and they stay ahead of us in the block author's ordering.
        started = time.perf_counter()
        periods = self._era_set()

        # Resolve the anchor before signing anything.  The head was discovered on
        # a different websocket, and behind a load balancer that connection may be
        # a block ahead of the signing one, in which case the hash lookup returns
        # None and signing dies inside the client on `value[0:2]`.  This also
        # warms the client cache that every signature then reads.
        anchor = await self._resolve_anchor(block)
        if anchor is None:
            print(f"[unstake] presign skipped — signing node has not seen "
                  f"#{block} yet, keeping nonce={self._presign_nonce} "
                  f"netuids={sorted(self._presigned)}")
            return

        semaphore = asyncio.Semaphore(PRESIGN_CONCURRENCY)

        async def sign_netuid(netuid: int) -> tuple[int, dict[int, str], int]:
            # Eras stay sequential within a netuid: they share one composed call,
            # and a call object is not known to be safe for concurrent encoding.
            async with semaphore:
                try:
                    call = await self._sell_call(netuid)
                except Exception as exc:
                    self._last_sign_error = f"{type(exc).__name__}: {exc}"
                    return netuid, {}, len(periods)
                if call is None:
                    return netuid, {}, len(periods)
                variants: dict[int, str] = {}
                fails = 0
                for period in periods:
                    raw = await self._sign_sell_raw(
                        call, era_period=period, block=anchor, nonce=nonce,
                    )
                    if raw:
                        variants[period] = raw
                    else:
                        fails += 1
                return netuid, variants, fails

        results = await asyncio.gather(
            *[sign_netuid(netuid) for netuid in list(self._targets)]
        )

        matrix: dict[int, dict[int, str]] = {}
        failed = 0
        for netuid, variants, fails in results:
            failed += fails
            if variants:
                matrix[netuid] = variants

        self._presigned = matrix
        self._presign_nonce = nonce
        # The anchor, not the head: era death is derived from this, so recording
        # a height we did not actually sign against would overstate how long
        # these signatures stay valid.
        self._presign_block = anchor
        self._presign_targets_key = self._targets_key()
        if matrix:
            signatures = sum(len(v) for v in matrix.values())
            print(f"[unstake] presign block=#{anchor} nonce={nonce} "
                  f"netuids={sorted(matrix)} eras={list(periods)} sigs={signatures}"
                  f"{f' failed={failed}' if failed else ''} "
                  f"took={(time.perf_counter() - started) * 1000:.0f}ms")
        elif self._targets:
            self._report_sign_failure(failed)
        else:
            print(f"[unstake] presign block=#{anchor} nonce={nonce} "
                  f"— no positions held, nothing to presign")

    def _era_set(self) -> tuple[int, ...]:
        """Eras to presign. One short era, plus any explicitly configured extras."""
        extra = sorted(self._observed_eras - self._base_eras)
        room = max(0, SELL_ERA_MAX_VARIANTS - len(self._base_eras))
        return tuple(sorted(self._base_eras | set(extra[:room])))

    def _note_target_era(self, period: int | None) -> None:
        """Target era does not change pool order, so it is not added to presign."""
        if period is None:
            return

    def _report_sign_failure(self, failed: int) -> None:
        """
        Held positions but nothing signed — no sell can fire, so this must stay
        visible.  Repeat it only when the reason changes or a minute has passed,
        instead of once per era per netuid per block.
        """
        reason = self._last_sign_error or "unknown"
        now = time.monotonic()
        if (reason == self._sign_fail_reported
                and now - self._sign_fail_reported_at < 60.0):
            return
        self._sign_fail_reported = reason
        self._sign_fail_reported_at = now
        print(f"[unstake] PRESIGN PRODUCED NOTHING — {failed} signature(s) failed "
              f"for held={sorted(self._targets)}: {reason} (sells cannot fire)")

    def _claim_presigned(self, netuid: int) -> tuple[dict[int, str] | None, int, int | None]:
        """
        Take the presigned variants for `netuid`.

        Refill is intentionally *not* started here: it used to run before
        author_submitExtrinsic and routinely stole 50–300ms of event-loop time
        while rivals were already in the pool.
        """
        variants = self._presigned.get(netuid)
        if not variants:
            return None, self._presign_block, None
        self._presigned = {}
        next_nonce: int | None = None
        if self._presign_nonce is not None:
            self._presign_nonce += 1
            next_nonce = self._presign_nonce
        return variants, self._presign_block, next_nonce

    def _spawn_refill(self, block: int, nonce: int) -> None:
        """Best-effort: a refill that can't start now is covered by the next block."""
        if self._presign_task is not None and not self._presign_task.done():
            return
        self._presign_task = asyncio.create_task(
            self._refill_presign(block, nonce), name="unstake-refill",
        )

    def _spawn_refresh(self, block: int, *, delay: float | None = None) -> None:
        """
        Authoritative resync — deferred and coalesced so a block poll never
        schedules presign work ahead of a sell still on the hot path.
        """
        if delay is None:
            delay = PRESIGN_REFRESH_DELAY_SEC
        if self._refresh_task is not None and not self._refresh_task.done():
            self._refresh_task.cancel()

        async def run() -> None:
            try:
                if delay > 0:
                    await asyncio.sleep(delay)
                while self._inflight:
                    await asyncio.sleep(0.001)
                # A shielded buy is about to be revealed. Signing now stalls the
                # loop that has to submit first, and an existing presign is enough
                # for that submit. After a fire the matrix is empty, so the
                # refresh still runs and picks up the spent nonce.
                if time.monotonic() < self._burst_until and self._presigned:
                    return
                await self._refresh_presign(block)
            except asyncio.CancelledError:
                raise

        self._refresh_task = asyncio.create_task(
            run(), name=f"unstake-refresh-{block}",
        )
        self._track(self._refresh_task)

    def _pick_era_period(self, source: str, target_period: int | None) -> int:
        if source == "block":
            # Short era so a sell that misses the next block expires. It does
            # not change insertion order.
            return SELL_ERA_CONFIRM_PERIOD
        if SELL_ERA_MATCH_TARGET and target_period is not None:
            return target_period
        return self._sell_era_period

    @staticmethod
    def _select_variant(variants: dict[int, str], period: int) -> tuple[int, str] | None:
        if not variants:
            return None
        raw = variants.get(period)
        if raw is not None:
            return period, raw
        nearest = min(variants, key=lambda p: (abs(p - period), p))
        return nearest, variants[nearest]

    async def _sign_on_demand(self, netuid: int, period: int) -> tuple[int, str] | None:
        call = await self._sell_call(netuid)
        if call is None:
            return None
        nonce = self._presign_nonce
        if nonce is None:
            subtensor = self._sub_sign
            if subtensor is None:
                return None
            nonce = await subtensor.substrate.get_account_nonce(
                self.wallet.coldkeypub.ss58_address
            )
            self._presign_nonce = nonce
        anchor = await self._resolve_anchor(self._current_block)
        if anchor is None:
            return None
        raw = await self._sign_sell_raw(
            call, era_period=period, block=anchor, nonce=nonce,
        )
        if raw is None:
            return None
        self._presign_nonce = nonce + 1
        return period, raw

    @staticmethod
    def _already_imported(err: object) -> bool:
        text = str(err).lower()
        return "already imported" in text or "already in the pool" in text

    async def _submit_one(self, subtensor: AsyncSubtensor, raw_hex: str,
                          label: str) -> tuple[str, str]:
        resp = await subtensor.substrate.rpc_request(
            "author_submitExtrinsic", [raw_hex],
        )
        if resp.get("error"):
            err = resp["error"]
            if self._already_imported(err):
                return label, extrinsic_hash(raw_hex) or ""
            raise RuntimeError(err)
        result = str(resp.get("result") or "") or extrinsic_hash(raw_hex) or ""
        return label, result

    async def _submit(self, raw_hex: str, *,
                      via: AsyncSubtensor | None = None) -> tuple[str, str]:
        """
        Send one signed extrinsic on every submit socket at once.

        Pool rank is who arrives first. The socket that just returned the
        revealing block is included: that node already has the block, and a
        dedicated submit socket on another backend was the 150ms path.
        """
        sockets: list[tuple[str, AsyncSubtensor]] = []
        if via is not None:
            sockets.append(("head", via))
        for index, sub in enumerate(self._sub_submits):
            if via is not None and sub is via:
                continue
            sockets.append((f"submit-{index}", sub))
        if not sockets and self._sub_submit is not None:
            sockets.append(("submit-0", self._sub_submit))
        if not sockets:
            raise RuntimeError("no submit socket")

        tasks = [
            asyncio.create_task(
                self._submit_one(sub, raw_hex, label),
                name=f"unstake-submit-{label}",
            )
            for label, sub in sockets
        ]
        pending = set(tasks)
        errors: list[BaseException] = []
        try:
            while pending:
                done, pending = await asyncio.wait(
                    pending, return_when=asyncio.FIRST_COMPLETED,
                )
                success: tuple[str, str] | None = None
                for task in done:
                    exc = task.exception()
                    if exc is None:
                        if success is None:
                            success = task.result()
                    elif not self._already_imported(exc):
                        errors.append(exc)
                if success is not None:
                    for rest in pending:
                        rest.add_done_callback(self._log_submit_sibling)
                        self._track(rest)
                    return success
            if errors:
                raise errors[0]
            return "already-imported", extrinsic_hash(raw_hex) or ""
        except asyncio.CancelledError:
            for task in tasks:
                task.cancel()
            raise

    @staticmethod
    def _log_submit_sibling(task: asyncio.Task) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None and not UnstakeWatcher._already_imported(exc):
            print(f"[unstake] submit sibling: {exc}")

    def _track(self, task: asyncio.Task) -> asyncio.Task:
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    def _can_fire(self, netuid: int, *, source: str, verbose: bool = True) -> bool:
        if netuid in self._inflight:
            if verbose:
                print(f"[unstake] SKIP netuid={netuid} src={source} "
                      f"reason=already-in-flight")
            return False
        if netuid not in self._held_netuids:
            if verbose:
                print(f"[unstake] SKIP netuid={netuid} src={source} "
                      f"reason=not-held held={sorted(self._held_netuids) or 'NONE'}")
            return False
        fired = self._fired.get(netuid)
        if fired is not None:
            fired_block, fired_time = fired
            blocks_passed = self._current_block - fired_block
            secs_passed = time.monotonic() - fired_time
            if (blocks_passed < REFIRE_COOLDOWN_BLOCKS
                    and secs_passed < REFIRE_COOLDOWN_BLOCKS * 12.0):
                if verbose:
                    print(f"[unstake] SKIP netuid={netuid} src={source} "
                          f"reason=cooldown fired_at=#{fired_block} "
                          f"now=#{self._current_block} ({secs_passed:.1f}s ago) "
                          f"cooldown={REFIRE_COOLDOWN_BLOCKS} blocks")
                return False
        return True

    def _trigger(self, netuid: int, *, source: str, target_period: int | None,
                 timing: _Timing, verbose: bool = True) -> bool:
        """
        Queue the sell without blocking the caller's scan loop.  Returns True if a
        sell was queued.  Block-path sells use `_confirm_and_fire` instead, which
        awaits submit before anything else runs.
        """
        if not self._can_fire(netuid, source=source, verbose=verbose):
            return False
        self._inflight.add(netuid)
        self._fired[netuid] = (self._current_block, time.monotonic())
        self._track(asyncio.create_task(
            self._fire(netuid, source=source, target_period=target_period,
                       timing=timing),
            name=f"unstake-fire-{netuid}",
        ))
        return True

    async def _fire(self, netuid: int, *, source: str,
                    target_period: int | None, timing: _Timing,
                    via: AsyncSubtensor | None = None) -> None:
        timing.fire = time.perf_counter()
        block = self._current_block
        period = self._pick_era_period(source, target_period)
        refill_block = self._presign_block
        refill_nonce: int | None = None
        try:
            variants, _, refill_nonce = self._claim_presigned(netuid)
            chosen = self._select_variant(variants, period) if variants else None
            presigned = chosen is not None
            if chosen is None:
                chosen = await self._sign_on_demand(netuid, period)
            if chosen is None:
                print(f"[unstake] FIRE ABORTED netuid={netuid} src={source} — "
                      f"no presigned variant and on-demand signing failed: "
                      f"{self._last_sign_error or 'no position'} "
                      f"(nonce={self._presign_nonce})")
                return
            era_used, raw_hex = chosen
            timing.signed = time.perf_counter()
            try:
                via_label, tx_hash = await self._submit(raw_hex, via=via)
            except Exception as exc:
                timing.submitted = time.perf_counter()
                self._fired.pop(netuid, None)
                self._spawn_refresh(block, delay=0.0)
                print(f"[unstake] SUBMIT FAILED netuid={netuid} src={source} "
                      f"{timing.report()}: {exc}")
                return
            timing.submitted = time.perf_counter()
            print(f"[unstake] SOLD netuid={netuid} src={source} "
                  f"era={era_used}{'' if presigned else '(signed)'} "
                  f"target_era={target_period} via={via_label} hash={tx_hash or '?'}")
            print(f"[unstake]   latency {timing.report()}")
            if AUDIT_SELLS and tx_hash:
                self._track(asyncio.create_task(
                    self._audit(
                        netuid=netuid, raw_hex=raw_hex, from_block=block,
                        source=source, era_used=era_used, target_period=target_period,
                    ),
                    name=f"unstake-audit-{netuid}",
                ))
        finally:
            self._inflight.discard(netuid)
            # Block path: presign is rebuilt by the deferred refresh scheduled
            # from `_on_head_block`.  Starting refill here reintroduced the same
            # 300ms presign stall before the next poll could run.
            if refill_nonce is not None and source != "block":
                self._spawn_refill(refill_block, refill_nonce)

    def _scan_pending(self, extrinsics: list, *,
                      poll_start: float, recv: float) -> None:
        """Synchronous so claiming a trigger cannot race across pollers."""
        block = self._current_block
        for ext_hex in extrinsics:
            if not isinstance(ext_hex, str) or not self._is_candidate(ext_hex):
                continue
            account = extract_signer_account_id(ext_hex)
            if account is None or account not in self._unstake_ids:
                continue
            # Do this before anything else can fail or return: even a tx whose
            # netuid we cannot read is proof a buy is about to be revealed.
            self._arm_burst()
            digest = extrinsic_wire_digest(ext_hex)
            if digest is not None and digest in self._seen:
                continue
            # A tx we retry every poll must not be logged every poll: announce it
            # once per block and stay silent in between.
            announce = digest is None or self._announced.get(digest) != block
            era = extract_era(ext_hex)
            target_period = era[0] if era is not None else None
            self._note_target_era(target_period)
            netuids = parse_buy_netuids(ext_hex)
            detect = time.perf_counter()
            # Queue the sells before logging: a blocking stdout write here would
            # otherwise sit between detection and the fire task being scheduled.
            queued = 0
            for netuid in netuids:
                if self._trigger(
                    netuid,
                    source="mempool",
                    target_period=target_period,
                    timing=_Timing("mempool", poll_start=poll_start,
                                   recv=recv, detect=detect),
                    verbose=announce,
                ):
                    queued += 1
            # Only suppress a tx once it has been acted on, or once we know there
            # is nothing to act on.  Marking it seen while a sell was merely
            # blocked (cooldown, in-flight, positions not loaded yet) would hide
            # the tx for SEEN_TTL_BLOCKS and lose the trade outright.
            if digest is not None:
                if queued or not netuids:
                    self._seen[digest] = block
                else:
                    self._announced[digest] = block
            if announce:
                print(f"[unstake] DETECT mempool netuids={netuids} queued={queued} "
                      f"target_era={target_period} "
                      f"poll_rtt={(recv - poll_start) * 1000:.1f}ms "
                      f"scan={(detect - recv) * 1000:.1f}ms")

    def _record_poll(self, rtt: float, cycle: float, pending_count: int) -> None:
        # Pacing is driven by the raw request→response time, never by the paced
        # cycle: feeding the paced value back in makes the spacing self-inflating.
        self._rtt_avg = rtt if not self._rtt_avg else self._rtt_avg * 0.8 + rtt * 0.2
        self._cycle_count += 1
        self._rtt_sum += rtt
        self._cycle_sum += cycle
        self._rtt_min = rtt if not self._rtt_min else min(self._rtt_min, rtt)
        self._rtt_max = max(self._rtt_max, rtt)
        self._pending_seen = pending_count

        now = time.perf_counter()
        if not self._stats_at:
            self._stats_at = now
            return
        if now - self._stats_at < POLL_STATS_SEC:
            return
        count = self._cycle_count
        window = now - self._stats_at
        # Observed gap between consecutive polls across every poller.  This is
        # the real blind spot: how stale a tx can already be when we first see it.
        observed_gap = window / count
        print(f"[unstake] poll rtt avg={self._rtt_sum / count * 1000:.0f}ms "
              f"min={self._rtt_min * 1000:.0f} max={self._rtt_max * 1000:.0f} | "
              f"cycle avg={self._cycle_sum / count * 1000:.0f}ms | "
              f"polls={count} pending={self._pending_seen} | "
              f"target_spacing={self._poll_gap() * 1000:.0f}ms "
              f"actual={observed_gap * 1000:.1f}ms → blind spot ~{observed_gap * 1000:.1f}ms")
        self._stats_at = now
        self._cycle_count = 0
        self._rtt_sum = 0.0
        self._cycle_sum = 0.0
        self._rtt_min = 0.0
        self._rtt_max = 0.0

    def _poll_gap(self) -> float:
        """
        Spacing between consecutive polls across all pollers.  N pollers pipelined
        over an RTT-long round trip sustain N/rtt polls per second, so rtt/N is the
        natural spacing and also the worst-case age of a tx when we first see it.
        """
        rtt = self._rtt_avg or (MEMPOOL_STAGGER_SEC * MEMPOOL_POLLERS)
        return max(rtt / MEMPOOL_POLLERS, MEMPOOL_POLL_SEC)

    async def _await_poll_slot(self) -> None:
        """
        Hand out evenly spaced send slots.  A fixed startup stagger drifts as soon
        as RTTs differ, which lets pollers bunch up and reopens the full-cycle
        blind spot the extra pollers were meant to close.
        """
        loop = asyncio.get_running_loop()
        gap = self._poll_gap()
        now = loop.time()
        slot = max(now, self._next_poll_at)
        self._next_poll_at = slot + gap
        if slot > now:
            await asyncio.sleep(slot - now)

    async def _lag_monitor(self) -> None:
        """
        A blocked event loop delays every poll and every submit equally, so RTT
        spikes alone can't distinguish a slow node from our own CPU work.  This
        sleeps a fixed interval and reports how late it actually woke up.
        """
        interval = 0.05
        loop = asyncio.get_running_loop()
        last_report = 0.0
        worst = 0.0
        while True:
            start = loop.time()
            await asyncio.sleep(interval)
            lag = loop.time() - start - interval
            worst = max(worst, lag)
            if lag < LOOP_LAG_WARN_SEC:
                continue
            now = loop.time()
            if now - last_report < 1.0:
                continue
            last_report = now
            print(f"[unstake] EVENT LOOP STALL {lag * 1000:.0f}ms "
                  f"(worst {worst * 1000:.0f}ms) — our own CPU work is delaying "
                  f"polls and submits")
            worst = 0.0

    async def _mempool_loop(self, subtensor: AsyncSubtensor) -> None:
        def request() -> tuple[float, asyncio.Future]:
            return time.perf_counter(), asyncio.ensure_future(
                subtensor.substrate.rpc_request("author_pendingExtrinsics", [])
            )

        await self._await_poll_slot()
        poll_start, pending = request()
        prev_recv = 0.0
        try:
            while True:
                try:
                    result = await pending
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    print(f"[unstake] mempool error: {exc}")
                    await asyncio.sleep(0.05)
                    poll_start, pending = request()
                    continue
                recv = time.perf_counter()
                extrinsics = result.get("result") or []
                # Scan before issuing the next request: a hit here is the whole
                # point of the loop, and the scan is microseconds against the RTT.
                try:
                    self._scan_pending(extrinsics, poll_start=poll_start, recv=recv)
                except Exception as exc:
                    print(f"[unstake] mempool scan error: {exc}")
                self._record_poll(
                    recv - poll_start,
                    (recv - prev_recv) if prev_recv else (recv - poll_start),
                    len(extrinsics),
                )
                prev_recv = recv
                await self._await_poll_slot()
                poll_start, pending = request()
        finally:
            pending.cancel()

    async def _head_loop(self, subtensor: AsyncSubtensor) -> None:
        """
        Poll the best block itself rather than its hash.

        `chain_getBlock` with no hash returns the head's header *and* its body, so
        the poll that discovers the block is the same poll that delivers the
        extrinsics we have to scan.  Fetching the hash first put a second serial
        round trip on the only path that can still win block N+1.
        """
        def request() -> tuple[float, asyncio.Future]:
            return time.perf_counter(), asyncio.ensure_future(
                subtensor.substrate.rpc_request("chain_getBlock", [])
            )

        await self._await_head_slot()
        poll_start, pending = request()
        try:
            while True:
                try:
                    result = await pending
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    print(f"[unstake] head poll error: {exc}")
                    await asyncio.sleep(0.05)
                    poll_start, pending = request()
                    continue
                recv = time.perf_counter()
                rtt = recv - poll_start
                self._head_rtt = (rtt if not self._head_rtt
                                  else self._head_rtt * 0.8 + rtt * 0.2)
                try:
                    await self._on_head_block(result, poll_start, recv, subtensor)
                except Exception as exc:
                    print(f"[unstake] head scan error: {exc}")
                await self._await_head_slot()
                poll_start, pending = request()
        finally:
            pending.cancel()

    async def _on_head_block(self, resp: dict, poll_start: float, recv: float,
                             via: AsyncSubtensor) -> None:
        """
        Claim a newly seen block, scan it, and submit any sell before presign or
        the next poll gets a turn on the event loop.
        """
        block = (resp.get("result") or {}).get("block") or {}
        header = block.get("header") or {}
        number = _header_number(header)
        if number is None or number <= self._current_block:
            return
        self._current_block = number
        self._head_advanced_at = time.monotonic()
        extrinsics = [e for e in (block.get("extrinsics") or [])
                      if isinstance(e, str)]
        matched = await self._confirm_and_fire(
            extrinsics, number, poll_start, recv, via, header,
        )
        self._spawn_refresh(number, delay=1.0 if matched else None)
        if not matched and CONFIRM_VIA_EVENTS:
            self._track(asyncio.create_task(
                self._confirm_events_by_number(
                    number, poll_start, recv, _block_hash_from_header(header),
                ),
                name=f"unstake-events-{number}",
            ))

    async def _head_monitor(self) -> None:
        """Env reloads and the stalled-head warning, off the hot poll path."""
        warned = False
        while True:
            await asyncio.sleep(1.0)
            self._maybe_reload_env()
            stale = time.monotonic() - self._head_advanced_at
            if stale > 60.0 and not warned:
                warned = True
                print(f"[unstake] *** NO NEW BLOCK FOR {stale:.0f}s — presign "
                      f"and confirm path are stalled at "
                      f"#{self._current_block} ***")
            elif stale <= 60.0:
                warned = False

    def _head_gap(self) -> float:
        """
        Spacing between head polls — the real blind spot before their buy becomes
        readable.

        A single sequential poller can never poll faster than its own round trip
        no matter how short the sleep, which is why `head_gap=4ms` was really
        ~rtt+4ms.  With N pipelined pollers the floor is rtt/N instead.
        """
        desired = (HEAD_POLL_BURST_SEC if time.monotonic() < self._burst_until
                   else HEAD_POLL_SEC)
        rtt = self._head_rtt or (HEAD_POLL_SEC * HEAD_POLLERS)
        return max(desired, rtt / HEAD_POLLERS)

    async def _await_head_slot(self) -> None:
        loop = asyncio.get_running_loop()
        gap = self._head_gap()
        now = loop.time()
        slot = max(now, self._next_head_at)
        self._next_head_at = slot + gap
        if slot > now:
            await asyncio.sleep(slot - now)

    def _arm_burst(self) -> None:
        """
        Called when a target tx is seen in the pool.  Shielded or not, the block
        that reveals it is imminent, and every millisecond of head-poll spacing
        is dead time handed to the rival bots racing us into the next block.
        """
        until = time.monotonic() + HEAD_BURST_WINDOW_SEC
        if until > self._burst_until:
            self._burst_until = until

    async def _confirm_events_by_number(self, block_number: int,
                                        poll_start: float, recv: float,
                                        block_hash: str | None = None) -> None:
        """Events fallback. Prefer the hash of the header this process already saw."""
        if not block_hash:
            try:
                block_hash = await self._sub_block.substrate.get_block_hash(
                    block_number,
                )
            except Exception as exc:
                print(f"[unstake] block #{block_number} hash error: {exc}")
                return
        if block_hash:
            await self._confirm_events(block_hash, block_number, poll_start, recv)

    async def _block_extrinsics(self, block_hash: str) -> list[str]:
        subtensor = self._sub_block
        resp = await subtensor.substrate.rpc_request("chain_getBlock", [block_hash])
        block = (resp.get("result") or {}).get("block") or {}
        return [e for e in (block.get("extrinsics") or []) if isinstance(e, str)]

    def _is_target_coldkey(self, coldkey: str) -> bool:
        if coldkey.lower() in self._unstake_ss58_lower:
            return True
        try:
            from scalecodec.utils.ss58 import ss58_decode
            raw_id = ss58_decode(coldkey)
            if isinstance(raw_id, str):
                return bytes.fromhex(raw_id) in self._unstake_ids
            if isinstance(raw_id, (bytes, bytearray)):
                return bytes(raw_id) in self._unstake_ids
        except Exception:
            return False
        return False

    def _stake_added_from_decoded(self, events) -> set[tuple[int, int]]:
        executed: set[tuple[int, int]] = set()
        for event in events:
            try:
                ev = event.value if hasattr(event, "value") else event
                if ev.get("module_id") != "SubtensorModule":
                    continue
                if ev.get("event_id") != "StakeAdded":
                    continue
                idx = ev.get("extrinsic_idx")
                if idx is None:
                    continue
                attrs = ev.get("attributes", [])
                if isinstance(attrs, dict):
                    coldkey = str(attrs.get("coldkey", ""))
                    netuid = attrs.get("netuid") or attrs.get("netuid_id")
                elif isinstance(attrs, (list, tuple)) and len(attrs) >= 5:
                    coldkey = str(attrs[0])
                    netuid = attrs[4]
                else:
                    continue
                netuid = int(netuid)
                if netuid < 0 or not self._is_target_coldkey(coldkey):
                    continue
                executed.add((int(idx), netuid))
            except Exception:
                continue
        return executed

    async def _raw_system_events(self, subtensor: AsyncSubtensor,
                                 block_hash: str) -> bytes | None:
        raw = await subtensor.substrate.rpc_request(
            "state_getStorage", [_SYSTEM_EVENTS_KEY, block_hash],
        )
        blob = raw.get("result") if isinstance(raw, dict) else None
        if not isinstance(blob, str) or len(blob) <= 2:
            return None
        return bytes.fromhex(blob[2:] if blob.startswith("0x") else blob)

    async def _executed_buys(self, block_number: int, header: dict,
                             via: AsyncSubtensor) -> set[tuple[int, int]] | None:
        """
        (extrinsic index, netuid) pairs where a watched address's buy actually
        executed. None means the events could not be read, so the caller must
        not sell: a failed buy is still present in the block body.

        The hash is taken from the header the head poller already returned, and
        the events are read on that same socket. A different socket often has
        not imported the block yet and answers with an empty hash.
        """
        block_hash = _block_hash_from_header(header)
        sockets: list[AsyncSubtensor] = []
        for subtensor in (via, self._sub_block):
            if subtensor is not None and subtensor not in sockets:
                sockets.append(subtensor)
        if not sockets:
            return None
        last_error: Exception | None = None
        for attempt in range(3):
            for subtensor in sockets:
                try:
                    if not block_hash:
                        block_hash = await subtensor.substrate.get_block_hash(
                            block_number,
                        )
                    if not block_hash:
                        continue
                    data = await self._raw_system_events(subtensor, block_hash)
                    if data is None:
                        continue
                    return _stake_added_pairs(data, self._unstake_ids)
                except Exception as exc:
                    last_error = exc
            await asyncio.sleep(0.012 * (attempt + 1))
        # Raw storage was not readable. Full decode is slow, so it is only the
        # backstop after the retries above.
        for subtensor in sockets:
            try:
                if not block_hash:
                    block_hash = await subtensor.substrate.get_block_hash(
                        block_number,
                    )
                if not block_hash:
                    continue
                events = await subtensor.substrate.get_events(block_hash)
                print(f"[unstake] block #{block_number} events decoded "
                      f"(raw storage unavailable)")
                return self._stake_added_from_decoded(events)
            except Exception as exc:
                last_error = exc
        print(f"[unstake] block #{block_number} events error: {last_error}")
        return None

    async def _confirm_and_fire(self, extrinsics: list[str], block_number: int,
                                head_start: float, head_recv: float,
                                via: AsyncSubtensor, header: dict) -> bool:
        """
        Block confirm path: sell only after StakeAdded.

        The buy call stays in the block body when the extrinsic fails, so
        firing on the call alone sells into a buy that did not execute.
        """
        pending: list[tuple[int, list[int], float]] = []
        for index, ext_hex in enumerate(extrinsics):
            if not self._is_candidate(ext_hex):
                continue
            account = extract_signer_account_id(ext_hex)
            if account is None or account not in self._unstake_ids:
                continue
            netuids = parse_buy_netuids(ext_hex)
            if not netuids:
                continue
            pending.append((index, netuids, time.perf_counter()))
        if not pending:
            return False

        events_at = time.perf_counter()
        executed = await self._executed_buys(block_number, header, via)
        events_ms = (time.perf_counter() - events_at) * 1000.0
        if executed is None:
            described = [(index, netuids) for index, netuids, _ in pending]
            print(f"[unstake] SKIP block #{block_number} buys={described} "
                  f"reason=execution-unconfirmed events={events_ms:.0f}ms")
            return False

        matched = False
        for index, netuids, detect in pending:
            live = [netuid for netuid in netuids if (index, netuid) in executed]
            if not live:
                print(f"[unstake] SKIP block #{block_number} idx={index} "
                      f"netuids={netuids} reason=buy-failed "
                      f"events={events_ms:.0f}ms")
                continue
            for netuid in live:
                if not self._can_fire(netuid, source="block", verbose=True):
                    continue
                self._inflight.add(netuid)
                self._fired[netuid] = (self._current_block, time.monotonic())
                timing = _Timing("block", poll_start=head_start,
                                 recv=head_recv, detect=detect)
                await self._fire(
                    netuid, source="block", target_period=None, timing=timing,
                    via=via,
                )
            matched = True
            print(f"[unstake] DETECT block #{block_number} netuids={live} "
                  f"body_rtt={(head_recv - head_start) * 1000:.1f}ms "
                  f"scan={(detect - head_recv) * 1000:.1f}ms "
                  f"events={events_ms:.0f}ms "
                  f"head_gap={self._head_gap() * 1000:.0f}ms")
        return matched

    async def _confirm_events(self, block_hash: str, block_number: int,
                              head_start: float, head_recv: float) -> None:
        """Backstop for buys the body scan can't decode (e.g. MEV-shield wrapped)."""
        subtensor = self._sub_block
        try:
            events = await subtensor.substrate.get_events(block_hash)
        except Exception as exc:
            print(f"[unstake] block #{block_number} events error: {exc}")
            return

        for event in events:
            try:
                ev = event.value if hasattr(event, "value") else event
                if ev.get("module_id") != "SubtensorModule":
                    continue
                if ev.get("event_id") != "StakeAdded":
                    continue
                attrs = ev.get("attributes", [])
                if isinstance(attrs, dict):
                    coldkey = str(attrs.get("coldkey", ""))
                    netuid = attrs.get("netuid") or attrs.get("netuid_id")
                elif isinstance(attrs, (list, tuple)) and len(attrs) >= 5:
                    coldkey = str(attrs[0])
                    netuid = attrs[4]
                else:
                    continue
                try:
                    netuid = int(netuid)
                except (ValueError, TypeError):
                    continue
                if netuid < 0 or netuid not in self._held_netuids:
                    continue
                matched = coldkey.lower() in self._unstake_ss58_lower
                if not matched:
                    try:
                        from scalecodec.utils.ss58 import ss58_decode
                        raw_id = ss58_decode(coldkey)
                        if isinstance(raw_id, str):
                            matched = bytes.fromhex(raw_id) in self._unstake_ids
                        elif isinstance(raw_id, (bytes, bytearray)):
                            matched = bytes(raw_id) in self._unstake_ids
                    except Exception:
                        pass
                if not matched:
                    continue
                detect = time.perf_counter()
                self._trigger(
                    netuid, source="event", target_period=None,
                    timing=_Timing("event", poll_start=head_start,
                                   recv=head_recv, detect=detect),
                )
                print(f"[unstake] DETECT event #{block_number} netuid={netuid} "
                      f"head_rtt={(head_recv - head_start) * 1000:.1f}ms "
                      f"events={(detect - head_recv) * 1000:.1f}ms")
            except Exception:
                pass

    async def _audit(self, *, netuid: int, raw_hex: str, from_block: int,
                     source: str, era_used: int, target_period: int | None) -> None:
        """
        Report where our sell actually landed relative to the trigger buy.  This
        is the only measurement that reflects profit: latency decides nothing once
        we comfortably make the block, position within the block decides
        everything.
        """
        our_hash = extrinsic_hash(raw_hex)
        if our_hash is None:
            print(f"[unstake] audit netuid={netuid} skipped — could not hash our tx")
            return
        await asyncio.sleep(AUDIT_DELAY_SEC)
        subtensor = self._sub_block
        errors: list[str] = []
        for block_number in range(from_block, from_block + 3):
            try:
                block_hash = await subtensor.substrate.get_block_hash(block_number)
                extrinsics = await self._block_extrinsics(block_hash)
            except Exception as exc:
                errors.append(f"#{block_number}: {type(exc).__name__}: {exc}")
                continue
            our_index: int | None = None
            buy_index: int | None = None
            # Every other sell of this netuid in the block is a bot we are racing:
            # our rank among them, not our absolute index, is what decides price.
            # Rank is pool arrival order. tip and era are logged so a later read
            # does not mistake them for the sort key.
            rival_indexes: list[int] = []
            rival_meta: list[str] = []
            for index, ext_hex in enumerate(extrinsics):
                if extrinsic_hash(ext_hex) == our_hash:
                    our_index = index
                    continue
                if any(not is_buy and nu in (netuid, None)
                       for is_buy, nu in parse_stake_calls(ext_hex)):
                    rival_indexes.append(index)
                    meta = extract_fee_meta(ext_hex)
                    if meta is None:
                        rival_meta.append(f"@{index}:unparsed")
                    else:
                        rival_meta.append(
                            f"@{index}:tip={meta[0]} era={meta[1]}"
                        )
                if not self._is_candidate(ext_hex):
                    continue
                account = extract_signer_account_id(ext_hex)
                if (account is not None and account in self._unstake_ids
                        and parse_buy_netuids(ext_hex)):
                    buy_index = index
            if our_index is None and buy_index is None:
                continue
            rank = ""
            if our_index is not None:
                ahead = sum(1 for i in rival_indexes if i < our_index)
                rank = f" sell_rank={ahead + 1}/{len(rival_indexes) + 1}"
            print(f"[unstake] audit #{block_number} netuid={netuid} src={source} "
                  f"era={era_used} target_era={target_period} "
                  f"sell_index={our_index} buy_index={buy_index} "
                  f"of {len(extrinsics)} extrinsics"
                  f"{rank} rival_sells={len(rival_indexes)}")
            if rival_meta:
                print(f"[unstake]   ours: tip={self.tip} era={era_used}  "
                      f"rivals: {', '.join(rival_meta)}")
            if our_index is not None:
                return
        print(f"[unstake] audit netuid={netuid} src={source} era={era_used} "
              f"SELL NOT FOUND in #{from_block}..#{from_block + 2} — it never "
              f"landed on chain"
              + (f" (errors: {'; '.join(errors)})" if errors else ""))

    async def run(self) -> None:
        print(f"[unstake] MAX-SPEED mode — {len(self._unstake_ids)} trigger address(es)")
        for addr in os.getenv("UNSTAKE_ADDRESSES", "").split(","):
            a = addr.strip()
            if a:
                print(f"[unstake]   {a}")
        print(f"[unstake] RPC: {self.network}  tip={self.tip} RAO")
        print(f"[unstake] pollers={MEMPOOL_POLLERS} (spacing auto = rtt/{MEMPOOL_POLLERS}, "
              f"seed={MEMPOOL_STAGGER_SEC}s) stats every {POLL_STATS_SEC}s")
        print(f"[unstake] era presign={list(self._era_set())} (learns observed) "
              f"match_target={SELL_ERA_MATCH_TARGET} "
              f"confirm={SELL_ERA_CONFIRM_PERIOD} default={self._sell_era_period}")
        print(f"[unstake] presign concurrency={PRESIGN_CONCURRENCY} "
              f"renew_margin={PRESIGN_RENEW_MARGIN} "
              f"max_era_variants={SELL_ERA_MAX_VARIANTS}")
        print(f"[unstake] confirm: block body always, events fallback="
              f"{'ON' if CONFIRM_VIA_EVENTS else 'OFF'}")
        print(f"[unstake] head pollers={HEAD_POLLERS} on chain_getBlock (body in "
              f"one round trip), spacing floor = rtt/{HEAD_POLLERS}")
        print(f"[unstake] submit fanout={SUBMIT_FANOUT} plus the head socket "
              f"that saw the block — pool order is arrival")
        print(f"[unstake] head spacing target={HEAD_POLL_SEC * 1000:.0f}ms → "
              f"{HEAD_POLL_BURST_SEC * 1000:.0f}ms for "
              f"{HEAD_BURST_WINDOW_SEC:.0f}s after a target tx is seen pending\n")

        async with contextlib.AsyncExitStack() as stack:
            async def connect() -> AsyncSubtensor:
                return await stack.enter_async_context(
                    AsyncSubtensor(network=self.network)
                )

            # Separate sockets so a signing or bookkeeping round trip can never
            # sit in front of a submit on the same connection.
            self._sub_sign = await connect()
            self._sub_submits = [await connect() for _ in range(SUBMIT_FANOUT)]
            self._sub_submit = self._sub_submits[0]
            self._sub_block = await connect()
            poller_subs = [await connect() for _ in range(MEMPOOL_POLLERS)]
            head_subs = [await connect() for _ in range(HEAD_POLLERS)]

            self._current_block = await self._sub_block.get_current_block()
            await self._refresh_presign(self._current_block)

            # Fail loudly at startup rather than silently declining every trigger
            # later: no positions or no presign means no sell can ever fire.
            if not self._held_netuids:
                print("[unstake] *** NO STAKE POSITIONS FOUND — every trigger "
                      "will be skipped. Check WALLET_NAME / coldkey and that "
                      "this wallet actually holds alpha. ***")
            elif not self._presigned:
                print("[unstake] *** POSITIONS HELD BUT NOTHING PRESIGNED — "
                      "signing is broken, sells will not fire. ***")
            else:
                print(f"[unstake] ready — holding {sorted(self._held_netuids)}, "
                      f"presigned {sorted(self._presigned)}\n")

            tasks = [
                asyncio.create_task(self._head_monitor(), name="unstake-head-mon"),
                asyncio.create_task(self._lag_monitor(), name="unstake-lag"),
            ]
            for index, sub in enumerate(head_subs):
                tasks.append(asyncio.create_task(
                    self._head_loop(sub), name=f"unstake-head-{index}",
                ))
            for index, sub in enumerate(poller_subs):
                tasks.append(asyncio.create_task(
                    self._mempool_loop(sub), name=f"unstake-mempool-{index}",
                ))
            try:
                await asyncio.gather(*tasks)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)


# ── Copy-trade watcher ─────────────────────────────────────────────────────────

# Extrinsic call names (lowercase) that signal a buy or sell of alpha tokens.
_BUY_FNS  = {"add_stake", "add_stake_limit"}
_SELL_FNS = {
    "remove_stake",
    "remove_stake_limit",
    # Full-unstake variants commonly used by bots/UIs.
    "remove_stake_full",
    "remove_stake_full_limit",
    # SDK helpers / older names seen in wrapped calls.
    "unstake_all",
}


def _extrinsic_signer(ext) -> str | None:
    """Return the ss58 address that signed the extrinsic, or None."""
    try:
        # ext.value is a dict for decoded extrinsics
        v = ext.value if isinstance(ext.value, dict) else {}
        addr = v.get("address")
        if not addr:
            # fallback: some versions nest under "signed_by" or "signature"
            sig = v.get("signature") or {}
            addr = sig.get("address") or sig.get("signer")
        return addr
    except Exception:
        return None


def _extract_ss58(value) -> str | None:
    """
    Normalise a hotkey/address value that may come in several forms:
      - plain ss58 string: "5Abc..."
      - AccountId hex dict: {"AccountId": "0xdeadbeef..."}
      - raw hex string: "0xdeadbeef..."
    Returns a clean ss58 string, or None if it can't be resolved.
    """
    if not value:
        return None
    if isinstance(value, str):
        if value.startswith("0x"):
            # raw hex AccountId — convert to ss58
            try:
                from scalecodec.utils.ss58 import ss58_encode
                return ss58_encode(bytes.fromhex(value[2:]), ss58_format=42)
            except Exception:
                return None
        return value  # already ss58
    if isinstance(value, dict):
        # e.g. {"AccountId": "0x..."} or {"Id": "5Abc..."}
        inner = next(iter(value.values()), None)
        return _extract_ss58(inner)
    return None


def _extrinsic_call_info(ext) -> tuple[str, str, dict] | None:
    """
    Return (module, function, params) for a decoded extrinsic, or None.
    Handles both plain calls and force_batch / batch wrappers.
    """
    try:
        call = ext.value.get("call") or {}
        module   = call.get("call_module", "")
        function = call.get("call_function", "")
        params_list = call.get("call_args") or []
        params = {p["name"]: p["value"] for p in params_list if isinstance(p, dict)}
        return module, function, params
    except Exception:
        return None


def _unwrap_batch_calls(ext) -> list[tuple[str, str, dict]]:
    """
    Return a flat list of (module, function, params) tuples from an extrinsic.
    Unwraps force_batch / batch / batch_all wrappers one level deep.
    """
    info = _extrinsic_call_info(ext)
    if info is None:
        return []
    module, function, params = info
    if function in ("force_batch", "batch", "batch_all"):
        calls = params.get("calls") or []
        results = []
        for c in calls:
            try:
                if not isinstance(c, dict):
                    continue
                # Inner batch calls may be raw dicts with "call_module" / "call_function"
                # directly, or nested under a "call" key — handle both.
                inner = c.get("call") or c
                m = inner.get("call_module", "")
                f = inner.get("call_function", "")
                p_list = inner.get("call_args") or []
                p = {x["name"]: x["value"] for x in p_list if isinstance(x, dict) and "name" in x}
                results.append((m, f, p))
            except Exception:
                pass
        return results
    return [(module, function, params)]


class CopyTradeWatcher:
    """
    Subscribes to every new block and scans extrinsics.
    When a watched address buys alpha, this bot buys the same subnet.
    When they unstake and WATCH_MIRROR_SELL is true, this bot unstakes
    our alpha on that subnet.
    """

    def __init__(self, wallet: Wallet, network: str, tip: int,
                 amount: float, watch_mirror_sell: bool, watch_addresses: list[str],
                 unstake_addresses: list[str], stake_addresses: list[str], stake_amount: float):
        self.wallet          = wallet
        self.network         = network
        self.tip             = tip
        self.amount          = amount
        self.copy_trade_amount = float(os.getenv("COPY_TRADE_AMOUNT", str(amount)))
        self.watch_mirror_sell = watch_mirror_sell
        self.watch_addresses = set(addr.lower() for addr in watch_addresses)
        self.unstake_addresses  = set(addr.lower() for addr in unstake_addresses)
        self.stake_addresses    = set(addr.lower() for addr in stake_addresses)
        self._watch_ids = _account_id_set(self.watch_addresses)
        self._unstake_ids = _account_id_set(self.unstake_addresses)
        self._stake_ids = _account_id_set(self.stake_addresses)
        self.stake_amount       = stake_amount
        # Track tx hashes already acted on — prevents double-firing if the same
        # pending tx is seen across multiple mempool polls before it's mined.
        self._seen_mempool: set[str] = set()
        # Block-level cooldown for sells; buys use _buy_cooldown_blocks (0 = off).
        self._recent: dict[int, int] = {}        # netuid → last_block we copied a buy (for cooldown check)
        self._recent_sell: dict[int, int] = {}   # netuid → last_block_sold
        # Copy-buy: no cooldown — follow WATCH_ADDRESSES every time they buy a subnet.
        self._buy_cooldown_blocks = 0
        self._sell_cooldown_blocks = SELL_COOLDOWN_BLOCKS
        self._sell_era_period = SELL_ERA_PERIOD
        # Per-block-window tracking of what was already triggered via mempool.
        # The block-scanner fallback checks these first and skips if the
        # mempool already handled the trigger.  Cleared on every new block.
        # This ensures: if MEV-protection hides a tx from the mempool,
        # the block scanner still fires; if the mempool saw it first,
        # the block scanner silently skips.
        self._mempool_done_buys: set[int] = set()   # netuids bought via mempool
        self._mempool_done_sells: set[int] = set()  # netuids sold  via mempool
        # Manual sell-netuid tracking
        env0 = reload_env()
        self._last_sell_netuids: set[int] = set(env0["sell_netuids"])
        # Manual buy-netuid tracking (NETUID watcher in copy-trade mode)
        # Always start at 0 — the .env poll fires on mtime change only, so any
        # NETUID written from the dashboard will always be treated as a new trigger.
        self._last_manual_netuid: int = 0
        # .env mtime — check every loop iteration (0.1s) for SELL_NETUIDS / UNSTAKE_ADDRESSES / STAKE_ADDRESSES
        self._env_mtime: float = ENV_FILE.stat().st_mtime if ENV_FILE.exists() else 0.0
        # ── Pre-sign cache ──────────────────────────────────────────────────
        # Every block we background-refresh stake positions and pre-sign a tip
        # ladder per netuid.  Hot path submits cached extrinsic with no resign.
        # netuid → {tip_rao → signed extrinsic}
        self._presigned_sells: dict[int, dict[int, object]] = {}
        self._presigned_batch: object | None = None     # all positions in one tx
        self._pos_cache: list[dict] = []                # last known stake positions
        self._pos_cache_block: int  = 0
        self._cached_nonce: int | None = None
        self._sell_inflight: set[int] = set()
        self._presign_lock = asyncio.Lock()
        self._wallet_hotkey_name = os.getenv("WALLET_HOTKEY", DEFAULT_WALLET_HOTKEY)

    def _schedule_sell(self, subtensor: AsyncSubtensor,
                       netuids: list[int], block_number: int) -> None:
        """Fire sell without blocking the mempool scan loop."""
        if not netuids:
            return
        if len(netuids) == 1:
            asyncio.create_task(
                self._do_sell_task(subtensor, netuids[0], block_number),
                name=f"sell-{netuids[0]}",
            )
        else:
            asyncio.create_task(
                self._do_sell_batch_task(subtensor, netuids, block_number),
                name=f"sell-batch-{','.join(map(str, netuids))}",
            )

    async def _do_sell_task(self, subtensor: AsyncSubtensor,
                            netuid: int, block_number: int) -> None:
        try:
            await self._do_sell(subtensor, netuid, block_number)
        except Exception as exc:
            print(f"[copy] SELL task error netuid={netuid}: {exc}")

    async def _do_sell_batch_task(self, subtensor: AsyncSubtensor,
                                  netuids: list[int], block_number: int) -> None:
        try:
            await self._do_sell_batch(subtensor, netuids, block_number)
        except Exception as exc:
            print(f"[copy] SELL batch task error netuids={netuids}: {exc}")

    async def _compose_sell_call(self, subtensor: AsyncSubtensor,
                                 targets: list[tuple[str, int]]):
        sell_calls = await asyncio.gather(*[
            subtensor.substrate.compose_call(
                call_module="SubtensorModule",
                call_function="remove_stake_full_limit",
                call_params={"hotkey": hk, "netuid": nu, "limit_price": None},
            )
            for hk, nu in targets
        ])
        if len(sell_calls) == 1:
            return sell_calls[0]
        return await subtensor.substrate.compose_call(
            call_module="Utility",
            call_function="force_batch",
            call_params={"calls": list(sell_calls)},
        )

    async def _refresh_and_presign(self, subtensor: AsyncSubtensor, current_block: int):
        """
        Background task: fetch stake positions + nonce, then pre-sign a tip
        ladder of sell extrinsics for every netuid where we hold stake.
        """
        coldkey_ss58 = self.wallet.coldkeypub.ss58_address
        async with self._presign_lock:
            if current_block <= self._pos_cache_block:
                return
            try:
                nonce, positions = await asyncio.gather(
                    subtensor.substrate.get_account_nonce(coldkey_ss58),
                    _get_stake_positions(subtensor, coldkey_ss58),
                )
                self._pos_cache       = positions
                self._pos_cache_block = current_block
                self._cached_nonce    = nonce

                netuid_to_targets: dict[int, list[tuple[str, int]]] = {}
                all_targets: list[tuple[str, int]] = []
                for p in positions:
                    if p["stake_rao"] <= 0:
                        continue
                    netuid_to_targets.setdefault(p["netuid"], []).append(
                        (p["hotkey_ss58"], p["netuid"])
                    )
                    all_targets.append((p["hotkey_ss58"], p["netuid"]))

                new_presigned: dict[int, dict[int, object]] = {}
                new_batch: object | None = None
                for netuid, targets in netuid_to_targets.items():
                    ladder: dict[int, object] = {}
                    try:
                        call = await self._compose_sell_call(subtensor, targets)
                        for mult in _TIP_LADDER_MULTS:
                            tip = self.tip * mult
                            try:
                                ladder[tip] = await subtensor.substrate.create_signed_extrinsic(
                                    call=call,
                                    keypair=self.wallet.coldkey,
                                    era={"period": self._sell_era_period,
                                         "current": current_block},
                                    tip=tip,
                                    nonce=str(nonce),
                                )
                            except Exception as e:
                                print(f"[presign] netuid={netuid} tip={tip} failed: {e}")
                    except Exception as e:
                        print(f"[presign] netuid={netuid} compose failed: {e}")
                    if ladder:
                        new_presigned[netuid] = ladder

                if all_targets:
                    try:
                        call = await self._compose_sell_call(subtensor, all_targets)
                        new_batch = await subtensor.substrate.create_signed_extrinsic(
                            call=call,
                            keypair=self.wallet.coldkey,
                            era={"period": self._sell_era_period, "current": current_block},
                            tip=self.tip,
                            nonce=str(nonce),
                        )
                    except Exception as e:
                        print(f"[presign] batch sign failed: {e}")

                self._presigned_sells = new_presigned
                self._presigned_batch = new_batch
                if new_presigned:
                    print(f"[presign] block=#{current_block}  "
                          f"netuids={sorted(new_presigned)}  nonce={nonce}")
            except Exception as exc:
                print(f"[presign] refresh failed: {exc}")

    def _refresh_config(self) -> tuple[set[int], int | None]:
        """
        Reload hot config from .env without stopping the watcher.
        Returns (new_sell_netuids, new_manual_netuid_or_None).
        new_manual_netuid is set when NETUID changes to a positive value.
        """
        load_dotenv(dotenv_path=ENV_FILE, override=True)
        try:
            self.amount = float(os.getenv("AMOUNT", str(self.amount)))
        except (ValueError, TypeError):
            pass
        try:
            self.copy_trade_amount = float(os.getenv("COPY_TRADE_AMOUNT", str(self.copy_trade_amount)))
        except (ValueError, TypeError):
            pass
        self.watch_mirror_sell = _env_watch_mirror_sell()
        self.watch_addresses = set(
            a.strip().lower()
            for a in os.getenv("WATCH_ADDRESSES", "").split(",")
            if a.strip()
        )
        self.unstake_addresses = set(
            a.strip().lower()
            for a in os.getenv("UNSTAKE_ADDRESSES", "").split(",")
            if a.strip()
        )
        self.stake_addresses = set(
            a.strip().lower()
            for a in os.getenv("STAKE_ADDRESSES", "").split(",")
            if a.strip()
        )
        self._watch_ids = _account_id_set(self.watch_addresses)
        self._unstake_ids = _account_id_set(self.unstake_addresses)
        self._stake_ids = _account_id_set(self.stake_addresses)
        try:
            self.stake_amount = float(os.getenv("STAKE_AMOUNT", str(self.stake_amount)) or "0")
        except (ValueError, TypeError):
            pass
        current_sell_netuids: set[int] = set()
        for x in os.getenv("SELL_NETUIDS", "").split(","):
            x = x.strip()
            if x.isdigit():
                current_sell_netuids.add(int(x))
        new_netuids = current_sell_netuids - self._last_sell_netuids
        self._last_sell_netuids = current_sell_netuids

        # Manual buy: detect NETUID change
        try:
            current_netuid = int(os.getenv("NETUID", "0"))
        except (ValueError, TypeError):
            current_netuid = 0
        new_manual_netuid: int | None = None
        if current_netuid > 0 and current_netuid != self._last_manual_netuid:
            new_manual_netuid = current_netuid
        self._last_manual_netuid = current_netuid

        return new_netuids, new_manual_netuid

    async def run(self):
        print(f"[copy] Copy-trade watcher starting on network={self.network}")
        print(f"[copy] Watching {len(self.watch_addresses)} BUY address(es):")
        for a in self.watch_addresses:
            print(f"[copy]   {a}")
        if self.unstake_addresses:
            print(f"[copy] Watching {len(self.unstake_addresses)} UNSTAKE-trigger address(es):")
            for a in self.unstake_addresses:
                print(f"[copy]   {a}")
        if self.stake_addresses:
            print(f"[copy] Watching {len(self.stake_addresses)} STAKE-trigger address(es):")
            for a in self.stake_addresses:
                print(f"[copy]   {a}")
        print(f"[copy] AMOUNT={self.amount} TAO  WATCH_MIRROR_SELL={self.watch_mirror_sell}")
        print(f"[copy] SELL_COOLDOWN_BLOCKS={self._sell_cooldown_blocks}  "
              f"SELL_ERA_PERIOD={self._sell_era_period}")
        print(f"[copy] RPC endpoint : {self.network}")
        print(f"[copy] MEMPOOL_POLL_SEC={MEMPOOL_POLL_SEC}")
        print(f"[copy] Mode: MEMPOOL wire (same-block) + block fallback\n")

        async with AsyncSubtensor(network=self.network) as subtensor:
            last_block = await subtensor.get_current_block()
            last_head_hash: str | None = None
            # Pre-sign sell extrinsics immediately so the first trigger is fast
            await self._refresh_and_presign(subtensor, last_block)
            while True:
                try:
                    # ── Parallel fetch: raw mempool hex + block head ────────────
                    # author_pendingExtrinsics + wire parse is much faster than
                    # retrieve_pending_extrinsics (full metadata decode).
                    fetch_results = await asyncio.gather(
                        subtensor.substrate.rpc_request("author_pendingExtrinsics", []),
                        subtensor.substrate.get_chain_head(),
                        return_exceptions=True,
                    )
                    pending_result = (
                        fetch_results[0]
                        if not isinstance(fetch_results[0], Exception)
                        else {}
                    )
                    pending_hexes = [
                        h for h in (pending_result.get("result") or [])
                        if isinstance(h, str)
                    ]
                    head_hash = (
                        fetch_results[1]
                        if not isinstance(fetch_results[1], Exception)
                        else None
                    )

                    if head_hash:
                        if head_hash == last_head_hash:
                            current_block = last_block
                        else:
                            current_block = await subtensor.substrate.get_block_number(head_hash)
                            last_head_hash = head_hash
                    else:
                        current_block = last_block

                    # ── Scan mempool with known block (no extra RPC) ──────────
                    await self._scan_mempool(subtensor, pending_hexes, current_block)

                    if MEMPOOL_POLL_SEC > 0:
                        await asyncio.sleep(MEMPOOL_POLL_SEC)

                    # ── Fast .env poll (no RPC calls) ─────────────────────────
                    # Detect SELL_NETUIDS / UNSTAKE_ADDRESSES / STAKE_ADDRESSES / NETUID changes
                    # immediately, independent of block boundaries (~12s).
                    if ENV_FILE.exists():
                        mtime = ENV_FILE.stat().st_mtime
                        if mtime != self._env_mtime:
                            self._env_mtime = mtime
                            print(f"[copy] .env changed — path={ENV_FILE.absolute()}")
                            prev_unstake_addresses = set(self.unstake_addresses)
                            prev_stake_addresses = set(self.stake_addresses)
                            new_sell_netuids, new_manual_netuid = self._refresh_config()
                            print(f"[copy] .env poll — NETUID raw={os.getenv('NETUID')!r}  "
                                  f"new_manual_netuid={new_manual_netuid}  "
                                  f"_last={self._last_manual_netuid}")
                            new_unstake_addresses = self.unstake_addresses - prev_unstake_addresses
                            new_stake_addresses = self.stake_addresses - prev_stake_addresses

                            # New NETUID → manual buy immediately
                            if new_manual_netuid is not None:
                                env = reload_env()
                                if env["amount"] > 0:
                                    print(f"\n[copy] Manual BUY triggered via .env — "
                                          f"netuid={new_manual_netuid}  amount={env['amount']} TAO")
                                    # Reset + clear .env so same NETUID fires again next time
                                    self._last_manual_netuid = 0
                                    set_key(str(ENV_FILE), "NETUID", "", quote_mode="never")
                                    await self._do_manual_buy(subtensor, new_manual_netuid,
                                                              current_block, env)
                                else:
                                    print(f"[copy] NETUID={new_manual_netuid} set but AMOUNT=0, skipping.")

                            # New SELL_NETUIDS → sell immediately (reuse current_block)
                            if new_sell_netuids:
                                netuids_list = sorted(new_sell_netuids)
                                print(f"\n[copy] SELL_NETUIDS — {netuids_list} triggered via .env, selling now …")
                                # Clear SELL_NETUIDS immediately so a future re-buy of the same
                                # subnet won't auto-sell again.
                                self._last_sell_netuids = set()
                                set_key(str(ENV_FILE), "SELL_NETUIDS", "", quote_mode="never")
                                self._schedule_sell(subtensor, netuids_list, current_block)

                            # New trigger addresses → re-scan with current pending list
                            new_trigger_addresses = new_unstake_addresses | new_stake_addresses
                            if new_trigger_addresses:
                                print(
                                    f"\n[copy] Trigger addresses changed — "
                                    f"{len(new_trigger_addresses)} new address(es) added. "
                                    f"Scanning mempool now …"
                                )
                                await self._scan_mempool(subtensor, pending_hexes, current_block)

                    # ── Block fallback: catch anything missed in mempool ───────
                    if current_block > last_block:
                        for blk in range(last_block + 1, current_block + 1):
                            await self._process_block(subtensor, blk)
                        last_block = current_block
                        # Prune old seen hashes — txs confirmed in blocks won't
                        # reappear in the mempool, so the set can be cleared.
                        self._seen_mempool.clear()
                        self._mempool_done_buys.clear()
                        self._mempool_done_sells.clear()
                        # Re-sign sell extrinsics for the new block in background.
                        # This ensures fresh nonce + era for the next SELL trigger.
                        asyncio.create_task(
                            self._refresh_and_presign(subtensor, current_block)
                        )

                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    print(f"[copy] Loop error: {exc}")
                    await asyncio.sleep(2)

    async def _scan_mempool(self, subtensor: AsyncSubtensor,
                            pending_hexes: list[str], current_block: int):
        """
        Fast wire parse of raw mempool hexes. Fires immediately on trigger:
        - WATCH_ADDRESSES buying   → we buy the same subnet
        - WATCH_ADDRESSES selling  → we sell our alpha on that subnet (if WATCH_MIRROR_SELL)
        - UNSTAKE_ADDRESSES buying → we unstake our alpha on that subnet
        - STAKE_ADDRESSES selling  → we stake STAKE_AMOUNT on that subnet
        """
        for ext_hex in pending_hexes:
            # Whitelist AccountId gate first — no digest / ss58 for unrelated txs
            account = extract_signer_account_id(ext_hex)
            if account is None:
                continue
            is_watch = account in self._watch_ids
            is_unstake_trigger = account in self._unstake_ids
            is_stake_trigger = account in self._stake_ids
            if not is_watch and not is_unstake_trigger and not is_stake_trigger:
                continue

            tx_hash = extrinsic_wire_digest(ext_hex) or ""
            if tx_hash and tx_hash in self._seen_mempool:
                continue

            stake_calls = parse_stake_calls(ext_hex)

            pending_sell_netuids: list[int] = []
            pending_watch_mirror_sells: set[int] = set()
            pending_stake_netuids: set[int] = set()

            for is_buy, netuid in stake_calls:
                if netuid is None:
                    continue

                if is_unstake_trigger and is_buy:
                    if (
                        netuid in self._mempool_done_sells
                        or netuid in self._sell_inflight
                    ):
                        continue
                    last_sold = self._recent_sell.get(netuid, 0)
                    if current_block - last_sold < self._sell_cooldown_blocks:
                        continue
                    pending_sell_netuids.append(netuid)
                    continue

                if is_watch and (not is_buy) and self.watch_mirror_sell:
                    if (
                        netuid in self._mempool_done_sells
                        or netuid in self._sell_inflight
                    ):
                        continue
                    last_sold = self._recent_sell.get(netuid, 0)
                    if current_block - last_sold < self._sell_cooldown_blocks:
                        continue
                    pending_watch_mirror_sells.add(netuid)
                    continue

                if is_watch and is_buy:
                    if netuid == 0:
                        continue
                    last_bought = self._recent.get(netuid, 0)
                    if self._buy_cooldown_blocks > 0 and (
                        current_block - last_bought < self._buy_cooldown_blocks
                    ):
                        continue
                    print(f"\n[mempool] WATCH buy → OUR BUY  netuid={netuid}")
                    self._recent[netuid] = current_block
                    self._mempool_done_buys.add(netuid)
                    asyncio.create_task(
                        self._do_buy(subtensor, netuid, current_block, None),
                        name=f"buy-{netuid}",
                    )
                    continue

                if is_stake_trigger and (not is_buy):
                    if netuid in self._mempool_done_buys:
                        continue
                    pending_stake_netuids.add(netuid)
                    continue

            merged_sell = sorted(set(pending_sell_netuids) | pending_watch_mirror_sells)
            if merged_sell:
                for nu in merged_sell:
                    self._recent_sell[nu] = current_block
                    self._sell_inflight.add(nu)
                reasons = []
                if pending_sell_netuids:
                    reasons.append(f"UNSTAKE_ADDRESSES bought {pending_sell_netuids}")
                if pending_watch_mirror_sells:
                    reasons.append(f"WATCH unstaked {sorted(pending_watch_mirror_sells)}")
                print(f"\n[mempool] OUR BATCH SELL  netuids={merged_sell}  "
                      f"({' ; '.join(reasons)})")
                self._schedule_sell(subtensor, merged_sell, current_block)

            if pending_stake_netuids:
                for nu in sorted(pending_stake_netuids):
                    self._recent[nu] = current_block
                    self._mempool_done_buys.add(nu)
                    print(f"\n[mempool] STAKE_ADDRESSES unstaked → OUR STAKE NOW  netuid={nu}")
                    asyncio.create_task(
                        self._do_stake_buy(subtensor, nu, current_block),
                        name=f"stake-{nu}",
                    )

            if tx_hash:
                self._seen_mempool.add(tx_hash)

    async def _process_block(self, subtensor: AsyncSubtensor, block_number: int):
        """
        Block fallback using on-chain EVENTS (StakeAdded / StakeRemoved).

        Events are always visible on confirmed blocks even when MEV protection
        hides the extrinsic content from the mempool.  No extrinsic parsing
        needed — the event attributes give us coldkey, hotkey, and netuid
        directly from the chain result.
        """
        try:
            block_hash = await subtensor.substrate.get_block_hash(block_number)
            events     = await subtensor.substrate.get_events(block_hash)
        except Exception as exc:
            print(f"[copy] Could not fetch events for block #{block_number}: {exc}")
            return

        # Collect ALL sell-netuids from this block before firing any sell.
        # Multiple StakeAdded events from the same trigger address (batch buy)
        # must be batched into ONE sell tx to avoid nonce collisions.
        block_sell_netuids: list[int] = []
        block_watch_mirror_sells: list[int] = []
        block_stake_netuids: list[int] = []

        for event in events:
            try:
                ev       = event.value if hasattr(event, "value") else event
                module   = ev.get("module_id", "")
                event_id = ev.get("event_id", "")

                if module != "SubtensorModule":
                    continue
                if event_id not in ("StakeAdded", "StakeRemoved"):
                    continue

                attrs = ev.get("attributes", [])
                # Attributes can be a list/tuple or a dict depending on SDK version.
                if isinstance(attrs, dict):
                    coldkey = str(attrs.get("coldkey", ""))
                    hotkey  = str(attrs.get("hotkey", ""))
                    netuid  = attrs.get("netuid") or attrs.get("netuid_id")
                    try:
                        netuid = int(netuid) if netuid is not None else None
                    except (ValueError, TypeError):
                        netuid = None
                elif isinstance(attrs, (list, tuple)) and len(attrs) >= 3:
                    coldkey = str(attrs[0])
                    hotkey  = str(attrs[1])
                    # Event format: (coldkey, hotkey, tao_amount, alpha_amount, netuid)
                    netuid = None
                    if len(attrs) >= 5:
                        try:
                            v = int(attrs[4])
                            if 0 <= v < 65536:
                                netuid = v
                        except (ValueError, TypeError):
                            pass
                else:
                    continue

                if not coldkey or netuid is None:
                    continue

                signer_lower    = coldkey.lower()
                is_watch        = signer_lower in self.watch_addresses
                is_unstake_trigger = signer_lower in self.unstake_addresses
                is_stake_trigger = signer_lower in self.stake_addresses
                if not is_watch and not is_unstake_trigger and not is_stake_trigger:
                    continue

                is_added   = event_id == "StakeAdded"    # they staked (bought)
                is_removed = event_id == "StakeRemoved"  # they unstaked (sold)

                # ── UNSTAKE_ADDRESSES: they BOUGHT → accumulate for batch sell
                if is_unstake_trigger and is_added:
                    if (
                        netuid in self._mempool_done_sells
                        or netuid in self._sell_inflight
                    ):
                        print(f"[copy] Block #{block_number} — SELL netuid={netuid} "
                              f"already handled via mempool")
                        continue
                    last_sold = self._recent_sell.get(netuid, 0)
                    if block_number - last_sold < self._sell_cooldown_blocks:
                        print(f"[copy] Skipping SELL netuid={netuid} — cooldown")
                        continue
                    if netuid not in block_sell_netuids:
                        block_sell_netuids.append(netuid)
                        self._recent_sell[netuid] = block_number
                        self._sell_inflight.add(netuid)
                    continue

                # ── WATCH: they UNSTAKED → mirror our sell ─────────────────
                if is_watch and is_removed and self.watch_mirror_sell:
                    if (
                        netuid in self._mempool_done_sells
                        or netuid in self._sell_inflight
                    ):
                        print(f"[copy] Block #{block_number} — WATCH mirror-SELL netuid={netuid} "
                              f"already handled via mempool")
                        continue
                    last_sold = self._recent_sell.get(netuid, 0)
                    if block_number - last_sold < self._sell_cooldown_blocks:
                        print(f"[copy] Skipping mirror-SELL netuid={netuid} — cooldown")
                        continue
                    if netuid not in block_watch_mirror_sells:
                        block_watch_mirror_sells.append(netuid)
                        self._recent_sell[netuid] = block_number
                        self._sell_inflight.add(netuid)
                    continue

                # ── WATCH: they BOUGHT → we BUY ────────────────────────────
                if is_watch and is_added:
                    if netuid in self._mempool_done_buys:
                        print(f"[copy] Block #{block_number} — {coldkey[:16]}… "
                              f"netuid={netuid}  already handled via mempool")
                        continue
                    if netuid == 0:
                        print(f"[copy] Block #{block_number} — {coldkey[:16]}… "
                              f"netuid=0 ignored")
                        continue

                    print(f"\n[copy] Block #{block_number} — {coldkey[:16]}… BOUGHT "
                          f"netuid={netuid}  (event-based, mempool missed → block fallback)")
                    self._recent[netuid] = block_number
                    self._mempool_done_buys.add(netuid)
                    await self._do_buy(subtensor, netuid, block_number, hotkey)
                    continue

                if is_watch and is_removed and not self.watch_mirror_sell:
                    print(f"[copy] Block #{block_number} — {coldkey[:16]}… SOLD "
                          f"netuid={netuid}  (WATCH_MIRROR_SELL=false → skipping)")

                # ── STAKE_ADDRESSES: they SOLD → we BUY (stake) ───────────────
                if is_stake_trigger and is_removed:
                    if netuid in self._mempool_done_buys:
                        continue
                    if netuid == 0:
                        continue
                    if netuid not in block_stake_netuids:
                        block_stake_netuids.append(netuid)
                        self._recent[netuid] = block_number
                        self._mempool_done_buys.add(netuid)
                    continue

            except Exception as exc:
                print(f"[copy] Block #{block_number} event parse error: {exc}")

        # ── One batch sell: UNSTAKE_ADDRESSES + WATCH mirror unstake ─────────
        merged_block_sells = sorted(set(block_sell_netuids) | set(block_watch_mirror_sells))
        if merged_block_sells:
            n = len(merged_block_sells)
            parts = []
            if block_sell_netuids:
                parts.append(f"UNSTAKE_ADDRESSES bought → {block_sell_netuids}")
            if block_watch_mirror_sells:
                parts.append(f"WATCH unstaked → {block_watch_mirror_sells}")
            print(f"\n[copy] Block #{block_number} — OUR BATCH SELL  netuids={merged_block_sells}  "
                  f"({' ; '.join(parts)})  (event-based)")
            self._schedule_sell(subtensor, merged_block_sells, block_number)

        if block_stake_netuids:
            for nu in block_stake_netuids:
                print(f"\n[copy] Block #{block_number} — STAKE_ADDRESSES unstaked → OUR STAKE  netuid={nu}")
                await self._do_stake_buy(subtensor, nu, block_number)


    async def _do_stake_buy(self, subtensor: AsyncSubtensor, netuid: int, block_number: int):
        if netuid == 0:
            return
        env = reload_env()
        amount = env["stake_amount"] if env["stake_amount"] > 0 else self.stake_amount
        if amount <= 0:
            print("[copy] STAKE_AMOUNT is 0 — skipping auto-stake")
            return
        copy_tol = env["copy_trade_tolerance_pct"]
        target_hotkey = env["wallet_hotkey"]
        print(f"\n{'='*60}")
        print(f"  AUTO-STAKE  netuid={netuid}  amount={amount} TAO  tol={copy_tol}%")
        print(f"  stake TO hotkey : {target_hotkey}  (WALLET_HOTKEY)")
        print(f"  triggered at block #{block_number}")
        print(f"{'='*60}")
        try:
            await buy_now(
                subtensor=subtensor,
                wallet=self.wallet,
                netuid=netuid,
                tao_amount=amount,
                wallet_hotkey_name=target_hotkey,
                tip=self.tip,
                tolerance_pct=copy_tol,
            )
        except Exception as exc:
            print(f"[copy] Error during auto-stake buy: {exc}")
            import traceback
            traceback.print_exc()

    async def _do_buy(self, subtensor: AsyncSubtensor, netuid: int,
                      block_number: int, their_hotkey: str | None = None):
        if netuid == 0:
            print(f"[copy] _do_buy: skipping netuid=0")
            return
        env = reload_env()
        amount = env["copy_trade_amount"] if env["copy_trade_amount"] > 0 else self.copy_trade_amount
        copy_tol = env["copy_trade_tolerance_pct"]

        # Always stake to the user's own configured WALLET_HOTKEY.
        target_hotkey = env["wallet_hotkey"]

        print(f"\n{'='*60}")
        print(f"  COPY-TRADE BUY  netuid={netuid}  amount={amount} TAO  tol={copy_tol}%")
        print(f"  stake TO hotkey : {target_hotkey}  (WALLET_HOTKEY)")
        print(f"  triggered at block #{block_number}")
        print(f"{'='*60}")
        try:
            await buy_now(
                subtensor=subtensor,
                wallet=self.wallet,
                netuid=netuid,
                tao_amount=amount,
                wallet_hotkey_name=target_hotkey,
                tip=self.tip,
                tolerance_pct=copy_tol,
            )
        except Exception as exc:
            print(f"[copy] Error during buy: {exc}")
            import traceback
            traceback.print_exc()


    async def _do_manual_buy(self, subtensor: AsyncSubtensor, netuid: int,
                              block_number: int, env: dict):
        """
        Manual buy triggered by NETUID change in .env (dashboard Buy button).
        Uses PRICE_TOLERANCE_PCT (manual tolerance, separate from copy-trade).
        """
        print(f"\n{'='*60}")
        print(f"  MANUAL BUY  netuid={netuid}  amount={env['amount']} TAO  "
              f"tol={env['price_tolerance_pct']}%")
        print(f"  hotkey={env['wallet_hotkey']}  block=#{block_number}")
        print(f"{'='*60}")
        try:
            await buy_now(
                subtensor=subtensor,
                wallet=self.wallet,
                netuid=netuid,
                tao_amount=env["amount"],
                wallet_hotkey_name=env["wallet_hotkey"],
                tip=self.tip,
                tolerance_pct=env["price_tolerance_pct"],
            )
        except Exception as exc:
            print(f"[copy] Error during manual buy: {exc}")
            import traceback
            traceback.print_exc()

    def _sell_trigger_done(self, netuids: list[int], *, success: bool) -> None:
        for nu in netuids:
            self._sell_inflight.discard(nu)
            if success:
                self._mempool_done_sells.add(nu)

    async def _submit_sell_extrinsic(
        self,
        subtensor: AsyncSubtensor,
        extrinsic,
        netuids: list[int],
        *,
        block_number: int,
        label: str = "SELL",
        tip_ladder: dict[int, object] | None = None,
    ) -> bool:
        if tip_ladder:
            tips = list(tip_ladder.keys())
        else:
            tips = [self.tip * m for m in _TIP_LADDER_MULTS]
        t0 = time.time()
        for attempt, current_tip in enumerate(tips, start=1):
            current = tip_ladder.get(current_tip) if tip_ladder else None
            if current is None and attempt == 1 and extrinsic is not None:
                current = extrinsic
            if current is None:
                current = await self._resign_sell(
                    subtensor, netuids, block_number, current_tip,
                )
            if current is None:
                continue
            try:
                receipt = await subtensor.substrate.submit_extrinsic(
                    current,
                    wait_for_inclusion=False,
                    wait_for_finalization=False,
                )
                print(f"[bot] {label} submitted in {time.time()-t0:.3f}s  "
                      f"hash={receipt.extrinsic_hash}")
                self._sell_trigger_done(netuids, success=True)
                return True
            except Exception as exc:
                err = str(exc)
                print(f"[bot] {label} submit error (attempt {attempt} tip={current_tip}): {err}")
                err_lower = err.lower()
                if attempt < len(tips) and (
                    "priority is too low" in err_lower
                    or "temporarily banned" in err_lower
                ):
                    if "temporarily banned" in err_lower:
                        await asyncio.sleep(0.05 * attempt)
                    continue
                break
        self._sell_trigger_done(netuids, success=False)
        return False

    async def _resign_sell(
        self,
        subtensor: AsyncSubtensor,
        netuids: list[int],
        block_number: int,
        tip: int,
        *,
        use_cached_nonce: bool = False,
    ):
        targets = [
            (p["hotkey_ss58"], p["netuid"])
            for p in self._pos_cache
            if p["netuid"] in set(netuids) and p["stake_rao"] > 0
        ]
        if not targets:
            return None
        try:
            call = await self._compose_sell_call(subtensor, targets)
            coldkey_ss58 = self.wallet.coldkeypub.ss58_address
            if use_cached_nonce and self._cached_nonce is not None:
                nonce = self._cached_nonce
            else:
                nonce = await subtensor.substrate.get_account_nonce(coldkey_ss58)
            return await subtensor.substrate.create_signed_extrinsic(
                call=call,
                keypair=self.wallet.coldkey,
                era={"period": self._sell_era_period, "current": block_number},
                tip=tip,
                nonce=str(nonce),
            )
        except Exception as exc:
            print(f"[bot] Re-sign failed: {exc}")
            return None

    async def _do_sell(self, subtensor: AsyncSubtensor, netuid: int,
                       block_number: int):
        """Sell (unstake) ALL our alpha on netuid using full price tolerance.

        Fast path: tip-ladder pre-signed extrinsics from last block refresh.
        Slow path fallback: fresh StakeInfoRuntimeApi + sign/submit.
        """
        print(f"\n{'='*60}")
        print(f"  SELL (unstake)  netuid={netuid}")
        print(f"  triggered at block #{block_number}")
        print(f"{'='*60}")

        async with self._presign_lock:
            ladder = self._presigned_sells.pop(netuid, None)
            cache_age = block_number - self._pos_cache_block

        if ladder and cache_age <= 2:
            first_tip = next(iter(ladder))
            print(f"[bot] Using pre-signed SELL ladder (cache age={cache_age} block(s))")
            if await self._submit_sell_extrinsic(
                subtensor, ladder[first_tip], [netuid],
                block_number=block_number, label="SELL (pre-signed)",
                tip_ladder=ladder,
            ):
                return
            print(f"[bot] Pre-signed path failed, falling back to fresh sign …")

        print(f"[bot] Using slow-path SELL (cache miss or stale, age={cache_age})")
        positions_snapshot = None
        if cache_age <= 3 and self._pos_cache:
            positions_snapshot = list(self._pos_cache)
        try:
            ok = await sell_now(
                subtensor=subtensor,
                wallet=self.wallet,
                netuid=netuid,
                tip=self.tip,
                current_block=block_number,
                positions_cache=positions_snapshot,
            )
            self._sell_trigger_done([netuid], success=bool(ok))
        except Exception as exc:
            self._sell_trigger_done([netuid], success=False)
            print(f"[copy] Error during sell: {exc}")
            import traceback
            traceback.print_exc()

    async def _do_sell_batch(self, subtensor: AsyncSubtensor,
                              netuids: list[int], block_number: int):
        """Batch-sell ALL alpha across multiple netuids in a single tx.

        Auto-discovers the actual hotkey(s) where the coldkey has stake.
        """
        print(f"\n{'='*60}")
        print(f"  SELL BATCH  netuids={netuids}")
        print(f"  triggered at block #{block_number}  (auto-discover hotkeys, full tol)")
        print(f"{'='*60}")

        cache_age = block_number - self._pos_cache_block
        netuid_set = set(netuids)

        if cache_age <= 2 and self._pos_cache:
            extrinsic = await self._resign_sell(
                subtensor, netuids, block_number, self.tip,
                use_cached_nonce=True,
            )
            if extrinsic is not None:
                print(f"[bot] ⚡ Using cache-signed BATCH SELL (age={cache_age} block(s))")
                if await self._submit_sell_extrinsic(
                    subtensor, extrinsic, netuids,
                    block_number=block_number, label="SELL BATCH (cache-signed)",
                ):
                    return

        if len(netuids) == 1:
            await self._do_sell(subtensor, netuids[0], block_number)
            return

        positions_snapshot = None
        async with self._presign_lock:
            if cache_age <= 3 and self._pos_cache:
                positions_snapshot = list(self._pos_cache)

        if positions_snapshot is not None:
            print(f"[bot] ⚡ Batch SELL using cached positions (age={cache_age} block(s))")
            try:
                ok = await sell_netuids_batch(
                    subtensor=subtensor,
                    wallet=self.wallet,
                    netuids=netuids,
                    tip=self.tip,
                    current_block=block_number,
                    positions_cache=positions_snapshot,
                )
                self._sell_trigger_done(netuids, success=bool(ok))
                if ok:
                    return
            except Exception as exc:
                self._sell_trigger_done(netuids, success=False)
                print(f"[copy] Cached batch sell failed: {exc}")

        try:
            ok = await sell_netuids_batch(
                subtensor=subtensor,
                wallet=self.wallet,
                netuids=netuids,
                tip=self.tip,
                current_block=block_number,
            )
            self._sell_trigger_done(netuids, success=bool(ok))
        except Exception as exc:
            self._sell_trigger_done(netuids, success=False)
            print(f"[copy] Error during sell batch: {exc}")
            import traceback
            traceback.print_exc()


# ── CLI ────────────────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="Buy Bittensor subnet alpha tokens immediately on NETUID change or copy-trade"
    )
    parser.add_argument("--netuid",          type=int,   default=None)
    parser.add_argument("--amount",          type=float, default=None)
    parser.add_argument("--network",         type=str,   default=DEFAULT_NETWORK)
    parser.add_argument("--wallet-name",     type=str,   default=DEFAULT_WALLET_NAME)
    parser.add_argument("--wallet-hotkey",   type=str,   default=DEFAULT_WALLET_HOTKEY)
    parser.add_argument("--wallet-path",     type=str,   default=DEFAULT_WALLET_PATH)
    parser.add_argument("--tip",             type=int,   default=DEFAULT_TIP_RAO)
    parser.add_argument(
        "--watch-addresses",
        type=str,
        default=None,
        help="Comma-separated ss58 addresses to mirror (overrides .env WATCH_ADDRESSES)",
    )
    parser.add_argument(
        "--no-watch-mirror-sell",
        action="store_true",
        default=False,
        help="Do not mirror unstake when WATCH_ADDRESSES unstake (overrides WATCH_MIRROR_SELL in .env)",
    )
    return parser.parse_args()


async def main():
    args = parse_args()

    print("=" * 60)
    print("  Bittensor Alpha Token Buy Bot")
    print("=" * 60)
    print(f"  Network      : {args.network}")
    print(f"  Wallet       : {args.wallet_name} / {args.wallet_hotkey}")
    print(f"  Tip (RAO)    : {args.tip}")
    print(f"  Price tol.   : {PRICE_TOLERANCE_PCT}%")

    wallet = Wallet(
        name=args.wallet_name,
        hotkey=args.wallet_hotkey,
        path=args.wallet_path,
    )
    if WALLET_PASSWORD:
        wallet.coldkey_file.decrypt(WALLET_PASSWORD)
    else:
        wallet.unlock_coldkey()
    print(f"  Coldkey      : {wallet.coldkeypub.ss58_address}")
    print("=" * 60)

    # ── One-shot mode ──────────────────────────────────────────────────────────
    if args.netuid and args.amount:
        print(f"  Mode         : ONE-SHOT  netuid={args.netuid}  amount={args.amount}")
        print("=" * 60)
        async with AsyncSubtensor(network=args.network) as subtensor:
            success = await buy_now(
                subtensor=subtensor,
                wallet=wallet,
                netuid=args.netuid,
                tao_amount=args.amount,
                wallet_hotkey_name=args.wallet_hotkey,
                tip=args.tip,
                tolerance_pct=PRICE_TOLERANCE_PCT,
            )
        sys.exit(0 if success else 1)

    # ── Resolve watch addresses (CLI flag overrides .env) ──────────────────────
    env = reload_env()
    watch_addresses: list[str] = []
    if args.watch_addresses:
        watch_addresses = [a.strip() for a in args.watch_addresses.split(",") if a.strip()]
    else:
        watch_addresses = env["watch_addresses"]

    watch_mirror_sell: bool = env["watch_mirror_sell"]
    if args.no_watch_mirror_sell:
        watch_mirror_sell = False
    amount = args.amount if args.amount else env["amount"]
    unstake_addresses: list[str] = env["unstake_addresses"]
    stake_addresses: list[str] = env["stake_addresses"]
    stake_amount: float = env["stake_amount"]

    network = CHAIN_WS_URL or args.network

    # ── UNSTAKE_ADDRESSES max-speed mode (no WATCH / STAKE) ───────────────────
    if unstake_addresses and not watch_addresses and not stake_addresses:
        print(f"  Mode         : UNSTAKE-ONLY (max speed)")
        print(f"  UNSTAKE-trigger : {len(unstake_addresses)} address(es)")
        for a in unstake_addresses:
            print(f"                 {a}")
        print("=" * 60)
        watcher = UnstakeWatcher(
            wallet=wallet,
            network=network,
            tip=args.tip,
            unstake_addresses=unstake_addresses,
        )
        await watcher.run()
        return

    # ── Copy-trade mode ────────────────────────────────────────────────────────
    if watch_addresses or unstake_addresses or stake_addresses:
        print(f"  Mode         : COPY-TRADE")
        if watch_addresses:
            print(f"  WATCH (copy) : {len(watch_addresses)} address(es)")
            for a in watch_addresses:
                print(f"                 {a}")
        if unstake_addresses:
            print(f"  UNSTAKE-trigger : {len(unstake_addresses)} address(es)")
            for a in unstake_addresses:
                print(f"                 {a}")
        if stake_addresses:
            print(f"  STAKE-trigger : {len(stake_addresses)} address(es)")
            for a in stake_addresses:
                print(f"                 {a}")
        print(f"  WATCH_MIRROR_SELL (mirror their unstake): {watch_mirror_sell}")
        print(f"  Amount       : {amount} TAO")
        if stake_amount > 0:
            print(f"  STAKE_AMOUNT : {stake_amount} TAO")
        print("=" * 60)

        ct_watcher = CopyTradeWatcher(
            wallet=wallet,
            network=network,
            tip=args.tip,
            amount=amount,
            watch_mirror_sell=watch_mirror_sell,
            watch_addresses=watch_addresses,
            unstake_addresses=unstake_addresses,
            stake_addresses=stake_addresses,
            stake_amount=stake_amount,
        )
        await ct_watcher.run()
        return

    # ── NETUID watcher mode (pm2 / always-on) ─────────────────────────────────
    print(f"  Mode         : NETUID WATCHER  ({ENV_FILE.absolute()})")
    print("=" * 60)
    watcher = EnvWatcher(wallet=wallet, network=args.network, tip=args.tip)
    await watcher.run()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[bot] Interrupted.")
        sys.exit(0)
    except Exception as exc:
        print(f"\n[bot] Fatal error: {exc}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
