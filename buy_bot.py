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
import os
import sys
import time
from pathlib import Path
from dotenv import load_dotenv, set_key
from bittensor_wallet import Wallet
from bittensor.core.async_subtensor import AsyncSubtensor

from wire import (
    extrinsic_wire_digest,
    extract_signer_account_id,
    extract_signer_ss58,
    parse_buy_netuids,
    parse_stake_calls,
)

load_dotenv()


def _env_watch_mirror_sell() -> bool:
    """WATCH_MIRROR_SELL: when WATCH_ADDRESSES unstake, mirror with our sell. Default True if unset."""
    raw = os.getenv("WATCH_MIRROR_SELL")
    if raw is None or str(raw).strip() == "":
        return True
    return str(raw).strip().lower() in ("1", "true", "yes")


ENV_FILE          = Path(os.getenv("ENV_FILE", ".env"))
ENV_POLL_INTERVAL = 0.05   # 50 ms — fast enough to catch a file save within one frame

CHAIN_WS_URL          = os.getenv("CHAIN_WS_URL", "").strip()
DEFAULT_NETWORK       = CHAIN_WS_URL or os.getenv("NETWORK", "finney")
MEMPOOL_POLL_SEC      = max(0.0, float(os.getenv("MEMPOOL_POLL_SEC", "0")))
DEFAULT_WALLET_NAME   = os.getenv("WALLET_NAME", "default")
DEFAULT_WALLET_HOTKEY = os.getenv("WALLET_HOTKEY", "default")
DEFAULT_WALLET_PATH   = os.getenv("WALLET_PATH", "~/.bittensor/wallets")
WALLET_PASSWORD       = os.getenv("WALLET_PASSWORD", "")
DEFAULT_TIP_RAO            = int(os.getenv("TIP_RAO", "5000000"))
PRICE_TOLERANCE_PCT        = float(os.getenv("PRICE_TOLERANCE_PCT", "2.0"))
COPY_TRADE_TOLERANCE_PCT   = float(os.getenv("COPY_TRADE_TOLERANCE_PCT",
                                              str(PRICE_TOLERANCE_PCT)))

TX_FEE_BUFFER_TAO = 0.005

# Reactive sell tuning (UNSTAKE_ADDRESSES / mirror sell)
SELL_COOLDOWN_BLOCKS = int(os.getenv("SELL_COOLDOWN_BLOCKS", "0"))
SELL_ERA_PERIOD = int(os.getenv("SELL_ERA_PERIOD", "32"))
# Re-sign sells every N blocks (era stays valid; cuts stake/nonce RPC load).
PRESIGN_EVERY_BLOCKS = max(1, int(os.getenv("PRESIGN_EVERY_BLOCKS", "8")))
# Mempool mode: on | off | auto
# on/auto = always try author_pendingExtrinsics (required to sell before inclusion).
# off = block events/extrinsics only.
_MEMPOOL_MODE_RAW = os.getenv("MEMPOOL_MODE", "on").strip().lower()
MEMPOOL_MODE = _MEMPOOL_MODE_RAW if _MEMPOOL_MODE_RAW in ("auto", "on", "off") else "on"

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

def _scale_int(value) -> int:
    """
    Coerce SCALE-decoded Compact / nested values to int.
    async-substrate often returns Compact<u64>/Compact<u16> as (n,) tuples.
    """
    while isinstance(value, (tuple, list)):
        if not value:
            return 0
        value = value[0]
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        return int(value, 0) if value.startswith(("0x", "0X")) else int(value)
    if isinstance(value, dict):
        for key in ("value", "bits", "stake", "amount"):
            if key in value:
                return _scale_int(value[key])
    raise TypeError(f"cannot coerce to int: {type(value).__name__}={value!r}")


def _scale_account_bytes(raw) -> bytes:
    """Normalize AccountId from nested tuple/list/bytes SCALE shapes."""
    while isinstance(raw, (tuple, list)) and len(raw) == 1:
        raw = raw[0]
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, (tuple, list)):
        return bytes(raw)
    if isinstance(raw, str):
        h = raw[2:] if raw.startswith(("0x", "0X")) else raw
        return bytes.fromhex(h)
    raise TypeError(f"cannot coerce AccountId: {type(raw).__name__}")


def _stake_entry_fields(entry) -> tuple[object, object, object]:
    """
    Extract (hotkey, netuid, stake) from a StakeInfo entry.
    Supports dict keys and positional SCALE structs.
    """
    if isinstance(entry, dict):
        return entry.get("hotkey"), entry.get("netuid"), entry.get("stake")
    if isinstance(entry, (tuple, list)) and len(entry) >= 4:
        # StakeInfo: hotkey, coldkey, netuid, stake, ...
        return entry[0], entry[2], entry[3]
    raise TypeError(f"unexpected StakeInfo entry: {type(entry).__name__}")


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
        rows = result.value
        # Some decoders wrap Vec as a single-element container.
        if isinstance(rows, dict):
            rows = rows.get("vec") or rows.get("value") or []
        positions = []
        for entry in rows or []:
            hotkey_raw, netuid_raw, stake_raw = _stake_entry_fields(entry)
            stake_rao = _scale_int(stake_raw)
            if stake_rao <= 0:
                continue
            raw = _scale_account_bytes(hotkey_raw)
            positions.append({
                "hotkey_ss58": ss58_encode(raw, ss58_format=42),
                "netuid":      _scale_int(netuid_raw),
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

class UnstakeWatcher:
    """
    Single-purpose hot path: when UNSTAKE_ADDRESSES stake on a subnet where we
    hold alpha, submit a pre-signed remove_stake_full_limit immediately.

    Design for public RPCs (speed + low load):
      - ONE serial loop (no parallel mempool/block RPC storms)
      - Adaptive mempool poll: stay as fast as the endpoint allows
      - Presign kept warm but refreshed every PRESIGN_EVERY_BLOCKS (not every block)
      - Trigger submit stays instant (cached raw extrinsic)
    """

    def __init__(self, wallet: Wallet, network: str, tip: int,
                 unstake_addresses: list[str]):
        self.wallet = wallet
        self.network = network
        self.tip = tip
        self._sell_era_period = SELL_ERA_PERIOD
        self._presign_every = PRESIGN_EVERY_BLOCKS
        self._unstake_ids: set[bytes] = set()
        self._unstake_ss58_lower: set[str] = set()
        self._env_mtime: float = ENV_FILE.stat().st_mtime if ENV_FILE.exists() else 0.0
        self._load_unstake_addresses(unstake_addresses)
        self._presigned_raw: dict[int, str] = {}
        self._pos_cache: list[dict] = []
        self._held_netuids: set[int] = set()
        self._current_block: int = 0
        self._last_presign_block: int = 0
        self._cached_nonce: int | None = None
        self._seen: set[str] = set()
        self._sell_inflight: set[int] = set()
        self._block_done: set[int] = set()
        self._poll_log_at: float = 0.0

    @staticmethod
    def _rpc_limited(exc: object | None = None) -> bool:
        if exc is None:
            return False
        err = str(exc).lower()
        return (
            "work limit" in err
            or "rate limit" in err
            or "too many" in err
            or "temporarily banned" in err
            or "capacity" in err
        )

    def _is_public_entrypoint(self) -> bool:
        return "opentensor.ai" in str(self.network).lower()

    @staticmethod
    def _account_id_from_ss58(addr: str) -> bytes | None:
        """Decode ss58 → 32-byte AccountId (checksum-valid ss58 required)."""
        a = (addr or "").strip()
        if not a:
            return None
        try:
            from scalecodec.utils.ss58 import ss58_decode
            raw_id = ss58_decode(a)
            if isinstance(raw_id, str):
                return bytes.fromhex(raw_id[2:] if raw_id.startswith("0x") else raw_id)
            if isinstance(raw_id, (bytes, bytearray)):
                return bytes(raw_id)
        except Exception:
            return None
        return None

    def _is_trigger_account(self, account: bytes | None, ss58: str | None = None) -> bool:
        if account is not None and account in self._unstake_ids:
            return True
        if ss58 and ss58.lower() in self._unstake_ss58_lower:
            return True
        if account is not None:
            try:
                from scalecodec.utils.ss58 import ss58_encode
                return ss58_encode(account, ss58_format=42).lower() in self._unstake_ss58_lower
            except Exception:
                return False
        return False

    @staticmethod
    def _coerce_account_any(val) -> tuple[bytes | None, str | None]:
        """
        Normalize event/extrinsic account fields → (account_id32, ss58_or_none).
        async-substrate often returns AccountId as 32-int tuple / 0x hex / ss58.
        """
        if val is None:
            return None, None
        if isinstance(val, (bytes, bytearray)) and len(val) == 32:
            return bytes(val), None
        if isinstance(val, str):
            s = val.strip()
            if s.startswith(("0x", "0X")):
                try:
                    raw = bytes.fromhex(s[2:])
                    return (raw if len(raw) == 32 else None), None
                except Exception:
                    return None, None
            acc = UnstakeWatcher._account_id_from_ss58(s)
            return acc, s
        if isinstance(val, (list, tuple)):
            cur: object = val
            # unwrap nested ((b0..b31),) shapes
            while (
                isinstance(cur, (list, tuple))
                and len(cur) == 1
                and isinstance(cur[0], (list, tuple, bytes, bytearray))
            ):
                cur = cur[0]
            if isinstance(cur, (bytes, bytearray)) and len(cur) == 32:
                return bytes(cur), None
            if (
                isinstance(cur, (list, tuple))
                and len(cur) == 32
                and all(isinstance(x, int) for x in cur)
            ):
                return bytes(cur), None
        return None, None

    @staticmethod
    def _coerce_netuid_any(val) -> int | None:
        if val is None:
            return None
        for candidate in (
            val,
            getattr(val, "value", None),
            getattr(val, "bits", None),
        ):
            if candidate is None:
                continue
            try:
                n = _scale_int(candidate)
                if 0 <= n < 4096:
                    return n
            except Exception:
                continue
        return None

    def _load_unstake_addresses(self, unstake_addresses: list[str]) -> None:
        self._unstake_ids.clear()
        self._unstake_ss58_lower.clear()
        for addr in unstake_addresses:
            a = addr.strip()
            if not a:
                continue
            self._unstake_ss58_lower.add(a.lower())
            raw_id = self._account_id_from_ss58(a)
            if raw_id is not None:
                self._unstake_ids.add(raw_id)
                # Canonical ss58 (correct checksum case) for event matching.
                try:
                    from scalecodec.utils.ss58 import ss58_encode
                    self._unstake_ss58_lower.add(
                        ss58_encode(raw_id, ss58_format=42).lower()
                    )
                except Exception:
                    pass
            else:
                print(f"[unstake] WARNING: invalid UNSTAKE address {a!r}")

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

    async def _refresh_presign(self, subtensor: AsyncSubtensor, block: int) -> None:
        coldkey_ss58 = self.wallet.coldkeypub.ss58_address
        try:
            nonce, positions = await asyncio.gather(
                subtensor.substrate.get_account_nonce(coldkey_ss58),
                _get_stake_positions(subtensor, coldkey_ss58),
            )
            self._pos_cache = positions
            self._cached_nonce = nonce
            self._current_block = block

            netuid_to_targets: dict[int, list[tuple[str, int]]] = {}
            held: set[int] = set()
            for p in positions:
                if p["stake_rao"] <= 0:
                    continue
                held.add(p["netuid"])
                netuid_to_targets.setdefault(p["netuid"], []).append(
                    (p["hotkey_ss58"], p["netuid"])
                )
            self._held_netuids = held

            new_raw: dict[int, str] = {}
            for netuid, targets in netuid_to_targets.items():
                try:
                    sell_calls = await asyncio.gather(*[
                        subtensor.substrate.compose_call(
                            call_module="SubtensorModule",
                            call_function="remove_stake_full_limit",
                            call_params={"hotkey": hk, "netuid": nu, "limit_price": None},
                        )
                        for hk, nu in targets
                    ])
                    batch_call = await subtensor.substrate.compose_call(
                        call_module="Utility",
                        call_function="force_batch",
                        call_params={"calls": list(sell_calls)},
                    )
                    extrinsic = await subtensor.substrate.create_signed_extrinsic(
                        call=batch_call,
                        keypair=self.wallet.coldkey,
                        era={"period": self._sell_era_period, "current": block},
                        tip=self.tip,
                        nonce=str(nonce),
                    )
                    new_raw[netuid] = "0x" + extrinsic.data.data.hex()
                except Exception as exc:
                    print(f"[unstake] presign netuid={netuid} failed: {exc}")

            self._presigned_raw = new_raw
            if new_raw:
                print(f"[unstake] presign block=#{block} netuids={sorted(new_raw)} nonce={nonce}")
        except Exception as exc:
            print(f"[unstake] presign refresh failed: {exc}")

    async def _rpc_submit_raw(self, subtensor: AsyncSubtensor, raw_hex: str) -> str | None:
        t0 = time.perf_counter()
        resp = await subtensor.substrate.rpc_request(
            "author_submitExtrinsic", [raw_hex]
        )
        ms = (time.perf_counter() - t0) * 1000.0
        if resp.get("error"):
            raise RuntimeError(resp["error"])
        tx_hash = str(resp.get("result") or "")
        print(f"[unstake] ⚡ submitted rpc_ms={ms:.0f} hash={tx_hash or '?'}")
        return tx_hash or None

    async def _resign_one(
        self, subtensor: AsyncSubtensor, netuid: int, *, tip: int | None = None,
    ) -> str | None:
        targets = [
            (p["hotkey_ss58"], p["netuid"])
            for p in self._pos_cache
            if p["netuid"] == netuid and p["stake_rao"] > 0
        ]
        if not targets:
            return None
        try:
            sell_calls = await asyncio.gather(*[
                subtensor.substrate.compose_call(
                    call_module="SubtensorModule",
                    call_function="remove_stake_full_limit",
                    call_params={"hotkey": hk, "netuid": nu, "limit_price": None},
                )
                for hk, nu in targets
            ])
            batch_call = await subtensor.substrate.compose_call(
                call_module="Utility",
                call_function="force_batch",
                call_params={"calls": list(sell_calls)},
            )
            coldkey_ss58 = self.wallet.coldkeypub.ss58_address
            nonce = self._cached_nonce
            if nonce is None:
                nonce = await subtensor.substrate.get_account_nonce(coldkey_ss58)
            extrinsic = await subtensor.substrate.create_signed_extrinsic(
                call=batch_call,
                keypair=self.wallet.coldkey,
                era={"period": self._sell_era_period, "current": self._current_block},
                tip=tip if tip is not None else self.tip,
                nonce=str(nonce),
            )
            return "0x" + extrinsic.data.data.hex()
        except Exception as exc:
            print(f"[unstake] resign netuid={netuid} failed: {exc}")
            return None

    async def _fire_unstake(self, subtensor: AsyncSubtensor, netuid: int) -> None:
        if netuid in self._sell_inflight:
            return
        self._sell_inflight.add(netuid)
        print(f"\n[unstake] TRIGGER netuid={netuid} → full unstake NOW")
        raw_hex = self._presigned_raw.get(netuid)
        current_tip = self.tip
        for attempt in range(1, 4):
            if not raw_hex:
                raw_hex = await self._resign_one(subtensor, netuid, tip=current_tip)
                if not raw_hex:
                    break
            try:
                tx_hash = await self._rpc_submit_raw(subtensor, raw_hex)
                if tx_hash:
                    self._block_done.add(netuid)
                    self._sell_inflight.discard(netuid)
                    return
            except Exception as exc:
                err = str(exc).lower()
                print(f"[unstake] submit error (attempt {attempt}): {exc}")
                if attempt < 3 and (
                    "priority is too low" in err or "temporarily banned" in err
                ):
                    current_tip *= 10
                    raw_hex = await self._resign_one(
                        subtensor, netuid, tip=current_tip,
                    )
                    continue
                break
        self._sell_inflight.discard(netuid)

    async def _handle_trigger_buys(
        self,
        subtensor: AsyncSubtensor,
        *,
        account: bytes | None,
        ss58: str | None,
        buy_netuids: list[int],
        source: str,
        digest: str | None = None,
    ) -> None:
        """Shared sell trigger from mempool or included-block detection."""
        if not buy_netuids:
            return
        if not self._is_trigger_account(account, ss58):
            return
        who = (ss58 or (account.hex()[:16] if account else "?"))
        for netuid in buy_netuids:
            if netuid not in self._held_netuids:
                print(
                    f"[unstake] {source}: trigger {who[:16]}… bought "
                    f"netuid={netuid} — no stake held (have {sorted(self._held_netuids)}), skip"
                )
                continue
            if netuid in self._sell_inflight or netuid in self._block_done:
                continue
            if digest:
                self._seen.add(digest)
            print(
                f"\n[unstake] {source}: TRIGGER {who[:16]}… bought "
                f"netuid={netuid} → sell NOW"
            )
            await self._fire_unstake(subtensor, netuid)

    async def _scan_mempool_once(self, subtensor: AsyncSubtensor) -> None:
        """One author_pendingExtrinsics pass; fire presigned sells on match."""
        result = await subtensor.substrate.rpc_request(
            "author_pendingExtrinsics", []
        )
        if isinstance(result, dict) and result.get("error"):
            raise RuntimeError(result["error"])
        pending = result.get("result") or []
        matched = 0
        for ext_hex in pending:
            if not isinstance(ext_hex, str):
                continue
            digest = extrinsic_wire_digest(ext_hex)
            if digest and digest in self._seen:
                continue
            account = extract_signer_account_id(ext_hex)
            if not self._is_trigger_account(account):
                continue
            buy_netuids = parse_buy_netuids(ext_hex)
            if not buy_netuids:
                continue
            matched += 1
            await self._handle_trigger_buys(
                subtensor,
                account=account,
                ss58=None,
                buy_netuids=buy_netuids,
                source="mempool",
                digest=digest,
            )
        # Occasional heartbeat so we know mempool polling is alive.
        now = time.monotonic()
        if now - self._poll_log_at >= 30.0:
            self._poll_log_at = now
            print(
                f"[unstake] mempool ok  pending={len(pending)}  "
                f"triggers_hit={matched}  held={sorted(self._held_netuids)}"
            )

    def _ext_to_hex(self, ext) -> str | None:
        """Best-effort extrinsic → 0x hex for wire parsing."""
        try:
            if isinstance(ext, str):
                return ext if ext.startswith("0x") else "0x" + ext
            data = getattr(ext, "data", None)
            if data is not None:
                inner = getattr(data, "data", data)
                if hasattr(inner, "hex"):
                    h = inner.hex()
                    return h if str(h).startswith("0x") else "0x" + str(h)
                if isinstance(inner, (bytes, bytearray)):
                    return "0x" + bytes(inner).hex()
            if hasattr(ext, "hex"):
                h = ext.hex()
                return h if str(h).startswith("0x") else "0x" + str(h)
        except Exception:
            return None
        return None

    async def _scan_block_extrinsics(
        self, subtensor: AsyncSubtensor, block_hash: str, block_number: int,
    ) -> None:
        """Detect trigger buys from included extrinsics (wire parse)."""
        try:
            block = await subtensor.substrate.get_block(block_hash=block_hash)
        except Exception as exc:
            print(f"[unstake] block #{block_number} get_block error: {exc}")
            return
        extrinsics = []
        if isinstance(block, dict):
            extrinsics = block.get("extrinsics") or []
            if not extrinsics and isinstance(block.get("block"), dict):
                extrinsics = block["block"].get("extrinsics") or []
        for ext in extrinsics:
            ext_hex = self._ext_to_hex(ext)
            if not ext_hex:
                continue
            account = extract_signer_account_id(ext_hex)
            buy_netuids = parse_buy_netuids(ext_hex)
            if not buy_netuids:
                continue
            await self._handle_trigger_buys(
                subtensor,
                account=account,
                ss58=extract_signer_ss58(ext_hex),
                buy_netuids=buy_netuids,
                source=f"block-ext#{block_number}",
            )

    async def _scan_block_events(
        self, subtensor: AsyncSubtensor, block_hash: str, block_number: int,
    ) -> tuple[int, int]:
        """
        Detect trigger buys from StakeAdded events.
        Returns (stake_added_seen, trigger_matches_attempted).
        """
        try:
            events = await subtensor.substrate.get_events(block_hash)
        except Exception as exc:
            print(f"[unstake] block #{block_number} events error: {exc}")
            return 0, 0

        stake_added = 0
        trigger_hits = 0
        for event in events:
            try:
                ev = event.value if hasattr(event, "value") else event
                if not isinstance(ev, dict):
                    # Some decoders expose event_id at top level
                    mod = getattr(event, "module_id", None) or getattr(event, "pallet", None)
                    eid = getattr(event, "event_id", None) or getattr(event, "name", None)
                    if str(mod) != "SubtensorModule" or str(eid) != "StakeAdded":
                        continue
                    attrs = getattr(event, "attributes", None) or getattr(event, "value", [])
                else:
                    mod = ev.get("module_id") or ev.get("pallet")
                    eid = ev.get("event_id") or ev.get("event") or ev.get("name")
                    if mod != "SubtensorModule" or eid != "StakeAdded":
                        continue
                    attrs = ev.get("attributes", [])

                stake_added += 1
                cold_raw = None
                netuid = None
                if isinstance(attrs, dict):
                    cold_raw = (
                        attrs.get("coldkey")
                        or attrs.get("coldkey_account")
                        or attrs.get("arg0")
                    )
                    netuid = self._coerce_netuid_any(
                        attrs.get("netuid")
                        or attrs.get("netuid_id")
                        or attrs.get("net_uid")
                        or attrs.get("arg4")
                    )
                elif isinstance(attrs, (list, tuple)) and len(attrs) >= 5:
                    # StakeAdded: coldkey, hotkey, tao, alpha, netuid, fee
                    cold_raw = attrs[0]
                    netuid = self._coerce_netuid_any(attrs[4])
                else:
                    continue

                if netuid is None:
                    continue

                account, ss58 = self._coerce_account_any(cold_raw)
                if not self._is_trigger_account(account, ss58):
                    continue
                trigger_hits += 1
                await self._handle_trigger_buys(
                    subtensor,
                    account=account,
                    ss58=ss58,
                    buy_netuids=[netuid],
                    source=f"block-evt#{block_number}",
                )
            except Exception:
                continue
        return stake_added, trigger_hits

    async def _maybe_handle_new_block(
        self,
        subtensor: AsyncSubtensor,
        last_hash: str | None,
        last_block: int,
    ) -> tuple[str | None, int]:
        """
        Head check + detect trigger buys from included block.

        Critical for index lag: fire sells with the *existing* presign FIRST,
        then refresh presign afterward. Never block the sell path on stake RPC.
        """
        head_hash = await subtensor.substrate.get_chain_head()
        if not head_hash or head_hash == last_hash:
            return last_hash, last_block
        block = await subtensor.substrate.get_block_number(head_hash)
        if block <= last_block:
            return head_hash, last_block

        self._block_done.clear()
        self._current_block = block

        # 1) Detect + submit immediately (warm presign).
        stake_n, trig_n = await self._scan_block_events(subtensor, head_hash, block)
        print(
            f"[unstake] new block #{block} — StakeAdded={stake_n} "
            f"trigger_hits={trig_n} held={sorted(self._held_netuids)}"
        )

        # 2) Warm next sells off the critical path.
        need_presign = (
            not self._presigned_raw
            or (block - self._last_presign_block) >= self._presign_every
        )
        if need_presign:
            await self._refresh_presign(subtensor, block)
            self._last_presign_block = block
        return head_hash, block

    def _use_mempool(self) -> bool:
        # Mempool is required to sell while TX is still pending.
        # auto/on → on; only explicit off disables it.
        return MEMPOOL_MODE != "off"

    async def _main_loop(self, subtensor: AsyncSubtensor) -> None:
        """
        Decoupled timings (RPC budget stays flat/lower, lag drops):
          - tick 0.25s: no RPC, keeps head checks snappy
          - head every 0.5s: cheap get_chain_head only; heavy work on new block
          - mempool on its own interval; rate-limit only pauses mempool, not head
        Target: sell lands in buy_block+1 (index diff ≈ 1) via fast block path,
        or same/next block when mempool sees the pending TX.
        """
        public = self._is_public_entrypoint()
        if MEMPOOL_POLL_SEC > 0:
            mempool_min = MEMPOOL_POLL_SEC
        else:
            mempool_min = 1.5 if public else 0.05
        mempool_max = max(mempool_min * 6, 6.0 if public else 2.0)
        mempool_every = mempool_min
        success_streak = 0
        mempool_cooldown_until = 0.0
        last_mempool_at = 0.0
        last_hash: str | None = None
        last_block = self._current_block
        # Head must stay fast even when mempool is cooling — this kills +3 lag.
        head_every_sec = 0.5
        last_head_check = 0.0
        tick_sec = 0.25
        use_mempool = self._use_mempool()

        print(
            f"[unstake] hybrid loop  mempool={'ON' if use_mempool else 'OFF'}  "
            f"mempool_every={mempool_every:.2f}s  "
            f"head_every={head_every_sec:.2f}s  tick={tick_sec:.2f}s  "
            f"presign_every={self._presign_every}  "
            f"triggers={len(self._unstake_ids)}"
        )

        while True:
            self._maybe_reload_env()
            now = time.monotonic()

            # ── Head / block path (independent of mempool backoff) ──────────
            if (now - last_head_check) >= head_every_sec:
                last_head_check = now
                try:
                    last_hash, last_block = await self._maybe_handle_new_block(
                        subtensor, last_hash, last_block,
                    )
                except Exception as exc:
                    if self._rpc_limited(exc):
                        # Brief pause on head only; do not inflate mempool interval.
                        await asyncio.sleep(1.0)
                    else:
                        print(f"[unstake] block maintenance error: {exc}")

            # ── Mempool path (own cadence; cooldown never stalls head) ───────
            now = time.monotonic()
            if (
                use_mempool
                and now >= mempool_cooldown_until
                and (now - last_mempool_at) >= mempool_every
            ):
                last_mempool_at = now
                try:
                    await self._scan_mempool_once(subtensor)
                    success_streak += 1
                    if success_streak >= 8 and mempool_every > mempool_min + 1e-6:
                        mempool_every = max(mempool_min, mempool_every * 0.9)
                        success_streak = 0
                        print(f"[unstake] mempool interval → {mempool_every:.2f}s")
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    if self._rpc_limited(exc):
                        old = mempool_every
                        mempool_every = min(
                            mempool_max, max(mempool_every * 1.5, mempool_min + 0.25)
                        )
                        mempool_cooldown_until = time.monotonic() + mempool_every
                        success_streak = 0
                        if time.monotonic() - self._poll_log_at >= 3.0:
                            self._poll_log_at = time.monotonic()
                            print(
                                f"[unstake] mempool limited — interval "
                                f"{old:.2f}s → {mempool_every:.2f}s "
                                f"(head path unchanged @ {head_every_sec:.1f}s)"
                            )
                    else:
                        print(f"[unstake] mempool error: {exc}")
                        mempool_cooldown_until = time.monotonic() + 0.5

            await asyncio.sleep(tick_sec)

    async def run(self) -> None:
        print(f"[unstake] MAX-SPEED mode — {len(self._unstake_ids)} trigger address(es)")
        if not self._unstake_ids:
            print("[unstake] WARNING: zero decoded trigger AccountIds — sells will never fire")
        for addr in os.getenv("UNSTAKE_ADDRESSES", "").split(","):
            a = addr.strip()
            if a:
                ok = "ok" if self._account_id_from_ss58(a) else "BAD"
                print(f"[unstake]   [{ok}] {a}")
        print(
            f"[unstake] RPC: {self.network}  "
            f"era={self._sell_era_period}  "
            f"presign_every={self._presign_every} blocks  "
            f"held_will_refresh_on_presign"
        )
        print(
            "[unstake] Detect: MEMPOOL + block extrinsics/events "
            "(mempool pause on rate-limit, never fully disabled unless MEMPOOL_MODE=off)\n"
        )

        async with AsyncSubtensor(network=self.network) as subtensor:
            block = await subtensor.get_current_block()
            await self._refresh_presign(subtensor, block)
            self._last_presign_block = block
            await self._main_loop(subtensor)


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
        # Every block we background-refresh stake positions and pre-sign the
        # sell extrinsic.  When a SELL trigger fires we just submit() the
        # pre-built tx — no extra RPC round-trips in the critical path.
        self._presigned_sells: dict[int, object] = {}   # netuid → signed extrinsic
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

    async def _refresh_and_presign(self, subtensor: AsyncSubtensor, current_block: int):
        """
        Background task: fetch stake positions + nonce, then pre-sign a sell
        extrinsic for every netuid where we hold stake.

        Runs once on startup and is re-scheduled on every new block boundary
        (~12 s cadence).  The resulting pre-signed extrinsics are stored in
        self._presigned_sells so that _do_sell can submit without ANY extra
        RPC calls (sub-100 ms critical path vs. 400–700 ms without caching).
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

                # Group positions by netuid and pre-sign one extrinsic per netuid
                netuid_to_targets: dict[int, list[tuple[str, int]]] = {}
                all_targets: list[tuple[str, int]] = []
                for p in positions:
                    if p["stake_rao"] <= 0:
                        continue
                    netuid_to_targets.setdefault(p["netuid"], []).append(
                        (p["hotkey_ss58"], p["netuid"])
                    )
                    all_targets.append((p["hotkey_ss58"], p["netuid"]))

                new_presigned: dict[int, object] = {}
                new_batch: object | None = None
                for netuid, targets in netuid_to_targets.items():
                    try:
                        sell_calls = await asyncio.gather(*[
                            subtensor.substrate.compose_call(
                                call_module="SubtensorModule",
                                call_function="remove_stake_full_limit",
                                call_params={"hotkey": hk, "netuid": nu, "limit_price": None},
                            )
                            for hk, nu in targets
                        ])
                        batch_call = await subtensor.substrate.compose_call(
                            call_module="Utility",
                            call_function="force_batch",
                            call_params={"calls": list(sell_calls)},
                        )
                        extrinsic = await subtensor.substrate.create_signed_extrinsic(
                            call=batch_call,
                            keypair=self.wallet.coldkey,
                            era={"period": self._sell_era_period, "current": current_block},
                            tip=self.tip,
                            nonce=str(nonce),
                        )
                        new_presigned[netuid] = extrinsic
                    except Exception as e:
                        print(f"[presign] netuid={netuid} sign failed: {e}")

                if all_targets:
                    try:
                        sell_calls = await asyncio.gather(*[
                            subtensor.substrate.compose_call(
                                call_module="SubtensorModule",
                                call_function="remove_stake_full_limit",
                                call_params={"hotkey": hk, "netuid": nu, "limit_price": None},
                            )
                            for hk, nu in all_targets
                        ])
                        batch_call = await subtensor.substrate.compose_call(
                            call_module="Utility",
                            call_function="force_batch",
                            call_params={"calls": list(sell_calls)},
                        )
                        new_batch = await subtensor.substrate.create_signed_extrinsic(
                            call=batch_call,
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
                    print(f"[presign] ✓ block=#{current_block}  "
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

                    # Floor avoids hammering public RPCs when MEMPOOL_POLL_SEC=0.
                    await asyncio.sleep(
                        MEMPOOL_POLL_SEC if MEMPOOL_POLL_SEC > 0 else 0.02
                    )

                    # Surface rate-limit errors from the parallel fetch.
                    if isinstance(fetch_results[0], Exception):
                        err = str(fetch_results[0])
                        if "work limit" in err.lower():
                            print(f"[copy] mempool RPC limited — cooling down: {err}")
                            await asyncio.sleep(1.0)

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
            tx_hash = extrinsic_wire_digest(ext_hex) or ""
            if tx_hash and tx_hash in self._seen_mempool:
                continue

            signer = extract_signer_ss58(ext_hex)
            if not signer:
                continue

            signer_lower = signer.lower()
            is_watch = signer_lower in self.watch_addresses
            is_unstake_trigger = signer_lower in self.unstake_addresses
            is_stake_trigger = signer_lower in self.stake_addresses
            if not is_watch and not is_unstake_trigger and not is_stake_trigger:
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
                        print(f"[mempool] Skipping SELL netuid={netuid} — cooldown")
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
                        print(f"[mempool] Skipping mirror-SELL netuid={netuid} — cooldown")
                        continue
                    pending_watch_mirror_sells.add(netuid)
                    continue

                if is_watch and is_buy:
                    if netuid == 0:
                        continue
                    if tx_hash:
                        self._seen_mempool.add(tx_hash)
                    last_bought = self._recent.get(netuid, 0)
                    if self._buy_cooldown_blocks > 0 and (
                        current_block - last_bought < self._buy_cooldown_blocks
                    ):
                        print(f"[mempool] Skipping BUY netuid={netuid} — cooldown")
                        continue
                    print(f"\n[mempool] {signer[:16]}… BUY PENDING netuid={netuid} "
                          f"→ firing OUR buy NOW (same block target)")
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
                if tx_hash:
                    self._seen_mempool.add(tx_hash)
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
                if tx_hash:
                    self._seen_mempool.add(tx_hash)
                for nu in sorted(pending_stake_netuids):
                    self._recent[nu] = current_block
                    self._mempool_done_buys.add(nu)
                    print(f"\n[mempool] STAKE_ADDRESSES unstaked → OUR STAKE NOW  netuid={nu}")
                    asyncio.create_task(
                        self._do_stake_buy(subtensor, nu, current_block),
                        name=f"stake-{nu}",
                    )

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
    ) -> bool:
        current_tip = self.tip
        t0 = time.time()
        for attempt in range(1, 4):
            try:
                receipt = await subtensor.substrate.submit_extrinsic(
                    extrinsic,
                    wait_for_inclusion=False,
                    wait_for_finalization=False,
                )
                print(f"[bot] ✅  {label} submitted in {time.time()-t0:.3f}s  "
                      f"hash={receipt.extrinsic_hash}")
                self._sell_trigger_done(netuids, success=True)
                return True
            except Exception as exc:
                err = str(exc)
                print(f"[bot] ❌  {label} submit error (attempt {attempt}): {err}")
                err_lower = err.lower()
                if "priority is too low" in err_lower and attempt < 3:
                    current_tip *= 10
                    print(f"[bot] ⚡  Retrying with 10× tip = {current_tip} RAO …")
                    extrinsic = await self._resign_sell(
                        subtensor, netuids, block_number, current_tip,
                    )
                    if extrinsic is None:
                        break
                    continue
                if "temporarily banned" in err_lower and attempt < 3:
                    await asyncio.sleep(0.05 * attempt)
                    extrinsic = await self._resign_sell(
                        subtensor, netuids, block_number, current_tip,
                    )
                    if extrinsic is None:
                        break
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
            sell_calls = await asyncio.gather(*[
                subtensor.substrate.compose_call(
                    call_module="SubtensorModule",
                    call_function="remove_stake_full_limit",
                    call_params={"hotkey": hk, "netuid": nu, "limit_price": None},
                )
                for hk, nu in targets
            ])
            batch_call = await subtensor.substrate.compose_call(
                call_module="Utility",
                call_function="force_batch",
                call_params={"calls": list(sell_calls)},
            )
            coldkey_ss58 = self.wallet.coldkeypub.ss58_address
            if use_cached_nonce and self._cached_nonce is not None:
                nonce = self._cached_nonce
            else:
                nonce = await subtensor.substrate.get_account_nonce(coldkey_ss58)
            return await subtensor.substrate.create_signed_extrinsic(
                call=batch_call,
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

        Fast path: if a pre-signed extrinsic is cached from the last block
        boundary refresh, submit it immediately (no extra RPC calls → sub-100 ms).
        Slow path fallback: auto-discover hotkey via StakeInfoRuntimeApi and
        build/sign/submit fresh (~400–700 ms).
        """
        print(f"\n{'='*60}")
        print(f"  SELL (unstake)  netuid={netuid}")
        print(f"  triggered at block #{block_number}")
        print(f"{'='*60}")

        # ── Fast path: pre-signed extrinsic ──────────────────────────────────
        async with self._presign_lock:
            presigned = self._presigned_sells.pop(netuid, None)
            cache_age = block_number - self._pos_cache_block

        if presigned is not None and cache_age <= 2:
            print(f"[bot] ⚡ Using pre-signed SELL (cache age={cache_age} block(s))")
            if await self._submit_sell_extrinsic(
                subtensor, presigned, [netuid],
                block_number=block_number, label="SELL (pre-signed)",
            ):
                return
            print(f"[bot] Pre-signed path failed, falling back to fresh sign …")

        # ── Slow path fallback ────────────────────────────────────────────────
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
