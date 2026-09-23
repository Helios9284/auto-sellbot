"""Fast extrinsic wire helpers for mempool stake/unstake detection."""

from __future__ import annotations

import hashlib
import struct

from scalecodec.utils.ss58 import ss58_encode

SS58_FORMAT = 42
SUBTENSOR_MODULE = 7
UTILITY_MODULE = 11

ADD_STAKE_IDX = 2
ADD_STAKE_LIMIT_IDX = 88
REMOVE_STAKE_IDX = 3
REMOVE_STAKE_LIMIT_IDX = 89
REMOVE_STAKE_FULL_LIMIT_IDX = 103
UNSTAKE_ALL_IDX = 83

FORCE_BATCH_IDX = 4
BATCH_IDX = 0
BATCH_ALL_IDX = 2

BUY_CALL_IDXS = frozenset({ADD_STAKE_IDX, ADD_STAKE_LIMIT_IDX})
SELL_CALL_IDXS = frozenset({
    REMOVE_STAKE_IDX,
    REMOVE_STAKE_LIMIT_IDX,
    REMOVE_STAKE_FULL_LIMIT_IDX,
    UNSTAKE_ALL_IDX,
})
BATCH_CALL_IDXS = frozenset({FORCE_BATCH_IDX, BATCH_IDX, BATCH_ALL_IDX})

_CALL_SIZES: dict[tuple[int, int], int] = {
    (SUBTENSOR_MODULE, ADD_STAKE_IDX): 44,
    (SUBTENSOR_MODULE, ADD_STAKE_LIMIT_IDX): 53,
    (SUBTENSOR_MODULE, REMOVE_STAKE_IDX): 44,
    (SUBTENSOR_MODULE, REMOVE_STAKE_LIMIT_IDX): 53,
    (SUBTENSOR_MODULE, REMOVE_STAKE_FULL_LIMIT_IDX): 37,
    (SUBTENSOR_MODULE, UNSTAKE_ALL_IDX): 34,
}

# 8 bytes: far fewer birthday collisions than 4 while still cheap to compute.
_WIRE_DIGEST_BLAKE_BYTES = 8


def read_compact(data: bytes, off: int) -> tuple[int, int]:
    first = data[off]
    mode = first & 0x03
    if mode == 0:
        return first >> 2, off + 1
    if mode == 1:
        return int.from_bytes(data[off : off + 2], "little") >> 2, off + 2
    if mode == 2:
        return int.from_bytes(data[off : off + 4], "little") >> 2, off + 4
    nb = (first >> 2) + 4
    return int.from_bytes(data[off + 1 : off + 1 + nb], "little"), off + 1 + nb


def _ext_bytes(ext_hex: str) -> bytes | None:
    try:
        t = str(ext_hex).strip()
        return bytes.fromhex(t[2:] if t.startswith("0x") else t)
    except ValueError:
        return None


def extrinsic_wire_digest(ext_hex: str) -> str | None:
    raw = _ext_bytes(ext_hex)
    if raw is None:
        return None
    return hashlib.blake2b(raw, digest_size=_WIRE_DIGEST_BLAKE_BYTES).hexdigest()


def _walk_signed(raw: bytes) -> tuple[int, int, int, int] | None:
    """Return (era_offset, root_call_offset, nonce, tip) for a signed extrinsic."""
    try:
        _, off = read_compact(raw, 0)
        if not (raw[off] & 0x80):
            return None
        off += 1
        off += 1 + 32
        sig_type = raw[off]
        off += 1
        if sig_type in (0x00, 0x01):
            off += 64
        elif sig_type == 0x02:
            off += 65
        else:
            return None
        era_off = off
        off += 1 if raw[off] == 0 else 2
        nonce, off = read_compact(raw, off)
        tip, off = read_compact(raw, off)
        off += 1
        if off + 1 >= len(raw):
            return None
        return era_off, off, nonce, tip
    except Exception:
        return None


def _root_call_offset(raw: bytes) -> int | None:
    walked = _walk_signed(raw)
    return None if walked is None else walked[1]


def _decode_era(raw: bytes, off: int) -> tuple[int, int] | None:
    """Decode a SCALE MortalEra at `off`. None means immortal or malformed."""
    if raw[off] == 0:
        return None
    if off + 2 > len(raw):
        return None
    encoded = raw[off] | (raw[off + 1] << 8)
    period = 2 << (encoded % (1 << 4))
    quantize_factor = max(period >> 12, 1)
    phase = (encoded >> 4) * quantize_factor
    if period < 4 or phase >= period:
        return None
    return period, phase


def extract_era(ext_hex: str) -> tuple[int, int] | None:
    """(period, phase) of the extrinsic's mortal era; None if immortal/unparseable."""
    raw = _ext_bytes(ext_hex)
    if raw is None:
        return None
    walked = _walk_signed(raw)
    if walked is None:
        return None
    return _decode_era(raw, walked[0])


def extract_fee_meta(ext_hex: str) -> tuple[int, int | None] | None:
    """
    (tip, era_period) of a signed extrinsic — the two fields that decide where the
    block author puts it.

    Priority is derived from the tip and is compared before era, which is compared
    before queue position.  Reading these off a rival's tx is the only way to tell
    whether it can be outranked without paying a tip of our own.
    """
    raw = _ext_bytes(ext_hex)
    if raw is None:
        return None
    walked = _walk_signed(raw)
    if walked is None:
        return None
    era = _decode_era(raw, walked[0])
    return walked[3], (era[0] if era is not None else None)


def extrinsic_hash(ext_hex: str) -> str | None:
    """blake2-256 of the submitted extrinsic bytes — matches the node's tx hash."""
    raw = _ext_bytes(ext_hex)
    if raw is None:
        return None
    return "0x" + hashlib.blake2b(raw, digest_size=32).hexdigest()


def extract_signer_account_id(ext_hex: str) -> bytes | None:
    """Raw 32-byte AccountId — no ss58 encode (fast path for address matching)."""
    raw = _ext_bytes(ext_hex)
    if raw is None:
        return None
    try:
        _, off = read_compact(raw, 0)
        if not (raw[off] & 0x80):
            return None
        off += 1
        if raw[off] != 0x00:
            return None
        off += 1
        if off + 32 > len(raw):
            return None
        return raw[off : off + 32]
    except Exception:
        return None


def extract_signer_ss58(ext_hex: str, *, ss58_format: int = SS58_FORMAT) -> str | None:
    account = extract_signer_account_id(ext_hex)
    if account is None:
        return None
    try:
        return ss58_encode(account, ss58_format=ss58_format)
    except Exception:
        return None


def _netuid_at(raw: bytes, off: int) -> int | None:
    if off + 36 > len(raw):
        return None
    netuid = struct.unpack("<H", raw[off + 34 : off + 36])[0]
    if 0 <= netuid < 4096:
        return netuid
    return None


def _parse_calls(raw: bytes, off: int, end: int) -> list[tuple[bool, int | None]]:
    """Return [(is_buy, netuid_or_none), ...] from encoded RuntimeCall bytes."""
    out: list[tuple[bool, int | None]] = []
    while off < end:
        if off + 2 > end:
            break
        module = raw[off]
        call_idx = raw[off + 1]
        key = (module, call_idx)

        if module == UTILITY_MODULE and call_idx in BATCH_CALL_IDXS:
            vec_len, inner = read_compact(raw, off + 2)
            for _ in range(vec_len):
                if inner >= end:
                    break
                sub_end = end
                size = _CALL_SIZES.get((raw[inner], raw[inner + 1]))
                if size is not None and inner + size <= end:
                    sub_end = inner + size
                out.extend(_parse_calls(raw, inner, sub_end))
                if size is not None:
                    inner += size
                else:
                    break
            return out

        size = _CALL_SIZES.get(key)
        if size is None or off + size > end:
            break

        if call_idx in BUY_CALL_IDXS:
            out.append((True, _netuid_at(raw, off)))
        elif call_idx in SELL_CALL_IDXS:
            if call_idx == UNSTAKE_ALL_IDX:
                out.append((False, None))
            else:
                out.append((False, _netuid_at(raw, off)))
        off += size
    return out


def parse_buy_netuids(ext_hex: str) -> list[int]:
    """Return netuids where this extrinsic adds stake (add_stake / add_stake_limit)."""
    netuids: list[int] = []
    for is_buy, netuid in parse_stake_calls(ext_hex):
        if is_buy and netuid is not None and netuid >= 0:
            netuids.append(netuid)
    return netuids


def parse_stake_calls(ext_hex: str) -> list[tuple[bool, int | None]]:
    """
    Parse buy/sell stake calls from raw mempool hex without metadata decode.
    Returns list of (is_buy, netuid). netuid may be None for unstake_all.
    """
    raw = _ext_bytes(ext_hex)
    if raw is None:
        return []
    off = _root_call_offset(raw)
    if off is None:
        return []
    return _parse_calls(raw, off, len(raw))
