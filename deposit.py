"""Sunny Valley deposit engine (one file).
Run by server.js as a child process. Parts, top to bottom:
  1. HD wallet: one deposit address per player from HD_MASTER_MNEMONIC
  2. Chain deposits: BSC (USDT/USDC/BNB), Solana, sweeping to your own wallets
  3. Extra methods: Polygon USDT and Binance Pay
  4. Worker: small HTTP API on 127.0.0.1 that server.js talks to
"""
from __future__ import annotations

# ======================================================================
# 1. HD wallet
# ======================================================================
"""Pure-python wallet primitives for Easy Shop crypto deposits (no third-party packages).

Provides:
  * BIP39 seed from mnemonic, BIP32 (secp256k1) and SLIP-0010 (ed25519) derivation
  * keccak256, EVM address (EIP-55), legacy EIP-155 transaction signing, ERC20 helpers
  * Solana address (base58), legacy SOL transfer transaction signing

Everything here is verified against published test vectors in tests_hdwallet.py.
Private keys only ever exist inside the process, derived on demand from the seed
phrase held in an environment variable.
"""

import hashlib
import hmac
import unicodedata

# ============================================================== keccak-256 ==
_MASK64 = (1 << 64) - 1


def _rotl(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def _make_keccak_tables():
    rot = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        rot[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5

    def lfsr(t: int) -> int:
        r = 1
        for _ in range(t % 255):
            r <<= 1
            if r & 0x100:
                r ^= 0x171
        return r & 1

    rcs = []
    for ir in range(24):
        rc = 0
        for j in range(7):
            if lfsr(j + 7 * ir):
                rc |= 1 << ((1 << j) - 1)
        rcs.append(rc)
    return rot, rcs


_ROT, _RC = _make_keccak_tables()


def _keccak_f(a: list[int]) -> None:
    # a is a flat list of 25 lanes, index = x + 5*y
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(a[x + 5 * y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= _RC[rnd]


def keccak256(data: bytes) -> bytes:
    rate = 136
    state = [0] * 25
    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f(state)
    out = b"".join(state[i].to_bytes(8, "little") for i in range(4))
    return out[:32]


# ================================================================ secp256k1 ==
_P = 2**256 - 2**32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_INF = None


def _jdouble(pt):
    x, y, z = pt
    if y == 0:
        return (0, 1, 0)
    s = (4 * x * y * y) % _P
    m = (3 * x * x) % _P
    nx = (m * m - 2 * s) % _P
    ny = (m * (s - nx) - 8 * pow(y, 4, _P)) % _P
    nz = (2 * y * z) % _P
    return (nx, ny, nz)


def _jadd(p1, p2):
    if p1[2] == 0:
        return p2
    if p2[2] == 0:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1s = z1 * z1 % _P
    z2s = z2 * z2 % _P
    u1 = x1 * z2s % _P
    u2 = x2 * z1s % _P
    s1 = y1 * z2s * z2 % _P
    s2 = y2 * z1s * z1 % _P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jdouble(p1)
    h = (u2 - u1) % _P
    r = (s2 - s1) % _P
    h2 = h * h % _P
    h3 = h * h2 % _P
    v = u1 * h2 % _P
    nx = (r * r - h3 - 2 * v) % _P
    ny = (r * (v - nx) - s1 * h3) % _P
    nz = h * z1 * z2 % _P
    return (nx, ny, nz)


def _to_affine(pt):
    x, y, z = pt
    if z == 0:
        return None
    zi = pow(z, -1, _P)
    zi2 = zi * zi % _P
    return (x * zi2 % _P, y * zi2 * zi % _P)


def _mul(k: int, point_affine) -> tuple[int, int] | None:
    k %= _N
    if k == 0 or point_affine is None:
        return None
    base = (point_affine[0], point_affine[1], 1)
    acc = (0, 1, 0)
    while k:
        if k & 1:
            acc = _jadd(acc, base)
        base = _jdouble(base)
        k >>= 1
    return _to_affine(acc)


def _add_affine(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return _to_affine(_jadd((a[0], a[1], 1), (b[0], b[1], 1)))


_G = (_GX, _GY)


def secp_pubkey(priv: int) -> tuple[int, int]:
    pt = _mul(priv, _G)
    if pt is None:
        raise ValueError("invalid private key")
    return pt


def compress(pt: tuple[int, int]) -> bytes:
    return (b"\x03" if pt[1] & 1 else b"\x02") + pt[0].to_bytes(32, "big")


def _decompress(data: bytes) -> tuple[int, int]:
    x = int.from_bytes(data[1:], "big")
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if (y & 1) != (data[0] & 1):
        y = _P - y
    return (x, y)


def _rfc6979_k(priv: int, h1: bytes):
    x = priv.to_bytes(32, "big")
    h = (int.from_bytes(h1, "big") % _N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            yield cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_sign(priv: int, msg_hash: bytes) -> tuple[int, int, int]:
    """Deterministic (RFC6979) secp256k1 signature. Returns (r, s, recovery_id), low-s."""
    z = int.from_bytes(msg_hash, "big")
    for k in _rfc6979_k(priv, msg_hash):
        pt = _mul(k, _G)
        if pt is None:
            continue
        r = pt[0] % _N
        if r == 0:
            continue
        s = pow(k, -1, _N) * (z + r * priv) % _N
        if s == 0:
            continue
        rec = (pt[1] & 1) | (2 if pt[0] >= _N else 0)
        if s > _N // 2:
            s = _N - s
            rec ^= 1
        return r, s, rec
    raise RuntimeError("unreachable")


# ============================================================ BIP39 / BIP32 ==
def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    m = unicodedata.normalize("NFKD", " ".join(mnemonic.split()))
    salt = unicodedata.normalize("NFKD", "mnemonic" + passphrase)
    return hashlib.pbkdf2_hmac("sha512", m.encode(), salt.encode(), 2048, 64)


class Bip32Node:
    """secp256k1 BIP32 node (private)."""

    def __init__(self, key: int, chain: bytes):
        self.key = key
        self.chain = chain
        self._pub: tuple[int, int] | None = None

    @classmethod
    def from_seed(cls, seed: bytes) -> "Bip32Node":
        i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
        return cls(int.from_bytes(i[:32], "big"), i[32:])

    @property
    def pub(self) -> tuple[int, int]:
        if self._pub is None:
            self._pub = secp_pubkey(self.key)
        return self._pub

    def child(self, index: int) -> "Bip32Node":
        if index >= 0x80000000:
            data = b"\x00" + self.key.to_bytes(32, "big") + index.to_bytes(4, "big")
        else:
            data = compress(self.pub) + index.to_bytes(4, "big")
        i = hmac.new(self.chain, data, hashlib.sha512).digest()
        il = int.from_bytes(i[:32], "big")
        if il >= _N:
            raise ValueError("invalid child, try next index")
        k = (il + self.key) % _N
        if k == 0:
            raise ValueError("invalid child, try next index")
        return Bip32Node(k, i[32:])

    def derive(self, path: str) -> "Bip32Node":
        node = self
        for part in path.strip().split("/"):
            if part in ("m", ""):
                continue
            hard = part.endswith("'")
            idx = int(part.rstrip("'"))
            node = node.child(idx + (0x80000000 if hard else 0))
        return node


# ===================================================================== EVM ==
def evm_address_from_pub(pt: tuple[int, int]) -> str:
    raw = pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    addr = keccak256(raw)[12:].hex()
    return to_checksum(addr)


def to_checksum(addr_hex: str) -> str:
    a = addr_hex.lower().replace("0x", "")
    h = keccak256(a.encode()).hex()
    return "0x" + "".join(c.upper() if int(h[i], 16) >= 8 else c for i, c in enumerate(a))


def is_evm_address(a: str) -> bool:
    if not isinstance(a, str) or len(a) != 42 or not a.startswith("0x"):
        return False
    try:
        int(a[2:], 16)
    except ValueError:
        return False
    return True


def _rlp_int(n: int) -> bytes:
    return b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")


def _rlp(item) -> bytes:
    if isinstance(item, int):
        item = _rlp_int(item)
    if isinstance(item, (bytes, bytearray)):
        b = bytes(item)
        if len(b) == 1 and b[0] < 0x80:
            return b
        return _rlp_len(len(b), 0x80) + b
    payload = b"".join(_rlp(i) for i in item)
    return _rlp_len(len(payload), 0xC0) + payload


def _rlp_len(n: int, offset: int) -> bytes:
    if n < 56:
        return bytes([offset + n])
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(lb)]) + lb


def sign_legacy_tx(priv: int, *, nonce: int, gas_price: int, gas: int, to: str,
                   value: int, data: bytes, chain_id: int) -> tuple[bytes, bytes]:
    """EIP-155 legacy transaction. Returns (raw_tx, signing_hash)."""
    to_b = bytes.fromhex(to[2:])
    unsigned = _rlp([nonce, gas_price, gas, to_b, value, data, chain_id, 0, 0])
    h = keccak256(unsigned)
    r, s, rec = ecdsa_sign(priv, h)
    v = chain_id * 2 + 35 + (rec & 1)
    raw = _rlp([nonce, gas_price, gas, to_b, value, data, v, r, s])
    return raw, h


TRANSFER_TOPIC = "0x" + keccak256(b"Transfer(address,address,uint256)").hex()


def erc20_transfer_data(to: str, amount: int) -> bytes:
    return bytes.fromhex("a9059cbb") + bytes(12) + bytes.fromhex(to[2:]) + amount.to_bytes(32, "big")


def erc20_balance_data(addr: str) -> bytes:
    return bytes.fromhex("70a08231") + bytes(12) + bytes.fromhex(addr[2:])


def pad_topic_address(addr: str) -> str:
    return "0x" + "0" * 24 + addr[2:].lower()


# ================================================================== base58 ==
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + _B58.index(c)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def is_sol_address(a: str) -> bool:
    try:
        return isinstance(a, str) and 32 <= len(a) <= 44 and len(b58decode(a)) == 32
    except ValueError:
        return False


# ================================================================= ed25519 ==
_EP = 2**255 - 19
_EQ = 2**252 + 27742317777372353535851937790883648493
_ED = (-121665 * pow(121666, -1, _EP)) % _EP
_EI = pow(2, (_EP - 1) // 4, _EP)


def _recover_x(y: int, sign: int) -> int:
    x2 = (y * y - 1) * pow(_ED * y * y + 1, -1, _EP) % _EP
    x = pow(x2, (_EP + 3) // 8, _EP)
    if (x * x - x2) % _EP:
        x = x * _EI % _EP
    if (x * x - x2) % _EP:
        raise ValueError("not on curve")
    if (x & 1) != sign:
        x = _EP - x
    return x


_EGY = 4 * pow(5, -1, _EP) % _EP
_EGX = _recover_x(_EGY, 0)
_EG = (_EGX, _EGY, 1, _EGX * _EGY % _EP)


def _ed_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _EP
    b = (p[1] + p[0]) * (q[1] + q[0]) % _EP
    c = 2 * p[3] * q[3] * _ED % _EP
    d = 2 * p[2] * q[2] % _EP
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _EP, g * h % _EP, f * g % _EP, e * h % _EP)


def _ed_mul(s: int, pt):
    acc = (0, 1, 1, 0)
    while s:
        if s & 1:
            acc = _ed_add(acc, pt)
        pt = _ed_add(pt, pt)
        s >>= 1
    return acc


def _ed_compress(pt) -> bytes:
    zi = pow(pt[2], -1, _EP)
    x, y = pt[0] * zi % _EP, pt[1] * zi % _EP
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed25519_pubkey(seed32: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_compress(_ed_mul(a, _EG))


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _ed_compress(_ed_mul(a, _EG))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _EQ
    big_r = _ed_compress(_ed_mul(r, _EG))
    k = int.from_bytes(hashlib.sha512(big_r + pub + msg).digest(), "little") % _EQ
    s = (r + k * a) % _EQ
    return big_r + s.to_bytes(32, "little")


def slip10_ed25519(seed: bytes, path: str) -> bytes:
    """SLIP-0010 ed25519 derivation (all path segments must be hardened). Returns 32-byte seed."""
    i = hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()
    key, chain = i[:32], i[32:]
    for part in path.strip().split("/"):
        if part in ("m", ""):
            continue
        if not part.endswith("'"):
            raise ValueError("ed25519 needs hardened path")
        idx = int(part[:-1]) + 0x80000000
        i = hmac.new(chain, b"\x00" + key + idx.to_bytes(4, "big"), hashlib.sha512).digest()
        key, chain = i[:32], i[32:]
    return key


# ================================================================== Solana ==
def _compact(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


SYSTEM_PROGRAM = bytes(32)


def sol_transfer_tx(seed32: bytes, to_addr: str, lamports: int, blockhash_b58: str) -> bytes:
    """Legacy transaction with one System Program transfer, fee payer = sender."""
    sender = ed25519_pubkey(seed32)
    to = b58decode(to_addr)
    if len(to) != 32:
        raise ValueError("bad SOL address")
    data = (2).to_bytes(4, "little") + lamports.to_bytes(8, "little")
    message = (
        bytes([1, 0, 1])
        + _compact(3) + sender + to + SYSTEM_PROGRAM
        + b58decode(blockhash_b58)
        + _compact(1)
        + bytes([2]) + _compact(2) + bytes([0, 1]) + _compact(len(data)) + data
    )
    sig = ed25519_sign(seed32, message)
    return _compact(1) + sig + message


# ============================================================ HD wallet API ==
EVM_PATH_BASE = "m/44'/60'/0'/0"
SOL_PATH = "m/44'/501'/{i}'/0'"


class HDWallet:
    """Deterministic per-user deposit addresses from one mnemonic.

    index 0 is reserved on EVM as the 'gas tank'; users start from index 1.
    """

    def __init__(self, mnemonic: str, passphrase: str = ""):
        if len(mnemonic.split()) not in (12, 15, 18, 21, 24):
            raise ValueError("mnemonic must have 12/15/18/21/24 words")
        self._seed = mnemonic_to_seed(mnemonic, passphrase)
        root = Bip32Node.from_seed(self._seed)
        self._evm_parent = root.derive(EVM_PATH_BASE)          # m/44'/60'/0'/0  -> token addresses + gas tank
        self._bnb_parent = root.derive("m/44'/60'/0'/1")       # m/44'/60'/0'/1  -> native-BNB-only addresses

    def evm_node(self, index: int) -> Bip32Node:
        return self._evm_parent.child(index)

    def evm_address(self, index: int) -> str:
        return evm_address_from_pub(self.evm_node(index).pub)

    def evm_key(self, index: int) -> int:
        return self.evm_node(index).key

    def bnb_address(self, index: int) -> str:
        return evm_address_from_pub(self._bnb_parent.child(index).pub)

    def bnb_key(self, index: int) -> int:
        return self._bnb_parent.child(index).key

    def sol_seed(self, index: int) -> bytes:
        return slip10_ed25519(self._seed, SOL_PATH.format(i=index))

    def sol_address(self, index: int) -> str:
        return b58encode(ed25519_pubkey(self.sol_seed(index)))

# ======================================================================
# 2. Chain deposits
# ======================================================================
"""On-chain crypto deposits for Easy Shop.

Assets : USDT / USDC / BNB on BNB Smart Chain (BEP20) and SOL on Solana.
Design : one HD seed (env HD_MASTER_MNEMONIC) -> a permanent personal address per user.
         A scanner credits the user's balance automatically once a deposit is confirmed,
         then a sweeper moves the funds to your own collection wallets (optional).

Environment variables
  HD_MASTER_MNEMONIC      12/24 word seed phrase (REQUIRED to enable; never commit it)
  BSC_RPC_URL             default https://bsc-dataseed.binance.org  (comma separate several for fallback)
  SOL_RPC_URL             default https://api.mainnet-beta.solana.com
  BSC_COLLECTION_WALLET   your own BEP20 address that receives swept funds (enables auto-sweep)
  SOL_COLLECTION_WALLET   your own Solana address that receives swept funds
  DEPOSIT_CONFIRMATIONS   BSC confirmations for token deposits (default 20)
  USDT_BEP20_CONTRACT / USDC_BEP20_CONTRACT   override token contracts
"""

import asyncio
import base64
import logging
import os
import time
from decimal import ROUND_DOWN, Decimal
from typing import Awaitable, Callable

import aiohttp


log = logging.getLogger("shopbot.deposits")

# ----------------------------------------------------------------- config ---
MNEMONIC = os.getenv("HD_MASTER_MNEMONIC", "").strip()
BSC_RPC_URLS = [u.strip() for u in os.getenv("BSC_RPC_URL", "https://bsc-dataseed.binance.org").split(",") if u.strip()]
SOL_RPC_URLS = [u.strip() for u in os.getenv("SOL_RPC_URL", "https://api.mainnet-beta.solana.com").split(",") if u.strip()]
BSC_COLLECTION = os.getenv("BSC_COLLECTION_WALLET", "").strip()
SOL_COLLECTION = os.getenv("SOL_COLLECTION_WALLET", "").strip()
CONFIRMATIONS = int(os.getenv("DEPOSIT_CONFIRMATIONS", "20") or 20)
USDT_CONTRACT = os.getenv("USDT_BEP20_CONTRACT", "0x55d398326f99059fF775485246999027B3197955").strip()
USDC_CONTRACT = os.getenv("USDC_BEP20_CONTRACT", "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d").strip()
BSC_CHAIN_ID = 56
SCAN_INTERVAL = 20  # seconds, while someone is depositing
IDLE_INTERVAL = 90  # seconds, when nobody opened a deposit screen lately (saves RPC + DB traffic)
HOT_SECONDS = 3600
TOKEN_GAS_LIMIT = 100_000
GAS_TANK_LOW_BNB = Decimal(os.getenv("GAS_TANK_LOW_BNB", "0.0005"))  # alert below this (about $0.35)
NATIVE_CONFIRM_BLOCKS = 5
NATIVE_SWEEP_DONE_BLOCKS = 10
SOL_FEE_LAMPORTS = 5000
ASSETS = ("USDT", "USDC", "BNB", "SOL")
# Every deposit option a customer can see (order = menu order). Keys are also used for the admin on/off switches.
METHODS = {
    "USDT": "USDT (BEP20)",
    "USDC": "USDC (BEP20)",
    "BNB": "BNB (BEP20)",
    "SOL": "SOL (Solana)",
    "USDT_POL": "USDT (Polygon)",
    "BINANCEPAY": "Binance Pay",
}
ASSET_LABEL = METHODS

SCHEMA = """
ALTER TABLE users ADD COLUMN IF NOT EXISTS dep_index INT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS dep_evm TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS dep_bnb TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS dep_sol TEXT;
CREATE SEQUENCE IF NOT EXISTS dep_index_seq START 1;

CREATE TABLE IF NOT EXISTS chain_deposits (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL,
    chain        TEXT NOT NULL,
    asset        TEXT NOT NULL,
    tx_ref       TEXT NOT NULL,
    log_idx      INT NOT NULL DEFAULT 0,
    amount_units NUMERIC(40, 18) NOT NULL,
    usd          NUMERIC(14, 2) NOT NULL,
    rate         NUMERIC(20, 8),
    address      TEXT,
    swept        BOOLEAN NOT NULL DEFAULT FALSE,
    sweep_tx     TEXT,
    sweep_error  TEXT,
    sweep_claim  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (chain, tx_ref, log_idx)
);
CREATE INDEX IF NOT EXISTS chain_deposits_user_idx ON chain_deposits (user_id, id DESC);

CREATE TABLE IF NOT EXISTS bnb_state (
    address      TEXT PRIMARY KEY,
    user_id      BIGINT NOT NULL,
    dep_index    INT NOT NULL,
    held_wei     NUMERIC(60, 0) NOT NULL DEFAULT 0,
    pend_tx      TEXT,
    pend_since   TIMESTAMPTZ,
    watch_until  TIMESTAMPTZ
);
"""


class RpcError(Exception):
    pass


class JsonRpc:
    """Minimal JSON-RPC over HTTP with endpoint fallback and retries."""

    def __init__(self, urls: list[str]):
        self.urls = urls
        self._session: aiohttp.ClientSession | None = None
        self._i = 0

    async def call(self, method: str, params: list):
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=25))
        last: Exception | None = None
        for attempt in range(max(3, len(self.urls))):
            url = self.urls[(self._i + attempt) % len(self.urls)]
            try:
                async with self._session.post(
                    url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
                ) as r:
                    if r.status == 429:
                        await asyncio.sleep(1.5 * (attempt + 1))
                        last = RpcError("rate limited (429)")
                        continue
                    data = await r.json(content_type=None)
                if "error" in data and data["error"]:
                    raise RpcError(f"{method}: {data['error']}")
                self._i = (self._i + attempt) % len(self.urls)
                return data.get("result")
            except RpcError as e:
                last = e
                if "limit" in str(e).lower() or "rate" in str(e).lower():
                    await asyncio.sleep(1.0)
                else:
                    break  # a real RPC error will not fix itself by retrying
            except Exception as e:  # network
                last = e
                await asyncio.sleep(0.5 * (attempt + 1))
        raise RpcError(str(last))

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()


def _q2(x: Decimal) -> Decimal:
    return x.quantize(Decimal("0.01"), rounding=ROUND_DOWN)


class CryptoDeposits:
    def __init__(self, get_pool: Callable, get_setting: Callable[[str], Awaitable[str | None]],
                 on_credit: Callable[..., Awaitable[None]], on_alert: Callable[[str], Awaitable[None]]):
        self._pool = get_pool
        self._get_setting = get_setting
        self._on_credit = on_credit
        self._on_alert = on_alert
        self.bsc = JsonRpc(BSC_RPC_URLS)
        self.sol = JsonRpc(SOL_RPC_URLS)
        self.hd: hw.HDWallet | None = None
        self.error: str | None = None
        if MNEMONIC:
            try:
                self.hd = hw.HDWallet(MNEMONIC)
            except Exception as e:  # never log the phrase
                self.error = f"HD_MASTER_MNEMONIC invalid: {e}"
        else:
            self.error = "HD_MASTER_MNEMONIC is not set"
        self.tokens = {
            "USDT": {"contract": USDT_CONTRACT.lower(), "decimals": 18},
            "USDC": {"contract": USDC_CONTRACT.lower(), "decimals": 18},
        }
        self._prices: dict[str, tuple[Decimal, float]] = {}
        self._sweep_lock = asyncio.Lock()
        self._gas_alert_ts = 0.0
        self._last_native_full = 0.0
        self._hot_until = 0.0
        self.status_info: dict = {}
        self._addr_cache: dict[int, tuple[str, str, str]] = {}

    # ----------------------------------------------------------- basics ---
    @property
    def enabled(self) -> bool:
        return self.hd is not None

    @property
    def sweep_bsc_ready(self) -> bool:
        return self.enabled and hw.is_evm_address(BSC_COLLECTION)

    @property
    def sweep_sol_ready(self) -> bool:
        return self.enabled and hw.is_sol_address(SOL_COLLECTION)

    def touch(self) -> None:
        """A user is looking at a deposit screen (or was just credited): scan fast for the next hour."""
        self._hot_until = time.time() + HOT_SECONDS

    def scan_sleep(self) -> int:
        return SCAN_INTERVAL if time.time() < self._hot_until else IDLE_INTERVAL

    async def _sweep_on(self) -> bool:
        return (await self._get_setting("dep_sweep")) != "0"

    async def asset_on(self, asset: str) -> bool:
        return (await self._get_setting(f"dep_off:{asset}")) != "1"

    async def min_deposit(self) -> Decimal:
        try:
            return Decimal(await self._get_setting("dep_min") or "0.1").quantize(Decimal("0.01"))
        except Exception:
            return Decimal("0.10")

    def gas_tank_address(self) -> str | None:
        return self.hd.evm_address(0) if self.hd else None

    # --------------------------------------------------------- addresses ---
    async def ensure_addresses(self, user_id: int) -> dict | None:
        """Permanent personal addresses for this user (created on first use)."""
        self.touch()
        if not self.hd:
            return None
        pool = self._pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT dep_index, dep_evm, dep_bnb, dep_sol FROM users WHERE id=$1", user_id)
            if row is None:
                return None
            if row["dep_index"] is None or not row["dep_evm"] or not row["dep_bnb"] or not row["dep_sol"]:
                idx = row["dep_index"]
                if idx is None:
                    idx = await conn.fetchval(
                        "UPDATE users SET dep_index = nextval('dep_index_seq') WHERE id=$1 AND dep_index IS NULL "
                        "RETURNING dep_index", user_id)
                    if idx is None:
                        idx = await conn.fetchval("SELECT dep_index FROM users WHERE id=$1", user_id)
                evm, bnb, sol = await asyncio.to_thread(self._derive, idx)
                await conn.execute("UPDATE users SET dep_evm=$2, dep_bnb=$3, dep_sol=$4 WHERE id=$1", user_id, evm, bnb, sol)
                await conn.execute(
                    "INSERT INTO bnb_state (address, user_id, dep_index) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
                    bnb, user_id, idx)
                row = {"dep_index": idx, "dep_evm": evm, "dep_bnb": bnb, "dep_sol": sol}
        return {"index": row["dep_index"], "evm": row["dep_evm"], "bnb": row["dep_bnb"], "sol": row["dep_sol"]}

    def _derive(self, idx: int) -> tuple[str, str, str]:
        if idx not in self._addr_cache:
            self._addr_cache[idx] = (self.hd.evm_address(idx), self.hd.bnb_address(idx), self.hd.sol_address(idx))
        return self._addr_cache[idx]

    async def watch_bnb(self, user_id: int) -> None:
        async with self._pool().acquire() as conn:
            await conn.execute(
                "UPDATE bnb_state SET watch_until = now() + interval '24 hours' WHERE user_id=$1", user_id)

    # ------------------------------------------------------------ prices ---
    async def price(self, asset: str) -> Decimal | None:
        if asset in ("USDT", "USDC"):
            return Decimal("1")
        cached = self._prices.get(asset)
        if cached and time.time() - cached[1] < 90:
            return cached[0]
        sym = {"BNB": "BNBUSDT", "SOL": "SOLUSDT"}[asset]
        cg = {"BNB": "binancecoin", "SOL": "solana"}[asset]
        sources = [
            (f"https://data-api.binance.vision/api/v3/ticker/price?symbol={sym}", lambda d: d["price"]),
            (f"https://api.binance.com/api/v3/ticker/price?symbol={sym}", lambda d: d["price"]),
            (f"https://api.coingecko.com/api/v3/simple/price?ids={cg}&vs_currencies=usd", lambda d: d[cg]["usd"]),
        ]
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as s:
            for url, pick in sources:
                try:
                    async with s.get(url) as r:
                        if r.status != 200:
                            continue
                        val = Decimal(str(pick(await r.json(content_type=None))))
                        if val > 0:
                            self._prices[asset] = (val, time.time())
                            return val
                except Exception:
                    continue
        if cached and time.time() - cached[1] < 900:
            return cached[0]
        return None

    # ------------------------------------------------------------ credit ---
    async def _credit(self, *, user_id: int, chain: str, asset: str, tx_ref: str, log_idx: int,
                      units: Decimal, usd: Decimal, rate: Decimal | None, address: str,
                      native_cas: tuple[str, int, int] | None = None, swept: bool = False) -> int | None:
        """Atomically record the deposit and add it to the user's balance. Returns deposit id or None."""
        self.touch()
        pool = self._pool()
        async with pool.acquire() as conn:
            async with conn.transaction():
                dep_id = await conn.fetchval(
                    "INSERT INTO chain_deposits (user_id, chain, asset, tx_ref, log_idx, amount_units, usd, rate, address, swept) "
                    "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (chain, tx_ref, log_idx) DO NOTHING RETURNING id",
                    user_id, chain, asset, tx_ref, log_idx, units, usd, rate, address, swept)
                if dep_id is None:
                    return None
                if native_cas:  # compare-and-swap on the BNB 'held' counter so two instances can never both credit
                    addr, old, new = native_cas
                    res = await conn.execute(
                        "UPDATE bnb_state SET held_wei=$3 WHERE address=$1 AND held_wei=$2 AND pend_tx IS NULL",
                        addr, old, new)
                    if res != "UPDATE 1":
                        raise _Abort()
                await conn.execute("UPDATE users SET balance = balance + $2 WHERE id=$1", user_id, usd)
        try:
            await self._on_credit(user_id, asset, units, usd, chain, tx_ref)
        except Exception:
            log.warning("deposit notification failed", exc_info=True)
        return dep_id

    # ============================================================ BSC scan ==
    async def _token_decimals_check(self):
        for name, t in self.tokens.items():
            try:
                res = await self.bsc.call("eth_call", [{"to": t["contract"], "data": "0x313ce567"}, "latest"])
                t["decimals"] = int(res, 16)
            except Exception:
                pass

    async def scan_bsc_tokens(self):
        pool = self._pool()
        latest = int(await self.bsc.call("eth_blockNumber", []), 16)
        to_block = latest - CONFIRMATIONS
        cur_s = await self._get_setting("dep:bsc_cursor")
        cursor = int(cur_s) if cur_s else None
        if cursor is None:  # first run: start from "now", never scan old history
            await self._set_setting("dep:bsc_cursor", str(to_block))
            return
        if to_block <= cursor:
            return
        async with pool.acquire() as conn:
            rows = await conn.fetch("SELECT id, dep_evm FROM users WHERE dep_evm IS NOT NULL")
        if not rows:
            await self._set_setting("dep:bsc_cursor", str(to_block))
            return
        addr_user = {r["dep_evm"].lower(): r["id"] for r in rows}
        addrs = list(addr_user)
        token_by_contract = {t["contract"]: (name, t["decimals"]) for name, t in self.tokens.items()}
        min_dep = await self.min_deposit()
        start = cursor + 1
        chunks = 0
        while start <= to_block and chunks < 10:
            end = min(start + 1999, to_block)
            for i in range(0, len(addrs), 100):
                group = addrs[i:i + 100]
                logs = await self.bsc.call("eth_getLogs", [{
                    "fromBlock": hex(start), "toBlock": hex(end),
                    "address": [t["contract"] for t in self.tokens.values()],
                    "topics": [hw.TRANSFER_TOPIC, None, [hw.pad_topic_address(a) for a in group]],
                }])
                for lg in logs or []:
                    if lg.get("removed"):
                        continue
                    contract = lg["address"].lower()
                    if contract not in token_by_contract or len(lg["topics"]) < 3:
                        continue
                    asset, dec = token_by_contract[contract]
                    to_addr = "0x" + lg["topics"][2][-40:]
                    uid = addr_user.get(to_addr.lower())
                    if uid is None:
                        continue
                    raw = int(lg["data"], 16)
                    units = Decimal(raw) / (Decimal(10) ** dec)
                    usd = _q2(units)
                    if usd < min_dep or usd <= 0:
                        log.info("ignored below-minimum %s deposit %s", asset, units)
                        continue
                    if not await self.asset_on(asset):
                        continue
                    await self._credit(user_id=uid, chain="bsc", asset=asset, tx_ref=lg["transactionHash"],
                                       log_idx=int(lg["logIndex"], 16), units=units, usd=usd,
                                       rate=Decimal(1), address=to_addr)
            await self._set_setting("dep:bsc_cursor", str(end))
            start = end + 1
            chunks += 1
        self.status_info["bsc_block"] = latest

    async def scan_bnb_native(self):
        """BNB lands on a dedicated per-user address. Credit = balance minus what we already credited."""
        if not await self.asset_on("BNB"):
            return
        pool = self._pool()
        full = time.time() - self._last_native_full > 900
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT address, user_id, held_wei FROM bnb_state WHERE pend_tx IS NULL AND "
                + ("TRUE" if full else "(watch_until > now() OR held_wei > 0)"))
        if full:
            self._last_native_full = time.time()
        if not rows:
            return
        latest = int(await self.bsc.call("eth_blockNumber", []), 16)
        tag = hex(latest - NATIVE_CONFIRM_BLOCKS)
        rate = await self.price("BNB")
        if rate is None:
            return
        min_dep = await self.min_deposit()
        for r in rows:
            try:
                bal = int(await self.bsc.call("eth_getBalance", [r["address"], tag]), 16)
            except RpcError:
                continue
            held = int(r["held_wei"])
            new = bal - held
            if new <= 0:
                continue
            units = Decimal(new) / Decimal(10 ** 18)
            usd = _q2(units * rate)
            if usd < min_dep or usd <= 0:
                continue
            ref = f"bnb:{r['address'].lower()}:{int(time.time() * 1000)}"
            try:
                await self._credit(user_id=r["user_id"], chain="bsc", asset="BNB", tx_ref=ref, log_idx=0,
                                   units=units, usd=usd, rate=rate, address=r["address"],
                                   native_cas=(r["address"], held, held + new))
            except _Abort:
                continue

    # ============================================================ SOL scan ==
    async def scan_sol(self):
        if not await self.asset_on("SOL"):
            return
        pool = self._pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch("SELECT id, dep_sol FROM users WHERE dep_sol IS NOT NULL")
        if not rows:
            return
        addr_user = {r["dep_sol"]: r["id"] for r in rows}
        addrs = list(addr_user)
        funded: list[str] = []
        for i in range(0, len(addrs), 100):
            batch = addrs[i:i + 100]
            res = await self.sol.call("getMultipleAccounts", [batch, {"commitment": "finalized", "encoding": "base64",
                                                                      "dataSlice": {"offset": 0, "length": 0}}])
            for a, v in zip(batch, (res or {}).get("value") or []):
                if v and v.get("lamports", 0) > 0:
                    funded.append(a)
        if not funded:
            return
        rate = await self.price("SOL")
        if rate is None:
            return
        min_dep = await self.min_deposit()
        for addr in funded:
            sigs = await self.sol.call("getSignaturesForAddress", [addr, {"limit": 20, "commitment": "finalized"}])
            sigs = [s["signature"] for s in sigs or [] if not s.get("err")]
            if not sigs:
                continue
            async with pool.acquire() as conn:
                known = {r["tx_ref"] for r in await conn.fetch(
                    "SELECT tx_ref FROM chain_deposits WHERE chain='sol' AND tx_ref = ANY($1::text[])", sigs)}
            for sig in sigs:
                if sig in known:
                    continue
                tx = await self.sol.call("getTransaction", [sig, {"commitment": "finalized", "encoding": "json",
                                                                  "maxSupportedTransactionVersion": 0}])
                if not tx or not tx.get("meta") or tx["meta"].get("err"):
                    continue
                keys = list(tx["transaction"]["message"]["accountKeys"])
                loaded = tx["meta"].get("loadedAddresses") or {}
                keys += list(loaded.get("writable", [])) + list(loaded.get("readonly", []))
                if addr not in keys:
                    continue
                i = keys.index(addr)
                delta = tx["meta"]["postBalances"][i] - tx["meta"]["preBalances"][i]
                if delta <= 0:
                    continue
                units = Decimal(delta) / Decimal(10 ** 9)
                usd = _q2(units * rate)
                if usd < min_dep or usd <= 0:
                    continue
                await self._credit(user_id=addr_user[addr], chain="sol", asset="SOL", tx_ref=sig, log_idx=0,
                                   units=units, usd=usd, rate=rate, address=addr)

    # ============================================================== sweep ==
    async def _wait_receipt(self, txh: str, timeout: int = 90) -> dict | None:
        end = time.time() + timeout
        while time.time() < end:
            try:
                rc = await self.bsc.call("eth_getTransactionReceipt", [txh])
                if rc:
                    return rc
            except RpcError:
                pass
            await asyncio.sleep(2)
        return None

    async def _send_evm(self, key: int, addr: str, to: str, value: int, data: bytes, gas: int, gas_price: int) -> str:
        nonce = int(await self.bsc.call("eth_getTransactionCount", [addr, "pending"]), 16)
        raw, _ = hw.sign_legacy_tx(key, nonce=nonce, gas_price=gas_price, gas=gas, to=to, value=value,
                                   data=data, chain_id=BSC_CHAIN_ID)
        return await self.bsc.call("eth_sendRawTransaction", ["0x" + raw.hex()])

    async def sweep_bsc_tokens(self):
        if not self.sweep_bsc_ready:
            return
        pool = self._pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT d.id, d.user_id, d.asset, u.dep_index, u.dep_evm FROM chain_deposits d JOIN users u ON u.id=d.user_id "
                "WHERE d.chain='bsc' AND d.asset IN ('USDT','USDC') AND NOT d.swept "
                "AND (d.sweep_claim IS NULL OR d.sweep_claim < now() - interval '5 minutes') ORDER BY d.id LIMIT 40")
        groups: dict[tuple[int, str], list[int]] = {}
        meta: dict[tuple[int, str], tuple[int, str]] = {}
        for r in rows:
            groups.setdefault((r["user_id"], r["asset"]), []).append(r["id"])
            meta[(r["user_id"], r["asset"])] = (r["dep_index"], r["dep_evm"])
        for (uid, asset), ids in groups.items():
            async with pool.acquire() as conn:
                claimed = await conn.fetch(
                    "UPDATE chain_deposits SET sweep_claim=now() WHERE id=ANY($1::bigint[]) AND NOT swept "
                    "AND (sweep_claim IS NULL OR sweep_claim < now() - interval '5 minutes') RETURNING id", ids)
            ids = [c["id"] for c in claimed]
            if not ids:
                continue
            idx, child = meta[(uid, asset)]
            txh, err = None, None
            try:
                txh = await self._sweep_one_token(idx, child, self.tokens[asset]["contract"])
            except Exception as e:
                err = str(e)[:400]
                log.warning("token sweep failed for user %s: %s", uid, err)
            async with pool.acquire() as conn:
                if err:
                    await conn.execute("UPDATE chain_deposits SET sweep_error=$2 WHERE id=ANY($1::bigint[])", ids, err)
                else:
                    await conn.execute(
                        "UPDATE chain_deposits SET swept=TRUE, sweep_tx=$2, sweep_error=NULL WHERE id=ANY($1::bigint[])",
                        ids, txh or "already empty")

    async def _sweep_one_token(self, idx: int, child: str, contract: str) -> str | None:
        bal = int(await self.bsc.call("eth_call", [{"to": contract, "data": "0x" + hw.erc20_balance_data(child).hex()},
                                                   "latest"]), 16)
        if bal == 0:
            return None
        gas_price = int(await self.bsc.call("eth_gasPrice", []), 16)
        cost = TOKEN_GAS_LIMIT * gas_price
        have = int(await self.bsc.call("eth_getBalance", [child, "latest"]), 16)
        if have < cost:
            need = int(cost * 1.3) - have
            tank = self.hd.evm_address(0)
            tank_bal = int(await self.bsc.call("eth_getBalance", [tank, "latest"]), 16)
            if tank_bal < need + 21000 * gas_price:
                await self._gas_alert(Decimal(tank_bal) / Decimal(10 ** 18))
                raise RuntimeError("gas tank has too little BNB")
            txh = await self._send_evm(self.hd.evm_key(0), tank, child, need, b"", 21000, gas_price)
            rc = await self._wait_receipt(txh)
            if not rc or int(rc["status"], 16) != 1:
                raise RuntimeError("gas top-up did not confirm")
        data = hw.erc20_transfer_data(BSC_COLLECTION, bal)
        txh = await self._send_evm(self.hd.evm_key(idx), child, contract, 0, data, TOKEN_GAS_LIMIT, gas_price)
        rc = await self._wait_receipt(txh)
        if not rc or int(rc["status"], 16) != 1:
            raise RuntimeError(f"sweep tx {txh} not confirmed")
        return txh

    async def sweep_bnb_native(self):
        if not self.sweep_bsc_ready:
            return
        pool = self._pool()
        latest = int(await self.bsc.call("eth_blockNumber", []), 16)
        # 1) settle pending sweeps
        async with pool.acquire() as conn:
            pend = await conn.fetch(
                "SELECT address, pend_tx, pend_since, held_wei FROM bnb_state WHERE pend_tx IS NOT NULL")
        for p in pend:
            age = time.time() - p["pend_since"].timestamp() if p["pend_since"] else 9999
            if p["pend_tx"] == "claim":
                if age > 300:
                    await self._clear_pend(p["address"], None)
                continue
            rc = await self.bsc.call("eth_getTransactionReceipt", [p["pend_tx"]])
            if rc:
                if latest - int(rc["blockNumber"], 16) >= NATIVE_SWEEP_DONE_BLOCKS:
                    ok = int(rc["status"], 16) == 1
                    await self._clear_pend(p["address"], 0 if ok else None)
            elif age > 600:
                await self._clear_pend(p["address"], None)
        # 2) start new sweeps of credited funds
        gas_price = int(await self.bsc.call("eth_gasPrice", []), 16)
        fee = 21000 * gas_price
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT address, dep_index, held_wei FROM bnb_state WHERE pend_tx IS NULL AND held_wei > $1", fee * 3)
        for r in rows:
            async with pool.acquire() as conn:
                got = await conn.fetchval(
                    "UPDATE bnb_state SET pend_tx='claim', pend_since=now() WHERE address=$1 AND pend_tx IS NULL "
                    "RETURNING held_wei", r["address"])
            if got is None:
                continue
            held = int(got)
            try:
                bal = int(await self.bsc.call("eth_getBalance", [r["address"], "latest"]), 16)
                if bal < held:
                    raise RuntimeError("balance lower than credited amount")
                txh = await self._send_evm(self.hd.bnb_key(r["dep_index"]), r["address"], BSC_COLLECTION,
                                           held - fee, b"", 21000, gas_price)
                async with pool.acquire() as conn:
                    await conn.execute("UPDATE bnb_state SET pend_tx=$2 WHERE address=$1", r["address"], txh)
            except Exception as e:
                log.warning("BNB sweep failed: %s", e)
                await self._clear_pend(r["address"], None)

    async def _clear_pend(self, address: str, new_held: int | None):
        async with self._pool().acquire() as conn:
            if new_held is None:
                await conn.execute("UPDATE bnb_state SET pend_tx=NULL, pend_since=NULL WHERE address=$1", address)
            else:
                await conn.execute(
                    "UPDATE bnb_state SET pend_tx=NULL, pend_since=NULL, held_wei=$2 WHERE address=$1", address, new_held)

    async def sweep_sol(self):
        if not self.sweep_sol_ready:
            return
        pool = self._pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT d.id, d.user_id, u.dep_index, u.dep_sol FROM chain_deposits d JOIN users u ON u.id=d.user_id "
                "WHERE d.chain='sol' AND NOT d.swept AND (d.sweep_claim IS NULL OR d.sweep_claim < now() - interval '5 minutes') "
                "ORDER BY d.id LIMIT 40")
        by_user: dict[int, list] = {}
        for r in rows:
            by_user.setdefault(r["user_id"], []).append(r)
        for uid, rs in by_user.items():
            ids = [r["id"] for r in rs]
            async with pool.acquire() as conn:
                claimed = await conn.fetch(
                    "UPDATE chain_deposits SET sweep_claim=now() WHERE id=ANY($1::bigint[]) AND NOT swept "
                    "AND (sweep_claim IS NULL OR sweep_claim < now() - interval '5 minutes') RETURNING id", ids)
            ids = [c["id"] for c in claimed]
            if not ids:
                continue
            idx, addr = rs[0]["dep_index"], rs[0]["dep_sol"]
            sig, err = None, None
            try:
                bal = (await self.sol.call("getBalance", [addr, {"commitment": "finalized"}]))["value"]
                if bal > SOL_FEE_LAMPORTS * 2:
                    bh = (await self.sol.call("getLatestBlockhash", [{"commitment": "finalized"}]))["value"]["blockhash"]
                    tx = hw.sol_transfer_tx(self.hd.sol_seed(idx), SOL_COLLECTION, bal - SOL_FEE_LAMPORTS, bh)
                    sig = await self.sol.call("sendTransaction", [base64.b64encode(tx).decode(),
                                                                  {"encoding": "base64", "preflightCommitment": "finalized"}])
            except Exception as e:
                err = str(e)[:400]
                log.warning("SOL sweep failed for user %s: %s", uid, err)
            async with pool.acquire() as conn:
                if err:
                    await conn.execute("UPDATE chain_deposits SET sweep_error=$2 WHERE id=ANY($1::bigint[])", ids, err)
                else:
                    await conn.execute(
                        "UPDATE chain_deposits SET swept=TRUE, sweep_tx=$2, sweep_error=NULL WHERE id=ANY($1::bigint[])",
                        ids, sig or "already empty")

    async def _gas_alert(self, bnb: Decimal):
        if time.time() - self._gas_alert_ts < 6 * 3600:
            return
        self._gas_alert_ts = time.time()
        await self._on_alert(
            f"Gas tank is low: {bnb:.5f} BNB. Send a little BNB (BEP20) to {self.gas_tank_address()} "
            f"so USDT/USDC deposits can be swept to your wallet.")

    async def check_gas_tank(self):
        if not self.sweep_bsc_ready:
            return
        bal = Decimal(int(await self.bsc.call("eth_getBalance", [self.gas_tank_address(), "latest"]), 16)) / Decimal(10 ** 18)
        self.status_info["gas_tank_bnb"] = bal
        if bal < GAS_TANK_LOW_BNB:
            await self._gas_alert(bal)

    # ================================================================ loop ==
    async def _set_setting(self, k: str, v: str):
        async with self._pool().acquire() as conn:
            await conn.execute(
                "INSERT INTO settings (key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", k, v)

    async def run(self):
        if not self.enabled:
            log.info("Crypto deposits disabled: %s", self.error)
            return
        log.info("Crypto deposits enabled (sweep BSC=%s SOL=%s)", self.sweep_bsc_ready, self.sweep_sol_ready)
        await asyncio.sleep(10)
        try:
            await self._token_decimals_check()
        except Exception:
            pass
        tick = 0
        while True:
            steps = [self.scan_bsc_tokens, self.scan_bnb_native, self.scan_sol]
            if await self._sweep_on():
                steps += [self.sweep_bsc_tokens, self.sweep_bnb_native, self.sweep_sol]
            if tick % 30 == 0:
                steps.append(self.check_gas_tank)
            for step in steps:
                try:
                    async with self._sweep_lock:
                        await step()
                    self.status_info[f"ok:{step.__name__}"] = time.time()
                    self.status_info.pop(f"err:{step.__name__}", None)
                except _Abort:
                    pass
                except Exception as e:
                    self.status_info[f"err:{step.__name__}"] = str(e)[:200]
                    log.warning("deposit step %s failed: %s", step.__name__, e)
            tick += 1
            await asyncio.sleep(self.scan_sleep())

    # =========================================================== self-test ==
    async def self_test(self) -> list[str]:
        out = []
        if not self.enabled:
            return [f"Disabled: {self.error}"]
        out.append("Seed phrase: loaded")
        out.append(f"Gas tank (BEP20): {self.gas_tank_address()}")
        out.append(f"BSC collection wallet: {BSC_COLLECTION if self.sweep_bsc_ready else 'NOT SET (no auto-sweep)'}")
        out.append(f"SOL collection wallet: {SOL_COLLECTION if self.sweep_sol_ready else 'NOT SET (no auto-sweep)'}")
        try:
            out.append(f"BSC RPC: OK, block {int(await self.bsc.call('eth_blockNumber', []), 16)}")
        except Exception as e:
            out.append(f"BSC RPC: FAILED ({str(e)[:120]})")
        try:
            slot = await self.sol.call("getSlot", [{"commitment": "finalized"}])
            out.append(f"Solana RPC: OK, slot {slot}")
        except Exception as e:
            out.append(f"Solana RPC: FAILED ({str(e)[:120]})")
        for a in ("BNB", "SOL"):
            p = await self.price(a)
            out.append(f"{a} price: {'$' + str(p) if p else 'UNAVAILABLE'}")
        return out

    async def close(self):
        await self.bsc.close()
        await self.sol.close()


class _Abort(Exception):
    pass

CHAIN_SCHEMA = SCHEMA

# ======================================================================
# 3. Polygon and Binance Pay
# ======================================================================
"""More deposit methods for Easy Shop: Binance Pay and USDT on Polygon.

Environment variables
  Binance Pay : BINANCE_API_KEY, BINANCE_API_SECRET  (API key with "Enable Reading" ONLY), BINANCE_PAY_ID
                BINANCE_API_BASE (optional, default https://api.binance.com)
  Polygon     : POLYGON_RPC_URL (needs eth_getLogs, e.g. NodeReal polygon-mainnet), POLYGON_COLLECTION_WALLET
                (defaults to BSC_COLLECTION_WALLET: same 0x address works), POLYGON_CONFIRMATIONS (default 64)
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import random
import re
import time
from decimal import Decimal
from urllib.parse import urlencode

import aiohttp


log = logging.getLogger("shopbot.extra")

# ------------------------------------------------------------------ config ---
BINANCE_KEY = os.getenv("BINANCE_API_KEY", "").strip()
BINANCE_SECRET = os.getenv("BINANCE_API_SECRET", "").strip()
BINANCE_PAY_ID = os.getenv("BINANCE_PAY_ID", "").strip()
BINANCE_BASE = os.getenv("BINANCE_API_BASE", "https://api.binance.com").strip().rstrip("/")
# Binance blocks API calls from some server locations (HTTP 451, e.g. US data centres). Optional HTTP proxy in an
# allowed country, used for the Binance calls only: http://user:pass@host:port
BINANCE_PROXY = os.getenv("BINANCE_PROXY", "").strip() or None
BINANCE_WINDOW_HOURS = 3
BINANCE_MIN = Decimal("0.10")  # Binance Pay has no network fee, so small top-ups are fine
BINANCE_PRESETS = [1, 2, 5, 10, 20, 50, 100, 200]

POLYGON_RPC_URLS = [u.strip() for u in os.getenv("POLYGON_RPC_URL", "").split(",") if u.strip()]
POLYGON_USDT = os.getenv("POLYGON_USDT_CONTRACT", "0xc2132D05D31c914a87C6611C10748AEb04B58e8F").strip()
POLYGON_COLLECTION = (os.getenv("POLYGON_COLLECTION_WALLET") or os.getenv("BSC_COLLECTION_WALLET") or "").strip()
POLYGON_CONFIRMATIONS = int(os.getenv("POLYGON_CONFIRMATIONS", "64") or 64)


EXTRA_SCHEMA = """
CREATE TABLE IF NOT EXISTS binance_requests (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL,
    amount      NUMERIC(12, 2) NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    tx_id       TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS binance_pending_amt ON binance_requests (amount) WHERE status = 'pending';

"""


# =============================================================== Binance Pay ==
class BinancePay:
    def __init__(self, parent):
        self.p = parent
        self.error: str | None = None
        self.last_debug = ""
        self.last_raw = ""

    @property
    def configured(self) -> bool:
        return bool(BINANCE_KEY and BINANCE_SECRET and BINANCE_PAY_ID)

    async def _history_call(self, extra_params: dict) -> list[dict]:
        params = {**extra_params, "limit": 100, "timestamp": int(time.time() * 1000), "recvWindow": 15000}
        qs = urlencode(params)
        sig = hmac.new(BINANCE_SECRET.encode(), qs.encode(), hashlib.sha256).hexdigest()
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as s:
            async with s.get(f"{BINANCE_BASE}/sapi/v1/pay/transactions?{qs}&signature={sig}",
                             headers={"X-MBX-APIKEY": BINANCE_KEY}, proxy=BINANCE_PROXY) as r:
                body = await r.text()
                status = r.status
                self.last_raw = f"HTTP {r.status} from {BINANCE_BASE.split('//')[-1]}: {body[:220]}"
        try:
            data = json.loads(body)
        except Exception:
            raise RpcError(f"Binance: HTTP {status} {body[:150]}")
        if status == 451:
            raise RpcError("Binance blocks this server's location (HTTP 451). Move the server to another region "
                           "or set BINANCE_PROXY.")
        if status != 200 or not isinstance(data, dict) or (data.get("code") != "000000" and not data.get("success")):
            msg = (data.get("msg") or data.get("message")) if isinstance(data, dict) else None
            raise RpcError(f"Binance: HTTP {status} {msg or str(data)[:150]}")
        return data.get("data") or []

    async def _history(self, start_ms: int, end_ms: int) -> list[dict]:
        """Pay history between the two times. Binance sometimes answers a time-window query with an empty list
        although payments exist, so an empty answer is asked again without a window (latest 100) and filtered here."""
        now = int(time.time() * 1000)
        rows = await self._history_call({"startTime": start_ms, "endTime": min(end_ms, now)})
        self.last_debug = f"window query: {len(rows)} rows"
        if not rows:
            allrows = await self._history_call({})
            rows = [r for r in allrows if start_ms <= int(r.get("transactionTime") or 0) <= end_ms]
            newest = max((int(r.get("transactionTime") or 0) for r in allrows), default=0)
            self.last_debug += (f"; no-window query: {len(allrows)} rows, {len(rows)} in range, newest "
                                + (time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(newest / 1000)) if newest else "none"))
        return rows

    # ---- customer side
    async def open_request(self, user_id: int, base: int) -> tuple[Decimal, str] | None:
        """Returns (exact amount to send, status) or None when the user has too many open requests."""
        self.p.touch()
        pool = self.p._pool()
        async with pool.acquire() as conn:
            existing = await conn.fetchrow(
                "SELECT amount FROM binance_requests WHERE user_id=$1 AND status='pending' "
                "AND amount >= $2 AND amount < $2 + 1 AND created_at > now() - interval '%d hours' "
                "ORDER BY id DESC LIMIT 1" % BINANCE_WINDOW_HOURS, user_id, Decimal(base))
            if existing:
                return existing["amount"], "reused"
            open_n = await conn.fetchval(
                "SELECT COUNT(*) FROM binance_requests WHERE user_id=$1 AND status='pending'", user_id)
            if open_n >= 5:
                return None
            for _ in range(40):
                amount = Decimal(base) + Decimal(random.randint(10 if base == 0 else 1, 99)) / 100
                rid = await conn.fetchval(
                    "INSERT INTO binance_requests (user_id, amount) VALUES ($1,$2) ON CONFLICT DO NOTHING RETURNING id",
                    user_id, amount)
                if rid:
                    return amount, "new"
        return None

    async def open_exact(self, user_id: int, want: Decimal) -> tuple[Decimal, str] | None:
        """The user picks the amount. We reserve exactly that; if another pending request already holds it,
        the next free cent above it. None when the user has too many open requests."""
        self.p.touch()
        want = Decimal(want).quantize(Decimal("0.01"))
        pool = self.p._pool()
        async with pool.acquire() as conn:
            mine = await conn.fetchval(
                "SELECT amount FROM binance_requests WHERE user_id=$1 AND status='pending' AND amount=$2 "
                "AND created_at > now() - interval '%d hours'" % BINANCE_WINDOW_HOURS, user_id, want)
            if mine is not None:
                return mine, "reused"
            open_n = await conn.fetchval(
                "SELECT COUNT(*) FROM binance_requests WHERE user_id=$1 AND status='pending'", user_id)
            if open_n >= 5:
                return None
            for i in range(50):
                amount = want + Decimal(i) / 100
                rid = await conn.fetchval(
                    "INSERT INTO binance_requests (user_id, amount) VALUES ($1,$2) ON CONFLICT DO NOTHING RETURNING id",
                    user_id, amount)
                if rid:
                    return amount, "new"
        return None

    # ---- matching
    async def poll(self):
        if not self.configured:
            return
        pool = self.p._pool()
        async with pool.acquire() as conn:
            await conn.execute(
                "UPDATE binance_requests SET status='closed' WHERE status='pending' "
                "AND created_at < now() - interval '%d hours'" % BINANCE_WINDOW_HOURS)
            pend = await conn.fetch("SELECT id, user_id, amount, created_at FROM binance_requests WHERE status='pending'")
        if not pend:
            return
        start = int(min(p["created_at"] for p in pend).timestamp() * 1000) - 60_000
        rows = await self._history(start, int(time.time() * 1000) + 60_000)
        window_ms = BINANCE_WINDOW_HOURS * 3600 * 1000
        for r in rows:
            try:
                amt = Decimal(str(r.get("amount")))
            except Exception:
                continue
            if amt <= 0 or r.get("currency") not in ("USDT", "USDC") or r.get("orderType") not in ("C2C", "PAY"):
                continue
            t = int(r.get("transactionTime") or 0)
            for p in pend:
                created = int(p["created_at"].timestamp() * 1000)
                if p["amount"] == amt.quantize(Decimal("0.01")) and amt == amt.quantize(Decimal("0.01")) \
                        and created - 60_000 <= t <= created + window_ms:
                    await self._settle(p, r, amt)
                    break

    async def _settle(self, req, row: dict, amount: Decimal):
        txid = str(row.get("transactionId"))
        await self.p._credit(user_id=req["user_id"], chain="binancepay", asset=row["currency"], tx_ref=txid,
                             log_idx=0, units=amount, usd=_q2(amount), rate=Decimal(1), address=BINANCE_PAY_ID,
                             swept=True)
        async with self.p._pool().acquire() as conn:
            await conn.execute("UPDATE binance_requests SET status='paid', tx_id=$2 WHERE id=$1 AND status='pending'",
                               req["id"], txid)

    async def check_user(self, user_id: int) -> str:
        try:
            await self.poll()
        except Exception as e:
            log.warning("Binance poll failed: %s", e)
            return "Could not check right now. Please try again in a minute."
        async with self.p._pool().acquire() as conn:
            r = await conn.fetchrow(
                "SELECT status, amount FROM binance_requests WHERE user_id=$1 ORDER BY id DESC LIMIT 1", user_id)
        if r is None:
            return "No Binance Pay request found."
        if r["status"] == "paid":
            return f"Payment of {r['amount']} received and credited."
        return "Payment not found yet. It can take a minute after you pay. We credit it automatically."

    async def claim(self, user_id: int, order_id: str) -> tuple[str, Decimal | None]:
        """Credit a payment by its Binance Order ID, whatever the amount was (wrong amount, late payment).
        Returns (status, amount): ok / used / notfound / bad / small / notincoming."""
        oid = re.sub(r"\D", "", order_id or "")
        if not 8 <= len(oid) <= 40:
            return "bad", None
        self.p.touch()
        now = int(time.time() * 1000)
        rows = await self._history(now - 72 * 3600 * 1000, now + 60_000)
        for r in rows:
            ids = [str(v) for k, v in r.items() if isinstance(v, (str, int)) and "id" in k.lower()]
            if not any(oid == re.sub(r"\D", "", v) or oid in v for v in ids):
                continue
            try:
                amt = _q2(Decimal(str(r.get("amount"))))
            except Exception:
                return "notincoming", None
            if amt <= 0 or r.get("currency") not in ("USDT", "USDC"):
                return "notincoming", None
            if amt < BINANCE_MIN:
                return "small", amt
            txid = str(r.get("transactionId"))
            dep = await self.p._credit(user_id=user_id, chain="binancepay", asset=r["currency"], tx_ref=txid,
                                       log_idx=0, units=amt, usd=amt, rate=Decimal(1), address=BINANCE_PAY_ID,
                                       swept=True)
            if dep is None:
                return "used", amt
            async with self.p._pool().acquire() as conn:
                await conn.execute(
                    "UPDATE binance_requests SET status='paid', tx_id=$2 WHERE id = (SELECT id FROM binance_requests "
                    "WHERE user_id=$1 AND status='pending' ORDER BY (amount=$3) DESC, id DESC LIMIT 1)",
                    user_id, txid, amt)
            return "ok", amt
        log.info("Binance claim miss: order %s, %d rows, id fields %s", oid, len(rows),
                 sorted({k for r in rows for k in r if "id" in k.lower()}))
        return "notfound", None

    async def self_test(self) -> list[str]:
        if not self.configured:
            return ["Binance Pay: not configured (BINANCE_API_KEY, BINANCE_API_SECRET, BINANCE_PAY_ID)"]
        try:
            now = int(time.time() * 1000)
            await self._history(now - 3600_000, now)
            return [f"Binance Pay API: OK (Pay ID {BINANCE_PAY_ID})"]
        except Exception as e:
            return [f"Binance Pay API: FAILED ({str(e)[:140]})"]


# ================================================================== Polygon ==
class EvmTokenChain:
    """USDT on an extra EVM chain (Polygon). Same personal 0x address as BEP20; own cursor and own gas tank."""

    GAS_LIMIT = 100_000

    def __init__(self, parent, name: str, urls: list[str], chain_id: int, contract: str, decimals: int,
                 confirmations: int, collection: str, gas_symbol: str):
        self.p = parent
        self.name = name
        self.rpc = JsonRpc(urls)
        self.chain_id = chain_id
        self.contract = contract.lower()
        self.decimals = decimals
        self.conf = confirmations
        self.collection = collection
        self.gas_symbol = gas_symbol
        self.urls = urls
        self.tank_balance: Decimal | None = None

    @property
    def configured(self) -> bool:
        return bool(self.urls)

    @property
    def sweep_ready(self) -> bool:
        return self.p.enabled and hw.is_evm_address(self.collection)

    async def init(self):
        try:
            res = await self.rpc.call("eth_call", [{"to": self.contract, "data": "0x313ce567"}, "latest"])
            self.decimals = int(res, 16)
        except Exception:
            pass

    async def scan(self):
        pool = self.p._pool()
        key = f"dep:{self.name}_cursor"
        latest = int(await self.rpc.call("eth_blockNumber", []), 16)
        to_block = latest - self.conf
        cur = await self.p._get_setting(key)
        if cur is None:
            await self.p._set_setting(key, str(to_block))
            return
        cursor = int(cur)
        if to_block <= cursor:
            return
        async with pool.acquire() as conn:
            rows = await conn.fetch("SELECT id, dep_evm FROM users WHERE dep_evm IS NOT NULL")
        if not rows:
            await self.p._set_setting(key, str(to_block))
            return
        addr_user = {r["dep_evm"].lower(): r["id"] for r in rows}
        addrs = list(addr_user)
        min_dep = await self.p.min_deposit()
        start, chunks = cursor + 1, 0
        while start <= to_block and chunks < 10:
            end = min(start + 1999, to_block)
            for i in range(0, len(addrs), 100):
                group = addrs[i:i + 100]
                logs = await self.rpc.call("eth_getLogs", [{
                    "fromBlock": hex(start), "toBlock": hex(end), "address": self.contract,
                    "topics": [hw.TRANSFER_TOPIC, None, [hw.pad_topic_address(a) for a in group]]}])
                for lg in logs or []:
                    if lg.get("removed") or len(lg["topics"]) < 3 or lg["address"].lower() != self.contract:
                        continue
                    to_addr = "0x" + lg["topics"][2][-40:]
                    uid = addr_user.get(to_addr.lower())
                    if uid is None:
                        continue
                    units = Decimal(int(lg["data"], 16)) / (Decimal(10) ** self.decimals)
                    usd = _q2(units)
                    if usd < min_dep or usd <= 0:
                        continue
                    if not await self.p.asset_on("USDT_POL"):
                        continue
                    await self.p._credit(user_id=uid, chain=self.name, asset="USDT", tx_ref=lg["transactionHash"],
                                         log_idx=int(lg["logIndex"], 16), units=units, usd=usd, rate=Decimal(1),
                                         address=to_addr)
            await self.p._set_setting(key, str(end))
            start, chunks = end + 1, chunks + 1

    # ---- sweep
    async def _wait_receipt(self, txh: str, timeout: int = 120):
        end = time.time() + timeout
        while time.time() < end:
            try:
                rc = await self.rpc.call("eth_getTransactionReceipt", [txh])
                if rc:
                    return rc
            except RpcError:
                pass
            await asyncio.sleep(2)
        return None

    async def _send(self, key: int, addr: str, to: str, value: int, data: bytes, gas: int, gas_price: int) -> str:
        nonce = int(await self.rpc.call("eth_getTransactionCount", [addr, "pending"]), 16)
        raw, _ = hw.sign_legacy_tx(key, nonce=nonce, gas_price=gas_price, gas=gas, to=to, value=value, data=data,
                                   chain_id=self.chain_id)
        return await self.rpc.call("eth_sendRawTransaction", ["0x" + raw.hex()])

    async def sweep(self):
        if not self.sweep_ready:
            return
        pool = self.p._pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT d.id, d.user_id, u.dep_index, u.dep_evm FROM chain_deposits d JOIN users u ON u.id=d.user_id "
                "WHERE d.chain=$1 AND NOT d.swept AND (d.sweep_claim IS NULL OR d.sweep_claim < now() - interval '5 minutes') "
                "ORDER BY d.id LIMIT 40", self.name)
        by_user: dict[int, list] = {}
        for r in rows:
            by_user.setdefault(r["user_id"], []).append(r)
        for uid, rs in by_user.items():
            ids = [r["id"] for r in rs]
            async with pool.acquire() as conn:
                claimed = await conn.fetch(
                    "UPDATE chain_deposits SET sweep_claim=now() WHERE id=ANY($1::bigint[]) AND NOT swept "
                    "AND (sweep_claim IS NULL OR sweep_claim < now() - interval '5 minutes') RETURNING id", ids)
            ids = [c["id"] for c in claimed]
            if not ids:
                continue
            txh, err = None, None
            try:
                txh = await self._sweep_one(rs[0]["dep_index"], rs[0]["dep_evm"])
            except Exception as e:
                err = str(e)[:400]
                log.warning("%s sweep failed for user %s: %s", self.name, uid, err)
            async with pool.acquire() as conn:
                if err:
                    await conn.execute("UPDATE chain_deposits SET sweep_error=$2 WHERE id=ANY($1::bigint[])", ids, err)
                else:
                    await conn.execute(
                        "UPDATE chain_deposits SET swept=TRUE, sweep_tx=$2, sweep_error=NULL WHERE id=ANY($1::bigint[])",
                        ids, txh or "already empty")

    async def _sweep_one(self, idx: int, child: str) -> str | None:
        bal = int(await self.rpc.call("eth_call", [{"to": self.contract, "data": "0x" + hw.erc20_balance_data(child).hex()},
                                                   "latest"]), 16)
        if bal == 0:
            return None
        gas_price = int(int(await self.rpc.call("eth_gasPrice", []), 16) * 1.2)
        cost = self.GAS_LIMIT * gas_price
        have = int(await self.rpc.call("eth_getBalance", [child, "latest"]), 16)
        if have < cost:
            need = int(cost * 1.3) - have
            tank = self.p.hd.evm_address(0)
            tank_bal = int(await self.rpc.call("eth_getBalance", [tank, "latest"]), 16)
            self.tank_balance = Decimal(tank_bal) / Decimal(10 ** 18)
            if tank_bal < need + 21000 * gas_price:
                await self.p._on_alert(
                    f"{self.gas_symbol} gas tank is empty on {self.name}. Send some {self.gas_symbol} to {tank} "
                    f"so USDT deposits on {self.name} can be swept.")
                raise RuntimeError(f"gas tank has too little {self.gas_symbol}")
            txh = await self._send(self.p.hd.evm_key(0), tank, child, need, b"", 21000, gas_price)
            rc = await self._wait_receipt(txh)
            if not rc or int(rc["status"], 16) != 1:
                raise RuntimeError("gas top-up did not confirm")
        data = hw.erc20_transfer_data(self.collection, bal)
        txh = await self._send(self.p.hd.evm_key(idx), child, self.contract, 0, data, self.GAS_LIMIT, gas_price)
        rc = await self._wait_receipt(txh)
        if not rc or int(rc["status"], 16) != 1:
            raise RuntimeError(f"sweep tx {txh} not confirmed")
        return txh

    async def refresh_tank(self):
        if self.sweep_ready:
            bal = int(await self.rpc.call("eth_getBalance", [self.p.hd.evm_address(0), "latest"]), 16)
            self.tank_balance = Decimal(bal) / Decimal(10 ** 18)

    async def self_test(self) -> list[str]:
        if not self.configured:
            return [f"{self.name.title()}: POLYGON_RPC_URL not set (hidden from customers)"]
        out = []
        try:
            out.append(f"{self.name.title()} RPC: OK, block {int(await self.rpc.call('eth_blockNumber', []), 16)}")
            now_b = int(await self.rpc.call("eth_blockNumber", []), 16)
            await self.rpc.call("eth_getLogs", [{"fromBlock": hex(now_b - 5), "toBlock": hex(now_b),
                                                 "address": self.contract, "topics": [hw.TRANSFER_TOPIC]}])
            out.append(f"{self.name.title()} getLogs: OK")
        except Exception as e:
            out.append(f"{self.name.title()} RPC: FAILED ({str(e)[:130]})")
        out.append(f"{self.name.title()} collection wallet: {self.collection if self.sweep_ready else 'NOT SET (no auto-sweep)'}")
        return out


# =============================================================== orchestrator ==
class ExtraDeposits:
    def __init__(self, parent):
        self.p = parent
        self.bn = BinancePay(parent)
        self.pol = EvmTokenChain(parent, "polygon", POLYGON_RPC_URLS, 137, POLYGON_USDT, 6,
                                 POLYGON_CONFIRMATIONS, POLYGON_COLLECTION, "POL")
        self.status_info: dict = {}

    def available(self, method: str) -> bool:
        if method == "BINANCEPAY":
            return self.bn.configured
        if method == "USDT_POL":
            return self.p.enabled and self.pol.configured
        return False

    async def run(self):
        await asyncio.sleep(20)
        await self.pol.init()
        tick = 0
        while True:
            steps = []
            if self.bn.configured:
                steps.append(self.bn.poll)
            if self.p.enabled:
                sweep_on = await self.p._sweep_on()
                if self.pol.configured:
                    steps.append(self.pol.scan)
                    if sweep_on:
                        steps.append(self.pol.sweep)
                if tick % 30 == 0 and self.pol.configured:
                    steps.append(self.pol.refresh_tank)
            for step in steps:
                name = f"{step.__self__.__class__.__name__}.{step.__name__}"
                try:
                    await step()
                    self.status_info.pop(f"err:{name}", None)
                except Exception as e:
                    self.status_info[f"err:{name}"] = str(e)[:200]
                    log.warning("extra deposit step %s failed: %s", name, e)
            tick += 1
            await asyncio.sleep(self.p.scan_sleep())

    async def self_test(self) -> list[str]:
        out = []
        out += await self.bn.self_test()
        out += await self.pol.self_test()
        return out

    async def close(self):
        await self.pol.rpc.close()

# ======================================================================
# 4. Worker
# ======================================================================
import sys as _sys
hw = cd = xd = _sys.modules[__name__]   # the parts above used to be separate modules
"""Sunny Valley deposit worker: the Easy Shop deposit engine, run beside the Node server.

The Node server starts this file and talks to it on 127.0.0.1 with a shared key.
The engine keeps its own tables in the Postgres schema "dep":
  dep.users (id = the game's player id, balance in USD), dep.settings, dep.chain_deposits, dep.bnb_state,
  dep.binance_requests
so it never touches the game's own users/settings tables.

Environment (same names as Easy Shop):
  DATABASE_URL, HD_MASTER_MNEMONIC, BSC_RPC_URL, SOL_RPC_URL, POLYGON_RPC_URL,
  BSC_COLLECTION_WALLET, SOL_COLLECTION_WALLET, POLYGON_COLLECTION_WALLET,
  BINANCE_API_KEY, BINANCE_API_SECRET, BINANCE_PAY_ID, BINANCE_PROXY, DEPOSIT_CONFIRMATIONS
  DEP_WORKER_PORT, DEP_WORKER_KEY (set by the Node server)
"""

import asyncio
import hmac
import json
import logging
import os
import ssl
import sys
from decimal import Decimal, InvalidOperation

import asyncpg
from aiohttp import web


logging.basicConfig(level=logging.INFO, format="[deposit] %(levelname)s %(message)s")
log = logging.getLogger("sunny.deposit")

PORT = int(os.getenv("DEP_WORKER_PORT", "8081"))
KEY = os.getenv("DEP_WORKER_KEY", "")
DB_URL = os.getenv("DATABASE_URL", "")

BASE_SCHEMA = """
CREATE SCHEMA IF NOT EXISTS dep;
CREATE TABLE IF NOT EXISTS dep.users (id BIGINT PRIMARY KEY, balance NUMERIC(14,2) NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS dep.settings (key TEXT PRIMARY KEY, value TEXT);
"""

pool: asyncpg.Pool | None = None
crypto: cd.CryptoDeposits | None = None
extra: xd.ExtraDeposits | None = None


async def get_setting(key: str) -> str | None:
    async with pool.acquire() as conn:
        return await conn.fetchval("SELECT value FROM settings WHERE key=$1", key)


async def on_credit(user_id, asset, units, usd, chain, tx_ref):
    """The engine already raised dep.users.balance. Leave a note the game shows to the player."""
    log.info("credit user %s +$%s (%s %s on %s)", user_id, usd, units, asset, chain)
    label = "Binance Pay" if chain == "binancepay" else "USDT (Polygon)" if chain == "polygon" else cd.METHODS.get(asset, asset)
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO public.wallet_notes (user_id, text) VALUES ($1, $2)",
            int(user_id), f"+${usd} added to your wallet ({label})")


async def on_alert(text):
    log.warning("ALERT: %s", text)
    try:
        async with pool.acquire() as conn:
            await conn.execute("INSERT INTO public.admin_logs (action, target, detail) VALUES ('deposit-alert', NULL, $1)",
                               json.dumps({"text": str(text)[:500]}))
    except Exception:
        pass


# --------------------------------------------------------------- helpers ----
def ok(data, status=200):
    return web.json_response(data, status=status, dumps=lambda o: json.dumps(o, default=str))


@web.middleware
async def guard(req: web.Request, handler):
    if not KEY or not hmac.compare_digest(req.headers.get("X-Worker-Key", ""), KEY):
        return ok({"error": "forbidden"}, 403)
    try:
        return await handler(req)
    except web.HTTPException:
        raise
    except Exception as e:  # never leak a stack trace to the game
        log.warning("handler %s failed: %s", req.path, e)
        return ok({"error": "The deposit service had a problem. Try again in a minute."}, 500)


async def body(req: web.Request) -> dict:
    try:
        return await req.json()
    except Exception:
        return {}


async def ensure_user(uid: int):
    async with pool.acquire() as conn:
        await conn.execute("INSERT INTO users (id) VALUES ($1) ON CONFLICT DO NOTHING", uid)


async def methods_info() -> dict:
    on, ready = {}, {}
    for m in cd.METHODS:
        if m == "BINANCEPAY":
            avail = extra.bn.configured
        elif m == "USDT_POL":
            avail = extra.available("USDT_POL")
        else:
            avail = crypto.enabled
        ready[m] = bool(avail)
        on[m] = bool(avail) and await crypto.asset_on(m)
    return {
        "methods": [{"id": m, "label": cd.METHODS[m], "on": on[m], "ready": ready[m]} for m in cd.METHODS],
        "min_usd": str(await crypto.min_deposit()),
        "binance": {"pay_id": xd.BINANCE_PAY_ID if extra.bn.configured else None, "min": str(xd.BINANCE_MIN),
                    "presets": xd.BINANCE_PRESETS, "window_hours": xd.BINANCE_WINDOW_HOURS},
        "confirmations": cd.CONFIRMATIONS,
    }


# ------------------------------------------------------------------- API ----
async def api_methods(req):
    return ok(await methods_info())


async def api_touch(req):
    crypto.touch()
    return ok({"ok": True})


async def api_addresses(req):
    b = await body(req)
    uid = int(b.get("user", 0))
    if uid <= 0:
        return ok({"error": "bad user"}, 400)
    await ensure_user(uid)
    addr = await crypto.ensure_addresses(uid)
    if not addr:
        return ok({"error": "Crypto deposits are not set up yet."}, 503)
    await crypto.watch_bnb(uid)
    return ok({"evm": addr["evm"], "bnb": addr["bnb"], "sol": addr["sol"], **(await methods_info())})


async def api_binance(req):
    b = await body(req)
    uid = int(b.get("user", 0))
    if not extra.bn.configured:
        return ok({"error": "Binance Pay is not set up yet."}, 503)
    try:
        want = Decimal(str(b.get("amount"))).quantize(Decimal("0.01"))
    except (InvalidOperation, TypeError):
        return ok({"error": "Enter an amount."}, 400)
    if want < xd.BINANCE_MIN or want > Decimal("5000"):
        return ok({"error": f"Enter an amount from {xd.BINANCE_MIN} to 5000."}, 400)
    if not await crypto.asset_on("BINANCEPAY"):
        return ok({"error": "Binance Pay is paused right now."}, 400)
    await ensure_user(uid)
    got = await extra.bn.open_exact(uid, want)
    if not got:
        return ok({"error": "You have too many open Binance Pay requests. Pay or wait for one to expire."}, 429)
    amount, _ = got
    return ok({"pay_id": xd.BINANCE_PAY_ID, "send_exact": str(amount), "valid_hours": xd.BINANCE_WINDOW_HOURS})


async def api_binance_check(req):
    b = await body(req)
    msg = await extra.bn.check_user(int(b.get("user", 0)))
    return ok({"message": msg})


CLAIM_TEXT = {
    "ok": "Payment found and added to your wallet.",
    "used": "This order was already added.",
    "notfound": "Order not found. Check the Order ID, or wait a minute after paying.",
    "bad": "That does not look like a Binance Order ID.",
    "small": "This payment is below the minimum.",
    "notincoming": "This order is not a USDT or USDC payment to us.",
}


async def api_binance_claim(req):
    b = await body(req)
    if not extra.bn.configured:
        return ok({"error": "Binance Pay is not set up yet."}, 503)
    uid = int(b.get("user", 0))
    await ensure_user(uid)
    try:
        status, amount = await extra.bn.claim(uid, str(b.get("order_id", ""))[:60])
    except Exception as e:
        log.warning("claim failed: %s", e)
        return ok({"error": "Could not check Binance right now. Try again in a minute."}, 502)
    return ok({"status": status, "amount": str(amount) if amount is not None else None, "message": CLAIM_TEXT.get(status, status)})


async def api_status(req):
    lines = []
    try:
        lines += await crypto.self_test()
    except Exception as e:
        lines.append(f"Crypto self-test failed: {e}")
    try:
        lines += await extra.self_test()
    except Exception as e:
        lines.append(f"Extra self-test failed: {e}")
    info = {k: v for k, v in {**crypto.status_info, **extra.status_info}.items() if k.startswith("err:")}
    return ok({"lines": lines, "errors": info, "gas_tank": crypto.gas_tank_address(), **(await methods_info())})


# --------------------------------------------------------------- startup ----
async def main():
    global pool, crypto, extra
    if not DB_URL:
        log.error("DATABASE_URL is not set")
        return
    need_ssl = any(s in DB_URL for s in ("sslmode=require", "neon.tech", "render.com"))
    ctx = None
    if need_ssl:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    url = DB_URL.replace("?sslmode=require", "").replace("&sslmode=require", "")
    # search_path as a start-up setting survives asyncpg's connection reset, so the engine always sees the dep tables
    pool = await asyncpg.create_pool(url, ssl=ctx, min_size=1, max_size=5, server_settings={"search_path": "dep"})
    async with pool.acquire() as conn:
        await conn.execute(BASE_SCHEMA)
        await conn.execute(CHAIN_SCHEMA)
        await conn.execute(EXTRA_SCHEMA)
        await conn.execute("CREATE TABLE IF NOT EXISTS public.wallet_notes (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL, "
                           "text TEXT NOT NULL, seen BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT now())")
    crypto = cd.CryptoDeposits(lambda: pool, get_setting, on_credit, on_alert)
    extra = xd.ExtraDeposits(crypto)
    tasks = [asyncio.create_task(crypto.run()), asyncio.create_task(extra.run())]

    app = web.Application(middlewares=[guard])
    app.router.add_get("/methods", api_methods)
    app.router.add_post("/touch", api_touch)
    app.router.add_post("/addresses", api_addresses)
    app.router.add_post("/binance", api_binance)
    app.router.add_post("/binance/check", api_binance_check)
    app.router.add_post("/binance/claim", api_binance_claim)
    app.router.add_get("/status", api_status)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", PORT).start()
    log.info("deposit worker on 127.0.0.1:%s (crypto %s, Binance Pay %s)", PORT,
             "on" if crypto.enabled else f"off: {crypto.error}", "on" if extra.bn.configured else "off")
    try:
        await asyncio.Event().wait()
    finally:
        for t in tasks:
            t.cancel()
        await crypto.close()
        await extra.close()
        await pool.close()


if __name__ == "__main__":
    asyncio.run(main())
