"""PoE login and instance cryptography (pure Python stdlib)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Tuple

# ---------------------------------------------------------------------------
# Diffie-Hellman safe-prime groups
# ---------------------------------------------------------------------------

STATIC_P = int(
    "cd8fd4b7415dee60366c437dc8b43cfb01e35540cdd79b22f60b6c6ad4c77571efc441a88c33e8bacaa6bcca3e5099d5"
    "8a8415b35217a5119b4eb3893f1472b9ed168230c3ca982f32202658f88959881c1bdd98423af79caca5d517544f0921"
    "4e4ff3d2e6108fa21776749af68282771799575269507bc69b20b66eb74d075e57a5b96c13180262b2a96ea3c42e128b"
    "cc064f5b4e7a451f12f074bd2e64d433ab380494ed53d1c45db97cc4b3da288bf3533499a5f607b55175cc1d7ef91745"
    "9e8f77658638d918e23753cf29429b846dcd410e541a855ebb4d04d065627b0025bb37a2a75733c65bf9d0a9e4aeabcb"
    "07eea223e6aa9c084b86e1c100c83af11bdba33ac34e80afaee202ff8511f4451b48e91490d773816eff332e8db21bbe"
    "3e8bf30d0b4408bbe32b5db2695b413e1f87101ebc547446f01ec77105de81db454ad676e3401add8471a432da342518"
    "e0497df6db7e59cb09bf3accb685617695d07cff6a875de4bec17368509d02ade555a92dd4abdaf6c44300536cadddab",
    16,
)
STATIC_Q = (STATIC_P - 1) // 2
STATIC_G = 3
STATIC_LEN = 384  # 3072 bits

EPH_P = int(
    "c5d1fff6e1e0b5b5a4220a369a4f504d59c7482724053c0d4b05426328031633bc79249c1c58c91b32e6802f20a1e762"
    "6859da201e7faad8406c702796cbdf3208a6cccb77baa29bec763a9a1fb868d79182f00957e890d762806b443e7fd2f7"
    "5ef2eed5f56e92e5939ec15533a642b2212504b62ba72ca8e6c7fe28bbc8f687",
    16,
)
EPH_Q = (EPH_P - 1) // 2
EPH_G = 2
EPH_LEN = 128  # 1024 bits

OPENING_DIGEST_KEY_PREFIX = bytes([0x8D, 0x75, 0x09, 0xA3, 0xFE, 0xA5, 0x17, 0x81])

_U32 = 0xFFFFFFFF
_U64 = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# Salsa20
# ---------------------------------------------------------------------------

def _rotl32(v: int, n: int) -> int:
    v &= _U32
    return ((v << n) | (v >> (32 - n))) & _U32


class Salsa20:
    """256-bit key, 64-bit nonce, 64-bit little-endian block counter stream cipher."""

    def __init__(self, key: bytes, iv: bytes, rounds: int = 20) -> None:
        if len(key) != 32:
            raise ValueError("Salsa20 key must be 32 bytes")
        if len(iv) != 8:
            raise ValueError("Salsa20 iv must be 8 bytes")
        if rounds not in (8, 12, 20):
            raise ValueError("Salsa20 rounds must be 8, 12, or 20")
        self._rounds = rounds
        k = struct.unpack("<8I", key)
        n = struct.unpack("<2I", iv)
        self._state = [
            0x61707865, k[0], k[1], k[2],
            k[3], 0x3320646E, n[0], n[1],
            0, 0, 0x79622D32, k[4],
            k[5], k[6], k[7], 0x6B206574,
        ]
        self._block = b""
        self._used = 64

    def _next_block(self) -> None:
        s = self._state
        x = list(s)
        for _ in range(self._rounds // 2):
            # Column round
            x[4] ^= _rotl32(x[0] + x[12], 7)
            x[8] ^= _rotl32(x[4] + x[0], 9)
            x[12] ^= _rotl32(x[8] + x[4], 13)
            x[0] ^= _rotl32(x[12] + x[8], 18)

            x[9] ^= _rotl32(x[5] + x[1], 7)
            x[13] ^= _rotl32(x[9] + x[5], 9)
            x[1] ^= _rotl32(x[13] + x[9], 13)
            x[5] ^= _rotl32(x[1] + x[13], 18)

            x[14] ^= _rotl32(x[10] + x[6], 7)
            x[2] ^= _rotl32(x[14] + x[10], 9)
            x[6] ^= _rotl32(x[2] + x[14], 13)
            x[10] ^= _rotl32(x[6] + x[2], 18)

            x[3] ^= _rotl32(x[15] + x[11], 7)
            x[7] ^= _rotl32(x[3] + x[15], 9)
            x[11] ^= _rotl32(x[7] + x[3], 13)
            x[15] ^= _rotl32(x[11] + x[7], 18)

            # Row round
            x[1] ^= _rotl32(x[0] + x[3], 7)
            x[2] ^= _rotl32(x[1] + x[0], 9)
            x[3] ^= _rotl32(x[2] + x[1], 13)
            x[0] ^= _rotl32(x[3] + x[2], 18)

            x[6] ^= _rotl32(x[5] + x[4], 7)
            x[7] ^= _rotl32(x[6] + x[5], 9)
            x[4] ^= _rotl32(x[7] + x[6], 13)
            x[5] ^= _rotl32(x[4] + x[7], 18)

            x[11] ^= _rotl32(x[10] + x[9], 7)
            x[8] ^= _rotl32(x[11] + x[10], 9)
            x[9] ^= _rotl32(x[8] + x[11], 13)
            x[10] ^= _rotl32(x[9] + x[8], 18)

            x[12] ^= _rotl32(x[15] + x[14], 7)
            x[13] ^= _rotl32(x[12] + x[15], 9)
            x[14] ^= _rotl32(x[13] + x[12], 13)
            x[15] ^= _rotl32(x[14] + x[13], 18)

        self._block = struct.pack("<16I", *((x[i] + s[i]) & _U32 for i in range(16)))
        s[8] = (s[8] + 1) & _U32
        if s[8] == 0:
            s[9] = (s[9] + 1) & _U32
        self._used = 0

    def process(self, data: bytes | bytearray | memoryview) -> bytes:
        out = bytearray(len(data))
        pos = 0
        total = len(data)
        while pos < total:
            if self._used == 64:
                self._next_block()
            take = min(total - pos, 64 - self._used)
            blk = self._block
            used = self._used
            for i in range(take):
                out[pos + i] = data[pos + i] ^ blk[used + i]
            self._used += take
            pos += take
        return bytes(out)


class ConnectionCiphers:
    """Pair of continuous Salsa20 keystreams for one PoE connection."""

    def __init__(self, key_material: bytes, *, is_client: bool = False) -> None:
        if len(key_material) != 64:
            raise ValueError("Key material must be 64 bytes")
        key = key_material[:32]
        iv_c2s = key_material[32:40]
        iv_s2c = key_material[48:56]
        self.send = Salsa20(key, iv_c2s if is_client else iv_s2c)
        self.recv = Salsa20(key, iv_s2c if is_client else iv_c2s)


# ---------------------------------------------------------------------------
# SipHash-2-4 & Instance Opening Digest
# ---------------------------------------------------------------------------

def _rotl64(v: int, n: int) -> int:
    v &= _U64
    return ((v << n) | (v >> (64 - n))) & _U64


def _sip_round(v0: int, v1: int, v2: int, v3: int) -> Tuple[int, int, int, int]:
    v0 = (v0 + v1) & _U64
    v1 = _rotl64(v1, 13) ^ v0
    v0 = _rotl64(v0, 32)
    v2 = (v2 + v3) & _U64
    v3 = _rotl64(v3, 16) ^ v2
    v0 = (v0 + v3) & _U64
    v3 = _rotl64(v3, 21) ^ v0
    v2 = (v2 + v1) & _U64
    v1 = _rotl64(v1, 17) ^ v2
    v2 = _rotl64(v2, 32)
    return v0, v1, v2, v3


def siphash24(key16: bytes, message: bytes) -> int:
    """Compute 64-bit SipHash-2-4 tag."""
    if len(key16) != 16:
        raise ValueError("SipHash-2-4 requires a 16-byte key")
    k0, k1 = struct.unpack("<2Q", key16)
    v0 = 0x736F6D6570736575 ^ k0
    v1 = 0x646F72616E646F6D ^ k1
    v2 = 0x6C7967656E657261 ^ k0
    v3 = 0x7465646279746573 ^ k1

    full = len(message) & ~7
    for i in range(0, full, 8):
        (m,) = struct.unpack_from("<Q", message, i)
        v3 ^= m
        v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
        v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
        v0 ^= m

    b = (len(message) & 0xFF) << 56
    tail = message[full:]
    for idx, byte in enumerate(tail):
        b |= byte << (8 * idx)

    v3 ^= b
    v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
    v0 ^= b

    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)

    return (v0 ^ v1 ^ v2 ^ v3) & _U64


def compute_opening_digest(data8: bytes, unix_time: int) -> bytes:
    """12-byte C2S 0x000E digest: SipHash24_LE(prefix||data8, time_LE) || time_BE."""
    if len(data8) != 8:
        raise ValueError("data8 must be 8 bytes")
    key = OPENING_DIGEST_KEY_PREFIX + data8
    tag = siphash24(key, struct.pack("<I", unix_time & _U32))
    return struct.pack("<Q", tag) + struct.pack(">I", unix_time & _U32)


def verify_opening_digest(
    digest12: bytes,
    data8: bytes,
    *,
    now_unix: int | None = None,
    max_skew: int = 300,
) -> bool:
    if len(digest12) != 12 or len(data8) != 8:
        return False
    (client_time,) = struct.unpack_from(">I", digest12, 8)
    expected = compute_opening_digest(data8, client_time)[:8]
    if not hmac.compare_digest(expected, digest12[:8]):
        return False
    if now_unix is not None:
        if max_skew < 0:
            return False
        diff = ((client_time - (now_unix & _U32)) + 0x80000000) % 0x100000000 - 0x80000000
        if abs(diff) > max_skew:
            return False
    return True


# ---------------------------------------------------------------------------
# Instance Keyring
# ---------------------------------------------------------------------------

class InstanceKeyring:
    """Derives 64-byte instance Salsa20 key material and 8-byte Data8 from a ticket."""

    def __init__(self, secret: bytes | None = None) -> None:
        self._secret = secret if secret is not None else os.urandom(32)

    def new_ticket(self) -> int:
        while True:
            t = int.from_bytes(os.urandom(4), "big")
            if t != 0:
                return t

    def key(self, ticket: int) -> bytes:
        return hmac.new(self._secret, struct.pack(">I", ticket & _U32), hashlib.sha512).digest()

    def data8(self, ticket: int) -> bytes:
        return hmac.new(
            self._secret,
            struct.pack(">I", ticket & _U32) + b"D8",
            hashlib.sha512,
        ).digest()[:8]


# ---------------------------------------------------------------------------
# Login Keys: DH2 + DSA
# ---------------------------------------------------------------------------

def _int_to_fixed_be(val: int, length: int) -> bytes:
    return val.to_bytes(length, "big")


def _check_dh_public(val: int, p: int, q: int) -> None:
    if val <= 1 or val >= p - 1 or pow(val, q, p) != 1:
        raise ValueError("Peer DH public key is not in the order-q subgroup")


def _is_probable_prime(n: int, rounds: int = 24) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = (d & -d).bit_length() - 1
    d >>= s
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


@dataclass(frozen=True)
class LoginKeys:
    """Server login key bundle (2048/224-bit DSA + 3072-bit static DH)."""

    dsa_p: int
    dsa_q: int
    dsa_g: int
    dsa_y: int
    dsa_x: int
    server_static_private: int
    client_static_public: int

    @property
    def sig_half_len(self) -> int:
        return (self.dsa_q.bit_length() + 7) // 8

    @property
    def server_static_public(self) -> int:
        return pow(STATIC_G, self.server_static_private, STATIC_P)

    @classmethod
    def from_json(cls, path: Path | str) -> "LoginKeys":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            dsa_p=int(raw["dsaP"], 16),
            dsa_q=int(raw["dsaQ"], 16),
            dsa_g=int(raw["dsaG"], 16),
            dsa_y=int(raw["dsaY"], 16),
            dsa_x=int(raw["dsaX"], 16),
            server_static_private=int(raw["serverStaticPrivate"], 16),
            client_static_public=int(raw["clientStaticPublic"], 16),
        )

    def to_json(self, path: Path | str) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "dsaP": f"{self.dsa_p:x}",
            "dsaQ": f"{self.dsa_q:x}",
            "dsaG": f"{self.dsa_g:x}",
            "dsaY": f"{self.dsa_y:x}",
            "dsaX": f"{self.dsa_x:x}",
            "serverStaticPrivate": f"{self.server_static_private:x}",
            "clientStaticPublic": f"{self.client_static_public:x}",
        }
        text = json.dumps(payload, indent=2) + "\n"
        if os.name != "nt":
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, text.encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(out, 0o600)
        else:
            out.write_text(text, encoding="utf-8")
        return out

    @classmethod
    def generate_ephemeral(cls) -> Tuple["LoginKeys", int]:
        """Generate a fast 1024/160-bit DSA + static DH keypair for tests / loopback."""
        dsa_p = int(
            "8df2a494492276aa3d25759bb06869cbeac0d83afb8d0cf7cbb8324f0d7882e5"
            "d0762fc5b7210eafc2e9adac32ab7aac49693dfbf83724c2ec0736ee31c80291",
            16,
        )
        dsa_q = int("c773218c737ec8ee993b4f2ded30f48edace915f", 16)
        dsa_g = int(
            "626d027839ea0a13413163a55b4cb500299d5522956cefcb3bff10f399ce2c2e"
            "71cb9de5fa24babf58e5b79521925c9cc42e9f6f464b088cc572af53e6d78802",
            16,
        )
        dsa_x = 1 + secrets.randbelow(dsa_q - 1)
        dsa_y = pow(dsa_g, dsa_x, dsa_p)
        srv_priv = 2 + secrets.randbelow(STATIC_Q - 2)
        cli_priv = 2 + secrets.randbelow(STATIC_Q - 2)
        cli_pub = pow(STATIC_G, cli_priv, STATIC_P)
        return (
            cls(
                dsa_p=dsa_p,
                dsa_q=dsa_q,
                dsa_g=dsa_g,
                dsa_y=dsa_y,
                dsa_x=dsa_x,
                server_static_private=srv_priv,
                client_static_public=cli_pub,
            ),
            cli_priv,
        )

    @classmethod
    def generate_local(cls, client_static_public: int) -> "LoginKeys":
        """Generate a 2048/224-bit DSA + 3072-bit DH server keypair whose SPKI DER is 0x346 bytes."""
        _check_dh_public(client_static_public, STATIC_P, STATIC_Q)
        while True:
            q = secrets.randbits(224) | (1 << 223) | 1
            if _is_probable_prime(q):
                break
        while True:
            k = secrets.randbits(2048 - 224) | (1 << (2048 - 224 - 1))
            p = k * q + 1
            if p.bit_length() == 2048 and _is_probable_prime(p):
                break
        while True:
            h = 2 + secrets.randbelow(p - 3)
            g = pow(h, (p - 1) // q, p)
            if g > 1 and g.bit_length() == 2047:
                break
        while True:
            x = 1 + secrets.randbelow(q - 1)
            y = pow(g, x, p)
            if 2041 <= y.bit_length() <= 2047:
                break
        srv_priv = 2 + secrets.randbelow(STATIC_Q - 2)
        return cls(
            dsa_p=p,
            dsa_q=q,
            dsa_g=g,
            dsa_y=y,
            dsa_x=x,
            server_static_private=srv_priv,
            client_static_public=client_static_public,
        )

    def dsa_sign(self, message: bytes) -> bytes:
        """Sign message with DSA/SHA-1, returning IEEE P1363 r||s."""
        h = int.from_bytes(hashlib.sha1(message).digest(), "big")
        q = self.dsa_q
        p = self.dsa_p
        g = self.dsa_g
        x = self.dsa_x
        while True:
            k = 1 + secrets.randbelow(q - 1)
            r = pow(g, k, p) % q
            if r == 0:
                continue
            k_inv = pow(k, -1, q)
            s = (k_inv * (h + x * r)) % q
            if s != 0:
                half = self.sig_half_len
                return _int_to_fixed_be(r, half) + _int_to_fixed_be(s, half)

    def dsa_verify(self, message: bytes, sig: bytes) -> bool:
        half = self.sig_half_len
        if len(sig) != 2 * half:
            return False
        r = int.from_bytes(sig[:half], "big")
        s = int.from_bytes(sig[half:], "big")
        q = self.dsa_q
        p = self.dsa_p
        if not (0 < r < q and 0 < s < q):
            return False
        h = int.from_bytes(hashlib.sha1(message).digest(), "big")
        w = pow(s, -1, q)
        u1 = (h * w) % q
        u2 = (r * w) % q
        v = ((pow(self.dsa_g, u1, p) * pow(self.dsa_y, u2, p)) % p) % q
        return v == r

    def server_handshake(self, client_eph_pub_bytes: bytes) -> Tuple[bytes, bytes, bytes]:
        """Complete server-side DH2 + DSA handshake.

        Returns (server_eph_pub_128, dsa_sig, key_material_64).
        """
        if len(client_eph_pub_bytes) != EPH_LEN:
            raise ValueError(f"Expected {EPH_LEN}-byte client ephemeral key, got {len(client_eph_pub_bytes)}")
        cli_eph_pub = int.from_bytes(client_eph_pub_bytes, "big")
        _check_dh_public(cli_eph_pub, EPH_P, EPH_Q)
        _check_dh_public(self.client_static_public, STATIC_P, STATIC_Q)

        srv_eph_priv = 2 + secrets.randbelow(EPH_Q - 2)
        srv_eph_pub = pow(EPH_G, srv_eph_priv, EPH_P)
        srv_eph_pub_bytes = _int_to_fixed_be(srv_eph_pub, EPH_LEN)

        z_static = _int_to_fixed_be(
            pow(self.client_static_public, self.server_static_private, STATIC_P),
            STATIC_LEN,
        )
        z_eph = _int_to_fixed_be(
            pow(cli_eph_pub, srv_eph_priv, EPH_P),
            EPH_LEN,
        )
        key_material = hashlib.sha512(z_static + z_eph).digest()
        sig = self.dsa_sign(srv_eph_pub_bytes)
        return srv_eph_pub_bytes, sig, key_material


def client_dh2_key_material(
    client_static_priv: int,
    server_static_pub: int,
    client_eph_priv: int,
    server_eph_pub_bytes: bytes,
) -> bytes:
    """Client-side DH2 key derivation (used by test clients)."""
    srv_eph_pub = int.from_bytes(server_eph_pub_bytes, "big")
    _check_dh_public(srv_eph_pub, EPH_P, EPH_Q)
    z_static = _int_to_fixed_be(pow(server_static_pub, client_static_priv, STATIC_P), STATIC_LEN)
    z_eph = _int_to_fixed_be(pow(srv_eph_pub, client_eph_priv, EPH_P), EPH_LEN)
    return hashlib.sha512(z_static + z_eph).digest()


# ---------------------------------------------------------------------------
# HNC side channel
# ---------------------------------------------------------------------------

HNC_MASK_SHA256 = "0e88f29acc9cab88ee400ca78bbfeeeaebc333afb11f1ea9be3fd37aeb7cbc31"
_HNC_SWAPS = ((0, 0x15), (4, 2), (0xD, 0x2A), (0x30, 1), (0x1D, 0x1E), (0x32, 0x13))


def verify_hnc_mask(mask: bytes, source: str = "HNC mask") -> bytes:
    if len(mask) != 64 or hashlib.sha256(mask).hexdigest() != HNC_MASK_SHA256:
        raise ValueError(f"HNC mask SHA-256 mismatch in {source}")
    return mask


def load_hnc_mask(path: Path | str) -> bytes:
    """Load and SHA-256-verify the 64-byte HNC mask from JSON or raw binary."""
    target = Path(path)
    raw_bytes = target.read_bytes()
    if len(raw_bytes) == 64 and hashlib.sha256(raw_bytes).hexdigest() == HNC_MASK_SHA256:
        return raw_bytes
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid HNC mask file {target}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in HNC mask file {target}")
    try:
        if isinstance(data.get("HncMaskBytes"), str):
            mask = base64.b64decode(data["HncMaskBytes"], validate=True)
        elif isinstance(data.get("HncMask"), str):
            mask = bytes.fromhex(data["HncMask"])
        else:
            raise ValueError(f"No HncMaskBytes/HncMask in {target}")
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"Malformed HNC mask payload in {target}: {exc}") from exc
    return verify_hnc_mask(mask, str(target))


def extract_hnc_mask_from_exe_bytes(exe_bytes: bytes, offset: int) -> bytes:
    """Extract and SHA-256-verify the 64-byte HNC mask from a PoE client binary."""
    if offset < 0 or offset + 64 > len(exe_bytes):
        raise ValueError(f"HNC mask offset 0x{offset:x} out of range for {len(exe_bytes)}-byte binary")
    return verify_hnc_mask(exe_bytes[offset : offset + 64], f"exe@0x{offset:x}")


class HncSender:
    """Encrypts idle (zero) HNC side-channel bytes carried in S2C 0x001C pongs."""

    def __init__(self, instance_key: bytes, mask: bytes) -> None:
        self._send = ConnectionCiphers(self.derive_key(instance_key, mask), is_client=False).send

    @staticmethod
    def derive_key(instance_key: bytes, mask: bytes) -> bytes:
        if len(instance_key) != 64:
            raise ValueError("instance_key must be 64 bytes")
        if len(mask) != 64:
            raise ValueError("mask must be 64 bytes")
        k = bytearray(instance_key[i] ^ mask[i] for i in range(64))
        for a, b in _HNC_SWAPS:
            k[a], k[b] = k[b], k[a]
        return bytes(k)

    def next_idle_u32(self) -> int:
        r = int.from_bytes(self._send.process(b"\x00\x00\x00\x00"), "little")
        return ((r << 9) | (r >> 23)) & _U32
