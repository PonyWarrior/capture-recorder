"""PoE login and instance wire encoding/decoding (minimal subset for capture replay)."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Optional, Tuple


# ---------------------------------------------------------------------------
# Protocol ID tables (3.29 vs 3.30)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LoginProto:
    name: str
    # S2C
    s2c_login_result: int
    s2c_instance_info: int
    s2c_char_list: int
    s2c_league_list: int
    s2c_queue_status: int
    # C2S
    c2s_play: int
    c2s_char_list_req: int
    # 3.30+ S2C 0x0016 InstanceInfo inserts a u16-length-prefixed str between area_hash and ticket;
    # 3.29 S2C 0x0027 ConnectInstance has a u32 0 pad between ip_be and area_hash (removed in 3.30).
    instance_info_has_extra_str: bool = False
    connect_instance_has_u32_pad: bool = False


PROTO_329 = LoginProto(
    name="3.29",
    s2c_login_result=0x0004,
    s2c_instance_info=0x0014,
    s2c_char_list=0x0015,
    s2c_league_list=0x001B,
    s2c_queue_status=0x003C,
    c2s_play=0x000E,
    c2s_char_list_req=0x0018,
    instance_info_has_extra_str=False,
    connect_instance_has_u32_pad=True,
)

PROTO_330 = LoginProto(
    name="3.30",
    s2c_login_result=0x0004,
    s2c_instance_info=0x0016,
    s2c_char_list=0x0017,
    s2c_league_list=0x001D,
    s2c_queue_status=0x003E,
    c2s_play=0x0010,
    c2s_char_list_req=0x001A,
    instance_info_has_extra_str=True,
    connect_instance_has_u32_pad=False,
)

PROTOS = {"3.29": PROTO_329, "3.30": PROTO_330}

# Instance protocol IDs (identical in 3.29.3d and 3.30.0e)
INST_C2S_HELLO = 0x000E
INST_C2S_TICKET = 0x000F
INST_S2C_ACK = 0x0011
INST_C2S_PING = 0x001B
INST_S2C_PONG = 0x001C
INST_S2C_AREA_INSTANCE = 0x001D
INST_S2C_MONSTER_TYPES = 0x0020
INST_S2C_DISCONNECT_ID = 0x0026
INST_S2C_CONNECT_INSTANCE = 0x0027
INST_OPENING_LEN = 30


# ---------------------------------------------------------------------------
# WireWriter / WireReader
# ---------------------------------------------------------------------------

class WireShortError(EOFError):
    """Raised when a buffer does not yet contain a complete message."""


class WireWriter:
    def __init__(self) -> None:
        self._buf = bytearray()

    def u8(self, v: int) -> "WireWriter":
        self._buf.append(v & 0xFF)
        return self

    def bool(self, v: bool) -> "WireWriter":
        return self.u8(1 if v else 0)

    def u16(self, v: int) -> "WireWriter":
        self._buf.extend(struct.pack(">H", v & 0xFFFF))
        return self

    def u32(self, v: int) -> "WireWriter":
        self._buf.extend(struct.pack(">I", v & 0xFFFFFFFF))
        return self

    def raw_u32(self, v: int) -> "WireWriter":
        self._buf.extend(struct.pack("<I", v & 0xFFFFFFFF))
        return self

    def raw_u64(self, v: int) -> "WireWriter":
        self._buf.extend(struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))
        return self

    def fixed(self, data: bytes, length: int) -> "WireWriter":
        if len(data) != length:
            raise ValueError(f"Expected {length} bytes, got {len(data)}")
        self._buf.extend(data)
        return self

    def blob(self, data: bytes) -> "WireWriter":
        self.u16(len(data))
        self._buf.extend(data)
        return self

    def str(self, text: str) -> "WireWriter":
        return self.blob(text.encode("utf-8"))

    def wstr(self, text: str) -> "WireWriter":
        self.u16(len(text))
        for ch in text:
            cp = ord(ch)
            if cp < 0x80:
                self._buf.append(cp)
            elif cp < 0x10000:
                self._buf.append(0x80)
                self._buf.extend(struct.pack("<H", cp))
            else:
                self._buf.append(0xC0)
                self._buf.extend(struct.pack("<I", cp))
        return self

    def to_bytes(self) -> bytes:
        return bytes(self._buf)


class WireReader:
    def __init__(self, data: bytes | memoryview) -> None:
        self._data = memoryview(data)
        self.pos = 0

    @property
    def remaining(self) -> int:
        return len(self._data) - self.pos

    def _need(self, n: int) -> memoryview:
        if self.pos + n > len(self._data):
            raise WireShortError(f"Need {n} bytes, have {self.remaining}")
        chunk = self._data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def u8(self) -> int:
        return self._need(1)[0]

    def bool(self) -> bool:
        return self.u8() != 0

    def u16(self) -> int:
        return struct.unpack(">H", self._need(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self._need(4))[0]

    def raw_u32(self) -> int:
        return struct.unpack("<I", self._need(4))[0]

    def raw_u64(self) -> int:
        return struct.unpack("<Q", self._need(8))[0]

    def fixed(self, n: int) -> bytes:
        return bytes(self._need(n))

    def blob(self) -> bytes:
        n = self.u16()
        return self.fixed(n)

    def str(self) -> str:
        return self.blob().decode("utf-8", errors="replace")

    def wstr(self) -> str:
        count = self.u16()
        chars = []
        for _ in range(count):
            b = self.u8()
            if b < 0x80:
                chars.append(chr(b))
            elif b == 0x80:
                (cp,) = struct.unpack("<H", self._need(2))
                chars.append(chr(cp))
            elif b == 0xC0:
                (cp,) = struct.unpack("<I", self._need(4))
                chars.append(chr(cp) if cp <= 0x10FFFF else "\ufffd")
            else:
                chars.append(chr(b))
        return "".join(chars)


# ---------------------------------------------------------------------------
# Login message encoders (S2C)
# ---------------------------------------------------------------------------

def encode_key_exchange(eph_pub: bytes, signature: bytes = b"") -> bytes:
    return WireWriter().u16(0x0002).blob(eph_pub).blob(signature).to_bytes()


def encode_login_result(account_name: str = "replay") -> bytes:
    # Result=0 (Ok), empty popup message, 32 zero digest, Flags0=0x21 (Verified + Scion), Flags1=0, utf8 account
    return (
        WireWriter()
        .u16(0x0004)
        .u16(0)
        .wstr("")
        .fixed(b"\x00" * 32, 32)
        .u8(0x21)
        .u8(0)
        .blob(account_name.encode("utf-8"))
        .to_bytes()
    )


def encode_league_list(proto: LoginProto, server_time: int, league_name: str = "Standard") -> bytes:
    w = WireWriter().u16(proto.s2c_league_list).raw_u64(server_time).u32(1)
    # One main league entry (non-empty description avoids client crash)
    (
        w.wstr(league_name)
        .wstr(f"Replay {league_name} league")
        .wstr("")
        .wstr("")
        .wstr("")
        .raw_u64(0)
        .raw_u64(0)
        .raw_u64(0)
        .u8(0x80)  # Main
        .u8(0)
        .u8(0)
        .u8(0)
        .u8(0)
        .raw_u32(0xD1)
    )
    w.u8(0)  # flags: not append
    return w.to_bytes()


def encode_char_list(
    proto: LoginProto,
    *,
    name: str = "ReplayHero",
    league: str = "Standard",
    class_byte: int = 3,  # Witch
    level: int = 1,
    dead: int = 0,
) -> bytes:
    w = WireWriter().u16(proto.s2c_char_list).u8(1)
    # ListEntry15: Name, Text(League), B49(dead), B4d, B48(level), U40, B4a(class), U44, U46, B4b, B4c
    (
        w.wstr(name)
        .wstr(league)
        .u8(dead & 0xFF)
        .u8(0)
        .u8(max(1, min(100, level)))
        .u32(0)
        .u8(class_byte & 0xFF)
        .u16(0)
        .u16(0)
        .u8(0)
        .u8(0)
    )
    w.u8(0).u8(24).blob(b"")  # LastPlayed=0, CharacterSlots=24, Data=empty
    return w.to_bytes()


def encode_queue_status(proto: LoginProto, pos: int = 0, total: int = 0) -> bytes:
    """S2C 0x003C (3.29) / 0x003E (3.30): TwoU32 login queue position/length."""
    return WireWriter().u16(proto.s2c_queue_status).u32(pos).u32(total).to_bytes()


def encode_instance_info(
    proto: LoginProto,
    *,
    host: str,
    port: int,
    area_hash: int,
    ticket: int,
    key64: bytes,
    data8: bytes,
    extra_str: str = "",
) -> bytes:
    ip_be = struct.unpack(">I", socket.inet_aton(socket.gethostbyname(host)))[0]
    w = (
        WireWriter()
        .u16(proto.s2c_instance_info)
        .str(host)
        .u16(port)
        .u32(ip_be)
        .u16(area_hash)
    )
    if proto.instance_info_has_extra_str:
        w.str(extra_str)
    return (
        w.u32(ticket)
        .fixed(key64, 64)
        .fixed(data8, 8)
        .u8(0)
        .to_bytes()
    )


# ---------------------------------------------------------------------------
# Login message parser (C2S)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LoginMessage:
    msg_id: int
    kind: str
    account: str = ""
    char_index: int = 0


def try_read_c2s_login(buf: bytes | memoryview, proto: LoginProto) -> Optional[Tuple[LoginMessage, int]]:
    """Parse one C2S login message from buf, or return None if incomplete."""
    r = WireReader(buf)
    try:
        msg_id = r.u16()
        if msg_id == 0x0001:
            return LoginMessage(msg_id, "ping"), r.pos
        if msg_id == 0x0003:  # AccountLogin
            _ver = r.u32()
            account = r.str()
            r.fixed(32)
            r.fixed(32)
            r.fixed(32)
            r.bool()
            r.bool()
            r.u8()
            r.u8()
            return LoginMessage(msg_id, "login", account=account), r.pos
        if msg_id == 0x0005:  # TokenLogin (Steam / token)
            r.u8()
            r.fixed(32)
            r.fixed(32)
            r.u8()
            r.blob()
            return LoginMessage(msg_id, "login", account="steam"), r.pos
        if msg_id in (0x0006, 0x0007):  # TicketLogin
            r.str()
            r.u8()
            r.fixed(32)
            r.fixed(32)
            r.u8()
            return LoginMessage(msg_id, "login", account="ticket"), r.pos
        if msg_id == 0x002C:  # EpicLogin
            name = r.wstr()
            r.u8()
            r.blob()
            return LoginMessage(msg_id, "login", account=name or "epic"), r.pos
        if msg_id in (proto.c2s_char_list_req, 0x0018, 0x001A):
            return LoginMessage(msg_id, "char_list_req"), r.pos
        if msg_id in (proto.c2s_play, 0x000E, 0x0010):
            _realm = r.u8()
            idx = r.u32()
            return LoginMessage(msg_id, "play", char_index=idx), r.pos
        if msg_id in (0x0019, 0x001B, 0x0021, 0x0023, 0x0039):
            return LoginMessage(msg_id, "empty"), r.pos
        if msg_id == 0x0045:  # ClientBlob45
            r.blob()
            return LoginMessage(msg_id, "blob"), r.pos
        if msg_id == 0x0008:  # U32Raw64
            r.u32()
            r.raw_u64()
            return LoginMessage(msg_id, "u32raw64"), r.pos
        raise ValueError(f"Unsupported C2S login message id 0x{msg_id:04x}")
    except WireShortError:
        return None


# ---------------------------------------------------------------------------
# Instance opening & keepalive helpers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class InstanceOpening:
    ticket: int
    digest: bytes
    address: int
    u32_128: int
    realm: int
    flag: int


def parse_instance_opening(buf: bytes) -> InstanceOpening:
    if len(buf) < INST_OPENING_LEN:
        raise WireShortError("Instance opening requires 30 bytes")
    r = WireReader(buf)
    if r.u16() != INST_C2S_TICKET:
        raise ValueError("Instance connection must start with 0x000F")
    ticket = r.u32()
    if r.u16() != INST_C2S_HELLO:
        raise ValueError("Expected 0x000E after 0x000F")
    return InstanceOpening(
        ticket=ticket,
        digest=r.fixed(12),
        address=r.u32(),
        u32_128=r.u32(),
        realm=r.u8(),
        flag=r.u8(),
    )


def encode_instance_opening(
    ticket: int,
    digest12: bytes,
    address: int = 0x7F000001,
    u32_128: int = 0,
    realm: int = 0x40,
    flag: int = 0,
) -> bytes:
    return (
        WireWriter()
        .u16(INST_C2S_TICKET)
        .u32(ticket)
        .u16(INST_C2S_HELLO)
        .fixed(digest12, 12)
        .u32(address)
        .u32(u32_128)
        .u8(realm)
        .u8(flag)
        .to_bytes()
    )


def encode_instance_ack() -> bytes:
    return struct.pack(">H", INST_S2C_ACK)


def encode_pong(server_delay_ms: int = 0, ack_index: int = 0, side_channel: int = 0) -> bytes:
    return struct.pack(
        ">HHHI",
        INST_S2C_PONG,
        server_delay_ms & 0xFFFF,
        ack_index & 0xFFFF,
        side_channel & 0xFFFFFFFF,
    )


def encode_connect_instance(
    proto: LoginProto,
    *,
    host: str,
    port: int,
    area_hash: int,
    ticket: int,
    key64: bytes,
    data8: bytes,
    transition_type: int = 0,
    extra_str: str = "",
) -> bytes:
    """Encode Instance S2C 0x0027 (ConnectInstance) for 3.29 or 3.30+."""
    ip_be = struct.unpack(">I", socket.inet_aton(socket.gethostbyname(host)))[0]
    w = (
        WireWriter()
        .u16(INST_S2C_CONNECT_INSTANCE)
        .str(host)
        .u16(port)
        .u32(ip_be)
    )
    if proto.connect_instance_has_u32_pad:
        w.u32(0)
    w.u16(area_hash)
    if proto.instance_info_has_extra_str:
        w.str(extra_str)
    return (
        w.u32(ticket)
        .u8(0)
        .u8(transition_type & 0xFF)
        .fixed(key64, 64)
        .fixed(data8, 8)
        .to_bytes()
    )


@dataclass(frozen=True)
class ConnectInstanceInfo:
    host: str
    port: int
    ip_be: int
    area_hash: int
    extra_str: str
    ticket: int
    transition_type: int
    key64: bytes
    data8: bytes


def decode_connect_instance(payload: bytes, proto: LoginProto) -> ConnectInstanceInfo:
    """Decode Instance S2C 0x0027 (ConnectInstance) for 3.29 or 3.30+."""
    r = WireReader(payload)
    op = r.u16()
    if op != INST_S2C_CONNECT_INSTANCE:
        raise ValueError(f"Expected 0x0027 ConnectInstance, got 0x{op:04x}")
    host = r.str()
    port = r.u16()
    ip_be = r.u32()
    if proto.connect_instance_has_u32_pad:
        _pad = r.u32()
    area_hash = r.u16()
    extra_str = r.str() if proto.instance_info_has_extra_str else ""
    ticket = r.u32()
    _zero = r.u8()
    transition_type = r.u8()
    key64 = r.fixed(64)
    data8 = r.fixed(8)
    return ConnectInstanceInfo(
        host=host,
        port=port,
        ip_be=ip_be,
        area_hash=area_hash,
        extra_str=extra_str,
        ticket=ticket,
        transition_type=transition_type,
        key64=key64,
        data8=data8,
    )
