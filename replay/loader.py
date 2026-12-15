"""Capture loader and zone slicer for PoE .jsonl / .capq (.gz) recordings.

Handles single-file and multi-part (-partN) captures, scrubbed captures, and
captures without a login stream.
"""

from __future__ import annotations

import glob
import gzip
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from .wire import (
    INST_S2C_ACK,
    INST_S2C_AREA_INSTANCE,
    INST_S2C_CONNECT_INSTANCE,
    INST_S2C_DISCONNECT_ID,
    INST_S2C_MONSTER_TYPES,
    INST_S2C_PONG,
    PROTOS,
    WireReader,
    WireShortError,
    decode_connect_instance,
)

DEFAULT_LOGS_DIR = Path(__file__).resolve().parent.parent / "logs"

_PART_RE = re.compile(r"^(?P<stem>.+?)(?:-part(?P<part>\d+))?(?P<ext>\.(?:jsonl|capq)(?:\.gz)?)$", re.IGNORECASE)


@dataclass(frozen=True)
class RawRecord:
    seq: int
    t_ms: int
    direction: str  # "C2S" or "S2C"
    conn: int
    payload: bytes
    orig_len: int
    framed: str = ""
    kept: Optional[int] = None
    scrubbed: bool = False
    truncated: bool = False

    @property
    def opcode(self) -> Optional[int]:
        if len(self.payload) >= 2:
            return (self.payload[0] << 8) | self.payload[1]
        return None


@dataclass(frozen=True)
class CharacterHint:
    name: str = "ReplayHero"
    league: str = "Standard"
    class_byte: int = 3  # Witch
    level: int = 1


@dataclass(frozen=True)
class ConnectionInfo:
    conn: int
    kind: str  # "login", "instance", or "unknown"
    start_ms: int
    end_ms: int
    c2s_count: int
    s2c_count: int
    zone_count: int


@dataclass(frozen=True)
class ZoneSlice:
    index: int
    conn: int
    area_hash: int
    instance_id: int
    seed: int
    level: int
    start_ms: int
    end_ms: int
    start_rec_idx: int
    end_rec_idx: int  # exclusive
    s2c_count: int
    c2s_count: int
    scrubbed_s2c: int
    connect_offset_ms: Optional[int] = None
    connect_transition_type: int = 0

    @property
    def duration_ms(self) -> int:
        return max(0, self.end_ms - self.start_ms)


@dataclass(frozen=True)
class ReplayPacket:
    seq: int
    offset_ms: int
    payload: bytes

    @property
    def opcode(self) -> Optional[int]:
        if len(self.payload) >= 2:
            return (self.payload[0] << 8) | self.payload[1]
        return None


@dataclass
class CaptureData:
    paths: List[Path]
    client_version: str = "unknown"
    protocol: str = "3.30"
    exe_size: Optional[int] = None
    link_time: Optional[int] = None
    scrubbed_records: int = 0
    character: CharacterHint = field(default_factory=CharacterHint)
    connections: List[ConnectionInfo] = field(default_factory=list)
    zones: List[ZoneSlice] = field(default_factory=list)
    records: List[RawRecord] = field(default_factory=list)


def resolve_capture_paths(spec: str | Path) -> List[Path]:
    """Resolve a capture path, .gz file, or bare session stem to ordered part files."""
    p = Path(spec)
    if not p.exists():
        for ext in (".jsonl", ".jsonl.gz", ".capq", ".capq.gz"):
            candidate = DEFAULT_LOGS_DIR / (str(spec) if str(spec).endswith(ext) else f"{spec}{ext}")
            if candidate.exists():
                p = candidate
                break
    if not p.exists():
        raise FileNotFoundError(f"Capture not found: {spec}")

    m = _PART_RE.match(p.name)
    if not m:
        return [p]

    stem = m.group("stem")
    ext = m.group("ext")
    parent = p.parent
    parts: List[Tuple[int, Path]] = []
    base = parent / f"{stem}{ext}"
    if base.exists():
        parts.append((1, base))
    for sib in parent.glob(f"{glob.escape(stem)}-part*{glob.escape(ext)}"):
        sm = _PART_RE.match(sib.name)
        if sm and sm.group("part"):
            parts.append((int(sm.group("part")), sib))
    if not parts:
        return [p]
    parts.sort(key=lambda item: item[0])
    return [path for _, path in parts]


def _open_text(path: Path):
    if path.suffix.lower() == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def _iter_json_lines(paths: Sequence[Path]) -> Iterator[dict]:
    for path in paths:
        with _open_text(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    yield obj


def _parse_area_instance(payload: bytes) -> Tuple[int, int, int, int]:
    """Extract (instance_id, area_hash, seed, level) from S2C 0x001D."""
    r = WireReader(payload)
    try:
        opcode = r.u16()
        if opcode != INST_S2C_AREA_INSTANCE:
            return 0, 0, 0, 0
        instance_id = r.u32()
        area_hash = r.u16()
        _text = r.wstr()
        seed = r.u32()
        # B1e, B20, B1f, B24, 3 flag bytes, then Level
        r.fixed(7)
        level = r.u8()
        return instance_id, area_hash, seed, level
    except WireShortError:
        if len(payload) >= 8:
            r2 = WireReader(payload)
            r2.u16()
            return r2.u32(), r2.u16(), 0, 0
        return 0, 0, 0, 0


def _looks_like_league_list(payload: bytes) -> bool:
    """Return True if S2C 0x001B/0x001D matches Auth LeagueList rather than Instance AreaInstance."""
    r = WireReader(payload)
    try:
        op = r.u16()
        if op not in (0x001B, 0x001D):
            return False
        server_time = r.raw_u64()
        count = r.u32()
        if not (1_400_000_000 <= server_time <= 4_000_000_000):
            return False
        if not (1 <= count <= 64):
            return False
        league_name = r.wstr()
        _desc = r.wstr()
        return bool(league_name)
    except (WireShortError, ValueError):
        return False


def _try_parse_char_hint(payload: bytes) -> Optional[CharacterHint]:
    """Extract first character entry from S2C 0x0015 (3.29) or 0x0017 (3.30)."""
    r = WireReader(payload)
    try:
        op = r.u16()
        if op not in (0x0015, 0x0017):
            return None
        count = r.u8()
        if count == 0:
            return None
        name = r.wstr()
        league = r.wstr()
        _dead = r.u8()  # B49: hardcore death / blocked flag
        _b4d = r.u8()
        level = r.u8()  # B48
        _u40 = r.u32()
        class_byte = r.u8()  # B4a
        if not name or set(name) == {"X"}:
            name = "ReplayHero"
        if not league:
            league = "Standard"
        return CharacterHint(name=name, league=league, class_byte=class_byte, level=max(1, level))
    except (WireShortError, ValueError):
        return None


def _detect_protocol(
    client_version: str,
    login_s2c_ops: set[int],
    login_c2s_ops: set[int],
) -> str:
    if client_version.startswith("3.29"):
        return "3.29"
    if client_version.startswith("3.30"):
        return "3.30"
    if 0x0017 in login_s2c_ops or 0x001D in login_s2c_ops or 0x001A in login_c2s_ops or 0x0010 in login_c2s_ops:
        return "3.30"
    if 0x0015 in login_s2c_ops or 0x001B in login_s2c_ops or 0x0018 in login_c2s_ops or 0x000E in login_c2s_ops:
        return "3.29"
    return "3.30"


def load_capture(spec: str | Path) -> CaptureData:
    """Load a capture (.jsonl/.capq/.gz, single or multi-part) and index connections & zones."""
    paths = resolve_capture_paths(spec)
    cap = CaptureData(paths=paths)

    conn_kinds: Dict[int, str] = {}
    conn_stats: Dict[int, List[int]] = {}  # conn -> [start_ms, end_ms, c2s, s2c, zones]
    login_s2c_ops: set[int] = set()
    login_c2s_ops: set[int] = set()

    for obj in _iter_json_lines(paths):
        # Header / metadata lines have no "hex"
        if "hex" not in obj:
            client_obj = obj.get("client") if isinstance(obj.get("client"), dict) else {}
            ver = (
                obj.get("client_version")
                or client_obj.get("game_version")
                or client_obj.get("version")
                or (obj.get("version") if isinstance(obj.get("version"), str) else None)
            )
            if ver:
                cap.client_version = str(ver)
            size_val = obj.get("exe_size") if isinstance(obj.get("exe_size"), int) else client_obj.get("size")
            if isinstance(size_val, int):
                cap.exe_size = size_val
            lt_val = obj.get("link_time", client_obj.get("link_time"))
            if isinstance(lt_val, int):
                cap.link_time = lt_val
            elif isinstance(lt_val, str) and lt_val.strip():
                try:
                    cap.link_time = int(lt_val, 0)
                except ValueError:
                    pass
            continue

        hex_str = obj.get("hex")
        if not isinstance(hex_str, str):
            raise ValueError(f"Malformed capture record at seq={obj.get('seq', '?')}: hex must be a string")
        try:
            payload = bytes.fromhex(hex_str)
            seq = int(obj.get("seq", len(cap.records)))
            t_ms = int(obj.get("t", 0))
            direction = str(obj.get("dir", "")).upper()
            conn = int(obj.get("conn", 0))
            orig_len = int(obj.get("len", len(payload)))
            framed = str(obj.get("framed", ""))
            kept_raw = obj.get("kept")
            kept = int(kept_raw) if kept_raw is not None else None
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Malformed capture record at seq={obj.get('seq', '?')}: {exc}") from exc
        is_truncated = kept is not None or len(payload) != orig_len
        is_scrubbed = is_truncated or bool(obj.get("scrubbed"))
        if is_scrubbed:
            cap.scrubbed_records += 1

        rec = RawRecord(
            seq=seq,
            t_ms=t_ms,
            direction=direction,
            conn=conn,
            payload=payload,
            orig_len=orig_len,
            framed=framed,
            kept=kept,
            scrubbed=is_scrubbed,
            truncated=is_truncated,
        )
        cap.records.append(rec)

        st = conn_stats.get(conn)
        if st is None:
            st = [t_ms, t_ms, 0, 0, 0]
            conn_stats[conn] = st
        else:
            st[0] = min(st[0], t_ms)
            st[1] = max(st[1], t_ms)
        if direction == "C2S":
            st[2] += 1
        elif direction == "S2C":
            st[3] += 1

        op = rec.opcode
        if conn not in conn_kinds:
            if (direction == "C2S" and op in (0x0002, 0x0003, 0x0005, 0x0006, 0x0007)) or (
                direction == "S2C" and op in (0x0002, 0x0004)
            ):
                conn_kinds[conn] = "login"
            elif direction == "S2C" and op in (0x001B, 0x001D) and _looks_like_league_list(payload):
                conn_kinds[conn] = "login"
            elif direction == "C2S" and op == 0x000F:
                conn_kinds[conn] = "instance"
            elif direction == "S2C" and op == INST_S2C_AREA_INSTANCE:
                conn_kinds[conn] = "instance"

        if conn_kinds.get(conn) == "login" and op is not None:
            if direction == "S2C":
                login_s2c_ops.add(op)
                if op in (0x0015, 0x0017) and cap.character.name == "ReplayHero":
                    hint = _try_parse_char_hint(payload)
                    if hint is not None:
                        cap.character = hint
            elif direction == "C2S":
                login_c2s_ops.add(op)

    # Also check sibling .summary.json for client metadata if header didn't carry it
    if cap.client_version == "unknown":
        summary_path = paths[0].with_suffix(".summary.json")
        for gz_ext in (".jsonl.gz", ".capq.gz"):
            if not summary_path.exists() and paths[0].name.endswith(gz_ext):
                summary_path = Path(str(paths[0])[: -len(gz_ext)] + ".summary.json")
        if summary_path.exists():
            try:
                sdata = json.loads(summary_path.read_text(encoding="utf-8"))
                client_info = sdata.get("client") if isinstance(sdata.get("client"), dict) else {}
                rec_info = sdata.get("recorder") if isinstance(sdata.get("recorder"), dict) else {}
                ver = (
                    sdata.get("client_version")
                    or client_info.get("game_version")
                    or client_info.get("version")
                    or sdata.get("version")
                )
                if ver:
                    cap.client_version = str(ver)
                if cap.exe_size is None and isinstance(client_info.get("size"), int):
                    cap.exe_size = client_info["size"]
                if cap.link_time is None:
                    lt_raw = client_info.get("link_time") or rec_info.get("build_link_time")
                    if isinstance(lt_raw, int):
                        cap.link_time = lt_raw
                    elif isinstance(lt_raw, str) and lt_raw.strip():
                        try:
                            cap.link_time = int(lt_raw, 0)
                        except ValueError:
                            pass
            except (OSError, json.JSONDecodeError):
                pass

    cap.protocol = _detect_protocol(cap.client_version, login_s2c_ops, login_c2s_ops)

    # Slice zones: each S2C 0x001D on an instance connection starts a zone, ending at
    # that connection's next S2C 0x001D or C2S 0x000F (or end of capture).
    # Any S2C 0x0020 (MonsterTypes) immediately preceding 0x001D on that connection
    # registers monster/spectre/minion object types needed during zone load and is
    # included at the head of the zone slice.
    open_zones: Dict[int, dict] = {}
    pending_monster_types: Dict[int, int] = {}
    finished_zones: List[dict] = []

    def _close_zone(conn_id: int, end_idx: int, end_ms: int) -> None:
        z = open_zones.pop(conn_id, None)
        if z is not None:
            z["end_rec_idx"] = end_idx
            z["end_ms"] = max(z["start_ms"], end_ms)
            finished_zones.append(z)

    for idx, rec in enumerate(cap.records):
        kind = conn_kinds.get(rec.conn, "unknown")
        if kind != "instance":
            continue
        op = rec.opcode
        if rec.direction == "C2S" and op == 0x000F:
            _close_zone(rec.conn, idx, rec.t_ms)
            pending_monster_types.pop(rec.conn, None)
            continue
        if rec.direction == "S2C" and op == INST_S2C_MONSTER_TYPES and rec.conn not in open_zones:
            pending_monster_types.setdefault(rec.conn, idx)
            continue
        if rec.direction == "S2C" and op == INST_S2C_AREA_INSTANCE:
            _close_zone(rec.conn, idx, rec.t_ms)
            inst_id, area_hash, seed, level = _parse_area_instance(rec.payload)
            pre_idx = pending_monster_types.pop(rec.conn, None)
            start_idx = pre_idx if pre_idx is not None else idx
            pre_s2c = [
                r
                for r in cap.records[start_idx:idx]
                if r.conn == rec.conn and r.direction == "S2C" and r.opcode == INST_S2C_MONSTER_TYPES
            ]
            conn_stats[rec.conn][4] += 1
            open_zones[rec.conn] = {
                "conn": rec.conn,
                "area_hash": area_hash,
                "instance_id": inst_id,
                "seed": seed,
                "level": level,
                "start_ms": rec.t_ms,
                "end_ms": rec.t_ms,
                "start_rec_idx": start_idx,
                "end_rec_idx": idx + 1,
                "s2c_count": 1 + len(pre_s2c),
                "c2s_count": 0,
                "scrubbed_s2c": (1 if rec.scrubbed else 0) + sum(1 for r in pre_s2c if r.scrubbed),
                "connect_offset_ms": None,
                "connect_transition_type": 0,
            }
            continue
        z = open_zones.get(rec.conn)
        if z is not None:
            z["end_ms"] = max(z["end_ms"], rec.t_ms)
            if rec.direction == "S2C":
                z["s2c_count"] += 1
                if rec.scrubbed:
                    z["scrubbed_s2c"] += 1
                if op == INST_S2C_CONNECT_INSTANCE and z["connect_offset_ms"] is None:
                    z["connect_offset_ms"] = max(0, rec.t_ms - z["start_ms"])
                    if not rec.truncated:
                        try:
                            proto = PROTOS.get(cap.protocol, PROTOS["3.30"])
                            info = decode_connect_instance(rec.payload, proto)
                            z["connect_transition_type"] = info.transition_type
                        except (ValueError, WireShortError):
                            pass
            elif rec.direction == "C2S":
                z["c2s_count"] += 1

    for conn_id in list(open_zones.keys()):
        z = open_zones[conn_id]
        _close_zone(conn_id, len(cap.records), z["end_ms"])

    finished_zones.sort(key=lambda z: z["start_rec_idx"])
    cap.zones = [
        ZoneSlice(
            index=i,
            conn=z["conn"],
            area_hash=z["area_hash"],
            instance_id=z["instance_id"],
            seed=z["seed"],
            level=z["level"],
            start_ms=z["start_ms"],
            end_ms=z["end_ms"],
            start_rec_idx=z["start_rec_idx"],
            end_rec_idx=z["end_rec_idx"],
            s2c_count=z["s2c_count"],
            c2s_count=z["c2s_count"],
            scrubbed_s2c=z["scrubbed_s2c"],
            connect_offset_ms=z["connect_offset_ms"],
            connect_transition_type=z["connect_transition_type"],
        )
        for i, z in enumerate(finished_zones)
    ]

    cap.connections = [
        ConnectionInfo(
            conn=c,
            kind=conn_kinds.get(c, "unknown"),
            start_ms=st[0],
            end_ms=st[1],
            c2s_count=st[2],
            s2c_count=st[3],
            zone_count=st[4],
        )
        for c, st in sorted(conn_stats.items())
    ]
    return cap


def parse_zone_spec(spec: str, total_zones: int) -> List[int]:
    """Parse zone selector ('0', '0..2', '0-2', '0,1,3', 'all') into ordered zone indices."""
    if total_zones <= 0:
        raise ValueError("Capture contains 0 zones")
    raw = spec.strip().lower()
    if not raw:
        raise ValueError("Empty zone spec")
    if raw == "all":
        return list(range(total_zones))
    indices: List[int] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        m = re.match(r"^(\d+)\s*(?:\.\.|-)\s*(\d+)$", token)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            step = 1 if hi >= lo else -1
            for idx in range(lo, hi + step, step):
                if idx < 0 or idx >= total_zones:
                    raise IndexError(f"Zone index {idx} out of range (0..{total_zones - 1})")
                indices.append(idx)
        elif token.isdigit():
            idx = int(token)
            if idx < 0 or idx >= total_zones:
                raise IndexError(f"Zone index {idx} out of range (0..{total_zones - 1})")
            indices.append(idx)
        else:
            raise ValueError(f"Invalid zone specifier: {token!r}")
    if not indices:
        raise ValueError(f"No zones selected by {spec!r}")
    return indices


def extract_zone_packets(
    cap: CaptureData,
    zone_index: int,
    *,
    start_s: Optional[float] = None,
    end_s: Optional[float] = None,
    drop_scrubbed: bool = True,
    drop_pongs: bool = True,
    drop_disconnect: bool = True,
    drop_connect_instance: bool = True,
) -> Tuple[ZoneSlice, List[ReplayPacket]]:
    """Extract ordered S2C ReplayPackets for a zone with relative offset_ms."""
    if zone_index < 0 or zone_index >= len(cap.zones):
        raise IndexError(f"Zone index {zone_index} out of range (0..{len(cap.zones) - 1})")
    z = cap.zones[zone_index]
    start_ms = int(start_s * 1000) if start_s is not None else None
    end_ms = int(end_s * 1000) if end_s is not None else None

    packets: List[ReplayPacket] = []
    for rec in cap.records[z.start_rec_idx : z.end_rec_idx]:
        if rec.conn != z.conn or rec.direction != "S2C":
            continue
        if drop_scrubbed and rec.truncated:
            continue
        if rec.opcode == INST_S2C_ACK:
            continue
        if drop_pongs and rec.opcode == INST_S2C_PONG:
            continue
        if drop_disconnect and rec.opcode == INST_S2C_DISCONNECT_ID:
            continue
        if drop_connect_instance and rec.opcode == INST_S2C_CONNECT_INSTANCE:
            continue
        rel = max(0, rec.t_ms - z.start_ms)
        if start_ms is not None and rel < start_ms:
            continue
        if end_ms is not None and rel > end_ms:
            continue
        adj_rel = rel - start_ms if start_ms is not None else rel
        packets.append(ReplayPacket(seq=rec.seq, offset_ms=adj_rel, payload=rec.payload))
    return z, packets
