"""Byte decoders for retail 3.30 instance messages, learned from captures (one place instead of per-analysis copies).

Each decoder takes the whole message (2-byte big-endian id first) and returns a dict, or raises ValueError/struct.error
on a message too short or not in the expected shape. DECODERS maps "DIR 0xNNNN" (as in messages-3.30.json) to one.
Byte order is big-endian unless a field says otherwise; the little-endian fields are as the client sends them.
"""
import struct


def cu(b, i):
    """Compact unsigned int at b[i] -> (value, next index). 1-5 bytes, the high bits of the first byte give the length."""
    x = b[i]
    if x < 0x80: return x, i + 1
    if x < 0xc0: return ((x & 0x3f) << 8) | b[i + 1], i + 2
    if x < 0xe0: return ((x & 0x1f) << 16) | (b[i + 1] << 8) | b[i + 2], i + 3
    if x < 0xf0: return ((x & 0x0f) << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3], i + 4
    return struct.unpack_from('>I', b, i + 1)[0], i + 5


def ci(b, i):
    """Compact signed int at b[i] -> (value, next index), same lengths as cu, sign bit right below the length bits."""
    x = b[i]
    if x < 0x80: v = x; return (v - 0x80 if v & 0x40 else v), i + 1
    if x < 0xc0: v = ((x & 0x3f) << 8) | b[i + 1]; return (v - 0x4000 if v & 0x2000 else v), i + 2
    if x < 0xe0: v = ((x & 0x1f) << 16) | (b[i + 1] << 8) | b[i + 2]; return (v - 0x200000 if v & 0x100000 else v), i + 3
    if x < 0xf0:
        v = ((x & 0x0f) << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]
        return (v - 0x10000000 if v & 0x8000000 else v), i + 4
    return struct.unpack_from('>i', b, i + 1)[0], i + 5


def wstr(b, i):
    """Compact wide string at b[i] -> (text, next index): u16 code-point count, then per code point one byte (< 0x80),
    0x80 + UTF-16LE unit or 0xC0 + u32 LE. The same layout as scrub_capture.wstr (capture_summary.area uses that one);
    a value past U+10FFFF is not a character and reads as U+FFFD (the string's length, so what follows, stays right)."""
    n = struct.unpack_from('>H', b, i)[0]; i += 2; s = []
    for _ in range(n):
        c = b[i]; w = 1 if c < 0x80 else 3 if c == 0x80 else 5 if c == 0xc0 else 0
        if not w or i + w > len(b): raise ValueError("wide string does not fit")
        v = c if w == 1 else int.from_bytes(b[i + 1:i + w], 'little')
        s.append(chr(v) if v <= 0x10ffff else '\ufffd'); i += w
    return ''.join(s), i


def oid(b):
    """The u32 object id right after the message id (0x01b5, 0x01b8, 0x01c6, 0x01c7, 0x02c2, 0x02cc, 0x02cd)."""
    return struct.unpack_from('>I', b, 2)[0]


def area_info(b):
    """S2C 0x001d: the zone's area. level 0 = the area's own level (towns, hideouts): use WorldAreas.AreaLevel."""
    i = 2
    inst, area = struct.unpack_from('>IH', b, i); i += 6
    league, i = wstr(b, i)
    if i + 12 > len(b): raise ValueError("0x001d too short")
    seed = b[i:i + 8].hex(); i += 8
    f0, f1, f2 = b[i:i + 3]; i += 3
    level = b[i]; i += 3
    out = {"instance": inst, "area_hash": area, "league": league, "seed": seed, "flags": (f0, f1, f2), "level": level}
    try:   # area stats (after variable sections; layout from one analysis, stop quietly if it does not fit)
        if f0 & 0x08: i += 2
        n = struct.unpack_from('>H', b, i)[0]; i += 2 + 4 * n
        n = struct.unpack_from('>H', b, i)[0]; i += 2 + n
        n = b[i]; i += 1 + n
        n = struct.unpack_from('>H', b, i)[0]; i += 2 + 2 * n
        if f1 & 1: n = b[i]; i += 1 + n
        stats = []
        if f0 & 0x40:
            n, i = cu(b, i)
            for _ in range(n):
                k, i = cu(b, i); v, i = ci(b, i); stats.append((k, v))
        if i > len(b): raise IndexError   # a skipped section ran past the end: no stats
        out["stats"] = stats
    except (IndexError, struct.error):
        pass
    return out


def create(b):
    """S2C 0x02cb object create: type = MurmurHash2 of the metadata path (monsters: "<MonsterVariety>@<level>")."""
    eid, order, chk, typ = struct.unpack_from('>IIHI', b, 2)
    out = {"id": eid, "order": order, "check": chk, "type": typ}
    if len(b) >= 28:
        out["x"], out["y"] = struct.unpack_from('<II', b, 20)
    return out


def remove(b):
    """S2C 0x02cd object remove."""
    return {"id": oid(b)}


def death_by(b):
    """S2C 0x01b5 death or removal by a source (source 0xfffffffe = the world)."""
    return {"id": oid(b), "source": struct.unpack_from('>I', b, 6)[0] if len(b) >= 10 else None}


def object_update(b):
    """S2C 0x02c2 object state change; kind 0x7000 (bytes 70 00) is a death."""
    if len(b) < 8: raise ValueError("0x02c2 too short")
    kind = b[6:8]
    return {"id": oid(b), "kind": kind.hex(), "death": kind == b'\x70\x00'}


def action(b):
    """S2C 0x01b8 object action; carries the object's grid position (x, y) as two u16 with bit 0x8000 set."""
    p = b[2:]
    if len(p) < 20: raise ValueError("0x01b8 too short")
    vals, i = [], 12 if len(p) == 26 else 16
    while i + 1 < len(p) and len(vals) < 2:
        v = struct.unpack_from('>H', p, i)[0]
        if not v & 0x8000: break
        vals.append(v & 0x7fff); i += 2
    out = {"id": oid(b)}
    if len(vals) == 2: out["x"], out["y"] = vals
    return out


def glide(b):
    """S2C 0x01c7 move: target grid x, y and seconds left."""
    x, y = struct.unpack_from('>II', b, 12)
    return {"id": oid(b), "x": x, "y": y, "seconds": struct.unpack_from('>f', b, 24)[0]}


def rotation(b):
    """S2C 0x01c6 facing (radians)."""
    return {"id": oid(b), "angle": struct.unpack_from('>f', b, 10)[0]}


def _item(b, o):
    ln = struct.unpack_from('>H', b, o)[0]
    if ln < 6 or o + 2 + ln > len(b): raise ValueError("item blob does not fit")   # < 6: no room for hash and flags
    return {"hash": struct.unpack_from('>I', b, o + 2)[0], "flags": struct.unpack_from('<H', b, o + 6)[0], "len": ln}, o + 2 + ln


def inventory_delta(b):
    """S2C 0x00c5: removed item ids ("all" = cleared) and added items with cell x, y."""
    man = b[2]; inv, rev, nr = struct.unpack_from('>III', b, 3); o = 15
    if nr == 0xffffffff: rem = "all"
    else:
        if o + 4 * nr > len(b): raise ValueError("0x00c5 removed list truncated")
        rem = list(struct.unpack_from(f'>{nr}I', b, o)); o += 4 * nr
    na = struct.unpack_from('>I', b, o)[0]; o += 4; add = []
    for _ in range(na):
        iid = struct.unpack_from('>I', b, o)[0]; x, y = b[o + 4], b[o + 5]
        it, o = _item(b, o + 6); add.append({"id": iid, "x": x, "y": y, **it})
    return {"manager": man, "inventory": inv, "revision": rev, "removed": rem, "added": add, "rest": len(b) - o}


def inventory_full(b):
    """S2C 0x00c6: one inventory's whole contents."""
    man = b[2]; inv = struct.unpack_from('>I', b, 3)[0]; kind, row, w, h, fl = b[7:12]; n, o = cu(b, 12); items = []
    for _ in range(n):
        iid = struct.unpack_from('>I', b, o)[0]; x, y = b[o + 4], b[o + 5]
        it, o = _item(b, o + 6); items.append({"id": iid, "x": x, "y": y, **it})
    return {"manager": man, "inventory": inv, "kind": kind, "row": row, "w": w, "h": h, "flags": fl, "items": items,
            "rest": len(b) - o}


def stash_tabs(b):
    """S2C 0x013e stash tab list. Tab names are the player's own text: print them only for your own analysis."""
    kind, u29, cnt = b[2], b[3], struct.unpack_from('>H', b, 4)[0]; p = 6; tabs = []
    for i in range(cnt):
        inv, col = struct.unpack_from('>II', b, p); p += 8
        name, p = wstr(b, p)
        ln = struct.unpack_from('>H', b, p)[0]
        if p + 2 + ln > len(b): raise ValueError("0x013e tab id truncated")
        sid = b[p + 2:p + 2 + ln].decode('utf-8', 'replace'); p += 2 + ln
        pos, fl, ld, par = struct.unpack_from('>HBBH', b, p); p += 6
        t = {"index": i, "inventory": inv, "colour_id": col, "name": name, "id": sid, "pos": pos, "flags": fl, "ld": ld,
             "parent": par, "rgb": b[p:p + 3].hex(), "type": b[p + 3]}; p += 4
        if fl & 0x20: t["hidden"] = b[p:p + 8].hex(); p += 8
        if fl & 0x10: t["byte"] = b[p]; p += 1
        if fl & 0x40: t["aff"] = b[p:p + 4].hex(); p += 4
        tabs.append(t)
    if p > len(b): raise ValueError("0x013e shorter than its tabs")
    return {"kind": kind, "u29": u29, "tabs": tabs, "rest": len(b) - p}


def effect(b):
    """S2C 0x02d9 ruleset / area-stat line: row b[2]; row 0xa4 = Breach ring (centre x, y, start/target radius, duration...)."""
    out = {"sub": b[2]}
    if b[2] != 0xa4: return out
    body = b[4:]
    if len(body) < 44: raise ValueError("0x02d9 a4 too short")
    x, y = struct.unpack_from('<ii', body, 2)
    s0, tg, d, el = struct.unpack_from('<ffff', body, 11)
    hold, p14 = struct.unpack_from('<ff', body, 31)
    out.update(index=body[1], x=x, y=y, state=body[10], start=s0, target=tg, duration=d, elapsed=el,
               speed=struct.unpack_from('<i', body, 27)[0], hold=hold, p14=p14, flags=body[39],
               max=struct.unpack_from('<f', body, 40)[0])
    return out


DECODERS = {
    "S2C 0x001d": area_info, "S2C 0x02cb": create, "S2C 0x02cd": remove, "S2C 0x01b5": death_by,
    "S2C 0x02c2": object_update, "S2C 0x01b8": action, "S2C 0x01c7": glide, "S2C 0x01c6": rotation,
    "S2C 0x00c5": inventory_delta, "S2C 0x00c6": inventory_full, "S2C 0x013e": stash_tabs, "S2C 0x02d9": effect,
}


def decode(s2c, b):
    """dict of fields, None if no decoder, {"error": ...} if the bytes do not fit."""
    if len(b) < 2: return None
    f = DECODERS.get(f"{'S2C' if s2c else 'C2S'} 0x{int.from_bytes(b[:2], 'big'):04x}")
    if f is None: return None
    try:
        return f(b)
    except (IndexError, ValueError, struct.error) as e:
        return {"error": str(e) or type(e).__name__}
