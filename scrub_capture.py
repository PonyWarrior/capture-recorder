"""Blank identifiable information in a record-all.js capture, in place and at the same length.

    python scrub_capture.py logs/capture-X.jsonl     # rewrites it, and names in its .log and other text siblings
    python scrub_capture.py logs/capture-X.jsonl logs/capture-X-part2.jsonl   # parts of one session, together
    python scrub_capture.py --no-text logs/capture-X.jsonl   # the records only, not the text files

The other parts of a file's session (run.py --rotate-file: <base>-part2.jsonl, ...) are always read as context: their
names and connection kinds count, so a part that starts mid-connection is scrubbed with the right rules.

run.py runs the same Scrubber on every record before writing it, and this whole-file pass when it stops (names learned
late then reach earlier records too); record.ps1 runs this script again before the final decode and check;
check_capture.py runs it as a dry run (LEAK when it would change anything).

What goes, each byte replaced in its own encoding ('X' per character, so every length prefix and count stays valid):
- by message (version-aware for 3.29 and 3.30+, see README.md, "Scrubbing"): login S>C 0x0015/0x0017 character names;
  instance C>S 0x0015 chat text; S>C 0x0017 chat sender, text, guild tag; S>C 0x00ac/0x00a6 hideout owner; S>C 0x00ad
  known players (account, status, character); S>C 0x00cf friends/ignored (account, note); S>C 0x0150 guild (name,
  member accounts); C>S 0x01ae/0x01af (3.29: 0x01a1/0x01a2) item/merchant notes; S>C 0x00c5/0x00c6 (3.29: 0x00bf/0x00c0)
  structural Base 0x10 WStr32 item notes (including nested skin-transfer items); Trade Market private search/fetch/
  whisper/visit messages (3.30: 0x01ed..0x01f8; 3.29: 0x01e0..0x01eb, keeping only the 7-byte request header);
  C>S 0x02dd client hardware report (zeroed whole); any other instance C>S message that starts with a text; player
  names in S>C 0x02cb entities.
- everywhere: every learned name (Unicode and ASCII) and long learned note in UTF-8, UTF-16LE, UTF-16BE and compact
  wide string; structurally valid 3-segment JWT / opaque base64url tokens; Unicode account discriminator tags
  (Name#dddd); fallback UTF-16LE WStr32 buyout/price notes; ASCII hex runs of 32+ characters (opaque ids).
A message whose layout doesn't parse is zeroed after its id (fail-closed). Scrubbed records get "scrubbed":
[[start, end], ...] (byte offsets in the message, id included).
"""
import base64
import collections
import glob
import json
import os
import re
import sys
from pathlib import Path

OPENERS = {0x0002: "login", 0x000F: "instance"}   # as capture_decode.py
NAME_CHARS = re.compile(r"[A-Za-z0-9_#]{3,48}")    # fast ASCII name path
NAME_RUN = re.compile(rb"[A-Za-z0-9_#]{3,}")        # where an ASCII learned name can be, in bytes
U16_NAME = re.compile(rb"(?:[A-Za-z0-9_]\x00){3,32}")
HEX_RUN = re.compile(rb"[0-9a-fA-F]{32,}")
# Candidate 3-segment JWS/JWT or long opaque base64url tokens; validated structurally in find_token_spans().
TOKEN_CANDIDATE = re.compile(rb"[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{8,}")
TOKEN_CANDIDATE_TEXT = re.compile(r"[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{8,}")
# Unicode-aware PoE account discriminator tags ("Name#1234", "Игрок#1234"), excluding already-blanked all-X tags.
ACCT_TAG_TEXT = re.compile(r"(?<!\w)(?<!\w#)[\w-]{2,32}#[0-9]{4}(?![0-9])", re.UNICODE)
# Fallback for UTF-16LE WStr32 buyout/price notes embedded outside standard inventory packets (e.g. chat-linked items).
W32_NOTE_HEAD = re.compile(
    rb"~\x00(?:[bB]\x00/\x00[oO]\x00 \x00|[pP]\x00[rR]\x00[iI]\x00[cC]\x00[eE]\x00 \x00"
    rb"|[eE]\x00[xX]\x00[aA]\x00[cC]\x00[tT]\x00 \x00|[gG]\x00[bB]\x00/\x00[oO]\x00 \x00"
    rb"|[sS]\x00[kK]\x00[iI]\x00[pP]\x00)"
)
SIBLINGS = (".log", ".out.txt", ".err.txt", ".timeline.txt", ".summary.txt", ".parts.txt",
            ".summary.json", ".session.txt", ".obs.txt", ".markers.txt")
LOCAL = (".summary.json", ".session.txt", ".obs.txt")   # written by our tools: no home folder or user name allowed
ISO_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z")
HEX_COLUMN = re.compile(r"\b[0-9a-fA-F]{8,}\b")
# Real capture_decode.py timeline line: "<t> #<conn><kind1> <S>C|C>S> 0x<mid> <len> <label>  <body_hex>[…]"
TIMELINE_LINE = re.compile(
    r"^(\s*[0-9.]+\s+#\d+([li?])\s+(S>C|C>S)\s+0x([0-9a-fA-F]{4})\s+(\d+)[^\n]*?  )([0-9a-fA-F]+)(…?)$"
)


def local_identity():
    """[(pattern, replacement)]: this PC's home folder (as written in a path or in JSON) and the user's name."""
    out = []
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    if home and home != "~":
        for h in {home, home.replace("\\", "/"), home.replace("\\", "\\\\")}:
            out.append((re.compile(re.escape(h), re.I), "%USERPROFILE%"))
    user = os.environ.get("USERNAME") or os.environ.get("USER")
    if user and len(user) >= 3:
        # in a path only (D:\Users\<name>, /home/<name>): a user name like "admin" or "game" is also an ordinary word
        out.append((re.compile(r"(?<=[\\/])" + re.escape(user) + r"(?![A-Za-z0-9])", re.I), "<user>"))
    return out


def local_hits(text):
    return sum(len(p.findall(text)) for p, _ in local_identity())


def scrub_local(text):
    for p, r in local_identity():
        text = p.sub(r, text)
    return text


def is_valid_scalar(code):
    return 0 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF)


def is_valid_redacted(rec, b):
    """True only when redaction metadata matches an exact opcode-only redacted record (len == kept, kept in 0..2)."""
    if "kept" not in rec:
        return False
    kept = rec["kept"]
    return type(kept) is int and 0 <= kept <= 2 and len(b) == kept


def protocol_for_header(head):
    """'3.29', '3.30', or None derived from a capture's {'client': ...} header."""
    if not isinstance(head, dict):
        return None
    gv = head.get("game_version")
    if isinstance(gv, str):
        m = re.match(r"^(\d+)\.(\d+)", gv.strip())
        if m:
            major, minor = int(m.group(1)), int(m.group(2))
            return "3.29" if (major, minor) <= (3, 29) else "3.30"
    return None


def wstr(b, o, strict=True):
    """(start, end, text) of the compact wide string at o (u16 BE code-point count, then per code point < 0x80 one
    byte, 0x80 + UTF-16LE scalar unit, 0xC0 + u32 LE Unicode scalar), or None if malformed/out of range.
    When strict=False, scalars > 0x10FFFF map to U+FFFD so non-privacy framing skips agree with analysis/decoders.py."""
    if o + 2 > len(b):
        return None
    n, p, s = int.from_bytes(b[o:o + 2], "big"), o + 2, []
    for _ in range(n):
        if p >= len(b):
            return None
        c = b[p]
        w = 1 if c < 0x80 else 3 if c == 0x80 else 5 if c == 0xC0 else 0
        if not w or p + w > len(b):
            return None
        if w == 1:
            code = c
        else:
            code = int.from_bytes(b[p + 1:p + w], "little")
            if strict and not is_valid_scalar(code):
                return None
        s.append(chr(code) if code <= 0x10FFFF else "\ufffd")
        p += w
    return o + 2, p, "".join(s)


def is_blanked_wstr_prefix(b, o, max_trailer=0):
    """True when b[o:] holds a validly blanked (or not-yet-started) compact WStr prefix from a truncated
    capture_decode.py timeline line ('…')."""
    if o + 2 > len(b):
        return True
    n = int.from_bytes(b[o:o + 2], "big")
    p, seen = o + 2, 0
    while seen < n and p < len(b):
        c = b[p]
        if c == ord("X"):
            p += 1
            seen += 1
        elif c == 0x80:
            want = b"\x80X\x00"
            rem = len(b) - p
            if rem < 3:
                return b[p:] == want[:rem]
            if b[p:p + 3] != want:
                return False
            p += 3
            seen += 1
        elif c == 0xC0:
            want = b"\xc0X\x00\x00\x00"
            rem = len(b) - p
            if rem < 5:
                return b[p:] == want[:rem]
            if b[p:p + 5] != want:
                return False
            p += 5
            seen += 1
        else:
            return False
    return seen < n or (len(b) - p <= max_trailer)


def _is_blanked_char_list_prefix(b):
    """True when a truncated ('…') login S>C character list line has every visible character name blanked."""
    if len(b) <= 3:
        return True
    o = 3
    for _ in range(b[2]):
        if o + 2 > len(b):
            return True
        if not is_blanked_wstr_prefix(b, o, max_trailer=len(b)):
            return False
        name = wstr(b, o)
        if name is None:   # truncated cleanly inside a blanked name
            return True
        if name[2].strip("X"):
            return False
        o = name[1]
        if o + 2 > len(b):
            return True
        n_lg, p = int.from_bytes(b[o:o + 2], "big"), o + 2
        for _ in range(n_lg):
            if p >= len(b):
                return True
            c = b[p]
            w = 1 if c < 0x80 else 3 if c == 0x80 else 5 if c == 0xC0 else 0
            if not w:
                return False
            if p + w > len(b):
                return True
            if w > 1 and not is_valid_scalar(int.from_bytes(b[p + 1:p + w], "little")):
                return False
            p += w
        o = p + 14
        if o >= len(b):
            return True
    return True


def encode_wstr_body(s):
    """(encoded_body, blank_replacement) for a valid Unicode string in compact wide-string wire format."""
    raw = bytearray()
    rep = bytearray()
    for ch in s:
        c = ord(ch)
        if not is_valid_scalar(c):
            return None
        if c < 0x80:
            raw.append(c)
            rep.append(ord("X"))
        elif c < 0x10000:
            raw += b"\x80" + c.to_bytes(2, "little")
            rep += b"\x80X\x00"
        else:
            raw += b"\xc0" + c.to_bytes(4, "little")
            rep += b"\xc0X\x00\x00\x00"
    return bytes(raw), bytes(rep)


def blank_wstr(b, start, end):
    p = start
    while p < end:
        c = b[p]
        w = 1 if c < 0x80 else 3 if c == 0x80 else 5
        b[p:p + w] = b"X" if w == 1 else bytes([c]) + b"X" + bytes(w - 2)
        p += w


def _token_trim_offset(token_bytes):
    """Return byte offset within token_bytes (0..2) where a structural 3-segment token starts, or None if not a token.
    Trimming 1-2 leading bytes handles compact WStr / u16 BE length prefixes whose low byte falls in [A-Za-z0-9_-]
    (e.g. length 68 = 0x44 = 'D' immediately preceding 'eyJ...')."""
    parts = token_bytes.split(b".")
    if len(parts) != 3:
        return None
    a, b, c = parts
    if not token_bytes.strip(b"X."):
        return None
    for trim in range(min(3, max(1, len(a) - 3))):
        sub_a = a[trim:]
        if len(sub_a) >= 4 and len(b) >= 2 and len(c) >= 8:
            try:
                padded = sub_a + b"=" * (-len(sub_a) % 4)
                decoded = base64.urlsafe_b64decode(padded)
                if decoded.startswith(b"{") and b'"' in decoded and decoded.rstrip().endswith(b"}"):
                    obj = json.loads(decoded.decode("utf-8"))
                    if isinstance(obj, dict) and obj:
                        return trim
            except Exception:
                pass
    if len(a) >= 12 and len(b) >= 12 and len(c) >= 12:
        return 0
    return None


def is_structural_token(token_bytes):
    """True if token_bytes contains a 3-segment JWS/JWT (header decodes to JSON object) or a 3x12+ base64url token."""
    return _token_trim_offset(token_bytes) is not None


def _utf16_ascii_view(b, off, le=True):
    """ASCII bytes at stride 2 starting at `off`, zeroing any unit whose companion UTF-16 high byte is non-zero."""
    n = max(0, (len(b) - off) // 2 if le else (len(b) - off + 1) // 2)
    out = bytearray(n)
    if le:
        for i in range(n):
            pos = off + 2 * i
            if b[pos + 1] == 0:
                out[i] = b[pos]
    else:
        for i in range(n):
            pos = off + 2 * i
            if pos >= 1 and b[pos - 1] == 0:
                out[i] = b[pos]
    return bytes(out)


def find_token_spans(b, min_offset=2):
    """[(start, end, replacement)] for structural 3-segment JWT/opaque tokens in ASCII/UTF-8, UTF-16LE and UTF-16BE.
    Never reads or modifies bytes before `min_offset` (protecting the 2-byte opcode header)."""
    if min_offset >= len(b) or b.count(b".", min_offset) < 2:
        return []
    sub = b[min_offset:]
    out = []
    for m in TOKEN_CANDIDATE.finditer(sub):
        trim = _token_trim_offset(m.group())
        if trim is not None:
            s = min_offset + m.start() + trim
            e = min_offset + m.end()
            if e > s:
                out.append((s, e, b"X" * (e - s)))
    if b"\x00" not in sub:
        return out
    for off in (0, 1):
        if sub[off::2].count(b".") < 2:
            continue
        for le in (True, False):
            v = _utf16_ascii_view(sub, off, le=le)
            for m in TOKEN_CANDIDATE.finditer(v):
                trim = _token_trim_offset(m.group())
                if trim is None:
                    continue
                ms = m.start() + trim
                n = m.end() - ms
                if le:
                    s = min_offset + off + 2 * ms
                    out.append((s, s + 2 * n, b"X\x00" * n))
                else:
                    s = min_offset + off + 2 * ms - 1
                    if s >= min_offset:
                        out.append((s, s + 2 * n, b"\x00X" * n))
    return out


def _is_printable_wstr(b, o, min_end):
    parsed = wstr(b, o)
    if parsed is None or parsed[1] < min_end or not parsed[2]:
        return False
    return all(ch.isprintable() or ch in "\t\r\n" for ch in parsed[2])


def _is_compact_wstr_len_prefix(b, s, e, min_offset, allow_tags=False):
    """True when b[s - 1:s + 1] is a compact WStr u16 BE length prefix (0x00 + ASCII byte in [\\w-], or 0x00 +
    0x80/0xC0 when allow_tags=True) right before an account tag (e.g. length 48 = 0x0030 = '0' or length 128 = 0x0080
    before 'Host#1234'), so we preserve framing instead of overwriting the length low byte."""
    if s <= min_offset or b[s - 1] != 0:
        return False
    if not (b[s] < 0x80 or (allow_tags and b[s] in (0x80, 0xC0))):
        return False
    if not _is_printable_wstr(b, s - 1, e):
        return False
    if s - 2 >= min_offset and _is_printable_wstr(b, s - 2, e):
        return False
    return True


def find_account_tag_spans(b, min_offset=2):
    """[(start, end, replacement, decoded_tag)] for Unicode and ASCII Name#dddd tags in UTF-8, UTF-16LE, UTF-16BE
    and compact WStr wire bytes. Never crosses below `min_offset` (protecting the 2-byte opcode header)."""
    if min_offset >= len(b) or b.find(b"#", min_offset) == -1:
        return []
    out = []
    # 1. UTF-8 / ASCII scan (also covers compact WStr ASCII tags)
    i, n = min_offset, len(b)
    while i < n:
        pos = b.find(b"#", i)
        if pos == -1:
            break
        i = pos + 1
        # Check 4 ASCII digits immediately after '#'
        if pos + 5 <= n and b[pos + 1:pos + 5].isdigit() and (pos + 5 == n or not (48 <= b[pos + 5] <= 57)):
            # Decode valid UTF-8 immediately preceding '#' (never crossing below min_offset).
            win_start = max(min_offset, pos - 128)
            prefix = b[win_start:pos].decode("utf-8", errors="replace")
            if prefix:
                m = re.search(r"(?<!\w)(?<!\w#)[\w-]{2,32}$", prefix, re.UNICODE)
                if m and m.group().strip("X"):
                    handle = m.group()
                    hbytes = handle.encode("utf-8")
                    if pos - len(hbytes) >= min_offset and b[pos - len(hbytes):pos] == hbytes:
                        s = pos - len(hbytes)
                        e = pos + 5
                        if _is_compact_wstr_len_prefix(b, s, e, min_offset):
                            s += 1
                            handle = handle[1:]
                        if len(handle) >= 2 and handle.strip("X"):
                            tag = handle + "#" + b[pos + 1:pos + 5].decode("ascii")
                            out.append((s, e, b"X" * (e - s), tag))
        # Check compact WStr non-ASCII prefix ending right before '#' + 4 ASCII digits
        if pos + 5 <= n and b[pos + 1:pos + 5].isdigit() and (pos + 5 == n or not (48 <= b[pos + 5] <= 57)):
            cur, e_tag = pos, pos + 5
            chars = []
            while cur > min_offset and len(chars) < 32:
                if (cur - 3 >= min_offset and b[cur - 3] == 0x80
                        and not _is_compact_wstr_len_prefix(b, cur - 3, e_tag, min_offset, allow_tags=True)):
                    code = int.from_bytes(b[cur - 2:cur], "little")
                    if is_valid_scalar(code) and code >= 0x80 and (chr(code).isalnum() or chr(code) in "_-"):
                        chars.append((cur - 3, cur, chr(code), b"\x80X\x00"))
                        cur -= 3
                        continue
                if (cur - 5 >= min_offset and b[cur - 5] == 0xC0
                        and not _is_compact_wstr_len_prefix(b, cur - 5, e_tag, min_offset, allow_tags=True)):
                    code = int.from_bytes(b[cur - 4:cur], "little")
                    if is_valid_scalar(code) and code >= 0x10000 and (chr(code).isalnum() or chr(code) in "_-"):
                        chars.append((cur - 5, cur, chr(code), b"\xc0X\x00\x00\x00"))
                        cur -= 5
                        continue
                c = b[cur - 1]
                if c < 0x80 and (chr(c).isalnum() or chr(c) in "_-"):
                    chars.append((cur - 1, cur, chr(c), b"X"))
                    cur -= 1
                    continue
                break
            if len(chars) >= 2 and any(e0 - s0 > 1 for s0, e0, _, _ in chars):
                chars.reverse()
                if chars[0][1] - chars[0][0] == 1 and _is_compact_wstr_len_prefix(b, chars[0][0], e_tag, min_offset):
                    chars = chars[1:]
                if len(chars) >= 2 and any(e0 - s0 > 1 for s0, e0, _, _ in chars):
                    handle = "".join(ch for _, _, ch, _ in chars)
                    if handle.strip("X"):
                        s = chars[0][0]
                        rep = b"".join(r0 for _, _, _, r0 in chars) + b"X" * 5
                        tag = handle + "#" + b[pos + 1:pos + 5].decode("ascii")
                        out.append((s, e_tag, rep, tag))
    # 2. UTF-16LE / UTF-16BE scan (both ASCII and Unicode handles including CJK U+4E00, never touching < min_offset)
    for enc, needle, opp_blank in (("utf-16-le", b"#\x00", b"\x00X"), ("utf-16-be", b"\x00#", b"X\x00")):
        pos = min_offset
        while True:
            pos = b.find(needle, pos)
            if pos == -1:
                break
            digit_start = pos + 2
            digit_end = digit_start + 8
            if digit_end <= len(b):
                try:
                    digits = b[digit_start:digit_end].decode(enc)
                except UnicodeDecodeError:
                    digits = ""
                if len(digits) == 4 and digits.isascii() and digits.isdigit():
                    next_is_digit = False
                    if digit_end + 2 <= len(b):
                        try:
                            nxt = b[digit_end:digit_end + 2].decode(enc)
                            next_is_digit = nxt.isascii() and nxt.isdigit()
                        except UnicodeDecodeError:
                            pass
                    if not next_is_digit:
                        cur, chars = pos, []
                        while cur - 2 >= min_offset and len(chars) < 32:
                            unit = b[cur - 2:cur]
                            if unit == opp_blank:
                                break
                            code = int.from_bytes(unit, "little" if enc == "utf-16-le" else "big")
                            if not is_valid_scalar(code):
                                break
                            ch = chr(code)
                            if not (ch.isalnum() or ch in "_-"):
                                break
                            chars.append(ch)
                            cur -= 2
                        if len(chars) >= 2:
                            chars.reverse()
                            handle = "".join(chars)
                            if handle.strip("X"):
                                s = cur
                                e = digit_end
                                units = (e - s) // 2
                                rep = (b"X\x00" if enc == "utf-16-le" else b"\x00X") * units
                                out.append((s, e, rep, handle + "#" + digits))
            pos += 2
    return out


# ---- message layouts: each returns [(start, end, text, learn)] of its compact wide strings, raises on a bad layout ----
class Bad(Exception):
    pass


def _w(b, o):
    f = wstr(b, o)
    if f is None:
        raise Bad
    return f


def _read_compact_uint(b, o):
    if o >= len(b):
        raise Bad
    x = b[o]
    if x < 0x80:
        return x, o + 1
    if x < 0xC0:
        if o + 2 > len(b):
            raise Bad
        return ((x & 0x3F) << 8) | b[o + 1], o + 2
    if x < 0xE0:
        if o + 3 > len(b):
            raise Bad
        return ((x & 0x1F) << 16) | (b[o + 1] << 8) | b[o + 2], o + 3
    if x < 0xF0:
        if o + 4 > len(b):
            raise Bad
        return ((x & 0x0F) << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3], o + 4
    if o + 5 > len(b):
        raise Bad
    return int.from_bytes(b[o + 1:o + 5], "big"), o + 5


def parse_base_notes(b, start, end, depth=0):
    """Structurally parse Item.Payload() Base component (0x1421ed330) for Base bit 0x10 WStr32 notes,
    including recursive nested skin-transfer items (Base bit 0x40). Raises Bad on truncated/malformed lengths."""
    if depth > 4 or start + 13 > end:
        raise Bad
    base_flags = int.from_bytes(b[start + 10:start + 12], "little")
    p = start + 13
    if base_flags & 0x0001:
        p += 1
    if base_flags & 0x0002:
        p += 2
    if base_flags & 0x0004:
        if p + 4 > end:
            raise Bad
        n = int.from_bytes(b[p:p + 4], "little")
        p += 4 + 2 * n
    if base_flags & 0x0008:
        p += 4
    spans = []
    if base_flags & 0x0010:
        if p + 4 > end:
            raise Bad
        n = int.from_bytes(b[p:p + 4], "little")
        s, e = p + 4, p + 4 + 2 * n
        if e > end:
            raise Bad
        if n > 0:
            try:
                note_text = bytes(b[s:e]).decode("utf-16-le")
            except UnicodeDecodeError:
                raise Bad
            spans.append((s, e, note_text))
        p = e
    if base_flags & 0x0020:
        if p >= end:
            raise Bad
        p += 1 + 8 * b[p]
    if p > end:
        raise Bad
    if base_flags & 0x0040:
        spans.extend(parse_base_notes(b, p, end, depth + 1))
    return spans


def parse_inventory_change_notes(b):
    """S>C 0x00c5 (3.30) / 0x00bf (3.29) InventoryChange: [(s, e, None, 'note_u16', text)] or raises Bad."""
    if len(b) < 19:
        raise Bad
    nrem = int.from_bytes(b[11:15], "big")
    o = 15 if nrem == 0xFFFFFFFF else 15 + 4 * nrem
    if o + 4 > len(b):
        raise Bad
    nadd = int.from_bytes(b[o:o + 4], "big")
    o += 4
    out = []
    for _ in range(nadd):
        if o + 8 > len(b):
            raise Bad
        wlen = int.from_bytes(b[o + 6:o + 8], "big")
        s, e = o + 8, o + 8 + wlen
        if e > len(b):
            raise Bad
        for ns, ne, text in parse_base_notes(b, s, e):
            out.append((ns, ne, text))
        o = e
    if o >= len(b):
        raise Bad
    o += 1 + (16 if b[o] else 0)
    if o != len(b):
        raise Bad
    return out


def parse_add_inventory_notes(b):
    """S>C 0x00c6 (3.30) / 0x00c0 (3.29) AddInventory: [(s, e, text)] or raises Bad."""
    if len(b) < 15:
        raise Bad
    flags = b[11]
    o = 12 + (8 if flags & 0x08 else 0) + (16 if flags & 0x10 else 0)
    cnt, o = _read_compact_uint(b, o)
    out = []
    for _ in range(cnt):
        if o + 8 > len(b):
            raise Bad
        wlen = int.from_bytes(b[o + 6:o + 8], "big")
        s, e = o + 8, o + 8 + wlen
        if e > len(b):
            raise Bad
        for ns, ne, text in parse_base_notes(b, s, e):
            out.append((ns, ne, text))
        o = e
    if o + 2 != len(b):
        raise Bad
    return out


# login S>C character list: 0x0015 on 3.29 / emulated servers, 0x0017 on 3.30+ (shifted +2 with 0x0014 -> 0x0016).
# Min 7 bytes (id, u8 n, u8 last, u8 slots, u16 blob length), excluding 3.29 0x0017 disconnect reason (4 bytes)
# and 3.30 0x0015 create-character result (5 bytes).
CHAR_LIST_IDS = (0x0015, 0x0017)


def is_char_list(mid, nbytes):
    return mid in CHAR_LIST_IDS and nbytes >= 7


def char_list(b):       # login S>C 0x0015/0x0017: u8 n, n x (wstr name, wstr league, 14 bytes), u8, u8, blob
    out, o = [], 3
    for _ in range(b[2] if len(b) > 2 else 0):
        name = _w(b, o)
        league = _w(b, name[1])
        out.append(name + (True,))
        o = league[1] + 14
    if o > len(b):
        raise Bad
    return out


def chat_in(b):         # instance C>S 0x0015: wstr text, u8 n, n x u32
    return [_w(b, 2) + (False,)]


def chat_line(b):       # instance S>C 0x0017: wstr sender (channel prefix first), wstr text, wstr guild tag, ...
    sender = _w(b, 2)
    text = _w(b, sender[1])
    tag = _w(b, text[1])
    return [sender + (True,), text + (False,), tag + (True,)]


def known_player(b):    # instance S>C 0x00ad: wstr account, wstr status, u8 flags, flags & 4: wstr character, ...
    account = _w(b, 2)
    status = _w(b, account[1])
    out = [account + (True,), status + (False,)]
    if status[1] >= len(b):
        raise Bad
    if b[status[1]] & 4:
        out.append(_w(b, status[1] + 1) + (True,))
    return out


def friend(b):          # instance S>C 0x00cf: u8 flags, wstr account, wstr note
    account = _w(b, 3)
    return [account + (True,), _w(b, account[1]) + (False,)]


def guild(b):           # instance S>C 0x0150: wstr name, 12 bytes, u16 n, n x (wstr account, raw64, u8)
    name = _w(b, 2)
    o = name[1] + 12
    if o + 2 > len(b):
        raise Bad
    out, n, o = [name + (True,)], int.from_bytes(b[o:o + 2], "big"), o + 2
    for _ in range(n):
        account = _w(b, o)
        out.append(account + (True,))
        o = account[1] + 9
    if o > len(b):
        raise Bad
    return out


def hideout_owner(b):   # instance S>C 0x00ac (3.30) / 0x00a6 (3.29): exact-end wstr owner account tag
    owner = _w(b, 2)
    if owner[1] != len(b):
        raise Bad
    return [owner + (True,)] if owner[2] else []


def set_item_note(b):   # instance C>S 0x01ae (3.30) / 0x01a1 (3.29): u32 inv, u32 item, exact-end wstr note
    if len(b) < 12:
        raise Bad
    note = _w(b, 10)
    if note[1] != len(b):
        raise Bad
    return [note + ("note",)] if note[2] else []


def list_with_price(b): # instance C>S 0x01af (3.30) / 0x01a2 (3.29): u8 expanded, u32 item, wstr note, u32 inv, u8, u8
    if len(b) < 15 or b[2] not in (0, 1):
        raise Bad
    note = _w(b, 7)
    if note[1] + 6 != len(b):
        raise Bad
    return [note + ("note",)] if note[2] else []


# Version-partitioned private opcode families so 3.29 MTX/hideout ids (S2C 0x01f4/0x01f6, C2S 0x01ef/0x01f7) never
# collide with 3.30 Trade Market ids (0x01ed..0x01f8), and 3.30 2B C2S 0x01a2 / 98KB S2C 0x01e8 never collide with 3.29.
TRADE_MARKET_330_C2S = frozenset({0x01ED, 0x01EF, 0x01F1, 0x01F3, 0x01F5, 0x01F7})
TRADE_MARKET_330_S2C = frozenset({0x01EE, 0x01F0, 0x01F2, 0x01F4, 0x01F6, 0x01F8})
TRADE_MARKET_329_C2S = frozenset({0x01E0, 0x01E2, 0x01E4, 0x01E6, 0x01E8, 0x01EA})
TRADE_MARKET_329_S2C = frozenset({0x01E1, 0x01E3, 0x01E5, 0x01E7, 0x01E9, 0x01EB})

VERSIONED_LAYOUTS = {
    "3.30": {
        ("instance", "S2C", 0x00AC): ("hideout owner", hideout_owner),
        ("instance", "C2S", 0x01AE): ("item note", set_item_note),
        ("instance", "C2S", 0x01AF): ("item note", list_with_price),
    },
    "3.29": {
        ("instance", "S2C", 0x00A6): ("hideout owner", hideout_owner),
        ("instance", "C2S", 0x01A1): ("item note", set_item_note),
        ("instance", "C2S", 0x01A2): ("item note", list_with_price),
    },
}
VERSIONED_INVENTORY = {
    "3.30": {0x00C5: parse_inventory_change_notes, 0x00C6: parse_add_inventory_notes},
    "3.29": {0x00BF: parse_inventory_change_notes, 0x00C0: parse_add_inventory_notes},
}

LAYOUTS = {("login", "S2C", 0x0015): ("character list", char_list),
           ("login", "S2C", 0x0017): ("character list", char_list),
           ("instance", "C2S", 0x0015): ("chat", chat_in),
           ("instance", "S2C", 0x0017): ("chat", chat_line),
           ("instance", "S2C", 0x00AD): ("known players", known_player),
           ("instance", "S2C", 0x00CF): ("friends", friend),
           ("instance", "S2C", 0x0150): ("guild", guild)}
ZEROED = {("instance", "C2S", 0x02DD): "hardware report"}
NO_TEXT = {0x001B, 0x01A2}


def is_trade_market(kind, direction, mid, protocol="3.30"):
    if kind != "instance":
        return False
    proto = "3.29" if protocol == "3.29" else "3.30"
    if proto == "3.29":
        return mid in (TRADE_MARKET_329_C2S if direction == "C2S" else TRADE_MARKET_329_S2C)
    return mid in (TRADE_MARKET_330_C2S if direction == "C2S" else TRADE_MARKET_330_S2C)


def _wstr32_price_note_spans(b):
    """Fallback: [(start, end)] of UTF-16LE WStr32 buyout/price notes outside standard inventory messages."""
    out = []
    for m in W32_NOTE_HEAD.finditer(b):
        s = m.start()
        if s < 4:
            continue
        n = int.from_bytes(b[s - 4:s], "little")
        e = s + 2 * n
        if 4 <= n <= 256 and e <= len(b):
            out.append((s, e))
    return out


def _encode_all_forms(text):
    """[(needle, exact_length_replacement)] for UTF-8, UTF-16LE, UTF-16BE and compact WStr body."""
    if not text or not all(is_valid_scalar(ord(ch)) for ch in text):
        return []
    out, seen = [], set()
    for enc in ("utf-8", "utf-16-le", "utf-16-be"):
        raw = text.encode(enc)
        if raw in seen:
            continue
        seen.add(raw)
        if enc == "utf-8":
            rep = b"X" * len(raw)
        elif enc == "utf-16-le":
            rep = b"X\x00" * (len(raw) // 2)
        else:
            rep = b"\x00X" * (len(raw) // 2)
        out.append((raw, rep))
    wb = encode_wstr_body(text)
    if wb is not None and wb[0] not in seen:
        out.append(wb)
    return out


class Scrubber:
    def __init__(self, protocol=None):
        self.protocol = protocol               # '3.29', '3.30', or None (auto-detect from stream, default '3.30')
        self.names = set()
        self.notes = set()
        self.kind = {}
        self._bnames, self._lens = set(), []   # ASCII names for fast set-lookup path
        self._unicode_name_encodings = []      # [(needle, rep)] for non-ASCII learned names
        self._note_encodings = []              # [(needle, rep)] for learned notes safe for raw binary scan

    def _effective_protocol(self):
        return self.protocol or "3.30"

    def _observe_protocol(self, kind, direction, b):
        if self.protocol is not None or kind != "login" or direction != "S2C" or len(b) < 2:
            return
        mid = int.from_bytes(b[:2], "big")
        if mid == 0x0016 or (mid == 0x0017 and len(b) >= 7):
            self.protocol = "3.30"
        elif mid == 0x0014 or (mid == 0x0015 and len(b) >= 7):
            self.protocol = "3.29"

    def _kind(self, rec, b):
        c = rec["conn"]
        if rec["dir"] == "C2S" and c not in self.kind:
            m = int.from_bytes(b[:2], "big") if len(b) >= 2 else None
            self.kind[c] = OPENERS.get(m, "?") if rec.get("framed") == ("send" if m == 0x000F else "flush") else "?"
        k = self.kind.get(c, "?")
        eff = "instance" if k == "?" else k
        self._observe_protocol(eff, rec["dir"], b)
        return eff   # unknown: the instance rules (most traffic), names still go everywhere

    def learn(self, name):
        if not name or not all(is_valid_scalar(ord(ch)) for ch in name):
            return
        base = name.lstrip("#$%&@").strip()
        for n in {base, base.split("#", 1)[0]}:
            if not n or not n.strip("X") or n in self.names:
                continue
            if NAME_CHARS.fullmatch(n):
                self.names.add(n)
                self._bnames.add(n.encode("ascii"))
                self._lens = sorted({len(x) for x in self._bnames})
            elif (2 <= len(n) <= 48 and len(n.encode("utf-8")) >= 3
                  and not all(ord(ch) < 0x80 and not ch.isalnum() for ch in n)
                  and not any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in n)):
                self.names.add(n)
                self._unicode_name_encodings.extend(_encode_all_forms(n))

    def learn_note(self, note):
        if not note or not note.strip("X") or note in self.notes:
            return
        if not all(is_valid_scalar(ord(ch)) for ch in note):
            return
        self.notes.add(note)
        # Only scan arbitrary binary packets when the note's UTF-8 representation is >= 4 bytes (covers 4+ ASCII chars
        # AND 1-char multi-byte emojis like U+1F525, while never matching 1-2 byte ASCII like '~', '#', '1c' on ticks).
        if len(note.encode("utf-8")) >= 4:
            self._note_encodings.extend(_encode_all_forms(note))

    def _learn_tags_in(self, b):
        for _, _, _, tag in find_account_tag_spans(b, min_offset=2):
            self.learn(tag)

    def _encoded_spans(self, b, table, min_offset=2):
        out = []
        if not table:
            return out
        raw = bytes(b)
        for needle, rep in table:
            at = raw.find(needle, min_offset)
            while at != -1:
                out.append((at, at + len(needle), rep))
                at = raw.find(needle, at + len(needle))
        return out

    def _name_spans(self, b, min_offset=2):
        """(start, end, replacement) of every learned name in b as UTF-8, compact wide string, UTF-16LE and UTF-16BE."""
        out = []
        if self._bnames:
            for off, step in ((0, 1), (0, 2), (1, 2)):
                v = bytes(b[off::step])
                for m in NAME_RUN.finditer(v):
                    run, s0 = m.group(), m.start()
                    for i in range(len(run)):
                        for n in self._lens:
                            if i + n > len(run):
                                break
                            if run[i:i + n] not in self._bnames:
                                continue
                            if step == 1:
                                if s0 + i >= min_offset:
                                    out.append((s0 + i, s0 + i + n, b"X" * n))
                                continue
                            s = off + 2 * (s0 + i)   # the first character's byte
                            e = min(s + 2 * n, len(b))
                            if s >= min_offset and not any(b[s + 1:e:2]):   # UTF-16LE
                                out.append((s, e, (b"X\x00" * n)[:e - s]))
                            elif s - 1 >= min_offset and not any(b[s - 1:s + 2 * n - 1:2]):   # UTF-16BE
                                out.append((s - 1, s + 2 * n - 1, b"\x00X" * n))
        if self._unicode_name_encodings:
            out.extend(self._encoded_spans(b, self._unicode_name_encodings, min_offset=min_offset))
        return out

    def _fields(self, rec, b):
        """(rule, fields, zero_from) for one record; learns its names and notes."""
        kind = self._kind(rec, b)
        direction = rec["dir"]
        mid = int.from_bytes(b[:2], "big")
        key = (kind, direction, mid)
        proto = self._effective_protocol()
        if key in ZEROED:
            return ZEROED[key], [], 2
        if is_trade_market(kind, direction, mid, proto):
            self._learn_tags_in(b)
            # Preserve only safe 7-byte numeric framing (opcode + 5B request id) when valid, else fail-closed from byte 2.
            return "trade market", [], 7 if len(b) >= 7 else 2
        inv_map = VERSIONED_INVENTORY[proto]
        if kind == "instance" and direction == "S2C" and mid in inv_map:
            try:
                note_spans = inv_map[mid](b)
            except Bad:
                return "item note", [], 2
            fields = []
            for s, e, text in note_spans:
                self.learn_note(text)
                fields.append((s, e, None, False))
            self._learn_tags_in(b)
            return ("item note", fields, None) if fields else (None, [], None)
        vlayouts = VERSIONED_LAYOUTS[proto]
        if key in vlayouts:
            rule, fn = vlayouts[key]
            try:
                fields = fn(b)
            except Bad:
                return rule, [], 2
        elif key in LAYOUTS and (LAYOUTS[key][1] is not char_list or is_char_list(mid, len(b))):
            rule, fn = LAYOUTS[key]
            try:
                fields = fn(b)
            except Bad:
                return rule, [], 2
        elif kind == "instance" and direction == "C2S" and mid not in NO_TEXT:
            f = wstr(b, 2)   # a message that starts with a text: a name or a message typed by the player
            if not f or f[1] - f[0] < 2 or not f[2].isprintable():
                self._learn_tags_in(b)
                return None, [], None
            rule, fields = "typed text", [f + (False,)]
        elif kind == "instance" and direction == "S2C" and mid == 0x02CB:
            rule, fields = "entity names", []
            for m in U16_NAME.finditer(b):
                n = (m.end() - m.start()) // 2
                if m.start() >= 4 and int.from_bytes(b[m.start() - 4:m.start()], "little") == n:
                    self.learn(m.group().decode("utf-16-le"))
                    fields.append((m.start(), m.end(), None, False))
        else:
            self._learn_tags_in(b)
            return None, [], None
        for s, e, text, learn in fields:
            if learn is True and text:
                self.learn(text)
            elif learn == "note" and text:
                self.learn_note(text)
        self._learn_tags_in(b)
        return rule, fields, None

    def scrub(self, rec):
        """Blank one record in place (learning its names first); {rule: changed?} of the rules that applied."""
        b = bytearray.fromhex(rec["hex"])
        self._kind(rec, b)   # redacted openers too: they decide the connection's kind and protocol generation
        if is_valid_redacted(rec, b) or len(b) < 2:
            return {}
        orig, ranges, hits = bytes(b), [], {}
        rule, fields, zero_from = self._fields(rec, b)
        if zero_from is not None:
            b[zero_from:] = bytes(len(b) - zero_from)
            ranges.append((zero_from, len(b)))
        for s, e, text, _ in fields:
            if text is None:   # UTF-16LE
                b[s:e] = b"X\x00" * ((e - s) // 2)
            else:
                blank_wstr(b, s, e)
            ranges.append((s, e))
        if rule:
            hits[rule] = bytes(b) != orig
        before_notes = bytes(b)
        for s, e in _wstr32_price_note_spans(bytes(b)):
            b[s:e] = b"X\x00" * ((e - s) // 2)
            ranges.append((s, e))
        for s, e, r in self._encoded_spans(b, self._note_encodings):
            b[s:e] = r
            ranges.append((s, e))
        if bytes(b) != before_notes:
            hits["item note"] = True
        before_tokens = bytes(b)
        for s, e, r in find_token_spans(bytes(b)):
            b[s:e] = r
            ranges.append((s, e))
        if bytes(b) != before_tokens:
            hits["tokens"] = True
        before = bytes(b)
        for s, e, r, _ in find_account_tag_spans(bytes(b)):
            b[s:e] = r
            ranges.append((s, e))
        for s, e, r in self._name_spans(b):
            b[s:e] = r
            ranges.append((s, e))
        for m in HEX_RUN.finditer(bytes(b)):
            if m.start() >= 2:
                b[m.start():m.end()] = b"X" * (m.end() - m.start())
                ranges.append(m.span())
        if bytes(b) != before:
            hits["names"] = True
        ranges = [list(r) for r in ranges
                  if r[1] > r[0] and (orig[r[0]:r[1]] != bytes(b[r[0]:r[1]])
                                      or (rule and zero_from is None and fields)
                                      or (rule and zero_from is not None and len(b) > zero_from))]
        if ranges:
            rec["hex"] = b.hex()
            merged = []
            for s, e in sorted([tuple(x) for x in rec.get("scrubbed", [])] + [tuple(r) for r in ranges]):
                if merged and s <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], e)
                else:
                    merged.append([s, e])
            rec["scrubbed"] = merged
        return hits

    def scrub_all(self, recs, context=()):
        """Learn from every record first (a name seen late reaches earlier records), then blank them all.
        context: records of the session's other parts (seq and conn run on across parts): their names and connection
        kinds count, they are not changed. Counter of the rules that changed something."""
        mine = {id(r) for r in recs}
        recs = sorted(list(recs) + list(context), key=lambda r: r["seq"])
        saved = dict(self.kind)
        for r in recs:   # pass 0: detect protocol generation & connection kinds before versioned field parsing
            b = bytearray.fromhex(r["hex"])
            self._kind(r, b)
        self.kind = dict(saved)
        for r in recs:   # pass 1: learning pass (fields are only read)
            b = bytearray.fromhex(r["hex"])
            self._kind(r, b)
            if not is_valid_redacted(r, b) and len(b) >= 2:
                self._fields(r, b)
        self.kind = saved
        changed = collections.Counter()
        for r in recs:
            if id(r) not in mine:   # an opener in an earlier part still sets its connection's kind
                self._kind(r, bytearray.fromhex(r["hex"]))
                continue
            for rule, did in self.scrub(r).items():
                changed[rule] += did
        return changed


def is_header(r):
    return isinstance(r, dict) and "client" in r and "seq" not in r


def header(path):
    """The client build in a capture file's header (run.py writes {"client": ...} as each part's first line;
    client_version.py), or None: no header (recorded before the version check). A header line whose "client" value
    is not a dict returns {} so check_capture flags it UNVERIFIED instead of treating it as headerless."""
    line = ""
    with open(path, encoding="utf-8") as f:
        for raw in f:
            if raw.strip():
                line = raw
                break
    try:
        first = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not is_header(first):
        return None
    return first["client"] if isinstance(first["client"], dict) else {}


def read(path):
    """The records of one capture file (not its header)."""
    lines = [line for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    recs = []
    for i, line in enumerate(lines):
        try:
            recs.append(json.loads(line))
        except json.JSONDecodeError:
            if i != len(lines) - 1:   # only the last line may be half written (still recording)
                raise
    return [r for r in recs if not is_header(r)]


def text_hits(text, names, notes=()):
    """[(start, end, match)] of every learned name (ASCII + Unicode, case-insensitive) and learned note in text."""
    out = []
    ascii_low = {}
    uni_names = []
    for n in names:
        if not n or not n.strip("X"):
            continue
        if NAME_CHARS.fullmatch(n):
            ascii_low[n.lower()] = n
        elif len(n.encode("utf-8", errors="replace")) >= 3:
            uni_names.append(n)
    if ascii_low:
        lens = sorted({len(n) for n in ascii_low})
        for m in re.finditer(r"[A-Za-z0-9_#]{3,}", text):
            run, s0 = m.group().lower(), m.start()
            for i in range(len(run)):
                for n in lens:
                    if i + n > len(run):
                        break
                    if run[i:i + n] in ascii_low:
                        out.append((s0 + i, s0 + i + n, ascii_low[run[i:i + n]]))
    extra = uni_names + [nt for nt in notes if nt and len(nt.encode("utf-8", errors="replace")) >= 3 and nt.strip("X")]
    for term in extra:
        for m in re.finditer(re.escape(term), text, re.IGNORECASE):
            out.append((m.start(), m.end(), term))
    return out


def scrub_text(text, names, notes=()):
    pieces, at = [], 0
    spans = [(s, e) for s, e, _ in text_hits(text, names, notes)]
    for m in TOKEN_CANDIDATE_TEXT.finditer(text):
        trim = _token_trim_offset(m.group().encode("ascii", errors="ignore"))
        if trim is not None:
            spans.append((m.start() + trim, m.end()))
    for m in ACCT_TAG_TEXT.finditer(text):
        if m.group().split("#", 1)[0].strip("X"):
            spans.append((m.start(), m.end()))
    for s, e in sorted(spans):
        s = max(s, at)
        if e > s:
            pieces += [text[at:s], "X" * (e - s)]
            at = e
    return "".join(pieces) + text[at:]


def _scrub_hex_bytes(b, scrubber, min_offset=0):
    for s, e in _wstr32_price_note_spans(bytes(b)):
        if s >= min_offset:
            b[s:e] = b"X\x00" * ((e - s) // 2)
    for s, e, r in scrubber._encoded_spans(b, scrubber._note_encodings, min_offset=min_offset):
        b[s:e] = r
    for s, e, r in find_token_spans(bytes(b), min_offset=min_offset):
        b[s:e] = r
    for s, e, r, _ in find_account_tag_spans(bytes(b), min_offset=min_offset):
        b[s:e] = r
    for s, e, r in scrubber._name_spans(b, min_offset=min_offset):
        b[s:e] = r


def _parse_base_prefix_notes(b, s, e, depth=0):
    """Best-effort recursive Base 0x10 / 0x40 prefix scanner for truncated .timeline.txt item blobs (handles odd-byte
    truncation inside UTF-16LE notes and nested skin-transfer items)."""
    out = []
    if depth > 4 or s + 13 > e:
        return out
    bf = int.from_bytes(b[s + 10:s + 12], "little")
    p = s + 13
    if bf & 0x0001:
        p += 1
    if bf & 0x0002:
        p += 2
    if bf & 0x0004:
        if p + 4 > e:
            return out
        p += 4 + 2 * int.from_bytes(b[p:p + 4], "little")
    if bf & 0x0008:
        p += 4
    if bf & 0x0010:
        if p + 4 > e:
            return out
        n = int.from_bytes(b[p:p + 4], "little")
        ns = p + 4
        ne = min(ns + 2 * n, e)
        if ne > ns:
            out.append((ns, ne))
        p = ns + 2 * n
    if p >= e:
        return out
    if bf & 0x0020:
        p += 1 + 8 * b[p]
    if p >= e:
        return out
    if bf & 0x0040:
        out.extend(_parse_base_prefix_notes(b, p, e, depth + 1))
    return out


def parse_inventory_prefix_notes(b, is_add):
    """Best-effort prefix scanner for truncated .timeline.txt inventory hex lines: returns [(ns, ne)] byte spans for
    any Base 0x10 WStr32 note (including odd-byte visible prefixes and recursive Base 0x40 nested skin items)."""
    out = []
    if is_add:
        if len(b) < 12:
            return out
        flags = b[11]
        o = 12 + (8 if flags & 0x08 else 0) + (16 if flags & 0x10 else 0)
        try:
            cnt, o = _read_compact_uint(b, o)
        except Bad:
            return out
    else:
        if len(b) < 19:
            return out
        nrem = int.from_bytes(b[11:15], "big")
        o = 15 if nrem == 0xFFFFFFFF else 15 + 4 * nrem
        if o + 4 > len(b):
            return out
        cnt = int.from_bytes(b[o:o + 4], "big")
        o += 4
    for _ in range(cnt):
        if o + 8 > len(b):
            break
        wlen = int.from_bytes(b[o + 6:o + 8], "big")
        s = o + 8
        e = min(s + wlen, len(b))
        out.extend(_parse_base_prefix_notes(b, s, e))
        if s + wlen > len(b):
            break
        o = s + wlen
    return out


def scrub_timeline_hex(text, scrubber):
    """Scrub hex-encoded payloads inside .timeline.txt lines (capture_decode.py format and raw hex columns) so stale
    timelines cannot retain Trade Market payloads, item notes, hideout owners, names, tokens or account tags."""
    proto = scrubber._effective_protocol()
    owner_id = 0x00A6 if proto == "3.29" else 0x00AC
    set_note_id = 0x01A1 if proto == "3.29" else 0x01AE
    list_note_id = 0x01A2 if proto == "3.29" else 0x01AF
    inv_ids = set(VERSIONED_INVENTORY[proto])
    add_inv_id = 0x00C0 if proto == "3.29" else 0x00C6

    def _scrub_line(line):
        eol = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
        body_line = line[:-len(eol)] if eol else line
        m = TIMELINE_LINE.match(body_line)
        if m:
            prefix, kind1, arrow, mid_hex, rec_len_s, body_hex, ellipsis = m.groups()
            if len(body_hex) % 2 == 0:
                kind = "login" if kind1 == "l" else "instance"
                direction = "S2C" if arrow == "S>C" else "C2S"
                mid = int(mid_hex, 16)
                rec_len = int(rec_len_s)
                full = bytearray.fromhex(mid_hex + body_hex)
                if not ellipsis:
                    tmp_rec = {"conn": -1, "dir": direction, "hex": full.hex(), "framed": "send"}
                    scrubber.kind[-1] = kind
                    scrubber.scrub(tmp_rec)
                    scrubber.kind.pop(-1, None)
                    return prefix + tmp_rec["hex"][4:] + eol
                # Truncated timeline line ('…'): preserve safe framing on private opcodes, keep already-blanked
                # WStr prefixes intact, and blank visible Base 0x10 notes.
                if is_trade_market(kind, direction, mid, proto):
                    safe = 7 if len(full) >= 7 else 2
                    full[safe:] = bytes(len(full) - safe)
                elif kind == "instance" and direction == "S2C" and mid == owner_id:
                    if any(full[2:]) and not is_blanked_wstr_prefix(full, 2):
                        full[2:] = bytes(len(full) - 2)
                elif kind == "instance" and direction == "C2S" and mid in (set_note_id, list_note_id):
                    is_list = mid == list_note_id
                    ok_prefix = (is_blanked_wstr_prefix(full, 7, max_trailer=6)
                                 and (len(full) <= 2 or full[2] in (0, 1))) if is_list else is_blanked_wstr_prefix(full, 10)
                    if any(full[2:]) and not ok_prefix:
                        full[2:] = bytes(len(full) - 2)
                elif kind == "instance" and direction == "S2C" and mid in (0x0017, 0x00AD, 0x00CF, 0x0150):
                    full[2:] = bytes(len(full) - 2)
                elif kind == "instance" and direction == "C2S" and mid in (0x0015, 0x02DD):
                    full[2:] = bytes(len(full) - 2)
                elif kind == "instance" and direction == "S2C" and mid in inv_ids:
                    for ns, ne in parse_inventory_prefix_notes(full, is_add=(mid == add_inv_id)):
                        full[ns:ne] = (b"X\x00" * ((ne - ns + 1) // 2))[:ne - ns]
                    _scrub_hex_bytes(full, scrubber, min_offset=2)
                elif kind == "login" and direction == "S2C" and is_char_list(mid, rec_len):
                    if any(full[2:]) and not _is_blanked_char_list_prefix(full):
                        full[2:] = bytes(len(full) - 2)
                else:
                    _scrub_hex_bytes(full, scrubber, min_offset=2)
                return prefix + full.hex()[4:] + ellipsis + eol
        def _clean_hex(hm):
            raw_hex = hm.group(0)
            if len(raw_hex) % 2:
                return raw_hex
            try:
                hb = bytearray.fromhex(raw_hex)
            except ValueError:
                return raw_hex
            orig = bytes(hb)
            _scrub_hex_bytes(hb, scrubber, min_offset=0)
            return hb.hex() if bytes(hb) != orig else raw_hex
        return HEX_COLUMN.sub(_clean_hex, body_line) + eol

    return "".join(_scrub_line(ln) for ln in re.findall(r"[^\n]*\n|[^\n]+$", text))


def marker_obj(line):
    """The line as a dict if it has record.ps1's shape (keys marker/time/label once each, int or str values), else
    None: any other line (duplicate keys, nested values, other keys) is scrubbed and checked as raw text."""
    raw = line.lstrip("\ufeff")   # a BOM on any line (two writers, files joined), as json_value
    try:
        pairs = json.loads(raw, object_pairs_hook=Pairs)
    except (ValueError, RecursionError):   # not JSON, a number too long for int(), nesting too deep
        return None
    if not isinstance(pairs, Pairs) or len({k for k, _ in pairs}) != len(pairs):   # an object, each key once
        return None
    m = dict(pairs)
    if "marker" not in m or not set(m) <= {"marker", "time", "label"} or not all(type(v) in (int, str) for v in m.values()):
        return None
    return m


class Pairs(list):
    """A JSON object as its (key, value) pairs: a duplicate key keeps every value."""


class Num(str):
    """A JSON number (or NaN/Infinity) as its own text: kept exactly, any length."""


UNESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def json_value(line):
    """The line parsed with objects as Pairs and numbers as Num, or None if it is not JSON (or too deep to parse)."""
    try:
        return json.loads(line.lstrip("\ufeff"), object_pairs_hook=Pairs, parse_int=Num, parse_float=Num,
                          parse_constant=Num)
    except (ValueError, RecursionError):
        return None


def json_strings(line):
    """Every string (keys too, every value of a duplicate key) of a line that is JSON but not record.ps1's shape,
    decoded: a name written as \\u escapes is only seen this way. A line that does not parse gives its \\u escapes
    decoded as text (if it has any)."""
    v = json_value(line)
    if v is None:   # not JSON, or nested past the parser's limit
        return [UNESCAPE.sub(lambda m: chr(int(m[1], 16)), line)] if "\\u" in line else []
    out, todo = [], [v]
    while todo:   # a stack, not recursion: any depth the parser took
        v = todo.pop()
        if isinstance(v, Num):
            continue
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, Pairs):
            for k, x in v:
                out.append(k)
                todo.append(x)
        elif isinstance(v, list):
            todo.extend(v)
    return out


def scrub_json(v, names, notes=()):
    """v (from json_value) as JSON text, learned names, notes and local paths scrubbed in every string (keys too)."""
    if isinstance(v, Num):
        return str.__str__(v)   # the number as written (1e400 stays 1e400)
    if isinstance(v, str):
        return json.dumps(scrub_local(scrub_text(v, names, notes)))
    if isinstance(v, Pairs):
        return "{" + ", ".join(f"{scrub_json(k, names, notes)}: {scrub_json(x, names, notes)}" for k, x in v) + "}"
    if isinstance(v, list):
        return "[" + ", ".join(scrub_json(x, names, notes) for x in v) + "]"
    return json.dumps(v)


def marker_text(text):
    """The user-supplied text of a .markers.txt file (labels, and any non-JSON lines), without the JSON keys or
    UTC timestamps so learned names like 'Mark' or 'Tim' don't match the structure itself."""
    out = []
    for i, line in enumerate(text.split("\n")):   # not splitlines(): U+2028 in a label is no line end
        m = marker_obj(line)
        if m is None:
            if line.strip():
                out.append(line)
                out += json_strings(line)   # the decoded text of an out-of-shape JSON line
            continue
        for k, v in m.items():
            if isinstance(v, str) and not (k == "time" and ISO_TIME.fullmatch(v)):
                out.append(v)
    return "\n".join(out)


def scrub_markers(text, names, notes=()):
    """Scrub learned names, notes, tokens, account tags and local paths in .markers.txt values without corrupting
    JSON keys or timestamps."""
    out = []
    for i, line in enumerate(re.findall(r"[^\n]*\n|[^\n]+$", text)):   # \n only, as marker_text
        m = marker_obj(line)
        if m is None:
            text_line = scrub_local(scrub_text(line, names, notes))
            if any(scrub_local(scrub_text(s, names, notes)) != s for s in json_strings(line)):   # a name in \u escapes
                eol = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
                v = json_value(line)
                if v is None:   # not JSON (or nested past the parser's limit): blanked only if the scrubbed line,
                    d = UNESCAPE.sub(lambda m: chr(int(m[1], 16)), text_line)   # its \u escapes decoded, still has a hit
                    if scrub_local(scrub_text(d, names, notes)) != d:
                        text_line = eol
                else:
                    try:
                        text_line = scrub_json(v, names, notes) + eol
                    except RecursionError:   # too deep to rebuild: blanked
                        text_line = eol
            out.append(text_line)
            continue
        changed = False
        for k, v in list(m.items()):
            if isinstance(v, str) and not (k == "time" and ISO_TIME.fullmatch(v)):
                cleaned = scrub_local(scrub_text(v, names, notes))
                if cleaned != v:
                    m[k] = cleaned
                    changed = True
        if changed:
            bom = "\ufeff" if i == 0 and line.startswith("\ufeff") else ""
            eol = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
            out.append(bom + json.dumps(m) + eol)   # ASCII: a lone surrogate in a label stays an escape (UTF-8 can't write it)
        else:
            out.append(line)
    return "".join(out)


def session_parts(path):
    """Every part of the recording session `path` belongs to, in order: <base>.jsonl (part 1), <base>-part2.jsonl, ...
    (run.py --rotate-file). Only parts that exist."""
    path = Path(path)
    base = re.sub(r"-part\d+$", "", path.stem)
    parts = {1: path.with_name(base + path.suffix)}
    for p in path.parent.glob(glob.escape(base) + "-part*" + path.suffix):
        m = re.fullmatch(re.escape(base) + r"-part(\d+)", p.stem)
        if m:
            parts[int(m.group(1))] = p
    return [parts[k] for k in sorted(parts) if parts[k].exists()]


def records(path):
    """The records of one capture file, one at a time (read() without holding them all: a session can be GBs), not
    its header."""
    with open(path, encoding="utf-8") as f:
        prev = None
        for line in f:
            if not line.strip():
                continue
            if prev is not None:
                r = json.loads(prev)   # not the last line: must parse
                if not is_header(r):
                    yield r
            prev = line
        if prev is not None:
            try:
                r = json.loads(prev)
            except json.JSONDecodeError:   # only the last line may be half written (still recording)
                return
            if not is_header(r):
                yield r


def part_number(path):
    m = re.search(r"-part(\d+)$", Path(path).stem)
    return int(m.group(1)) if m else 1


def _invalidate_capq_cache(paths):
    """Remove any stale analysis/cache/session-<base>.bin file for the scrubbed session(s)."""
    cache_dir = Path(__file__).resolve().parent / "analysis" / "cache"
    if not cache_dir.is_dir():
        return
    bases = {re.sub(r"-part\d+$", "", Path(p).stem) for p in paths}
    for base in bases:
        pk = cache_dir / f"session-{base}.bin"
        if pk.is_file():
            try:
                pk.unlink()
            except OSError:
                pass


def scrub_files(paths, scrubber=None, context=None, texts=True, skip=()):
    """Scrub capture files of one session and (texts) their sibling text files in place, learning from all of them
    first (a name learned in part 3 is blanked in part 1). context: other files of the session, read only (default:
    every other existing part of the session, e.g. the part still being recorded). Two passes over the files, one
    record in memory at a time (parts in order = records in seq order). skip: text file endings left alone.
    Returns the Counter of changed rules."""
    paths = [Path(p) for p in paths]
    if context is None:
        seen_parts = []
        for p in paths:
            for sp in session_parts(p):
                if sp not in paths and sp not in seen_parts:
                    seen_parts.append(sp)
        context = seen_parts
    files = sorted(list(dict.fromkeys(paths + [Path(p) for p in context])), key=part_number)
    s = scrubber or Scrubber()
    if s.protocol is None:
        for p in files:
            proto = protocol_for_header(header(p))
            if proto is not None:
                s.protocol = proto
                break
    saved = dict(s.kind)
    for p in files:   # pass 0: establish protocol generation and connection kinds
        for r in records(p):
            s._kind(r, bytearray.fromhex(r["hex"]))
    s.kind = dict(saved)
    for p in files:   # pass 1: learning pass (fields are only read)
        for r in records(p):
            b = bytearray.fromhex(r["hex"])
            s._kind(r, b)
            if not is_valid_redacted(r, b) and len(b) >= 2:
                s._fields(r, b)
    s.kind = saved
    changed = collections.Counter()
    last = max(files.index(p) for p in paths) if paths else -1
    for p in files[:last + 1]:
        if p not in paths:   # an opener in an earlier part still sets its connection's kind
            for r in records(p):
                s._kind(r, bytearray.fromhex(r["hex"]))
            continue
        tmp = p.with_suffix(".scrub.tmp")
        head = header(p)
        with open(tmp, "w", encoding="utf-8") as f:
            if head is not None:
                if isinstance(head, dict) and isinstance(head.get("path"), str):
                    cleaned = scrub_local(scrub_text(head["path"], s.names, s.notes))
                    if cleaned != head["path"]:
                        head = head | {"path": cleaned}
                        changed["header"] += 1
                f.write(json.dumps({"client": head}) + "\n")
            for r in records(p):
                for rule, did in s.scrub(r).items():
                    changed[rule] += did
                f.write(json.dumps(r) + "\n")
        os.replace(tmp, p)
    for path in paths:
        stem = str(path.with_suffix(""))
        for ext in [e for e in SIBLINGS if e not in skip] if texts else ():
            p = Path(stem + ext)
            if p.is_file():
                t = p.read_text(encoding="utf-8", errors="replace")
                if ext == ".markers.txt":
                    new = scrub_markers(t, s.names, s.notes)
                else:
                    new = scrub_timeline_hex(t, s) if ext == ".timeline.txt" else t
                    new = scrub_text(new, s.names, s.notes)
                    if ext in LOCAL:
                        new = scrub_local(new)
                if new != t:
                    p.write_text(new, encoding="utf-8")
                    changed["text files"] += 1
    if any(changed.values()):
        _invalidate_capq_cache(paths)
    return changed


def scrub_file(path, scrubber=None):
    """Scrub one capture file (one part) and its sibling text files in place, with the session's other parts as
    context; returns the Counter of changed rules."""
    return scrub_files([path], scrubber)


if __name__ == "__main__":
    # --no-text: records only, not the text files next to them (record.ps1 while run.py still writes them)
    texts = "--no-text" not in sys.argv[1:]
    sessions = {}   # the parts of one session are scrubbed together (shared names and connection kinds)
    for p in sys.argv[1:]:
        if p != "--no-text":
            sessions.setdefault((session_parts(p) or [Path(p)])[0], []).append(Path(p))
    for paths in sessions.values():
        c = scrub_files(paths, texts=texts)
        print(f"{', '.join(map(str, paths))}: scrubbed "
              + (", ".join(f"{k} {v}" for k, v in sorted(c.items()) if v) or "nothing new"))
