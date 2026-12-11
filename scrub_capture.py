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
- by message (ids verified on the official client 2026-12-09/10, see README.md, "Scrubbing"): login S>C 0x0015/0x0017
  character names; instance C>S 0x0015 chat text; S>C 0x0017 chat sender, text, guild tag; S>C 0x00ad known players (account,
  status, character); S>C 0x00cf friends/ignored (account, note); S>C 0x0150 guild (name, member accounts); C>S 0x02dd
  client hardware report (zeroed whole: GPU, monitor, CPU names and raw memory); any other instance C>S message that
  starts with a text (whisper targets, invites, friend adds: ids not seen yet); player names in S>C 0x02cb entities.
- everywhere: every name learned above (and an account name's part before '#'), as UTF-8, UTF-16LE, UTF-16BE and the
  protocol's compact wide string; ASCII hex runs of 32+ characters (opaque ids).
A message whose layout doesn't parse is zeroed after its id (fail-closed). Scrubbed records get "scrubbed":
[[start, end], ...] (byte offsets in the message, id included).
"""
import collections
import glob
import json
import os
import re
import sys
from pathlib import Path

OPENERS = {0x0002: "login", 0x000F: "instance"}   # as capture_decode.py
NAME_CHARS = re.compile(r"[A-Za-z0-9_#]{3,48}")    # a learned name; chat prefixes are stripped first
NAME_RUN = re.compile(rb"[A-Za-z0-9_#]{3,}")        # where a learned name can be, in bytes
U16_NAME = re.compile(rb"(?:[A-Za-z0-9_]\x00){3,32}")
HEX_RUN = re.compile(rb"[0-9a-fA-F]{32,}")
SIBLINGS = (".log", ".out.txt", ".err.txt", ".timeline.txt", ".summary.txt", ".parts.txt",
            ".summary.json", ".session.txt", ".obs.txt", ".markers.txt")
LOCAL = (".summary.json", ".session.txt", ".obs.txt")   # written by our tools: no home folder or user name allowed
ISO_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z")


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


def wstr(b, o):
    """(start, end, text) of the compact wide string at o (u16 BE code-point count, then per code point < 0x80 one
    byte, 0x80 + UTF-16LE unit, 0xC0 + u32 LE), or None if it doesn't fit."""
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
        s.append(chr(c) if w == 1 else chr(int.from_bytes(b[p + 1:p + w], "little") & 0x10FFFF))
        p += w
    return o + 2, p, "".join(s)


def blank_wstr(b, start, end):
    p = start
    while p < end:
        c = b[p]
        w = 1 if c < 0x80 else 3 if c == 0x80 else 5
        b[p:p + w] = b"X" if w == 1 else bytes([c]) + b"X" + bytes(w - 2)
        p += w


# ---- message layouts: each returns [(start, end, text, learn)] of its compact wide strings, raises on a bad layout ----
class Bad(Exception):
    pass


def _w(b, o):
    f = wstr(b, o)
    if f is None:
        raise Bad
    return f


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


LAYOUTS = {("login", "S2C", 0x0015): ("character list", char_list),
           ("login", "S2C", 0x0017): ("character list", char_list),
           ("instance", "C2S", 0x0015): ("chat", chat_in),
           ("instance", "S2C", 0x0017): ("chat", chat_line),
           ("instance", "S2C", 0x00AD): ("known players", known_player),
           ("instance", "S2C", 0x00CF): ("friends", friend),
           ("instance", "S2C", 0x0150): ("guild", guild)}
ZEROED = {("instance", "C2S", 0x02DD): "hardware report"}
# Instance C>S ids known to carry no text, so their bytes are never taken for one: the tick 0x001b (its counter's
# small high bytes read as a text's length). shortcut: false hits on other binary messages blank a few bytes (marked
# "scrubbed"); add their ids here when one shows up.
NO_TEXT = {0x001B}


class Scrubber:
    def __init__(self):
        self.names = set()
        self.kind = {}
        self._bnames, self._lens = set(), []   # names as ASCII bytes (NAME_CHARS), their lengths

    def _kind(self, rec, b):
        c = rec["conn"]
        if rec["dir"] == "C2S" and c not in self.kind:
            m = int.from_bytes(b[:2], "big") if len(b) >= 2 else None
            self.kind[c] = OPENERS.get(m, "?") if rec.get("framed") == ("send" if m == 0x000F else "flush") else "?"
        k = self.kind.get(c, "?")
        return "instance" if k == "?" else k   # unknown: the instance rules (most traffic), names still go everywhere

    def learn(self, name):
        for n in {name.lstrip("#$%&@"), name.lstrip("#$%&@").split("#")[0]}:
            if NAME_CHARS.fullmatch(n) and n.strip("X") and n not in self.names:
                self.names.add(n)
                self._bnames.add(n.encode("ascii"))
                self._lens = sorted({len(x) for x in self._bnames})

    def _name_spans(self, b):
        """(start, end, replacement) of every learned name in b as UTF-8, compact wide string, UTF-16LE and
        UTF-16BE: the names are ASCII, so UTF-8 and the compact wide string are the bytes themselves, UTF-16LE/BE are every other byte with zeros
        between. Set lookups on the name-character runs, so the cost doesn't grow with the number of names."""
        out = []
        if not self._bnames:
            return out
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
                            out.append((s0 + i, s0 + i + n, b"X" * n))
                            continue
                        s = off + 2 * (s0 + i)   # the first character's byte
                        e = min(s + 2 * n, len(b))   # a record cut off before the last character's zero ends at len(b)
                        if not any(b[s + 1:e:2]):   # UTF-16LE: a zero after each character
                            out.append((s, e, (b"X\x00" * n)[:e - s]))
                        elif s >= 1 and not any(b[s - 1:s + 2 * n - 1:2]):   # UTF-16BE: a zero before each
                            out.append((s - 1, s + 2 * n - 1, b"\x00X" * n))
        return out

    def _fields(self, rec, b):
        """(rule, fields, zero_from) for one record; learns its names."""
        key = (self._kind(rec, b), rec["dir"], int.from_bytes(b[:2], "big"))
        if key in ZEROED:
            return ZEROED[key], [], 2
        if key in LAYOUTS and (LAYOUTS[key][1] is not char_list or is_char_list(key[2], len(b))):
            rule, fn = LAYOUTS[key]
            try:
                fields = fn(b)
            except Bad:
                return rule, [], 2
        elif key[0] == "instance" and key[1] == "C2S" and key[2] not in NO_TEXT:
            f = wstr(b, 2)   # a message that starts with a text: a name or a message typed by the player
            if not f or f[1] - f[0] < 2 or not f[2].isprintable():
                return None, [], None
            rule, fields = "typed text", [f + (False,)]
        elif key[:2] == ("instance", "S2C") and key[2] == 0x02CB:
            rule, fields = "entity names", []
            for m in U16_NAME.finditer(b):
                n = (m.end() - m.start()) // 2
                if m.start() >= 4 and int.from_bytes(b[m.start() - 4:m.start()], "little") == n:
                    self.learn(m.group().decode("utf-16-le"))
                    fields.append((m.start(), m.end(), None, False))
        else:
            return None, [], None
        for s, e, text, learn in fields:
            if learn and text:
                self.learn(text)
        return rule, fields, None

    def scrub(self, rec):
        """Blank one record in place (learning its names first); {rule: changed?} of the rules that applied."""
        b = bytearray.fromhex(rec["hex"])
        self._kind(rec, b)   # redacted openers too: they decide the connection's kind
        if "kept" in rec or len(b) < 2:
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
        before = bytes(b)
        for s, e, r in self._name_spans(b):
            b[s:e] = r
            ranges.append((s, e))
        for m in HEX_RUN.finditer(bytes(b)):
            b[m.start():m.end()] = b"X" * (m.end() - m.start())
            ranges.append(m.span())
        if bytes(b) != before:
            hits["names"] = True
        ranges = [list(r) for r in ranges if orig[r[0]:r[1]] != bytes(b[r[0]:r[1]]) or rule]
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
        for r in recs:   # learning pass: fields are only read
            b = bytearray.fromhex(r["hex"])
            self._kind(r, b)
            if "kept" not in r and len(b) >= 2:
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


def text_hits(text, names):
    """[(start, end, name)] of every learned name in a text, case-insensitive (names are ASCII: set lookups on the
    name-character runs, not one search per name)."""
    low = {n.lower(): n for n in names}
    lens = sorted({len(n) for n in low})
    out = []
    for m in re.finditer(r"[A-Za-z0-9_#]{3,}", text):
        run, s0 = m.group().lower(), m.start()
        for i in range(len(run)):
            for n in lens:
                if i + n > len(run):
                    break
                if run[i:i + n] in low:
                    out.append((s0 + i, s0 + i + n, low[run[i:i + n]]))
    return out


def scrub_text(text, names):
    pieces, at = [], 0
    for s, e, _ in sorted(text_hits(text, names)):
        s = max(s, at)
        if e > s:
            pieces += [text[at:s], "X" * (e - s)]
            at = e
    return "".join(pieces) + text[at:]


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


def scrub_json(v, names):
    """v (from json_value) as JSON text, learned names and local paths scrubbed in every string (keys too), duplicate
    keys kept."""
    if isinstance(v, Num):
        return str.__str__(v)   # the number as written (1e400 stays 1e400)
    if isinstance(v, str):
        return json.dumps(scrub_local(scrub_text(v, names)))
    if isinstance(v, Pairs):
        return "{" + ", ".join(f"{scrub_json(k, names)}: {scrub_json(x, names)}" for k, x in v) + "}"
    if isinstance(v, list):
        return "[" + ", ".join(scrub_json(x, names) for x in v) + "]"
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


def scrub_markers(text, names):
    """Scrub learned names and local paths in .markers.txt values without corrupting JSON keys or timestamps."""
    out = []
    for i, line in enumerate(re.findall(r"[^\n]*\n|[^\n]+$", text)):   # \n only, as marker_text
        m = marker_obj(line)
        if m is None:
            text_line = scrub_local(scrub_text(line, names))
            if any(scrub_local(scrub_text(s, names)) != s for s in json_strings(line)):   # a name in \u escapes
                eol = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
                v = json_value(line)
                if v is None:   # not JSON (or nested past the parser's limit): blanked only if the scrubbed line,
                    d = UNESCAPE.sub(lambda m: chr(int(m[1], 16)), text_line)   # its \u escapes decoded, still has a hit
                    if scrub_local(scrub_text(d, names)) != d:
                        text_line = eol
                else:
                    try:
                        text_line = scrub_json(v, names) + eol
                    except RecursionError:   # too deep to rebuild: blanked
                        text_line = eol
            out.append(text_line)
            continue
        changed = False
        for k, v in list(m.items()):
            if isinstance(v, str) and not (k == "time" and ISO_TIME.fullmatch(v)):
                cleaned = scrub_local(scrub_text(v, names))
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


def scrub_files(paths, scrubber=None, context=None, texts=True, skip=()):
    """Scrub capture files of one session and (texts) their sibling text files in place, learning from all of them
    first (a name learned in part 3 is blanked in part 1). context: other files of the session, read only (default:
    every other existing part of the session, e.g. the part still being recorded). Two passes over the files, one
    record in memory at a time (parts in order = records in seq order). skip: text file endings left alone.
    Returns the Counter of changed rules."""
    paths = [Path(p) for p in paths]
    if context is None:
        context = [p for p in session_parts(paths[0]) if p not in paths] if paths else []
    files = sorted(paths + [Path(p) for p in context], key=part_number)
    s = scrubber or Scrubber()
    saved = dict(s.kind)
    for p in files:   # learning pass: fields are only read
        for r in records(p):
            b = bytearray.fromhex(r["hex"])
            s._kind(r, b)
            if "kept" not in r and len(b) >= 2:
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
                    cleaned = scrub_local(scrub_text(head["path"], s.names))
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
            if p.is_file() and (s.names or ext in LOCAL or ext == ".markers.txt"):
                t = p.read_text(encoding="utf-8", errors="replace")
                if ext == ".markers.txt":
                    new = scrub_markers(t, s.names)
                else:
                    new = scrub_text(t, s.names)
                    if ext in LOCAL:
                        new = scrub_local(new)
                if new != t:
                    p.write_text(new, encoding="utf-8")
                    changed["text files"] += 1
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
