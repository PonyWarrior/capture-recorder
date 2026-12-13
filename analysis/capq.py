"""capq: load a capture session once and query it (zones, entities, time windows, message ids, decoded messages).

    python -I capq.py <session> zones
    python -I capq.py <session> ents [name-substring] [--zone N]        entity lifetimes (create..remove), named
    python -I capq.py <session> win <t_from> <t_to> [--all]             window dump, noise ids folded into counts
    python -I capq.py <session> ids [--zone N]                          message counts per id with known names
    python -I capq.py <session> find <hexid> [--head 48] [--dec]        every message of one id (--dec: decoded fields)
  every command but zones also takes --zone N (Nth zone of `zones`: its connection from its area info to the next
  one or the next C2S 0x000f) or --conn N; every command takes the path options below.
<session>: capture-YYYYMMDD-HHMMSS, YYYYMMDD-HHMMSS, or a path to its first .jsonl. t is seconds since the recorder's
t0 (as capture_decode.py); zones are numbered as the session summary's zone index; "video" is the OBS recording time
(from the session's .summary.json). A zone's part is the part number in the file name (the summary counts the parts
found, so the two differ after a missing part, or a part file capq skips: part 0 or 1, the same number twice; if
such a skipped file holds zones, the zone numbers differ from the summary's too).
A part file's name must match the session's exactly; only the .jsonl may differ in case, where the file system
ignores case. The whole session is held in memory (about the size of its files).

Paths (options, else capq.local.json next to this file, paths in it relative to this folder, else the defaults):
  --logs DIR        the recorder's logs folder (default ../logs)
  --cache DIR       parsed-session and name caches; private (never commit or share it), delete it to free space
                    (default ./cache)
  --client-db FILE  optional SQLite export of the game's data tables (WorldAreas, MonsterVarieties ...): area names and
                    levels, entity names. Without it areas and entities show as hashes.
  --game-files ZIP  optional zip of the game's .ot/.ao/... files: more entity names.
  capq.local.json uses the same names with underscores, e.g. {"logs": "../logs", "client_db": "../data/client.db"}.
Message meanings: messages-3.30.json (shared, hand-kept; add what you learn). Byte decoders: decoders.py.
"""
import collections, contextlib, datetime, errno, glob, json, marshal, math, os, pathlib, re, sqlite3, struct, sys, time, zipfile, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
LOCAL = os.path.join(HERE, "capq.local.json")   # optional per-machine defaults (git-ignored)
sys.path.insert(0, HERE)
import decoders  # noqa: E402

DEFAULTS = {"logs": os.path.join(HERE, "..", "logs"), "cache": os.path.join(HERE, "cache"), "client_db": None, "game_files": None}
CFG = dict(DEFAULTS)
CACHE_VERSION = 4   # raise when the cached shapes change (record tuple, names rules): old caches are then rebuilt


def read_json(p):
    with open(p, encoding='utf-8-sig') as f: return json.load(f)   # -sig: PowerShell 5 writes a BOM


def inputs(paths):
    """What a cache was built from: (path, size, mtime) of each input file ((path, -1, -1) if it can't be read)."""
    out = []
    for p in paths:
        if not p: continue
        try: st = os.stat(p); out.append((os.path.abspath(p), st.st_size, st.st_mtime_ns))
        except OSError: out.append((os.path.abspath(p), -1, -1))
    return out


def read_cache(p, built_from):
    """The cached value if it was built from these inputs, else None (missing, stale, foreign or truncated: rebuild).
    marshal: we write plain data only, but marshal is not safe against a crafted file: keep the cache folder private."""
    try:
        with open(p, 'rb') as f: src, v = marshal.load(f)
        return v if src == (CACHE_VERSION, built_from) else None
    except (OSError, EOFError, ValueError, TypeError, MemoryError, RecursionError):   # a damaged file: rebuild
        return None


def write_cache(p, built_from, v):
    """Best effort: a cache only saves time, so a write that fails (read-only folder, another capq replacing the same
    file) warns and the query goes on. A per-process temp file, replaced in one step: never a half cache."""
    tmp = f"{p}.{os.getpid()}.tmp"
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        for old in glob.glob(os.path.join(glob.escape(os.path.dirname(p)), '*.bin.*.tmp')):   # left by a killed capq
            with contextlib.suppress(OSError):
                if time.time() - os.path.getmtime(old) > 86400: os.remove(old)
        with open(tmp, 'wb') as f: marshal.dump(((CACHE_VERSION, built_from), v), f)
        os.replace(tmp, p)
    except OSError as e:
        print(f"capq: cache not written ({e})", file=sys.stderr)
    finally:
        with contextlib.suppress(OSError): os.remove(tmp)   # gone after a replace; left by any failure before it


def configure(args):
    """Fill CFG from capq.local.json, then from --logs/--cache/--client-db/--game-files (removed from args)."""
    CFG.clear(); CFG.update(DEFAULTS)
    local = {}
    if os.path.exists(LOCAL):
        try: local = read_json(LOCAL)
        except (OSError, ValueError, RecursionError) as e: print(f"capq: {LOCAL} ignored ({e})", file=sys.stderr)
    for k, v in (local.items() if isinstance(local, dict) else ()):
        if k not in DEFAULTS or not isinstance(v, (str, type(None))):
            print(f"capq: capq.local.json: {k!r} ignored (known: {', '.join(DEFAULTS)}; a path or null)", file=sys.stderr)
        elif v: CFG[k] = os.path.normpath(os.path.join(HERE, v))
        elif k in ("client_db", "game_files"): CFG[k] = None   # null or "": off; logs/cache keep their default
    for k in list(CFG):
        v = opt(args, '--' + k.replace('_', '-'), None, str)
        if v is not None: CFG[k] = v
    for k in ("client_db", "game_files"):
        if CFG[k] and not os.path.exists(CFG[k]):
            print(f"capq: --{k.replace('_', '-')} {CFG[k]} not found, names off", file=sys.stderr); CFG[k] = None
    for k in ("logs", "cache"):
        if not CFG[k]: raise SystemExit(f"capq: --{k} needs a folder")


def murmur2(data, seed=0):
    m = 0x5bd1e995; h = (seed ^ len(data)) & 0xffffffff; n = len(data) // 4
    for i in range(n):
        k = int.from_bytes(data[4 * i:4 * i + 4], 'little')
        k = (k * m) & 0xffffffff; k ^= k >> 24; k = (k * m) & 0xffffffff
        h = (h * m) & 0xffffffff; h ^= k
    t = data[4 * n:]
    if len(t) >= 3: h ^= t[2] << 16
    if len(t) >= 2: h ^= t[1] << 8
    if len(t) >= 1: h ^= t[0]; h = (h * m) & 0xffffffff
    h ^= h >> 13; h = (h * m) & 0xffffffff; h ^= h >> 15
    return h


def H(path): return murmur2(bytes(ord(c) & 0xff for c in path))


def db():
    if not CFG['client_db']: return contextlib.nullcontext(None)
    uri = pathlib.Path(CFG['client_db']).resolve().as_uri()   # escapes # ? % in the path
    if not uri.startswith('file:///'): uri = 'file:////' + uri[len('file://'):]   # UNC: SQLite wants an empty authority
    try:
        return contextlib.closing(sqlite3.connect(uri + '?mode=ro', uri=True))
    except sqlite3.Error as e:
        print(f"capq: --client-db unusable ({e}), names off", file=sys.stderr); return contextlib.nullcontext(None)


def names():
    """object type hash -> metadata path ("<MonsterVariety>@<level>" for monsters). Built once (~1 min), then cached
    until --client-db or --game-files change."""
    if not (CFG['client_db'] or CFG['game_files']): return {}
    pk, src = os.path.join(CFG['cache'], "names.bin"), inputs([CFG['client_db'], CFG['game_files']])
    table = read_cache(pk, src)
    if table is not None: return table
    rx = re.compile(r"Metadata/[A-Za-z0-9_/.\-]+"); paths, table, ok = set(), {}, True
    with db() as c:
        if CFG['client_db'] and not c: ok = False   # set but did not open (locked, share down)
        if c:
            try: ok = _db_paths(c, rx, paths)
            except sqlite3.Error as e:   # connect is lazy: a non-database file only fails here
                print(f"capq: no names from --client-db ({e})", file=sys.stderr); c, ok = None, False
        try: _zip_paths(rx, paths)
        except (OSError, EOFError, ValueError, zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError) as e:
            # ValueError: a damaged UTF-8 entry name; RuntimeError: encrypted; NotImplementedError: compression
            print(f"capq: no names from --game-files ({e})", file=sys.stderr); ok = False
        paths |= {p.rsplit('.', 1)[0] for p in paths if p.lower().endswith(('.ot', '.ao', '.otc', '.aoc'))}
        if c:
            try:   # monsters are created as "<variety>@<level>"
                paths |= {f'{i}@{lv}' for (i,) in c.execute('select Id from MonsterVarieties')
                          if isinstance(i, str) and i.isascii() for lv in range(1, 101)}   # H() hashes bytes < 0x100
            except sqlite3.Error as e:   # an export without the table is complete as it is (cached); else retry next time
                print(f"capq: no monster names ({e})", file=sys.stderr); ok = ok and str(e).startswith(('no such table', 'no such column'))
        for p in sorted(paths):   # sorted: the same names on every build
            h = H(p); table[h] = f"{table[h]} | {p}" if h in table else p   # a hash collision shows both names
    if ok: write_cache(pk, src, table)   # a failed read (locked file, share down) must not stick in the cache
    return table


def _db_paths(c, rx, paths):
    """Metadata paths in every table; False if a table could not be read (skipped, the rest still used, not cached)."""
    ok = True
    for (t,) in c.execute("select name from sqlite_master where type='table'").fetchall():
        try:
            for row in c.execute('select * from "{}"'.format(t.replace('"', '""'))):
                for v in row:
                    if isinstance(v, str) and 'Metadata/' in v: paths.update(rx.findall(v))
        except sqlite3.Error as e:
            print(f"capq: --client-db table {t!r} skipped ({e})", file=sys.stderr)
            ok = ok and str(e).startswith(('no such module', 'no such table', 'no such column'))   # permanent: cache; else retry
    return ok


def _zip_paths(rx, paths):
    if not CFG['game_files']: return
    with zipfile.ZipFile(CFG['game_files']) as z:
        for zi in z.infolist():
            if zi.filename.lower().endswith(('.ot', '.otc', '.ao', '.aoc', '.et', '.tgr', '.arm')):
                if zi.file_size > 64 << 20:   # no such file is near this size: a damaged entry
                    print(f"capq: --game-files {zi.filename!r} skipped ({zi.file_size} bytes)", file=sys.stderr); continue
                raw = z.read(zi); s = raw.decode('utf-16-le' if raw[:2] == b'\xff\xfe' else 'utf-8', 'ignore')
                paths.update(rx.findall(s))
                paths.update(p for p in re.findall(r'"([A-Za-z0-9_/]+)"', s) if p.count('/') >= 2)


def knowledge():
    """messages-3.30.json: "S2C 0xNNNN" -> {name, noise, ...}; entries that are not objects are skipped."""
    try: k = read_json(os.path.join(HERE, "messages-3.30.json"))
    except (OSError, ValueError, RecursionError) as e:   # a hand edit gone wrong (a trailing comma)
        print(f"capq: messages-3.30.json unreadable ({e}), no message names", file=sys.stderr); return {}
    if not isinstance(k, dict):
        print("capq: messages-3.30.json is not an object, no message names", file=sys.stderr); return {}
    k.pop('_about', None)
    bad = [x for x, v in k.items() if not isinstance(v, dict)]
    if bad: print(f"capq: messages-3.30.json: {', '.join(bad[:5])} not an object, skipped", file=sys.stderr)
    return {x: v for x, v in k.items() if isinstance(v, dict)}


def areas():
    """WorldAreas.HASH16 -> (Id, Name, AreaLevel); two areas with one hash show both ("a | b", level of the first).
    A text with control characters (ESC, BEL: a damaged or crafted export) is shown as its repr, not sent to the terminal;
    a level that is not an integer is None (shown as ?)."""
    out = {}
    safe = lambda s: repr(s) if isinstance(s, str) and not s.isprintable() else s
    with db() as c:
        try:
            for i, n, lv, h in (c.execute('select Id, Name, AreaLevel, HASH16 from WorldAreas order by Id') if c else ()):
                if isinstance(h, float) and not (math.isfinite(h) and h.is_integer()): continue   # inf, 4660.9: damaged
                try: h = int(h)   # an export may store it as text
                except (TypeError, ValueError, OverflowError): continue
                if not 0 <= h <= 0xffff: continue
                i, n, lv = safe(i), safe(n), lv if type(lv) is int else None   # a level is a number: else unknown (?)
                out[h] = (f"{out[h][0]} | {i}", f"{out[h][1]} | {n}", out[h][2]) if h in out else (i, n, lv)
        except sqlite3.Error as e:
            print(f"capq: no area names ({e})", file=sys.stderr); return {}
    return out


class Session:
    def __init__(self, name):
        path = name.lower().endswith('.jsonl'); ext = name[-6:] if path else '.jsonl'
        if path:
            self.logs, name = os.path.dirname(os.path.abspath(name)), os.path.basename(name)[:-6]
        else:
            if re.search(r"[/\\]|\.\.", name): raise SystemExit(f"session {name!r}: a name, or a path to its .jsonl")
            self.logs = CFG['logs']
        if m := re.fullmatch(r'(.+)-part[0-9]+', name):   # a later part: load its whole session
            print(f"capq: {name} is a part of {m[1]}: loading the whole session", file=sys.stderr); name = m[1]
        self.name = name if path or name.startswith('capture-') else 'capture-' + name   # a path keeps its name (cap.jsonl)
        base = os.path.join(self.logs, self.name)
        ext = next((e for e in (ext, '.jsonl') if os.path.exists(base + e)), ext)   # a part's case may differ
        if not os.path.exists(base + ext): raise SystemExit(f"no {base}{ext}")
        # as scrub_capture.session_parts: the name and -part exactly, the suffix in any case only where the file
        # system ignores case (Windows, macOS); there a name typed in another case (CAP.jsonl) becomes the file's own
        swapped = os.path.join(self.logs, os.path.basename(base + ext).swapcase())
        ci = os.path.exists(swapped) and os.path.samefile(swapped, base + ext)
        if ci:
            own = next((f for f in os.listdir(self.logs) if f.lower() == os.path.basename(base + ext).lower()), None)
            if own: self.name, ext = own[:-6], own[-6:]; base = os.path.join(self.logs, self.name)
        rx = re.compile(re.escape(self.name + '-part') + r'([0-9]+)' + (f'(?i:{re.escape(ext)})' if ci else re.escape(ext)), re.ASCII)
        more = {}
        for f in sorted(os.listdir(self.logs), key=lambda f: (len(f), f)):   # -part3 before -part03
            if not (m := rx.fullmatch(f)): continue
            k = int(m[1])
            if k < 2 or k in more:   # part 1 is the .jsonl without a number; -part02 after -part2
                why = f"part {k} is {os.path.basename(more.get(k, base + ext))}" if k else "parts count from 1"
                print(f"capq: {f} skipped ({why})", file=sys.stderr)
            else:
                more[k] = os.path.join(self.logs, f)
        self.parts = [(1, base + ext)] + sorted(more.items())   # (part number as recorded, path)
        self.files = [f for _, f in self.parts]
        gaps = [f"{a + 1}" if b - a == 2 else f"{a + 1}-{b - 1}" for (a, _), (b, _) in zip(self.parts, self.parts[1:]) if b - a > 1]
        if gaps: print(f"capq: {self.name}: part(s) {', '.join(gaps[:10])}{' ...' if len(gaps) > 10 else ''} missing", file=sys.stderr)
        self.off = video_offset(base)
        self.done = os.path.exists(base + '.summary.json')   # written at S: the recording and its last scrub are over
        size = sum(max(s, 0) for _, s, _ in inputs(self.files))
        if size > 2 << 30:
            print(f"capq: {size / (1 << 30):.1f} GB of records: loading them needs about as much memory", file=sys.stderr)
        self.recs = self._load()

    def _load(self):
        pk, src = os.path.join(CFG['cache'], 'session-' + self.name + '.bin'), inputs(self.files)   # not names.bin
        out = read_cache(pk, src)
        if out is None:
            out, complete = load(self.parts)
            if complete and self.done: write_cache(pk, src, out)   # not with a part missing: it may be back next time
            elif complete:   # still recording: the parts get their final scrub at S, the cache would keep the names
                print(f"capq: {self.name} has no .summary.json yet (still recording?): not cached", file=sys.stderr)
        return out

    def vt(self, t):
        if self.off is None or t + self.off < 0: return '--:--'   # before OBS started
        mins, rem = divmod(round((t + self.off) * 1000), 60000)
        sec, msec = divmod(rem, 1000)
        return f"{mins:02d}:{sec:02d}.{msec:03d}"

    def zones(self):
        return zones(self.recs, areas())


OPENERS = {0x0002: 'login', 0x000f: 'instance'}   # as scrub_capture.Scrubber._kind


def load(parts):
    """(records, complete): records of all (part number, path) as (part, seq, t s, s2c, conn, id, bytes, nz); lines
    without bytes (headers) are skipped, unreadable ones counted; complete is False if a part could not be opened.
    nz: not for zones, as the session summary: a login connection's record (the kind is decided at the connection's
    first C2S record, as scrub_capture.Scrubber._kind), or t, seq or conn not an int below 2**53."""
    out, bad, complete, kind = [], 0, True, {}
    for part, f in parts:
        try:
            with open(f, encoding='utf-8-sig', errors='replace') as lines:   # a part saved again by PowerShell 5: BOM
                for line in lines:
                    try:   # e.g. the last line, cut off when the recorder died, or one damaged record
                        r = json.loads(line)
                        if not isinstance(r, dict): raise TypeError
                        if 'hex' not in r: continue
                        b = bytes.fromhex(r['hex'])
                        mid = int.from_bytes(b[:2], 'big') if len(b) >= 2 else -1
                        cn, d = r.get('conn'), r.get('dir')
                        if d == 'C2S' and not isinstance(cn, (list, dict)) and cn not in kind:   # also from a record dropped below
                            kind[cn] = OPENERS.get(mid) if r.get('framed') == ('send' if mid == 0x000f else 'flush') else None
                        seq, t = r['seq'], r['t']
                        if not (type(seq) is int and type(cn) is int and type(t) in (int, float) and d in ('S2C', 'C2S')
                                and math.isfinite(t)):   # not bool, null or NaN; an int past float range: OverflowError
                            raise TypeError
                        nz = kind.get(cn) == 'login' or not all(type(x) is int and abs(x) < 2 ** 53 for x in (t, seq, cn))
                        out.append((part, seq, t / 1000, d == 'S2C', cn, mid, b, nz))
                    except (ValueError, KeyError, TypeError, OverflowError, RecursionError): bad += 1
        except OSError as e:
            print(f"capq: part {part} unreadable, skipped ({e})", file=sys.stderr); complete = False
    if bad: print(f"capq: {bad} unreadable line(s) skipped", file=sys.stderr)
    return out, complete


def video_offset(base):
    """video time = t + offset, offset = recorder t0 - OBS record start (as capture_summary.video_time). None without
    OBS sync."""
    try:
        sm = read_json(base + '.summary.json')
        rs = next(o['record_start'] for o in sm.get('obs', []) if o.get('obs') == 'start' and o.get('record_start'))
        p = lambda s: datetime.datetime.fromisoformat(s.replace('Z', '+00:00'))
        off = (p(sm['recorder']['t0']) - p(rs)).total_seconds()
        return off if abs(off) <= 86400 else None   # OBS started a day away from the recorder: damaged, as the summary
    except (OSError, StopIteration, KeyError, ValueError, AttributeError, TypeError, RecursionError):
        return None


def area_of(b):
    """decoders.area_info, else only instance and area hash when the rest does not decode (level None)."""
    try: return decoders.area_info(b)
    except (IndexError, ValueError, struct.error):
        return dict(zip(('instance', 'area_hash'), struct.unpack_from('>IH', b, 2)), level=None) if len(b) >= 8 else None


def zones(recs, ar):
    """One zone per area info (S2C 0x001d) on an instance connection, as capture_summary's zone index: it runs to that
    connection's next C2S 0x000f or 0x001d; sorted by start time. from/to: (part, seq) of its first and last record.
    level: as sent (None if cut off); own_level: the level that applies (sent 0 = WorldAreas.AreaLevel)."""
    out, cur = [], {}
    for part, seq, t, s2c, cn, mid, b, nz in recs:
        if nz: continue
        if (s2c and mid == 0x001d) or (not s2c and mid == 0x000f):
            if cn in cur: cur[cn]['end'] = t   # the time this zone ended (for ents)
        if s2c and mid == 0x001d:
            a = area_of(b) or {'instance': None, 'area_hash': None, 'level': None}
            info = ar.get(a['area_hash']); lv = a['level']
            cur[cn] = {'conn': cn, 'first': t, 'part': part, 'from': (part, seq), 'n': 0, 'inst': a['instance'],
                       'area': a['area_hash'], 'level': lv, 'aname': info[:2] if info else ('?', '?'),
                       'own_level': (info[2] if info else None) if lv == 0 else lv}
            out.append(cur[cn])
        elif not s2c and mid == 0x000f:   # a new instance opener: no zone until its 0x001d
            cur.pop(cn, None)
        if e := cur.get(cn):
            e.update(last=max(e.get('last', t), t), to=(part, seq)); e['n'] += 1   # t is not ordered
    return sorted(out, key=lambda e: e['first'])


def finite(v):
    """JSON has no NaN or Infinity (f32 fields can hold them): those become strings."""
    if isinstance(v, float) and not math.isfinite(v): return str(v)
    if isinstance(v, dict): return {k: finite(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)): return [finite(x) for x in v]
    return v


def create(b):
    c = decoders.create(b); return c['id'], c['type']


def label(K, s2c, mid):
    e = K.get(f"{'S2C' if s2c else 'C2S'} 0x{mid:04x}") or {}; n = e.get('name')
    return (n if isinstance(n, str) else ''), e.get('noise') is True   # a hand-edited file may hold other types


def opt(args, key, default=None, conv=float):
    """Removes `key value` from args and returns conv(value), else default."""
    if key not in args: return default
    i = args.index(key)
    if i + 1 == len(args) or args[i + 1].startswith('--'): raise SystemExit(f"{key} needs a value")   # not the next option
    try: v = conv(args[i + 1])
    except ValueError: raise SystemExit(f"{key}: bad value {args[i + 1]!r}")
    del args[i:i + 2]
    if key in args: raise SystemExit(f"{key} given twice")
    return v


def flag(args, key):
    """Removes key from args; True if it was there."""
    if key not in args: return False
    args.remove(key)
    if key in args: raise SystemExit(f"{key} given twice")
    return True


USAGE = {'zones': (0, 0), 'ents': (0, 1), 'win': (2, 2), 'ids': (0, 0), 'find': (1, 1)}


def main(argv):
    for s in (sys.stdout, sys.stderr):   # a name the console code page lacks must not stop the output half way
        if hasattr(s, 'reconfigure'): s.reconfigure(errors='backslashreplace')
    argv = list(argv); configure(argv)
    zone = opt(argv, '--zone', None, int); conn = opt(argv, '--conn', None, int)
    head = opt(argv, '--head', 48, int); dec = flag(argv, '--dec'); allm = flag(argv, '--all')
    if head < 0: raise SystemExit("--head: 0 or more")
    if zone is not None and conn is not None: raise SystemExit("--zone or --conn, not both")
    if argv[1:2] == ['zones'] and (zone is not None or conn is not None): raise SystemExit("zones lists every zone: no --zone or --conn")
    if len(argv) < 2 or argv[1] not in USAGE or not USAGE[argv[1]][0] <= len(argv) - 2 <= USAGE[argv[1]][1]:
        print(__doc__); return 2
    cmd, args = argv[1], argv[2:]
    try:   # before the (maybe long) load
        if cmd == 'win':
            a, z = float(args[0]), float(args[1])
            if not (math.isfinite(a) and math.isfinite(z) and a <= z): raise ValueError
        if cmd == 'find':
            mid = int(args[0], 16)
            if not 0 <= mid <= 0xffff: raise ValueError
    except ValueError:
        print(__doc__); return 2
    S = Session(argv[0])
    K = knowledge()
    Z = S.zones()
    if zone is not None:
        if not 1 <= zone <= len(Z): raise SystemExit(f"--zone: 1..{len(Z)}")
        e = Z[zone - 1]
        sel = [r for r in S.recs if r[4] == e['conn'] and e['from'] <= r[:2] <= e['to']]
    else:
        sel = [r for r in S.recs if conn is None or r[4] == conn]
    if cmd == 'zones':
        print(f"{S.name}: {len(S.files)} part(s), {len(S.recs)} records, video offset {S.off}")
        for i, e in enumerate(Z, 1):
            lv = e['level'] if e['level'] else '?' if e['level'] is None else \
                f"{e['own_level'] if e['own_level'] is not None else '?'} (own)"
            area = f"0x{e['area']:04x}" if e['area'] is not None else '?'
            print(f"{i:3} conn {e['conn']:3} part {e['part']} t {e['first']:9.3f}-{e['last']:9.3f} video {S.vt(e['first'])} "
                  f"area {area} {e['aname'][0]} ({e['aname'][1]}) lvl {lv} msgs {e['n']}")
    elif cmd == 'ents':
        flt = args[0] if args else ''; N = names(); live, done, last = {}, [], {}
        for part, seq, t, s2c, cn, mid, b, nz in sel:
            if not nz: last[cn] = max(last.get(cn, t), t)   # t is not ordered; a damaged t (nz) says nothing
            if not nz and ((s2c and mid == 0x001d) or (not s2c and mid == 0x000f)):   # as zones()   # the zone ends: so does what is still in it
                for k in [k for k in live if k[0] == cn]:
                    v = live.pop(k); done.append((k, v if v[1] is not None else [v[0], max(v[0], t), v[2], v[3], 'zone end']))
            if s2c and mid == 0x02cb and len(b) >= 16:
                eid, typ = create(b)
                if (v := live.get((cn, eid))) is not None:   # id reused: the earlier object is gone by now
                    done.append(((cn, eid), v if v[1] is not None else [v[0], max(v[0], t), v[2], v[3], 'replaced']))
                live[(cn, eid)] = [t, None, N.get(typ, f'?{typ:08x}'), seq, False]
            elif s2c and mid == 0x02cd and len(b) >= 6:
                k = (cn, decoders.oid(b))
                if k in live and live[k][1] is None: live[k][1] = max(live[k][0], t)
        end = e.get('end', e['last'] if any(x['first'] > e['last'] for x in Z) else None) if zone is not None else None
        for k in list(live):   # what is left when its zone ends (or the game moved on to a later zone) ends with it
            lc = last.get(k[0])   # None: the connection has only damaged records
            z = end if zone is not None else lc if lc is not None and any(x['first'] > lc for x in Z) else None
            if z is not None:
                v = live.pop(k); done.append((k, v if v[1] is not None else [v[0], max(v[0], z), v[2], v[3], 'zone end']))
        for (cn, eid), (a, z, n, seq, why) in sorted(done + list(live.items()), key=lambda x: (x[1][0], x[1][3])):
            if flt.lower() in n.lower():
                to = 'alive' if z is None else f"{z:9.3f} ({z - a:7.3f} s){' ' + why if why else ''}"
                print(f"conn {cn:3} {eid:#08x} {a:9.3f} ({S.vt(a)}) -> {to} seq {seq} {n}")
    elif cmd == 'win':
        N = names(); nm = {}; folded = collections.Counter()
        for part, seq, t, s2c, cn, mid, b, _ in sel:
            if s2c and mid == 0x02cb and len(b) >= 16: eid, typ = create(b); nm[(cn, eid)] = N.get(typ, f'?{typ:08x}')
            if not a <= t <= z: continue
            lab, noise = label(K, s2c, mid); d = 'S>C' if s2c else 'C>S'
            if noise and not allm: folded[(d, mid)] += 1; continue
            extra = ''
            if s2c and mid == 0x02cb and len(b) >= 16: extra = nm[(cn, create(b)[0])]
            elif s2c and mid in (0x02cd, 0x01b5) and len(b) >= 6: extra = nm.get((cn, decoders.oid(b)), '')
            print(f"{t:9.3f} {S.vt(t)} #{cn} {d} {f'0x{mid:04x}' if mid >= 0 else '0x????'} {len(b):5} {lab[:32]:32} {extra or b[2:34].hex()}")
        if folded: print('folded noise:', ', '.join(f"{d} 0x{m:04x} x{n}" for (d, m), n in sorted(folded.items())))
    elif cmd == 'ids':
        c = collections.Counter((r[3], r[5]) for r in sel)
        for (s2c, mid), n in sorted(c.items(), key=lambda x: -x[1]):
            print(f"{'S>C' if s2c else 'C>S'} {f'0x{mid:04x}' if mid >= 0 else '0x????'} {n:8} {label(K, s2c, mid)[0]}")
    else:   # find (USAGE allows no other command)
        for part, seq, t, s2c, cn, m, b, _ in sel:
            if m == mid:
                body = decoders.decode(s2c, b) if dec else None
                print(f"{t:9.3f} {S.vt(t)} #{cn} {'S>C' if s2c else 'C>S'} seq {seq} len {len(b)} "
                      f"{json.dumps(finite(body)) if body is not None else b[2:2 + head].hex()}")
    return 0


if __name__ == '__main__':
    try:
        rc = main(sys.argv[1:]); sys.stdout.flush()   # the last buffer's closed pipe shows here, not at exit
    except OSError as e:   # the reader stopped early (| more, | head); Windows reports a closed pipe as EINVAL
        if not isinstance(e, BrokenPipeError) and not (e.errno == errno.EINVAL and e.filename is None): raise   # a path: real
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno()); sys.exit(1)
    sys.exit(rc)
