"""Is a record-all.js capture complete and clean? (README.md; works while
recording, and is what record.ps1 runs.)

    python check_capture.py [--recording] logs/capture-X.jsonl

--recording: the session is still recording, so its .markers.txt is left out (it is scrubbed and checked at the stop).

Prints one line per check: OK, WAIT (not seen yet: play on), LEAK (recorded what a capture must not
hold, a secret or identifiable information: delete the files, or run scrub_capture.py for the identifiable
information) or UNVERIFIED (the header's client build is newer than every build in verified-versions.json and not
listed, has no link time, or the header can't be read; a capture without a header is from before the version
check, so from a past build: OK).
NOLIST: verified-versions.json can't be read, so the client build can't be checked (the other checks still run).
Exit code: 0 all OK, 2 something still missing, 1 a LEAK, 4 NOLIST (and no LEAK), 3 UNVERIFIED (and neither).
"""
import copy
import json
import re
import sys
from pathlib import Path

import client_version
import scrub_capture

OPENERS = {0x0002: "login", 0x000F: "instance"}   # as capture_decode.py

# Independent negative detectors (must not rely solely on Scrubber's dry run).
_RAW_PRICE_U16 = re.compile(
    rb"~\x00(?:[bB]\x00/\x00[oO]\x00 \x00|[pP]\x00[rR]\x00[iI]\x00[cC]\x00[eE]\x00 \x00"
    rb"|[eE]\x00[xX]\x00[aA]\x00[cC]\x00[tT]\x00 \x00|[gG]\x00[bB]\x00/\x00[oO]\x00 \x00"
    rb"|[sS]\x00[kK]\x00[iI]\x00[pP]\x00)"
)


def _detect_protocol(recs, kind, protocol=None):
    if protocol is not None:
        return protocol
    for r in recs:
        if kind.get(r["conn"]) == "login" and r["dir"] == "S2C" and len(r["hex"]) >= 4:
            mid = int(r["hex"][:4], 16)
            n = len(r["hex"]) // 2
            if mid == 0x0016 or (mid == 0x0017 and n >= 7):
                return "3.30"
            if mid == 0x0014 or (mid == 0x0015 and n >= 7):
                return "3.29"
    return "3.30"


def _independent_leaks(recs, kind, texts=None, header_path=None, protocol="3.30"):
    """Independent negative leak checks that inspect raw bytes, structural fields and text without relying on
    Scrubber's dry run or trusting 'kept' / 'scrubbed' flags blindly."""
    out = []
    jwt_n = acct_n = note_n = owner_n = trade_n = c2s_note_n = inv_note_n = bad_kept_n = 0
    proto = "3.29" if protocol == "3.29" else "3.30"
    owner_id = 0x00A6 if proto == "3.29" else 0x00AC
    set_note_id = 0x01A1 if proto == "3.29" else 0x01AE
    list_note_id = 0x01A2 if proto == "3.29" else 0x01AF
    inv_map = scrub_capture.VERSIONED_INVENTORY[proto]
    for r in recs:
        b = bytes.fromhex(r["hex"])
        if "kept" in r:
            if not scrub_capture.is_valid_redacted(r, b):
                bad_kept_n += 1
            else:
                continue
        if len(b) < 2:
            continue
        mid = int.from_bytes(b[:2], "big")
        k = kind.get(r["conn"], "instance")
        if scrub_capture.find_token_spans(b):
            jwt_n += 1
        if scrub_capture.find_account_tag_spans(b):
            acct_n += 1
        if _RAW_PRICE_U16.search(b[2:]):
            note_n += 1
        # S2C hideout owner: must be empty (len 4, count 0), blanked to X's, or fail-closed zeroed.
        if k == "instance" and r["dir"] == "S2C" and mid == owner_id:
            if len(b) < 4:
                if "scrubbed" not in r or any(b[2:]):
                    owner_n += 1
            elif len(b) > 4:
                parsed = scrub_capture.wstr(b, 2)
                all_zero = not any(b[2:])
                blanked_wstr = parsed is not None and parsed[1] == len(b) and not parsed[2].strip("X")
                if "scrubbed" not in r or not (all_zero or blanked_wstr):
                    owner_n += 1
            elif b[2:4] != b"\x00\x00" and ("scrubbed" not in r or any(b[2:])):
                owner_n += 1
        # C2S item note / listing price: inspect note contents even when 'scrubbed' is present.
        if k == "instance" and r["dir"] == "C2S" and mid in (set_note_id, list_note_id):
            fn = scrub_capture.list_with_price if mid == list_note_id else scrub_capture.set_item_note
            all_zero = not any(b[2:])
            try:
                fields = fn(b)
                if fields:
                    text = fields[0][2]
                    if "scrubbed" not in r or text.strip("X"):
                        c2s_note_n += 1
            except scrub_capture.Bad:
                if not all_zero or "scrubbed" not in r:
                    c2s_note_n += 1
        # S2C inventory items: structurally verify every Base 0x10 WStr32 note (including 1-char & nested items).
        if k == "instance" and r["dir"] == "S2C" and mid in inv_map:
            all_zero = not any(b[2:])
            try:
                spans = inv_map[mid](b)
                for _, _, text in spans:
                    if text.strip("X") or "scrubbed" not in r:
                        inv_note_n += 1
                        break
            except scrub_capture.Bad:
                if not all_zero or "scrubbed" not in r:
                    inv_note_n += 1
        # Trade Market private search/fetch/whisper/visit: keep only safe 7-byte header (or 2B if truncated < 7B).
        if scrub_capture.is_trade_market(k, r["dir"], mid, proto):
            safe = 7 if len(b) >= 7 else 2
            if any(b[safe:]) or (len(b) > safe and "scrubbed" not in r):
                trade_n += 1
    if bad_kept_n:
        out.append(("LEAK", f"invalid redaction metadata (kept/len mismatch): {bad_kept_n} records"))
    if jwt_n:
        out.append(("LEAK", f"unscrubbed token pattern (JWT/base64url): {jwt_n} records; run scrub_capture.py"))
    if acct_n:
        out.append(("LEAK", f"unscrubbed account tag (Name#dddd): {acct_n} records; run scrub_capture.py"))
    if note_n:
        out.append(("LEAK", f"unscrubbed item price note: {note_n} records; run scrub_capture.py"))
    if owner_n:
        out.append(("LEAK", f"hideout owner 0x{owner_id:04x}: {owner_n} records not scrubbed"))
    if c2s_note_n:
        out.append(("LEAK", f"item note request 0x{set_note_id:04x}/0x{list_note_id:04x}: {c2s_note_n} records not scrubbed"))
    if inv_note_n:
        out.append(("LEAK", f"nested inventory Base 0x10 item note: {inv_note_n} records not scrubbed"))
    if trade_n:
        out.append(("LEAK", f"trade market private payload: {trade_n} records not scrubbed"))
    for name, text in (texts or {}).items():
        scan = scrub_capture.marker_text(text) if name.endswith(".markers.txt") else text
        if any(scrub_capture.is_structural_token(m.group().encode("ascii", errors="ignore"))
               for m in scrub_capture.TOKEN_CANDIDATE_TEXT.finditer(scan)):
            out.append(("LEAK", f"{name}: unscrubbed token pattern; run scrub_capture.py"))
        if any(m.group().split("#", 1)[0].strip("X") for m in scrub_capture.ACCT_TAG_TEXT.finditer(scan)):
            out.append(("LEAK", f"{name}: unscrubbed account tag; run scrub_capture.py"))
        if name.endswith(".timeline.txt"):
            tl_leak = False
            for ln in scan.splitlines():
                tm = scrub_capture.TIMELINE_LINE.match(ln)
                if tm:
                    _, kind1, arrow, mid_hex, _, body_hex, ellipsis = tm.groups()
                    if len(body_hex) % 2 == 0:
                        tkind = "login" if kind1 == "l" else "instance"
                        tdir = "S2C" if arrow == "S>C" else "C2S"
                        tmid = int(mid_hex, 16)
                        tb = bytes.fromhex(mid_hex + body_hex)
                        if scrub_capture.is_trade_market(tkind, tdir, tmid, proto):
                            safe = 7 if len(tb) >= 7 else 2
                            if any(tb[safe:]):
                                tl_leak = True
                        elif tkind == "instance" and tdir == "S2C" and tmid == owner_id:
                            if ellipsis:
                                if any(tb[2:]) and not scrub_capture.is_blanked_wstr_prefix(tb, 2):
                                    tl_leak = True
                            elif len(tb) <= 4:
                                if any(tb[2:]):
                                    tl_leak = True
                            else:
                                parsed = scrub_capture.wstr(tb, 2)
                                if any(tb[2:]) and not (parsed is not None and parsed[1] == len(tb) and not parsed[2].strip("X")):
                                    tl_leak = True
                        elif tkind == "instance" and tdir == "C2S" and tmid in (set_note_id, list_note_id):
                            is_list = tmid == list_note_id
                            if ellipsis:
                                ok_prefix = (scrub_capture.is_blanked_wstr_prefix(tb, 7, max_trailer=6)
                                             and (len(tb) <= 2 or tb[2] in (0, 1))) if is_list else scrub_capture.is_blanked_wstr_prefix(tb, 10)
                                if any(tb[2:]) and not ok_prefix:
                                    tl_leak = True
                            elif any(tb[2:]):
                                fn = scrub_capture.list_with_price if is_list else scrub_capture.set_item_note
                                try:
                                    f = fn(tb)
                                    if f and f[0][2].strip("X"):
                                        tl_leak = True
                                except scrub_capture.Bad:
                                    tl_leak = True
                        elif tkind == "instance" and tdir == "S2C" and tmid in inv_map:
                            add_inv_id = 0x00C0 if proto == "3.29" else 0x00C6
                            if ellipsis:
                                for ns, ne in scrub_capture.parse_inventory_prefix_notes(tb, is_add=(tmid == add_inv_id)):
                                    expected = (b"X\x00" * ((ne - ns + 1) // 2))[:ne - ns]
                                    if tb[ns:ne] != expected and any(tb[ns:ne]):
                                        tl_leak = True
                                        break
                            elif any(tb[2:]):
                                try:
                                    if any(txt.strip("X") for _, _, txt in inv_map[tmid](tb)):
                                        tl_leak = True
                                except scrub_capture.Bad:
                                    tl_leak = True
                        if scrub_capture.find_token_spans(tb, min_offset=2) or scrub_capture.find_account_tag_spans(tb, min_offset=2) or _RAW_PRICE_U16.search(tb):
                            tl_leak = True
                    if tl_leak:
                        break
                    continue
                for hm in scrub_capture.HEX_COLUMN.finditer(ln):
                    hx = hm.group(0)
                    if len(hx) % 2:
                        continue
                    try:
                        hb = bytes.fromhex(hx)
                    except ValueError:
                        continue
                    if scrub_capture.find_token_spans(hb, min_offset=0) or scrub_capture.find_account_tag_spans(hb, min_offset=0) or _RAW_PRICE_U16.search(hb):
                        tl_leak = True
                        break
                if tl_leak:
                    break
            if tl_leak:
                out.append(("LEAK", f"{name}: unscrubbed hex payload; run scrub_capture.py"))
    if header_path:
        if any(scrub_capture.is_structural_token(m.group().encode("ascii", errors="ignore"))
               for m in scrub_capture.TOKEN_CANDIDATE_TEXT.finditer(header_path)):
            out.append(("LEAK", "capture header path: unscrubbed token; run scrub_capture.py"))
        if any(m.group().split("#", 1)[0].strip("X") for m in scrub_capture.ACCT_TAG_TEXT.finditer(header_path)):
            out.append(("LEAK", "capture header path: unscrubbed account tag; run scrub_capture.py"))
    return out


def pii(recs, kind, texts=None, context=(), names=(), header_path=None, notes=(), protocol=None):
    """[(status, text)]: what scrub_capture.py would still change (a dry run), independent negative checks, chat
    records without their scrub mark, and names/notes learned from the capture found in the text files."""
    eff_proto = _detect_protocol(list(recs) + list(context), kind, protocol=protocol)
    s = scrub_capture.Scrubber(protocol=eff_proto)
    for n in names:
        s.learn(n)
    for note in notes:
        s.learn_note(note)
    s.kind = dict(kind)   # the whole session's connection kinds (same rule as Scrubber._kind)
    changed = s.scrub_all(copy.deepcopy(recs), [r for r in context if "slim" not in r])
    out = []
    for rule, n in sorted(changed.items()):
        if n:
            out.append(("LEAK", f"identifiable info not scrubbed ({rule}): {n} records; run scrub_capture.py"))
    out.extend(_independent_leaks(recs, kind, texts, header_path=header_path, protocol=eff_proto))
    chat = [r for r in recs if kind.get(r["conn"]) == "instance" and not scrub_capture.is_valid_redacted(r, bytes.fromhex(r["hex"]))
            and len(r["hex"]) >= 4 and (r["dir"], int(r["hex"][:4], 16)) in (("C2S", 0x0015), ("S2C", 0x0017))]
    bad = [r for r in chat if "scrubbed" not in r]
    if bad:
        out.append(("LEAK", f"chat: {len(bad)} records not scrubbed"))
    # a character list that kept its names, said by name (the dry run above also flags it, as a scrub rule)
    chars = [r for r in recs if kind.get(r["conn"]) == "login" and r["dir"] == "S2C"
             and not scrub_capture.is_valid_redacted(r, bytes.fromhex(r["hex"]))
             and len(r["hex"]) >= 4 and scrub_capture.is_char_list(int(r["hex"][:4], 16), len(r["hex"]) // 2)
             and int(r["hex"][4:6] or "0", 16) > 0]
    bad = [r for r in chars if "scrubbed" not in r]
    if bad:
        out.append(("LEAK", f"character list: {len(bad)} records not scrubbed"))
    for name, text in (texts or {}).items():
        scan = scrub_capture.marker_text(text) if name.endswith(".markers.txt") else text
        hits = {n for _, _, n in scrub_capture.text_hits(scan, s.names, s.notes)}
        if hits:
            out.append(("LEAK", f"{name}: {len(hits)} names or notes learned from the capture; run scrub_capture.py"))
        if (name.endswith(scrub_capture.LOCAL) or name.endswith(".markers.txt")) and scrub_capture.local_hits(scan):
            out.append(("LEAK", f"{name}: this PC's home folder or user name; run scrub_capture.py"))
    if header_path:
        if scrub_capture.text_hits(header_path, s.names, s.notes):
            out.append(("LEAK", "capture header path: name learned from the capture; run scrub_capture.py"))
        if scrub_capture.local_hits(header_path):
            out.append(("LEAK", "capture header path: this PC's home folder or user name; run scrub_capture.py"))
    if not out:
        n = sum("scrubbed" in r for r in recs)
        out.append(("OK", f"identifiable info scrubbed ({n} records, {len(chat)} chat)"))
    return out


def check(recs, texts=None, context=(), names=(), total=None, header_path=None, notes=(), protocol=None):
    """[(status, text)] for the records of one capture, or of one part of a session (run.py --rotate-file) with the
    session's other parts as context: connection kinds and the "recorded yet" checks (WAIT) use the whole session;
    redaction and scrubbing (LEAK) checks look only at this part's records."""
    mine = {r["seq"] for r in recs}
    n_part = len(recs)
    recs = sorted(list(recs) + list(context), key=lambda r: r["seq"])
    mid = lambda r: int(r["hex"][:4], 16) if len(r["hex"]) >= 4 else None
    red = lambda r: scrub_capture.is_valid_redacted(r, bytes.fromhex(r["hex"]))
    kind = {}
    for r in recs:
        if r["dir"] == "C2S" and r["conn"] not in kind:
            m = mid(r)
            kind[r["conn"]] = OPENERS.get(m, "?") if r.get("framed") == ("send" if m == 0x000F else "flush") else "?"
    login = [r for r in recs if kind.get(r["conn"]) == "login"]
    inst = [r for r in recs if kind.get(r["conn"]) == "instance"]
    out = []

    def need(cond, ok, wait):
        out.append(("OK", ok) if cond else ("WAIT", wait))

    def secret(rows, what):
        rows = [r for r in rows if r["seq"] in mine]
        bad = [r for r in rows if not red(r)]
        if bad:
            out.append(("LEAK", f"{what}: {len(bad)} not redacted"))
        elif rows:
            out.append(("OK", f"{what}: {len(rows)} redacted"))

    if context:
        need(n_part, f"{n_part} messages recorded in this part ({total or len(recs)} in the session)", "no messages in this part")
    else:
        need(recs, f"{len(recs)} messages recorded", "no messages yet (start the game / log in)")
    need(login, "login connection recorded", "no login connection yet (log in)")
    need(inst, "game (instance) connection recorded", "no game connection yet (pick your character)")
    if inst:
        need(any(r["dir"] == "S2C" for r in inst) and any(r["dir"] == "C2S" and mid(r) not in (0x000E, 0x000F) and not red(r)
                                                           for r in inst),
             "game traffic recorded both ways", "game traffic not seen both ways yet (walk a few steps)")
    # The secrets (README.md, Redaction).
    secret([r for r in login if r["dir"] == "C2S"], "login: everything the client sent (password, token)")
    rows = [r for r in login if r["dir"] == "S2C" and mid(r) == 0x0004]
    if login:
        need(rows, "login result 0x0004 seen", "login result 0x0004 not seen yet")
    secret(rows, "login result 0x0004")
    # The instance ticket and key: the login connection's last message before a game connection opens, whatever its id
    # (0x0014 on older or emulated servers, 0x0016 on the official client: first official capture, 2026-12-09).
    for o in [r for r in inst if r["dir"] == "C2S" and mid(r) == 0x000F][:1]:   # later ones follow a 0x0027 zone change
        prev = [r for r in login if r["dir"] == "S2C" and r["seq"] < o["seq"]]
        if prev:
            secret([prev[-1]], f"instance ticket 0x{mid(prev[-1]):04x} (last login message before game connection {o['conn']})")
    secret([r for r in login if r["dir"] == "S2C" and mid(r) in (0x0014, 0x0016)], "instance ticket 0x0014/0x0016")
    for m, what in ((0x000F, "game hello"), (0x000E, "game key")):
        secret([r for r in inst if r["dir"] == "C2S" and mid(r) == m], f"{what} 0x{m:04x}")
    z = [r for r in recs if r["dir"] == "S2C" and mid(r) == 0x0027]
    secret(z, "zone-change ticket 0x0027")
    if inst and len({r["conn"] for r in inst}) > 1:
        need(z, "zone change recorded", "a second game connection without a 0x0027 before it")
    else:
        out.append(("WAIT", "no zone change yet (change area once)"))
    eff_proto = _detect_protocol(recs, kind, protocol=protocol)
    return out + pii([r for r in recs if r["seq"] in mine], kind, texts, [r for r in recs if r["seq"] not in mine],
                     names, header_path=header_path, notes=notes, protocol=eff_proto)


def slim(path, scrubber, count):
    """The records of the session's other parts (run.py --rotate-file) that check() looks at, cut to id, direction,
    connection and redaction, learning their names and notes on the way."""
    seen = set()
    parts = scrub_capture.session_parts(path)
    if scrubber.protocol is None:
        for p in parts:
            proto = scrub_capture.protocol_for_header(scrub_capture.header(p))
            if proto is not None:
                scrubber.protocol = proto
                break
    for p in parts:   # in part order: connection kinds come from each one's first record
        for r in scrub_capture.records(p):
            b = bytearray.fromhex(r["hex"])
            kind = scrubber._kind(r, b)
            if p == path:
                continue
            count[0] += 1
            if not scrub_capture.is_valid_redacted(r, b) and len(b) >= 2:
                scrubber._fields(r, b)
            m = int(r["hex"][:4], 16) if len(r["hex"]) >= 4 else None
            plain = (r["conn"], r["dir"], scrub_capture.is_valid_redacted(r, b) or m in (0x000E, 0x000F))
            if kind == "login" or m in (0x000E, 0x000F, 0x0027) or (r["conn"], r["dir"]) not in seen or plain not in seen:
                seen |= {(r["conn"], r["dir"]), plain}
                yield {f: r[f] for f in ("seq", "conn", "dir", "framed", "kept") if f in r} | {"hex": r["hex"][:8], "slim": 1}


def check_path(path, recording=False):
    """check() on one capture file (one part), with its session's other parts and its sibling text files.
    recording: the session is still recording, so its .markers.txt (scrubbed at the stop) is not checked yet."""
    path = Path(path)
    recs = scrub_capture.read(path)   # only the last line may be half written (still recording)
    head = scrub_capture.header(path)
    proto = scrub_capture.protocol_for_header(head)
    # the session's other parts (run.py --rotate-file): connection kinds and the "recorded yet" checks span them
    s = scrub_capture.Scrubber(protocol=proto)
    n = [len(recs)]   # the session's records, counted while streaming the other parts
    context = list(slim(path, s, n))
    stem = str(path.with_suffix(""))
    texts = {Path(stem + e).name: Path(stem + e).read_text(encoding="utf-8", errors="replace")
             for e in scrub_capture.SIBLINGS if Path(stem + e).is_file() and not (recording and e == ".markers.txt")}
    hp = head.get("path") if isinstance(head, dict) and isinstance(head.get("path"), str) else None
    return [client(head)] + check(recs, texts, context, s.names, n[0], header_path=hp, notes=s.notes, protocol=s.protocol)


def client(build):
    """(status, text) for the client build in a capture's header: a verified build (listed, or not newer than the
    newest listed), else UNVERIFIED (its scrubbing was never checked on that build, so the checks below can't vouch
    for it). No header: a capture from before the version check, so a past build."""
    if build is None:
        return "OK", "no client build in the capture header (recorded before the version check: a past build)"
    try:
        entries = client_version.load()
    except client_version.BadList as exc:   # the leak checks don't need the list: they still run
        return "NOLIST", f"{exc}: the client build can't be checked; get a fresh copy of the recorder"
    try:
        e = client_version.verify(build, entries)
    except client_version.NotVerified:
        return "UNVERIFIED", (f"client build not verified ({client_version.why(build, entries)}): "
                              f"{client_version.describe(build)}; {client_version.HINT}")
    if e["game_version"] is None:
        return "OK", (f"client build not newer than verified {e['not_newer_than']} "
                      f"({client_version.describe(build)})")
    return "OK", f"client build verified: {e['game_version']} ({client_version.describe(build)})"


STATUSES = ["OK", "LEAK", "WAIT", "UNVERIFIED", "NOLIST"]   # by status() code


def status(res):
    statuses = {s for s, _ in res}
    for code in (1, 4, 3, 2):   # LEAK first: the leak checks run even without verified-versions.json
        if STATUSES[code] in statuses:
            return code
    return 0


def main():
    args = sys.argv[1:]
    path = next((a for a in args if a != "--recording"), None)
    if path is None:
        sys.exit(__doc__)
    res = check_path(path, recording="--recording" in args)
    for st, text in res:
        print(f"{st:4}  {text}")
    return status(res)


if __name__ == "__main__":
    sys.exit(main())
