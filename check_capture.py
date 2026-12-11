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
import sys
from pathlib import Path

import client_version
import scrub_capture

OPENERS = {0x0002: "login", 0x000F: "instance"}   # as capture_decode.py


def pii(recs, kind, texts=None, context=(), names=(), header_path=None):
    """[(status, text)]: what scrub_capture.py would still change (a dry run), chat records without their scrub mark,
    and names learned from the capture found in the text files (texts: {file name: content}). names: already learned
    from the session's other parts (main() streams them; their records then come as slim context)."""
    s = scrub_capture.Scrubber()
    for n in names:
        s.learn(n)
    s.kind = dict(kind)   # the whole session's connection kinds (same rule as Scrubber._kind)
    changed = s.scrub_all(copy.deepcopy(recs), [r for r in context if "slim" not in r])
    out = []
    for rule, n in sorted(changed.items()):
        if n:
            out.append(("LEAK", f"identifiable info not scrubbed ({rule}): {n} records; run scrub_capture.py"))
    chat = [r for r in recs if kind.get(r["conn"]) == "instance" and "kept" not in r and len(r["hex"]) >= 4
            and (r["dir"], int(r["hex"][:4], 16)) in (("C2S", 0x0015), ("S2C", 0x0017))]
    bad = [r for r in chat if "scrubbed" not in r]
    if bad:
        out.append(("LEAK", f"chat: {len(bad)} records not scrubbed"))
    # a character list that kept its names, said by name (the dry run above also flags it, as a scrub rule)
    chars = [r for r in recs if kind.get(r["conn"]) == "login" and r["dir"] == "S2C" and "kept" not in r
             and len(r["hex"]) >= 4 and scrub_capture.is_char_list(int(r["hex"][:4], 16), len(r["hex"]) // 2)
             and int(r["hex"][4:6] or "0", 16) > 0]
    bad = [r for r in chars if "scrubbed" not in r]
    if bad:
        out.append(("LEAK", f"character list: {len(bad)} records not scrubbed"))
    for name, text in (texts or {}).items():
        scan = scrub_capture.marker_text(text) if name.endswith(".markers.txt") else text
        hits = {n for _, _, n in scrub_capture.text_hits(scan, s.names)}
        if hits:
            out.append(("LEAK", f"{name}: {len(hits)} names learned from the capture; run scrub_capture.py"))
        if (name.endswith(scrub_capture.LOCAL) or name.endswith(".markers.txt")) and scrub_capture.local_hits(scan):
            out.append(("LEAK", f"{name}: this PC's home folder or user name; run scrub_capture.py"))
    if header_path:
        if scrub_capture.text_hits(header_path, s.names):
            out.append(("LEAK", "capture header path: name learned from the capture; run scrub_capture.py"))
        if scrub_capture.local_hits(header_path):
            out.append(("LEAK", "capture header path: this PC's home folder or user name; run scrub_capture.py"))
    if not out:
        n = sum("scrubbed" in r for r in recs)
        out.append(("OK", f"identifiable info scrubbed ({n} records, {len(chat)} chat)"))
    return out


def check(recs, texts=None, context=(), names=(), total=None, header_path=None):
    """[(status, text)] for the records of one capture, or of one part of a session (run.py --rotate-file) with the
    session's other parts as context: connection kinds and the "recorded yet" checks (WAIT) use the whole session;
    redaction and scrubbing (LEAK) checks look only at this part's records."""
    mine = {r["seq"] for r in recs}
    n_part = len(recs)
    recs = sorted(list(recs) + list(context), key=lambda r: r["seq"])
    mid = lambda r: int(r["hex"][:4], 16) if len(r["hex"]) >= 4 else None
    red = lambda r: "kept" in r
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
    return out + pii([r for r in recs if r["seq"] in mine], kind, texts, [r for r in recs if r["seq"] not in mine],
                     names, header_path=header_path)


def slim(path, scrubber, count):
    """The records of the session's other parts (run.py --rotate-file) that check() looks at, cut to id, direction,
    connection and redaction, learning their names on the way: a session can be GBs, only the checked part (path) is
    held in full. Kept: every login connection record, openers, keys and zone changes, and per connection and direction
    the first record and the first plain one (connection kind, "traffic both ways")."""
    seen = set()
    for p in scrub_capture.session_parts(path):   # in part order: connection kinds come from each one's first record
        for r in scrub_capture.records(p):
            b = bytearray.fromhex(r["hex"])
            kind = scrubber._kind(r, b)
            if p == path:
                continue
            count[0] += 1
            if "kept" not in r and len(b) >= 2:
                scrubber._fields(r, b)
            m = int(r["hex"][:4], 16) if len(r["hex"]) >= 4 else None
            plain = (r["conn"], r["dir"], "kept" in r or m in (0x000E, 0x000F))
            if kind == "login" or m in (0x000E, 0x000F, 0x0027) or (r["conn"], r["dir"]) not in seen or plain not in seen:
                seen |= {(r["conn"], r["dir"]), plain}
                yield {f: r[f] for f in ("seq", "conn", "dir", "framed", "kept") if f in r} | {"hex": r["hex"][:8], "slim": 1}


def check_path(path, recording=False):
    """check() on one capture file (one part), with its session's other parts and its sibling text files.
    recording: the session is still recording, so its .markers.txt (scrubbed at the stop) is not checked yet."""
    path = Path(path)
    recs = scrub_capture.read(path)   # only the last line may be half written (still recording)
    # the session's other parts (run.py --rotate-file): connection kinds and the "recorded yet" checks span them
    s = scrub_capture.Scrubber()
    n = [len(recs)]   # the session's records, counted while streaming the other parts
    context = list(slim(path, s, n))
    stem = str(path.with_suffix(""))
    texts = {Path(stem + e).name: Path(stem + e).read_text(encoding="utf-8", errors="replace")
             for e in scrub_capture.SIBLINGS if Path(stem + e).is_file() and not (recording and e == ".markers.txt")}
    head = scrub_capture.header(path)
    hp = head.get("path") if isinstance(head, dict) and isinstance(head.get("path"), str) else None
    return [client(head)] + check(recs, texts, context, s.names, n[0], header_path=hp)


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
