"""Session summary of one capture (all its parts): logs\\capture-<t>.summary.json and a short capture-<t>.session.txt.

    python capture_summary.py logs\\capture-<t>.jsonl [--exe <client exe>] [--scrub <scrub_capture.py exit code>]

Holds: recorder start/stop (run.py's attach/detach times) and t0, the client exe (size, link time; the home folder
written as %USERPROFILE%), every hook's address and its first 16 bytes as the live client had them, compared with the
exe file's bytes at the same address (proof the right code was hooked), capture_sigs.py's result, per part the
message counts per direction and per (connection kind, id), the zone changes (S2C 0x0027) with their wall-clock
time, the zone index (one entry per zone visit: area hash, level, part and seq range, times, video time, markers),
the markers (record.ps1's M key, <base>.markers.txt) with their part, seq and video time, the OBS times
(obs_sync.py), the scrub result and check_capture.py's result per part. Made from the scrubbed files only, then
scrubbed of this PC's home folder and user name; once written, check_capture.py checks it with
part 1 (a LEAK there makes the session's check LEAK, `summary_check` lists it).
Prints the session text and exits with check_capture.py's worst code (1 LEAK, 4 NOLIST, 3 UNVERIFIED, 2 WAIT, 0 OK).
"""
import argparse
import bisect
import collections
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

import check_capture
import scrub_capture

HERE = Path(__file__).resolve().parent


def log_lines(path):
    out = []
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return out
    for line in text.splitlines():
        try:
            x = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(x, dict):
            out.append(x.get("payload") if x.get("type") == "send" and isinstance(x.get("payload"), dict) else x)
    return out


def at(t0, ms):
    """t0 (ISO UTC) + ms, ISO UTC with milliseconds."""
    try:
        base = datetime.datetime.fromisoformat(t0.replace("Z", "+00:00"))
        return (base + datetime.timedelta(milliseconds=ms)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (AttributeError, TypeError, ValueError, OverflowError):   # a t that isn't a number; a time near year 1 or 9999
        return None


def ms_since(t0, iso):
    """ISO UTC time - t0 (ISO UTC) in ms, as the records' t; None unless both are ISO UTC times ending in Z."""
    if not all(isinstance(x, str) and scrub_capture.ISO_TIME.fullmatch(x) for x in (t0, iso)):
        return None
    try:
        a, b = (datetime.datetime.fromisoformat(x.replace("Z", "+00:00")) for x in (t0, iso))
        return round((b - a).total_seconds() * 1000)
    except (ValueError, OverflowError):   # a day 31 in February, a year past 9999 after the offset
        return None


def area(b):
    """S2C 0x001d (the instance's area): instance id, area hash (WorldAreas.HASH16) and level (0 = the area's own
    level). Layout: id, u32 instance, u16 hash, compact wide string (u16 length), u32 seed, 4 u8, 3 flag bytes, u8 level."""
    s = scrub_capture.wstr(b, 8, strict=False) if len(b) >= 10 else None
    if s is None:
        return None
    i = s[1] + 11
    return {"instance": f"0x{b[2:6].hex()}", "area_hash": f"0x{b[6:8].hex()}",
            "level": b[i] if i < len(b) else None}


DAY_MS = 86_400_000
LABEL_MAX = 200   # record.ps1's label cap
MAX_VIDEO_MS = 2 * DAY_MS   # no OBS recording of one session is that long


def video_time(obs, ms, t0, iso=None):
    """h:mm:ss.mmm into the OBS video of a marker timestamp or t0 + ms."""
    start = next((o.get("record_start") for o in obs if o.get("obs") == "start" and o.get("record_start")), None)
    stamp = iso if t0 is None else (at(t0, ms) if ms is not None else None)
    off = ms_since(start, stamp) if start and stamp else None
    lead = ms_since(start, t0) if start and t0 is not None else 0
    # OBS starts within seconds of the recorder; a start a day off or a video time past MAX_VIDEO_MS is a damaged line
    if off is None or off < 0 or off > MAX_VIDEO_MS or lead is None or abs(lead) > DAY_MS:
        return None
    sec, msec = divmod(off, 1000)
    h, rem = divmod(sec, 3600)
    minute, sec = divmod(rem, 60)
    return f"{h}:{minute:02d}:{sec:02d}.{msec:03d}"


def markers(base, t0):
    """record.ps1's M key: <base>.markers.txt, one JSON line each ({"marker": n, "time": ISO UTC, "label": ...}),
    written at the key press; a label typed after it comes as a later line {"marker": n, "label": ...} (no time).
    Only lines in record.ps1's shape count (scrub_capture.marker_obj, as the scrub and the check read them).
    A number written twice with a time keeps its first line; a label line counts once its number has a time line."""
    out, by_n, labels = [], {}, {}
    try:
        text = Path(base + ".markers.txt").read_text(encoding="utf-8-sig", errors="replace")   # PowerShell 5 BOM
    except OSError:   # missing or unreadable (a folder, a lock): no markers, the summary goes on
        return out
    for line in text.split("\n"):   # not splitlines(): a label may hold U+2028 and other line breaks
        m = scrub_capture.marker_obj(line)   # None: not JSON, or not record.ps1's shape (duplicate or other keys, ...)
        if m is None or type(m["marker"]) is not int or m["marker"] < 1:   # not a str, 0
            continue
        label = m.get("label")
        label = label if isinstance(label, str) else ""   # record.ps1 writes strings: anything else is damage
        if "time" not in m:   # a label line, applied after the loop; record.ps1 never writes an empty one
            if label:
                labels[m["marker"]] = label
            continue
        if m["marker"] in by_n:
            continue
        time = m["time"] if isinstance(m["time"], str) and scrub_capture.ISO_TIME.fullmatch(m["time"]) else None   # as written: no other text
        t = ms_since(t0, time)
        if t is not None and not -DAY_MS <= t <= MAX_VIDEO_MS:   # a clock jump or a hand edit: not placed
            t = None
        by_n[m["marker"]] = {"marker": m["marker"], "label": label, "time": time, "t": t, "part": None, "seq": None}
        out.append(by_n[m["marker"]])
    for n, label in labels.items():
        if n in by_n:
            by_n[n]["label"] = label
    for m in out:   # record.ps1 takes 200 characters: a longer label is a hand edit
        m["label"] = m["label"][:LABEL_MAX]
    return out


def client(exe, hooks):
    """Size, link time, capture_sigs.py's verdict and the file's bytes at each hook (by RVA)."""
    out = {"exe": exe}
    try:
        out["size"] = os.path.getsize(exe)
    except OSError as exc:
        out["error"] = f"exe not readable: {exc.strerror}"
        return out
    try:
        import pefile
        pe = pefile.PE(exe, fast_load=True)
        out["link_time"] = f"0x{pe.FILE_HEADER.TimeDateStamp:08x}"
        for h in hooks.values():
            try:
                h["first_file"] = pe.get_data(int(h["hook"], 16), 16).hex(" ")
                if h.get("first"):   # recorders before 2026-12-09 didn't send them
                    h["same_as_file"] = h["first"] == h["first_file"]
            except Exception:
                h["first_file"] = None
    except ImportError:
        out["error"] = "pefile not installed: no link time, no file bytes"
    except Exception as exc:   # not a PE file
        out["error"] = f"not read as a PE file: {type(exc).__name__}"
    sigs = subprocess.run([sys.executable, str(HERE / "capture_sigs.py"), exe], capture_output=True, text=True)
    out["capture_sigs"] = {"ok": sigs.returncode == 0,
                           "lines": [x for x in (sigs.stdout + sigs.stderr).splitlines() if x.strip()][:20]}
    return out


def zone_index(visits, marks, obs, t0):
    """One entry per zone visit (instance connection with an S2C 0x001d), in time order, numbered from 1, with its
    wall-clock and video times and the markers made in it. A marker is in the last zone that started at or before
    it: one zone each, also when an old connection's late messages overlap the next zone, or during a loading."""
    out = sorted(visits, key=lambda v: v["t_start"])
    starts = [v["t_start"] for v in out]
    for n, v in enumerate(out, 1):
        v["zone"] = n
        v["time"] = at(t0, v["t_start"])
        v["video"] = video_time(obs, v["t_start"], t0)
        v["markers"] = []
    for m in marks:
        k = bisect.bisect_right(starts, m["t"]) if m["t"] is not None else 0
        m["zone"] = out[k - 1]["zone"] if k else None
        if k:
            out[k - 1]["markers"].append(m["marker"])
    for m in marks:
        m["video"] = video_time(obs, m["t"], t0, iso=m.get("time"))
    return out


def summarize(first, exe=None, scrub=None):
    first = Path(first)
    base = str(first.with_suffix(""))
    parts = scrub_capture.session_parts(first)
    events = log_lines(base + ".log")
    rec = next((e for e in events if e.get("type") == "recorder"), {})
    attached = next((e for e in events if "attached" in e), {})
    detached = next((e for e in reversed(events) if "detached" in e), {})
    hooks = {k: dict(v) for k, v in (rec.get("hooks") or {}).items()}
    labels = {}
    try:
        # utf-8-sig: record.ps1's Add-Content -Encoding utf8 (PowerShell 5) starts the file with a BOM
        for line in Path(base + ".parts.txt").read_text(encoding="utf-8-sig", errors="replace").splitlines():
            f = line.split("\t")
            if len(f) >= 3 and f[0].startswith("part "):
                labels[f[1]] = f[2]
    except FileNotFoundError:
        pass
    dropped = {e.get("finished"): e["dropped"] for e in events if e.get("rotated") and "dropped" in e}
    last_drop = next((e["dropped"] for e in reversed(events) if "samples" in e and "dropped" in e and "attached" not in e), None)
    obs = log_lines(base + ".obs.txt")
    s = scrub_capture.Scrubber()   # connection kinds only (the records are already scrubbed)
    t0 = rec.get("t0")
    marks = markers(base, t0)
    out_parts, zones, visits, cur = [], [], [], {}   # visits: one per instance 0x001d; cur: conn -> its zone
    mt = sorted({m["t"] for m in marks if m["t"] is not None})
    latest = {}   # k -> the latest (t, seq, part) record with mt[k-1] < t <= mt[k]
    for i, p in enumerate(parts):
        by_dir, by_id = collections.Counter(), {"C2S": collections.Counter(), "S2C": collections.Counter()}
        for r in scrub_capture.records(p):
            kind = s._kind(r, bytearray.fromhex(r["hex"])) or "?"
            mid = "0x" + r["hex"][:4] if len(r["hex"]) >= 4 else "short"
            by_dir[r["dir"]] += 1
            by_id[r["dir"]][f"{kind} {mid}"] += 1
            if r["dir"] == "S2C" and mid == "0x0027" and kind == "instance":
                zones.append({"part": i + 1, "seq": r["seq"], "t": r["t"], "time": at(t0, r["t"])})
            if not all(type(r.get(f)) is int and abs(r[f]) < 2 ** 53 for f in ("t", "seq", "conn")):   # damaged: counted above, no zone or marker
                continue
            # each instance S2C 0x001d starts a zone, also a second one on the same connection
            if kind == "instance" and r["dir"] == "S2C" and mid == "0x001d":
                v = cur[r["conn"]] = {"conn": r["conn"], **(area(bytes.fromhex(r["hex"])) or {}), "part": i + 1,
                                      "first_seq": r["seq"], "t_start": r["t"], "messages": 0}
                visits.append(v)
            elif kind == "instance" and r["dir"] == "C2S" and mid == "0x000f":   # an opener: no zone until its 0x001d
                cur.pop(r["conn"], None)
                v = None
            else:
                v = cur.get(r["conn"])
            if v is not None:
                v.update(last_part=i + 1, last_seq=r["seq"], t_end=max(v.get("t_end", r["t"]), r["t"]))   # t is not ordered
                v["messages"] += 1
            k = bisect.bisect_left(mt, r["t"])
            if k < len(mt) and (k not in latest or (r["t"], r["seq"]) > latest[k][:2]):
                latest[k] = (r["t"], r["seq"], i + 1)
        res = check_capture.check_path(p)
        part = {"part": i + 1, "file": p.name, "label": labels.get(p.name, ""), "messages": sum(by_dir.values()),
                "by_direction": dict(by_dir), "by_id": {d: dict(sorted(c.items())) for d, c in by_id.items()},
                "check": check_capture.STATUSES[check_capture.status(res)], "check_lines": [f"{a} {b}" for a, b in res]}
        drop = dropped.get(p.name, last_drop if i == len(parts) - 1 else None)
        if drop is not None:
            part["sampled_out"] = drop
        out_parts.append(part)
    best, carry = [], None   # best[k]: the latest record at or before marker time mt[k] (the gaps are in t order)
    for j in range(len(mt)):
        carry = latest.get(j, carry)
        best.append(carry)
    for m in marks:   # the latest record (by t, then seq) at or before the marker
        if m["t"] is not None:
            hit = best[bisect.bisect_left(mt, m["t"])]
            if hit:
                m.update(part=hit[2], seq=hit[1])
    summary = {
        "capture": Path(base).name,
        "mode": f"samples {attached['samples']}" if attached.get("samples") else "full",
        "recorder": {"start": attached.get("time"), "stop": detached.get("time"), "t0": rec.get("t0"),
                     "detach_reason": detached.get("reason"), "module": rec.get("module"),
                     "build_link_time": rec.get("build_link_time"),
                     "errors": sum(e.get("type") == "error" for e in events)},
        "client": client(exe, hooks) if exe else None,
        "hooks": hooks,
        "obs": obs,
        "parts": out_parts,
        "zone_changes": zones,
        "zones": zone_index(visits, marks, obs, t0),
        "markers": marks,
        "scrub": None if scrub is None else ("ok" if scrub == 0 else f"failed (exit {scrub})"),
        # the worst part: LEAK, else NOLIST, else UNVERIFIED, else WAIT (also: no part at all), else OK
        "check": check_capture.status([(p["check"], "") for p in out_parts] or [("WAIT", "")]),
    }
    summary["check"] = check_capture.STATUSES[summary["check"]]
    return summary


LIST_MAX = 200   # the session text lists this many zones and markers; the .summary.json has them all


def more(items):
    return [f"  ... {len(items) - LIST_MAX} more (all in the .summary.json)"] if len(items) > LIST_MAX else []


def session_text(sm):
    r, c = sm["recorder"], sm.get("client") or {}
    lines = [f"{sm['capture']}  ({sm['mode']})",
             f"recorder: {r['start']} -> {r['stop']}  (t0 {r['t0']}; {r['errors']} errors)"]
    if c:
        sigs = c.get("capture_sigs") or {}
        lines.append(f"client: {c.get('exe')}  {c.get('size')} bytes  link time {c.get('link_time')} "
                     f"(live {r['build_link_time']})  capture_sigs: {'OK' if sigs.get('ok') else 'NOT OK'}")
    for k, h in sm["hooks"].items():
        same = {True: "same as the exe", False: "DIFFERS from the exe", None: "not compared"}[h.get("same_as_file")]
        lines.append(f"hook {k:12} {h.get('hook')}  {h.get('first') or h.get('first_file')}  ({same})")
    for o in sm["obs"]:
        lines.append("obs: " + ", ".join(f"{k} {v}" for k, v in o.items()))
    for p in sm["parts"]:
        d = p["by_direction"]
        lines.append(f"part {p['part']} {p['file']}  {p['label']!r}: {p['messages']} messages "
                     f"(C2S {d.get('C2S', 0)}, S2C {d.get('S2C', 0)}, {sum(map(len, p['by_id'].values()))} ids)"
                     + (f", {p['sampled_out']} sampled out" if "sampled_out" in p else "") + f"  check {p['check']}")
        lines += [f"  {x}" for x in p["check_lines"] if not x.startswith("OK")]
    zones = sm["zone_changes"]
    lines.append(f"zone changes: {len(zones)}" + "".join(f"\n  part {z['part']} seq {z['seq']} at {z['time']}" for z in zones[:10])
                 + ("\n  ... (all in the .summary.json)" if len(zones) > 10 else ""))
    sampled = any("sampled_out" in p for p in sm["parts"])
    lines.append(f"zones: {len(sm.get('zones', []))}  (area hash = WorldAreas.HASH16; level 0 = the area's own level)"
                 + ("; in a sampled part they cover the kept records only" if sampled else ""))
    for z in sm.get("zones", [])[:LIST_MAX]:
        lines.append(f"  zone {z['zone']:3} area {z.get('area_hash')} level {z.get('level')} conn {z['conn']}  "
                     f"part {z['part']}" + (f"-{z['last_part']}" if z["last_part"] != z["part"] else "")
                     + f" seq {z['first_seq']}-{z['last_seq']}  t {z['t_start'] / 1000:.3f}-"
                     f"{z['t_end'] / 1000:.3f} s  {z['messages']} messages  at {z['time']}"
                     + (f"  video {z['video']}" if z.get("video") else "")
                     + (f"  markers {', '.join(map(str, z['markers']))}" if z["markers"] else ""))
    lines += more(sm.get("zones", []))
    for m in sm.get("markers", [])[:LIST_MAX]:
        lines.append(f"marker {m['marker']} {m['label']!r}: at {m['time']}"
                     + (f", t {m['t'] / 1000:.3f} s, part {m['part']} seq {m['seq']}" if m.get("seq") is not None else "")
                     + (f", zone {m['zone']}" if m.get("zone") else "")
                     + (f", video {m['video']}" if m.get("video") else ""))
    lines += more(sm.get("markers", []))
    lines.append(f"scrub: {sm['scrub']}   check: {sm['check']}")
    lines += [f"  LEAK  {t}" for t in sm.get("summary_check", [])]
    return "\n".join(lines) + "\n"


def write(first, exe=None, scrub=None):
    """Writes <base>.summary.json and <base>.session.txt (scrubbed of the home folder and user name); returns the
    summary and the session text."""
    sm = summarize(first, exe, scrub)
    base = str(Path(first).with_suffix(""))
    for again in (False, True):
        text = scrub_capture.scrub_local(session_text(sm))
        Path(base + ".summary.json").write_text(scrub_capture.scrub_local(json.dumps(sm, indent=1)) + "\n",
                                                encoding="utf-8")
        Path(base + ".session.txt").write_text(text, encoding="utf-8")
        if again:
            break
        # part 1 was checked before these files existed: check them now (they are its sibling text files)
        leaks = [t for s, t in check_capture.check_path(first)
                 if s == "LEAK" and any(e in t for e in scrub_capture.LOCAL)]
        if not leaks:
            break
        sm["check"] = "LEAK"
        sm["summary_check"] = leaks
    return sm, text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture", help="the session's first part, logs\\capture-<t>.jsonl")
    ap.add_argument("--exe", help="the client exe that was recorded")
    ap.add_argument("--scrub", type=int, help="scrub_capture.py's exit code, to record")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):   # a typed label the console code page lacks must not crash the print
        sys.stdout.reconfigure(errors="backslashreplace")
    sm, text = write(args.capture, args.exe, args.scrub)
    print(text, end="")
    return check_capture.status([(sm["check"], "")])


if __name__ == "__main__":
    sys.exit(main())
