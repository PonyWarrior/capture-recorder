"""Session summary of one capture (all its parts): logs\\capture-<t>.summary.json and a short capture-<t>.session.txt.

    python capture_summary.py logs\\capture-<t>.jsonl [--exe <client exe>] [--scrub <scrub_capture.py exit code>]

Holds: recorder start/stop (run.py's attach/detach times) and t0, the client exe (size, link time; the home folder
written as %USERPROFILE%), every hook's address and its first 16 bytes as the live client had them, compared with the
exe file's bytes at the same address (proof the right code was hooked), capture_sigs.py's result, per part the
message counts per direction and per (connection kind, id), the zone changes (S2C 0x0027) with their wall-clock
time, the OBS times (obs_sync.py), the scrub result and check_capture.py's result per part. Made from the scrubbed
files only, then scrubbed of this PC's home folder and user name; once written, check_capture.py checks it with
part 1 (a LEAK there makes the session's check LEAK, `summary_check` lists it).
Prints the session text and exits with check_capture.py's worst code (1 LEAK, 3 UNVERIFIED, 2 WAIT, 0 OK).
"""
import argparse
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
    except (AttributeError, ValueError):
        return None
    return (base + datetime.timedelta(milliseconds=ms)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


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
    out_parts, zones = [], []
    for i, p in enumerate(parts):
        by_dir, by_id = collections.Counter(), {"C2S": collections.Counter(), "S2C": collections.Counter()}
        for r in scrub_capture.records(p):
            kind = s._kind(r, bytearray.fromhex(r["hex"])) or "?"
            mid = "0x" + r["hex"][:4] if len(r["hex"]) >= 4 else "short"
            by_dir[r["dir"]] += 1
            by_id[r["dir"]][f"{kind} {mid}"] += 1
            if r["dir"] == "S2C" and mid == "0x0027" and kind == "instance":
                zones.append({"part": i + 1, "seq": r["seq"], "t": r["t"], "time": at(rec.get("t0"), r["t"])})
        res = check_capture.check_path(p)
        part = {"part": i + 1, "file": p.name, "label": labels.get(p.name, ""), "messages": sum(by_dir.values()),
                "by_direction": dict(by_dir), "by_id": {d: dict(sorted(c.items())) for d, c in by_id.items()},
                "check": check_capture.STATUSES[check_capture.status(res)], "check_lines": [f"{a} {b}" for a, b in res]}
        drop = dropped.get(p.name, last_drop if i == len(parts) - 1 else None)
        if drop is not None:
            part["sampled_out"] = drop
        out_parts.append(part)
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
        "scrub": None if scrub is None else ("ok" if scrub == 0 else f"failed (exit {scrub})"),
        # the worst part: LEAK, else UNVERIFIED, else WAIT (also: no part at all), else OK
        "check": check_capture.status([(p["check"], "") for p in out_parts] or [("WAIT", "")]),
    }
    summary["check"] = check_capture.STATUSES[summary["check"]]
    return summary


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
    try:
        sm, text = write(args.capture, args.exe, args.scrub)
    except check_capture.client_version.BadList as exc:   # as check_capture.py: nothing could be checked
        print(f"{exc}: the capture can't be checked", file=sys.stderr)
        return 4
    print(text, end="")
    return check_capture.status([(sm["check"], "")])


if __name__ == "__main__":
    sys.exit(main())
