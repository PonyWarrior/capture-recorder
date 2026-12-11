"""Turn a record-all.js capture (JSONL) into a readable timeline and a per-message-id summary.

    python capture_decode.py logs/cap.jsonl                 # writes logs/cap.timeline.txt, logs/cap.summary.txt
    python capture_decode.py logs/cap.jsonl --head 64 --id 0x2c2,0x1c1

Optional names (--src, else the CAPTURE_DECODE_SRC environment variable, else a path in a capture_decode.src file
next to this script): a C# source tree (e.g. an emulator server's)
whose `const ushort <Name>Id = 0x..` (and a message class's `const ushort Id = 0x..`) declarations name the ids, login
ones from paths with a `Login` folder. Without it ids are shown without names. The same constant names both directions'
ids, so a name is a hint, not proof; an id with several names lists them all. A connection is login or instance by
its first client message (0x0002 login handshake, 0x000f instance ticket).
"""
import argparse
import collections
import json
import os
import re
import sys
from pathlib import Path

_SRC_FILE = Path(__file__).with_suffix(".src")   # one line: a local path, git-ignored
SRC = (Path(os.environ["CAPTURE_DECODE_SRC"]) if os.environ.get("CAPTURE_DECODE_SRC")
       else Path(_SRC_FILE.read_text(encoding="utf-8").strip()) if _SRC_FILE.exists() else None)
OPENERS = {0x0002: "login", 0x000F: "instance"}


def load_names(src):
    """{'login'|'instance': {id: [Class.Name, ...]}} from the const ushort declarations under src."""
    names = {"login": collections.defaultdict(list), "instance": collections.defaultdict(list)}
    if src is None:
        return names
    decl = re.compile(r"const\s+ushort\s+([^;]+);", re.S)
    item = re.compile(r"(\w+)\s*=\s*(0x[0-9a-fA-F]+|\d+)\b")
    # Declarations only (line start, modifiers), not the "class 0x14..." of doc comments.
    cls = re.compile(r"^[ \t]*(?:(?:public|internal|private|protected|static|sealed|abstract|partial|readonly)\s+)*"
                     r"(?:class|struct|record(?:\s+struct)?)\s+([A-Za-z_]\w*)", re.M)
    for path in sorted(src.rglob("*.cs")):
        text = path.read_text(encoding="utf-8", errors="replace")
        kind = "login" if "Login" in path.parts else "instance"
        classes = [(m.start(), m.group(1)) for m in cls.finditer(text)]
        for d in decl.finditer(text):
            owner = next((c for at, c in reversed(classes) if at < d.start()), path.stem)
            for name, value in item.findall(d.group(1)):
                if not name.endswith("Id"):
                    continue
                label = owner if name == "Id" else f"{owner}.{name}"
                ids = names[kind][int(value, 0)]
                if label not in ids:
                    ids.append(label)
    return names


def msg_id(hexstr):
    return int(hexstr[:4], 16) if len(hexstr) >= 4 else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture", type=Path)
    ap.add_argument("--src", type=Path, default=SRC, help="C# source folder for the id names (optional)")
    ap.add_argument("--head", type=int, default=32, help="payload bytes shown per timeline line (0 = all)")
    ap.add_argument("--id", help="only these ids in the timeline, comma separated (e.g. 0x2c2,0x1c1)")
    ap.add_argument("--out", type=Path, help="output prefix (default: the capture's path without .jsonl)")
    args = ap.parse_args()

    names = load_names(args.src)
    only = {int(x, 0) for x in args.id.split(",")} if args.id else None
    lines = [line for line in args.capture.read_text(encoding="utf-8").splitlines() if line.strip()]
    try:
        last = [json.loads(lines[-1])] if lines else []
    except json.JSONDecodeError:   # read while recording: the last line may be half written
        last = []
        print("last line incomplete (still recording?), skipped", file=sys.stderr)
    recs = [r for r in [json.loads(line) for line in lines[:-1]] + last if "client" not in r]   # not the header
    recs.sort(key=lambda r: r["seq"])

    kind = {}
    for r in recs:
        if r["dir"] == "C2S" and r["conn"] not in kind:
            mid = msg_id(r["hex"])   # the recorder's rule: 0x000f through send_locked, 0x0002 outside it
            kind[r["conn"]] = OPENERS.get(mid, "?") if r.get("framed") == ("send" if mid == 0x000F else "flush") else "?"

    out = args.out or args.capture.with_suffix("")
    stats = collections.defaultdict(lambda: [0, 0, None, None])   # (kind, dir, id) -> count, bytes, min, max
    with open(f"{out}.timeline.txt", "w", encoding="utf-8") as tl:
        for r in recs:
            k, mid = kind.get(r["conn"], "?"), msg_id(r["hex"])
            s = stats[(k, r["dir"], mid)]
            s[0] += 1
            s[1] += r["len"]
            s[2] = r["len"] if s[2] is None else min(s[2], r["len"])
            s[3] = r["len"] if s[3] is None else max(s[3], r["len"])
            if only is not None and mid not in only:
                continue
            label = "/".join(names.get(k, {}).get(mid, [])) if mid is not None else ""
            body = r["hex"][4:] if args.head == 0 else r["hex"][4:4 + 2 * args.head]
            more = "…" if args.head and len(r["hex"]) - 4 > 2 * args.head else ""
            arrow = "S>C" if r["dir"] == "S2C" else "C>S"
            mid_s = f"0x{mid:04x}" if mid is not None else "------"
            frame = "" if r.get("framed", "send") == "send" else f" [{r['framed']}]"
            if "kept" in r:
                frame += " [redacted]"
            tl.write(f"{r['t'] / 1000:9.3f} #{r['conn']}{k[:1]} {arrow} {mid_s} {r['len']:6} {label}{frame}  "
                     f"{body}{more}\n")
    with open(f"{out}.summary.txt", "w", encoding="utf-8") as sm:
        sm.write(f"{args.capture}: {len(recs)} messages, connections {dict(sorted(kind.items()))}\n\n")
        sm.write("kind      dir  id      count    bytes  min    max  name\n")
        for (k, d, mid), (n, b, lo, hi) in sorted(stats.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2] or 0)):
            label = "/".join(names.get(k, {}).get(mid, []))
            mid_s = f"0x{mid:04x}" if mid is not None else "------"
            sm.write(f"{k:9} {d} {mid_s} {n:6} {b:8} {lo:4} {hi:6}  {label}\n")
    print(f"{len(recs)} messages -> {out}.timeline.txt, {out}.summary.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
