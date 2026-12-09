"""Check record-all.js's hook signatures against a client executable on disk, without running it.

    python capture_sigs.py "<Steam library>/steamapps/common/Path of Exile/PathOfExileSteam.exe"

Reads the SIGS block of frida/record-all.js, scans the file's .text and prints, per signature, the number of
matches (record-all.js needs exactly 1), the hook VA and the struct offsets read from the matched instructions. Exit
code 1 when any signature does not match exactly once. README.md, "A new client build", says what to do then.
"""
import json
import re
import sys
from pathlib import Path

import pefile

JS = Path(__file__).resolve().parent / "frida" / "record-all.js"


def load_sigs():
    src = JS.read_text(encoding="utf-8")
    block = re.search(r"/\*SIGS\*/\s*const SIGS = (\{.*?\});\s*/\*END\*/", src, re.S)
    if not block:
        raise SystemExit(f"no /*SIGS*/ block in {JS}")
    return json.loads(block.group(1))


def to_regex(pattern):
    return re.compile(b"".join(b"." if t == "??" else re.escape(bytes([int(t, 16)])) for t in pattern.split()), re.S)


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    pe = pefile.PE(sys.argv[1], fast_load=True)
    text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    data, va0 = text.get_data(), pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
    print(f"{sys.argv[1]}: link time 0x{pe.FILE_HEADER.TimeDateStamp:08x}")
    bad = 0
    for name, sig in load_sigs().items():
        hits = [m.start() for m in to_regex(sig["pattern"]).finditer(data)]
        line = f"{name:12} {len(hits)} match(es)"
        if len(hits) == 1:
            at = hits[0]
            fields = {f: hex(int.from_bytes(data[at + o:at + o + 4], "little")) for f, o in sig["fields"].items()}
            line += f"  at 0x{va0 + at:x}  hook 0x{va0 + at + sig['hook']:x}  {fields}"
            # As record-all.js: a hook before the match must be on a known instruction start.
            hook = at + sig["hook"]
            if "prologue" in sig and not any(to_regex(p).match(data, hook) for p in sig["prologue"]):
                bad += 1
                line += f"  UNKNOWN BYTES AT HOOK: {data[hook:hook + 15].hex(' ')}"
            # As record-all.js: the pattern's other uses of a field must have the same offset.
            for f, offs in sig.get("same", {}).items():
                seen = {hex(int.from_bytes(data[at + o:at + o + 4], "little")) for o in offs}
                if seen != {fields[f]}:
                    bad += 1
                    line += f"  {f} OFFSETS DIFFER: {sorted(seen)}"
        else:
            bad += 1
        print(line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
