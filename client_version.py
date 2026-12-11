"""Is this client build one the recorder was verified on? (verified-versions.json; README.md, "Verified client versions")

    python client_version.py "<path>\\PathOfExileSteam.exe"     # prints the build; exit 1 if it is not verified

Reads the exe file only: it never starts the game or attaches to it. A build is its exe's SHA-256 and file version
(the official exe has no version resource: its file version is null). The hooks sit in the exe itself, so no other
file is hashed. run.py refuses to attach to a build that is not listed, record.ps1 stops before starting the
recorder, and check_capture.py flags a capture whose header names one (UNVERIFIED). There is no override: a new
build gets an entry once it was verified.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

VERIFIED = Path(__file__).resolve().parent / "verified-versions.json"
HINT = 'update the recorder or verify this version (see README.md, "Verified client versions")'
_seen = {}   # (path, size, mtime) -> identify(): run.py checks the exe before the wait and again at the attach


class NotVerified(Exception):
    pass


def identify(exe):
    """{exe, size, file_version, link_time, sha256} of an exe file. The exe's name only, never its folder (the
    header goes into the capture)."""
    p = Path(exe)
    st = p.stat()
    key = (os.path.normcase(os.path.realpath(p)), st.st_size, st.st_mtime_ns)
    if key in _seen:
        return dict(_seen[key])
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    out = {"exe": p.name, "size": st.st_size, "file_version": None, "link_time": None, "sha256": h.hexdigest()}
    import pefile   # here: check_capture.py imports this module, and only needs verify()
    try:
        pe = pefile.PE(str(p), fast_load=True)
        out["link_time"] = f"0x{pe.FILE_HEADER.TimeDateStamp:08x}"
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        for fi in getattr(pe, "VS_FIXEDFILEINFO", None) or []:
            out["file_version"] = (f"{fi.FileVersionMS >> 16}.{fi.FileVersionMS & 0xFFFF}."
                                   f"{fi.FileVersionLS >> 16}.{fi.FileVersionLS & 0xFFFF}")
    except pefile.PEFormatError:   # not a PE file: it can't match an entry anyway
        pass
    _seen[key] = out
    return dict(out)


def load(path=None):
    return json.loads(Path(path or VERIFIED).read_text(encoding="utf-8"))["verified"]


def describe(b):
    return f"{b['exe']}, file version {b.get('file_version') or 'none'}, SHA-256 {b['sha256']}"


def verify(build, entries=None):
    """The entry that verifies this build (same SHA-256 and file version), else NotVerified saying what was found and
    what is verified."""
    entries = load() if entries is None else entries
    for e in entries:
        if e["sha256"].lower() == build["sha256"].lower() and e.get("file_version") == build.get("file_version"):
            return e
    lines = [f"client build not verified for recording: {describe(build)}", "verified builds:"]
    lines += [f"  {e['game_version']}: {describe(e)} (verified {e['verified']})" for e in entries] or ["  none"]
    lines.append(HINT[0].upper() + HINT[1:] + ".")
    raise NotVerified("\n".join(lines))


def check(exe, entries=None):
    """identify() + verify(): the capture header's "client" (the build and its game version), else NotVerified."""
    build = identify(exe)
    return {"game_version": verify(build, entries)["game_version"]} | build


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    try:
        print(json.dumps(check(sys.argv[1]), indent=1))
    except NotVerified as exc:
        print(json.dumps(identify(sys.argv[1]), indent=1))   # the fields a new entry needs (README)
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
