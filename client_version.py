"""Is this client build one the recorder was verified on? (verified-versions.json; README.md, "Verified client versions")

    python client_version.py "<path>\\PathOfExileSteam.exe"     # prints the build if it is verified
    python client_version.py "<install folder>"                # the same, for the game exe in that folder
    python client_version.py --find [<exe or folder>] [--running <exe path>]...   # which exe to record (pick())

Exit codes (record.ps1 relies on them): 0 verified (or, with --find, the exe was found), 1 not verified,
2 the exe or install can't be found or read, 4 verified-versions.json can't be read or is malformed (BadList; run.py
exits 4 for it too, check_capture.py reports NOLIST and still runs the leak checks).

Which install: the exe or install folder the user gives, else the game process running now, else the only install
found (Steam libraryfolders.vdf + appmanifest, standalone). Several and no way to tell: exit 2, the user picks.

Reads the exe file only: it never starts the game or attaches to it. A build is its exe's SHA-256 and file version
(the official exe has no version resource: its file version is null). The hooks sit in the exe itself, so no other
file is hashed. Listed builds and builds not newer than the newest listed one (by PE link time) are accepted: the
check is for future releases. run.py refuses to attach to a newer, unlisted build, record.ps1 stops before starting
the recorder, and check_capture.py flags a capture whose header names one (UNVERIFIED). There is no override: a new
build gets an entry once it was verified.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

VERIFIED = Path(__file__).resolve().parent / "verified-versions.json"
HINT = 'update the recorder or verify this version (see README.md, "Verified client versions")'
_seen = {}   # (path, size, mtime) -> identify(): run.py checks the exe before the wait and again at the attach


GAME_EXES = ("PathOfExileSteam.exe", "PathOfExile.exe")   # Steam, standalone
STEAM_APP = "238960"


class NotVerified(Exception):
    pass


class NoInstall(Exception):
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
    pe = None
    try:
        pe = pefile.PE(str(p), fast_load=True)
        ts = pe.FILE_HEADER.TimeDateStamp
        out["link_time"] = f"0x{ts:08x}" if ts else None
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        for fi in getattr(pe, "VS_FIXEDFILEINFO", None) or []:
            out["file_version"] = (f"{fi.FileVersionMS >> 16}.{fi.FileVersionMS & 0xFFFF}."
                                   f"{fi.FileVersionLS >> 16}.{fi.FileVersionLS & 0xFFFF}")
    except pefile.PEFormatError:   # not a PE file: it can't match an entry anyway
        pass
    finally:
        if pe is not None:
            pe.close()
    _seen[key] = out
    return dict(out)


class BadList(Exception):   # verified-versions.json can't be read or is malformed: the recorder's file, not the exe
    pass


def load(path=None):
    """The verified entries, else BadList "verified-versions.json: <why>"."""
    p = Path(path or VERIFIED)
    keys = ("game_version", "sha256", "verified")
    try:
        entries = json.loads(p.read_text(encoding="utf-8"))["verified"]
        if not isinstance(entries, list) or not all(isinstance(e, dict) and all(isinstance(e.get(k), str) and e[k]
                                                                                for k in keys) for e in entries):
            raise ValueError(f"every entry of \"verified\" needs {', '.join(keys)}")
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise BadList(f"{p.name}: {exc}") from None
    return entries


def describe(b):
    if not isinstance(b, dict):
        return f"invalid client header ({type(b).__name__})"
    return (f"{b.get('exe') or 'unknown'}, file version {b.get('file_version') or 'none'}, "
            f"link time {b.get('link_time') or 'none'}, SHA-256 {b.get('sha256') or 'none'}")


def link(b):
    if not isinstance(b, dict):
        return None
    raw = b.get("link_time")
    if not isinstance(raw, str):
        return None
    try:
        val = int(raw, 16)
    except ValueError:
        return None
    return val if 0 < val <= 0xFFFFFFFF else None


def valid(build):   # identify() always writes 64 hex digits: anything else is a damaged header
    return isinstance(build, dict) and isinstance(build.get("sha256"), str) and bool(
        re.fullmatch(r"[0-9a-fA-F]{64}", build["sha256"]))


def newest(entries):
    return max((e for e in entries if link(e) is not None), key=link, default=None)


def why(build, entries=None):
    """Why verify() refused a build that isn't listed: only a build with a SHA-256 and a link time can be compared,
    and only with a verified build that has a link time."""
    if not valid(build):
        return "invalid build info"
    if link(build) is None:
        return "no link time, so it can't be compared with the verified builds"
    if entries is not None and newest(entries) is None:
        return "no verified build has a link time to compare with"
    return "newer than every verified build"


def verify(build, entries=None):
    """The entry that verifies this build (same SHA-256 and file version), else, for a build not newer than the newest
    verified one (PE link time: the official exe has no version resource), {"game_version": None, "not_newer_than":
    that entry's game version}: current and past builds count as verified, only newer ones need a check. Else
    NotVerified saying what was found and what is verified."""
    entries = load() if entries is None else entries
    top = newest(entries)
    if valid(build):   # no SHA-256: invalid, even with a past link time
        for e in entries:
            if e["sha256"].lower() == build["sha256"].lower() and e.get("file_version") == build.get("file_version"):
                return e
        if top and link(build) is not None and link(build) <= link(top):
            return {"game_version": None, "not_newer_than": top["game_version"]}
    lines = [f"client build not verified for recording ({why(build, entries)}): {describe(build)}",
             "verified builds:"]
    lines += [f"  {e['game_version']}: {describe(e)} (verified {e['verified']})" for e in entries] or ["  none"]
    lines.append(HINT[0].upper() + HINT[1:] + ".")
    raise NotVerified("\n".join(lines))


def check(exe, entries=None):
    """identify() + verify(): the capture header's "client" (the build, its game version if listed, else which
    verified build it is not newer than), else NotVerified."""
    build = identify(exe)
    e = verify(build, entries)
    return {k: e[k] for k in ("game_version", "not_newer_than") if k in e} | build


def game_exe(path):
    """The game exe the user gave: the exe itself, or its install folder (holding exactly one of GAME_EXES)."""
    p = Path(path)
    if p.is_dir():
        found = [p / n for n in GAME_EXES if (p / n).is_file()]
        if len(found) != 1:
            raise NoInstall(f"{p}: {'more than one' if found else 'no'} game exe ({', '.join(GAME_EXES)}) in this "
                            "folder: give the exe itself")
        return os.path.abspath(found[0])
    if not p.is_file():
        raise NoInstall(f"{p}: no such exe or install folder")
    return str(p)


def steam_libraries():
    """Steam's library folders: its own folder (registry) and those in steamapps/libraryfolders.vdf."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam") as k:
            steam = winreg.QueryValueEx(k, "SteamPath")[0]
    except (ImportError, OSError):
        return []
    libs = [steam]
    vdf = Path(steam) / "steamapps" / "libraryfolders.vdf"
    if vdf.is_file():
        libs += [m.replace("\\\\", "\\") for m in
                 re.findall(r'"path"\s+"([^"]+)"', vdf.read_text(encoding="utf-8", errors="replace"), re.I)]
    return libs


def installs(libraries=None, standalone=None):
    """The game's installs on this machine: Steam libraries with its appmanifest (its installdir), then the
    standalone install folders. Each exe once (links and junctions resolved)."""
    found = []
    for lib in steam_libraries() if libraries is None else libraries:
        acf = Path(lib) / "steamapps" / f"appmanifest_{STEAM_APP}.acf"
        if acf.is_file():
            m = re.search(r'"installdir"\s+"([^"]+)"', acf.read_text(encoding="utf-8", errors="replace"), re.I)
            found.append(Path(lib) / "steamapps" / "common" / (m.group(1) if m else "Path of Exile") / GAME_EXES[0])
    if standalone is None:
        standalone = [Path(d) / "Grinding Gear Games" / "Path of Exile"
                      for d in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")) if d]
    found += [Path(d) / GAME_EXES[1] for d in standalone]
    return unique(str(p) for p in found if p.is_file())


def unique(paths):
    seen, out = set(), []
    for p in paths:
        key = os.path.normcase(os.path.realpath(p))
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def pick(given=None, running=(), libraries=None, standalone=None):
    """The exe of the install to record: the one the user gave (exe or install folder), else the game running now
    (the build that will be recorded), else the only install found. Several and no way to tell: NoInstall, never a
    guess."""
    if given:
        return game_exe(given)
    procs = unique(p for p in running if p)
    if len(procs) == 1:
        return procs[0]
    ask = "give the exe or install folder to record (record.ps1 -Exe, run.py <exe or folder>)"
    if procs:
        raise NoInstall("the game runs from several installs:\n" + "".join(f"  {p}\n" for p in procs) + ask)
    found = installs(libraries, standalone)
    if len(found) == 1:
        return found[0]
    if found:
        raise NoInstall("several installs of the game found:\n" + "".join(f"  {p}\n" for p in found) + ask)
    raise NoInstall("no install of the game found (Steam libraries, standalone): " + ask)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("exe", nargs="?", help="the game exe or its install folder")
    ap.add_argument("--find", action="store_true", help="print the exe to record (pick()) instead of checking it")
    ap.add_argument("--running", action="append", default=[], help="the exe path of a running game process")
    args = ap.parse_args()
    try:
        exe = pick(args.exe, args.running) if args.find or not args.exe else game_exe(args.exe)
    except NoInstall as exc:
        print(exc, file=sys.stderr)
        return 2
    if args.find:
        print(exe)
        return 0
    try:
        entries = load()
    except BadList as exc:
        print(exc, file=sys.stderr)
        return 4
    try:
        print(json.dumps(check(exe, entries) | {"path": exe}, indent=1))
    except NotVerified as exc:
        print(json.dumps(identify(exe) | {"path": exe}, indent=1))   # the fields a new entry needs (README)
        print(exc, file=sys.stderr)
        return 1
    except Exception as exc:   # the exe couldn't be read (OSError, a broken PE): fails closed
        print(f"{exe}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
