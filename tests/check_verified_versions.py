"""Is verified-versions.json well-formed and sorted? (CI runs this; docs/new-game-version.md says what an entry is.)

    python tests/check_verified_versions.py [path]

Prints each problem and exits 1, else prints "verified-versions.json OK" and exits 0. Standard library only.
"""
import datetime
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import client_version  # noqa: E402

KEYS = {"game_version", "exe", "file_version", "size", "link_time", "sha256", "verified", "redacted", "scrubbed"}
CONNS = {"login C2S", "login S2C", "instance C2S", "instance S2C"}
ID = re.compile(r"0x[0-9a-f]{4}")


def problems(data):
    if not isinstance(data, dict) or not isinstance(data.get("about"), str) or not isinstance(data.get("verified"), list):
        return ['top level must be {"about": "...", "verified": [...]}']
    if not data["verified"]:
        return ["no verified builds"]
    out = []
    for i, e in enumerate(data["verified"]):
        at = f"entry {i} ({e.get('game_version', '?') if isinstance(e, dict) else '?'})"
        if not isinstance(e, dict):
            out.append(f"{at}: not an object")
            continue
        if set(e) != KEYS:
            out.append(f"{at}: keys must be exactly {sorted(KEYS)}; missing {sorted(KEYS - set(e))}, "
                       f"unknown {sorted(set(e) - KEYS)}")
            continue
        if not isinstance(e["game_version"], str) or not e["game_version"].strip():
            out.append(f"{at}: game_version must be a non-empty string")
        if e["exe"] not in client_version.GAME_EXES:
            out.append(f"{at}: exe must be one of {client_version.GAME_EXES}")
        if e["file_version"] is not None and (not isinstance(e["file_version"], str)
                                              or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", e["file_version"])):
            out.append(f"{at}: file_version must be null or a.b.c.d")
        if type(e["size"]) is not int or e["size"] <= 0:
            out.append(f"{at}: size must be a positive integer")
        if (not isinstance(e["link_time"], str) or not re.fullmatch(r"0x[0-9a-f]{8}", e["link_time"])
                or int(e["link_time"], 16) == 0):
            out.append(f"{at}: link_time must be 0x and 8 lowercase hex digits (non-zero)")
        if not isinstance(e["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", e["sha256"]):
            out.append(f"{at}: sha256 must be 64 lowercase hex digits")
        try:
            ok = (isinstance(e["verified"], str) and bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", e["verified"]))
                  and bool(datetime.date.fromisoformat(e["verified"])))
        except ValueError:
            ok = False
        if not ok:
            out.append(f"{at}: verified must be a date, YYYY-MM-DD")
        for field in ("redacted", "scrubbed"):
            ids = e[field]
            if not isinstance(ids, dict) or not ids or not set(ids) <= CONNS:
                out.append(f"{at}: {field} must be an object with keys from {sorted(CONNS)}")
                continue
            for conn, v in ids.items():
                if v == "all":
                    continue
                if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v):
                    out.append(f'{at}: {field} "{conn}" must be "all" or a non-empty list of ids')
                    continue
                bad = [x for x in v if x.lower().startswith("0x") and not ID.fullmatch(x)]
                if bad:
                    out.append(f'{at}: {field} "{conn}": ids must be 0x and 4 lowercase hex digits: {bad}')
    if out:
        return out
    entries = data["verified"]
    builds = [(e["sha256"], e["file_version"]) for e in entries]
    if len(set(builds)) != len(builds):
        out.append("a build (sha256, file_version) is listed twice")
    links = [int(e["link_time"], 16) for e in entries]
    if any(b <= a for a, b in zip(links, links[1:])):
        out.append("entries must be sorted by link_time, oldest first, newest last, each newer than the one before: "
                   + ", ".join(f"{e['game_version']} {e['link_time']}" for e in entries))
    # the newest link_time is how far the version gate accepts unlisted builds: a typo there opens it to every future
    # build, so a link_time must be real (non-zero) and not after the day the build was verified
    today = datetime.datetime.now(datetime.timezone.utc).date()
    for e, t in zip(entries, links):
        day = datetime.date.fromisoformat(e["verified"])
        if day > today + datetime.timedelta(days=1):
            out.append(f"{e['game_version']}: verified date {e['verified']} is in the future")
            continue   # its link time can't be checked against it (and 9999-12-31 + 1 day overflows)
        end = datetime.datetime.combine(day + datetime.timedelta(days=1), datetime.time(), datetime.timezone.utc)
        if t == 0:
            out.append(f"{e['game_version']}: link_time 0x00000000 is no link time")
        elif t >= end.timestamp():
            out.append(f"{e['game_version']}: link_time {e['link_time']} is after its verified date {e['verified']} "
                       "(a build can't be verified before it was built)")
    return out


def no_dupes(pairs):
    """json object_pairs_hook: a repeated key is refused (json keeps the last one, a reviewer reads the first)."""
    keys = [k for k, _ in pairs]
    dupes = sorted({k for k in keys if keys.count(k) > 1})
    if dupes:
        raise ValueError(f"duplicate key {', '.join(dupes)}")
    return dict(pairs)


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "verified-versions.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_dupes)
    except (OSError, ValueError) as exc:
        print(f"{path.name}: {exc}")
        return 1
    out = problems(data)
    for p in out:
        print(f"{path.name}: {p}")
    if not out:
        print(f"{path.name} OK")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main())
