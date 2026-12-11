"""Compare a record-all.js capture with an emulator server's own packet traces of the same session, byte for byte.

    python capture_compare.py logs/cap.jsonl --gateway logs/live-gateway.log --auth logs/live-auth.log

For a server you run yourself. The logs need lines `[packets] <peer> <= 0xID ...`, `[packets] <peer> <= chunk ...` and
`[packets] <peer> => wire ...` with the payload hex (see the regexes below):
- Gateway: every client → server message ([packets] ... <= 0xID, compared one by one) and every socket write's
  plaintext ([packets] ... => wire, compared with the capture's server → client messages as one byte stream), after
  the plaintext opening (0x000f, 0x000e; 0x0011), which the Gateway logs decoded.
- Auth: the decrypted client → server bytes per read (chunks; compared as one byte stream) and every server → client
  message (compared one by one).
Connections are paired in order of first appearance: the capture's login ones with the Auth log's peers, its instance
ones with the Gateway log's. Record with --no-redact, or the redacted messages fail. Exit code 1 on any difference.
"""
import argparse
import json
import re
import sys
from pathlib import Path

LINE = re.compile(r"\[packets\] (\S+) (=>|<=) (0x[0-9a-fA-F]{4}|chunk|wire) (\d+) B: ([0-9A-Fa-f]*)")
# The instance connection's plaintext opening, before the ciphers: the Gateway logs it decoded ("opening: ticket=..."
# and "=> 0x0011 (start encryption)"), not as [packets] lines.
INSTANCE_OPENING = {"C2S": 2, "S2C": 1}   # 0x000f + 0x000e; 0x0011


def server_log(path):
    """{peer: {'S2C': [...], 'C2S': [...], 'wire': [...]}} in order of first appearance. 'S2C' has the per-message
    lines (Game_TRACE=packets; Auth: wire), 'wire' the Gateway's socket writes (Game_TRACE=wire)."""
    peers = {}
    if path is None:
        return peers
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = LINE.search(line)
        if not m:
            continue
        peer, arrow, what, n, hexs = m.groups()
        data = bytes.fromhex(hexs)
        if len(data) != int(n):
            raise SystemExit(f"{path}: truncated trace line for {peer} ({len(data)} of {n} B)")
        key = "wire" if what == "wire" else "S2C" if arrow == "=>" else "C2S"
        peers.setdefault(peer, {"S2C": [], "C2S": [], "wire": []})[key].append(data)
    return peers


# A connection's last bytes may be on one side only, and only this way round: the client's last writes into a socket the
# server has already closed (C→S: the capture is longer), and the server's last writes after the client stopped reading
# (S→C: the server is longer). Such a tail is reported, not counted as a difference.
def tail_ok(label, ours, theirs, longer):
    extra = ours[len(theirs):] if longer == "capture" else theirs[len(ours):]
    shorter = theirs if longer == "capture" else ours
    if extra and (ours if longer == "capture" else theirs)[:len(shorter)] == shorter:
        print(f"  {label}: {len(extra)} more at the end in the {longer} only (connection closing)")
        return True
    return False


def same_stream(label, ours, theirs, longer):
    a, b = b"".join(ours), b"".join(theirs)
    if a == b or tail_ok(label, a, b, longer):
        return 0
    at = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    print(f"  {label} byte streams differ at {at} (capture {len(a)} B, server {len(b)} B)")
    return 1


def capture(path):
    """{conn: {'kind', 'S2C': [...], 'C2S': [...]}} in order of first appearance."""
    conns = {}
    lines = [line for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    for i, line in enumerate(lines):
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            if i < len(lines) - 1:
                raise
            print("last line incomplete (still recording?), skipped", file=sys.stderr)   # as capture_decode.py
            break
        if "client" in r:   # the header (client build)
            continue
        c = conns.setdefault(r["conn"], {"kind": None, "S2C": [], "C2S": [], "redacted": 0})
        data = bytes.fromhex(r["hex"])
        if "kept" in r:
            c["redacted"] += 1
        if r["dir"] == "C2S" and c["kind"] is None:
            opener = {(0x0002, "flush"): "login", (0x000F, "send"): "instance"}   # as record-all.js
            c["kind"] = opener.get((int.from_bytes(data[:2], "big"), r.get("framed")), "?")
        c[r["dir"]].append(data)
    return conns


def same_list(label, ours, theirs, longer):
    bad = 0
    for i, (a, b) in enumerate(zip(ours, theirs)):
        if a != b:
            bad += 1
            if bad <= 5:
                print(f"  {label} #{i}: capture 0x{a[:2].hex()} {len(a)} B vs server 0x{b[:2].hex()} {len(b)} B"
                      f"{' (same id and length, bytes differ)' if a[:2] == b[:2] and len(a) == len(b) else ''}")
    if len(ours) != len(theirs) and not (bad == 0 and tail_ok(label, ours, theirs, longer)):
        bad += 1
        print(f"  {label}: capture has {len(ours)} messages, server {len(theirs)}")
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture", type=Path)
    ap.add_argument("--gateway", type=Path, help="Gateway log with Game_TRACE=packets,client,wire")
    ap.add_argument("--auth", type=Path, help="Auth log with Game_TRACE=wire")
    args = ap.parse_args()

    conns = capture(args.capture)
    servers = {"login": list(server_log(args.auth).items()), "instance": list(server_log(args.gateway).items())}
    failures = 0
    for kind in ("login", "instance"):
        ours = [(cid, c) for cid, c in conns.items() if c["kind"] == kind]
        theirs = servers[kind]
        print(f"{kind}: {len(ours)} capture connection(s), {len(theirs)} in the server log")
        if len(ours) != len(theirs):
            failures += 1
        for (cid, c), (peer, s) in zip(ours, theirs):
            s2c, c2s = c["S2C"], c["C2S"]
            if kind == "login":
                # Auth logs every S→C message, and its C→S reads as chunks: compare those as byte streams.
                bad = (same_list(f"#{cid} S2C", s2c, s["S2C"], "server")
                       + same_stream(f"#{cid} C2S", c2s, s["C2S"], "capture"))
                how = "S2C messages, C2S byte stream"
            else:
                opening = [m[:2].hex() for m in c2s[:2] + s2c[:1]]
                if opening != ["000f", "000e", "0011"]:
                    print(f"  #{cid}: unexpected opening {opening} (want 000f, 000e then 0011)")
                    failures += 1
                s2c, c2s = s2c[INSTANCE_OPENING["S2C"]:], c2s[INSTANCE_OPENING["C2S"]:]
                if not s["wire"]:
                    print(f"  #{cid}: no '=> wire' lines for {peer}: run the Gateway with Game_TRACE=wire")
                # The socket writes, in the order the client decrypted them; the capture's message framing is the
                # client's own. Every C→S message is logged one by one (Game_TRACE=client).
                bad = (same_stream(f"#{cid} S2C", s2c, s["wire"], "server")
                       + same_list(f"#{cid} C2S", c2s, s["C2S"], "capture"))
                how = "S2C byte stream, C2S messages, after the plaintext opening"
            failures += bad
            print(f"  #{cid} <-> {peer}: S2C {len(s2c)} messages ({sum(map(len, s2c))} B), "
                  f"C2S {len(c2s)} messages ({sum(map(len, c2s))} B) [{how}]; redacted {c['redacted']}; "
                  f"{'MATCH' if not bad else 'DIFFER'}")
    # A connection without an opening: the patch server's (it logs no packets), one opened before the attach, or client
    # writes into a socket closed before the capture began. No server log covers it: listed, not compared. A login or
    # instance connection whose opening was missed still fails above (the per-kind connection counts differ).
    for cid, c in conns.items():
        if c["kind"] in ("login", "instance"):
            continue
        ids = sorted({m[:2].hex() for m in c["C2S"]})
        print(f"#{cid}: no opening, not compared: C2S {len(c['C2S'])} ({', '.join(ids)}), S2C {len(c['S2C'])}")
    print("RESULT:", "all match" if not failures else f"{failures} difference(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
