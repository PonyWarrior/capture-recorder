"""Optional OBS sync for the capture recorder: starts and stops OBS's recording with the capture, so a video lines up
with the records (README.md, "Video (OBS)"). Talks to obs-websocket v5 (OBS 28+, Tools > WebSocket Server Settings)
with a small standard-library websocket client: no dependency.

    python obs_sync.py <capture base> start          # OBS starts recording (unless it already is)
    python obs_sync.py <capture base> marker <name>  # a chapter in the video (OBS 30.2+, Hybrid MP4), else the time only
    python obs_sync.py <capture base> stop           # OBS stops, if start started it

<capture base> is logs\\capture-<time> (no extension). Each command appends one JSON line to <capture base>.obs.txt
(times ISO UTC; the video's file name only, never its folder) and prints one line. OBS not running, or no
obs-websocket: one line, exit 3, nothing written. Settings: OBS_WEBSOCKET_PASSWORD / OBS_WEBSOCKET_PORT /
OBS_WEBSOCKET_HOST, else obs.json next to this script ({"host": "127.0.0.1", "port": 4455, "password": "..."};
ignored by git), else 127.0.0.1:4455 without a password.
"""
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

CONFIG = Path(__file__).resolve().parent / "obs.json"
NOT_THERE = 3   # no OBS (or its WebSocket server is off): the launcher says so in grey
BAD_SETUP = 4   # OBS answers but the password or the settings are wrong: shown in yellow


class ObsError(Exception):
    pass


def settings(config=CONFIG):
    try:
        cfg = json.loads(Path(config).read_text(encoding="utf-8"))
    except FileNotFoundError:
        cfg = {}
    return (os.environ.get("OBS_WEBSOCKET_HOST") or cfg.get("host") or "127.0.0.1",
            int(os.environ.get("OBS_WEBSOCKET_PORT") or cfg.get("port") or 4455),
            os.environ.get("OBS_WEBSOCKET_PASSWORD") or cfg.get("password") or "")


class Obs:
    """obs-websocket v5 over a plain socket: the HTTP upgrade, masked client frames, Hello/Identify, requests."""

    def __init__(self, host, port, password, timeout=3):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buf = b""
        try:
            self._login(host, port, password)
        except BaseException:
            self.close()
            raise

    def _login(self, host, port, password):
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                           f"Sec-WebSocket-Protocol: obswebsocket.json\r\n\r\n").encode())
        head = self._until(b"\r\n\r\n").decode("latin-1")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        if not head.startswith("HTTP/1.1 101") or accept not in head:
            raise ObsError("not an obs-websocket server (no websocket upgrade)")
        hello = self.recv()
        if hello.get("op") != 0:
            raise ObsError("no Hello from obs-websocket")
        self.version = hello["d"].get("obsWebSocketVersion")
        ident = {"rpcVersion": 1, "eventSubscriptions": 0}
        auth = hello["d"].get("authentication")
        if auth:
            if not password:
                raise ObsError("obs-websocket wants a password: set OBS_WEBSOCKET_PASSWORD or obs.json")
            secret = base64.b64encode(hashlib.sha256((password + auth["salt"]).encode()).digest()).decode()
            ident["authentication"] = base64.b64encode(hashlib.sha256((secret + auth["challenge"]).encode()).digest()).decode()
        self.send({"op": 1, "d": ident})
        msg = self.recv()   # a wrong password closes the connection instead
        if msg.get("op") != 2:
            raise ObsError("obs-websocket refused the login (wrong password?)")
        self.n = 0

    def _until(self, end):
        while end not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ObsError("obs-websocket closed the connection (wrong password?)")
            self.buf += chunk
        i = self.buf.index(end) + len(end)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ObsError("obs-websocket closed the connection (wrong password?)")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _frame(self, opcode, payload):
        mask = os.urandom(4)
        n = len(payload)
        head = bytes([0x80 | opcode]) + (bytes([0x80 | n]) if n < 126 else
                                         bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536 else
                                         bytes([0x80 | 127]) + struct.pack(">Q", n))
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def send(self, obj):
        self._frame(1, json.dumps(obj).encode())

    def recv(self):
        data = b""
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            mask = self._read(4) if b1 & 0x80 else None
            payload = self._read(n)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            op = b0 & 0x0F
            if op == 8:
                raise ObsError("obs-websocket closed the connection (wrong password?)")
            if op == 9:
                self._frame(10, payload)   # pong
                continue
            if op in (0, 1, 2):
                data += payload
                if b0 & 0x80:
                    return json.loads(data)

    def request(self, kind, data=None):
        """(ok, responseData, comment). Events are not subscribed to, so the next reply with our id is the answer."""
        self.n += 1
        rid = str(self.n)
        self.send({"op": 6, "d": {"requestType": kind, "requestId": rid, "requestData": data or {}}})
        while True:
            msg = self.recv()
            if msg.get("op") == 7 and msg["d"].get("requestId") == rid:
                st = msg["d"].get("requestStatus", {})
                return bool(st.get("result")), msg["d"].get("responseData") or {}, st.get("comment") or f"code {st.get('code')}"

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t * 1000) % 1000:03d}Z"


def started_here(log):
    """Did our start command start OBS's recording? (stop never stops a recording someone else started)"""
    try:
        lines = [json.loads(x) for x in Path(log).read_text(encoding="utf-8").splitlines() if x.strip()]
    except FileNotFoundError:
        return False
    return any(x.get("obs") == "start" and x.get("started") for x in lines)


def run(cmd, base, arg=None, config=CONFIG):
    """One line of text to print, and the exit code. Writes <base>.obs.txt."""
    log = f"{base}.obs.txt"
    try:
        host, port, password = settings(config)
    except ValueError as exc:   # obs.json not JSON, or a port that isn't a number
        return f"OBS: bad settings ({exc}): no video sync", BAD_SETUP
    try:
        obs = Obs(host, port, password)
    except OSError:
        return f"OBS: not running, or its WebSocket server is off ({host}:{port}): no video sync", NOT_THERE
    except ObsError as exc:
        return f"OBS: {exc}: no video sync", BAD_SETUP
    line = {"obs": cmd, "time": iso(time.time()), "obs_websocket": obs.version}
    try:
        if cmd == "start":
            _, st, _ = obs.request("GetRecordStatus")
            already = bool(st.get("outputActive"))
            ok, _, why = (True, {}, "") if already else obs.request("StartRecord")
            if not ok:
                return f"OBS: could not start recording ({why})", 1
            line["started"] = not already   # from here on, stop may stop it (also if what follows fails)
            for _ in range(20):   # the output starts a moment later
                _, st, _ = obs.request("GetRecordStatus")
                if st.get("outputActive"):
                    break
                time.sleep(0.1)
            dur = st.get("outputDuration") or 0
            line["record_start"] = iso(time.time() - dur / 1000)
            text = "OBS: was already recording (left running at stop)" if already else "OBS: recording started"
        elif cmd == "marker":
            _, st, _ = obs.request("GetRecordStatus")
            line |= {"name": arg, "video_time": st.get("outputTimecode")}
            ok, _, why = obs.request("CreateRecordChapter", {"chapterName": arg})
            line["chapter"] = ok
            text = f"OBS: chapter '{arg}' at {st.get('outputTimecode')}" if ok else \
                f"OBS: '{arg}' at {st.get('outputTimecode')} (logged; no chapter: {why})"
        elif cmd == "stop":
            if not started_here(log):
                line["stopped"] = False
                text = "OBS: recording left as it was (not started by the recorder)"
            else:
                obs.sock.settimeout(30)   # StopRecord answers once the file is finished
                ok, res, why = obs.request("StopRecord")
                if not ok:
                    return f"OBS: could not stop recording ({why})", 1
                line |= {"stopped": True, "file": Path(str(res.get("outputPath") or "")).name}
                text = f"OBS: recording stopped ({line['file']})"
        else:
            return f"unknown command {cmd}", 2
    except (OSError, ObsError) as exc:   # OBS went away or didn't answer in time
        if not line.get("started"):
            return f"OBS: {cmd} failed ({exc or type(exc).__name__})", 1
        line["error"] = str(exc) or type(exc).__name__
        text, code = f"OBS: recording started, then {exc or type(exc).__name__}", 1
    else:
        code = 0
    finally:
        obs.close()
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps(line) + "\n")
    return text, code


def main(argv):
    if len(argv) < 3 or argv[2] not in ("start", "marker", "stop") or (argv[2] == "marker") != (len(argv) == 4):
        raise SystemExit(__doc__)
    base = argv[1][:-6] if argv[1].endswith(".jsonl") else argv[1]
    text, code = run(argv[2], base, argv[3] if len(argv) > 3 else None)
    print(text)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
