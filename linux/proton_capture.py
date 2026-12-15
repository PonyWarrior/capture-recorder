#!/usr/bin/env python3
"""Full-duplex capture of the Steam Path of Exile client under Linux/Proton.

    ./capture-poe-proton.sh                 # starts the game under umu-run/Proton, records both directions
    ./capture-poe-proton.sh --steam-options # prints the Steam launch options and waits for Steam to start the game

The GumJS agent is preloaded into the Wine process by linux/proton-recorder.cpp, so the client's own decrypt/encrypt
flow is read by frida/record-all.js just as on Windows. The output is the same JSONL format (and sibling .log) as
frida/run.py, including message boundaries in both directions.

Ctrl-C stops the capture, asks the agent to flush its final queue and leaves the game running. Records are scrubbed
unless --no-redact.
"""
import argparse
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
import client_version  # noqa: E402
import consent  # noqa: E402
import scrub_capture  # noqa: E402

VERSION = "17.26.2"
DEVKIT_SHA256 = "b70e79856b609beca80661a8585675042159998eff4fe54e6367b4428091fe4b"
TOOLS = HERE / ".tools" / ("gumjs-" + VERSION)
BUILD = HERE / ".build"
SOURCE = HERE / "proton-recorder.cpp"
LIBRARY = BUILD / "proton-recorder.so"
AGENT = ROOT / "frida" / "record-all.js"
STEAM_APP = "238960"
FRAME = struct.Struct("<II")


def now():
    """Wall-clock time, ISO UTC, matching frida/run.py's attach/detach log entries."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def say(message, stream=None):
    """Write a complete line in one write() so worker and main thread messages cannot interleave on one line."""
    out = sys.stdout if stream is None else stream
    out.write(f"{message}\n")
    out.flush()


def gate(exe):
    """Verify `exe` against verified-versions.json and return the capture header dict (home/user path scrubbed)."""
    try:
        entries = client_version.load()
        return client_version.check(exe, entries) | {"path": scrub_capture.scrub_local(os.path.realpath(exe))}
    except client_version.BadList as exc:   # exit 4, as client_version.py and frida/run.py
        say(f"{exc}: not attaching", sys.stderr)
        raise SystemExit(4) from None
    except ModuleNotFoundError as exc:
        if exc.name == "pefile":
            raise SystemExit("pefile is required to verify the client build: pip install pefile")
        raise
    except (client_version.NotVerified, OSError) as exc:
        raise SystemExit(str(exc))


def extract_devkit(data, tools_dir):
    """Extract frida-gumjs.h and libfrida-gumjs.a (matching plain or './'-prefixed tar entries) atomically."""
    wanted = {"frida-gumjs.h", "libfrida-gumjs.a"}
    found = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as archive:
        for member in archive.getmembers():
            norm = member.name[2:] if member.name.startswith("./") else member.name
            if norm in wanted and member.isfile():
                found[norm] = member
        if set(found) != wanted:
            missing = ", ".join(sorted(wanted - set(found)))
            raise SystemExit(f"unexpected Frida development kit contents (missing {missing})")
        tools_path = Path(tools_dir)
        tools_path.mkdir(parents=True, exist_ok=True)
        for member_name, member in found.items():
            stream = archive.extractfile(member)
            if stream is None:
                raise SystemExit("unexpected Frida development kit contents")
            target = tools_path / member_name
            tmp = target.with_name(member_name + ".tmp")
            tmp.write_bytes(stream.read())
            tmp.replace(target)


def prepare():
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise SystemExit("the Proton recorder currently supports Linux x86_64")
    TOOLS.mkdir(parents=True, exist_ok=True)
    BUILD.mkdir(parents=True, exist_ok=True)
    if not all((TOOLS / name).is_file() for name in ("frida-gumjs.h", "libfrida-gumjs.a")):
        name = f"frida-gumjs-devkit-{VERSION}-linux-x86_64.tar.xz"
        url = f"https://github.com/frida/frida/releases/download/{VERSION}/{name}"
        say(f"[capture] downloading Frida GumJS {VERSION} ...")
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != DEVKIT_SHA256:
            raise SystemExit("Frida development kit checksum does not match")
        extract_devkit(data, TOOLS)
    if not LIBRARY.exists() or LIBRARY.stat().st_mtime < SOURCE.stat().st_mtime:
        compiler = shutil.which("g++")
        if not compiler:
            raise SystemExit("g++ is required to build the Proton recorder")
        tmp = LIBRARY.with_suffix(".so.tmp")
        subprocess.run([compiler, "-shared", "-fPIC", "-O2", "-s", "-Wall", "-Wextra", "-Werror",
                        "-ffunction-sections", "-fdata-sections", str(SOURCE), "-I", str(TOOLS),
                        "-L", str(TOOLS), "-lfrida-gumjs", "-ldl", "-lm", "-lrt", "-lresolv",
                        "-latomic", "-pthread", "-static-libstdc++", "-Wl,--gc-sections",
                        "-Wl,-z,noexecstack", "-o", str(tmp)],
                       check=True)
        tmp.replace(LIBRARY)
    return LIBRARY


class Writer:
    """The same records file as frida/run.py: hex from the binary batch, live scrub, final whole-file scrub."""

    def __init__(self, path, scrubber, log_path=None):
        self.path = Path(path)
        self.file = self.path.open("x", encoding="utf-8")
        self.log_path = Path(log_path) if log_path is not None else self.path.with_suffix(".log")
        self.log_file = None
        self.scrubber = scrubber
        self.lock = threading.Lock()
        self.count = 0

    def begin(self, client):
        """Write the {"client": ...} header line first in this capture, matching frida/run.py."""
        with self.lock:
            if self.file.closed:
                return
            if self.scrubber and self.scrubber.protocol is None:
                self.scrubber.protocol = scrub_capture.protocol_for_header(client)
            self.file.write(json.dumps({"client": client}) + "\n")
            self.file.flush()

    def log_event(self, event):
        with self.lock:
            if self.file.closed or not self.log_path:
                return
            if self.log_file is None:
                self.log_file = self.log_path.open("a", encoding="utf-8")
            self.log_file.write(json.dumps(event, ensure_ascii=False) + "\n")
            self.log_file.flush()

    def write(self, payload, data):
        at = 0
        with self.lock:
            if self.file.closed:
                return
            for rec in payload.get("records", []):
                n = rec.get("kept", rec["len"])
                rec["hex"] = data[at:at + n].hex()
                at += n
                if self.scrubber:
                    try:
                        self.scrubber.scrub(rec)
                    except Exception:
                        rec["hex"] = rec["hex"][:4].ljust(2 * n, "0")
                        rec["scrubbed"] = [[min(2, n), n]]
                self.file.write(json.dumps(rec) + "\n")
                self.count += 1
            self.file.flush()

    def close(self):
        with self.lock:
            empty = self.count == 0
            if not self.file.closed:
                self.file.close()
            if self.log_file is not None and not self.log_file.closed:
                self.log_file.close()
            if empty:
                self.path.unlink(missing_ok=True)
        if self.scrubber and not empty:
            try:
                scrub_capture.scrub_files([self.path], self.scrubber)
            except Exception as error:
                say(f"[capture] final scrub failed: {error}")
        return 0 if empty else self.count


def recv_exact(connection, size):
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


class Receiver(threading.Thread):
    def __init__(self, path, writer, verify_client, redact=True):
        if not callable(verify_client):
            raise ValueError("verify_client is required")
        super().__init__(daemon=True)
        self.path, self.writer = Path(path), writer
        self.verify_client = verify_client
        self.redact = bool(redact)
        self.client = None
        self.verified_redact = False
        self.stop = threading.Event()
        self.listening = threading.Event()
        self.connected = threading.Event()
        self.ready = threading.Event()
        self.finished = threading.Event()
        self.closed = threading.Event()
        self.connection = None
        self.error = None
        self.exit_code = None

    def run(self):
        server = None
        lock = None
        lock_path = str(self.path) + ".lock"
        locked = False
        pid = None
        attached = False
        try:
            # Stable socket path (Steam launch options are pasted once): a per-user lock stops two receivers from
            # replacing each other's socket.
            lock = open(lock_path, "a")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
            self.path.unlink(missing_ok=True)
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(self.path))
            os.chmod(self.path, 0o600)
            server.listen(1)
            server.settimeout(1)
            say(f"[capture] waiting for the Proton client on {self.path}")
            self.listening.set()
            while not self.stop.is_set():
                try:
                    connection, _ = server.accept()
                    break
                except socket.timeout:
                    continue
            else:
                return
            with connection:
                creds = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                pid, uid, _ = struct.unpack("3i", creds)
                if uid != os.getuid():
                    raise RuntimeError("capture stream belongs to another user")
                try:
                    self.client = self.verify_client()
                except client_version.BadList as exc:
                    self.exit_code = 4
                    say(f"{exc}: not attaching", sys.stderr)
                    raise RuntimeError(f"{exc}: not attaching")
                except SystemExit as exc:
                    if isinstance(exc.code, int):
                        self.exit_code = exc.code or 1
                        if self.exit_code == 4:
                            raise RuntimeError("verified-versions.json could not be read; not attaching")
                        raise RuntimeError(f"client verification failed (exit {self.exit_code})")
                    raise RuntimeError(str(exc))
                if not isinstance(self.client, dict):
                    raise RuntimeError("verify_client must return a client build header")
                self.writer.begin(self.client)
                self.connection = connection
                self.connected.set()
                self.send_control({"type": "config", "redact": self.redact})
                self.writer.log_event({"attached": pid, "time": now()})
                attached = True
                say(f"[capture] connected from pid {pid}")
                while True:
                    json_size, binary_size = FRAME.unpack(recv_exact(connection, FRAME.size))
                    if json_size > 64 * 1024 * 1024 or binary_size > 256 * 1024 * 1024:
                        raise RuntimeError("capture frame exceeds maximum size")
                    message = json.loads(recv_exact(connection, json_size))
                    binary = recv_exact(connection, binary_size) if binary_size else b""
                    self.handle(message, binary)
        except EOFError:
            say("[capture] client stream closed")
        except BlockingIOError:
            self.error = RuntimeError("another capture is already running")
            say("[capture] another capture is already running")
        except Exception as error:
            self.error = error
            say(f"[capture] receiver stopped: {error}")
        finally:
            if attached:
                detach = {"detached": pid, "time": now()}
                if not self.stop.is_set() and not self.finished.is_set():
                    detach["reason"] = "client-closed"
                self.writer.log_event(detach)
            self.connection = None
            if server:
                server.close()
            if locked:
                try:
                    self.path.unlink()
                except FileNotFoundError:
                    pass
                try:
                    st_fd = os.fstat(lock.fileno())
                    st_path = os.stat(lock_path)
                    if (st_fd.st_dev, st_fd.st_ino) == (st_path.st_dev, st_path.st_ino):
                        os.unlink(lock_path)
                except FileNotFoundError:
                    pass
            if lock:
                lock.close()
            self.listening.set()
            self.closed.set()

    def handle(self, message, binary):
        if not isinstance(message, dict):
            return
        payload = message.get("payload") if message.get("type") == "send" else message
        if not isinstance(payload, dict):
            self.writer.log_event(message)
            return
        kind = payload.get("type")
        if kind == "records":
            if not self.verified_redact:
                raise RuntimeError("records arrived before agent confirmed redaction mode")
            self.writer.write(payload, binary)
            return
        if kind == "finished":
            self.finished.set()
            return
        self.writer.log_event(message)
        if kind == "recorder":
            agent_redact = payload.get("redact")
            if agent_redact is not self.redact:
                raise RuntimeError(f"agent redaction mismatch (expected redact={self.redact}, "
                                   f"got {agent_redact!r}); aborting")
            raw_lt = payload.get("build_link_time")
            got = client_version.link({"link_time": raw_lt})
            if got is None:
                raise RuntimeError(f"agent recorder message missing valid build_link_time ({raw_lt!r}); aborting")
            want = client_version.link(self.client)
            if want is not None and got != want:
                raise RuntimeError(f"live client link time {raw_lt} does not match "
                                   f"verified exe {self.client.get('link_time')}; aborting")
            self.verified_redact = True
            hooks = payload.get("hooks") or {}
            say(f"[capture] agent ready: {payload.get('module')} link {raw_lt}, "
                f"{len(hooks)} hooks: {', '.join(hooks)}")
            self.ready.set()
        elif kind == "conn":
            say(f"[capture] connection {payload.get('conn')} stream {payload.get('stream')}")
        elif kind == "error":
            say(f"[capture] agent error: {payload.get('description') or payload.get('message') or payload}")

    def send_control(self, message):
        conn = self.connection
        if not conn:
            return
        body = json.dumps(message).encode()
        conn.sendall(struct.pack("<I", len(body)) + body)

    def finish(self, timeout=10):
        conn = self.connection
        if conn:
            try:
                self.send_control({"type": "finish"})
            except OSError:
                pass
            self.finished.wait(timeout)
        self.stop.set()
        conn = self.connection
        if conn:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.join(3)


def steam_roots():
    home = Path.home()
    return [home / ".local/share/Steam", home / ".steam/steam",
            home / ".var/app/com.valvesoftware.Steam/.local/share/Steam"]


def steam_libraries(roots=None):
    """Steam root folders and extra libraries listed in steamapps/libraryfolders.vdf (deduplicated)."""
    raw = []
    for root in steam_roots() if roots is None else roots:
        p = Path(root)
        if not p.is_dir():
            continue
        raw.append(p)
        vdf = p / "steamapps/libraryfolders.vdf"
        if vdf.is_file():
            text = vdf.read_text(encoding="utf-8", errors="replace")
            for match in re.findall(r'"path"\s+"([^"]+)"', text):
                raw.append(Path(match.replace("\\\\", "\\")))
    seen, out = set(), []
    for lib in raw:
        if not lib.is_dir():
            continue
        key = str(lib.resolve())
        if key not in seen:
            seen.add(key)
            out.append(Path(key))
    return out


def default_game(libraries=None):
    libs = steam_libraries() if libraries is None else [Path(p) for p in libraries]
    for lib in libs:
        acf = lib / "steamapps" / f"appmanifest_{STEAM_APP}.acf"
        if acf.is_file():
            m = re.search(r'"installdir"\s+"([^"]+)"', acf.read_text(encoding="utf-8", errors="replace"))
            candidate = lib / "steamapps/common" / (m.group(1) if m else "Path of Exile") / "PathOfExileSteam.exe"
            if candidate.is_file():
                return candidate.resolve()
    for lib in libs:
        candidate = lib / "steamapps/common/Path of Exile/PathOfExileSteam.exe"
        if candidate.is_file():
            return candidate.resolve()
    return None


def default_prefix(libraries=None):
    libs = steam_libraries() if libraries is None else [Path(p) for p in libraries]
    for lib in libs:
        candidate = lib / "steamapps/compatdata" / STEAM_APP / "pfx"
        if candidate.is_dir():
            return candidate.resolve()
    return None


def default_proton(libraries=None):
    libs = steam_libraries() if libraries is None else [Path(p) for p in libraries]
    for lib in libs:
        candidate = lib / "steamapps/common/Proton - Experimental"
        if candidate.is_dir():
            return candidate.resolve()
    return "GE-Proton"


def launch_options(env, library):
    parts = [f'LD_PRELOAD={shlex.quote(str(library))}"${{LD_PRELOAD:+:$LD_PRELOAD}}"']
    for name in ("CAPTURE_IMAGE", "CAPTURE_AGENT", "CAPTURE_SOCKET", "CAPTURE_EXE"):
        if env.get(name):
            parts.append(f"{name}={shlex.quote(env[name])}")
    return " ".join(parts) + " %command%"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--exe", help="PathOfExileSteam.exe or its install folder (default: the Steam install)")
    ap.add_argument("--prefix", help="Proton prefix (default: Steam compatdata/238960/pfx)")
    ap.add_argument("--proton", help="Proton directory for umu-run (default: Proton - Experimental / GE-Proton)")
    ap.add_argument("--records", help="output .jsonl (default: logs/proton-<time>.jsonl; must not exist)")
    ap.add_argument("--no-redact", action="store_true", help="keep credentials/tickets and do not scrub names")
    ap.add_argument("--steam-options", action="store_true",
                    help="print the Steam launch options and wait for the game to start from Steam instead of umu-run")
    ap.add_argument("--start-steam", action="store_true", help="start the Steam client first if it is not running")
    ap.add_argument("--no-check", action="store_true", help="skip check_capture.py at the end")
    args = ap.parse_args(argv)

    # Ask/verify one-time risk consent before detecting, checking, building or touching any files.
    consent.ensure()
    if args.exe:
        try:
            exe = Path(client_version.game_exe(Path(args.exe).expanduser())).resolve()
        except client_version.NoInstall as exc:
            raise SystemExit(str(exc))
    else:
        exe = default_game()
    if not exe or not exe.is_file():
        raise SystemExit("PathOfExileSteam.exe was not found; pass --exe")
    # Verify this build against verified-versions.json before downloading/compiling or starting anything.
    gate(str(exe))
    prefix = Path(args.prefix).expanduser().resolve() if args.prefix else default_prefix()
    if not args.steam_options and (not prefix or not prefix.is_dir()):
        raise SystemExit("the Steam Proton prefix was not found; pass --prefix")
    if args.proton:
        candidate = Path(args.proton).expanduser()
        proton = candidate.resolve() if candidate.exists() or "/" in args.proton else args.proton
    else:
        proton = default_proton()
    library = prepare()
    if not AGENT.is_file():
        raise SystemExit(f"missing {AGENT}")
    records = Path(args.records).expanduser().resolve() if args.records else \
        ROOT / "logs" / ("proton-" + time.strftime("%Y%m%d-%H%M%S") + ".jsonl")
    records.parent.mkdir(parents=True, exist_ok=True)
    if records.exists():
        raise SystemExit(f"{records} already exists; choose a new --records path")
    scrubber = None if args.no_redact else scrub_capture.Scrubber()
    writer = Writer(records, scrubber)

    runtime = Path(tempfile.gettempdir()) / f"capture-poe-{os.getuid()}"
    runtime.mkdir(mode=0o700, exist_ok=True)
    info = runtime.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        writer.close()
        raise SystemExit(f"{runtime} must be a private directory owned by this user")
    sock = runtime / "capture.sock"
    if len(str(sock)) >= 100:
        writer.close()
        raise SystemExit("capture socket path is too long")
    receiver = Receiver(sock, writer, verify_client=lambda: gate(str(exe)), redact=not args.no_redact)
    receiver.start()
    receiver.listening.wait(5)
    if receiver.error:
        writer.close()
        raise SystemExit(str(receiver.error))

    env = os.environ.copy()
    if prefix:
        env["WINEPREFIX"] = str(prefix)
    env["PROTONPATH"] = str(proton)
    env["GAMEID"] = "umu-" + STEAM_APP
    env["PROTON_VERB"] = "run"
    env["SteamAppId"] = STEAM_APP
    env["SteamGameId"] = STEAM_APP
    env["LD_PRELOAD"] = str(library) + ((":" + env["LD_PRELOAD"]) if env.get("LD_PRELOAD") else "")
    env["CAPTURE_IMAGE"] = str(exe)
    env["CAPTURE_AGENT"] = str(AGENT)
    env["CAPTURE_SOCKET"] = str(sock)
    env["CAPTURE_EXE"] = exe.name

    stop = threading.Event()

    def on_signal(signum, frame):
        stop.set()

    prev_int = signal.signal(signal.SIGINT, on_signal)
    prev_term = signal.signal(signal.SIGTERM, on_signal)
    say(f"[capture] records: {records}")
    say("[capture] the client is the Steam install; start Steam and log in first if the game asks for it.")

    game = None
    check_code = 0
    try:
        if args.steam_options:
            say("[capture] set Path of Exile -> Properties -> Launch Options to:")
            say("  " + launch_options(env, library))
            say("[capture] then start the game from Steam; Ctrl-C stops the capture and leaves the game.")
        else:
            if args.start_steam:
                if subprocess.run(["pgrep", "-x", "steam"], stdout=subprocess.DEVNULL).returncode != 0:
                    say("[capture] starting Steam ...")
                    subprocess.Popen(["steam"], env=os.environ.copy(), start_new_session=True)
                    time.sleep(8)
            umu = shutil.which("umu-run")
            if not umu:
                raise SystemExit("umu-run was not found; install umu-launcher or use --steam-options")
            say(f"[capture] starting the client under Proton ({proton}) ...")
            game = subprocess.Popen([umu, str(exe)], env=env, cwd=str(exe.parent), start_new_session=True)

        while not stop.is_set():
            if game is not None and game.poll() is not None:
                say(f"[capture] the client exited (status {game.returncode})")
                break
            if receiver.closed.is_set():
                break
            time.sleep(0.2)
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        receiver.finish()
        count = writer.close()
        if not args.no_check and not args.no_redact and count:
            say("[capture] checking the capture ...")
            check_code = subprocess.run([sys.executable, str(ROOT / "check_capture.py"), str(records)]).returncode
            if check_code == 1:
                say("[capture] WARNING: check_capture.py reported a LEAK — do not share this capture.")
            elif check_code == 4:
                say("[capture] WARNING: check_capture.py reported NOLIST — verified-versions.json could not be "
                    "read, so the client build was not checked; do not use or share this capture.")
            elif check_code == 3:
                say("[capture] WARNING: check_capture.py reported UNVERIFIED — do not use or share this capture.")
            elif check_code not in (0, 2):
                say(f"[capture] WARNING: check_capture.py failed (exit {check_code}) — do not share this capture.")
        say(f"[capture] {count} records in {records}" if count else "[capture] no records were written")
        if game is not None and game.poll() is None:
            say("[capture] the game is still running; close it when you are done.")
    if check_code == 1:
        if receiver.error:
            say(str(receiver.error), sys.stderr)
        return 1
    if check_code == 4:
        if receiver.error:
            say(str(receiver.error), sys.stderr)
        return 4
    if check_code == 3:
        if receiver.error:
            say(str(receiver.error), sys.stderr)
        return 3
    if check_code not in (0, 2):
        if receiver.error:
            say(str(receiver.error), sys.stderr)
        return check_code
    if receiver.error:
        if receiver.exit_code is not None:
            return receiver.exit_code
        raise SystemExit(str(receiver.error))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
