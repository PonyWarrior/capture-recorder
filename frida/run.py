"""Attach to the running client and load trace scripts, printing their send() messages.

A plain-Python Frida runner (only the frida Python package is needed, not the Frida CLI).

    python frida/run.py PathOfExileSteam.exe --follow --records logs/cap.jsonl --log logs/cap.log frida/record-all.js
    python frida/run.py <pid|process name|exe path> --seconds 90 some-script.js

Scripts load in the order given. Messages print as
JSON lines to stdout and, with --log, to a file as they arrive. Ctrl-C detaches; it never kills the client.
"""
import argparse
import json
import os
import sys
import threading
import time

import frida

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import client_version  # noqa: E402
import consent  # noqa: E402
import scrub_capture  # noqa: E402


def process_exe(device, pid):
    found = device.enumerate_processes(pids=[pid], scope="metadata")
    return found[0].parameters.get("path") if found else None


def is_exe(device, pid, path):
    """A target given as a full path: only a process started from that exe (another copy of the game is not it)."""
    got = process_exe(device, pid)
    return bool(got) and os.path.normcase(os.path.realpath(got)) == os.path.normcase(os.path.realpath(path))


def gate(exe):
    """The client build of this exe (the capture header, with the exe's path: home folder and user name replaced) if
    verified (listed in verified-versions.json, or not newer than the newest listed), else SystemExit saying what was
    found and what is verified. Reads the exe file only. No override (README.md, "Verified client versions")."""
    if not exe:
        raise SystemExit("can't read the client process's exe path, so its build can't be checked: not attaching")
    try:
        return client_version.check(exe) | {"path": scrub_capture.scrub_local(os.path.realpath(exe))}
    except client_version.BadList as exc:   # exit 4, as client_version.py
        print(f"{exc}: not attaching", file=sys.stderr)
        raise SystemExit(4) from None
    except (client_version.NotVerified, OSError) as exc:
        raise SystemExit(str(exc))


def now():
    """Wall-clock time, ISO UTC, for the log's attach and detach lines (the session summary's start and stop)."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def pick_pid(device, target):
    if target.isdigit():
        return int(target)
    if os.path.dirname(target):
        for proc in device.enumerate_processes():
            if proc.name.lower() == os.path.basename(target).lower() and is_exe(device, proc.pid, target):
                return proc.pid
        raise SystemExit(f"no process started from {target!r}")
    want = target.lower()
    for proc in device.enumerate_processes():
        if proc.name.lower() == want:
            return proc.pid
    for proc in device.enumerate_processes():
        if want in proc.name.lower():
            return proc.pid
    raise SystemExit(f"no process matching {target!r}")


class Records:
    """record-all.js's records file, in parts. Each batch is written (scrubbed) under `lock`; rotate() closes the current
    part and opens the next one (<base>-part2.jsonl, ...) under the same lock, between two batches, so no record is
    lost or written twice. The scrubber (None: --no-redact) is shared by all parts: names learned in one count in all."""

    def __init__(self, path, scrubber, lock, samples=0):
        self.parts = [path]
        self.file = open(path, "x", encoding="utf-8")   # never appended to: an existing one stops here
        self.count = 0   # records in the current part
        self.scrubber = scrubber
        self.lock = lock
        # --samples K: per part, only the first K records of each (connection kind, direction, id); 0 = all
        self.samples, self.seen, self.kinds, self.dropped = samples, {}, {}, 0
        self.header = None

    def begin(self, client):
        """The header line, {"client": the verified build (gate())}, first in this part and in every later one."""
        with self.lock:
            if self.scrubber and self.scrubber.protocol is None:
                self.scrubber.protocol = scrub_capture.protocol_for_header(client)
            self.header = json.dumps({"client": client}) + "\n"
            self.file.write(self.header)
            self.file.flush()

    def sampled(self, rec, keep=False):
        """--samples: True if this record is kept. A connection's first client message (its opening, which gives its
        kind) is always kept, so the checks and the scrubber still know the connection; so is a record that taught
        the scrubber a name (keep), so the files alone still teach scrub_capture.py/check_capture.py every name.
        S2C records before a connection's first C2S one count under kind None."""
        if not self.samples:
            return True
        mid = rec["hex"][:4]
        if rec["dir"] == "C2S" and rec["conn"] not in self.kinds:
            self.kinds[rec["conn"]] = mid
            key = (mid, "C2S", mid)
            self.seen[key] = self.seen.get(key, 0) + 1
            return True
        key = (self.kinds.get(rec["conn"]), rec["dir"], mid)
        self.seen[key] = self.seen.get(key, 0) + 1
        # S2C 0x0027 (zone change) and instance S2C 0x001d (area) always: the zone index and video times need every zone
        if (self.seen[key] <= self.samples or keep
                or (rec["dir"] == "S2C" and (mid == "0027"
                                             or (mid == "001d" and self.kinds.get(rec["conn"]) == "000f")))):
            return True
        self.dropped += 1
        return False

    def write(self, payload, data):
        at = 0
        with self.lock:
            if self.file.closed:   # a batch arriving after detach
                return
            for rec in payload["records"]:
                n = rec.get("kept", rec["len"])   # redacted: the id only
                rec["hex"] = data[at:at + n].hex()
                at += n
                known = len(self.scrubber.names) if self.scrubber else 0
                if self.scrubber:
                    try:
                        self.scrubber.scrub(rec)
                    except Exception:   # never lose the batch, never write what couldn't be scrubbed
                        rec["hex"] = rec["hex"][:4].ljust(2 * n, "0")
                        rec["scrubbed"] = [[min(2, n), n]]
                if not self.sampled(rec, self.scrubber and len(self.scrubber.names) > known):   # after the scrub
                    continue
                self.file.write(json.dumps(rec) + "\n")
                self.count += 1
            self.file.flush()

    def rotate(self):
        """Start the next part. Returns {"rotated": n, "records": new file name, "finished": old file name, "count": its
        records} (plus "error" if the finished part's scrub pass failed), or {"rotated": None, "reason"} for an empty part.
        The finished part gets the whole-file scrub pass (every name learned so far) under the lock: batches wait meanwhile."""
        with self.lock:
            if self.file.closed:
                return {"rotated": None, "reason": "not recording"}
            if not self.count:
                return {"rotated": None, "reason": "nothing recorded in this part yet"}
            base, ext = os.path.splitext(self.parts[0])
            new = f"{base}-part{len(self.parts) + 1}{ext}"
            try:
                f = open(new, "x", encoding="utf-8")   # first: if it fails, the current part goes on
            except OSError as exc:
                return {"rotated": None, "reason": f"can't open the next part: {exc}"}
            if self.header:
                f.write(self.header)
                f.flush()
            self.file.close()
            out = {"rotated": len(self.parts) + 1, "records": os.path.basename(new),
                   "finished": os.path.basename(self.parts[-1]), "count": self.count}
            if self.samples:
                out["dropped"] = self.dropped
            self.parts.append(new)
            self.file, self.count, self.seen, self.dropped = f, 0, {}, 0
            if self.scrubber:
                try:
                    # the part just finished, with every name learned so far (the live scrubber knows the earlier parts'
                    # names and connection kinds: no reading of them, so a split costs one part however long the
                    # session); names learned later reach it at close(). Records only: the .log/.out.txt are still open.
                    scrub_capture.scrub_files(self.parts[-2:-1], self.scrubber, context=[], texts=False)
                except Exception as exc:
                    out["error"] = f"scrub of the finished part failed: {exc}; run scrub_capture.py on it"
            return out

    def close(self):
        """Close the current part (removed if empty) and give every part the final scrub pass with every name learned."""
        with self.lock:
            empty = self.count == 0   # the header alone
            self.file.close()
        if empty:   # nothing recorded (e.g. the attach failed): don't block a rerun with the same name
            os.remove(self.parts.pop())
        if self.scrubber and self.parts:
            # Finalize every part and sibling file (including .markers.txt) while live learned names/notes are still in memory.
            scrub_capture.scrub_files(self.parts, self.scrubber)

    def discard(self):   # no attach happened: leave no empty records file to block the rerun
        self.file.close()
        os.remove(self.parts[0])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="pid, process name (the build checked is the one that process runs), or the exe's "
                    "full path or its install folder (only a process started from that exe)")
    ap.add_argument("scripts", nargs="+", help="JS files, loaded in order")
    ap.add_argument("--follow", action="store_true",
                    help="wait for a NEW process with this name (attach as it starts) instead of attaching to the running one")
    ap.add_argument("--seconds", type=float, default=0, help="exit after this many seconds (0 = until Ctrl-C)")
    ap.add_argument("--log", help="also append messages to this file")
    ap.add_argument("--stop-file", help="detach (as Ctrl-C) once this file exists")
    ap.add_argument("--rotate-file", help="with --records: once this file exists, end the current records part and "
                                          "start the next (<records>-part2.jsonl, ...), staying attached; the file is "
                                          "deleted after a {\"rotated\": ...} line is logged")
    ap.add_argument("--finish-rpc", help="call this exported RPC, when present, before detaching")
    ap.add_argument("--records", help="record-all.js: write its message records to this JSONL file (one line each, "
                                      "payload as hex); implies --finish-rpc finish")
    ap.add_argument("--no-redact", action="store_true",
                    help="record-all.js: keep login credentials and the instance ticket, and don't scrub names and chat "
                         "(local verification only)")
    ap.add_argument("--samples", type=int, default=0, metavar="K",
                    help="with --records: keep only the first K records of each message id per direction and connection "
                         "kind in each part (still scrubbed); 0 = all")
    args = ap.parse_args()
    if any(os.path.basename(s) == "record-all.js" for s in args.scripts) and not args.records:   # by name: keep it (doc)
        ap.error("record-all.js needs --records (its payload bytes are only written there)")
    if args.records and args.finish_rpc not in (None, "finish"):   # record-all.js's finish would not run: lost batch
        ap.error("--records calls record-all.js's finish RPC; another --finish-rpc can't be combined with it")
    if args.rotate_file and not args.records:
        ap.error("--rotate-file needs --records")
    if args.samples < 0 or (args.samples and not args.records):
        ap.error("--samples needs --records and K >= 0")
    if args.records:
        args.finish_rpc = "finish"   # the last batch, still queued in the script
    consent.ensure()   # the risk warning, accepted once; before any file, detection or attach
    if os.path.isdir(args.target):   # an install folder: its game exe
        try:
            args.target = client_version.game_exe(args.target)
        except client_version.NoInstall as exc:
            ap.error(str(exc))

    lock = threading.Lock()   # Frida's callbacks run on its own threads
    # Opened before --follow's wait, so a bad path fails now and not as the game starts. A records file is never appended
    # to: every load restarts seq and conn numbers, so two runs in one file could not be told apart.
    # Every record is scrubbed before it is written (scrub_capture.py: chat and the table's fields, with the names
    # learned so far); a name learned later is blanked in the earlier records of its part at the next
    # rotation, and in every part at the end.
    records = (Records(args.records, scrub_capture.Scrubber() if not args.no_redact else None, lock, args.samples)
               if args.records else None)
    try:
        log = open(args.log, "a", encoding="utf-8") if args.log else None
    except OSError:   # bad --log path: don't leave the new records file to block the corrected rerun
        if records:
            records.discard()
        raise

    def drop_files():   # no attach happened: leave no empty records file to block the rerun
        if log:
            log.close()
        if records:
            records.discard()

    try:
        if os.path.dirname(args.target):   # a full path: refuse an unverified build now, not as the game starts
            gate(args.target)
        device = frida.get_local_device()
        if args.follow:
            # Catch the client's startup traffic: a process that starts after this runner was launched, not the one running.
            # A full path: only that exe (other copies of the game, e.g. other checkouts' clients, are left alone).
            want = os.path.basename(args.target).lower()
            path = args.target if os.path.dirname(args.target) else None
            before = {p.pid for p in device.enumerate_processes() if p.name.lower() == want}
            print(json.dumps({"waiting": path or want, "existing": sorted(before)}), flush=True)
            while True:
                pid = next((p.pid for p in device.enumerate_processes()
                            if p.name.lower() == want and p.pid not in before), None)
                if pid is not None and (path is None or is_exe(device, pid, path)):
                    break
                if pid is not None:
                    before.add(pid)   # another copy's start: not ours
                    pid = None
                if args.stop_file and os.path.exists(args.stop_file):   # stopped before the game started
                    drop_files()
                    return 1
                time.sleep(0.02)
        else:
            pid = pick_pid(device, args.target)
        client = gate(process_exe(device, pid))   # the exe this process runs, before anything is attached or written
        if records:
            records.begin(client)
    except KeyboardInterrupt:   # Ctrl-C while waiting
        drop_files()
        return 1
    except BaseException:       # no such process (SystemExit), Frida errors
        drop_files()
        raise
    stop = threading.Event()
    ready = threading.Event()   # record-all.js's last load step posts {"type": "recorder"}
    session_gone = threading.Event()
    session = None
    scripts = []

    def emit(line):
        with lock:
            print(line, flush=True)
            if log and not log.closed:   # a late Frida message after the detach
                log.write(line + "\n")
                log.flush()

    def on_message(message, data):
        # record-all.js batches: metadata in the payload, every record's bytes back to back in data.
        payload = message.get("payload") if message.get("type") == "send" else None
        if records is not None and isinstance(payload, dict) and payload.get("type") == "records":
            records.write(payload, data)
            return
        if isinstance(payload, dict) and payload.get("type") == "recorder":
            ready.set()
        emit(json.dumps(message, ensure_ascii=False))

    # A crashed or closed client ends the session: say why ("process-terminated") and stop. Our own detach (Ctrl-C,
    # --seconds) is reported below.
    def detached(reason, crash):
        if reason != "application-requested":
            emit(json.dumps({"detached": pid, "time": now(), "reason": reason, "crash": str(crash) if crash else None}))
        stop.set()
        session_gone.set()

    def timer():
        time.sleep(args.seconds)
        stop.set()

    try:
        session = device.attach(pid)
        session.on("detached", detached)
        for path in args.scripts:
            with open(path, encoding="utf-8") as source_file:
                source = source_file.read()
            if args.no_redact:   # set before the script's hooks exist, so no message slips through redacted
                source = "globalThis.RECORD_NO_REDACT = true;\n" + source
            script = session.create_script(source, name=path)
            script.on("message", on_message)
            script.load()
            scripts.append(script)
            # A recorder that failed to load (e.g. a signature didn't match) would stay attached and record nothing.
            # Frida may deliver its error after load() returns, so wait for its positive "recorder" message instead.
            if os.path.basename(path) == "record-all.js" and not ready.wait(10):
                emit(json.dumps({"type": "error", "description": f"{path} did not start (no recorder message); detaching"}))
                return 1
            emit(json.dumps({"loaded": path}))
        emit(json.dumps({"attached": pid, "time": now(), "message": "listening; Ctrl-C detaches"}
                        | ({"samples": args.samples} if args.samples else {})))
        if args.seconds:
            threading.Thread(target=timer, daemon=True).start()
        while not stop.is_set():
            if args.stop_file and os.path.exists(args.stop_file):   # record.ps1's Stop: a clean detach without Ctrl-C
                break
            if args.rotate_file and os.path.exists(args.rotate_file):   # record.ps1's Next item: a new part, still attached
                emit(json.dumps(records.rotate()))
                try:
                    os.remove(args.rotate_file)   # after the log line: record.ps1 reads it once the file is gone
                except FileNotFoundError:   # the launcher stopped waiting and removed it: record on
                    pass
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if session is not None and not session_gone.is_set():
                try:
                    if args.finish_rpc:
                        for script in scripts:
                            try:
                                if args.finish_rpc in script.list_exports_sync():
                                    getattr(script.exports_sync, args.finish_rpc)()
                            except Exception as exc:
                                emit(json.dumps({"type": "error", "description": f"finish RPC failed: {exc}"}))
                finally:
                    session.detach()
                emit(json.dumps({"detached": pid, "time": now()}))
            if records and records.samples:
                emit(json.dumps({"samples": records.samples, "dropped": records.dropped}))   # the last part's
        finally:
            if log:
                with lock:
                    log.close()
            if records:
                try:
                    records.close()
                except Exception as exc:   # record.ps1 scrubs again; say so for a manual run
                    print(json.dumps({"type": "error", "description": f"final scrub failed: {exc}; "
                                                                      "run scrub_capture.py on the capture"}), flush=True)


if __name__ == "__main__":
    sys.exit(main())
