# capture-recorder

> **WARNING.** This tool attaches [Frida](https://frida.re) to the official Path of Exile client and hooks its network
> code. Doing that breaks Grinding Gear Games' terms of use and **may get your account banned**. Use it at your own
> risk, on your own account, and only if you accept that risk. A capture is a record of your own session: **never share
> one without checking it first** (README.md, "What is removed, and the limits").
>
> On the first run the launcher and run.py show this warning and ask whether you accept the risk: only `yes` goes on.
> The answer is kept in `%LOCALAPPDATA%\capture-recorder\risk-accepted.json` (with the warning's hash, so a changed
> warning is asked again); delete that file to be asked again.

I wrote this to record my own Path of Exile client's game messages, both directions, to a JSONL file for protocol
research and emulator work. It records every message of the login and instance connections, server → client **after
decryption** and client → server **before encryption**, with its time, connection, id, length and payload. Encryption
is not touched: the hooks sit where the client itself has the plaintext.

By default it removes secrets (login credentials, tickets, keys) and blanks personal data (character, account and guild
names, chat, the hardware report) before anything is written, then checks the result. It can also start and stop an OBS
recording with the capture so a video lines up with the records.

This is not affiliated with or endorsed by Grinding Gear Games.

## Requirements

- Windows (`Record capture.cmd`, `frida/run.py`) or Linux x86_64 with Proton (`./capture-poe-proton.sh`, see
  "Linux/Proton"), Python 3
- Windows: `pip install frida pefile` (the launcher offers to install them)
- Linux/Proton: `g++`, `pip install pefile`, and `umu-run` (`umu-launcher`) or Steam launch options
- Optional: Node.js (one self-test runs the Frida script under node), OBS 28+ with its WebSocket server on (video sync)

## Quick start

1. Close the game.
2. Double-click **`Record capture.cmd`**. It picks the game install to record (see "Which install"; or run
   `powershell -File record.ps1 -Exe "<PathOfExileSteam.exe or PathOfExile.exe, or its install folder>"`), checks
   this game build is a verified one (`client_version.py`, see "Verified client versions") and that the hooks fit it
   (`capture_sigs.py`), and asks for a full or a sample capture.
3. Start the game when told; the recorder attaches as it starts, so the login is recorded too.
4. Play. In the launcher window: **N** = next item (ends the current part, asks an optional label, goes on recording),
   **C** = check the current part, **S** = stop cleanly. **Stop with S before closing the game.**
5. At S it scrubs all parts again, decodes them and checks every part (OK / WAIT / LEAK / UNVERIFIED), then writes a session
   summary. Files go to `logs\capture-<time>*` next to the scripts. A LEAK offers to delete the capture.

Manual use:

```
python client_version.py "<path>\PathOfExileSteam.exe"              # offline: is this build verified? (exit 1 if not)
python client_version.py --find                                      # which install would be recorded (exit 2: pick one)
python capture_sigs.py "<path>\PathOfExileSteam.exe"                 # offline: do the hooks match this build?
python frida\run.py PathOfExileSteam.exe --follow --records logs\cap.jsonl --log logs\cap.log frida\record-all.js
python scrub_capture.py logs\cap.jsonl                               # blank names again with everything learned
python check_capture.py logs\cap.jsonl                               # OK / WAIT / LEAK / UNVERIFIED per check
python capture_decode.py logs\cap.jsonl                              # logs\cap.timeline.txt + logs\cap.summary.txt
python capture_summary.py logs\cap.jsonl --exe "<path>\PathOfExileSteam.exe"
```

- `--follow` waits for a new process with that name (or exe path, or pid) and attaches as it starts. Without it run.py
  attaches to a running client (a connection already open has no opening message then: its kind shows as `?`).
- run.py records only a verified client build: before it attaches it reads the exe file of the very process it is
  about to attach to (never the running game) and exits with an error if that build is newer than every build in
  `verified-versions.json` and not listed. The target may also be an install folder (its game exe). Given a full exe
  path or a folder it checks that exe before waiting, too, and then only attaches to a process started from it.
- The `--records` file must not exist yet. Stop with Ctrl-C before closing the game: run.py then flushes the last batch
  and detaches. It never kills the client.
- `--no-redact` keeps credentials and doesn't scrub: only for checking against a server you run yourself.
- `--rotate-file F` / `--stop-file F`: when F appears run.py starts a new part / stops cleanly (what the launcher's N
  and S do). `--samples K` keeps only the first K records of each (connection kind, direction, id) per part.

## Files

| file | what |
|---|---|
| `Record capture.cmd`, `record.ps1` | the launcher: checks, start, N / C / S, scrub, decode, check, summary |
| `capture-poe-proton.sh`, `linux/` | Linux/Proton launcher, GumJS `LD_PRELOAD` loader (`proton-recorder.cpp`) and receiver (`proton_capture.py`) |
| `frida\record-all.js` | the Frida script: finds the hook sites by signature, copies messages into a queue |
| `frida\run.py` | the runner: attaches, writes the records (scrubbed), parts, samples, clean stop |
| `client_version.py` | identifies a client build (exe SHA-256, file version, link time) and checks it against `verified-versions.json` |
| `verified-versions.json` | the client builds the recorder was verified on, and the message ids its redaction and scrubbing cover on each |
| `capture_sigs.py` | checks the signatures against an exe on disk, without running it |
| `scrub_capture.py` | blanks identifiable information in place, same lengths |
| `check_capture.py` | is a capture complete and clean? |
| `capture_decode.py` | timeline and per-id summary; `--src <C# tree>` (or `CAPTURE_DECODE_SRC`, or a git-ignored `capture_decode.src` file holding the path) names ids from `const ushort …Id = 0x..` declarations |
| `capture_summary.py` | session summary (`.summary.json`, `.session.txt`) from the scrubbed files only |
| `capture_compare.py` | compares a capture byte for byte with the packet trace logs of a server you run yourself |
| `obs_sync.py` | optional OBS sync (obs-websocket v5, standard library only) |
| `tests\` | self-tests, no client needed: `python tests\test_capture_tools.py` |

## Output (one JSON object per line)

Each part starts with a header line, `{"client": {...}}`: the build it was recorded on, read from the exe of the
process run.py attached to (`game_version` (null when it isn't listed but not newer than a listed build, then
`not_newer_than` names that build), `exe` name, `size`, `file_version`, `link_time`, `sha256`, and `path`, that
exe's path with your home folder and user name replaced). Captures made before this check have no header: they are
from past builds. Every other line is one message:

| key | meaning |
|---|---|
| `seq` | order of recording (0, 1, …), continues across parts |
| `t` | ms since the script loaded (`t0` in the `.log` gives the wall-clock time of `t` = 0) |
| `dir` | `S2C` or `C2S` |
| `conn` | connection number in this capture |
| `len` | the message's length in bytes, id included |
| `hex` | the payload, id first (u16 big-endian, no length prefix); only the id when redacted |
| `framed` | C2S only: `send` (one instance message) or `flush` (one flushed chunk: login messages, and instance messages sent outside the locked send path) |
| `kept` | present when redacted: bytes kept (2, the id) |
| `scrubbed` | present when personal data was blanked: byte ranges of the payload |
| `held` | C2S, at detach: a message the client was still writing (may be partial) |

A connection's kind is its first client message: `0x0002` login, `0x000f` instance. S2C order within a connection is
the client's processing order, C2S order its write order; the two are interleaved by `seq`.

## What is removed, and the limits

**Redaction** (id and length kept, payload dropped): every client message on the login connection (password digest,
saved-login token, machine ids), its `0x0004` login result and `0x0014`/`0x0016` instance info (host, ticket, key);
on the instance connection the client's `0x000f` ticket and `0x000e` hello and the server's `0x0027` (next instance's
host, ticket and key, sent on every area change). On a connection whose opening was not seen, every client message and
those server ids are redacted too (fail-closed).

**Scrubbing** (in place, same length, so messages still parse; characters become `X`). Ids as the official 3.30.0e
client uses them:

| connection, direction, id | what | blanked |
|---|---|---|
| login S→C 0x0015 / 0x0017 | character list | names (leagues kept); names learned |
| instance C→S 0x0015 | chat you type | text |
| instance S→C 0x0017 | chat line | sender, text, guild tag; sender and tag learned |
| instance S→C 0x00ad | friend/guild list entry | account, status, character; learned |
| instance S→C 0x00cf | friend | account, note; learned |
| instance S→C 0x0150 | guild | name and member accounts; learned |
| instance S→C 0x02cb | entity created | a player's name (UTF-16LE); learned |
| instance C→S 0x02dd | hardware/system report | whole payload zeroed |
| instance C→S, other ids (not 0x001b) | starts with a text of 2+ characters (e.g. your character name) | that text |
| everywhere | every learned name as UTF-8, UTF-16LE, UTF-16BE and the client's wide string; any run of 32+ hex digits | `X` |

A layout that doesn't parse has its payload zeroed (fail-closed). The text files next to a capture get learned names,
your home folder and Windows user name replaced. `check_capture.py` re-runs the scrubber as a dry run: anything it would
still change, a chat record without `scrubbed`, or a learned name in a text file is a **LEAK**. A capture whose header
names a build newer than every build in `verified-versions.json` and not listed is **UNVERIFIED** (exit code 3; a
LEAK still wins with 1). A capture without a header is from before the version check, so from a past build: OK.

**Limits — check before sharing:**
- Names are learned only from the messages above. A name that arrives only elsewhere (party, trade or duel invites,
  whispers outside 0x0017, the party list: ids not identified) is blanked only if the same name was learned elsewhere.
- Some official login messages are not identified (0x0041, 0x0047, 0x0011, 0x0015/0x0017 blobs). A session or web token in one
  of them would be recorded in full.
- Names are learned from unscrubbed records only: if run.py is killed before its final pass, a name first learned late
  stays in earlier records, and the scripts can't re-learn it from already-scrubbed files.
- Kept on purpose: leagues, stash tab names, item, monster and area data.

## How it hooks

No fixed addresses: at load, `record-all.js` scans the module's `.text` for three byte patterns (its `/*SIGS*/` block),
requires exactly one match each (else it throws and records nothing) and reads every struct offset from the matched
instructions.

| signature | site | captures |
|---|---|---|
| `recv_commit` | the network message pump, right after a message is deserialised | the decrypted receive ring for that message |
| `send_flush` | the socket flush, under the stream lock, before it encrypts | the plaintext about to be encrypted |
| `send_locked` | the locked send of one instance message | where each instance message starts |

Hooks only copy bytes into a queue; a 200 ms timer sends batches to run.py, which writes the lines, so the game's
threads never format anything. Checked on client builds 3.29.3d and 3.30.0e (link time 0x6b0cc6a3).

## Verified client versions

The scrubbing above is only as good as the message layouts it knows, and a new client build can move or change them.
So the check is about future releases: the recorder records a build listed in `verified-versions.json` (retail
3.30.0e, `PathOfExileSteam.exe`, SHA-256 `1569091b…f137`, link time `0x6b0cc6a3`, right now) or any build that is
not newer than the newest listed one; current and past builds count as verified. When a newer build comes out, the
launcher and run.py stop with an error naming the build they found and the verified ones, and `check_capture.py`
says UNVERIFIED for a capture whose header names such a build. There is no override flag: update the recorder, or
verify the new build and add it.

A listed build is its exe's SHA-256 plus its file version (the official exe has no version resource, so that is
`null`); the hooks are in the exe itself, so no other file is hashed. "Newer" compares the exe's PE link time (the
build time in its header, always there, later for every release). The exe also holds its version as text
("3.30.0e"), but finding it means searching the whole 80 MB file for a pattern, and comparing such versions is
guesswork, so the link time is used. An exe without a link time is never taken for a past build.

### Which install

The build checked must be the one recorded, so the recorder takes, in this order: the exe or install folder you
give (`record.ps1 -Exe`, alias `-Game`; run.py's target), else the game process running now (its exe is the build
it would record; the launcher then asks you to close it and records that exe when it starts again), else the only
install it finds (Steam's `libraryfolders.vdf` and each library's `appmanifest_238960.acf`, then the standalone
`Grinding Gear Games\Path of Exile`). If it finds several and none is running, it asks you to pick one instead of
guessing. Whatever was chosen, run.py checks the exe of the process it attaches to again, right before attaching.

To verify a new build:
1. `python client_version.py "<path>\PathOfExileSteam.exe"` prints the build's fields (and exits 1 while it is
   newer than every listed build). `python capture_sigs.py` on the same exe must find each hook once (else see "A new client build" below).
2. Add an entry to a local copy of `verified-versions.json` with those fields, `game_version` from the patch notes and
   today's date in `verified`, so you can record a short **test session**: log in, open the character list, walk into
   a town and an area, chat once, open the friends and guild panels. Don't share it.
3. Run `scrub_capture.py` and `check_capture.py` on every part: everything OK, no LEAK. Then look for your account and
   character names yourself in the records (as UTF-8, UTF-16LE and hex) and in the text files: none may be left. A
   message id that moved (e.g. the character list going from 0x0015 to 0x0017) shows up here: fix the scrubber and
   its tests first, then record a new test session.
4. Fill in `redacted` and `scrubbed` with the ids the scrubber covers on that build, delete the test session and send
   the entry with any fixes. An entry is only added after these steps.

### A new client build

Run `python capture_sigs.py <exe>` (the launcher does). If a signature matches 0 or 2+ times:
1. Find the functions again in the new exe with a disassembler: the pump by its string "Unable to deserialise packet
   with pid"; the flush by its `WSAEWOULDBLOCK` (0x2733) retry and the encrypt call through the stream's cipher
   vtable; send_locked as the function every instance send calls (stream from the instance client, a lock flag set
   to 1, the message's vtable+8 called under an SRW lock).
2. Take the same instruction run as the old pattern, wildcard (`??`) struct offsets, displacements and relative
   targets, keep opcodes and registers. Update `pattern`, `hook` and the `fields` byte offsets.
3. `capture_sigs.py` again: one match each, plausible offsets.

## Linux/Proton

Direct Frida attachment to a Wine/Proton process is unreliable, so on Linux x86_64 the recorder preloads Frida GumJS
into the Wine process (`LD_PRELOAD`) before Wine replaces its ELF image, then loads the same `frida/record-all.js`
hooks and streams batches over a private Unix domain socket (`0o700` directory, `0o600` socket, `SO_PEERCRED` UID
check).

Requirements: Linux x86_64, Python 3, `pefile` (`pip install pefile`, for build verification), `g++`, and either
`umu-run` (`umu-launcher`) or Steam launch options. The first run asks the same one-time risk prompt (`consent.py`),
checks the game exe against `verified-versions.json` (`client_version.py`, re-checked when the client connects),
downloads the pinned Frida GumJS devkit (`17.26.2`, SHA-256 checked) into `linux/.tools/`, and compiles
`linux/.build/proton-recorder.so` (both git-ignored).

```
./capture-poe-proton.sh                   # launches Path of Exile via umu-run/Proton and records both directions
./capture-poe-proton.sh --steam-options   # prints Steam launch options and waits for you to launch from Steam
```

Options (`./capture-poe-proton.sh --help`): `--exe`, `--prefix`, `--proton`, `--records <path.jsonl>`, `--start-steam`,
`--no-check`, and `--no-redact` (local verification only; sent over the control socket by the receiver, never put in
Steam launch options). If `Proton - Experimental` is not found in your Steam libraries, the `GE-Proton` fallback lets
`umu-run` download Proton (pass `--proton <path>` to pick a local Proton folder instead). When using `--steam-options`,
clear Path of Exile's Steam Launch Options again once you are done recording so later launches do not keep preloading
the library. Press **Ctrl-C** before closing the game to flush the final queue, detach the hooks, and leave the game
running. Output is the same scrubbed JSONL format (starting with the `{"client": ...}` header line, plus sibling `.log`) as
`frida/run.py`, followed by `check_capture.py`, and the same warning and scrubbing limits above apply.

## Video (OBS)

If OBS runs with its WebSocket server on (Tools > WebSocket Server Settings, port 4455), the launcher starts OBS's
recording with the capture, adds a chapter `part <k>` at each N (OBS 30.2+, Hybrid MP4) and stops it at S. Password:
`OBS_WEBSOCKET_PASSWORD` (also `OBS_WEBSOCKET_PORT`, `OBS_WEBSOCKET_HOST`), else an `obs.json` next to the scripts:
`{"host": "127.0.0.1", "port": 4455, "password": "..."}` (git-ignored; never commit it). `capture-<t>.obs.txt` logs
when the video started, so a record's video time is `t0 + t − record_start`.

## Other limits

- Bytes after a message the client fails to parse are not recorded (the client drops the connection then anyway).
- Times are the recorder's, not the server's; `seq` orders the two directions only to within a hook's latency.
- Messages in the last moment before a detach can be lost if the game closes first: stop with S / Ctrl-C first.

## License

MIT, see [LICENSE](LICENSE).
