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

## Documentation

The full guide is in [docs/](docs/README.md): install, recording, privacy and the checks, output files,
troubleshooting, and [validating a new game version](docs/new-game-version.md).

## Quick start

1. Close the game.
2. Double-click **`Record capture.cmd`**. It picks the game install to record (see "Which install"; or run
   `powershell -File record.ps1 -Exe "<PathOfExileSteam.exe or PathOfExile.exe, or its install folder>"`), checks
   this game build is a verified one (`client_version.py`, see "Verified client versions") and that the hooks fit it
   (`capture_sigs.py`), and asks for a full or a sample capture.
3. Start the game when told; the recorder attaches as it starts, so the login is recorded too.
4. Play. In the launcher window: **M** = marker (a numbered mark at that moment, within about 0.3 s, e.g. right before you open a box;
   asks an optional label; an OBS chapter `marker <n>`), **N** = next item (ends the current part, asks an optional label,
   goes on recording), **C** = check the current part, **S** = stop cleanly. **Stop with S before closing the game.**
5. At S it scrubs all parts again, decodes them and checks every part (OK / WAIT / LEAK / UNVERIFIED / NOLIST), then writes
   a session summary. Files go to `logs\capture-<time>*` next to the scripts. A LEAK offers to delete the capture.

Manual use:

```
python client_version.py "<path>\PathOfExileSteam.exe"              # offline: is this build verified? (exit 1 if not)
                                                                     # exit 4: verified-versions.json can't be read
python client_version.py --find                                      # which install would be recorded (exit 2: pick one)
python capture_sigs.py "<path>\PathOfExileSteam.exe"                 # offline: do the hooks match this build?
python frida\run.py PathOfExileSteam.exe --follow --records logs\cap.jsonl --log logs\cap.log frida\record-all.js
python scrub_capture.py logs\cap.jsonl                               # blank names again with everything learned
python check_capture.py logs\cap.jsonl                               # OK / WAIT / LEAK / UNVERIFIED / NOLIST per check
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
| `capture_summary.py` | session summary (`.summary.json`, `.session.txt`) from the scrubbed files only, with a zone index and the markers |
| `capture_compare.py` | compares a capture byte for byte with the packet trace logs of a server you run yourself |
| `obs_sync.py` | optional OBS sync (obs-websocket v5, standard library only) |
| `tests\` | self-tests, no client needed: `python tests\test_capture_tools.py` |
| `analysis\` | `capq.py`: query a recorded session (zones, entities, time windows, ids, decoded messages); `decoders.py`, `messages-3.30.json`; self-tests `python analysis\tests\test_capq.py` |
| `replay\` | offline single-client capture replay server and client patcher ([replay/README.md](replay/README.md)); self-tests `python -m unittest discover -s replay/tests` |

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

**Scrubbing** (in place, same length, so messages still parse; characters become `X`). Ids as the official 3.30.0f
client uses them:

| connection, direction, id | what | blanked |
|---|---|---|
| login S→C 0x0015 / 0x0017 | character list | names (leagues kept); names learned |
| instance C→S 0x0015 | chat you type | text |
| instance S→C 0x0017 | chat line | sender, text, guild tag; sender and tag learned |
| instance S→C 0x00ac (3.29: 0x00a6) | hideout visit owner | owner account tag; learned |
| instance S→C 0x00ad | friend/guild list entry | account, status, character; learned |
| instance S→C 0x00cf | friend | account, note; learned |
| instance S→C 0x0150 | guild | name and member accounts; learned |
| instance S→C 0x00c5 / 0x00c6 (3.29: 0x00bf / 0x00c0) | inventory delta / snapshot | structural `Base` `0x10` `WStr32` item notes (including nested skin-transfer items) |
| instance C→S 0x01ae / 0x01af (3.29: 0x01a1 / 0x01a2) | item note / merchant listing price | note text; learned into nested item copies and text siblings |
| instance C→S 0x01ed..0x01f7, S→C 0x01ee..0x01f8 (3.29: 0x01e0..0x01eb) | private trade market search/fetch/whisper/visit | payload zeroed past the 7-byte request header (or byte 2 if truncated); embedded account tags learned |
| instance S→C 0x02cb | entity created | a player's name (UTF-16LE); learned |
| instance C→S 0x02dd | hardware/system report | whole payload zeroed |
| instance C→S, other ids (not 0x001b/0x01a2) | starts with a text of 2+ characters (e.g. your character name) | that text |
| everywhere | every learned name/note as UTF-8, UTF-16LE, UTF-16BE and the client's wide string; UTF-16LE `WStr32` item price notes (`~b/o`, `~price`, ...); 3-segment JWT/base64url tokens; `Account#dddd` tags; any run of 32+ hex digits | `X` |

A layout that doesn't parse has its payload zeroed (fail-closed). The text files next to a capture get learned names,
your home folder and Windows user name replaced. `check_capture.py` re-runs the scrubber as a dry run: anything it would
still change, a chat record without `scrubbed`, or a learned name in a text file is a **LEAK**. A capture whose header
names a build newer than every build in `verified-versions.json` and not listed, a build without a link time, or
build info that can't be read is **UNVERIFIED** (exit code 3). If the recorder's own `verified-versions.json` can't be
read (missing, damaged, wrong fields), the build check is **NOLIST** (exit code 4; the leak checks still run): get a
fresh copy of the recorder. A LEAK wins with 1, then NOLIST, then UNVERIFIED. A capture without a header is from before
the version check, so from a past build: OK. `client_version.py` and `frida\run.py` stop with exit code 4 too when that
file can't be read: nothing is recorded.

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
threads never format anything. Checked on client builds 3.29.3d, 3.30.0e (link time 0x6b0cc6a3) and 3.30.0f
(link time 0x6b1bed23).

## Verified client versions

The scrubbing above is only as good as the message layouts it knows, and a new client build can move or change them.
So the check is about future releases: the recorder records a build listed in `verified-versions.json` (retail
3.30.0f, `PathOfExileSteam.exe`, SHA-256 `184eea03…e8aa`, link time `0x6b1bed23`, right now) or any build that is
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

To verify a new build and send it as a pull request, follow
[docs/new-game-version.md](docs/new-game-version.md): check the hooks, record a test session, check its scrubbing
(no names left), write the entry. An entry is only added after these steps.

### A new client build

Run `python capture_sigs.py <exe>` (the launcher does). If a signature matches 0 or 2+ times, the Frida script's
signatures need updating first: see
[docs/new-game-version.md, "If the hooks don't fit"](docs/new-game-version.md#if-the-hooks-dont-fit).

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
running. Output is the same scrubbed JSONL format (starting with the `{"client": ...}` header line, plus sibling `.log`)
as `frida/run.py`, followed by `check_capture.py` (propagating LEAK / UNVERIFIED / NOLIST exit codes), and the same
warning and scrubbing limits above apply.

## Video (OBS)

If OBS runs with its WebSocket server on (Tools > WebSocket Server Settings, port 4455), the launcher starts OBS's
recording with the capture, adds a chapter `part <k>` at each N and `marker <n>` at each M (OBS 30.2+, Hybrid MP4) and stops it at S. Password:
`OBS_WEBSOCKET_PASSWORD` (also `OBS_WEBSOCKET_PORT`, `OBS_WEBSOCKET_HOST`), else an `obs.json` next to the scripts:
`{"host": "127.0.0.1", "port": 4455, "password": "..."}` (git-ignored; never commit it). `capture-<t>.obs.txt` logs
when the video started (the session summary gives each zone's and marker's video time), so a record's video time is `t0 + t − record_start`.

## Zone index and markers

At S the session summary lists every zone visit (each area message S2C 0x001d on an instance connection), in time
order: area hash (the WorldAreas `HASH16`; the summary has no area names, map them with your own copy of
the game data), area level (0 = the area's own level), connection, the part and `seq` range, `t` range, message
count, wall-clock and video time, and the markers made in it (a marker is in the last zone that started at or before
it, also during the loading to the next one). Each marker (`capture-<t>.markers.txt`: number, UTC
time; saved at the key press, the label you type after it as a second line) gets the latest record at or before it
(its part and `seq`; the marker's `t` is its own time), its zone and its video time. Labels are scrubbed and
checked like the other text files (the label values only, not the JSON keys; a line not in the recorder's own shape is
scrubbed and checked whole, also its decoded strings): don't type names into them. A marker's time is when the launcher reads the M key:
within about 0.3 s of the press, or when a running C check or N ends if you press M during one. Keys typed while the
marker is saved start its label (Enter ends it, Backspace edits it, up to 200 characters; keys still waiting after
Enter are ignored, not run); Ctrl+C stops the recording, also at the
label prompt (AltGr+C types a character). After the game closed, M and N are refused (also typed as the label), and a label typed while it closed
is not saved (the marker is). S, N, C or M typed alone (upper case) as the label runs
that key right after it (M: the next marker). The markers file is scrubbed and checked at S: C and N leave it out. A
marker time more than a day before the recording or two days after it is kept but not placed, and the summary cuts a
label to 200 characters. If nothing was recorded, the markers file is deleted. The session
text lists the first 200 zones and markers (all are in the `.summary.json`); in a sampled part (`--samples K`) the
zones cover the kept records only.

## Analysing a session (analysis\)

`capq.py` loads every part of a session once (cached under `analysis\cache\` once the session is stopped and has its
`.summary.json`; git-ignored: it holds the capture's bytes, keep it as private as the logs) and answers the questions you otherwise script again for each capture:

    python -I analysis\capq.py 20250101-120000 zones                   zone visits, area, level, video time
    python -I analysis\capq.py 20250101-120000 ents Breach --zone 8    objects created in zone 8: lifetime and name
    python -I analysis\capq.py 20250101-120000 win 1890 1895 --zone 8  everything in a time window, per-frame chatter folded
    python -I analysis\capq.py 20250101-120000 ids --zone 8            message counts per id, with known meanings
    python -I analysis\capq.py 20250101-120000 find 01c7 --dec         every message of an id, decoded where a decoder exists

`messages-3.30.json` holds what each message id is known to mean (name, layout, SOURCED or ESTIMATED, whether it is
per-frame noise) and `decoders.py` the byte decoders for the ones worked out (area info, object create/remove/death,
position, movement, facing, inventories, stash tab list, Breach ring). Add to both as you learn more; the self-tests use
made-up bytes only, never a real capture's.

Names need the game's data, which this repository does not ship: `--client-db` takes an SQLite export of the data
tables (WorldAreas for area names and levels, MonsterVarieties and any table holding `Metadata/` paths for object
names, which are MurmurHash2 of the path, `<variety>@<level>` for monsters) and `--game-files` a zip of the
`.ot`/`.ao` files. Without them areas and objects show as hashes. `--logs` points at another logs folder (default
`logs\`), `--cache` at another cache folder, and `--conn N` picks a connection instead of a `--zone` (`zones` takes
neither). The path options
can also live in a git-ignored `analysis\capq.local.json`, keys with underscores and paths relative to `analysis\`,
e.g. `{"logs": "../logs", "client_db": "../data/client.db"}`. The caches are rebuilt when the logs or the data files
change.

## Replaying a session (replay\)

`replay\` plays back recorded `.jsonl` / `.capq` / `.capq.gz` captures offline into a patched **separate copy** of a supported Path of Exile client (`3.30.0e`, `3.29.3d`) using local Auth and Instance servers, multi-zone `0x0027` handoffs, and interactive/TCP playback controls (`pause`, `step`, `speed`, `seek_ms`, `seek_pkt`, `drop_opcode`, `drop_seq`). See [replay/README.md](replay/README.md) for the full guide.

```
python -m replay list logs\capture-20261209-215736.jsonl
python -m replay patch --source "<poe-install-dir>" --dest "<patched-copy-dir>" --generate-keys
python -m replay serve logs\capture-20261209-215736.jsonl --zones 0..2 --client-exe "<patched-copy-dir>\PathOfExileSteam.exe"
```

## Other limits

- Bytes after a message the client fails to parse are not recorded (the client drops the connection then anyway).
- Times are the recorder's, not the server's; `seq` orders the two directions only to within a hook's latency.
- Messages in the last moment before a detach can be lost if the game closes first: stop with S / Ctrl-C first.

## License

MIT, see [LICENSE](LICENSE).
