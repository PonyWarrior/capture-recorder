# Output files

The launcher writes everything to `logs\` next to the scripts, named after the start time:
`capture-<yyyyMMdd-HHmmss>`. Keep these files private.

| file | written by | what is in it |
|---|---|---|
| `capture-<time>.jsonl` | `run.py` | part 1 of the records: one JSON object per line (below) |
| `capture-<time>-part<k>.jsonl` | `run.py` | part k, after each N (`--rotate-file`). An empty last part is removed |
| `capture-<time>.log` | `run.py` | the runner's status lines: `loaded`, `attached`, the script's messages (including `t0` in `recorder`), `rotated`, `detached`, errors |
| `capture-<time>.out.txt`, `.err.txt` | the launcher | run.py's console output and errors (look here when the recorder didn't start) |
| `capture-<time>.parts.txt` | the launcher | one line per finished part: `part <k>`, its file, your label |
| `capture-<time>.markers.txt` | the launcher | one JSON line per M marker (number, UTC time) and one per label you typed |
| `capture-<time>.timeline.txt` | `capture_decode.py` | every message in order: time, connection (`l` login, `i` instance, `?` unknown), direction, id, length, the first payload bytes |
| `capture-<time>.summary.txt` | `capture_decode.py` | per connection kind, direction and id: count, bytes, min and max length |
| `capture-<time>.summary.json`, `.session.txt` | `capture_summary.py` | the session summary: recorder start and stop, the client exe (size, link time), every hook's address and bytes compared with the exe file, `capture_sigs.py`'s result, message counts per part, zone changes with their wall-clock time, the zone index (every area visit) and the markers placed in it, OBS times, the scrub result and each part's check |
| `capture-<time>.obs.txt` | `obs_sync.py` | only with OBS: when the video started and stopped, chapters (the video's file name, never its folder) |
| `sigs-failed-<time>.txt` | the launcher | only when the hooks don't fit the build: `capture_sigs.py`'s output, for [a new client build](new-game-version.md) |

Each part has its own `.timeline.txt` and `.summary.txt` (`capture-<time>-part2.timeline.txt`, ...). The text files
get the same scrubbing as the records (learned names, your home folder and user name).

## The records (`.jsonl`)

The first line of each part is a header with the client build the part was recorded on, read from the exe of the
process `run.py` attached to:

```
{"client": {"game_version": "3.30.0e", "exe": "PathOfExileSteam.exe", "size": 79950680, "file_version": null,
            "link_time": "0x6b0cc6a3", "sha256": "1569...f137", "path": "<the exe's path>"}}
```

(one line in the file). `game_version` is `null` for a build that isn't listed but isn't newer than the newest listed
one; then `not_newer_than` names that build. `path` has your home folder and user name replaced. Captures made
before the version check have no header. A header line whose `client` can't be read (null, not an object, no
SHA-256 or link time) is not taken for "no header": `check_capture.py` says UNVERIFIED.

Every other line is one message:

| key | meaning |
|---|---|
| `seq` | order of recording (0, 1, …), continues across parts |
| `t` | ms since the script loaded (`t0` in the `.log` gives the wall-clock time of `t` = 0) |
| `dir` | `S2C` (server to client, after decryption) or `C2S` (client to server, before encryption) |
| `conn` | connection number in this capture |
| `len` | the message's length in bytes, id included |
| `hex` | the payload, id first (u16 big-endian, no length prefix); only the id when redacted |
| `framed` | C2S only: `send` (one instance message) or `flush` (one flushed chunk: login messages, and instance messages sent outside the locked send path) |
| `kept` | present when redacted: bytes kept (2, the id) |
| `scrubbed` | present when personal data was blanked: byte ranges of the payload |
| `held` | C2S, at detach: a message the client was still writing (may be partial) |

A connection's kind is its first client message: `0x0002` login, `0x000f` instance.

## Reading a capture

```
python capture_decode.py logs\capture-<time>.jsonl                       # writes the .timeline.txt and .summary.txt
python capture_decode.py logs\capture-<time>.jsonl --id 0x0004,0x0017 --head 16 --out logs\some-name
python capture_summary.py logs\capture-<time>.jsonl --exe "<path>\PathOfExileSteam.exe"
```

`--id` keeps only those ids in the timeline, `--head N` shows N payload bytes per line (0 = all), `--out` sets the
output prefix. `--src <C# source folder>` names ids from `const ushort …Id = 0x..` declarations (see the main README).
