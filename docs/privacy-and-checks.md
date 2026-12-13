# Privacy and checks

## What is removed

The reference list (which message ids are redacted, which fields are scrubbed, and the limits) is in the main README,
[What is removed, and the limits](../README.md#what-is-removed-and-the-limits). In short:

- **Redacted** (only the id and the length are kept): secrets. Every client message on the login connection, the
  login result `0x0004`, the instance info `0x0014`/`0x0016` (host, ticket, key), the instance connection's `0x000f`
  ticket and `0x000e` hello, and the server's `0x0027` zone-change ticket. This happens inside the Frida script, so
  the bytes never reach the disk.
- **Scrubbed** (blanked in place at the same length, so messages still parse): character, account and guild names,
  chat, the hardware report. `run.py` scrubs every record before writing it; names it learns along the way (from the
  character list, chat, friends and guild messages, player entities) are then blanked everywhere they appear, in every
  encoding, and in the text files next to the capture. Your home folder and Windows user name are replaced in the
  files the tools write.
- A message whose layout doesn't parse is zeroed after its id (fail-closed).

The list of ids each verified build was checked with is in `verified-versions.json` (`redacted` and `scrubbed`).

## Scrubbing again

`run.py` scrubs as it records and once more over the whole session when it stops; the launcher runs the scrubber again
at S. To run it yourself, give all parts of one session together (names learned in one part are blanked in all):

```
python scrub_capture.py logs\capture-<time>.jsonl logs\capture-<time>-part2.jsonl
python scrub_capture.py --no-text logs\capture-<time>.jsonl     # the records only, not the text files
```

It rewrites the files in place and prints what it changed per session, e.g. `...: scrubbed character list 1` or
`...: scrubbed nothing new`.

## `check_capture.py`: results and exit codes

```
python check_capture.py logs\capture-<time>.jsonl
```

Checks one part (the session's other parts are read as context) and prints one line per check, for example:

```
OK    client build verified: 3.30.0e (PathOfExileSteam.exe, file version none, link time 0x6b0cc6a3, SHA-256 1569...)
OK    20572 messages recorded in this part (1016909 in the session)
OK    login connection recorded
OK    game (instance) connection recorded
OK    game traffic recorded both ways
OK    login: everything the client sent (password, token): 38 redacted
OK    login result 0x0004 seen
OK    zone change recorded
OK    identifiable info scrubbed (8 records, 4 chat)
```

| status | meaning | what to do |
|---|---|---|
| `OK` | the check passed | nothing |
| `WAIT` | something isn't recorded yet (no login, no game connection, no zone change, no traffic both ways) | while recording: play on (log in, walk, change area) and check again. After the stop: the capture is incomplete |
| `LEAK` | the capture holds what it must not: a secret that wasn't redacted, or identifiable information the scrubber would still change (names, chat, a character list not scrubbed, a learned name or your home folder in a text file) | delete the capture (the launcher offers to). For names only, `scrub_capture.py` on all parts and check again |
| `UNVERIFIED` | the capture's header names a client build newer than every build in `verified-versions.json` and not listed: its scrubbing was never checked on that build. A header whose build can't be compared (no link time) or read (damaged, missing fields) is UNVERIFIED too | don't use or share it; see [Validating a new game version](new-game-version.md) |
| `NOLIST` | the recorder's own `verified-versions.json` can't be read (missing, damaged, an entry without `game_version`, `sha256` or `verified`), so the capture's client build couldn't be checked. Replaces the first line; the leak checks still run | get a fresh copy of the recorder (`git pull` or download it again), then check the capture again; until then don't use or share it |

The first line is always the client build from the capture's header: `client build verified: <version>` (listed),
`client build not newer than verified <version>` (a past build), or `no client build in the capture header` (a capture
made before the version check, so from a past build). All three are OK. Otherwise it is UNVERIFIED, or NOLIST when the
capture has a header but the recorder's `verified-versions.json` can't be read.

Exit code (the worst status wins, in this order):

| exit | meaning |
|---|---|
| 1 | at least one LEAK |
| 4 | NOLIST, and no LEAK |
| 3 | UNVERIFIED, and no LEAK or NOLIST |
| 2 | some WAIT, and no LEAK, NOLIST or UNVERIFIED |
| 0 | everything OK |

`capture_summary.py` (run by the launcher at S) checks every part this way, plus the summary file itself, and exits
with the worst code of the session.

## Before you share a capture

The checks can only find what the scrubber knows about. Read the
[limits](../README.md#what-is-removed-and-the-limits) first, then:

1. Every part says OK (exit 0) in `check_capture.py`.
2. Search the records and the text files for your account name and character names yourself. A name can appear as
   plain text, or inside the `hex` payloads as UTF-8 or UTF-16LE bytes. This prints where a name is still found:

   ```
   python -c "import sys; n, f = sys.argv[1], open(sys.argv[2], encoding='utf-8', errors='replace').read().lower(); print([k for k, v in (('text', n.lower()), ('UTF-8 hex', n.encode().hex()), ('UTF-16LE hex', n.encode('utf-16-le').hex()), ('UTF-16BE hex', n.encode('utf-16-be').hex())) if v in f] or 'not found')" YourName logs\capture-<time>.jsonl
   ```

   Run it for each name, on each `.jsonl` part and on the sibling text files (`.log`, `.timeline.txt`, `.summary.txt`,
   `.session.txt`, `.summary.json`, `.parts.txt`, `.markers.txt`, `.obs.txt`).
3. Share only the files you need. Never share `obs.json`, and check videos separately: the recorder doesn't touch them.
