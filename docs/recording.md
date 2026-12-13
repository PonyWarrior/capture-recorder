# Recording

## Which install is recorded

The build that is checked must be the build that is recorded, so the recorder picks the game exe in this order:

1. The exe or install folder you give: `record.ps1 -Exe "<path>"` (alias `-Game`), or `run.py`'s target. A folder
   must hold exactly one of `PathOfExileSteam.exe` (Steam) or `PathOfExile.exe` (standalone); with none or both, give
   the exe itself.
2. Else the game process running now: its exe is the build that would be recorded. The launcher then asks you to close
   the game and records that exe when it starts again.
3. Else the only install found: Steam's `libraryfolders.vdf` and each library's `appmanifest_238960.acf`, then the
   standalone `Grinding Gear Games\Path of Exile` folder under Program Files.
4. Several installs and none running, the game running from several installs, or no install found: it doesn't
   guess. The launcher asks you to paste the exe or
   folder; `client_version.py --find` exits 2.

To see which exe would be picked, and whether its build is accepted, without recording anything:

```
python client_version.py --find
python client_version.py "<path>\PathOfExileSteam.exe"
```

`--find` prints the exe's path (exit 0) or why it can't choose (exit 2). The second prints the build as JSON and exits
0 if it is accepted, 1 if it is not verified (see [Validating a new game version](new-game-version.md)), 2 if the exe
can't be read, 4 if the recorder's own `verified-versions.json` can't be read (get a fresh copy of the recorder). Both
only read files.

Whatever was picked, `run.py` reads the exe of the very process it is about to attach to and checks that build again
right before attaching.

## With the launcher (recommended)

1. Close the game.
2. Double-click **`Record capture.cmd`** (or run `powershell -File record.ps1 [-Exe "<exe or folder>"]`).
3. The launcher goes through:
   - **[1/4]** Python, `frida` and `pefile` (offers to install them), then the risk prompt (once).
   - **[2/4]** Picks the install (above), checks its build with `client_version.py`, then checks with
     `capture_sigs.py` that the three hooks are found exactly once in that exe. Either failing stops here, before
     anything is started.
   - **[3/4]** That exe must not be running (it asks you to close it), and an old recorder left running for the same
     exe is offered to be stopped.
   - Asks: `1` full capture (every message, the default) or `2` sample capture (only the first 3 messages of each kind
     per part: small files).
   - **[4/4]** Starts `frida\run.py` hidden, waiting for the game.
4. Start the game when told. The recorder attaches as the process starts, so the login is recorded too.
5. Play. Keys in the launcher window:
   - **N**: next item. Ends the current part (it is scrubbed, decoded and checked), asks an optional label, and goes
     on recording into the next part without detaching.
   - **M**: a numbered marker at this moment (e.g. right before you open a strongbox), an OBS chapter, and an optional
     label. See [Markers](#markers).
   - **C**: check the current part now (`check_capture.py`). Check once in town after a few steps, and again after
     your first zone change.
   - **S** (or Ctrl-C): stop cleanly.
6. **Stop with S before closing the game.** At S the recorder detaches, scrubs the whole session again with every
   name it learned, writes the decoded text files and the session summary, and checks every part. If any part says
   LEAK it offers to delete the whole capture.

The files are `logs\capture-<yyyyMMdd-HHmmss>*`; see [Output files](output.md).

## By hand: `frida\run.py`

```
python frida\run.py <target> frida\record-all.js --records logs\cap.jsonl --log logs\cap.log [options]
```

`<target>` is a pid, a process name (`PathOfExileSteam.exe`), or the exe's full path or its install folder. With a
path or a folder its build is checked at once, and only a process started from that exe is attached to.

| option | what it does |
|---|---|
| `--follow` | wait for a **new** process matching the target and attach as it starts (records the login). Without it, run.py attaches to the running client; a connection already open then has no opening message and its kind shows as `?` |
| `--records F` | write the message records to `F` (JSONL). `F` must not exist yet. Required by `record-all.js` |
| `--log F` | also append run.py's status lines to `F` (attach, rotate, detach, errors) |
| `--seconds S` | stop after `S` seconds (0 = until stopped) |
| `--stop-file F` | detach cleanly (as Ctrl-C) once `F` exists. The launcher's S |
| `--rotate-file F` | once `F` exists, end the current part and start `<records>-part2.jsonl`, `-part3`, ... staying attached; `F` is deleted after a `{"rotated": ...}` line is logged. The launcher's N |
| `--samples K` | keep only the first `K` records of each message id per direction and connection kind in each part (still scrubbed); 0 = all |
| `--no-redact` | keep login credentials and tickets and don't scrub. **Only** for checking against a server you run yourself |
| `--finish-rpc NAME` | call this exported function of the script before detaching (`--records` implies `finish`) |

Stop with Ctrl-C (or the stop file) before closing the game: run.py flushes the last batch, scrubs the whole session
again and detaches. It never kills the client. If it stops before attaching (a refused build, no such process,
Ctrl-C or the stop file while waiting), it removes the records file it created, so the same command can be run again.
`record-all.js` without `--records`, and `--rotate-file` or `--samples` without it, are refused at once (exit 2).

After a manual recording, run the same steps the launcher runs at S (all parts of a session together):

```
python scrub_capture.py logs\cap.jsonl logs\cap-part2.jsonl
python capture_decode.py logs\cap.jsonl
python check_capture.py logs\cap.jsonl
python capture_summary.py logs\cap.jsonl --exe "<path>\PathOfExileSteam.exe"
```

## Markers

M in the launcher saves a numbered marker to `capture-<time>.markers.txt` (one JSON line: number and UTC time),
adds an OBS chapter `marker <n>`, then asks for an optional label (a second line). Keys typed while the marker is
saved start the label; Enter ends it (keys still waiting then are ignored), Backspace edits it, Ctrl+C stops the
recording. S, N, C or M typed alone (upper case) as the
label runs that key. The markers file is scrubbed and checked at S (C and N leave it out). After the game closed, M and N are refused, and a label typed while it closed is not saved. At S the session summary lists every zone visit and
places each marker in its part, record, zone and video time; see the README's
[Zone index and markers](../README.md#zone-index-and-markers). Labels are scrubbed and checked like the other text
files: don't type names into them.

## Video (OBS)

If OBS runs with its WebSocket server on (Tools > WebSocket Server Settings, port 4455), the launcher starts OBS's
recording with the capture, adds a chapter `part <k>` at each N (OBS 30.2+, Hybrid MP4) and stops it at S. Without OBS
it says so in one grey line and records anyway. The password comes from `OBS_WEBSOCKET_PASSWORD` (also
`OBS_WEBSOCKET_PORT`, `OBS_WEBSOCKET_HOST`), else from an `obs.json` next to the scripts:
`{"host": "127.0.0.1", "port": 4455, "password": "..."}` (git-ignored; never commit it). `capture-<time>.obs.txt` logs
when the video started, so a record's video time is `t0 + t − record_start`.
