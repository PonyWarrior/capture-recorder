# Troubleshooting

The launcher's messages are in quotes; the `run.py` and script messages are as they print them.

## Before recording

| message | cause | what to do |
|---|---|---|
| `Python is not installed (or not on PATH).` | no `python` command | install Python 3 and tick "Add to PATH" |
| `Cannot record without frida and pefile.` / `Installing frida/pefile failed` | the packages are missing | `python -m pip install frida pefile`, read its error |
| `Not accepted: the recorder won't run.` / `The risk was not accepted: nothing was recorded.` | the risk prompt was not answered `yes` | run again and answer `yes` only if you accept the risk ([Install and first run](install.md)) |
| `The risk warning (README.md) has not been accepted yet, and there is no console to ask in. ...` | `run.py` was started without a console | run `python consent.py` once in a console |
| `several installs of the game found:` / `the game runs from several installs:` / `no install of the game found ...` | the recorder can't tell which install to record | paste the exe or its folder when the launcher asks, or `record.ps1 -Exe "<path>"`, or give it to `run.py` ([Which install](recording.md#which-install-is-recorded)) |
| `<folder>: no game exe (...) in this folder: give the exe itself` / `more than one game exe` | the folder doesn't hold exactly one of `PathOfExileSteam.exe`, `PathOfExile.exe` | give the exe's full path |
| `<path>: no such exe or install folder` | typo, or the path moved | check the path |
| `This client build is not verified: the recorder only records verified builds (see above).` / `client build not verified for recording (newer than every verified build): ...` | the game was updated after the newest entry in `verified-versions.json` (the text in brackets can also say the build has no link time, or its build info is invalid) | don't work around it (there is no override). Update the recorder (`git pull`); if no one has verified this build yet, see [Validating a new game version](new-game-version.md) |
| `The game exe couldn't be read, so its build can't be checked (see above).` | the exe is missing or can't be opened (locked, no permission) (`client_version.py` exit 2). A file that isn't a valid exe gives the "not verified" row above instead, with "no link time" | check the path; repair the game install if needed |
| `The recorder's verified-versions.json couldn't be read (see above): get a fresh copy of the recorder.` / `verified-versions.json: ...` | the recorder's own list of verified builds is missing or damaged (`client_version.py` exit 4) | `git pull` or download the recorder again; don't edit the file by hand to get past this |
| `The game was updated and the recorder no longer fits it. See README.md, 'A new client build', with this file: ...` | a hook signature matches 0 or 2+ times in this exe | the signatures need updating: [Validating a new game version](new-game-version.md#if-the-hooks-dont-fit) |
| `Path of Exile is running. CLOSE THE GAME, then press Enter` | the recorder must attach as the game starts, to record the login | close the game |
| `An old recorder is still running (its window was closed). Stop it?` | a launcher window was closed instead of stopped with S | answer Y |
| `The recorder did not start: ...` | `run.py` exited at once; the text is its error (also in `capture-<time>.err.txt`) | read the error; often one of the rows above |

## While recording

| message | cause | what to do |
|---|---|---|
| `Not recording yet: start the game first.` | N before the recorder attached | start the game |
| `Nothing recorded in this part yet: N ignored.` | N on an empty part | play a little first |
| `The recorder did not answer: still recording (C checks the part it had).` | the split took over 10 minutes | keep recording; the stop finds every part on disk |
| `RECORDER ERROR: ...` | the Frida script reported an error | press S, close the game, keep the window's text and the `.log` |
| `The game closed or restarted: recording ended.` | the client exited | press S to finish the capture |
| WAIT lines at C | not seen yet (no login, no zone change, ...) | play on: log in, walk a few steps, change area, then C again |
| `A SECRET OR A NAME WAS RECORDED: press S, close the game, the files will be deleted` | a LEAK | press S; at the end, delete the capture |
| connection kind `?` in the timeline | `run.py` attached to a running game, so the connection's first message wasn't seen | use `--follow` (the launcher always does) |

## After stopping

| message | cause | what to do |
|---|---|---|
| `The recorder ended by itself (crashed or was killed, see ...err.txt)` | `run.py` died | what was recorded is kept and scrubbed by the launcher; check it |
| `The recorder did not stop in 10 minutes and was killed before its final scrub` | a very long session | a name learned late may be left in earlier records: run `scrub_capture.py` on all parts, then `check_capture.py` |
| `Nothing was recorded (the game was never started, or the recorder failed).` | no records file | read the lines it shows from `.err.txt` |
| `This capture is not from a verified client build (UNVERIFIED above)` | the header names a newer, unlisted build, or its build info is missing a link time or can't be read | don't use or share it |
| `The client build wasn't checked: the recorder's verified-versions.json couldn't be read (NOLIST above).` (at C or N) / `This capture's client build wasn't checked: the recorder's verified-versions.json couldn't be read (NOLIST above). ...` (at S) | the recorder's own `verified-versions.json` is missing or damaged (exit 4) | get a fresh copy of the recorder, then `check_capture.py` on each part; until then don't use or share it |
| `Some checks never passed (see WAIT lines): the capture may be incomplete.` | e.g. no zone change happened | fine for a short test; otherwise record again |

## Manual `run.py`

| message | cause |
|---|---|
| `verified-versions.json: ...: not attaching` | the recorder's own list of verified builds is missing or damaged (exit 4): get a fresh copy of the recorder |
| `FileExistsError` on the records file | `--records` must name a new file: run.py never appends to a capture |
| `record-all.js needs --records ...`, `--rotate-file needs --records`, `--samples needs --records and K >= 0` | missing `--records` (exit 2) |
| `no process matching '<name>'` / `no process started from '<path>'` | without `--follow`, the game must already be running |
| `can't read the client process's exe path, so its build can't be checked: not attaching` | Windows didn't give the process's path (another user's process, or not enough rights) |
