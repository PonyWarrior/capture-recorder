<!-- For adding a client build to verified-versions.json. Steps: docs/new-game-version.md.
     Never attach a capture, a log, a timeline or a screenshot, and don't write any account, character, guild or
     friend name here. Remove the "path" line from the client_version.py output. -->

## New client build: <game version, e.g. 3.31.0>

Released: <date> (<link to the official patch notes>)

### The build

`python client_version.py "<path>\PathOfExileSteam.exe"` (on main, before the entry: exit 1):

```
<paste the JSON, without "path">
```

### Hooks

`python capture_sigs.py "<path>\PathOfExileSteam.exe"`:

```
<paste the 4 lines; in the first one, keep only the exe's name>
```

### Test session

<one line: what you did, e.g. "logged in (2 characters on the list), town, one area, one chat line, friends and guild
panels"; parts: N>

`python check_capture.py` on each part (with the entry added):

```
<paste the output of each part>
```

- Name search (docs/privacy-and-checks.md, "Before you share a capture"): <N> names searched (account,
  each character, guild, a friend), all `not found`, in every `.jsonl` part and the `.log`, `.timeline.txt` and
  `.summary.txt` files.
- Message ids that changed on this build: <none / list them, with the code changes below>

### Checklist

- [ ] On the latest main; no one else has added this build yet
- [ ] `capture_sigs.py`: each signature `1 match(es)`, no `UNKNOWN BYTES` or `OFFSETS DIFFER`, exit 0
- [ ] Test session recorded with the launcher (`--follow`, so the login is in it) and stopped with S
- [ ] Every part: `check_capture.py` exit 0; the first line says `client build verified: <this version>`; the chat
      count is at least 1; no WAIT
- [ ] The character list was scrubbed (`scrubbed character list` in the scrub output, or `scrubbed` on that record)
- [ ] Name search: nothing found
- [ ] Entry added in `link_time` order in `verified-versions.json` (normally last: newest link time last), `verified` = the date of the test
      session, `redacted` / `scrubbed` match what the code covers on this build
- [ ] Moved ids or signatures are fixed in the code, with tests
- [ ] README lines naming the newest verified build updated
- [ ] `python tests\test_capture_tools.py` passes; `python tests\check_verified_versions.py` says OK
- [ ] The test session is deleted and nothing from it is attached
