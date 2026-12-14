# Validating a new game version

The scrubber is only as good as the message layouts it knows, and a new client build can move or change them (3.30
moved the login character list from `0x0015` to `0x0017`, and the instance info from `0x0014` to `0x0016`). So the
recorder accepts only builds listed in `verified-versions.json`, or not newer than the newest listed one. This page is
how a new build gets listed: what to check, how to make the entry, what the pull request contains and how it is
reviewed. A static pass over the exe — identity, hooks and the detection side, before anything is attached — is in
[static-verification.md](static-verification.md).

## How you know a new build is out

The launcher stops in step [2/4], before starting anything:

```
client build not verified for recording (newer than every verified build): PathOfExileSteam.exe, file version none, link time 0x6c000000, SHA-256 abab...
verified builds:
  3.30.0e: PathOfExileSteam.exe, file version none, link time 0x6b0cc6a3, SHA-256 1569091b...f137 (verified 2026-12-11)
Update the recorder or verify this version (see README.md, "Verified client versions").
```

followed by `This client build is not verified: the recorder only records verified builds (see above).`.
`frida\run.py` exits with the same text, and `check_capture.py` says UNVERIFIED (exit 3) for a capture whose header
names such a build. "Newer" compares the exe's PE link time (its build time, in its header).

First update the recorder (`git pull`, or download the latest release): someone may have verified this build already.
If it is still refused, the steps below verify it.

A build is "the same" only if its exe's SHA-256 and file version match. A hotfix that ships a new exe is a new build,
even with the same version number.

## 1. Identify the build

```
python client_version.py "<path>\PathOfExileSteam.exe"
```

It reads the file only. For a new build it prints the fields an entry needs on stdout and the error above on stderr,
and exits 1:

```
{
 "exe": "PathOfExileSteam.exe",
 "size": 79950680,
 "file_version": null,
 "link_time": "0x6b0cc6a3",
 "sha256": "1569091b29105502f592e4c7f604065ee90aee0bc35f7ee34fb0ea5937b0f137",
 "path": "<path>\\PathOfExileSteam.exe"
}
```

(values of 3.30.0e shown). `file_version` is `null` for the official exe, which has no version resource. The game
version (`3.30.0e`) isn't in these fields: take it from the official patch notes of the release you installed.

## 2. Check the hooks still fit

```
python capture_sigs.py "<path>\PathOfExileSteam.exe"
```

Needed: each of the three signatures says `1 match(es)`, none says `UNKNOWN BYTES AT HOOK` or `OFFSETS DIFFER`, and the
exit code is 0. On 3.30.0e:

```
<path>\PathOfExileSteam.exe: link time 0x6b0cc6a3
recv_commit  1 match(es)  at 0x1429e6650  hook 0x1429e6653  {'cursor': '0x278', 'start': '0x268', 'end': '0x2a0', 'base': '0x298'}
send_flush   1 match(es)  at 0x140e08267  hook 0x140e08267  {'enc': '0x260', 'write': '0x258', 'base': '0x280'}
send_locked  1 match(es)  at 0x14217335f  hook 0x142173350  {'stream': '0xc700', 'uselock': '0x242'}
```

The addresses change with every build; the struct offsets (`cursor`, `enc`, `stream`, ...) usually don't. An offset
that changed is worth a look in a disassembler before going on. If a signature doesn't match exactly once, see
[If the hooks don't fit](#if-the-hooks-dont-fit).

## 3. Record a test session

To record the new build at all, add its entry to your local `verified-versions.json` first (step 5 says how), dated
today. This is the only time a build is recorded before it is verified, so:

- Use your own account, and treat the files as unsafe until the checks below pass. Don't share them.
- Record with the launcher (`Record capture.cmd`, full capture), so the login is recorded from the start.

In the session, make every scrubbed message appear at least once:

1. Log in with an account that has at least two characters, so the character list has names in it.
2. Pick a character and walk a few steps in town.
3. Send one chat message (local or party).
4. Open the friends list and, if you are in one, the guild panel.
5. Go to another area (a zone change).
6. Press S in the launcher, then close the game.

## 4. Check the scrubbing on this build

All of these must pass. If one doesn't, a message moved or changed: fix the scrubber (and its tests), then record a
new test session from step 3.

1. **check_capture.py.** Every part: exit 0, every line OK, no WAIT. The first line must be
   `client build verified: <the new version>` (the header holds the new build). The last line,
   `identifiable info scrubbed (N records, M chat)`, must have M of at least 1, since you sent a chat message. M = 0
   means the chat ids (`0x0015` client→server, `0x0017` server→client on the instance connection) moved.
2. **The login sequence.** Write the timeline with 12 payload bytes per message:

   ```
   python capture_decode.py logs\capture-<time>.jsonl --head 12 --out logs\login
   ```

   and open `logs\login.timeline.txt` (`--out` keeps the session's own timeline and summary as they are). On 3.30.0e its first lines are (two payloads cut short here, `nn` is the number of characters):

   ```
      14.919 #1l C>S 0x0002    134  [flush] [redacted]
      14.919 #1l S>C 0x003e     10   0000000000000000
      14.922 #1l S>C 0x0002    190   …
      15.145 #1l C>S 0x0005    213  [flush] [redacted]
      15.821 #1l C>S 0x001a      2  [flush] [redacted]
      15.837 #1l S>C 0x0004     58  [redacted]
      15.841 #1l S>C 0x0017    364   nn000c585858585858585858…
      16.210 #1l S>C 0x001d   1492   …
      17.159 #1l C>S 0x0010      7  [flush] [redacted]
      17.809 #1l S>C 0x0016    104  [redacted]
      17.886 #2i C>S 0x000f      6  [redacted]
      17.886 #2i C>S 0x000e     24  [redacted]
   ```

   (`#1l`: connection 1, login; `#2i`: connection 2, instance.) Check: every `C>S` on the login connection is
   `[redacted]`; the login result (`0x0004`) is redacted; the character list comes right after it, its first byte is
   the number of characters and the names are `58` bytes (`X`); the message right before the first instance connection (`#2i`) is the instance info and is redacted; on the
   instance connection `0x000f` and `0x000e` are redacted. A different id in one of these places means the id moved:
   update `CHAR_LIST_IDS` and `LAYOUTS` in `scrub_capture.py`, `REDACT` in `frida/record-all.js`, and the ids
   `check_capture.py` looks for, with tests. Because `run.py` already scrubs the character list live, the final
   `scrub_capture.py` pass usually prints `scrubbed nothing new`; confirm the `0x0017` record has `"scrubbed"` set.
3. **Zone change.** `check_capture.py` says `zone-change ticket 0x0027: N redacted` and `zone change recorded`.
4. **Names.** Search every part and the text files for your account name, each character name on the list, your guild
   name and one friend's name, with the command in
   [Before you share a capture](privacy-and-checks.md#before-you-share-a-capture). Every search must say
   `not found`. This is the check that catches a message the scrubber doesn't know (for example a moved friends list
   `0x00ad` / `0x00cf`, guild `0x0150` or entity `0x02cb` message).
5. **The hardware report.** If the client sent its instance `0x02dd`, every byte after the id is `00`:
   `python capture_decode.py logs\capture-<time>.jsonl --id 0x02dd --head 0 --out logs\hw` and read
   `logs\hw.timeline.txt`.

## 5. Write the entry

Add one object to `verified` in `link_time` order, oldest first (normally at the **end**: a new build is the newest).
Two builds can't share a link time:

```json
{
 "game_version": "3.30.0e",
 "exe": "PathOfExileSteam.exe",
 "file_version": null,
 "size": 79950680,
 "link_time": "0x6b0cc6a3",
 "sha256": "1569091b29105502f592e4c7f604065ee90aee0bc35f7ee34fb0ea5937b0f137",
 "verified": "2026-12-11",
 "redacted": {
  "login C2S": "all",
  "login S2C": ["0x0004", "0x0016"],
  "instance C2S": ["0x000e", "0x000f"],
  "instance S2C": ["0x0027"]
 },
 "scrubbed": {
  "login S2C": ["0x0017"],
  "instance C2S": ["0x0015", "0x02dd", "any id but 0x001b that starts with a text"],
  "instance S2C": ["0x0017", "0x00ad", "0x00cf", "0x0150", "0x02cb"]
 }
}
```

- `exe`, `size`, `file_version`, `link_time`, `sha256`: copied from step 1 (not `path`).
- `game_version`: from the patch notes. `verified`: the date of the test session (YYYY-MM-DD).
- `redacted` / `scrubbed`: the ids the code redacts and scrubs on this build, per connection and direction. Copy the
  previous entry's lists if nothing moved; otherwise list the new ids.
- Ids are written `0x` and 4 lowercase hex digits.

Then check the file and run the tests:

```
python tests\check_verified_versions.py
python tests\test_capture_tools.py
python analysis\tests\test_capq.py
python client_version.py "<path>\PathOfExileSteam.exe"
```

The first says `verified-versions.json OK` (CI runs it on every pull request that touches the file). The last now
exits 0 with your `game_version`.

Also update the README lines that name the newest verified build ("Verified client versions", the scrubbing table's
"Ids as the official ... client uses them", and "Checked on client builds" in "How it hooks").

Delete the test session's files when you are done.

## 6. The pull request

Open it against `main` with the new-game-version template: add `?template=new-game-version.md` to the URL of the
compare page, or copy `.github/PULL_REQUEST_TEMPLATE/new-game-version.md` into the description.

It contains:

- `verified-versions.json`: the one new entry, last.
- The README lines from step 5.
- Any code change a moved id or signature needed, with tests for it.
- In the description: `client_version.py`'s output (without `path`), `capture_sigs.py`'s output (exe name only),
  `check_capture.py`'s output for each part, the name-search result as a count ("5 names, all not found"), the ids
  that changed, and the ticked checklist.

It must not contain: a capture, a `.log`, a timeline or summary file, a screenshot, any account, character, guild or
friend name, or a path on your machine.

## How a reviewer verifies it

1. **CI** (`verified-versions` workflow) is green: the file is well-formed (no repeated keys), sorted, each entry is
   newer than the one before it, and no `link_time` is zero or after its `verified` date. CI can't tell a wrong link
   time from a right one before that date: step 2 is the real check. It matters most for the newest entry, whose
   link time decides which unlisted builds count as past builds.
2. **The build matches the release.** With the same build installed, on the PR's branch:
   `python client_version.py "<path>\PathOfExileSteam.exe"` exits 0 and prints the same `sha256`, `size` and
   `link_time` as the entry, and `game_version` matches the patch notes. Steam updates in place, so the reviewer needs
   the current release for this; a build from before can't be checked this way later.
3. **The hooks.** `python capture_sigs.py` on that exe gives the same output as in the description.
4. **The code and the entry agree.** `redacted` and `scrubbed` match `REDACT` in `frida/record-all.js` and `LAYOUTS`,
   `CHAR_LIST_IDS` and `ZEROED` in `scrub_capture.py`. A moved id comes with a test that has the new layout.
5. **The tests pass**: `python tests\test_capture_tools.py` and `python analysis\tests\test_capq.py`.
6. **The checks in the description are complete**: one block per part, every line OK, the first line names the new
   version, the chat count is at least 1, the name search found nothing, nothing private is pasted.
7. **When the code changed**, the reviewer records their own short test session on the PR's branch and runs step 4
   before merging. With no code change and every check above passing, the contributor's session is enough.

## If the hooks don't fit

`capture_sigs.py` (and the launcher, which saves its output to `logs\sigs-failed-<time>.txt`) reports a signature
that matches 0 or 2+ times. Then the Frida script's signatures need updating before anything else:

1. Find the functions again in the new exe with a disassembler: the message pump by its string "Unable to deserialise
   packet with pid"; the flush by its `WSAEWOULDBLOCK` (0x2733) retry and the encrypt call through the stream's cipher
   vtable; `send_locked` as the function every instance send calls (stream from the instance client, a lock flag set
   to 1, the message's vtable+8 called under an SRW lock).
2. Take the same instruction run as the old pattern in the `/*SIGS*/` block of `frida/record-all.js`, wildcard (`??`)
   struct offsets, displacements and relative targets, keep opcodes and registers. Update `pattern`, `hook` and the
   `fields` byte offsets.
3. Run `capture_sigs.py` again: one match each, plausible offsets. Then go on from step 3 above, and include the
   signature change in the pull request.
