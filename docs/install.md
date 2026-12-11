# Install and first run

## Requirements

- Windows. The client and the launcher (`record.ps1`, PowerShell) are Windows only.
- Python 3 on `PATH`.
- The Python packages `frida` and `pefile`: `pip install frida pefile`. The launcher checks for them and offers to
  install them if they are missing.
- Optional: OBS 28 or newer with its WebSocket server on, to record a video in sync with the capture (see
  [Recording](recording.md#video-obs)).
- For the self-tests only: Node.js (one test runs the Frida script under node and fails without it, on purpose: it
  is the only test of the script's framing and redaction).

## Install

Download or clone the repository anywhere you like; there is no install step. Captures are written to a `logs`
folder next to the scripts (git-ignored).

To check the tools work on your machine without touching the game:

```
python tests\test_capture_tools.py
python analysis\tests\test_capq.py
```

It needs `frida`, `pefile` and Node.js installed, but no client: it doesn't start or attach to anything, and it uses
a temporary folder for the risk prompt's answer, not yours.

## First run: the risk prompt

Before anything else, the recorder shows the warning from the main README and asks:

```
Do you understand this risk and accept it? (yes/no):
```

- Only `yes` or `y` goes on. Anything else, or an empty answer, ends it: `Not accepted: the recorder won't run.`
- The answer is kept per Windows user in `%LOCALAPPDATA%\capture-recorder\risk-accepted.json`, with the date and a
  hash of the warning. You are asked once; if the warning text ever changes, you are asked again. Delete that file to
  be asked again yourself.
- The launcher asks right after its Python check. `frida\run.py` asks too when it is started from a console, and
  refuses to run when there is no console to ask in (for example started hidden by another program):
  ``The risk warning (README.md) has not been accepted yet, and there is no console to ask in. Run `python consent.py` (or Record capture.cmd) in a console and answer yes.``
- To answer once without recording: `python consent.py`.

Next: [Recording](recording.md).
