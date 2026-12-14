# capture-recorder documentation

Read the warning at the top of the [main README](../README.md) first: attaching to the official client breaks the
game's terms of use and may get your account banned.

| page | what it covers |
|---|---|
| [Install and first run](install.md) | requirements, installing, the one-time risk prompt |
| [Recording](recording.md) | which install is recorded, the launcher (N / C / S), `record.ps1` and `run.py` options, parts, stopping |
| [Privacy and checks](privacy-and-checks.md) | what is redacted and scrubbed, `check_capture.py` results and exit codes, before you share |
| [Output files](output.md) | every file a capture writes and what is in it, the record format |
| [Troubleshooting](troubleshooting.md) | the errors you can meet and what to do |
| [Validating a new game version](new-game-version.md) | when a new client build is refused: what to check, how to make the entry, what the PR needs, how it is reviewed |
| [Static verification](static-verification.md) | checking a new build without recording: identity, hooks, the detection side, and what a static pass can't tell you |

The commands in these pages are run from the folder the scripts are in. They are Windows commands (`cmd` or
PowerShell); `python` is Python 3.
