"""The risk warning (README.md's WARNING), asked once: the recorder only runs after an explicit "yes".

    python consent.py        # show the warning and ask (record.ps1 does this first; run.py refuses until it's done)

The answer is kept per Windows user in %LOCALAPPDATA%\\capture-recorder\\risk-accepted.json (the person who accepted the
risk, not the folder the tool sits in: a new copy or an update doesn't ask again), with the warning's SHA-256, so a
changed warning is asked again. Only "yes" or "y" accepts; anything else, an empty answer or no console closes.
"""
import datetime
import hashlib
import json
import os
import sys
from pathlib import Path

# The same text as README.md's WARNING block (a self-test compares them)
WARNING = ("WARNING. This tool attaches Frida to the official Path of Exile client and hooks its network code. Doing "
           "that breaks Grinding Gear Games' terms of use and may get your account banned. Use it at your own risk, on "
           "your own account, and only if you accept that risk. A capture is a record of your own session: never share "
           'one without checking it first (README.md, "What is removed, and the limits").')
HOW = "Run `python consent.py` (or Record capture.cmd) in a console and answer yes."


def sha():
    return hashlib.sha256(WARNING.encode("utf-8")).hexdigest()


def path():
    base = (os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_DATA_HOME")
            or os.path.join(os.path.expanduser("~"), ".local", "share"))
    return Path(base) / "capture-recorder" / "risk-accepted.json"


def accepted():
    try:
        return json.loads(path().read_text(encoding="utf-8")).get("warning_sha256") == sha()
    except (OSError, ValueError, AttributeError):
        return False


def accept():
    p = path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"warning_sha256": sha(), "accepted": datetime.date.today().isoformat()}) + "\n",
                 encoding="utf-8")


def wrap(text, width=100):
    lines, line = [], ""
    for word in text.split():
        if line and len(line) + 1 + len(word) > width:
            lines.append(line)
            line = word
        else:
            line = f"{line} {word}" if line else word
    return "\n".join(lines + [line])


def ensure(stdin=None, out=None):
    """Return once the warning is accepted (now or before), else SystemExit (nonzero): nothing is detected, attached
    or written then."""
    stdin, out = stdin or sys.stdin, out or sys.stdout
    if accepted():
        return
    refused = "The risk warning (README.md) has not been accepted yet, and there is no console to ask in. " + HOW
    if stdin is None or not stdin.isatty():
        raise SystemExit(refused)
    print(wrap(WARNING), file=out)
    print("Do you understand this risk and accept it? (yes/no): ", end="", file=out, flush=True)
    try:
        answer = stdin.readline()
    except KeyboardInterrupt:
        raise SystemExit("Not accepted: the recorder won't run.")
    if answer == "":   # EOF: no one to answer (on Windows NUL passes isatty())
        raise SystemExit(refused)
    if answer.strip().lower() not in ("yes", "y"):
        raise SystemExit("Not accepted: the recorder won't run.")
    accept()
    print(f"Accepted (saved in {path()}): you won't be asked again.", file=out)


if __name__ == "__main__":
    ensure()
