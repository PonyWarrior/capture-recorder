#!/usr/bin/env bash
# Record the official Steam Path of Exile client under Linux/Proton. The GumJS agent is preloaded into the Wine
# process; both directions are recorded with their message boundaries (unlike a pcap, the wire has no length prefix).
# Ctrl-C stops the capture, flushes the agent and leaves the game running. See README.md, "Linux/Proton".
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$HERE/linux/proton_capture.py" "$@"
