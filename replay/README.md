# Capture Replay (`replay/`)

Offline single-client playback server and client binary patcher for Path of Exile `.jsonl`, `.capq`, and `.capq.gz` captures recorded with `capture-recorder`.

> **Important:** Always patch a **separate copy** of your Path of Exile installation (`replay patch --source ... --dest ...`). Never patch or launch your retail/online install against local replay servers.

---

## What Capture Replay Does (and Doesn't Do)

**What it does:**
- Reads scrubbed or unscrubbed captures (`.jsonl`, `.capq`, `.capq.gz`, including multi-part `-part2`, `-part3` sessions) even when login messages (`conn=1`) or `0x0027` instance handoffs were redacted.
- Synthesizes a local **Auth + Instance** server pair (`Salsa20`, `2048/224`-bit DSA + dual `3072`-bit DH, `SipHash-2-4` opening digest, `HncSender` pong side-channel) so a patched client copy can log in offline, select a character, enter any recorded zone, and render the recorded `S2C` stream in real time or at a custom speed.
- Replays **multiple zones sequentially** (`--zones 0..2`, `0,1,3`, `all`) by rewriting `S2C 0x0027` (`ConnectInstance`) handoffs to localhost with freshly minted instance tickets and keys.
- Provides live playback and ablation controls (`--interactive` stdin and `--control-port` TCP JSON-lines): `pause`, `resume`, `step`, `speed`, `seek_ms`, `seek_pkt`, `next_zone`, `drop_opcode`, `drop_seq`, `status`, and more.
- Optionally captures background screenshots (`ScreenshotHook` via Win32 `PrintWindow`, zero focus theft) and fail-closed per-PID audio (`AudioCaptureHook` via VB-CABLE + WASAPI).

**What it does NOT do:**
- It is **not** a stateful game server or emulator. It does not simulate combat, AI, stash, inventory edits, or arbitrary player movement—any live client `C2S` actions beyond login, instance opening, and `0x001B` keepalives are ignored (optionally logged via `--dump-c2s`).
- If a capture has redacted `S2C` payload bytes (`kept: 2` on non-`0x0027` packets) or was recorded with `--samples K`, missing game-state packets cannot be reconstructed.

---

## Supported Client Versions & Profiles

| Version | Executable | Size (bytes) | Link / Protocol | `CodePatch` Set |
|---|---|---|---|---|
| `3.30.0e` | `PathOfExileSteam.exe` | `79,950,680` | `3.30` | `detect_platform_standalone`, `skip_steam_restart_and_init`, `skip_standalone_patcher` |
| `3.29.3d` | `PathOfExileSteam.exe` / `Game.exe` | `79,394,136` | `3.29` | `detect_platform_standalone`, `skip_steam_restart_and_init`, `skip_standalone_patcher` (+ `skip_content_ggpk`, `bypass_bundle_index_check` on loose-file `Bundles2/` layouts) |

Profiles live in `replay/patch_client.py` as `ClientPatchProfile` dataclasses (`PROFILE_330E`, `PROFILE_329D`, registered in `PROFILES`).

### How to Inspect or Add a New `ClientPatchProfile`

Each `ClientPatchProfile` defines exact file offsets verified against the retail executable's SHA-256 (`exe_sha256`) before any byte is modified:
1. `der_offset` / `der_len` (`0x346` bytes): ASN.1 `SubjectPublicKeyInfo` DER blob for the login server's 2048/224-bit DSA public key (starts with `der_prefix`, `308203423082023506072a8648ce380401`).
2. `client_static_private_offset` (`384` bytes): Client's static 3072-bit DH private key (`clientStaticPrivate`). `extract_client_static_public()` derives `g^x mod p` from this offset so `keygen` can build matching local keys.
3. `server_static_public_offset` (`384` bytes): Server's static 3072-bit DH public key (`serverStaticPublic`).
4. `opening_digest_prefix_offset` (`8` bytes): Prefix (`8d7509a3fea51781`, `OPENING_DIGEST_KEY_PREFIX` in `replay/crypto.py`) used in the `SipHash-2-4` instance opening digest (`C2S 0x000E`).
5. `hnc_mask_offset` (`64` bytes): The 64-byte HNC mask embedded in the client binary (verified against `HNC_MASK_SHA256`).
6. `code_patches` / `loose_file_code_patches`: Tuples of `CodePatch(name, offset, expected, replacement)` entries (e.g., forcing standalone mode and skipping Steam API init/restart and standalone patcher on `PathOfExileSteam.exe`, plus loose-file `Bundles2/` overrides when `Content.ggpk` is absent). Every `expected` byte slice is checked fail-closed before patching.

To add a new build:
1. Locate those offsets in the clean binary and verify the 64-byte HNC mask matches `HNC_MASK_SHA256` (`extract_hnc_mask_from_exe_bytes`).
2. Compute `exe_size` and `exe_sha256` of the clean executable.
3. Add a new `ClientPatchProfile` and register it in `PROFILES` in `replay/patch_client.py` (and `version_to_proto` in `replay/replay.py` if a new protocol version is added).
4. Validate with `python -m replay patch` + `python -m replay verify-patch --source-exe ...`.

---

## Prerequisites

- **Core (`list`, `keygen`, `patch`, `verify-patch`, `serve`):** Python **3.10+** standard library only—no third-party packages required. Tested on Windows and Linux.
- **Optional `--shots-dir` (`ScreenshotHook`, Windows):** `Pillow` and `psutil` (`pip install pillow psutil`).
- **Optional `--audio-out` (`AudioCaptureHook`, Windows):** `comtypes`, `pycaw`, `sounddevice`, `numpy`, `psutil`, plus [VB-Audio Virtual Cable](https://vb-audio.com/Cable/) installed and enabled.

All CLI commands work equivalently as:
- `python -m replay <subcommand> ...`
- `python replay/replay.py <subcommand> ...`

---

## Step-by-Step Quickstart

### 1. Inspect a capture

List connections and zones (`S2C 0x001D` area transitions) in a `.jsonl`, `.capq`, or `.capq.gz` file (or a session name under `logs/`):

```bash
python -m replay list logs/capture-20261209-215736.jsonl
```

### 2. Generate local login keys and patch a separate client copy

Never modify your original game folder. Generate a local `2048/224`-bit DSA + `3072`-bit DH keypair (git-ignored at `replay/login-keys.json` by default) and copy-patch the client into a dedicated directory:

```bash
# Option A: two steps (keygen then patch)
python -m replay keygen --source "C:\Games\PoE-3.30.0e-Clean" --out replay/login-keys.json
python -m replay patch --source "C:\Games\PoE-3.30.0e-Clean" --dest "C:\Games\PoE-3.30.0e-Replay" --keys replay/login-keys.json

# Option B: generate keys automatically if missing while patching
python -m replay patch --source "C:\Games\PoE-3.30.0e-Clean" --dest "C:\Games\PoE-3.30.0e-Replay" --generate-keys
```

What `patch` does:
- Copies `--source` to `--dest` while directory-junctioning (on Windows) or symlinking read-only asset subdirectories, skipping local runtime/mod directories (`.depotdownloader/`, `logs/`, `mods/`, `ShaderCache*`, `CachedHLSLShaders/`) and replacing only the target executable and `gateway_list.txt` (while omitting retail `PathOfExile.exe`, `PathOfExile_x64.exe`, `PathOfExile_x64Steam.exe`, and `alt_exe_names`).
- Patches only the exact verified key/code offsets in the copied executable.
- Rewrites `gateway_list.txt` (UTF-16LE with BOM) inside `--dest` to point at `--auth-host:--auth-port` (default `127.0.0.1:20481`).

Verify the patched executable against `login-keys.json` and the original executable (confirms zero unintended byte diffs):

```bash
python -m replay verify-patch "C:\Games\PoE-3.30.0e-Replay\PathOfExileSteam.exe" --source-exe "C:\Games\PoE-3.30.0e-Clean\PathOfExileSteam.exe" --keys replay/login-keys.json
```

### 3. Start the replay server

Pass `--client-exe` (pointing to either your clean or patched client executable/folder) or `--hnc-mask` so `serve` extracts the 64-byte HNC mask for `S2C 0x001C` keepalive pongs:

```bash
python -m replay serve logs/capture-20261209-215736.jsonl --zone 0 --client-exe "C:\Games\PoE-3.30.0e-Replay\PathOfExileSteam.exe"
```

### 4. Launch the patched client copy

Launch the patched executable from `--dest` directly (the binary patch already forces standalone mode and skips the standalone patcher; no `--nopatch` flag is needed). At the login screen, enter any email/password or click Login—the local Auth server accepts any login, returns the character hint from the capture (or `ReplayHero`), and sends you straight into the selected zone(s).

---

## Multi-Zone Selection & Timing

`serve` supports single-zone slicing, multi-zone sequences across `S2C 0x0027` instance handoffs, and speed/duration controls:

- `--zone N`: Replay a single zone index from `replay list` (default `0`).
- `--zones SPEC`: Replay multiple zones sequentially via `S2C 0x0027` handoffs:
  - Range: `--zones 0..2` or `--zones 1-3` (inclusive)
  - Explicit list (order preserved, duplicates allowed): `--zones 0,2,1`
  - All zones in capture: `--zones all`
- `--zone-max-s SECONDS`: Cap each zone's virtual duration before triggering the `S2C 0x0027` handoff to the next zone.
- `--start SECONDS` / `--end SECONDS`: Slice a time window relative to zone start (applies when replaying a single zone).
- `--pause-after SECONDS`: Pause `S2C` playback after `SECONDS` of wall-clock replay time (keeps the connection open).
- `--speed MULTIPLIER`: Playback speed multiplier (default `1.0`, e.g. `2.0` for 2× or `0.25` for slow motion).
- `--start-paused`: Start the instance stream paused at packet `0` (for stepping/seeking via `--interactive` or `--control-port`).
- `--loop`: Loop the single zone or multi-zone sequence continuously.
- `--hold` / `--no-hold`: Keep the instance connection open answering `C2S 0x001B` keepalives after zone EOF (default `--hold`).
- `--version {auto,3.30.0e,3.29.3d}` and `--protocol {auto,3.29,3.30}`: Override protocol/profile auto-detection from the capture header.

Example (zones `0` through `2`, max 15s per zone, 2× speed):

```bash
python -m replay serve logs/capture-20261209-215736.jsonl --zones 0..2 --zone-max-s 15 --speed 2.0 --client-exe "C:\Games\PoE-3.30.0e-Replay\PathOfExileSteam.exe"
```

---

## Interactive & Automated Playback Control

Enable live control via stdin (`--interactive`) and/or a TCP JSON-lines socket (`--control-port PORT`, bound to `127.0.0.1` by default):

```bash
python -m replay serve logs/capture-20261209-215736.jsonl --zone 0 --start-paused --interactive --control-port 20499 --client-exe "C:\Games\PoE-3.30.0e-Replay\PathOfExileSteam.exe"
```

### Supported Commands

Both **plain-text** lines (convenient in `--interactive`) and **JSON objects** (one per line over `--control-port`) are accepted:

| Command | Text form | JSON request | Effect |
|---|---|---|---|
| `pause` | `pause` | `{"cmd":"pause"}` | Pause S2C playback (keepalives continue) |
| `resume` | `resume` | `{"cmd":"resume"}` | Resume S2C playback |
| `step` | `step` or `step 5` | `{"cmd":"step","n":5}` | Pause and emit the next `N` S2C packets (default `1`) |
| `speed` | `speed 2.5` | `{"cmd":"speed","value":2.5}` | Change playback speed multiplier (`> 0`) |
| `seek_ms` | `seek_ms 4500` | `{"cmd":"seek_ms","ms":4500}` | Jump virtual clock to `ms` offset in current zone |
| `seek_pkt` | `seek_pkt 120` | `{"cmd":"seek_pkt","idx":120}` | Jump to packet index `idx` in current zone |
| `next_zone` | `next_zone` | `{"cmd":"next_zone"}` | End current zone immediately and emit `0x0027` handoff |
| `drop_opcode` | `drop_opcode 0x0041` | `{"cmd":"drop_opcode","opcode":"0x0041"}` | Drop matching S2C opcode live (hex or decimal) |
| `undrop_opcode` | `undrop_opcode 0x0041` | `{"cmd":"undrop_opcode","opcode":"0x0041"}` | Re-enable a dropped S2C opcode |
| `drop_seq` | `drop_seq 512` | `{"cmd":"drop_seq","seq":512}` | Drop a specific S2C packet by capture `seq` |
| `undrop_seq` | `undrop_seq 512` | `{"cmd":"undrop_seq","seq":512}` | Re-enable a dropped capture `seq` |
| `clear_drops` | `clear_drops` | `{"cmd":"clear_drops"}` | Clear all active `drop_opcode` and `drop_seq` filters |
| `status` | `status` | `{"cmd":"status"}` | Return current controller state and server counters |
| `quit` | `quit` | `{"cmd":"quit"}` | Stop playback and close control connection |

*(Shorthand `seek 4500` / `seek #120` is also accepted.)*

### Example TCP JSON-Lines Request / Response

Request:
```json
{"cmd":"status"}
```

Response:
```json
{"ok": true, "status": {"paused": true, "speed": 1.0, "step_budget": 0, "zone_idx": 0, "pkt_idx": 12, "total_zone_pkts": 555, "offset_ms": 1450, "drop_opcodes": ["0x0041"], "drop_seqs": [512], "stop_requested": false}, "stats": {"auth_connections": 1, "instance_connections": 1, "s2c_packets_sent": 11, "s2c_packets_dropped": 1, "c2s_pings_answered": 3, "zone_transitions_sent": 0}}
```

Error response example:
```json
{"ok": false, "error": "unknown command: foo"}
```

---

## Capture Hooks (Windows)

### `ScreenshotHook` (`--shots-dir`)

Captures background PNG screenshots of the PoE window using Win32 `PrintWindow` (`PW_CLIENTONLY | PW_RENDERFULLCONTENT`) **without stealing foreground focus**:
- Triggers automatically on `zone_enter` (1.5s settle delay), `zone_transition` (0.25s), and `replay_complete` (0.25s).
- Optional periodic timer via `--shots-interval SECONDS`.
- Optional `--shots-client-dir PATH` restricts matching to processes launched from that client folder.

```bash
python -m replay serve logs/capture-20261209-215736.jsonl --zone 0 --client-exe "C:\Games\PoE-3.30.0e-Replay\PathOfExileSteam.exe" --shots-dir ./shots --shots-interval 5 --shots-client-dir "C:\Games\PoE-3.30.0e-Replay"
```

### `AudioCaptureHook` (`--audio-out`)

Records isolated per-PID client audio to a 48 kHz 16-bit stereo WAV via VB-Audio Virtual Cable without ever altering Windows' system default audio devices:
- Preflight checks that **exactly one** active `CABLE Input (VB-Audio Virtual Cable)` render endpoint, one active `CABLE Output (VB-Audio Virtual Cable)` capture endpoint, and one Windows WASAPI capture device exist.
- Binds only the target PoE PID(s) matched by `--audio-client-dir` (inferred from `--client-exe` when omitted; one of the two is required for fail-closed per-PID routing) via Windows `AudioPolicyConfig` (`SetPersistedDefaultAudioEndpoint`).
- **Fail-closed guard:** polls every 20 ms; if VB-CABLE disappears or any tracked client PID opens an audio session on any non-VB-CABLE endpoint, it immediately mutes and terminates that PID (`exit code 3`).

---

## Debugging & Reverse-Engineering Workflows

### Isolating Client Crashes or Disconnects

1. Replay the suspect zone with `--dump-c2s c2s.jsonl` to record client responses alongside playback.
2. Binary-search the packet or opcode causing the issue using static `--drop-opcode 0xXXXX` / `--drop-seq N` flags or live `drop_opcode` / `drop_seq` commands over `--control-port`.
3. Note: `S2C 0x0026` (`DisconnectId`) is dropped by default (`--keep-disconnect` disables this filter if you intentionally want to test disconnect handling).

### Stepping Frame-by-Frame Through Area Setup

Start paused and step through packets one at a time while inspecting client state or screenshots:

```bash
python -m replay serve logs/cap.jsonl --zone 0 --start-paused --interactive --client-exe "C:\Games\PoE-3.30.0e-Replay\PathOfExileSteam.exe"
```

At the prompt:
```text
step 1
step 10
seek_pkt 45
drop_opcode 0x01c7
resume
```

---

## Architecture & Protocol Notes

- **Modules (`replay/`):**
  - `wire.py`: Big-endian `WireReader` / `WireWriter`, `LoginProto` tables for `3.29` and `3.30`, Auth messages (`0x0002` key exchange, `0x0004` login result, league/char list, `0x0014`/`0x0016` `InstanceInfo`), Instance messages (`0x000E` opening, `0x0011` ack, `0x001B`/`0x001C` ping/pong, `0x0027` `ConnectInstance`).
  - `crypto.py`: Pure-Python `Salsa20` (eSTREAM 32-byte key / 8-byte IV), `SipHash-2-4` opening digest verification, `3072`-bit dual DH + `2048/224`-bit DSA `LoginKeys` (`generate_local` & `generate_ephemeral`), `InstanceKeyring`, and `HncSender` (XORs `instance_key ^ hnc_mask`, applies `_HNC_SWAPS`, initializes `Salsa20` via `ConnectionCiphers(..., is_client=False).send`, encrypts 4 zero bytes per idle tick, and rotates left by 9 bits for `0x001C` pong side-channel).
  - `loader.py`: Reads `.jsonl` / `.capq` / `.capq.gz` (and `-partN` continuations), indexes connections and `S2C 0x001D` (`AreaInstance`) zones, includes any immediately preceding `S2C 0x0020` (`MonsterTypes`) packets at `offset_ms=0`, keeps length-preserved string-scrubbed packets, and strips truncated `kept` records, `0x001C` pongs, `0x0026` disconnects, and captured `0x0027` handoffs by default.
  - `patch_client.py`: Fail-closed profile matching, `clientStaticPublic` extraction, `0x346` ASN.1 DER `SubjectPublicKeyInfo` encoding, HNC mask extraction (`HNC_MASK_SHA256`), `gateway_list.txt` generation, and scratch client preparation/verification.
  - `server.py`: Asyncio Auth + Instance + Control TCP server, `ReplayController`, protocol-scoped `C2S_FIXED_LEN_BY_PROTO` + length-prefixed `0x02CD`/`0x02DD` coalesced-frame parser (ensuring `C2S 0x001B` pings following `0x02DD` / `0x0083` / `0x009F` etc. in the same TCP flush are never missed), and multi-zone `S2C 0x0027` rewriting.
  - `hooks.py`: Windows-guarded `ScreenshotHook` and fail-closed `AudioCaptureHook`.
  - `replay.py` / `__main__.py`: CLI entrypoints.

---

## Troubleshooting

- **Client disconnects ~10–15 seconds after entering a zone:** Make sure you passed `--client-exe` (or `--hnc-mask`) to `serve`. Live `3.29`/`3.30` clients validate the 4-byte HNC side-channel field in `S2C 0x001C` keepalive pongs.
- **Client tries to connect to live servers instead of localhost:** Verify `gateway_list.txt` in the patched client directory ends with `127.0.0.1:20481;127.0.0.1;false` (matching `--auth-host` / `--auth-port`) and that you launched the patched copy rather than the retail install.
- **`PatchError: Unrecognized client binary` / `SHA-256 mismatch`:** The source executable does not match a known unmodified `3.30.0e` (`PathOfExileSteam.exe`) or `3.29.3d` (`PathOfExileSteam.exe` / `Game.exe`) binary, or was already patched. Point `--source` at a clean install copy.
- **`AudioHookError` on `--audio-out`:** Ensure VB-Audio Virtual Cable is installed, both `CABLE Input` and `CABLE Output` are enabled in Windows Sound settings, and optional audio packages (`comtypes`, `pycaw`, `sounddevice`, `numpy`, `psutil`) are installed.
