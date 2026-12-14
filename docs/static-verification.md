# Static verification of a new build

[new-game-version.md](new-game-version.md) verifies a build by recording a session on it. This page is the static
half: what can be checked from the exe file alone — its identity, the hooks, and the client's detection side —
before anything is attached or recorded. Steps 1–2 are scripts; steps 3–4 want a disassembler (IDA Free loads the
official exe without complaint; auto-analysis of the 80 MB takes a while).

## 1. Identify the build

```
python client_version.py "<path>\PathOfExileSteam.exe"
```

It prints the fields an entry needs (`size`, `file_version`, `link_time`, `sha256`). An unlisted build newer than
every verified build exits 1. Exit 0 alone does not establish an exact match: check whether the result names a
`game_version` or reports `not_newer_than`. The exe also holds its release version as text: the official exe contains
its git tag (twice, `tags/3.30.0f` on 3.30.0f), so searching the file for a `3.3x.x` pattern names the version
without starting the game.

## 2. The hooks fit

```
python capture_sigs.py "<path>\PathOfExileSteam.exe"
```

Each of the three signatures must match exactly once, exit 0 (new-game-version.md, step 2). Addresses move with every
build; the struct offsets usually don't. On 3.30.0f every offset was unchanged from 3.30.0e (`cursor 0x278`,
`start 0x268`, `end 0x2a0`, `base 0x298`, `enc 0x260`, `write 0x258`, `stream 0xc700`, `uselock 0x242`).

## 3. The detection side

What the client reports and sees, checked in a disassembler or a strings/import dump of the exe:

- **Frida traces.** Strings for `\pipe\frida`, `frida-agent`, `gum-js`: the official client has none. A strings dump
  does contain "frida" inside other words (e.g. "Friday") — check the context, don't count raw hits.
- **PEB walks.** Every `gs:[0x30]` (TEB → `[teb+0x60]` PEB) and `gs:[0x60]` (direct PEB) read. On 3.30.0f there are
  about a dozen `gs:[0x30]` sites (plus three CRT `gs:[0x60]` reads): the CRT's, and a one-shot startup walk
  (PEB → `Ldr` → `InLoadOrderModuleList`, `[ldr+0x10]`) cached once behind a flag byte in the client object. A
  one-shot startup cache is inert; a periodic re-walk would expose injected modules (`frida-agent.dll`). Check which
  it is: the walk's gate is a flag set once at startup, not a timer.
- **IsDebuggerPresent.** One import, a few call sites: one in the client's deadlock detector, the rest CRT.
- **The hardware report (instance C→S `0x02dd`).** Its sender: find the id write (`mov eax, 2DDh`-shaped). On
  3.30.0f the sender reads a flag byte at `[obj+0xD1C2]`, sets it, builds the report through a vtable call
  (`[obj+0xC6F0]` → `[rax+0x370]`) and a table of exe virtual addresses (an ASLR/build fingerprint the server sees
  once per client), then sends it through `send_locked` (flushing `[obj+0xC700]` when requested). `scrub_capture.py`
  zeroes the entire payload after the 2-byte id (`ZEROED`); check the id still matches instance C→S `0x02dd`.
- **Debug hooks and dumps.** `SetWindowsHookExW` with WH_DEBUG (13) on the null module, its `SystemParametersInfoW`
  calls, and the `MiniDumpWriteDump` / `OpenProcess` / `CreateProcessW` / `VirtualProtect` imports. All present and
  unchanged on 3.30.0f.

## 4. Compare with the previous build

Same mechanism, new addresses: struct offsets inside the client objects stay (`0xD1C2`, `0xC6F0`, `0x370`…), code
moves. What the server can fingerprint: the `0x02dd` pointer table — on 3.30.0f some table slots are random qwords
where 3.30.0e repeated placeholders; still exe VAs, still a one-shot build fingerprint. Note what changed and what
didn't; that comparison is the verdict of a static pass.

## 5. What a static pass cannot tell you

Whether message ids moved (`0x0017`, `0x00ad`, …), whether the scrubber still blanks everything, whether the capture
checks pass: that needs the recorded session (new-game-version.md, steps 3–4). A static pass says the build is
recognizable and the hooks fit. A passing session shows that the documented checks passed for the messages observed.
It does not rule out unidentified personal data. See
[Before you share a capture](privacy-and-checks.md#before-you-share-a-capture).
