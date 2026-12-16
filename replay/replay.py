#!/usr/bin/env python3
"""CLI for PoE .capq / .jsonl capture replay server and client patcher.

Examples:
    python -m replay list logs/capture-20261209-215736.jsonl
    python -m replay keygen --source "<poe-install-dir>" --out replay/login-keys.json
    python -m replay patch --source "<poe-install-dir>" --dest "<patched-copy-dir>" --keys replay/login-keys.json
    python -m replay serve logs/capture-20261209-215736.jsonl --zone 0 --client-exe "<patched-copy-dir>/PathOfExileSteam.exe"
"""

from __future__ import annotations

if __package__ in (None, ""):
    import sys
    from pathlib import Path as _Path

    sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
    __package__ = "replay"

import argparse
import asyncio
import json
import logging
import sys
import threading
from pathlib import Path
from typing import List, Optional

from .crypto import LoginKeys, load_hnc_mask
from .hooks import AudioCaptureHook, AudioHookError, HookError, ScreenshotHook
from .loader import extract_zone_packets, load_capture, parse_zone_spec
from .patch_client import (
    PROFILES,
    PatchError,
    extract_client_static_public,
    extract_hnc_mask,
    find_source_exe,
    get_profile,
    prepare_scratch_client,
    verify_patched_bytes,
)
from .server import ReplayConfig, ReplayServer, ZonePlan

DEFAULT_KEYS_PATH = Path(__file__).resolve().parent / "login-keys.json"


def _parse_int_list(items: List[str] | None) -> List[int]:
    out: List[int] = []
    for item in items or ():
        for tok in str(item).split(","):
            tok = tok.strip()
            if tok:
                out.append(int(tok, 0))
    return out


def cmd_list(args: argparse.Namespace) -> int:
    cap = load_capture(args.capture)
    print(f"Capture: {cap.paths[0].name} ({len(cap.paths)} part(s))")
    print(
        f"Client:  version={cap.client_version} protocol={cap.protocol}"
        + (f" exe_size={cap.exe_size}" if cap.exe_size else "")
        + (f" scrubbed_records={cap.scrubbed_records}" if cap.scrubbed_records else "")
    )
    print(
        f"Char:    {cap.character.name} ({cap.character.league}, "
        f"class={cap.character.class_byte}, level={cap.character.level})"
    )
    print("\nConnections:")
    print(f"  {'Conn':>4}  {'Kind':<10}  {'Start(s)':>9}  {'Dur(s)':>8}  {'C2S':>6}  {'S2C':>7}  {'Zones':>5}")
    for c in cap.connections:
        dur = max(0, c.end_ms - c.start_ms) / 1000.0
        print(
            f"  {c.conn:>4}  {c.kind:<10}  {c.start_ms/1000.0:>9.2f}  {dur:>8.2f}  "
            f"{c.c2s_count:>6}  {c.s2c_count:>7}  {c.zone_count:>5}"
        )

    print("\nZones:")
    if not cap.zones:
        print("  (no S2C 0x001D zones found)")
        return 0
    print(
        f"  {'#':>3}  {'Conn':>4}  {'AreaHash':>8}  {'Lvl':>3}  {'Seed':>10}  "
        f"{'Start(s)':>9}  {'Dur(s)':>8}  {'S2C':>7}  {'Scrub':>5}"
    )
    for z in cap.zones:
        print(
            f"  {z.index:>3}  {z.conn:>4}  0x{z.area_hash:04x}    {z.level:>3}  "
            f"0x{z.seed:08x}  {z.start_ms/1000.0:>9.2f}  {z.duration_ms/1000.0:>8.2f}  "
            f"{z.s2c_count:>7}  {z.scrubbed_s2c:>5}"
        )
    return 0


def _start_interactive_stdin(server: ReplayServer) -> threading.Thread:
    def _loop() -> None:
        print(
            "Interactive controls: pause | resume | step [N] | speed X | seek_ms MS | seek_pkt IDX | "
            "drop_opcode 0xXXXX | undrop_opcode 0xXXXX | drop_seq SEQ | undrop_seq SEQ | "
            "clear_drops | next_zone | status | quit",
            flush=True,
        )
        for line in sys.stdin:
            text = line.strip()
            if not text:
                continue
            resp = server.apply_control_command(text)
            print(json.dumps(resp), flush=True)
            if resp.get("status", {}).get("stop_requested"):
                break

    t = threading.Thread(target=_loop, name="capture-replay-stdin", daemon=True)
    t.start()
    return t


def _load_hnc_for_serve(args: argparse.Namespace) -> Optional[bytes]:
    if args.hnc_mask:
        return load_hnc_mask(args.hnc_mask)
    if args.client_exe:
        exe_path = Path(args.client_exe)
        if exe_path.is_dir():
            exe_path = find_source_exe(exe_path, None)
        if not exe_path.is_file():
            raise PatchError(f"Client executable not found: {exe_path}")
        exe_bytes = exe_path.read_bytes()
        prof = None if args.version == "auto" else get_profile(args.version)
        return extract_hnc_mask(exe_bytes, prof)
    return None


def cmd_keygen(args: argparse.Namespace) -> int:
    out_path = Path(args.out)
    if out_path.exists() and not args.force:
        print(f"Error: {out_path} already exists (pass --force to overwrite)", file=sys.stderr)
        return 2

    if args.client_static_public:
        cli_pub = int(args.client_static_public, 16)
    elif args.source:
        src_path = Path(args.source)
        prof = None if args.version == "auto" else get_profile(args.version)
        exe_path = find_source_exe(src_path, prof)
        exe_bytes = exe_path.read_bytes()
        if prof is None:
            prof = get_profile("auto", exe_bytes=exe_bytes)
        cli_pub = extract_client_static_public(exe_bytes, prof)
    else:
        print("Error: keygen requires --source <client-dir-or-exe> or --client-static-public <hex>", file=sys.stderr)
        return 2

    keys = LoginKeys.generate_local(cli_pub)
    keys.to_json(out_path)
    print(f"Generated 2048/224-bit DSA + 3072-bit DH login keys: {out_path}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    cap = load_capture(args.capture)
    if not cap.zones:
        print("Error: capture contains no replayable zones (S2C 0x001D).", file=sys.stderr)
        return 2

    zone_spec = args.zones if args.zones is not None else str(args.zone)
    try:
        zone_indices = parse_zone_spec(zone_spec, len(cap.zones))
    except (ValueError, IndexError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    zone_plans: List[ZonePlan] = []
    single_zone_window = len(zone_indices) == 1
    for idx in zone_indices:
        z, pkts = extract_zone_packets(
            cap,
            idx,
            start_s=args.start if single_zone_window else None,
            end_s=args.end if single_zone_window else None,
            drop_scrubbed=not args.keep_scrubbed,
            drop_pongs=not args.keep_pongs,
            drop_disconnect=not args.keep_disconnect,
            drop_connect_instance=not args.keep_connect_instance,
        )
        if not pkts:
            print(f"Error: zone {idx} has 0 replayable S2C packets.", file=sys.stderr)
            return 2
        zone_plans.append(
            ZonePlan(
                index=z.index,
                area_hash=z.area_hash,
                packets=pkts,
                transition_offset_ms=z.connect_offset_ms,
                transition_type=z.connect_transition_type,
            )
        )

    if args.keys:
        keys_path = Path(args.keys)
        if not keys_path.is_file():
            print(f"Error: login keys not found: {keys_path}", file=sys.stderr)
            return 2
        keys = LoginKeys.from_json(keys_path)
    elif DEFAULT_KEYS_PATH.is_file():
        keys = LoginKeys.from_json(DEFAULT_KEYS_PATH)
    else:
        print(
            f"Warning: {DEFAULT_KEYS_PATH} not found; generating ephemeral login keys (loopback test clients only).",
            file=sys.stderr,
        )
        keys, _ = LoginKeys.generate_ephemeral()

    try:
        hnc_mask = _load_hnc_for_serve(args)
    except (OSError, ValueError, PatchError) as exc:
        print(f"Error loading HNC mask: {exc}", file=sys.stderr)
        return 2

    if hnc_mask is None:
        print(
            "Warning: no --client-exe or --hnc-mask provided; S2C 0x001C keepalive pongs will carry "
            "zero side-channel bytes (live 3.29/3.30 clients require the HNC mask).",
            file=sys.stderr,
        )

    shots_hook: ScreenshotHook | None = None
    audio_hook: AudioCaptureHook | None = None
    event_listeners = []
    inferred_client_dir: Optional[Path] = None
    if args.client_exe:
        ce = Path(args.client_exe)
        inferred_client_dir = ce if ce.is_dir() else ce.parent

    if args.shots_dir:
        shots_client = Path(args.shots_client_dir) if args.shots_client_dir else inferred_client_dir
        shots_hook = ScreenshotHook(
            Path(args.shots_dir),
            client_dir=shots_client,
            interval_s=args.shots_interval,
        )
        event_listeners.append(shots_hook.on_event)

    def on_event(name: str, info: dict) -> None:
        for fn in event_listeners:
            fn(name, info)

    version_to_proto = {"3.30.0e": "3.30", "3.29.3d": "3.29", "3.30": "3.30", "3.29": "3.29"}
    if getattr(args, "version", "auto") != "auto":
        protocol = version_to_proto[args.version]
    else:
        protocol = cap.protocol if args.protocol == "auto" else args.protocol
    cfg = ReplayConfig(
        packets=zone_plans[0].packets,
        area_hash=zone_plans[0].area_hash,
        zones=zone_plans,
        keys=keys,
        protocol=protocol,
        character=cap.character,
        auth_host=args.auth_host,
        auth_port=args.auth_port,
        instance_host=args.instance_host,
        instance_port=args.instance_port,
        speed=args.speed,
        pause_after=args.pause_after,
        zone_max_s=args.zone_max_s,
        loop=args.loop,
        hold=args.hold,
        verify_digest=not args.no_verify_digest,
        dump_c2s=Path(args.dump_c2s) if args.dump_c2s else None,
        hnc_mask=hnc_mask,
        drop_opcodes=_parse_int_list(args.drop_opcode),
        drop_seqs=_parse_int_list(args.drop_seq),
        start_paused=args.start_paused,
        control_port=args.control_port,
        on_event=on_event if event_listeners else None,
    )

    server = ReplayServer(cfg)
    if args.audio_out:
        audio_client = Path(args.audio_client_dir) if args.audio_client_dir else inferred_client_dir
        audio_hook = AudioCaptureHook(
            Path(args.audio_out),
            client_dir=audio_client,
            on_fail_closed=lambda _reason: server.controller.request_stop(),
        )
        try:
            audio_hook.start()
        except AudioHookError as exc:
            print(f"Error (fail-closed VB-CABLE audio): {exc}", file=sys.stderr)
            return 2
    if shots_hook is not None:
        try:
            shots_hook.start()
        except HookError as exc:
            print(f"Error starting screenshot hook: {exc}", file=sys.stderr)
            if audio_hook is not None:
                audio_hook.stop()
            return 2
    if args.interactive:
        _start_interactive_stdin(server)

    rc = 0
    try:
        asyncio.run(server.serve_forever())
    except KeyboardInterrupt:
        pass
    finally:
        if shots_hook is not None:
            shots_hook.stop()
        if audio_hook is not None:
            audio_hook.stop()
            if audio_hook.stray_session_detected:
                print(
                    f"Error (fail-closed VB-CABLE guard): {audio_hook.stray_session_detected}",
                    file=sys.stderr,
                )
                rc = 3
    return rc


def cmd_patch(args: argparse.Namespace) -> int:
    keys_path = Path(args.keys) if args.keys else DEFAULT_KEYS_PATH
    profile = None if args.version == "auto" else get_profile(args.version)

    if not keys_path.is_file():
        if not args.generate_keys:
            print(
                f"Error: login keys not found: {keys_path} "
                f"(run 'keygen' first or pass --generate-keys)",
                file=sys.stderr,
            )
            return 2
        try:
            exe_path = find_source_exe(Path(args.source), profile)
            exe_bytes = exe_path.read_bytes()
            det_prof = profile if profile is not None else get_profile("auto", exe_bytes=exe_bytes)
            cli_pub = extract_client_static_public(exe_bytes, det_prof)
            keys = LoginKeys.generate_local(cli_pub)
            keys.to_json(keys_path)
            print(f"Generated login keys: {keys_path}")
        except (OSError, PatchError, ValueError) as exc:
            print(f"Error generating keys: {exc}", file=sys.stderr)
            return 2
    else:
        keys = LoginKeys.from_json(keys_path)

    try:
        patched_exe = prepare_scratch_client(
            args.source,
            args.dest,
            keys,
            auth_host=args.auth_host,
            auth_port=args.auth_port,
            profile=profile,
        )
    except PatchError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"Patched client copy ready: {patched_exe}")
    print(f"Gateway list: {patched_exe.parent / 'gateway_list.txt'} -> {args.auth_host}:{args.auth_port}")
    return 0


def cmd_verify_patch(args: argparse.Namespace) -> int:
    keys_path = Path(args.keys) if args.keys else DEFAULT_KEYS_PATH
    if not keys_path.is_file():
        print(f"Error: login keys not found: {keys_path}", file=sys.stderr)
        return 2
    keys = LoginKeys.from_json(keys_path)
    patched_path = Path(args.patched_exe)
    if not patched_path.is_file():
        print(f"Error: patched executable not found: {patched_path}", file=sys.stderr)
        return 2
    patched_bytes = patched_path.read_bytes()
    orig_bytes = Path(args.source_exe).read_bytes() if args.source_exe else None
    try:
        profile = get_profile(args.version, exe_bytes=orig_bytes or patched_bytes)
        verify_patched_bytes(
            patched_bytes,
            keys,
            orig_bytes=orig_bytes,
            profile=profile,
        )
    except PatchError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(
        f"OK ({profile.version}): {patched_path} verified against {keys_path.name} "
        f"(DER@0x{profile.der_offset:x}, ServerStaticPublic@0x{profile.server_static_public_offset:x}, "
        f"ClientStaticPrivate@0x{profile.client_static_private_offset:x}"
        + (", untouched bytes verified" if orig_bytes is not None else "")
        + ")"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="replay",
        description="Minimal PoE .capq / .jsonl capture replay server and client patcher.",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="List connections and zones in a capture")
    p_list.add_argument("capture", help="Path to .jsonl/.capq(.gz) or session name in logs/")
    p_list.set_defaults(func=cmd_list)

    p_keygen = sub.add_parser("keygen", help="Generate a local login-keys.json pair for client patching")
    p_keygen.add_argument("--source", default=None, help="PoE install directory or executable (reads clientStaticPublic)")
    p_keygen.add_argument("--client-static-public", default=None, help="Hex clientStaticPublic (alternative to --source)")
    p_keygen.add_argument("--version", choices=("auto", *PROFILES.keys()), default="auto", help="Client profile")
    p_keygen.add_argument("--out", default=str(DEFAULT_KEYS_PATH), help="Output JSON path (default: replay/login-keys.json)")
    p_keygen.add_argument("--force", action="store_true", help="Overwrite existing output file")
    p_keygen.set_defaults(func=cmd_keygen)

    p_serve = sub.add_parser("serve", help="Start Auth + Instance replay server for one or more zones")
    p_serve.add_argument("capture", help="Path to .jsonl/.capq(.gz) or session name in logs/")
    p_serve.add_argument("--zone", type=int, default=0, help="Single zone index from 'list' (default: 0)")
    p_serve.add_argument("--zones", default=None, help="Multi-zone selector e.g. '0..2', '0,1,3', 'all'")
    p_serve.add_argument("--speed", type=float, default=1.0, help="Replay speed multiplier (default: 1.0)")
    p_serve.add_argument("--start", type=float, default=None, help="Window start in seconds (single-zone only)")
    p_serve.add_argument("--end", type=float, default=None, help="Window end in seconds (single-zone only)")
    p_serve.add_argument("--pause-after", type=float, default=None, help="Stop sending S2C after N replay seconds")
    p_serve.add_argument("--zone-max-s", type=float, default=None, help="Cap each zone duration (s) before 0x0027 handoff")
    p_serve.add_argument("--start-paused", action="store_true", help="Start playback paused (for step/seek/control)")
    p_serve.add_argument("--loop", action="store_true", help="Loop the zone packet stream (or zone sequence)")
    p_serve.add_argument(
        "--hold",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Keep connection alive answering pings after EOF (default: True)",
    )
    p_serve.add_argument("--drop-opcode", action="append", default=None, help="Drop S2C opcode (hex/int, repeatable)")
    p_serve.add_argument("--drop-seq", action="append", default=None, help="Drop S2C capture seq (int, repeatable)")
    p_serve.add_argument("--control-port", type=int, default=None, help="Enable TCP JSON-lines control listener")
    p_serve.add_argument("--interactive", action="store_true", help="Enable stdin playback control prompt")
    p_serve.add_argument("--shots-dir", default=None, help="Save background PrintWindow PNGs on zone events/interval")
    p_serve.add_argument("--shots-interval", type=float, default=None, help="Interval (s) for background screenshots")
    p_serve.add_argument("--shots-client-dir", default=None, help="Client directory filter for PrintWindow")
    p_serve.add_argument("--audio-out", default=None, help="Fail-closed VB-CABLE WASAPI WAV output path")
    p_serve.add_argument("--audio-client-dir", default=None, help="Client directory filter for per-PID VB-CABLE routing")
    p_serve.add_argument("--dump-c2s", default=None, help="Write decrypted C2S packets to JSONL file")
    p_serve.add_argument("--keys", default=None, help="Path to login-keys.json (default: replay/login-keys.json)")
    p_serve.add_argument("--client-exe", default=None, help="PoE client executable/dir to extract the 64-byte HNC mask")
    p_serve.add_argument("--hnc-mask", default=None, help="Path to 64-byte HNC mask (.bin or JSON HncMaskBytes/HncMask)")
    p_serve.add_argument("--protocol", choices=("auto", "3.29", "3.30"), default="auto")
    p_serve.add_argument(
        "--version",
        choices=("auto", *PROFILES.keys()),
        default="auto",
        help="Client/protocol profile alias (maps 3.30.0e->3.30, 3.29.3d->3.29)",
    )
    p_serve.add_argument("--auth-host", default="127.0.0.1")
    p_serve.add_argument("--auth-port", type=int, default=20481)
    p_serve.add_argument("--instance-host", default="127.0.0.1")
    p_serve.add_argument("--instance-port", type=int, default=6112)
    p_serve.add_argument("--keep-scrubbed", action="store_true", help="Do not drop truncated redacted S2C packets")
    p_serve.add_argument("--keep-pongs", action="store_true", help="Do not drop captured S2C 0x001C pongs")
    p_serve.add_argument("--keep-disconnect", action="store_true", help="Do not drop S2C 0x0026 DisconnectId packets")
    p_serve.add_argument("--keep-connect-instance", action="store_true", help="Do not drop captured S2C 0x0027")
    p_serve.add_argument("--no-verify-digest", action="store_true", help="Skip C2S 0x000E SipHash verification")
    p_serve.set_defaults(func=cmd_serve)

    p_patch = sub.add_parser("patch", help="Prepare a patched client copy (never modifies source)")
    p_patch.add_argument("--version", choices=("auto", *PROFILES.keys()), default="auto", help="Client profile")
    p_patch.add_argument("--source", required=True, help="Clean/read-only source client directory")
    p_patch.add_argument("--dest", required=True, help="Destination directory for patched copy")
    p_patch.add_argument("--keys", default=None, help="Path to login-keys.json (default: replay/login-keys.json)")
    p_patch.add_argument("--generate-keys", action="store_true", help="Generate login-keys.json from --source if missing")
    p_patch.add_argument("--auth-host", default="127.0.0.1")
    p_patch.add_argument("--auth-port", type=int, default=20481)
    p_patch.set_defaults(func=cmd_patch)

    p_verify = sub.add_parser("verify-patch", help="Verify a patched client executable against login-keys.json")
    p_verify.add_argument("patched_exe", help="Path to patched client executable")
    p_verify.add_argument("--version", choices=("auto", *PROFILES.keys()), default="auto", help="Client profile")
    p_verify.add_argument("--source-exe", default=None, help="Optional original exe to confirm zero unintended diffs")
    p_verify.add_argument("--keys", default=None, help="Path to login-keys.json (default: replay/login-keys.json)")
    p_verify.set_defaults(func=cmd_verify_patch)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
