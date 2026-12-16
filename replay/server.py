"""Asyncio PoE Auth + Instance capture replay server.

Synthesizes a minimal Auth handshake/character-select flow (working even when
the capture's login stream was scrubbed or absent), streams one or multiple
sequential captured zones across S2C 0x0027 instance handoffs, supports
interactive playback controls (pause/resume/step/speed/seek_ms/seek_pkt/drop),
and answers C2S 0x001B keepalive pings continuously.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from .crypto import (
    ConnectionCiphers,
    HncSender,
    InstanceKeyring,
    LoginKeys,
    verify_opening_digest,
)
from .loader import CharacterHint, ReplayPacket
from .wire import (
    INST_C2S_PING,
    INST_OPENING_LEN,
    PROTOS,
    LoginProto,
    WireReader,
    WireShortError,
    encode_char_list,
    encode_connect_instance,
    encode_instance_ack,
    encode_instance_info,
    encode_key_exchange,
    encode_league_list,
    encode_login_result,
    encode_pong,
    parse_instance_opening,
    try_read_c2s_login,
)

log = logging.getLogger("capture_replay")

# Protocol-specific fixed-length C2S instance frames so coalesced frames before
# a 0x001B keepalive ping never mask the ping.
C2S_FIXED_LEN_329: Dict[int, int] = {
    INST_C2S_PING: 7,
    0x001A: 3,   # ExitToLogin
    0x0024: 12,
    0x0028: 13,
    0x0029: 2,
    0x002A: 18,
    0x002C: 13,
    0x002E: 7,
    0x002F: 17,
    0x0030: 16,
    0x0031: 14,
    0x007D: 10,  # AreaGenerated
    0x0083: 3,
    0x008B: 3,   # TakeAllRewards
    0x00AF: 3,   # ChooseInstance
    0x00E6: 6,
    0x00E7: 5,
    0x00E8: 11,
    0x00E9: 7,
    0x013C: 2,
    0x013E: 2,
    0x0153: 2,   # ExitToCharacterSelect
    0x015A: 2,
    0x0187: 3,
    0x019B: 2,
    0x01EF: 2,
    0x01FC: 6,
    0x02CE: 2,
    0x02D5: 2,
}

C2S_FIXED_LEN_330: Dict[int, int] = {
    INST_C2S_PING: 7,
    0x0016: 5,
    0x0028: 13,
    0x002A: 18,
    0x002F: 17,
    0x0030: 16,
    0x0044: 3,
    0x0083: 10,  # AreaGenerated
    0x0088: 3,
    0x008B: 2,
    0x0090: 11,
    0x009F: 4,
    0x00B7: 7,
    0x00B8: 16,
    0x00B9: 12,
    0x00CD: 5,
    0x00D3: 31,
    0x00D5: 14,
    0x00D7: 7,
    0x00E6: 20,
    0x00E7: 14,
    0x00E8: 9,
    0x00E9: 12,
    0x0131: 2,
    0x013C: 7,
    0x015B: 2,
    0x0162: 2,
    0x019B: 15,
    0x019C: 11,
    0x019F: 10,
    0x01A2: 2,
    0x01FC: 2,
}

C2S_FIXED_LEN_BY_PROTO: Dict[str, Dict[int, int]] = {
    "3.29": C2S_FIXED_LEN_329,
    "3.30": C2S_FIXED_LEN_330,
}

# Variable-length LeaveAreaAck / hardware-report frames: [u16 op][u16 BE payload_len][payload]
_C2S_LEN_PREFIXED_OP_BY_PROTO: Dict[str, int] = {
    "3.29": 0x02CD,
    "3.30": 0x02DD,
}


@dataclass(frozen=True)
class ZonePlan:
    index: int
    area_hash: int
    packets: Sequence[ReplayPacket]
    transition_offset_ms: Optional[int] = None
    transition_type: int = 0


@dataclass
class ReplayConfig:
    packets: Sequence[ReplayPacket] = ()
    area_hash: int = 0
    keys: LoginKeys = field(default_factory=lambda: LoginKeys.generate_ephemeral()[0])
    protocol: str = "3.30"
    character: CharacterHint = field(default_factory=CharacterHint)
    auth_host: str = "127.0.0.1"
    auth_port: int = 20481
    instance_host: str = "127.0.0.1"
    instance_port: int = 6112
    speed: float = 1.0
    pause_after: Optional[float] = None
    zone_max_s: Optional[float] = None
    transition_delay_s: float = 0.25
    loop: bool = False
    hold: bool = True
    verify_digest: bool = True
    dump_c2s: Optional[Path] = None
    hnc_mask: Optional[bytes] = None
    zones: Sequence[ZonePlan] = ()
    drop_opcodes: Sequence[int] = ()
    drop_seqs: Sequence[int] = ()
    start_paused: bool = False
    control_host: str = "127.0.0.1"
    control_port: Optional[int] = None
    on_event: Optional[Callable[[str, dict], None]] = None


def _validate_speed(speed: float) -> float:
    val = float(speed)
    if not math.isfinite(val) or val <= 0:
        raise ValueError("speed must be a finite number > 0")
    return val


class ReplayController:
    """Thread-safe / asyncio-safe live playback state & ablation controls."""

    def __init__(
        self,
        *,
        speed: float = 1.0,
        paused: bool = False,
        drop_opcodes: Sequence[int] = (),
        drop_seqs: Sequence[int] = (),
    ) -> None:
        self.speed: float = _validate_speed(speed)
        self.paused: bool = bool(paused)
        self.step_budget: int = 0
        self.seek_request: Optional[Tuple[str, int]] = None
        self.next_zone_requested: bool = False
        self.stop_requested: bool = False
        self.drop_opcodes: Set[int] = {int(op) for op in drop_opcodes}
        self.drop_seqs: Set[int] = {int(s) for s in drop_seqs}
        self.current_zone_idx: int = 0
        self.current_pkt_idx: int = 0
        self.current_offset_ms: int = 0
        self.total_zone_pkts: int = 0
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._wake: Optional[asyncio.Event] = None
        self._stop_wake: Optional[asyncio.Event] = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._wake = asyncio.Event()
        self._stop_wake = asyncio.Event()
        if self.stop_requested:
            self._stop_wake.set()

    def run_on_loop(self, fn: Callable[[], dict]) -> dict:
        """Execute fn on the bound asyncio event loop thread when called cross-thread."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return fn()
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            return fn()

        done = threading.Event()
        box: dict = {}

        def _invoke() -> None:
            try:
                box["res"] = fn()
            except Exception as exc:
                box["exc"] = exc
            finally:
                done.set()

        loop.call_soon_threadsafe(_invoke)
        if not done.wait(timeout=5.0):
            raise TimeoutError("Timed out dispatching control command to event loop")
        if "exc" in box:
            raise box["exc"]
        return box["res"]

    def _set_event(self, ev: Optional[asyncio.Event]) -> None:
        if ev is None:
            return
        loop = self._loop
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            ev.set()
        elif loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(ev.set)

    def _notify(self) -> None:
        self._set_event(self._wake)

    async def wait_stop(self) -> None:
        if self._stop_wake is None:
            self._stop_wake = asyncio.Event()
            if self.stop_requested:
                self._stop_wake.set()
        await self._stop_wake.wait()

    def prepare_wait(self) -> None:
        """Clear wake event BEFORE inspecting controller state to avoid missed wakeups."""
        if self._wake is None:
            self._wake = asyncio.Event()
        self._wake.clear()

    async def wait_prepared(self, timeout: Optional[float] = None) -> None:
        if self._wake is None:
            self._wake = asyncio.Event()
        if timeout is None:
            await self._wake.wait()
        else:
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=max(0.0, timeout))
            except asyncio.TimeoutError:
                pass

    async def wait_change(self, timeout: Optional[float] = None) -> None:
        self.prepare_wait()
        await self.wait_prepared(timeout=timeout)

    def pause(self) -> None:
        self.paused = True
        self._notify()

    def resume(self) -> None:
        self.paused = False
        self._notify()

    def step(self, n: int = 1) -> None:
        if n < 1:
            raise ValueError("step count must be >= 1")
        self.paused = True
        self.step_budget += int(n)
        self._notify()

    def set_speed(self, speed: float) -> None:
        self.speed = _validate_speed(speed)
        self._notify()

    def seek_ms(self, target_ms: int) -> None:
        self.seek_request = ("ms", max(0, int(target_ms)))
        self._notify()

    def seek_idx(self, target_idx: int) -> None:
        self.seek_request = ("idx", max(0, int(target_idx)))
        self._notify()

    def add_drop_opcode(self, opcode: int) -> None:
        self.drop_opcodes.add(int(opcode))
        self._notify()

    def remove_drop_opcode(self, opcode: int) -> None:
        self.drop_opcodes.discard(int(opcode))
        self._notify()

    def add_drop_seq(self, seq: int) -> None:
        self.drop_seqs.add(int(seq))
        self._notify()

    def remove_drop_seq(self, seq: int) -> None:
        self.drop_seqs.discard(int(seq))
        self._notify()

    def clear_drops(self) -> None:
        self.drop_opcodes.clear()
        self.drop_seqs.clear()
        self._notify()

    def request_next_zone(self) -> None:
        self.next_zone_requested = True
        self._notify()

    def request_stop(self) -> None:
        self.stop_requested = True
        self._notify()
        self._set_event(self._stop_wake)

    def status(self) -> dict:
        return {
            "paused": self.paused,
            "speed": self.speed,
            "step_budget": self.step_budget,
            "zone_idx": self.current_zone_idx,
            "pkt_idx": self.current_pkt_idx,
            "total_zone_pkts": self.total_zone_pkts,
            "offset_ms": self.current_offset_ms,
            "drop_opcodes": sorted(f"0x{op:04x}" for op in self.drop_opcodes),
            "drop_seqs": sorted(self.drop_seqs),
            "stop_requested": self.stop_requested,
        }


def _parse_int_token(val) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    return int(str(val).strip(), 0)


class ReplayServer:
    """Runs local Auth, Instance, and optional Control TCP listeners."""

    def __init__(self, config: ReplayConfig) -> None:
        _validate_speed(config.speed)
        self.config = config
        self.proto: LoginProto = PROTOS.get(config.protocol, PROTOS["3.30"])
        self.keyring = InstanceKeyring()
        if config.zones:
            self.zones: List[ZonePlan] = list(config.zones)
        else:
            self.zones = [
                ZonePlan(
                    index=0,
                    area_hash=config.area_hash,
                    packets=config.packets,
                )
            ]
        self.controller = ReplayController(
            speed=config.speed,
            paused=config.start_paused,
            drop_opcodes=config.drop_opcodes,
            drop_seqs=config.drop_seqs,
        )
        self._hnc_mask: Optional[bytes] = config.hnc_mask
        # ticket -> (key64, data8, zone_plan_idx, LoginProto)
        self._tickets: Dict[int, Tuple[bytes, bytes, int, LoginProto]] = {}
        self._auth_server: Optional[asyncio.AbstractServer] = None
        self._inst_server: Optional[asyncio.AbstractServer] = None
        self._ctrl_server: Optional[asyncio.AbstractServer] = None
        self._active_writers: Set[asyncio.StreamWriter] = set()
        self._client_tasks: Set[asyncio.Task] = set()
        self.auth_port: int = config.auth_port
        self.instance_port: int = config.instance_port
        self.control_port: Optional[int] = config.control_port
        self.stats = {
            "auth_connections": 0,
            "instance_connections": 0,
            "s2c_packets_sent": 0,
            "s2c_packets_dropped": 0,
            "c2s_pings_answered": 0,
            "zone_transitions_sent": 0,
        }

    def _issue_ticket(self, zone_plan_idx: int, proto: LoginProto) -> Tuple[int, bytes, bytes]:
        while len(self._tickets) >= 256:
            oldest = next(iter(self._tickets))
            self._tickets.pop(oldest, None)
        ticket = self.keyring.new_ticket()
        key64 = self.keyring.key(ticket)
        data8 = self.keyring.data8(ticket)
        self._tickets[ticket] = (key64, data8, zone_plan_idx, proto)
        return ticket, key64, data8

    def _register_client(self, writer: asyncio.StreamWriter) -> Optional[asyncio.Task]:
        self._active_writers.add(writer)
        task = asyncio.current_task()
        if task is not None:
            self._client_tasks.add(task)
        return task

    def _unregister_client(self, writer: asyncio.StreamWriter, task: Optional[asyncio.Task]) -> None:
        self._active_writers.discard(writer)
        if task is not None:
            self._client_tasks.discard(task)

    def _emit(self, name: str, info: dict) -> None:
        cb = self.config.on_event
        if cb is None:
            return
        try:
            cb(name, info)
        except Exception as exc:
            log.warning("[event] callback error on %s: %s", name, exc)

    async def start(self) -> None:
        self.controller.bind_loop(asyncio.get_running_loop())
        try:
            self._inst_server = await asyncio.start_server(
                self._handle_instance,
                self.config.instance_host,
                self.config.instance_port,
            )
            self.instance_port = self._inst_server.sockets[0].getsockname()[1]

            self._auth_server = await asyncio.start_server(
                self._handle_auth,
                self.config.auth_host,
                self.config.auth_port,
            )
            self.auth_port = self._auth_server.sockets[0].getsockname()[1]

            if self.config.control_port is not None:
                self._ctrl_server = await asyncio.start_server(
                    self._handle_control,
                    self.config.control_host,
                    self.config.control_port,
                )
                self.control_port = self._ctrl_server.sockets[0].getsockname()[1]
        except Exception:
            await self.stop()
            raise

        total_pkts = sum(len(z.packets) for z in self.zones)
        log.info(
            "ReplayServer listening: auth=%s:%d instance=%s:%d%s proto=%s zones=%d packets=%d speed=%.2fx",
            self.config.auth_host,
            self.auth_port,
            self.config.instance_host,
            self.instance_port,
            f" control={self.config.control_host}:{self.control_port}" if self._ctrl_server else "",
            self.proto.name,
            len(self.zones),
            total_pkts,
            self.controller.speed,
        )

    async def stop(self) -> None:
        self.controller.request_stop()
        cur_task = asyncio.current_task()
        for writer in list(self._active_writers):
            try:
                writer.close()
            except Exception:
                pass
        tasks_to_cancel = [t for t in list(self._client_tasks) if t is not cur_task and not t.done()]
        for task in tasks_to_cancel:
            task.cancel()
        servers = [srv for srv in (self._auth_server, self._inst_server, self._ctrl_server) if srv is not None]
        self._auth_server = None
        self._inst_server = None
        self._ctrl_server = None
        for srv in servers:
            srv.close()
            close_clients = getattr(srv, "close_clients", None)
            if callable(close_clients):
                close_clients()
        for srv in servers:
            try:
                await asyncio.wait_for(srv.wait_closed(), timeout=2.0)
            except Exception:
                pass
        if tasks_to_cancel:
            await asyncio.gather(*tasks_to_cancel, return_exceptions=True)

    async def serve_forever(self) -> None:
        await self.start()
        try:
            await self.controller.wait_stop()
        except asyncio.CancelledError:
            pass
        finally:
            await self.stop()

    def apply_control_command(self, raw: str) -> dict:
        """Apply one JSON or text control command and return a response dict."""
        return self.controller.run_on_loop(lambda: self._apply_control_command_sync(raw))

    def _apply_control_command_sync(self, raw: str) -> dict:
        text = raw.strip()
        if not text:
            return {"ok": False, "error": "empty command"}
        if text.startswith("{"):
            try:
                payload = json.loads(text)
            except json.JSONDecodeError as exc:
                return {"ok": False, "error": f"invalid json: {exc}"}
            if not isinstance(payload, dict):
                return {"ok": False, "error": "json command must be an object"}
            cmd = str(payload.get("cmd", "")).lower()
        else:
            parts = text.split()
            cmd = parts[0].lower()
            payload = {"cmd": cmd}
            if len(parts) > 1:
                payload["arg"] = parts[1]

        ctrl = self.controller
        try:
            if cmd == "status":
                return {"ok": True, "status": ctrl.status(), "stats": dict(self.stats)}
            if cmd == "pause":
                ctrl.pause()
            elif cmd == "resume":
                ctrl.resume()
            elif cmd == "step":
                n = int(payload.get("n", payload.get("arg", 1)))
                ctrl.step(n)
            elif cmd == "speed":
                val = float(payload.get("value", payload.get("arg")))
                ctrl.set_speed(val)
            elif cmd == "seek_ms":
                val = payload.get("ms", payload.get("arg"))
                if val is None:
                    return {"ok": False, "error": "seek_ms requires ms"}
                ctrl.seek_ms(_parse_int_token(val))
            elif cmd == "seek_pkt":
                val = payload.get("idx", payload.get("pkt", payload.get("arg")))
                if val is None:
                    return {"ok": False, "error": "seek_pkt requires idx"}
                ctrl.seek_idx(_parse_int_token(val))
            elif cmd == "seek":
                if "idx" in payload:
                    ctrl.seek_idx(int(payload["idx"]))
                elif "ms" in payload:
                    ctrl.seek_ms(int(payload["ms"]))
                elif "arg" in payload:
                    arg = str(payload["arg"])
                    if arg.startswith("#"):
                        ctrl.seek_idx(int(arg[1:]))
                    else:
                        ctrl.seek_ms(int(float(arg) * 1000) if "." in arg else int(arg))
                else:
                    return {"ok": False, "error": "seek requires ms or idx"}
            elif cmd == "drop_opcode":
                op = _parse_int_token(payload.get("opcode", payload.get("arg")))
                ctrl.add_drop_opcode(op)
            elif cmd == "undrop_opcode":
                op = _parse_int_token(payload.get("opcode", payload.get("arg")))
                ctrl.remove_drop_opcode(op)
            elif cmd == "drop_seq":
                seq = _parse_int_token(payload.get("seq", payload.get("arg")))
                ctrl.add_drop_seq(seq)
            elif cmd == "undrop_seq":
                seq = _parse_int_token(payload.get("seq", payload.get("arg")))
                ctrl.remove_drop_seq(seq)
            elif cmd == "clear_drops":
                ctrl.clear_drops()
            elif cmd == "next_zone":
                ctrl.request_next_zone()
            elif cmd == "quit":
                ctrl.request_stop()
            else:
                return {"ok": False, "error": f"unknown command: {cmd}"}
            return {"ok": True, "status": ctrl.status(), "stats": dict(self.stats)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    async def _handle_control(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = self._register_client(writer)
        try:
            while True:
                try:
                    line = await reader.readline()
                except ValueError as exc:
                    resp = {"ok": False, "error": str(exc)}
                    writer.write((json.dumps(resp) + "\n").encode("utf-8"))
                    await writer.drain()
                    return
                if not line:
                    return
                text = line.decode("utf-8", errors="replace")
                resp = self._apply_control_command_sync(text)
                writer.write((json.dumps(resp) + "\n").encode("utf-8"))
                await writer.drain()
                if resp.get("status", {}).get("stop_requested"):
                    return
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.CancelledError):
            pass
        finally:
            self._unregister_client(writer, task)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Auth listener
    # ------------------------------------------------------------------

    async def _handle_auth(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = self._register_client(writer)
        peer = writer.get_extra_info("peername")
        self.stats["auth_connections"] += 1
        log.info("[auth] connection from %s", peer)
        try:
            buf = bytearray()
            cli_eph_pub: Optional[bytes] = None
            while cli_eph_pub is None:
                chunk = await reader.read(4096)
                if not chunk:
                    return
                buf.extend(chunk)
                r = WireReader(bytes(buf))
                try:
                    msg_id = r.u16()
                    if msg_id != 0x0002:
                        raise ValueError(f"Expected 0x0002 key exchange, got 0x{msg_id:04x}")
                    cli_eph_pub = r.blob()
                    _extra = r.blob()
                    consumed = r.pos
                    del buf[:consumed]
                except WireShortError:
                    continue

            srv_eph_pub, sig, km = await asyncio.to_thread(
                self.config.keys.server_handshake, cli_eph_pub
            )
            writer.write(encode_key_exchange(srv_eph_pub, sig))
            await writer.drain()

            ciphers = ConnectionCiphers(km, is_client=False)
            dec_buf = bytearray()
            if buf:
                dec_buf.extend(ciphers.recv.process(bytes(buf)))
                buf.clear()

            proto = self.proto
            account_name = "replay"
            while True:
                while True:
                    parsed = try_read_c2s_login(bytes(dec_buf), proto)
                    if parsed is None:
                        break
                    msg, consumed = parsed
                    del dec_buf[:consumed]

                    if msg.msg_id in (0x0018, 0x000E):
                        proto = PROTOS["3.29"]
                    elif msg.msg_id in (0x001A, 0x0010):
                        proto = PROTOS["3.30"]

                    replies: List[bytes] = []
                    if msg.kind == "login":
                        account_name = msg.account or account_name
                        log.info("[auth] login (%s) -> Ok + LeagueList", account_name)
                        replies.append(encode_login_result(account_name))
                        replies.append(
                            encode_league_list(proto, int(time.time()), self.config.character.league)
                        )
                    elif msg.kind == "char_list_req":
                        ch = self.config.character
                        log.info("[auth] char list request -> %s (%s lvl %d)", ch.name, ch.league, ch.level)
                        replies.append(
                            encode_char_list(
                                proto,
                                name=ch.name,
                                league=ch.league,
                                class_byte=ch.class_byte,
                                level=ch.level,
                            )
                        )
                    elif msg.kind == "play":
                        zone0 = self.zones[0]
                        ticket, key64, data8 = self._issue_ticket(0, proto)
                        log.info(
                            "[auth] play idx=%d -> InstanceInfo %s:%d zone=0 area=0x%04x ticket=0x%08x",
                            msg.char_index,
                            self.config.instance_host,
                            self.instance_port,
                            zone0.area_hash,
                            ticket,
                        )
                        replies.append(
                            encode_instance_info(
                                proto,
                                host=self.config.instance_host,
                                port=self.instance_port,
                                area_hash=zone0.area_hash,
                                ticket=ticket,
                                key64=key64,
                                data8=data8,
                            )
                        )

                    for raw in replies:
                        writer.write(ciphers.send.process(raw))
                    if replies:
                        await writer.drain()

                chunk = await reader.read(4096)
                if not chunk:
                    return
                dec_buf.extend(ciphers.recv.process(chunk))
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.CancelledError):
            pass
        except Exception as exc:
            log.warning("[auth] error from %s: %s", peer, exc)
        finally:
            self._unregister_client(writer, task)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Instance listener
    # ------------------------------------------------------------------

    async def _handle_instance(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = self._register_client(writer)
        peer = writer.get_extra_info("peername")
        self.stats["instance_connections"] += 1
        log.info("[inst] connection from %s", peer)
        stop_event = asyncio.Event()
        c2s_task: Optional[asyncio.Task[None]] = None
        s2c_task: Optional[asyncio.Task[None]] = None
        try:
            opening_bytes = await reader.readexactly(INST_OPENING_LEN)
            opening = parse_instance_opening(opening_bytes)
            creds = self._tickets.pop(opening.ticket, None)
            if creds is None:
                log.warning("[inst] unknown ticket 0x%08x", opening.ticket)
                return
            key64, data8, zone_plan_idx, conn_proto = creds
            if self.config.verify_digest and not verify_opening_digest(opening.digest, data8):
                log.warning("[inst] opening digest verification failed for ticket 0x%08x", opening.ticket)
                return

            # Plaintext S2C 0x0011 ack, then switch both directions to Salsa20
            writer.write(encode_instance_ack())
            await writer.drain()
            ciphers = ConnectionCiphers(key64, is_client=False)
            hnc = HncSender(key64, self._hnc_mask) if self._hnc_mask is not None else None
            send_lock = asyncio.Lock()

            async def send_encrypted(raw: bytes) -> None:
                async with send_lock:
                    writer.write(ciphers.send.process(raw))
                    await writer.drain()

            plan = self.zones[zone_plan_idx]
            log.info(
                "[inst] start zone=%d area=0x%04x packets=%d",
                plan.index,
                plan.area_hash,
                len(plan.packets),
            )
            self._emit(
                "zone_enter",
                {"zone_plan_idx": zone_plan_idx, "zone_index": plan.index, "area_hash": plan.area_hash},
            )

            c2s_task = asyncio.create_task(
                self._pump_c2s(reader, ciphers, hnc, send_encrypted, stop_event, conn_proto.name)
            )
            s2c_task = asyncio.create_task(
                self._replay_s2c(zone_plan_idx, send_encrypted, stop_event, conn_proto)
            )
            done, pending = await asyncio.wait(
                {c2s_task, s2c_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if s2c_task in done and not c2s_task.done() and self.config.hold and not self.controller.stop_requested:
                await c2s_task
            else:
                stop_event.set()
                for t in pending:
                    t.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.CancelledError):
            pass
        except Exception as exc:
            log.warning("[inst] error from %s: %s", peer, exc)
        finally:
            stop_event.set()
            child_pending = [t for t in (c2s_task, s2c_task) if t is not None and not t.done()]
            for t in child_pending:
                t.cancel()
            if child_pending:
                await asyncio.gather(*child_pending, return_exceptions=True)
            self._unregister_client(writer, task)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _pump_c2s(
        self,
        reader: asyncio.StreamReader,
        ciphers: ConnectionCiphers,
        hnc: Optional[HncSender],
        send_encrypted,
        stop_event: asyncio.Event,
        proto_name: str = "3.30",
    ) -> None:
        dump_fp = None
        t0 = time.monotonic()
        if self.config.dump_c2s is not None:
            self.config.dump_c2s.parent.mkdir(parents=True, exist_ok=True)
            dump_fp = self.config.dump_c2s.open("a", encoding="utf-8")
        fixed_lens = C2S_FIXED_LEN_BY_PROTO.get(proto_name, C2S_FIXED_LEN_330)
        len_prefixed_op = _C2S_LEN_PREFIXED_OP_BY_PROTO.get(proto_name, 0x02DD)
        dec_buf = bytearray()
        try:
            while not stop_event.is_set():
                chunk = await reader.read(4096)
                if not chunk:
                    return
                plain = ciphers.recv.process(chunk)
                if dump_fp is not None:
                    dump_fp.write(
                        json.dumps(
                            {
                                "t": int((time.monotonic() - t0) * 1000),
                                "dir": "C2S",
                                "len": len(plain),
                                "hex": plain.hex(),
                            }
                        )
                        + "\n"
                    )
                    dump_fp.flush()

                dec_buf.extend(plain)
                while len(dec_buf) >= 2:
                    op = (dec_buf[0] << 8) | dec_buf[1]
                    if op == len_prefixed_op:
                        if len(dec_buf) < 4:
                            break
                        frame_len = 4 + struct.unpack_from(">H", dec_buf, 2)[0]
                    else:
                        frame_len = fixed_lens.get(op)
                    if frame_len is None:
                        # Variable-length / unknown action frame: drop remainder of this TCP flush
                        # so subsequent C2S keepalive pings in new chunks never desync.
                        dec_buf.clear()
                        break
                    if len(dec_buf) < frame_len:
                        # Wait for the rest of a split known frame
                        break
                    if op == INST_C2S_PING:
                        self.stats["c2s_pings_answered"] += 1
                        side_channel = hnc.next_idle_u32() if hnc is not None else 0
                        await send_encrypted(encode_pong(0, 0, side_channel))
                    del dec_buf[:frame_len]
        except asyncio.CancelledError:
            pass
        finally:
            if dump_fp is not None:
                dump_fp.close()

    async def _replay_s2c(
        self,
        zone_plan_idx: int,
        send_encrypted,
        stop_event: asyncio.Event,
        proto: Optional[LoginProto] = None,
    ) -> None:
        conn_proto = proto if proto is not None else self.proto
        plan = self.zones[zone_plan_idx]
        packets = plan.packets
        ctrl = self.controller
        ctrl.current_zone_idx = zone_plan_idx
        ctrl.total_zone_pkts = len(packets)
        ctrl.next_zone_requested = False
        pause_after = self.config.pause_after
        zone_max_ms = int(self.config.zone_max_s * 1000) if self.config.zone_max_s is not None else None
        zone_wall_start = time.monotonic()

        while not stop_event.is_set() and not ctrl.stop_requested:
            virt_ms = 0.0
            i = 0
            while not stop_event.is_set() and not ctrl.stop_requested:
                if ctrl.next_zone_requested:
                    break
                if ctrl.seek_request is not None:
                    kind, val = ctrl.seek_request
                    ctrl.seek_request = None
                    if kind == "idx":
                        i = max(0, min(len(packets), val))
                        virt_ms = float(packets[i].offset_ms) if i < len(packets) else (
                            float(packets[-1].offset_ms) if packets else virt_ms
                        )
                    else:
                        i = 0
                        while i < len(packets) and packets[i].offset_ms < val:
                            i += 1
                        virt_ms = float(val)
                    continue

                if i >= len(packets):
                    if ctrl.paused:
                        ctrl.current_pkt_idx = i
                        ctrl.prepare_wait()
                        if (
                            ctrl.seek_request is not None
                            or not ctrl.paused
                            or ctrl.next_zone_requested
                            or ctrl.stop_requested
                            or stop_event.is_set()
                        ):
                            continue
                        await ctrl.wait_prepared()
                        continue
                    break

                pkt = packets[i]
                ctrl.current_pkt_idx = i
                ctrl.current_offset_ms = pkt.offset_ms

                if zone_max_ms is not None and pkt.offset_ms > zone_max_ms:
                    log.info("[inst] zone %d reached zone_max_s=%.2fs", plan.index, self.config.zone_max_s)
                    break

                # Wait until virtual clock reaches pkt.offset_ms (or a step is granted)
                proceed = False
                while not stop_event.is_set() and not ctrl.stop_requested and not ctrl.next_zone_requested:
                    if pause_after is not None and (time.monotonic() - zone_wall_start) >= pause_after:
                        log.info("[inst] auto-paused after %.2fs", pause_after)
                        ctrl.paused = True
                        pause_after = None

                    ctrl.prepare_wait()
                    if ctrl.seek_request is not None:
                        break
                    if ctrl.paused:
                        if ctrl.step_budget > 0:
                            ctrl.step_budget -= 1
                            virt_ms = float(pkt.offset_ms)
                            proceed = True
                            break
                        await ctrl.wait_prepared()
                        continue
                    delta_ms = pkt.offset_ms - virt_ms
                    if delta_ms <= 0:
                        virt_ms = float(pkt.offset_ms)
                        proceed = True
                        break
                    speed_before = ctrl.speed
                    wait_s = (delta_ms / 1000.0) / speed_before
                    if pause_after is not None:
                        rem_pause = max(0.0, pause_after - (time.monotonic() - zone_wall_start))
                        wait_s = min(wait_s, rem_pause)
                    t_wait = time.monotonic()
                    await ctrl.wait_prepared(timeout=wait_s)
                    elapsed_s = time.monotonic() - t_wait
                    virt_ms = min(float(pkt.offset_ms), virt_ms + elapsed_s * 1000.0 * speed_before)

                if ctrl.seek_request is not None:
                    continue
                if not proceed:
                    break

                if pkt.opcode in ctrl.drop_opcodes or pkt.seq in ctrl.drop_seqs:
                    self.stats["s2c_packets_dropped"] += 1
                else:
                    await send_encrypted(pkt.payload)
                    self.stats["s2c_packets_sent"] += 1
                i += 1

            ctrl.current_pkt_idx = i
            if stop_event.is_set() or ctrl.stop_requested:
                return

            has_next_zone = (zone_plan_idx + 1) < len(self.zones)
            if has_next_zone or (self.config.loop and packets):
                next_plan_idx = (zone_plan_idx + 1) % len(self.zones)
                if not ctrl.next_zone_requested and self.config.transition_delay_s > 0:
                    rem_ms = self.config.transition_delay_s * 1000.0
                    while (
                        rem_ms > 0
                        and not stop_event.is_set()
                        and not ctrl.stop_requested
                        and not ctrl.next_zone_requested
                    ):
                        ctrl.prepare_wait()
                        if ctrl.stop_requested or ctrl.next_zone_requested or stop_event.is_set():
                            break
                        speed_before = ctrl.speed
                        t_wait = time.monotonic()
                        await ctrl.wait_prepared(timeout=(rem_ms / 1000.0) / speed_before)
                        rem_ms -= (time.monotonic() - t_wait) * 1000.0 * speed_before
                if stop_event.is_set() or ctrl.stop_requested:
                    return
                ctrl.next_zone_requested = False
                next_plan = self.zones[next_plan_idx]
                ticket, key64, data8 = self._issue_ticket(next_plan_idx, conn_proto)
                log.info(
                    "[inst] zone %d complete -> S2C 0x0027 ConnectInstance to zone %d (area=0x%04x ticket=0x%08x)",
                    plan.index,
                    next_plan.index,
                    next_plan.area_hash,
                    ticket,
                )
                await send_encrypted(
                    encode_connect_instance(
                        conn_proto,
                        host=self.config.instance_host,
                        port=self.instance_port,
                        area_hash=next_plan.area_hash,
                        ticket=ticket,
                        key64=key64,
                        data8=data8,
                        transition_type=plan.transition_type,
                    )
                )
                self.stats["zone_transitions_sent"] += 1
                self._emit(
                    "zone_transition",
                    {
                        "from_zone": plan.index,
                        "to_zone": next_plan.index,
                        "area_hash": next_plan.area_hash,
                        "ticket": ticket,
                    },
                )
                return

            log.info("[inst] zone %d replay complete (%d packets)", plan.index, len(packets))
            self._emit("replay_complete", {"zone_index": plan.index, "packets_sent": self.stats["s2c_packets_sent"]})
            return
