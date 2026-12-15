"""Self-contained unit, CLI, and loopback TCP integration tests for replay/."""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from replay.crypto import (
    EPH_G,
    EPH_LEN,
    EPH_P,
    EPH_Q,
    OPENING_DIGEST_KEY_PREFIX,
    STATIC_G,
    STATIC_LEN,
    STATIC_P,
    STATIC_Q,
    ConnectionCiphers,
    HncSender,
    InstanceKeyring,
    LoginKeys,
    Salsa20,
    client_dh2_key_material,
    compute_opening_digest,
    extract_hnc_mask_from_exe_bytes,
    load_hnc_mask,
    siphash24,
    verify_opening_digest,
)
from replay.hooks import AudioCaptureHook, AudioHookError
from replay.loader import ReplayPacket, _try_parse_char_hint, extract_zone_packets, load_capture, parse_zone_spec
from replay.patch_client import (
    PROFILE_329D,
    PROFILE_330E,
    ClientPatchProfile,
    CodePatch,
    PatchError,
    detect_profile,
    encode_dsa_spki_der,
    extract_client_static_public,
    format_gateway_list,
    patch_exe_bytes,
    prepare_scratch_client,
    verify_patched_bytes,
)
from replay.server import ReplayConfig, ReplayServer, ZonePlan
from replay.wire import (
    INST_C2S_PING,
    INST_S2C_ACK,
    INST_S2C_PONG,
    PROTOS,
    WireReader,
    WireWriter,
    decode_connect_instance,
    encode_char_list,
    encode_connect_instance,
    encode_instance_info,
    encode_instance_opening,
    encode_key_exchange,
    encode_league_list,
    encode_pong,
    encode_queue_status,
)


def _build_synthetic_330_capture(path: Path) -> Path:
    """Create a realistic synthetic 3.30.0e capture JSONL with login + 2 zones."""
    char_list_pkt = encode_char_list(PROTOS["3.30"], name="XXXXXX", league="Standard", class_byte=3, level=12)
    league_pkt = encode_league_list(PROTOS["3.30"], 1700000000, "Standard")
    q_pkt = encode_queue_status(PROTOS["3.30"], 0, 0)

    area0 = (
        WireWriter()
        .u16(0x001D)
        .u32(100)
        .u16(0x95B0)
        .wstr("")
        .u32(0xAABBCCDD)
        .fixed(b"\x03\x00\x02\x23\x00\x00\x00", 7)
        .u8(1)
        .to_bytes()
    )
    area1 = (
        WireWriter()
        .u16(0x001D)
        .u32(101)
        .u16(0x88CE)
        .wstr("")
        .u32(0x11223344)
        .fixed(b"\x03\x00\x02\x23\x00\x00\x00", 7)
        .u8(60)
        .to_bytes()
    )
    conn_inst = encode_connect_instance(
        PROTOS["3.30"],
        host="127.0.0.1",
        port=6112,
        area_hash=0x88CE,
        ticket=0xCAFEBABE,
        key64=b"\x00" * 64,
        data8=b"\x00" * 8,
        transition_type=1,
    )

    lines = [
        json.dumps({"client_version": "3.30.0e", "exe_size": PROFILE_330E.exe_size}),
        # Login connection (conn=1)
        json.dumps({"seq": 1, "t": 100, "dir": "C2S", "conn": 1, "len": 132, "hex": "0002", "kept": 2}),
        json.dumps({"seq": 2, "t": 150, "dir": "S2C", "conn": 1, "len": len(q_pkt), "hex": q_pkt.hex()}),
        json.dumps({"seq": 3, "t": 160, "dir": "S2C", "conn": 1, "len": len(league_pkt), "hex": league_pkt.hex()}),
        json.dumps({"seq": 4, "t": 200, "dir": "S2C", "conn": 1, "len": len(char_list_pkt), "hex": char_list_pkt.hex(), "scrubbed": [[3, 9]]}),
        # Instance connection 1 (conn=2), Zone 0 with preceding 0x0020 MonsterTypes
        json.dumps({"seq": 5, "t": 500, "dir": "C2S", "conn": 2, "len": 30, "hex": "000f", "kept": 2}),
        json.dumps({"seq": 6, "t": 550, "dir": "S2C", "conn": 2, "len": 4, "hex": "00200001"}),
        json.dumps({"seq": 7, "t": 550, "dir": "S2C", "conn": 2, "len": len(area0), "hex": area0.hex()}),
        json.dumps({"seq": 8, "t": 650, "dir": "S2C", "conn": 2, "len": 10, "hex": encode_pong(0, 0, 0).hex()}),
        json.dumps({"seq": 9, "t": 750, "dir": "S2C", "conn": 2, "len": 6, "hex": "0021aabbccdd", "scrubbed": [[2, 4]]}),
        json.dumps({"seq": 10, "t": 900, "dir": "S2C", "conn": 2, "len": 6, "hex": "02cb11223344", "scrubbed": [[2, 4]]}),
        json.dumps({"seq": 11, "t": 1050, "dir": "S2C", "conn": 2, "len": 4, "hex": "00260000"}),
        json.dumps({"seq": 12, "t": 1200, "dir": "S2C", "conn": 2, "len": len(conn_inst), "hex": conn_inst[:2].hex(), "kept": 2}),
        # Instance connection 2 (conn=3), Zone 1
        json.dumps({"seq": 13, "t": 2000, "dir": "C2S", "conn": 3, "len": 30, "hex": "000f", "kept": 2}),
        json.dumps({"seq": 14, "t": 2100, "dir": "S2C", "conn": 3, "len": len(area1), "hex": area1.hex()}),
        json.dumps({"seq": 15, "t": 2300, "dir": "S2C", "conn": 3, "len": 4, "hex": "00221234"}),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class CryptoTests(unittest.TestCase):
    def test_salsa20_estream_vector_and_streaming(self) -> None:
        key = bytes(range(1, 33))
        iv = bytes([3, 1, 4, 1, 5, 9, 2, 6])
        c1 = Salsa20(key, iv)
        c2 = Salsa20(key, iv)
        pt = b"Path of Exile replay stream test! " * 7
        ct_one_shot = c1.process(pt)

        chunks = [pt[:5], pt[5:64], pt[64:70], pt[70:133], pt[133:]]
        ct_stream = b"".join(c2.process(ch) for ch in chunks)
        self.assertEqual(ct_one_shot, ct_stream)
        self.assertEqual(Salsa20(key, iv).process(ct_stream), pt)

        v_key = bytes([0x80]) + bytes(31)
        ks = Salsa20(v_key, bytes(8)).process(bytes(64))
        self.assertEqual(
            ks.hex().upper(),
            "E3BE8FDD8BECA2E3EA8EF9475B29A6E7003951E1097A5C38D23B7A5FAD9F6844"
            "B22C97559E2723C7CBBD3FE4FC8D9A0744652A83E72A9C461876AF4D7EF1A117",
        )

    def test_siphash24_official_vector_and_opening_digest(self) -> None:
        key = bytes(range(16))
        msg = bytes(range(15))
        self.assertEqual(siphash24(key, msg), 0xA129CA6149BE45E5)

        data8 = bytes.fromhex("0123456789abcdef")
        now = 1700000000
        digest = compute_opening_digest(data8, now)
        self.assertEqual(len(digest), 12)
        self.assertTrue(verify_opening_digest(digest, data8, now_unix=now + 10, max_skew=60))
        self.assertFalse(verify_opening_digest(digest, data8, now_unix=now + 600, max_skew=60))
        bad = bytes([digest[0] ^ 1]) + digest[1:]
        self.assertFalse(verify_opening_digest(bad, data8))

    def test_keyring_and_connection_ciphers(self) -> None:
        kr = InstanceKeyring(b"test-secret-0123456789abcdef0123")
        t = kr.new_ticket()
        k64 = kr.key(t)
        d8 = kr.data8(t)
        self.assertEqual(len(k64), 64)
        self.assertEqual(len(d8), 8)

        srv = ConnectionCiphers(k64, is_client=False)
        cli = ConnectionCiphers(k64, is_client=True)
        self.assertEqual(srv.recv.process(cli.send.process(b"hello server")), b"hello server")
        self.assertEqual(cli.recv.process(srv.send.process(b"hello client")), b"hello client")

    def test_dh2_and_dsa_handshake_roundtrip(self) -> None:
        keys, cli_static_priv = LoginKeys.generate_ephemeral()
        cli_eph_priv = 2 + secrets.randbelow(EPH_Q - 2)
        cli_eph_pub = pow(EPH_G, cli_eph_priv, EPH_P).to_bytes(EPH_LEN, "big")

        srv_eph_pub, sig, srv_km = keys.server_handshake(cli_eph_pub)
        self.assertTrue(keys.dsa_verify(srv_eph_pub, sig))
        self.assertFalse(keys.dsa_verify(srv_eph_pub + b"\x00", sig))

        cli_km = client_dh2_key_material(
            cli_static_priv, keys.server_static_public, cli_eph_priv, srv_eph_pub
        )
        self.assertEqual(srv_km, cli_km)

    def test_generate_local_keys_2048_der_0x346_and_json_roundtrip(self) -> None:
        cli_priv = 2 + secrets.randbelow(STATIC_Q - 2)
        cli_pub = pow(STATIC_G, cli_priv, STATIC_P)
        keys = LoginKeys.generate_local(cli_pub)

        der = encode_dsa_spki_der(keys)
        self.assertEqual(len(der), PROFILE_330E.der_len)
        self.assertTrue(der.startswith(PROFILE_330E.der_prefix))

        sig = keys.dsa_sign(b"test-payload")
        self.assertEqual(len(sig), 2 * keys.sig_half_len)
        self.assertTrue(keys.dsa_verify(b"test-payload", sig))

        cli_eph_priv = 2 + secrets.randbelow(EPH_Q - 2)
        cli_eph_pub = pow(EPH_G, cli_eph_priv, EPH_P).to_bytes(EPH_LEN, "big")
        srv_eph_pub, hsig, srv_km = keys.server_handshake(cli_eph_pub)
        self.assertTrue(keys.dsa_verify(srv_eph_pub, hsig))
        self.assertEqual(
            srv_km,
            client_dh2_key_material(cli_priv, keys.server_static_public, cli_eph_priv, srv_eph_pub),
        )

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "login-keys.json"
            keys.to_json(p)
            loaded = LoginKeys.from_json(p)
            self.assertEqual(loaded, keys)

    def test_hnc_sender_and_fail_closed_mask_loaders(self) -> None:
        mask = bytes(range(64))
        key64 = bytes(range(64))
        h1 = HncSender(key64, mask)
        h2 = HncSender(key64, mask)
        vals1 = [h1.next_idle_u32() for _ in range(3)]
        vals2 = [h2.next_idle_u32() for _ in range(3)]
        self.assertEqual(vals1, vals2)
        self.assertEqual(len(set(vals1)), 3)
        pkt = encode_pong(0, 0, vals1[0])
        self.assertEqual(len(pkt), 10)
        self.assertEqual(struct.unpack(">HHHI", pkt), (INST_S2C_PONG, 0, 0, vals1[0]))

        with tempfile.TemporaryDirectory() as tmp:
            bad_bin = Path(tmp) / "bad.bin"
            bad_bin.write_bytes(mask)
            with self.assertRaises(ValueError):
                load_hnc_mask(bad_bin)
            bad_json = Path(tmp) / "bad.json"
            bad_json.write_text(json.dumps({"HncMask": mask.hex()}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_hnc_mask(bad_json)
        with self.assertRaises(ValueError):
            extract_hnc_mask_from_exe_bytes(b"\x00" * 128, 0)


class LoaderTests(unittest.TestCase):
    def test_capture_loading_zone_slicing_and_disconnect_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cap_path = _build_synthetic_330_capture(Path(tmp) / "cap.jsonl")
            cap = load_capture(cap_path)
            self.assertEqual(cap.protocol, "3.30")
            self.assertEqual(len(cap.zones), 2)
            self.assertGreater(cap.scrubbed_records, 0)
            self.assertEqual(cap.character.name, "ReplayHero")

            z0, pkts = extract_zone_packets(cap, 0)
            self.assertEqual(z0.area_hash, 0x95B0)
            # Includes preceding S2C 0x0020 (MonsterTypes) before 0x001D (AreaInstance)
            self.assertEqual([p.opcode for p in pkts[:2]], [0x0020, 0x001D])
            self.assertEqual([p.offset_ms for p in pkts[:2]], [0, 0])
            # Drops 0x001C pong, 0x0026 disconnect, and truncated 0x0027 by default,
            # while keeping length-preserved string-scrubbed 0x0021 and 0x02CB
            ops = [p.opcode for p in pkts]
            self.assertEqual(ops, [0x0020, 0x001D, 0x0021, 0x02CB])

            _, pkts_kept = extract_zone_packets(cap, 0, drop_disconnect=False)
            self.assertIn(0x0026, [p.opcode for p in pkts_kept])
            self.assertEqual(len(pkts_kept) - len(pkts), 1)

            # Window slicing
            _, win_pkts = extract_zone_packets(cap, 0, start_s=0.0, end_s=0.25)
            self.assertEqual([p.opcode for p in win_pkts], [0x0020, 0x001D, 0x0021])
            self.assertTrue(all(p.offset_ms <= 250 for p in win_pkts))

    def test_gzip_capq_without_login_stream(self) -> None:
        area_pkt = (
            WireWriter()
            .u16(0x001D)
            .u32(42)
            .u16(0x235C)
            .wstr("")
            .u32(0x11223344)
            .fixed(b"\x03\x00\x02\x23\x00\x00\x00", 7)
            .u8(12)
            .to_bytes()
        )
        lines = [
            json.dumps({"client_version": "3.29.3d"}),
            json.dumps({"seq": 1, "t": 1000, "dir": "C2S", "conn": 5, "len": 30, "hex": "000f", "kept": 2}),
            json.dumps({"seq": 2, "t": 1050, "dir": "S2C", "conn": 5, "len": len(area_pkt), "hex": area_pkt.hex()}),
            json.dumps({"seq": 3, "t": 1150, "dir": "S2C", "conn": 5, "len": 10, "hex": "001c0000000000000000"}),
            json.dumps({"seq": 4, "t": 1250, "dir": "S2C", "conn": 5, "len": 6, "hex": "002101020304"}),
            json.dumps({"seq": 5, "t": 1350, "dir": "S2C", "conn": 5, "len": 90, "hex": "0027", "kept": 2}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            gz_path = Path(tmp) / "synthetic.capq.gz"
            with gzip.open(gz_path, "wt", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

            cap = load_capture(gz_path)
            self.assertEqual(cap.protocol, "3.29")
            self.assertEqual(cap.character.name, "ReplayHero")
            self.assertEqual(len(cap.zones), 1)
            z0 = cap.zones[0]
            self.assertEqual(z0.area_hash, 0x235C)
            self.assertEqual(z0.level, 12)
            self.assertEqual(z0.seed, 0x11223344)

            _, pkts = extract_zone_packets(cap, 0)
            self.assertEqual([p.opcode for p in pkts], [0x001D, 0x0021])
            self.assertEqual([p.offset_ms for p in pkts], [0, 200])

    def test_multipart_capture_loading(self) -> None:
        area_pkt = (
            WireWriter()
            .u16(0x001D)
            .u32(7)
            .u16(0x4444)
            .wstr("")
            .u32(0x01020304)
            .fixed(b"\x03\x00\x02\x23\x00\x00\x00", 7)
            .u8(5)
            .to_bytes()
        )
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "session.jsonl"
            p2 = Path(tmp) / "session-part2.jsonl"
            p1.write_text(
                "\n".join([
                    json.dumps({"client_version": "3.30.0e"}),
                    json.dumps({"seq": 1, "t": 100, "dir": "C2S", "conn": 2, "len": 30, "hex": "000f", "kept": 2}),
                    json.dumps({"seq": 2, "t": 200, "dir": "S2C", "conn": 2, "len": len(area_pkt), "hex": area_pkt.hex()}),
                ]) + "\n",
                encoding="utf-8",
            )
            p2.write_text(
                json.dumps({"seq": 3, "t": 350, "dir": "S2C", "conn": 2, "len": 4, "hex": "0021abcd"}) + "\n",
                encoding="utf-8",
            )
            cap = load_capture(p1)
            self.assertEqual(len(cap.paths), 2)
            _, pkts = extract_zone_packets(cap, 0)
            self.assertEqual([p.opcode for p in pkts], [0x001D, 0x0021])

    def test_real_capture_recorder_client_header_and_summary_fallback(self) -> None:
        area_pkt = (
            WireWriter()
            .u16(0x001D)
            .u32(7)
            .u16(0x235C)
            .wstr("")
            .u32(0x01020304)
            .fixed(b"\x03\x00\x02\x23\x00\x00\x00", 7)
            .u8(5)
            .to_bytes()
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "real.jsonl"
            p.write_text(
                "\n".join([
                    json.dumps({
                        "client": {
                            "game_version": "3.29.3d",
                            "size": PROFILE_329D.exe_size,
                            "link_time": "0x699a0000",
                        }
                    }),
                    json.dumps({"seq": 1, "t": 100, "dir": "C2S", "conn": 2, "len": 30, "hex": "000f", "kept": 2}),
                    json.dumps({"seq": 2, "t": 200, "dir": "S2C", "conn": 2, "len": len(area_pkt), "hex": area_pkt.hex()}),
                ]) + "\n",
                encoding="utf-8",
            )
            cap = load_capture(p)
            self.assertEqual(cap.client_version, "3.29.3d")
            self.assertEqual(cap.protocol, "3.29")
            self.assertEqual(cap.exe_size, PROFILE_329D.exe_size)
            self.assertEqual(cap.link_time, 0x699A0000)


class LoopbackIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_end_to_end_330_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cap_path = _build_synthetic_330_capture(Path(tmp) / "cap.jsonl")
            cap = load_capture(cap_path)
            z0, sample = extract_zone_packets(cap, 0)
            self.assertEqual(len(sample), 4)

            keys, cli_static_priv = LoginKeys.generate_ephemeral()
            mask = bytes((i * 7 + 3) & 0xFF for i in range(64))
            dump_path = Path(tmp) / "c2s.jsonl"
            cfg = ReplayConfig(
                packets=sample,
                area_hash=z0.area_hash,
                keys=keys,
                protocol=cap.protocol,
                character=cap.character,
                auth_host="127.0.0.1",
                auth_port=0,
                instance_host="127.0.0.1",
                instance_port=0,
                speed=1000.0,
                hold=True,
                dump_c2s=dump_path,
                hnc_mask=mask,
            )
            srv = ReplayServer(cfg)
            await srv.start()
            try:
                # --- 1. Synthetic client connects to Auth ---
                ar, aw = await asyncio.open_connection("127.0.0.1", srv.auth_port)
                try:
                    cli_eph_priv = 2 + secrets.randbelow(EPH_Q - 2)
                    cli_eph_pub = pow(EPH_G, cli_eph_priv, EPH_P).to_bytes(EPH_LEN, "big")
                    aw.write(encode_key_exchange(cli_eph_pub, b""))
                    await aw.drain()

                    raw_kx = await ar.readexactly(2 + 2 + EPH_LEN + 2 + 2 * keys.sig_half_len)
                    r = WireReader(raw_kx)
                    self.assertEqual(r.u16(), 0x0002)
                    srv_eph_pub = r.blob()
                    sig = r.blob()
                    self.assertTrue(keys.dsa_verify(srv_eph_pub, sig))

                    km = client_dh2_key_material(
                        cli_static_priv, keys.server_static_public, cli_eph_priv, srv_eph_pub
                    )
                    auth_ciphers = ConnectionCiphers(km, is_client=True)

                    token_login = (
                        WireWriter()
                        .u16(0x0005)
                        .u8(0x40)
                        .fixed(b"\x11" * 32, 32)
                        .fixed(b"\x22" * 32, 32)
                        .u8(0)
                        .blob(b"dummy-steam-token")
                        .to_bytes()
                    )
                    aw.write(auth_ciphers.send.process(token_login))
                    await aw.drain()

                    resp1 = auth_ciphers.recv.process(await ar.read(4096))
                    rr = WireReader(resp1)
                    self.assertEqual(rr.u16(), 0x0004)
                    self.assertEqual(rr.u16(), 0)
                    _popup = rr.wstr()
                    _digest = rr.fixed(32)
                    _f0, _f1 = rr.u8(), rr.u8()
                    _acct = rr.blob()
                    self.assertEqual(rr.u16(), PROTOS["3.30"].s2c_league_list)

                    aw.write(auth_ciphers.send.process(struct.pack(">H", PROTOS["3.30"].c2s_char_list_req)))
                    await aw.drain()
                    resp2 = auth_ciphers.recv.process(await ar.read(4096))
                    rr2 = WireReader(resp2)
                    self.assertEqual(rr2.u16(), PROTOS["3.30"].s2c_char_list)
                    self.assertEqual(rr2.u8(), 1)
                    self.assertEqual(rr2.wstr(), "ReplayHero")

                    play_pkt = WireWriter().u16(PROTOS["3.30"].c2s_play).u8(0x40).u32(0).to_bytes()
                    aw.write(auth_ciphers.send.process(play_pkt))
                    await aw.drain()
                    resp3 = auth_ciphers.recv.process(await ar.read(4096))
                    rr3 = WireReader(resp3)
                    self.assertEqual(rr3.u16(), PROTOS["3.30"].s2c_instance_info)
                    inst_host = rr3.str()
                    inst_port = rr3.u16()
                    inst_ip = rr3.u32()
                    area_hash = rr3.u16()
                    extra_str = rr3.str()
                    ticket = rr3.u32()
                    key64 = rr3.fixed(64)
                    data8 = rr3.fixed(8)
                    _tail = rr3.u8()

                    self.assertEqual(inst_host, "127.0.0.1")
                    self.assertEqual(inst_port, srv.instance_port)
                    self.assertEqual(area_hash, z0.area_hash)
                    self.assertEqual(extra_str, "")
                finally:
                    aw.close()
                    await aw.wait_closed()

                # --- 2. Synthetic client connects to Instance ---
                ir, iw = await asyncio.open_connection(inst_host, inst_port)
                try:
                    digest = compute_opening_digest(data8, int(time.time()))
                    iw.write(encode_instance_opening(ticket, digest, address=inst_ip))
                    await iw.drain()

                    ack = await ir.readexactly(2)
                    self.assertEqual(struct.unpack(">H", ack)[0], INST_S2C_ACK)

                    inst_ciphers = ConnectionCiphers(key64, is_client=True)
                    ping = struct.pack(">HBI", INST_C2S_PING, 1, 0)
                    iw.write(inst_ciphers.send.process(ping))
                    await iw.drain()

                    expected_stream = b"".join(p.payload for p in sample)
                    expected_sc = HncSender(key64, mask).next_idle_u32()
                    pong_bytes = struct.pack(">HHHI", INST_S2C_PONG, 0, 0, expected_sc)
                    received = bytearray()
                    target_len = len(expected_stream) + len(pong_bytes)
                    while len(received) < target_len:
                        chunk = await asyncio.wait_for(ir.read(65536), timeout=5.0)
                        if not chunk:
                            break
                        received.extend(inst_ciphers.recv.process(chunk))
                finally:
                    iw.close()
                    await iw.wait_closed()

                self.assertEqual(srv.stats["c2s_pings_answered"], 1)
                self.assertIn(pong_bytes, received)
                cleaned = bytes(received).replace(pong_bytes, b"", 1)
                self.assertEqual(cleaned, expected_stream)
                self.assertEqual(srv.stats["s2c_packets_sent"], len(sample))
                self.assertTrue(dump_path.exists())
            finally:
                await srv.stop()

    async def test_multi_zone_handoff_and_coalesced_keepalive(self) -> None:
        keys, cli_static_priv = LoginKeys.generate_ephemeral()
        z0_pkts = [
            ReplayPacket(seq=1, offset_ms=0, payload=b"\x00\x20\x00\x00"),
            ReplayPacket(seq=2, offset_ms=0, payload=b"\x00\x1d\x00\x01"),
            ReplayPacket(seq=3, offset_ms=10, payload=b"\x00\x21\xaa\xbb"),
        ]
        z1_pkts = [
            ReplayPacket(seq=10, offset_ms=0, payload=b"\x00\x20\x00\x00"),
            ReplayPacket(seq=11, offset_ms=0, payload=b"\x00\x1d\x00\x02"),
            ReplayPacket(seq=12, offset_ms=10, payload=b"\x00\x22\xcc\xdd"),
        ]
        events: list[tuple[str, dict]] = []
        cfg = ReplayConfig(
            zones=[
                ZonePlan(index=0, area_hash=0x95B0, packets=z0_pkts, transition_type=1),
                ZonePlan(index=1, area_hash=0x88CE, packets=z1_pkts),
            ],
            keys=keys,
            protocol="3.30",
            auth_host="127.0.0.1",
            auth_port=0,
            instance_host="127.0.0.1",
            instance_port=0,
            speed=1000.0,
            transition_delay_s=0.0,
            hold=False,
            on_event=lambda n, info: events.append((n, info)),
        )
        srv = ReplayServer(cfg)
        await srv.start()
        try:
            ar, aw = await asyncio.open_connection("127.0.0.1", srv.auth_port)
            try:
                cli_eph_priv = 2 + secrets.randbelow(EPH_Q - 2)
                cli_eph_pub = pow(EPH_G, cli_eph_priv, EPH_P).to_bytes(EPH_LEN, "big")
                aw.write(encode_key_exchange(cli_eph_pub, b""))
                await aw.drain()
                raw_kx = await ar.readexactly(2 + 2 + EPH_LEN + 2 + 2 * keys.sig_half_len)
                r = WireReader(raw_kx)
                r.u16()
                srv_eph_pub = r.blob()
                _sig = r.blob()
                km = client_dh2_key_material(cli_static_priv, keys.server_static_public, cli_eph_priv, srv_eph_pub)
                ac = ConnectionCiphers(km, is_client=True)
                play_pkt = WireWriter().u16(PROTOS["3.30"].c2s_play).u8(0x40).u32(0).to_bytes()
                aw.write(ac.send.process(play_pkt))
                await aw.drain()
                rr = WireReader(ac.recv.process(await ar.read(4096)))
                self.assertEqual(rr.u16(), PROTOS["3.30"].s2c_instance_info)
                h0, p0, ip0 = rr.str(), rr.u16(), rr.u32()
                _ah0, _ex0, t0 = rr.u16(), rr.str(), rr.u32()
                k0, d0 = rr.fixed(64), rr.fixed(8)
            finally:
                aw.close()
                await aw.wait_closed()

            ir0, iw0 = await asyncio.open_connection(h0, p0)
            try:
                iw0.write(encode_instance_opening(t0, compute_opening_digest(d0, int(time.time())), address=ip0))
                await iw0.drain()
                self.assertEqual(struct.unpack(">H", await ir0.readexactly(2))[0], INST_S2C_ACK)
                ic0 = ConnectionCiphers(k0, is_client=True)

                coalesced = (b"\x02\xdd" + struct.pack(">H", 874) + b"\x00" * 874) + struct.pack(">HBI", INST_C2S_PING, 1, 0)
                iw0.write(ic0.send.process(coalesced))
                await iw0.drain()

                expected_z0_prefix = b"".join(p.payload for p in z0_pkts)
                buf0 = bytearray()
                while len(buf0) < len(expected_z0_prefix) + 101 + 10:
                    chunk = await asyncio.wait_for(ir0.read(4096), timeout=3.0)
                    if not chunk:
                        break
                    buf0.extend(ic0.recv.process(chunk))
            finally:
                iw0.close()
                await iw0.wait_closed()

            pong_hdr = struct.pack(">HHH", INST_S2C_PONG, 0, 0)
            self.assertEqual(srv.stats["c2s_pings_answered"], 1)
            raw0 = bytes(buf0)
            idx_pong = raw0.find(pong_hdr)
            self.assertNotEqual(idx_pong, -1)
            raw0_nopong = raw0[:idx_pong] + raw0[idx_pong + 10 :]
            self.assertTrue(raw0_nopong.startswith(expected_z0_prefix))
            conn_inst_bytes = raw0_nopong[len(expected_z0_prefix) :]
            ci = decode_connect_instance(conn_inst_bytes, PROTOS["3.30"])
            self.assertEqual((ci.host, ci.port, ci.area_hash, ci.transition_type), ("127.0.0.1", srv.instance_port, 0x88CE, 1))

            ir1, iw1 = await asyncio.open_connection(ci.host, ci.port)
            try:
                iw1.write(encode_instance_opening(ci.ticket, compute_opening_digest(ci.data8, int(time.time())), address=ci.ip_be))
                await iw1.drain()
                self.assertEqual(struct.unpack(">H", await ir1.readexactly(2))[0], INST_S2C_ACK)
                ic1 = ConnectionCiphers(ci.key64, is_client=True)
                buf1 = bytearray()
                while True:
                    chunk = await asyncio.wait_for(ir1.read(4096), timeout=3.0)
                    if not chunk:
                        break
                    buf1.extend(ic1.recv.process(chunk))
            finally:
                iw1.close()
                await iw1.wait_closed()

            self.assertEqual(bytes(buf1), b"".join(p.payload for p in z1_pkts))
            self.assertEqual(srv.stats["zone_transitions_sent"], 1)
            self.assertEqual([e[0] for e in events], ["zone_enter", "zone_transition", "zone_enter", "replay_complete"])
        finally:
            await srv.stop()

    async def test_playback_controls_all_commands_and_drop_seq(self) -> None:
        keys, cli_static_priv = LoginKeys.generate_ephemeral()
        pkts = [
            ReplayPacket(seq=1, offset_ms=0, payload=b"\x00\x20\x00\x01"),
            ReplayPacket(seq=2, offset_ms=50, payload=b"\x00\x41\x00\x02"),
            ReplayPacket(seq=3, offset_ms=100, payload=b"\x00\x21\x00\x03"),
            ReplayPacket(seq=4, offset_ms=150, payload=b"\x00\x22\x00\x04"),
            ReplayPacket(seq=5, offset_ms=200, payload=b"\x00\x23\x00\x05"),
        ]
        cfg = ReplayConfig(
            packets=pkts,
            area_hash=0x95B0,
            keys=keys,
            protocol="3.30",
            auth_port=0,
            instance_port=0,
            speed=100.0,
            hold=False,
            start_paused=True,
            drop_opcodes=[0x0041],
            drop_seqs=[3],
            control_port=0,
        )
        srv = ReplayServer(cfg)
        await srv.start()
        try:
            self.assertIsNotNone(srv.control_port)
            cr, cw = await asyncio.open_connection("127.0.0.1", srv.control_port)

            async def ctrl_cmd(cmd: str) -> dict:
                cw.write((cmd + "\n").encode("utf-8"))
                await cw.drain()
                line = await asyncio.wait_for(cr.readline(), timeout=2.0)
                return json.loads(line.decode("utf-8"))

            ar, aw = await asyncio.open_connection("127.0.0.1", srv.auth_port)
            cli_eph_priv = 2 + secrets.randbelow(EPH_Q - 2)
            cli_eph_pub = pow(EPH_G, cli_eph_priv, EPH_P).to_bytes(EPH_LEN, "big")
            aw.write(encode_key_exchange(cli_eph_pub, b""))
            await aw.drain()
            raw_kx = await ar.readexactly(2 + 2 + EPH_LEN + 2 + 2 * keys.sig_half_len)
            r = WireReader(raw_kx)
            r.u16()
            srv_eph_pub = r.blob()
            km = client_dh2_key_material(cli_static_priv, keys.server_static_public, cli_eph_priv, srv_eph_pub)
            ac = ConnectionCiphers(km, is_client=True)
            aw.write(ac.send.process(WireWriter().u16(PROTOS["3.30"].c2s_play).u8(0x40).u32(0).to_bytes()))
            await aw.drain()
            rr = WireReader(ac.recv.process(await ar.read(4096)))
            rr.u16()
            h, p, ip = rr.str(), rr.u16(), rr.u32()
            rr.u16(); rr.str()
            t = rr.u32(); k = rr.fixed(64); d = rr.fixed(8)
            aw.close(); await aw.wait_closed()

            ir, iw = await asyncio.open_connection(h, p)
            try:
                iw.write(encode_instance_opening(t, compute_opening_digest(d, int(time.time())), address=ip))
                await iw.drain()
                self.assertEqual(struct.unpack(">H", await ir.readexactly(2))[0], INST_S2C_ACK)
                ic = ConnectionCiphers(k, is_client=True)

                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(ir.read(4096), timeout=0.08)

                # Step 3 packets -> seq 1 (0x0020) sent, seq 2 (0x0041) & seq 3 (drop_seqs) dropped
                st = await ctrl_cmd("step 3")
                self.assertTrue(st["ok"])
                got1 = ic.recv.process(await asyncio.wait_for(ir.read(4096), timeout=2.0))
                self.assertEqual(got1, pkts[0].payload)
                self.assertEqual(srv.stats["s2c_packets_dropped"], 2)

                # Test pause / drop_seq / undrop_seq / seek / clear_drops / status / resume
                self.assertTrue((await ctrl_cmd('{"cmd":"drop_seq","seq":4}'))["ok"])
                self.assertEqual((await ctrl_cmd("status"))["status"]["drop_seqs"], [3, 4])
                self.assertTrue((await ctrl_cmd("undrop_seq 4"))["ok"])
                self.assertTrue((await ctrl_cmd("undrop_opcode 0x0041"))["ok"])
                self.assertTrue((await ctrl_cmd("clear_drops"))["ok"])
                self.assertTrue((await ctrl_cmd("seek_ms 150"))["ok"])
                self.assertTrue((await ctrl_cmd("seek #3"))["ok"])
                self.assertTrue((await ctrl_cmd('{"cmd":"seek_pkt","idx":4}'))["ok"])
                self.assertTrue((await ctrl_cmd("pause"))["ok"])
                self.assertTrue((await ctrl_cmd("speed 500"))["ok"])
                self.assertTrue((await ctrl_cmd("resume"))["ok"])

                rest = bytearray()
                while True:
                    chunk = await asyncio.wait_for(ir.read(4096), timeout=2.0)
                    if not chunk:
                        break
                    rest.extend(ic.recv.process(chunk))
                self.assertEqual(bytes(rest), pkts[4].payload)
            finally:
                cw.close(); await cw.wait_closed()
                iw.close(); await iw.wait_closed()
        finally:
            await srv.stop()

    async def test_quit_stops_serve_forever_and_next_zone_works(self) -> None:
        keys, cli_static_priv = LoginKeys.generate_ephemeral()
        z0 = [ReplayPacket(seq=1, offset_ms=0, payload=b"\x00\x1d\x00\x01"), ReplayPacket(seq=2, offset_ms=5000, payload=b"\x00\x21\xaa\xbb")]
        z1 = [ReplayPacket(seq=3, offset_ms=0, payload=b"\x00\x1d\x00\x02")]
        cfg = ReplayConfig(
            zones=[ZonePlan(index=0, area_hash=0x95B0, packets=z0), ZonePlan(index=1, area_hash=0x88CE, packets=z1)],
            keys=keys,
            auth_port=0,
            instance_port=0,
            control_port=0,
            transition_delay_s=0.0,
            hold=False,
        )
        srv = ReplayServer(cfg)
        serve_task = asyncio.create_task(srv.serve_forever())
        while not srv.control_port:
            await asyncio.sleep(0.01)

        cr, cw = await asyncio.open_connection("127.0.0.1", srv.control_port)
        try:
            ar, aw = await asyncio.open_connection("127.0.0.1", srv.auth_port)
            cli_eph_priv = 2 + secrets.randbelow(EPH_Q - 2)
            cli_eph_pub = pow(EPH_G, cli_eph_priv, EPH_P).to_bytes(EPH_LEN, "big")
            aw.write(encode_key_exchange(cli_eph_pub, b""))
            await aw.drain()
            raw_kx = await ar.readexactly(2 + 2 + EPH_LEN + 2 + 2 * keys.sig_half_len)
            r = WireReader(raw_kx); r.u16()
            km = client_dh2_key_material(cli_static_priv, keys.server_static_public, cli_eph_priv, r.blob())
            ac = ConnectionCiphers(km, is_client=True)
            aw.write(ac.send.process(WireWriter().u16(PROTOS["3.30"].c2s_play).u8(0x40).u32(0).to_bytes()))
            await aw.drain()
            rr = WireReader(ac.recv.process(await ar.read(4096)))
            rr.u16(); h, p, ip = rr.str(), rr.u16(), rr.u32()
            rr.u16(); rr.str(); t = rr.u32(); k = rr.fixed(64); d = rr.fixed(8)
            aw.close(); await aw.wait_closed()

            ir, iw = await asyncio.open_connection(h, p)
            try:
                iw.write(encode_instance_opening(t, compute_opening_digest(d, int(time.time())), address=ip))
                await iw.drain()
                self.assertEqual(struct.unpack(">H", await ir.readexactly(2))[0], INST_S2C_ACK)
                ic = ConnectionCiphers(k, is_client=True)
                first = ic.recv.process(await asyncio.wait_for(ir.read(4096), timeout=2.0))
                self.assertEqual(first, z0[0].payload)

                cw.write(b'{"cmd":"next_zone"}\n')
                await cw.drain()
                _ = await asyncio.wait_for(cr.readline(), timeout=2.0)
                handoff = ic.recv.process(await asyncio.wait_for(ir.read(4096), timeout=2.0))
                ci = decode_connect_instance(handoff, PROTOS["3.30"])
                self.assertEqual(ci.area_hash, 0x88CE)
            finally:
                iw.close(); await iw.wait_closed()

            cw.write(b"quit\n")
            await cw.drain()
            qresp = json.loads((await asyncio.wait_for(cr.readline(), timeout=2.0)).decode("utf-8"))
            self.assertTrue(qresp["status"]["stop_requested"])
            await asyncio.wait_for(serve_task, timeout=2.0)
        finally:
            cw.close(); await cw.wait_closed()
            if not serve_task.done():
                serve_task.cancel()
                await asyncio.gather(serve_task, return_exceptions=True)


class PatchAndCliTests(unittest.TestCase):
    def test_patch_and_verify_fail_closed(self) -> None:
        cli_priv = 2 + secrets.randbelow(STATIC_Q - 2)
        cli_pub = pow(STATIC_G, cli_priv, STATIC_P)
        syn_keys = LoginKeys.generate_local(cli_pub)

        buf = bytearray(b"\x90" * 0x1000)
        pfx_off = 0x100
        srv_off = 0x200
        der_off = 0x400
        cli_off = 0x800
        code_off = 0xA00
        buf[pfx_off : pfx_off + 8] = OPENING_DIGEST_KEY_PREFIX
        buf[srv_off : srv_off + STATIC_LEN] = b"\xAA" * STATIC_LEN
        buf[der_off : der_off + len(PROFILE_330E.der_prefix)] = PROFILE_330E.der_prefix
        buf[cli_off : cli_off + STATIC_LEN] = cli_priv.to_bytes(STATIC_LEN, "big")
        buf[code_off : code_off + 3] = b"\x40\x55\x53"
        orig = bytes(buf)

        prof = ClientPatchProfile(
            version="test-3.30.0e",
            exe_name="PathOfExileSteam.exe",
            exe_size=len(orig),
            exe_sha256=hashlib.sha256(orig).hexdigest(),
            der_offset=der_off,
            der_len=PROFILE_330E.der_len,
            der_prefix=PROFILE_330E.der_prefix,
            client_static_private_offset=cli_off,
            server_static_public_offset=srv_off,
            static_len=STATIC_LEN,
            opening_digest_prefix_offset=pfx_off,
            opening_digest_prefix=OPENING_DIGEST_KEY_PREFIX,
            code_patches=(
                CodePatch(
                    name="test_ret0",
                    offset=code_off,
                    expected=b"\x40\x55\x53",
                    replacement=b"\x31\xc0\xc3",
                ),
            ),
        )

        self.assertEqual(extract_client_static_public(orig, prof), cli_pub)
        patched = patch_exe_bytes(orig, syn_keys, prof)
        verify_patched_bytes(patched, syn_keys, orig_bytes=orig, profile=prof)
        self.assertEqual(patched[code_off : code_off + 3], b"\x31\xc0\xc3")

        patch_names = {cp.name for cp in PROFILE_330E.code_patches}
        self.assertIn("detect_platform_standalone", patch_names)
        self.assertIn("skip_steam_restart_and_init", patch_names)
        self.assertIn("skip_standalone_patcher", patch_names)

        bad_code = bytearray(orig)
        bad_code[code_off] ^= 0xFF
        bad_code_prof = ClientPatchProfile(**{**prof.__dict__, "exe_sha256": hashlib.sha256(bad_code).hexdigest()})
        with self.assertRaises(PatchError):
            patch_exe_bytes(bytes(bad_code), syn_keys, bad_code_prof)

        bad_sha = bytearray(orig)
        bad_sha[0] ^= 0xFF
        with self.assertRaises(PatchError):
            patch_exe_bytes(bytes(bad_sha), syn_keys, prof)

        bad_der = bytearray(orig)
        bad_der[der_off] ^= 0x01
        bad_der_prof = ClientPatchProfile(**{**prof.__dict__, "exe_sha256": hashlib.sha256(bad_der).hexdigest()})
        with self.assertRaises(PatchError):
            patch_exe_bytes(bytes(bad_der), syn_keys, bad_der_prof)

        tampered = bytearray(patched)
        tampered[0] ^= 0x01
        with self.assertRaises(PatchError):
            verify_patched_bytes(bytes(tampered), syn_keys, orig_bytes=orig, profile=prof)

    def test_profile_329d_patch_and_prepare_scratch_client(self) -> None:
        cli_priv = 2 + secrets.randbelow(STATIC_Q - 2)
        cli_pub = pow(STATIC_G, cli_priv, STATIC_P)
        syn_keys = LoginKeys.generate_local(cli_pub)

        buf = bytearray(b"\x90" * PROFILE_329D.exe_size)
        buf[PROFILE_329D.opening_digest_prefix_offset : PROFILE_329D.opening_digest_prefix_offset + 8] = OPENING_DIGEST_KEY_PREFIX
        buf[PROFILE_329D.der_offset : PROFILE_329D.der_offset + len(PROFILE_329D.der_prefix)] = PROFILE_329D.der_prefix
        buf[PROFILE_329D.client_static_private_offset : PROFILE_329D.client_static_private_offset + STATIC_LEN] = cli_priv.to_bytes(STATIC_LEN, "big")
        for cp in PROFILE_329D.code_patches + PROFILE_329D.loose_file_code_patches:
            buf[cp.offset : cp.offset + len(cp.expected)] = cp.expected
        orig = bytes(buf)

        prof = ClientPatchProfile(**{**PROFILE_329D.__dict__, "exe_sha256": hashlib.sha256(orig).hexdigest()})
        patched_ggpk = patch_exe_bytes(orig, syn_keys, prof, loose_files=False)
        verify_patched_bytes(patched_ggpk, syn_keys, orig_bytes=orig, profile=prof, loose_files=False)
        self.assertEqual(patched_ggpk[0xDF8410 : 0xDF8410 + 5], bytes.fromhex("31c0c39090"))
        self.assertEqual(patched_ggpk[0xF7980 : 0xF7980 + 6], bytes.fromhex("e90802000090"))
        self.assertEqual(patched_ggpk[0xFB9DE : 0xFB9DE + 6], bytes.fromhex("e97713000090"))
        self.assertEqual(patched_ggpk[0xFB826 : 0xFB826 + 6], bytes.fromhex("0f852b010000"))

        patched_loose = patch_exe_bytes(orig, syn_keys, prof, loose_files=True)
        verify_patched_bytes(patched_loose, syn_keys, orig_bytes=orig, profile=prof, loose_files=True)
        self.assertEqual(patched_loose[0xFB826 : 0xFB826 + 6], bytes.fromhex("e92c01000090"))
        self.assertEqual(patched_loose[0x28F2621 : 0x28F2621 + 2], bytes.fromhex("b001"))

        with self.assertRaises(PatchError):
            patch_exe_bytes(b"", syn_keys, prof)
        with self.assertRaises(PatchError):
            verify_patched_bytes(b"", syn_keys, profile=prof)
        bad_orig = bytearray(orig)
        bad_orig[0] ^= 0xFF
        with self.assertRaises(PatchError):
            verify_patched_bytes(patched_loose, syn_keys, orig_bytes=bytes(bad_orig), profile=prof)

        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "src"
            dst_dir = Path(tmp) / "dst"
            src_dir.mkdir()
            (src_dir / "Bundles2").mkdir()
            (src_dir / "Game.exe").write_bytes(orig)
            (src_dir / "PathOfExile.exe").write_bytes(b"retail")
            (src_dir / "gateway_list.txt").write_bytes(b"\xff\xfe" + "EU;EU;ams:20484;eu;false\r\n".encode("utf-16-le"))
            out_exe = prepare_scratch_client(src_dir, dst_dir, syn_keys, profile=prof)
            self.assertEqual(out_exe.name, "Game.exe")
            self.assertEqual(out_exe.read_bytes(), patched_loose)
            self.assertEqual((src_dir / "Game.exe").read_bytes(), orig)
            self.assertFalse((dst_dir / "PathOfExile.exe").exists())

            with self.assertRaises(PatchError):
                prepare_scratch_client(src_dir / "Game.exe", dst_dir, syn_keys, profile=prof)
            with self.assertRaises(PatchError):
                prepare_scratch_client(src_dir, Path(tmp), syn_keys, profile=prof)

    def test_wire_329_and_330_layouts_and_zone_spec(self) -> None:
        key64 = bytes(range(64))
        data8 = bytes(range(8))
        p329 = encode_connect_instance(
            PROTOS["3.29"], host="127.0.0.1", port=6112, area_hash=0x88CE,
            ticket=0x11223344, key64=key64, data8=data8, transition_type=2,
        )
        p330 = encode_connect_instance(
            PROTOS["3.30"], host="127.0.0.1", port=6112, area_hash=0x88CE,
            ticket=0x11223344, key64=key64, data8=data8, transition_type=2,
        )
        self.assertEqual(len(p329), 94 + len("127.0.0.1"))
        self.assertEqual(len(p330), 92 + len("127.0.0.1"))

        d329 = decode_connect_instance(p329, PROTOS["3.29"])
        d330 = decode_connect_instance(p330, PROTOS["3.30"])
        self.assertEqual((d329.host, d329.port, d329.area_hash, d329.ticket, d329.transition_type, d329.key64, d329.data8),
                         ("127.0.0.1", 6112, 0x88CE, 0x11223344, 2, key64, data8))
        self.assertEqual((d330.host, d330.port, d330.area_hash, d330.ticket, d330.transition_type, d330.key64, d330.data8),
                         ("127.0.0.1", 6112, 0x88CE, 0x11223344, 2, key64, data8))

        i329 = encode_instance_info(
            PROTOS["3.29"], host="127.0.0.1", port=6112, area_hash=0x1234, ticket=1, key64=b"\x00" * 64, data8=b"\x00" * 8
        )
        i330 = encode_instance_info(
            PROTOS["3.30"], host="127.0.0.1", port=6112, area_hash=0x1234, ticket=1, key64=b"\x00" * 64, data8=b"\x00" * 8
        )
        self.assertEqual(len(i329), 89 + len("127.0.0.1"))
        self.assertEqual(len(i330), 91 + len("127.0.0.1"))

        p330_localhost = encode_connect_instance(
            PROTOS["3.30"], host="localhost", port=6112, area_hash=0x88CE,
            ticket=0x11223344, key64=key64, data8=data8, transition_type=2,
        )
        self.assertEqual(decode_connect_instance(p330_localhost, PROTOS["3.30"]).host, "localhost")

        with self.assertRaises(ValueError):
            ReplayServer(ReplayConfig(speed=float("nan")))

        self.assertEqual(parse_zone_spec("0", 4), [0])
        self.assertEqual(parse_zone_spec("0..2", 4), [0, 1, 2])
        self.assertEqual(parse_zone_spec("1-3", 4), [1, 2, 3])
        self.assertEqual(parse_zone_spec("0,2,1", 4), [0, 2, 1])
        self.assertEqual(parse_zone_spec("all", 4), [0, 1, 2, 3])
        with self.assertRaises(IndexError):
            parse_zone_spec("0..4", 4)
        with self.assertRaises(ValueError):
            parse_zone_spec("bad", 4)

    def test_format_gateway_list_utf16le_bom(self) -> None:
        orig = b"\xff\xfe" + "Europe;Amsterdam (EU);ams.login.pathofexile.com:20484;eu.speedtest.pathofexile.com;false\r\n".encode("utf-16-le")
        out = format_gateway_list("127.0.0.1", 20481, orig)
        self.assertTrue(out.startswith(b"\xff\xfe"))
        text = out[2:].decode("utf-16-le")
        self.assertIn("127.0.0.1:20481;127.0.0.1;false", text)

    def test_cli_entrypoints_module_and_script(self) -> None:
        p_mod = subprocess.run(
            [sys.executable, "-m", "replay", "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_mod.returncode, 0, p_mod.stderr)
        self.assertIn("keygen", p_mod.stdout)

        p_scr = subprocess.run(
            [sys.executable, str(REPO_ROOT / "replay" / "replay.py"), "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_scr.returncode, 0, p_scr.stderr)
        self.assertIn("serve", p_scr.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            cap_path = _build_synthetic_330_capture(Path(tmp) / "cap.jsonl")
            p_list = subprocess.run(
                [sys.executable, "-m", "replay", "list", str(cap_path)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_list.returncode, 0, p_list.stderr)
            self.assertIn("0x95b0", p_list.stdout)

            cli_priv = 2 + secrets.randbelow(STATIC_Q - 2)
            cli_pub = pow(STATIC_G, cli_priv, STATIC_P)
            keys_out = Path(tmp) / "keys.json"
            p_kg = subprocess.run(
                [
                    sys.executable, "-m", "replay", "keygen",
                    "--client-static-public", f"{cli_pub:x}",
                    "--out", str(keys_out),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_kg.returncode, 0, p_kg.stderr)
            self.assertTrue(keys_out.is_file())
            loaded = LoginKeys.from_json(keys_out)
            self.assertEqual(len(encode_dsa_spki_der(loaded)), PROFILE_330E.der_len)

    def test_audio_hook_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Missing pid and client_dir must ALWAYS fail closed before touching audio devices.
            unscoped = AudioCaptureHook(Path(tmp) / "out.wav")
            with self.assertRaises(AudioHookError):
                unscoped.preflight()
            with self.assertRaises(AudioHookError):
                unscoped.start()

            scoped = AudioCaptureHook(Path(tmp) / "out2.wav", client_dir=Path(tmp))
            if os.name != "nt":
                with self.assertRaises(AudioHookError):
                    scoped.preflight()
            else:
                try:
                    render_id, cap_idx = scoped.preflight()
                    self.assertIsInstance(render_id, str)
                    self.assertIsInstance(cap_idx, int)
                except AudioHookError:
                    pass

    def test_set_app_render_endpoint_handles_rpc_e_changed_mode_and_non_dict_jsonl(self) -> None:
        import ctypes
        import inspect
        import threading
        from unittest import mock
        from replay import hooks as replay_hooks

        # Regression check: ctypes.HRESULT auto-raises OSError on negative HRESULTs (e.g. RPC_E_CHANGED_MODE).
        self.assertNotIn("HRESULT", inspect.getsource(replay_hooks._set_app_render_endpoint))

        if os.name == "nt":
            import threading
            import types
            import uuid
            from unittest import mock

            class _Guid(ctypes.Structure):
                _fields_ = [
                    ("Data1", ctypes.c_ulong),
                    ("Data2", ctypes.c_ushort),
                    ("Data3", ctypes.c_ushort),
                    ("Data4", ctypes.c_ubyte * 8),
                ]

                def __init__(self, text: str) -> None:
                    super().__init__()
                    u = uuid.UUID(text)
                    self.Data1 = u.time_low
                    self.Data2 = u.time_mid
                    self.Data3 = u.time_hi_version
                    self.Data4[:] = u.bytes[8:]

            real_windll = ctypes.WinDLL
            real_combase = real_windll("combase")
            ole32 = real_windll("ole32")
            ole32.CoInitialize.argtypes = [ctypes.c_void_p]
            ole32.CoInitialize.restype = ctypes.c_long
            ole32.CoUninitialize.argtypes = []
            ole32.CoUninitialize.restype = None
            seen_err: list[BaseException] = []

            class CombaseProxy:
                def __init__(self) -> None:
                    self.RoInitialize = real_combase.RoInitialize
                    self.RoUninitialize = real_combase.RoUninitialize
                    self.WindowsCreateStringReference = real_combase.WindowsCreateStringReference

                    class FakeRoGetActivationFactory:
                        argtypes: list = []
                        restype = None

                        def __call__(self, *_args) -> int:
                            if self.restype is ctypes.HRESULT:
                                raise OSError("unexpected HRESULT restype")
                            return -2147467259  # E_FAIL (0x80004005)

                    self.RoGetActivationFactory = FakeRoGetActivationFactory()

            proxy = CombaseProxy()
            fake_comtypes = types.SimpleNamespace(GUID=_Guid)

            def _worker() -> None:
                ole32.CoInitialize(None)
                try:
                    with mock.patch(
                        "replay.hooks.ctypes.WinDLL",
                        side_effect=lambda name: proxy if name == "combase" else real_windll(name),
                    ):
                        replay_hooks._set_app_render_endpoint(
                            fake_comtypes, 12345, "{0.0.0.00000000}.{deadbeef}"
                        )
                except BaseException as exc:  # noqa: BLE001
                    seen_err.append(exc)
                finally:
                    ole32.CoUninitialize()

            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())
            self.assertEqual(len(seen_err), 1)
            # Must survive real RPC_E_CHANGED_MODE from RoInitialize(1) and raise AudioHookError (not OSError).
            self.assertIsInstance(seen_err[0], AudioHookError)
            self.assertIn("0x80004005", str(seen_err[0]))

        # Non-dict JSON lines (e.g., "hexdump", 123, []) must be ignored cleanly by load_capture.
        with tempfile.TemporaryDirectory() as tmp:
            area_pkt = (
                WireWriter()
                .u16(0x001D)
                .u32(1)
                .u16(0x1111)
                .wstr("1_1_town")
                .u32(1)
                .u8(1)
                .u8(0)
                .to_bytes()
            )
            p = Path(tmp) / "nondict.jsonl"
            p.write_text(
                "\n".join([
                    json.dumps("hexdump"),
                    json.dumps(123),
                    json.dumps([]),
                    json.dumps({"meta": {"client_version": "3.30.0e"}}),
                    json.dumps({"seq": 1, "t": 100, "dir": "S2C", "conn": 2, "len": len(area_pkt), "hex": area_pkt.hex()}),
                ]) + "\n",
                encoding="utf-8",
            )
            cap = load_capture(p)
            self.assertEqual(len(cap.zones), 1)

    def test_char_list_b49_b4a_and_loader_crypto_hardening(self) -> None:
        pkt = encode_char_list(
            PROTOS["3.30"],
            name="Witchy",
            league="Mirage",
            class_byte=3,
            level=77,
            dead=1,
        )
        hint = _try_parse_char_hint(pkt)
        self.assertIsNotNone(hint)
        self.assertEqual((hint.name, hint.league, hint.class_byte, hint.level), ("Witchy", "Mirage", 3, 77))

        # Out-of-range UTF-32 codepoint in WireReader.wstr must not crash with ValueError
        bad_wstr = b"\x00\x01\xc0\xff\xff\xff\x7f"
        self.assertEqual(WireReader(bad_wstr).wstr(), "\ufffd")

        with tempfile.TemporaryDirectory() as tmp:
            # 1) Multi-part glob escaping with brackets in filename
            p1 = Path(tmp) / "cap[1].jsonl"
            p2 = Path(tmp) / "cap[1]-part2.jsonl"
            area0 = (
                WireWriter().u16(0x001D).u32(1).u16(0x95B0).wstr("").u32(7)
                .fixed(b"\x03\x00\x02\x23\x00\x00\x00", 7).u8(5).to_bytes()
            )
            p1.write_text(
                json.dumps({"seq": 1, "t": 10, "dir": "C2S", "conn": 2, "len": 4, "hex": "000f0000"}) + "\n"
                + json.dumps({"seq": 2, "t": 200, "dir": "S2C", "conn": 2, "len": len(area0), "hex": area0.hex()}) + "\n",
                encoding="utf-8",
            )
            # Out-of-order timestamp (150 < 200) must not shrink end_ms
            p2.write_text(
                json.dumps({"seq": 3, "t": 150, "dir": "S2C", "conn": 2, "len": 4, "hex": "00200001"}) + "\n",
                encoding="utf-8",
            )
            cap_brackets = load_capture(p1)
            self.assertEqual(len(cap_brackets.paths), 2)
            self.assertEqual(cap_brackets.zones[0].duration_ms, 0)

            # 2) Late-attached 3.30 login 0x001D (LeagueList) must NOT be misclassified as AreaInstance
            late = Path(tmp) / "late.jsonl"
            league_pkt = encode_league_list(PROTOS["3.30"], 1700000000, "Standard")
            char_pkt = encode_char_list(PROTOS["3.30"], name="LateHero", league="Standard", class_byte=5, level=64, dead=1)
            late.write_text(
                json.dumps({"seq": 1, "t": 10, "dir": "S2C", "conn": 1, "len": len(league_pkt), "hex": league_pkt.hex()}) + "\n"
                + json.dumps({"seq": 2, "t": 20, "dir": "S2C", "conn": 1, "len": len(char_pkt), "hex": char_pkt.hex()}) + "\n"
                + json.dumps({"seq": 3, "t": 30, "dir": "C2S", "conn": 2, "len": 4, "hex": "000f0000"}) + "\n"
                + json.dumps({"seq": 4, "t": 40, "dir": "S2C", "conn": 2, "len": len(area0), "hex": area0.hex()}) + "\n",
                encoding="utf-8",
            )
            cap_late = load_capture(late)
            self.assertEqual(len(cap_late.zones), 1)
            self.assertEqual((cap_late.character.name, cap_late.character.class_byte, cap_late.character.level), ("LateHero", 5, 64))

            # 3) Malformed hex / HNC mask JSON raise clean ValueError
            bad_cap = Path(tmp) / "bad.jsonl"
            bad_cap.write_text(json.dumps({"seq": 1, "t": 0, "dir": "S2C", "conn": 2, "len": 2, "hex": "zzzz"}) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_capture(bad_cap)

            bad_hnc = Path(tmp) / "bad_hnc.bin"
            bad_hnc.write_bytes(b"\xff\xfe\xfd")
            with self.assertRaises(ValueError):
                load_hnc_mask(bad_hnc)


class AsyncHardeningTests(unittest.IsolatedAsyncioTestCase):
    async def test_329_coalesced_0x02cd_split_and_stop_with_open_clients(self) -> None:
        keys, cli_static_priv = LoginKeys.generate_ephemeral()
        pkts = [ReplayPacket(seq=1, offset_ms=0, payload=b"\x00\x1d\x00\x01")]
        cfg = ReplayConfig(
            packets=pkts,
            area_hash=0x95B0,
            keys=keys,
            protocol="3.29",
            auth_port=0,
            instance_port=0,
            control_port=0,
            hold=True,
        )
        srv = ReplayServer(cfg)
        serve_task = asyncio.create_task(srv.serve_forever())
        while not srv.control_port:
            await asyncio.sleep(0.01)

        ar, aw = await asyncio.open_connection("127.0.0.1", srv.auth_port)
        cr, cw = await asyncio.open_connection("127.0.0.1", srv.control_port)
        iw = None
        try:
            cli_eph_priv = 2 + secrets.randbelow(EPH_Q - 2)
            cli_eph_pub = pow(EPH_G, cli_eph_priv, EPH_P).to_bytes(EPH_LEN, "big")
            aw.write(encode_key_exchange(cli_eph_pub, b""))
            await aw.drain()
            raw_kx = await ar.readexactly(2 + 2 + EPH_LEN + 2 + 2 * keys.sig_half_len)
            r = WireReader(raw_kx); r.u16()
            km = client_dh2_key_material(cli_static_priv, keys.server_static_public, cli_eph_priv, r.blob())
            ac = ConnectionCiphers(km, is_client=True)
            aw.write(ac.send.process(WireWriter().u16(PROTOS["3.29"].c2s_play).u8(0x40).u32(0).to_bytes()))
            await aw.drain()
            rr = WireReader(ac.recv.process(await ar.read(4096)))
            rr.u16(); h, p, ip = rr.str(), rr.u16(), rr.u32()
            rr.u16(); t = rr.u32(); k = rr.fixed(64); d = rr.fixed(8)

            ir, iw = await asyncio.open_connection(h, p)
            iw.write(encode_instance_opening(t, compute_opening_digest(d, int(time.time())), address=ip))
            await iw.drain()
            self.assertEqual(struct.unpack(">H", await ir.readexactly(2))[0], INST_S2C_ACK)
            ic = ConnectionCiphers(k, is_client=True)

            # 3.29 C2S 0x0083 (3 bytes) + split 0x02CD (4 + 20 bytes) + 0x001B ping (7 bytes)
            ack_frame = b"\x02\xcd" + struct.pack(">H", 20) + b"\xaa" * 20
            part1 = b"\x00\x83\x01" + ack_frame[:10]
            part2 = ack_frame[10:] + struct.pack(">HBI", INST_C2S_PING, 1, 0)
            iw.write(ic.send.process(part1))
            await iw.drain()
            await asyncio.sleep(0.02)
            iw.write(ic.send.process(part2))
            await iw.drain()

            buf = bytearray()
            while len(buf) < len(pkts[0].payload) + 10:
                buf.extend(ic.recv.process(await asyncio.wait_for(ir.read(4096), timeout=2.0)))
            self.assertEqual(srv.stats["c2s_pings_answered"], 1)

            # Cross-thread apply_control_command must dispatch onto event loop cleanly
            resp = await asyncio.wait_for(asyncio.to_thread(srv.apply_control_command, "status"), timeout=2.0)
            self.assertTrue(resp["ok"])

            # Oversized control line (>64 KiB) returns clean JSON error instead of crashing handler
            cr_big, cw_big = await asyncio.open_connection("127.0.0.1", srv.control_port)
            try:
                cw_big.write(b"x" * 70000 + b"\n")
                await cw_big.drain()
                err_resp = json.loads((await asyncio.wait_for(cr_big.readline(), timeout=2.0)).decode("utf-8"))
                self.assertFalse(err_resp["ok"])
            finally:
                cw_big.close()
                await cw_big.wait_closed()

            # Stop while auth, instance (hold=True), and control sockets remain open
            await asyncio.wait_for(srv.stop(), timeout=2.0)
            await asyncio.wait_for(serve_task, timeout=2.0)
        finally:
            for w in (aw, cw, iw):
                if w is not None:
                    w.close()
            if not serve_task.done():
                serve_task.cancel()
                await asyncio.gather(serve_task, return_exceptions=True)

    async def test_pause_after_seek_eof_paused_and_single_zone_loop(self) -> None:
        keys, cli_static_priv = LoginKeys.generate_ephemeral()
        pkts = [
            ReplayPacket(seq=1, offset_ms=0, payload=b"\x00\x1d\x00\x01"),
            ReplayPacket(seq=2, offset_ms=250, payload=b"\x00\x21\x00\x02"),
        ]
        cfg = ReplayConfig(
            packets=pkts,
            area_hash=0x95B0,
            keys=keys,
            protocol="3.30",
            auth_port=0,
            instance_port=0,
            control_port=0,
            pause_after=0.04,
            loop=True,
            transition_delay_s=0.0,
            hold=False,
        )
        srv = ReplayServer(cfg)
        await srv.start()
        try:
            ar, aw = await asyncio.open_connection("127.0.0.1", srv.auth_port)
            cli_eph_priv = 2 + secrets.randbelow(EPH_Q - 2)
            cli_eph_pub = pow(EPH_G, cli_eph_priv, EPH_P).to_bytes(EPH_LEN, "big")
            aw.write(encode_key_exchange(cli_eph_pub, b""))
            await aw.drain()
            raw_kx = await ar.readexactly(2 + 2 + EPH_LEN + 2 + 2 * keys.sig_half_len)
            r = WireReader(raw_kx); r.u16()
            km = client_dh2_key_material(cli_static_priv, keys.server_static_public, cli_eph_priv, r.blob())
            ac = ConnectionCiphers(km, is_client=True)
            aw.write(ac.send.process(WireWriter().u16(PROTOS["3.30"].c2s_play).u8(0x40).u32(0).to_bytes()))
            await aw.drain()
            rr = WireReader(ac.recv.process(await ar.read(4096)))
            rr.u16(); h, p, ip = rr.str(), rr.u16(), rr.u32()
            rr.u16(); rr.str(); t = rr.u32(); k = rr.fixed(64); d = rr.fixed(8)
            aw.close(); await aw.wait_closed()

            cr, cw = await asyncio.open_connection("127.0.0.1", srv.control_port)
            ir, iw = await asyncio.open_connection(h, p)
            try:
                iw.write(encode_instance_opening(t, compute_opening_digest(d, int(time.time())), address=ip))
                await iw.drain()
                self.assertEqual(struct.unpack(">H", await ir.readexactly(2))[0], INST_S2C_ACK)
                ic = ConnectionCiphers(k, is_client=True)

                first = ic.recv.process(await asyncio.wait_for(ir.read(4096), timeout=2.0))
                self.assertEqual(first, pkts[0].payload)

                # Wait past pause_after=0.04s -> controller auto-pauses without dropping connection
                await asyncio.sleep(0.10)
                cw.write(b"status\n"); await cw.drain()
                st = json.loads((await asyncio.wait_for(cr.readline(), timeout=2.0)).decode("utf-8"))
                self.assertTrue(st["status"]["paused"])

                # Seek past EOF while paused must remain paused and NOT emit 0x0027 yet
                cw.write(b"seek_pkt 999\n"); await cw.drain()
                _ = await asyncio.wait_for(cr.readline(), timeout=2.0)
                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(ir.read(4096), timeout=0.08)

                # Resuming at EOF with single-zone loop=True emits 0x0027 back to zone 0
                cw.write(b"resume\n"); await cw.drain()
                _ = await asyncio.wait_for(cr.readline(), timeout=2.0)
                handoff = ic.recv.process(await asyncio.wait_for(ir.read(4096), timeout=2.0))
                ci = decode_connect_instance(handoff, PROTOS["3.30"])
                self.assertEqual(ci.area_hash, 0x95B0)
            finally:
                cw.close(); await cw.wait_closed()
                iw.close(); await iw.wait_closed()
        finally:
            await srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
