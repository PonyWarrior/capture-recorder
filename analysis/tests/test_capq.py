"""Offline self-tests for capq.py and decoders.py. Synthetic data only: never put bytes from a real capture here.

    python -I tests/test_capq.py
"""
import contextlib, io, json, os, sqlite3, struct, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import capq, decoders  # noqa: E402

MONSTER = "Metadata/Monsters/Synthetic/Blob"


def msg(mid, body): return struct.pack('>H', mid) + body


def encode_wstr(s):
    out = bytearray(struct.pack('>H', len(s)))
    for ch in s:
        cp = ord(ch)
        if cp < 0x80: out.append(cp)
        elif cp <= 0xffff: out.append(0x80); out.extend(cp.to_bytes(2, 'little'))
        else: out.append(0xc0); out.extend(cp.to_bytes(4, 'little'))
    return bytes(out)


def area_msg(inst, h, level, league="Test"):
    raw = encode_wstr(league.decode('ascii') if isinstance(league, bytes) else league)
    return msg(0x001d, struct.pack('>IH', inst, h) + raw + bytes(8) + bytes([0x40, 0, 0, level, 0, 0])
               + struct.pack('>H', 0) + struct.pack('>H', 0) + b'\x00' + struct.pack('>H', 0) + b'\x02' + b'\x05\x7f' + b'\x01\x03')


def create_msg(eid, typ, x, y):
    return msg(0x02cb, struct.pack('>IIHI', eid, 1, 0, typ) + struct.pack('>H', 0) + b'\0\0' + struct.pack('<II', x, y))


class Decoders(unittest.TestCase):
    def test_hash(self):
        self.assertEqual(capq.H("Metadata/Characters/Int/Int"), 0x9c41993e)   # the Witch's object type

    def test_compact_ints(self):
        self.assertEqual(decoders.cu(b'\x05', 0), (5, 1))
        self.assertEqual(decoders.cu(b'\x81\x02', 0), (0x102, 2))
        self.assertEqual(decoders.cu(b'\xf0\x00\x01\x00\x00', 0), (0x10000, 5))
        self.assertEqual(decoders.ci(b'\x7f', 0), (-1, 1))
        self.assertEqual(decoders.ci(b'\xbf\xff', 0), (-1, 2))
        self.assertEqual(decoders.ci(b'\x05', 0), (5, 1))
        self.assertEqual(decoders.cu(b'\xc1\x02\x03', 0), (0x10203, 3))
        self.assertEqual(decoders.cu(b'\xe1\x02\x03\x04', 0), (0x1020304, 4))
        self.assertEqual(decoders.ci(b'\xdf\xff\xff', 0), (-1, 3))
        self.assertEqual(decoders.ci(b'\xef\xff\xff\xff', 0), (-1, 4))
        self.assertEqual(decoders.ci(b'\xf0\xff\xff\xff\xfe', 0), (-2, 5))

    def test_every_decoder_on_empty_body(self):   # an error dict, never an exception
        for key in decoders.DECODERS:
            r = decoders.decode(key.startswith("S2C"), msg(int(key.split()[1], 16), b''))
            self.assertIn("error", r, key)

    def test_area_info(self):
        a = decoders.area_info(area_msg(7, 0x1234, 0))
        self.assertEqual((a["instance"], a["area_hash"], a["league"], a["level"]), (7, 0x1234, "Test", 0))
        self.assertEqual(a["stats"], [(5, -1), (1, 3)])
        # Non-ASCII compact wide string league must not shift seed/flags/level/stats
        a2 = decoders.area_info(area_msg(8, 0x2222, 83, "Café"))
        self.assertEqual((a2["instance"], a2["area_hash"], a2["league"], a2["level"], a2["stats"]),
                         (8, 0x2222, "Café", 83, [(5, -1), (1, 3)]))

    def test_objects(self):
        self.assertEqual(decoders.create(create_msg(9, 0xabc, 300, 400)), {"id": 9, "order": 1, "check": 0, "type": 0xabc, "x": 300, "y": 400})
        self.assertEqual(decoders.glide(msg(0x01c7, struct.pack('>I', 9) + bytes(6) + struct.pack('>II', 10, 20) + bytes(4) + struct.pack('>f', 0.5)))["y"], 20)
        self.assertTrue(decoders.object_update(msg(0x02c2, struct.pack('>I', 9) + b'\x70\x00' + bytes(6)))["death"])
        act = msg(0x01b8, struct.pack('>I', 9) + bytes(8) + struct.pack('>HH', 0x8000 | 12, 0x8000 | 34) + bytes(10))
        self.assertEqual(decoders.action(act), {"id": 9, "x": 12, "y": 34})

    def test_stash_tabs(self):
        tab = struct.pack('>II', 1, 2) + encode_wstr("Café") + struct.pack('>H', 1) + b"x" + struct.pack('>HBBH', 0, 0x10, 0, 0xffff) + b'\x01\x02\x03\x07' + b'\x09'
        t = decoders.stash_tabs(msg(0x013e, b'\x01\x00' + struct.pack('>H', 1) + tab))
        self.assertEqual((t["tabs"][0]["name"], t["tabs"][0]["type"], t["tabs"][0]["byte"], t["rest"]), ("Café", 7, 9, 0))

    def test_inventory(self):
        item = struct.pack('>HI', 6, 0xdead) + struct.pack('<H', 1)
        d = decoders.inventory_delta(msg(0x00c5, b'\x01' + struct.pack('>III', 5, 6, 1) + struct.pack('>I', 3) + struct.pack('>I', 1) + struct.pack('>I', 4) + b'\x02\x03' + item))
        self.assertEqual((d["removed"], d["added"][0]["hash"], d["added"][0]["x"], d["rest"]), ([3], 0xdead, 2, 0))
        f = decoders.inventory_full(msg(0x00c6, b'\x01' + struct.pack('>I', 5) + bytes([0, 0, 12, 5, 0]) + b'\x01' + struct.pack('>I', 4) + b'\x00\x00' + item))
        self.assertEqual((f["w"], len(f["items"]), f["rest"]), (12, 1, 0))

    def test_ring_and_errors(self):
        body = b'\x00\x02' + struct.pack('<ii', 100, 200) + b'\x01' + struct.pack('<ffff', 1, 2, 3, 0.5) + struct.pack('<i', 4) + struct.pack('<ff', 1, 0) + b'\x00' + struct.pack('<f', 9)
        r = decoders.effect(msg(0x02d9, b'\xa4\x00' + body))
        self.assertEqual((r["index"], r["x"], r["target"], r["max"]), (2, 100, 2.0, 9.0))
        self.assertIn("error", decoders.decode(True, msg(0x02cb, b'\x00')))
        self.assertIsNone(decoders.decode(True, msg(0x7fff, b'')))
        # Truncated 1-byte message must not match a 2-byte id; truncated 0x02c2 / item / 0x00c5 must error cleanly
        self.assertIsNone(decoders.decode(True, b'\x1d'))
        self.assertIn("error", decoders.decode(True, msg(0x02c2, struct.pack('>I', 9) + b'\x70')))
        self.assertIn("error", decoders.decode(True, msg(0x00c5, b'\x01' + struct.pack('>III', 5, 6, 0x7fffffff))))
        bad_item = struct.pack('>HI', 50, 0xdead) + struct.pack('<H', 1)
        self.assertIn("error", decoders.decode(True, msg(0x00c6, b'\x01' + struct.pack('>I', 5) + bytes([0, 0, 12, 5, 0])
                                                         + b'\x01' + struct.pack('>I', 4) + b'\x00\x00' + bad_item)))


class Session(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); d = self.tmp.name
        capq.LOCAL = os.path.join(d, "none.json")   # a developer's own capq.local.json must not reach the tests
        logs, self.cache = os.path.join(d, "logs"), os.path.join(d, "cache"); os.makedirs(logs)
        self.dbp = os.path.join(d, "client.db")
        c = sqlite3.connect(self.dbp)
        c.execute("create table WorldAreas (Id text, Name text, AreaLevel int, HASH16 int)")
        c.executemany("insert into WorldAreas values (?,?,?,?)", [("SynthTown", "Synthetic Town", 40, 0x1234), ("SynthMap", "Synthetic Map", 70, 0x5678)])
        c.execute("create table MonsterVarieties (Id text)"); c.execute("insert into MonsterVarieties values (?)", (MONSTER,))
        c.commit(); c.close()
        typ = capq.H(MONSTER + "@5")
        recs = [(1, 1, "C2S", msg(0x0002, b'\0')),   # a login connection: never a zone
                (1, 1, "S2C", area_msg(1, 0x5678, 99)),
                (2, 2, "S2C", area_msg(2, 0x1234, 0)),
                (2, 1500, "S2C", create_msg(0x10, typ, 1, 2)),
                (2, 3000, "S2C", msg(0x02c7, b'')),   # frame start: noise
                (2, 4000, "S2C", msg(0x02cd, struct.pack('>I', 0x10))),
                (3, 5000, "S2C", area_msg(3, 0x5678, 81))]
        with open(os.path.join(logs, "capture-20000101-000000.jsonl"), "w", encoding="utf-8") as f:
            for seq, (conn, t, d_, b) in enumerate(recs[:5]):
                f.write(json.dumps({"seq": seq, "t": t, "dir": d_, "conn": conn, "len": len(b), "hex": b.hex()}) + "\n")
        with open(os.path.join(logs, "capture-20000101-000000-part2.jsonl"), "w", encoding="utf-8") as f:
            for seq, (conn, t, d_, b) in enumerate(recs[5:], 5):
                f.write(json.dumps({"seq": seq, "t": t, "dir": d_, "conn": conn, "len": len(b), "hex": b.hex()}) + "\n")
        with open(os.path.join(logs, "capture-20000101-000000.summary.json"), "w", encoding="utf-8") as f:
            json.dump({"recorder": {"t0": "2000-01-01T00:00:10Z"}, "obs": [{"record_start": "2000-01-01T00:00:08Z"}]}, f)
        self.args = ["--logs", logs, "--cache", self.cache, "--client-db", self.dbp]

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(capq.main(["20000101-000000", *argv, *self.args]), 0)
        return out.getvalue()

    def test_zones(self):
        out = self.run_cli("zones").splitlines()
        self.assertIn("2 part(s), 7 records, video offset 2.0", out[0])
        self.assertEqual(len(out), 3)
        self.assertIn("conn   2 part 1", out[1]); self.assertIn("SynthTown (Synthetic Town) lvl 40 (own)", out[1])
        self.assertIn("video 00:02.002", out[1])
        self.assertIn("conn   3 part 2", out[2]); self.assertIn("lvl 81", out[2])

    def test_entities_and_find(self):
        out = self.run_cli("ents", "blob", "--zone", "1")
        self.assertIn(MONSTER + "@5", out); self.assertIn("(  2.500 s)", out)
        out = self.run_cli("find", "02cb", "--dec")
        self.assertIn('"x": 1, "y": 2', out)
        self.assertIn("folded noise: S>C 0x02c7 x1", self.run_cli("win", "0", "10"))
        self.assertIn("len 28 00000010\n", self.run_cli("--head", "4", "find", "02cb"))   # options first work too

    def test_without_names(self):   # no --client-db / --game-files: hashes instead of names
        self.args = self.args[:4] + ["--client-db", self.dbp + ".typo"]
        with contextlib.redirect_stderr(io.StringIO()) as err: self.run_cli("zones")
        self.assertIn("not found, names off", err.getvalue())
        self.assertIn("area 0x1234 ? (?)", self.run_cli("zones"))
        self.assertIn(f"?{capq.H(MONSTER + '@5'):08x}", self.run_cli("ents"))
        notdb = self.dbp + ".txt"   # exists but is not a database: sqlite3 only fails on the first query
        with open(notdb, "w", encoding="utf-8") as f: f.write("not a database\n" * 20)
        self.args = self.args[:4] + ["--client-db", notdb]
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn(f"?{capq.H(MONSTER + '@5'):08x}", self.run_cli("ents"))
            self.run_cli("win", "0", "10")
        self.assertIn("no names from --client-db", err.getvalue())
        self.args = self.args[:4] + ["--game-files", notdb]   # same for a --game-files that is not a zip
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn(f"?{capq.H(MONSTER + '@5'):08x}", self.run_cli("ents"))
            self.run_cli("win", "0", "10")
        self.assertIn("no names from --game-files", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.cache, "names.bin")))   # a failed build is not cached
        self.args = self.args[:4] + ["--client-db", self.tmp.name]   # exists, but connect fails (a folder)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn(f"?{capq.H(MONSTER + '@5'):08x}", self.run_cli("ents"))
        self.assertIn("--client-db", err.getvalue())   # "unusable" on Windows; elsewhere it may fail at the first query
        self.assertFalse(os.path.exists(os.path.join(self.cache, "names.bin")))

    def test_bad_input(self):
        logs = self.args[1]
        with open(os.path.join(logs, "capture-20000101-000000-part3.jsonl"), "w", encoding="utf-8") as f:
            for seq, b in enumerate([area_msg(4, 0x1234, 0)[:7], msg(0x02cb, b'\x00\x01'), b'\x01'], 7):
                f.write(json.dumps({"seq": seq, "t": 6000, "dir": "S2C", "conn": 4, "len": len(b), "hex": b.hex()}) + "\n")
            f.write('{"seq": 10, "t": 60')   # cut off mid-write
        with contextlib.redirect_stderr(io.StringIO()) as err:
            out = self.run_cli("zones")
        self.assertIn("3 part(s), 10 records", out); self.assertIn("1 unreadable line", err.getvalue())
        out = self.run_cli("win", "5", "7", "--conn", "4")
        self.assertIn("0x02cb", out); self.assertIn("0x????", out); self.assertNotIn("0x-001", out)   # short records
        self.assertIn("0x????", self.run_cli("ids", "--conn", "4"))
        for argv in (["ids", "--zone", "0"], ["ids", "--zone", "9"], ["find", "--head"], ["ids", "--zone", "x"]):
            with self.assertRaises(SystemExit): capq.main(["20000101-000000", *argv, *self.args])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(capq.main(["20000101-000000", "find", *self.args]), 2)
            self.assertEqual(capq.main(["20000101-000000", "win", "a", "b", *self.args]), 2)
        with self.assertRaises(SystemExit): capq.main(["../x", "zones", *self.args])

    def test_cache(self):
        self.assertIn("7 records", self.run_cli("zones"))
        other = os.path.join(self.tmp.name, "logs2"); os.makedirs(other)   # same session name, other folder
        b = area_msg(1, 0x1234, 0)
        with open(os.path.join(other, "capture-20000101-000000.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"seq": 0, "t": 0, "dir": "S2C", "conn": 1, "len": len(b), "hex": b.hex()}) + "\n")
        self.args[1] = other
        self.assertIn("1 part(s), 1 records", self.run_cli("zones"))
        with open(os.path.join(self.cache, "capture-20000101-000000.bin"), "wb") as f: f.write(b'\x01garbage')
        self.assertIn("1 part(s), 1 records", self.run_cli("zones"))   # a broken cache is rebuilt
        self.args[1] = os.path.join(self.tmp.name, "logs")   # a part added to a cached session is read
        with open(os.path.join(self.args[1], "capture-20000101-000000-part3.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"seq": 7, "t": 6000, "dir": "S2C", "conn": 3, "len": 2, "hex": "02c7"}) + "\n")
        self.assertIn("3 part(s), 8 records", self.run_cli("zones"))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertIn(capq.H(MONSTER + "@5"), capq.names())
            c = sqlite3.connect(self.dbp); c.execute("delete from MonsterVarieties"); c.commit(); c.close()
            os.utime(self.dbp, ns=(0, 0))
            self.assertNotIn(capq.H(MONSTER + "@5"), capq.names())   # a changed input rebuilds the names

    def test_custom_jsonl_path_bad_zip_and_edge_cases(self):
        # Explicit .jsonl not prefixed with 'capture-' (e.g. proton-*.jsonl or cap.jsonl) must load directly
        custom = os.path.join(self.tmp.name, "proton-1.jsonl")
        b_area = area_msg(5, 0x1234, 0, "Café")
        # Login conn 1 sees an S2C message BEFORE C2S 0x0002, then login S2C 0x001d: must still be excluded from zones
        rows = [{"seq": 0, "t": 1, "dir": "S2C", "conn": 1, "len": 2, "hex": "003e"},
                {"seq": 1, "t": 2, "dir": "C2S", "conn": 1, "len": 3, "hex": "000200"},
                {"seq": 2, "t": 3, "dir": "S2C", "conn": 1, "len": len(b_area), "hex": b_area.hex()},
                {"seq": 3, "t": 500, "dir": "S2C", "conn": 2, "len": len(b_area), "hex": b_area.hex()}]
        with open(custom, "w", encoding="utf-8") as f:
            f.write("\n" + "".join(json.dumps(r) + "\n" for r in rows))
        # Summary with t0: null must not crash video_offset()
        with open(custom[:-6] + ".summary.json", "w", encoding="utf-8") as f:
            json.dump({"recorder": {"t0": None}, "obs": [{"record_start": "2000-01-01T00:00:08Z"}]}, f)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(capq.main([custom, "zones", "--cache", self.cache, "--client-db", self.dbp]), 0)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("conn   2", lines[1])
        self.assertIn("video offset None", lines[0])
        # Negative video time returns '--:--' (never '-1:58.500')
        s = capq.Session(custom)
        s.off = -2.0
        self.assertEqual(s.vt(0.5), "--:--")
        self.assertEqual(s.vt(61.9999), "01:00.000")
        # Corrupt --game-files zip degrades gracefully instead of crashing
        badzip = os.path.join(self.tmp.name, "bad.zip")
        with open(badzip, "w", encoding="utf-8") as f: f.write("not a zip")
        out2, err2 = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
            self.assertEqual(capq.main([custom, "ents", "--cache", self.cache, "--game-files", badzip]), 0)
        self.assertIn("no names from --game-files", err2.getvalue())


if __name__ == "__main__":
    unittest.main()
