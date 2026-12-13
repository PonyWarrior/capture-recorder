"""Offline self-tests for capq.py and decoders.py. Synthetic data only: never put bytes from a real capture here.

    python -I tests/test_capq.py
"""
import contextlib, io, json, os, sqlite3, struct, subprocess, sys, tempfile, unittest, unittest.mock, zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import capq, decoders  # noqa: E402

MONSTER = "Metadata/Monsters/Synthetic/Blob"


def msg(mid, body): return struct.pack('>H', mid) + body


def ws(s):   # compact wide string: u16 code points; < 0x80 one byte, BMP 0x80 + u16 LE, else 0xC0 + u32 LE
    return struct.pack('>H', len(s)) + b''.join(bytes([ord(c)]) if ord(c) < 0x80 else b'\x80' + struct.pack('<H', ord(c))
                                                 if ord(c) < 0x10000 else b'\xc0' + struct.pack('<I', ord(c)) for c in s)


def area_msg(inst, h, level, league="Test"):
    return msg(0x001d, struct.pack('>IH', inst, h) + ws(league) + bytes(8) + bytes([0x40, 0, 0, level, 0, 0])
               + struct.pack('>H', 0) + struct.pack('>H', 0) + b'\x00' + struct.pack('>H', 0) + b'\x02' + b'\x05\x7f' + b'\x01\x03')


def capq_out(run):
    out = io.StringIO()
    with contextlib.redirect_stdout(out): assert run() == 0
    return out.getvalue()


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

    def test_message_file_names_the_decoders(self):   # the "decoder" fields are documentation: they must not drift
        with open(os.path.join(os.path.dirname(os.path.abspath(capq.__file__)), "messages-3.30.json"), encoding="utf-8") as f:
            k = json.load(f)
        self.assertEqual({m: v["decoder"] for m, v in k.items() if isinstance(v, dict) and "decoder" in v},
                         {m: f.__name__ for m, f in decoders.DECODERS.items()})

    def test_area_info(self):
        self.assertEqual(decoders.wstr(bytes.fromhex("0001c000f60100"), 0), ("\U0001f600", 7))
        a = decoders.area_info(area_msg(7, 0x1234, 0))
        self.assertEqual((a["instance"], a["area_hash"], a["league"], a["level"]), (7, 0x1234, "Test", 0))
        self.assertEqual(a["stats"], [(5, -1), (1, 3)])
        b = area_msg(9, 0x02e1, 83, "Caf\u00e9\U0001d11e")   # the league is a wide string, not UTF-8 bytes
        a = decoders.area_info(b)
        self.assertEqual((a["league"], a["level"], a["stats"]), ("Caf\u00e9\U0001d11e", 83, [(5, -1), (1, 3)]))
        self.assertIn("error", decoders.decode(True, area_msg(9, 0x02e1, 83, "ab")[:12]))   # string past the end
        up = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        sys.path[:0] = [up, os.path.join(up, "capture-recorder")]   # the repo root, or a copy next to the recorder
        import capture_summary   # the session summary's zone index reads the same message: the two must agree
        s = capture_summary.area(b)
        self.assertEqual((int(s["instance"], 16), int(s["area_hash"], 16), s["level"]), (a["instance"], a["area_hash"], a["level"]))

    def test_objects(self):
        self.assertEqual(decoders.create(create_msg(9, 0xabc, 300, 400)), {"id": 9, "order": 1, "check": 0, "type": 0xabc, "x": 300, "y": 400})
        self.assertEqual(decoders.glide(msg(0x01c7, struct.pack('>I', 9) + bytes(6) + struct.pack('>II', 10, 20) + bytes(4) + struct.pack('>f', 0.5)))["y"], 20)
        self.assertTrue(decoders.object_update(msg(0x02c2, struct.pack('>I', 9) + b'\x70\x00' + bytes(6)))["death"])
        act = msg(0x01b8, struct.pack('>I', 9) + bytes(8) + struct.pack('>HH', 0x8000 | 12, 0x8000 | 34) + bytes(10))
        self.assertEqual(decoders.action(act), {"id": 9, "x": 12, "y": 34})

    def test_stash_tabs(self):
        tab = struct.pack('>II', 1, 2) + ws("T\u00e4b") + struct.pack('>H', 1) + b"x" + struct.pack('>HBBH', 0, 0x10, 0, 0xffff) + b'\x01\x02\x03\x07' + b'\x09'
        t = decoders.stash_tabs(msg(0x013e, b'\x01\x00' + struct.pack('>H', 1) + tab))
        self.assertEqual((t["tabs"][0]["name"], t["tabs"][0]["type"], t["tabs"][0]["byte"], t["rest"]), ("T\u00e4b", 7, 9, 0))

    def test_inventory(self):
        item = struct.pack('>HI', 6, 0xdead) + struct.pack('<H', 1)
        d = decoders.inventory_delta(msg(0x00c5, b'\x01' + struct.pack('>III', 5, 6, 1) + struct.pack('>I', 3) + struct.pack('>I', 1) + struct.pack('>I', 4) + b'\x02\x03' + item))
        self.assertEqual((d["removed"], d["added"][0]["hash"], d["added"][0]["x"], d["rest"]), ([3], 0xdead, 2, 0))
        f = decoders.inventory_full(msg(0x00c6, b'\x01' + struct.pack('>I', 5) + bytes([0, 0, 12, 5, 0]) + b'\x01' + struct.pack('>I', 4) + b'\x00\x00' + item))
        self.assertEqual((f["w"], len(f["items"]), f["rest"]), (12, 1, 0))

    def test_ring_and_errors(self):
        self.assertIsNone(decoders.decode(True, b'\x1d'))
        self.assertIn("error", decoders.decode(True, msg(0x00c5, b'\x01' + struct.pack('>III', 5, 6, 0x7fffffff))))
        body = b'\x00\x02' + struct.pack('<ii', 100, 200) + b'\x01' + struct.pack('<ffff', 1, 2, 3, 0.5) + struct.pack('<i', 4) + struct.pack('<ff', 1, 0) + b'\x00' + struct.pack('<f', 9)
        r = decoders.effect(msg(0x02d9, b'\xa4\x00' + body))
        self.assertEqual((r["index"], r["x"], r["target"], r["max"]), (2, 100, 2.0, 9.0))
        self.assertIn("error", decoders.decode(True, msg(0x02cb, b'\x00')))
        self.assertIn("error", decoders.decode(True, msg(0x02c2, struct.pack('>I', 9))))   # no flags byte
        self.assertIn("error", decoders.decode(True, msg(0x001d, struct.pack('>IHH', 1, 2, 1) + b'\xc0' + struct.pack('<I', 0x110000))))
        self.assertIsNone(decoders.decode(True, msg(0x7fff, b'')))
        item = struct.pack('>I', 4) + b'\x02\x03' + b'\xff\xff' + bytes.fromhex('deadbeef') + b'\x00\x00'   # blob past the end
        self.assertIn("error", decoders.decode(True, msg(0x00c5, b'\x01' + struct.pack('>IIII', 5, 6, 0, 1) + item)))
        self.assertIn("error", decoders.decode(True, msg(0x00c6, b'\x01' + struct.pack('>I', 5) + bytes(5) + b'\x01' + item)))
        short = struct.pack('>I', 4) + b'\x02\x03' + b'\x00\x00' + bytes.fromhex('deadbeef0100')   # len 0: no hash or flags
        self.assertIn("error", decoders.decode(True, msg(0x00c5, b'\x01' + struct.pack('>IIII', 5, 6, 0, 1) + short)))
        self.assertIn("error", decoders.decode(True, msg(0x00c6, b'\x01' + struct.pack('>I', 5) + bytes(5) + b'\x01' + short)))
        cut = decoders.area_info(msg(0x001d, struct.pack('>IH', 1, 2) + ws("a") + bytes(8) + bytes([0, 0, 0, 9, 0, 0])
                                     + struct.pack('>HH', 0, 0) + b'\x00' + struct.pack('>H', 5)))   # stats section cut
        self.assertEqual(cut["level"], 9); self.assertNotIn("stats", cut)


class Session(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); d = self.tmp.name
        capq.LOCAL = os.path.join(d, "none.json")   # a developer's own capq.local.json must not reach the tests
        capq.CFG.update(client_db=None, game_files=None)   # CFG is module state: start clean like a new process
        logs, self.cache = os.path.join(d, "logs"), os.path.join(d, "cache"); os.makedirs(logs)
        self.dbp = os.path.join(d, "client.db")
        c = sqlite3.connect(self.dbp)
        c.execute("create table WorldAreas (Id text, Name text, AreaLevel int, HASH16 int)")
        c.executemany("insert into WorldAreas values (?,?,?,?)", [("SynthTown", "Synthetic Town", 40, 0x1234), ("SynthMap", "Synthetic Map", 70, 0x5678)])
        c.execute("create table MonsterVarieties (Id text)"); c.execute("insert into MonsterVarieties values (?)", (MONSTER,))
        c.commit(); c.close()
        typ = capq.H(MONSTER + "@5")
        recs = [(1, 1, "C2S", msg(0x0002, b'\0')),   # a login connection (flushed 0x0002 first): never a zone
                (1, 1, "S2C", area_msg(1, 0x5678, 99)),
                (2, 2, "S2C", area_msg(2, 0x1234, 0)),
                (2, 1500, "S2C", create_msg(0x10, typ, 1, 2)),
                (2, 3000, "S2C", msg(0x02c7, b'')),   # frame start: noise
                (2, 4000, "S2C", msg(0x02cd, struct.pack('>I', 0x10))),
                (3, 5000, "S2C", area_msg(3, 0x5678, 81))]
        with open(os.path.join(logs, "capture-20000101-000000.jsonl"), "w", encoding="utf-8") as f:
            for seq, (conn, t, d_, b) in enumerate(recs[:5]):
                f.write(json.dumps({"seq": seq, "t": t, "dir": d_, "conn": conn, "len": len(b), "hex": b.hex(),
                                    **({"framed": "flush"} if d_ == "C2S" else {})}) + "\n")
        with open(os.path.join(logs, "capture-20000101-000000-part2.jsonl"), "w", encoding="utf-8") as f:
            for seq, (conn, t, d_, b) in enumerate(recs[5:], 5):
                f.write(json.dumps({"seq": seq, "t": t, "dir": d_, "conn": conn, "len": len(b), "hex": b.hex()}) + "\n")
        with open(os.path.join(logs, "capture-20000101-000000.summary.json"), "w", encoding="utf-8") as f:
            json.dump({"recorder": {"t0": "2000-01-01T00:00:10Z"}, "obs": [{"obs": "start", "record_start": "2000-01-01T00:00:08Z"}]}, f)
        self.args = ["--logs", logs, "--cache", self.cache, "--client-db", self.dbp]

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out = io.StringIO()
        capq.CFG.update(client_db=None, game_files=None)
        with contextlib.redirect_stdout(out):
            self.assertEqual(capq.main(["20000101-000000", *argv, *self.args]), 0)
        return out.getvalue()

    def test_zones(self):
        s = capq.Session.__new__(capq.Session)
        s.off = -2
        self.assertEqual(s.vt(0.5), "--:--")
        self.assertEqual(s.vt(61.9999), "01:00.000")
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
            f.write('{"hex": "zz"}\n{"hex": "0001"}\n"hexdump"\n{"seq": 9, "t": null, "dir": "S2C", "conn": 4, "hex": "0001"}\n'
                    '{"client": "header line, no bytes"}\n')   # damaged records: counted, the rest still read
            for bad in ('"conn": null', '"conn": [1]', '"t": NaN', '"t": 1e300', '"dir": "s2c"', '"seq": true'):
                f.write('{"seq": 9, "t": 6000, "dir": "S2C", "conn": 4, "hex": "02c7", ' + bad + '}\n')
            f.write('[' * 100000 + '\n')   # too deep for json
            f.write('{"seq": 10, "t": 60')   # cut off mid-write
        with contextlib.redirect_stderr(io.StringIO()) as err:
            out = self.run_cli("zones")
        self.assertIn("3 part(s), 11 records", out); self.assertIn("11 unreadable line", err.getvalue())   # t 1e300: kept, no zone
        out = self.run_cli("win", "5", "7", "--conn", "4")
        self.assertIn("0x02cb", out); self.assertIn("0x????", out); self.assertNotIn("0x-001", out)   # short records
        self.assertIn("0x????", self.run_cli("ids", "--conn", "4"))
        for argv in (["ids", "--zone", "1", "--conn", "4"], ["ids", "--zone", "0"], ["ids", "--zone", "9"], ["find", "--head"], ["ids", "--zone", "x"]):
            with self.assertRaises(SystemExit): capq.main(["20000101-000000", *argv, *self.args])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(capq.main(["20000101-000000", "find", *self.args]), 2)
            self.assertEqual(capq.main(["20000101-000000", "win", "a", "b", *self.args]), 2)
        with self.assertRaises(SystemExit): capq.main(["../x", "zones", *self.args])
        with self.assertRaises(SystemExit): capq.main(["20000101-000000", "find", "02cb", "--head", "-1", *self.args])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(capq.main(["20000101-000000", "win", "nan", "10", *self.args]), 2)
        with open(os.path.join(logs, "capture-20000101-000000.summary.json"), "w", encoding="utf-8") as f:
            json.dump({"recorder": {"t0": None}, "obs": [{"obs": "start", "record_start": "2000-01-01T00:00:08Z"}]}, f)   # .log lost
        self.assertIn("video --:--", self.run_cli("zones"))
        with open(os.path.join(logs, "capture-20000101-000000.summary.json"), "w", encoding="utf-8") as f:
            json.dump({"recorder": {"t0": "2000-01-01T00:00:10Z"}, "obs": [{"obs": "stop", "record_start": "2000-01-01T00:00:01Z"}, {"obs": "start", "record_start": "2000-01-01T00:00:12Z"}]}, f)
        out = self.run_cli("zones").splitlines()   # OBS started 2 s after the recorder: no negative video times
        self.assertIn("video --:--", out[1]); self.assertIn("video 00:03.000", out[2])
        with open(os.path.join(logs, "capture-20000101-000000.summary.json"), "w", encoding="utf-8") as f:
            json.dump({"recorder": {"t0": "2000-01-03T00:00:10Z"}, "obs": [{"obs": "start", "record_start": "2000-01-01T00:00:00Z"}]}, f)
        self.assertIn("video offset None", self.run_cli("zones"))   # OBS started two days earlier: damaged, as the summary

    def test_missing_part_and_bad_config(self):
        logs = self.args[1]
        os.rename(os.path.join(logs, "capture-20000101-000000-part2.jsonl"), os.path.join(logs, "capture-20000101-000000-part3.jsonl"))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            out = self.run_cli("zones")
        self.assertIn("part(s) 2 missing", err.getvalue()); self.assertIn("conn   3 part 3", out)   # its real number
        odds = ("-part0", "-part1", "-part02", "-part03", "-part99999999999", "-part\u0662")   # \u0662: an Arabic-Indic 2, no part
        for odd in odds:   # part1 is the base file; 02 is part 2 as in the summary
            open(os.path.join(logs, f"capture-20000101-000000{odd}.jsonl"), "w").close()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn("4 part(s), 7 records", self.run_cli("zones"))
        self.assertIn("part(s) 4-99999999998 missing", err.getvalue())
        self.assertIn("-part1.jsonl skipped (part 1 is", err.getvalue()); self.assertIn("-part0.jsonl skipped (parts count from 1)", err.getvalue())
        self.assertRegex(err.getvalue(), r"-part03\.jsonl skipped \(part 3 is capture-20000101-000000-part3\.jsonl\)")
        for odd in odds: os.remove(os.path.join(logs, f"capture-20000101-000000{odd}.jsonl"))
        os.remove(os.path.join(self.cache, "session-capture-20000101-000000.bin"))   # else the cached records are used
        real = open
        def deny(f, *a, **k):
            if str(f).endswith("-part3.jsonl"): raise PermissionError("locked")
            return real(f, *a, **k)
        with unittest.mock.patch("builtins.open", deny), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn("2 part(s), 5 records", self.run_cli("zones"))
        self.assertIn("part 3 unreadable", err.getvalue())
        self.assertIn("2 part(s), 7 records", self.run_cli("zones"))   # not cached without it
        local = os.path.join(self.tmp.name, "capq.local.json"); capq.LOCAL = local
        for text, said in (("{", "ignored"), ('{"logs": null, "cache": 5, "x": 1}', "'x' ignored")):
            with open(local, "w", encoding="utf-8") as f: f.write(text)
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertIn("2 part(s)", self.run_cli("zones"))
            self.assertIn(said, err.getvalue())
        capq.configure([]); self.assertEqual(capq.CFG["logs"], capq.DEFAULTS["logs"])   # null keeps the default
        self.assertNotIn("x", capq.CFG)

    def test_names_edge_inputs(self):
        c = sqlite3.connect(self.dbp)   # a table name with a quote in it
        c.execute('create table "a""b" (p text)'); c.execute('insert into "a""b" values (?)', ("Metadata/Quoted/Thing",)); c.commit(); c.close()
        capq.configure(["--cache", self.cache, "--client-db", self.dbp])
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(capq.names().get(capq.H("Metadata/Quoted/Thing")), "Metadata/Quoted/Thing")
        self.assertEqual(err.getvalue(), "")
        zp = os.path.join(self.tmp.name, "game.zip")
        with zipfile.ZipFile(zp, "w") as z: z.writestr("x.ot", "Metadata/Zip/Thing")
        capq.configure(["--cache", self.cache, "--client-db", self.dbp, "--game-files", zp])
        with unittest.mock.patch.object(zipfile.ZipFile, "read", side_effect=NotImplementedError("compression type 9")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            capq.names()
        self.assertIn("no names from --game-files", err.getvalue())
        self.assertEqual(capq.names().get(capq.H("Metadata/Zip/Thing")), "Metadata/Zip/Thing")   # the failed build was not cached

    def test_names_collision_and_no_monster_table(self):
        c = sqlite3.connect(self.dbp); c.execute("drop table MonsterVarieties")
        c.execute("create table T (p text)"); c.executemany("insert into T values (?)", [("Metadata/B",), ("Metadata/A",)]); c.commit(); c.close()
        capq.configure(["--cache", self.cache, "--client-db", self.dbp])
        with unittest.mock.patch.object(capq, "H", lambda p: 7), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(capq.names()[7], "Metadata/A | Metadata/B")   # both names, the same on every build
        self.assertIn("no monster names", err.getvalue())
        self.assertTrue(os.path.exists(os.path.join(self.cache, "names.bin")))   # an export without the table is cached
        os.remove(os.path.join(self.cache, "names.bin"))   # a table without the Id column: complete as well
        c = sqlite3.connect(self.dbp); c.execute("create table MonsterVarieties (Name text)"); c.commit(); c.close()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            capq.names()
        self.assertIn("no such column", err.getvalue()); self.assertTrue(os.path.exists(os.path.join(self.cache, "names.bin")))

    def test_entity_id_reused(self):
        logs = self.args[1]
        with open(os.path.join(logs, "capture-20000101-000000-part3.jsonl"), "w", encoding="utf-8") as f:
            for seq, (t, b) in enumerate([(6000, create_msg(0x10, 1, 0, 0)), (7000, create_msg(0x10, 2, 0, 0))], 7):
                f.write(json.dumps({"seq": seq, "t": t, "dir": "S2C", "conn": 2, "len": len(b), "hex": b.hex()}) + "\n")
        out = self.run_cli("ents", "--conn", "2").splitlines()
        self.assertEqual(len(out), 3); self.assertIn("(  2.500 s)", out[0])
        self.assertIn("6.000", out[1]); self.assertIn("(  1.000 s) replaced", out[1])   # the id's next create ends it
        self.assertIn("7.000", out[2]); self.assertIn("alive", out[2])

    def test_zone_visits(self):   # two area messages on one connection: two zones, numbered as the session summary
        logs = self.args[1]
        S, C = "S2C", "C2S"
        recs = [(5, 9, C, msg(0x000f, b''), "send"), (5, 10, S, area_msg(5, 0x1234, 0), None), (5, 11, S, create_msg(0x10, 1, 0, 0), None),
                (5, 12, C, msg(0x000f, b''), "send"), (5, 13, S, area_msg(6, 0x5678, 81), None), (5, 14, S, create_msg(0x10, 2, 0, 0), None),
                (5, 15, S, area_msg(7, 0x5678, 81)[:-15], None),   # cut before the level: still a zone, level unknown
                (8, 16, S, area_msg(8, 0x1234, 0), None), (8, 16, S, create_msg(0x11, 1, 0, 0), None),
                (8, 17, C, msg(0x0002, b'\0'), "flush"),   # before the login: a zone
                (9, 18, C, msg(0x0002, b'\0'), "send"), (9, 19, S, area_msg(9, 0x5678, 81), None)]   # not flushed: not a login
        with open(os.path.join(logs, "capture-20000101-000000-part3.jsonl"), "w", encoding="utf-8") as f:
            for seq, (cn, t, d_, b, fr) in enumerate(recs, 7):
                f.write(json.dumps({"seq": seq, "t": t * 1000, "dir": d_, "conn": cn, "len": len(b), "hex": b.hex(),
                                    **({"framed": fr} if fr else {})}) + "\n")
            # conn 20: a login whose first record has no t (dropped, but it still makes conn 20 a login);
            # conn 21: a league code point past U+10FFFF: still a zone with its level
            far = area_msg(21, 0x5678, 77, "a").replace(b"\x00\x01a", b"\x00\x01\xc0\xff\xff\xff\xff", 1)
            for seq, (cn, t, d_, b, fr) in enumerate([(20, None, C, msg(0x0002, b'\0'), "flush"), (20, 20000, C, msg(0x0003, b''), "flush"),
                                                     (20, 21000, S, area_msg(20, 0x1234, 5), None), (21, 22000, S, far, None),
                                                     # conn 22: an opener with a non-whole-ms t is no zone edge, for ents too
                                                     (22, 30000, C, msg(0x000f, b''), "send"), (22, 30100, S, area_msg(22, 0x1234, 0), None),
                                                     (22, 30150, S, create_msg(0x12, 1, 0, 0), None), (22, 30200.5, C, msg(0x000f, b''), "send"),
                                                     (22, 30300, S, msg(0x02cd, struct.pack('>I', 0x12)), None)], 19):
                f.write(json.dumps({"seq": seq, "t": t, "dir": d_, "conn": cn, "len": len(b), "hex": b.hex(),
                                    **({"framed": fr} if fr else {})}) + "\n")
            # as the summary: a t of 10**15 ms is still a zone (below 2**53), a seq past 2**53 is none
            for seq, t, cn in ((28, 10 ** 15, 23), (2 ** 53 + 1, 31000, 24)):
                b = area_msg(cn, 0x5678, 81)
                f.write(json.dumps({"seq": seq, "t": t, "dir": S, "conn": cn, "len": len(b), "hex": b.hex()}) + "\n")
        with contextlib.redirect_stderr(io.StringIO()):
            out = self.run_cli("zones").splitlines()[1:]
        got = [(int(x.split()[2]), x.split(" area ")[1][:6]) for x in out]
        self.assertEqual(got, [(2, "0x1234"), (3, "0x5678"), (5, "0x1234"), (5, "0x5678"), (5, "0x5678"), (8, "0x1234"), (9, "0x5678"), (21, "0x5678"), (22, "0x1234"), (23, "0x5678")])
        self.assertIn("lvl ? msgs 1", out[4]); self.assertIn("lvl 77", out[7])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIn("30.300", self.run_cli("ents", "--zone", "9"))   # removed, not ended at the 30.2005 opener
        with contextlib.redirect_stderr(io.StringIO()):   # without --zone: conn 5 went quiet before conn 8's zone
            self.assertTrue(all("zone end" in x for x in self.run_cli("ents", "--conn", "5").splitlines()))
        with contextlib.redirect_stderr(io.StringIO()):
            out = self.run_cli("ents", "--zone", "3").splitlines()
            self.assertEqual(len(out), 1); self.assertIn("(  1.000 s) zone end", out[0])
            self.assertEqual(len(self.run_cli("ids", "--zone", "4").splitlines()), 2)   # its 0x001d and create only
            self.assertIn("zone end", self.run_cli("ents", "--zone", "6"))   # conn 8 went quiet, a later zone started
        up = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        sys.path[:0] = [up, os.path.join(up, "capture-recorder")]
        import capture_summary
        with contextlib.redirect_stdout(io.StringIO()):
            sm = capture_summary.summarize(os.path.join(logs, "capture-20000101-000000.jsonl"))
        self.assertEqual([(z["conn"], z.get("area_hash")) for z in sm["zones"]], [(c, f"0x{h[2:]}") for c, h in got])
        self.assertEqual(sm["zones"][-3]["level"], 77)

    def test_odd_inputs(self):
        logs = self.args[1]
        with contextlib.redirect_stdout(io.StringIO()):
            for argv in (["find", "-1"], ["find", "1ffff"], ["win", "10", "0"]):   # checked before the session loads
                self.assertEqual(capq.main(["no-such-session", *argv, *self.args]), 2)
        for name in (os.path.join(logs, "capture-20000101-000000-part2.JSONL"), "20000101-000000-part2"):   # the whole session
            out = io.StringIO()
            with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(out):
                self.assertEqual(capq.main([name, "zones", *self.args]), 0)
            self.assertIn("capture-20000101-000000: 2 part(s), 7 records", out.getvalue())
            self.assertIn("is a part of", err.getvalue())
        with open(os.path.join(logs, "cap.jsonl"), "w", encoding="utf-8") as f, \
                open(os.path.join(logs, "cap-part2.jsonl"), "w", encoding="utf-8") as g:   # the manual route's name
            for h, seq in ((f, 1), (g, 2)):
                h.write(json.dumps({"seq": seq, "t": seq, "dir": "S2C", "conn": 3, "len": 2, "hex": "02c7"}) + "\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIn("cap: 2 part(s), 2 records", capq_out(lambda: capq.main([os.path.join(logs, "cap.jsonl"), "zones", *self.args])))
            if os.path.exists(os.path.join(logs, "CAP.jsonl")):   # a file system that ignores case: CAP.jsonl is cap.jsonl, with its parts
                self.assertIn("2 part(s), 2 records", capq_out(lambda: capq.main([os.path.join(logs, "CAP.jsonl"), "zones", *self.args])))
        # a session named names.jsonl: its record cache is not the names table (built once, not every run)
        for s in ("names.jsonl", "names.summary.json"):
            os.replace(os.path.join(logs, "cap.jsonl" if s.endswith("jsonl") else "capture-20000101-000000.summary.json"), os.path.join(logs, s))
        builds = []
        real = capq._db_paths
        with unittest.mock.patch.object(capq, "_db_paths", lambda *a: builds.append(1) or real(*a)), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for _ in range(3):
                self.assertEqual(capq.main([os.path.join(logs, "names.jsonl"), "ents", *self.args]), 0)
        self.assertEqual(len(builds), 1)
        os.replace(os.path.join(logs, "names.summary.json"), os.path.join(logs, "capture-20000101-000000.summary.json"))
        b = msg(0x01c7, struct.pack('>I', 9) + bytes(6) + struct.pack('>II', 10, 20) + bytes(4) + b'\x7f\xc0\x00\x00')
        with open(os.path.join(logs, "capture-20000101-000000-part3.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"seq": 7, "t": 6000, "dir": "S2C", "conn": 3, "len": len(b), "hex": b.hex()}) + "\n")
        out = self.run_cli("find", "01c7", "--dec")
        self.assertIn('"nan"', out); json.loads(out.split(" len 28 ")[1])   # JSON without NaN
        with unittest.mock.patch.object(capq, "read_json", return_value={"_about": "", "S2C 0x02c7": "frame", "S2C 0x02cb": {"name": "create"}}), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn("create", self.run_cli("ids"))
        self.assertIn("S2C 0x02c7 not an object", err.getvalue())
        for k in ([], {"S2C 0x02cb": {"name": 5, "noise": "no"}}):   # hand-edited: a list, or fields of other types
            with unittest.mock.patch.object(capq, "read_json", return_value=k), contextlib.redirect_stderr(io.StringIO()):
                out = self.run_cli("win", "0", "10")
            self.assertIn("0x02cb", out); self.assertNotIn(" 5", out.split("0x02cb")[1].split("\n")[0])
        cp = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")   # a console without the character
        with unittest.mock.patch.object(capq.sys, "stdout", cp), unittest.mock.patch.object(capq, "areas", lambda: {0x1234: ("T", "Caf\u00e9\u4e2d", 1)}):
            self.assertEqual(capq.main(["20000101-000000", "zones", *self.args]), 0)
        cp.flush(); self.assertIn(b"Caf\xe9\\u4e2d", cp.buffer.getvalue())
        for argv in (["zones", "--zone", "1"], ["ents", "--all", "--all"], ["ids", "--zone", "1", "--zone", "2"]):   # twice: said
            with self.assertRaises(SystemExit):
                capq.main(["20000101-000000", *argv, *self.args])
        b = area_msg(3, 0x5678, 81)   # a part saved again by PowerShell 5 starts with a BOM: its first record still counts
        with open(os.path.join(logs, "capture-20000101-000000-part3.jsonl"), "w", encoding="utf-8-sig") as f:
            f.write(json.dumps({"seq": 7, "t": 6000, "dir": "S2C", "conn": 3, "len": len(b), "hex": b.hex()}) + "\n")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn("conn   3 part 3", self.run_cli("zones"))
        self.assertNotIn("unreadable", err.getvalue())
        with unittest.mock.patch.object(capq, "read_json", side_effect=json.JSONDecodeError("trailing comma", "{,}", 1)), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn("0x02cb", self.run_cli("ids"))
        self.assertIn("messages-3.30.json unreadable", err.getvalue())
        with open(os.path.join(logs, "capture-20000101-000000.summary.json"), "w", encoding="utf-8") as f: f.write("[" * 100000)
        local = os.path.join(self.tmp.name, "capq.local.json"); capq.LOCAL = local
        with open(local, "w", encoding="utf-8") as f: f.write("[" * 100000)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn("video offset None", self.run_cli("zones"))
        self.assertIn("ignored", err.getvalue())
        with open(local, "w", encoding="utf-8-sig") as f: f.write('{"cache": "c2"}')   # PowerShell 5 writes a BOM
        capq.configure([]); self.assertEqual(capq.CFG["cache"], os.path.normpath(os.path.join(capq.HERE, "c2")))
        for k in ("--logs", "--cache"):   # an empty folder option is no folder
            with self.assertRaises(SystemExit):
                capq.configure([k, ""])

    def test_unordered_t_and_float_conn(self):
        logs = self.args[1]
        S, C = "S2C", "C2S"
        with open(os.path.join(logs, "capture-20000101-000000-part3.jsonl"), "w", encoding="utf-8") as f:
            for seq, (cn, t, d_, b, fr) in enumerate([
                    (5.0, 9000, C, msg(0x0002, b'\0'), "flush"),   # conn 5.0 opens a login: conn 5 is one
                    (5, 9100, S, area_msg(5, 0x1234, 0), None),
                    (6, 9000, S, area_msg(6, 0x5678, 81), None), (6, 9500, S, create_msg(0x10, 1, 0, 0), None),
                    (6, 9200, S, msg(0x02c7, b''), None),   # t goes back
                    (6, 9600, S, create_msg(0x11, 1, 0, 0), None), (6, 9300, S, msg(0x02cd, struct.pack('>I', 0x11)), None),   # removed "before"
                    (6, 9700, S, create_msg(0x12, 1, 0, 0), None), (6, 9400, S, create_msg(0x12, 1, 0, 0), None),   # replaced "before"
                    (6, 9800.5, S, msg(0x02c7, b''), None), (6, 2 ** 53, S, msg(0x02c7, b''), None),   # damaged t: no zone end
                    (7, 9900, S, area_msg(7, 0x1234, 81), None)], 7):
                f.write(json.dumps({"seq": seq, "t": t, "dir": d_, "conn": cn, "len": len(b), "hex": b.hex(),
                                    **({"framed": fr} if fr else {})}) + "\n")
        with contextlib.redirect_stderr(io.StringIO()):
            out = self.run_cli("zones")
            self.assertNotIn("conn   5", out)
            z6 = next(x for x in out.splitlines() if "conn   6" in x)
            self.assertIn("-    9.700", z6)   # the largest t, not the last record's (9.400)
            ent = self.run_cli("ents", "--conn", "6")
            zn = out.splitlines()[1:].index(z6) + 1
            ent_z = self.run_cli("ents", "--zone", str(zn))
        self.assertNotIn("(-", ent)   # never a negative lifetime
        for x in ("0x000011 ", "0x000012 "):
            self.assertIn("(  0.000 s)", next(y for y in ent.splitlines() if x in y and "alive" not in y and "zone end" not in y))
        end = [next(y for y in e.splitlines() if "0x000010 " in y).split("->")[1] for e in (ent, ent_z)]
        self.assertEqual(end[0], end[1]); self.assertIn("9.700", end[0])   # left alive: the same end with or without --zone

    def test_part_name_case(self):   # only the suffix's case is free, as scrub_capture.session_parts
        logs = self.args[1]
        if not os.path.exists(os.path.join(logs, "CAPTURE-20000101-000000.JSONL")):
            self.skipTest("the file system keeps case apart: the names differ anyway")
        s = "capture-20000101-000001"
        for cn, f in enumerate((s + ".jsonl", s.upper() + "-part2.jsonl", s + "-PART3.jsonl", s + "-part4.JSONL"), 1):
            b = area_msg(cn, 0x1234, 1)
            with open(os.path.join(logs, f), "w", encoding="utf-8") as h:
                h.write(json.dumps({"seq": cn, "t": cn * 1000, "dir": "S2C", "conn": cn, "len": len(b), "hex": b.hex()}) + "\n")
        out = capq_out(lambda: capq.main([os.path.join(logs, s.upper() + ".jsonl"), "zones", *self.args]))   # a name typed in another case: the file's own
        self.assertIn(s + ": 2 part(s)", out)
        up = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        sys.path[:0] = [up, os.path.join(up, "capture-recorder")]
        import capture_summary
        with contextlib.redirect_stdout(io.StringIO()):
            sm = capture_summary.summarize(os.path.join(logs, s + ".jsonl"))
        self.assertEqual([z["conn"] for z in sm["zones"]], [int(x.split()[2]) for x in out.splitlines()[1:]])

    def test_option_without_value(self):   # the next option is no value: "--logs --cache x" would read logs from "--cache"
        with self.assertRaises(SystemExit) as e:
            capq.main(["20000101-000000", "zones", "--logs", "--cache", self.cache])
        self.assertIn("--logs needs a value", str(e.exception))

    def test_closed_pipe(self):   # the reader stops early (| more): no traceback, on Windows too (EINVAL there)
        p = subprocess.Popen([sys.executable, "-I", capq.__file__, "20000101-000000", "zones", *self.args],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdout.close()
        err = p.stderr.read().decode("utf-8", "replace"); p.wait(); p.stderr.close()
        self.assertNotIn("Traceback", err); self.assertNotIn("Exception ignored", err)

    def test_names_damaged_sources(self):
        c = sqlite3.connect(self.dbp)   # a table that can't be read (say, a virtual table's module is missing), then T
        c.execute("create table A (p text)"); c.execute("create table T (p text)")
        c.execute("insert into T values ('Metadata/T/Thing')"); c.commit(); c.close()

        class OneBadTable:
            def __init__(s): s.c = sqlite3.connect(self.dbp)
            def close(s): s.c.close()
            def execute(s, q, *a):
                if q == 'select * from "A"': raise sqlite3.OperationalError("no such module: x")
                return s.c.execute(q, *a)
        capq.configure(["--cache", self.cache, "--client-db", self.dbp])
        with unittest.mock.patch.object(capq, "db", lambda: contextlib.closing(OneBadTable())), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            n = capq.names()
        self.assertIn("table 'A' skipped", err.getvalue())
        self.assertIn(capq.H("Metadata/T/Thing"), n); self.assertIn(capq.H(MONSTER + "@5"), n)
        zp = os.path.join(self.tmp.name, "game.zip")
        with zipfile.ZipFile(zp, "w") as z: z.writestr("A.OT", "Metadata/Zip/Upper Metadata/Zip/Ref.OT")
        with open(zp, "rb") as f: data = bytearray(f.read())
        capq.configure(["--cache", self.cache, "--game-files", zp])
        n = capq.names(); self.assertEqual(n.get(capq.H("Metadata/Zip/Upper")), "Metadata/Zip/Upper")   # upper-case extension
        self.assertEqual(n.get(capq.H("Metadata/Zip/Ref")), "Metadata/Zip/Ref")   # and a reference with one
        for i in (7, data.find(b"PK\x01\x02") + 9):   # flag 0x800 (UTF-8 name) in both headers, then a bad name
            data[i] |= 0x08
        data = bytes(data).replace(b"A.OT", b"\x90.OT")
        with open(zp, "wb") as f: f.write(data)
        os.remove(os.path.join(self.cache, "names.bin"))
        capq.configure(["--cache", self.cache, "--game-files", zp])
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(capq.names(), {})
        self.assertIn("no names from --game-files", err.getvalue())

    def test_areas(self):
        c = sqlite3.connect(self.dbp)
        c.executemany("insert into WorldAreas values (?,?,?,?)", [("SynthTwin", "Twin", 50, 0x1234), ("Txt", "Text hash", 9, "4660x"),
                                                                ("Txt2", "Text hash 2", 9, "17185"), ("Inf", "Inf", 1, float("inf")),
                                                                ("Frac", "Frac", 1, 4660.9), ("Big", "Big", 1, 1 << 20),
                                                                ("Esc\x07", "Red\x1b[31m", 1, 0x42), ("Lv", "Lv", "\x1b[32m9", 0x43)])
        c.commit(); c.close()
        capq.configure(["--cache", self.cache, "--client-db", self.dbp])
        a = capq.areas()
        self.assertEqual(a[0x1234], ("SynthTown | SynthTwin", "Synthetic Town | Twin", 40))
        self.assertEqual(a[0x4321][0], "Txt2"); self.assertEqual(len(a), 5)
        self.assertIsNone(a[0x43][2])   # a text level: unknown, not printed
        self.assertEqual(a[0x42][:2], ("'Esc\\x07'", "'Red\\x1b[31m'"))   # no control character reaches the terminal

    def test_cache_tmp_removed(self):
        with unittest.mock.patch.object(capq.marshal, "dump", side_effect=ValueError("unmarshallable")), \
                contextlib.suppress(ValueError):
            capq.write_cache(os.path.join(self.tmp.name, "x.bin"), (), [object()])
        self.assertEqual([f for f in os.listdir(self.tmp.name) if f.endswith(".tmp")], [])
        old = os.path.join(self.tmp.name, "y.bin.123.tmp"); open(old, "w").close(); os.utime(old, (0, 0))   # a killed capq's
        mine = os.path.join(self.tmp.name, "notes.tmp"); open(mine, "w").close(); os.utime(mine, (0, 0))   # someone else's
        capq.write_cache(os.path.join(self.tmp.name, "x.bin"), (), [1])
        self.assertFalse(os.path.exists(old)); self.assertTrue(os.path.exists(mine))

    def test_cache(self):
        self.assertIn("7 records", self.run_cli("zones"))
        other = os.path.join(self.tmp.name, "logs2"); os.makedirs(other)   # same session name, other folder
        b = area_msg(1, 0x1234, 0)
        with open(os.path.join(other, "capture-20000101-000000.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"seq": 0, "t": 0, "dir": "S2C", "conn": 1, "len": len(b), "hex": b.hex()}) + "\n")
        self.args[1] = other
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn("1 part(s), 1 records", self.run_cli("zones"))
        self.assertIn("not cached", err.getvalue())   # no .summary.json: maybe still recording, the parts not final
        self.assertIsNone(capq.read_cache(os.path.join(self.cache, "session-capture-20000101-000000.bin"),
                                          capq.inputs([os.path.join(other, "capture-20000101-000000.jsonl")])))
        for junk in (b'\x01garbage', b'(' * 64):   # the second: marshal asks for a huge tuple (MemoryError)
            with open(os.path.join(self.cache, "session-capture-20000101-000000.bin"), "wb") as f: f.write(junk)
            with contextlib.redirect_stderr(io.StringIO()):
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
        pk = os.path.join(self.cache, "session-capture-20000101-000000.bin")
        src = capq.inputs([os.path.join(self.args[1], f"capture-20000101-000000{s}.jsonl") for s in ("", "-part2", "-part3")])
        self.assertIsNotNone(capq.read_cache(pk, src))
        with unittest.mock.patch.object(capq, "CACHE_VERSION", capq.CACHE_VERSION + 1):
            self.assertIsNone(capq.read_cache(pk, src))   # a cache from another capq version is rebuilt
        blocked = os.path.join(self.tmp.name, "afile"); open(blocked, "w").close()   # --cache that can't be a folder
        self.args[3] = blocked
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIn("3 part(s), 8 records", self.run_cli("zones"))
        self.assertIn("cache not written", err.getvalue())


if __name__ == "__main__":
    unittest.main()
