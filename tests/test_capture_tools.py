"""Self-checks for the capture recorder: record-all.js (needs node), run.py, scrub_capture.py, check_capture.py,
capture_compare.py and capture_decode.py; no client or capture needed.


    python tests/test_capture_tools.py
"""
import contextlib
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import threading
import types
import unittest
import unittest.mock
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(SCRIPTS), str(SCRIPTS / "frida")]
import capture_compare as cc  # noqa: E402
import capture_decode as cd  # noqa: E402
import check_capture  # noqa: E402
import client_version  # noqa: E402
import consent  # noqa: E402
import scrub_capture  # noqa: E402

# Never the real %LOCALAPPDATA%: the risk warning counts as accepted in a temporary one (run.py subprocesses inherit
# it); the Consent tests use their own
_appdata = tempfile.TemporaryDirectory()
os.environ["LOCALAPPDATA"] = _appdata.name
consent.accept()


def quiet(fn, *args):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args)


def wstr_bytes(s):   # the client's compact wide string: ASCII as one byte, else 0x80 + UTF-16 unit or 0xC0 + 4 bytes
    out = bytearray()
    for ch in s:
        c = ord(ch)
        out += bytes([c]) if c < 0x80 else b"\x80" + c.to_bytes(2, "little") if c < 0x10000 else b"\xc0" + c.to_bytes(4, "little")
    return bytes(out)


def w(s):
    return len(s).to_bytes(2, "big") + wstr_bytes(s)


# the shipped verified list (entries are oldest first), loaded once for both fixtures
_manifest = client_version.load()
# the capture header run.py writes: a build listed in verified-versions.json
VERIFIED_CLIENT = {k: _manifest[0][k] for k in ("game_version", "exe", "size", "file_version", "link_time", "sha256")}
# the shipped list's newest: decides which builds count as past builds
NEWEST_GAME_VERSION = _manifest[-1]["game_version"]


def write_jsonl(path, recs, client=VERIFIED_CLIENT):
    head = [{"client": client}] if client else []
    path.write_text("".join(json.dumps(r) + "\n" for r in head + recs), encoding="utf-8")


def rec(seq, conn, d, b, framed="send", kept=False):
    r = {"seq": seq, "t": seq, "conn": conn, "dir": d, "len": len(b), "hex": b.hex(), "framed": framed}
    if kept:
        r["kept"] = 2
    return r


class Compare(unittest.TestCase):
    def test_trace_lines(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "gw.log"
            log.write_text("x [packets] 1.2.3.4:5 <= 0x001b 3 B: 001B00\n"
                           "x [packets] 1.2.3.4:5 => wire 2 B: 02B7\n"
                           "x [packets] 1.2.3.4:5 => 0x0011 2 B: 0011\n", encoding="utf-8")
            peers = cc.server_log(log)
            self.assertEqual(peers["1.2.3.4:5"], {"C2S": [b"\x00\x1b\x00"], "wire": [b"\x02\xb7"], "S2C": [b"\x00\x11"]})
            log.write_text("[packets] p <= 0x001b 3 B: 001B\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                cc.server_log(log)

    def test_lists_and_streams(self):
        a, b = [b"\x00\x01", b"\x00\x02"], [b"\x00\x01"]
        self.assertEqual(quiet(cc.same_list, "x", a, a, "capture"), 0)
        self.assertEqual(quiet(cc.same_list, "x", a, b, "capture"), 0)    # capture-only end tail
        self.assertEqual(quiet(cc.same_list, "x", a, b, "server"), 1)     # tail on the wrong side
        self.assertEqual(quiet(cc.same_list, "x", [b"\x00\x03"], b, "capture"), 1)
        self.assertEqual(quiet(cc.same_stream, "x", [b"\x00", b"\x01\x02"], [b"\x00\x01", b"\x02"], "server"), 0)
        self.assertEqual(quiet(cc.same_stream, "x", [b"\x00\x01"], [b"\x00\x01\x02"], "server"), 0)
        self.assertEqual(quiet(cc.same_stream, "x", [b"\x00\x09\x02"], [b"\x00\x01\x02"], "server"), 1)

    def test_capture_kinds(self):
        recs = [{"conn": 1, "dir": "C2S", "len": 2, "hex": "0002", "framed": "flush"},
                {"conn": 2, "dir": "C2S", "len": 2, "hex": "000f", "framed": "send"},
                {"conn": 2, "dir": "S2C", "len": 2, "hex": "0011"},
                {"conn": 3, "dir": "C2S", "len": 2, "hex": "000f", "framed": "flush"},   # a continuation, not a ticket
                {"conn": 1, "dir": "C2S", "len": 9, "kept": 2, "hex": "0003", "framed": "flush"}]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.jsonl"
            p.write_text("\n".join(map(json.dumps, recs)) + "\n", encoding="utf-8")
            conns = cc.capture(p)
        self.assertEqual([c["kind"] for c in conns.values()], ["login", "instance", "?"])
        self.assertEqual(conns[1]["redacted"], 1)


class Decode(unittest.TestCase):
    def test_names_from_src(self):
        with tempfile.TemporaryDirectory() as d:
            login = Path(d) / "Protocol" / "Login"
            login.mkdir(parents=True)
            (login / "Hello.cs").write_text("// class 0x99 in a comment\npublic sealed class Hello\n{\n    public const ushort Id = 0x0004;\n}\n", encoding="utf-8")
            (Path(d) / "Game.cs").write_text("internal static class Ids\n{\n    const ushort ChatId = 0x0017, MoveId = 0x0011;\n    const ushort Other = 0x0001;\n}\n", encoding="utf-8")
            names = cd.load_names(Path(d))
        self.assertEqual(dict(names["login"]), {0x0004: ["Hello"]})
        self.assertEqual(dict(names["instance"]), {0x0017: ["Ids.ChatId"], 0x0011: ["Ids.MoveId"]})
        self.assertEqual(dict(cd.load_names(None)["instance"]), {})
        self.assertEqual(cd.msg_id("0011ff"), 0x0011)


class Scrub(unittest.TestCase):
    def test_scrubber(self):   # layouts, encodings, same length, idempotence
        W = lambda s: len(s).to_bytes(2, "big") + wstr_bytes(s)
        rec = lambda seq, conn, d, b, framed="send": {"seq": seq, "t": 0, "conn": conn, "dir": d, "len": len(b), "hex": b.hex(),
                                                      "framed": framed}
        recs = [rec(0, 1, "C2S", b"\x00\x02", "flush"),
                rec(1, 1, "S2C", b"\x00\x15\x01" + W("Hero_One") + W("Standard") + bytes(14) + b"\x00\x18\x00\x00"),
                rec(2, 2, "C2S", b"\x00\x0f"),
                rec(3, 2, "S2C", b"\x02\xcb" + bytes(5) + (8).to_bytes(4, "little") + "Hero_One".encode("utf-16-le") + b"\x01"),
                rec(4, 2, "C2S", b"\x00\x15" + W("hello café") + b"\x00"),
                rec(5, 2, "S2C", b"\x00\x17" + W("$Other_Guy") + W("wts") + W("TAG") + bytes(14)),
                rec(6, 2, "S2C", b"\x00\xad" + W("Acct#1234") + W("") + b"\x05" + W("Hero_One") + b"\x5d"),
                rec(7, 2, "S2C", b"\x00\xcf\x01" + W("Pal#0001") + W("Added as character Pal_C")),
                rec(8, 2, "S2C", b"\x01\x50" + W("MyGuild") + bytes(12) + b"\x00\x01" + W("Acct#1234") + bytes(9)),
                rec(9, 2, "C2S", b"\x02\xdd\x03GPU name\x00"),
                rec(10, 2, "S2C", b"\x00\x99 Other_Guy Acct MyGuild" + "Pal".encode("utf-16-le") + b"a" * 40),
                rec(11, 2, "C2S", b"\x00\x99" + W("Somebody") + b"\x00"),   # an unknown typed-text message
                rec(12, 2, "S2C", b"\x00\x17" + b"\x00\x09ab")]            # a chat line that doesn't parse: zeroed
        recs[0]["kept"] = recs[2]["kept"] = 2   # redacted openers, as recorded: they still set the connection kinds
        recs.append(rec(13, 2, "C2S", b"\x00\x1b\x00\x03abc"))   # a tick whose counter reads as a text: kept
        before = [bytes.fromhex(r["hex"]) for r in recs]
        changed = scrub_capture.Scrubber().scrub_all(recs)
        after = [bytes.fromhex(r["hex"]) for r in recs]
        assert [len(a) for a in after] == [len(b) for b in before]
        blob = b"".join(after)
        for s in ("Hero_One", "Other_Guy", "Acct", "Pal", "MyGuild", "hello", "wts", "GPU", "Somebody", "TAG"):
            for v in (s.encode(), s.encode("utf-16-le"), s.encode("utf-16-be"), wstr_bytes(s)):
                assert v not in blob, (s, v)
        assert b"Standard" in after[1] and after[1].endswith(b"\x00\x18\x00\x00")   # league and trailer kept
        assert after[4] == b"\x00\x15\x00\x0a" + b"X" * 9 + b"\x80X\x00\x00"      # é: 0x80 + unit, still parses
        assert after[12] == b"\x00\x17" + bytes(4) and recs[12]["scrubbed"] == [[2, 6]]
        assert [r["seq"] for r in recs if "scrubbed" not in r] == [0, 2, 13]
        assert changed["chat"] == 3 and changed["character list"] == 1 and changed["names"] >= 1, changed
        again = scrub_capture.Scrubber().scrub_all(recs)   # idempotent: a scrubbed capture changes no more
        assert not any(again.values()), again
        assert [bytes.fromhex(r["hex"]) for r in recs] == after

    def test_name_at_message_end(self):   # UTF-16BE or a cut-off UTF-16LE name as the last bytes: blanked, same length
        s = scrub_capture.Scrubber()
        s.learn("Abcde")
        for b, want in ((b"\x00\x99\x01" + "Abcde".encode("utf-16-be"), b"\x00\x99\x01" + b"\x00X" * 5),
                        (b"\x00\x99\x01" + "Abcde".encode("utf-16-le")[:-1], b"\x00\x99\x01" + (b"X\x00" * 5)[:-1])):
            r = {"seq": 0, "t": 0, "conn": 1, "dir": "S2C", "len": len(b), "hex": b.hex(), "framed": "send"}
            s.scrub(r)
            out = bytes.fromhex(r["hex"])
            assert len(out) == len(b), out
            assert out == want, out

    def test_check_capture(self):   # redaction and PII checks
        def rec(seq, conn, d, hexs, framed="send", kept=False):
            r = {"seq": seq, "t": seq, "conn": conn, "dir": d, "len": len(hexs) // 2, "hex": hexs, "framed": framed}
            if kept:
                r["kept"] = 2
            return r
        good = [rec(1, 1, "C2S", "0002", "flush", True), rec(2, 1, "S2C", "0004", kept=True), rec(3, 1, "S2C", "0014", kept=True),
                rec(4, 2, "C2S", "000f", kept=True), rec(5, 2, "C2S", "000e", kept=True), rec(6, 2, "S2C", "1234aa"),
                rec(7, 2, "C2S", "0100bb"), rec(8, 2, "S2C", "0027", kept=True), rec(9, 3, "C2S", "000f", kept=True)]
        assert all(s == "OK" for s, _ in check_capture.check(good)), check_capture.check(good)
        leak = good[:2] + [rec(3, 1, "S2C", "0014ff")] + good[3:]
        assert any(s == "LEAK" and "0x0014" in t for s, t in check_capture.check(leak))
        assert any(s == "WAIT" for s, _ in check_capture.check(good[:3]))
        official = good[:2] + [rec(3, 1, "S2C", "0016ff")] + good[3:]   # the official client's ticket id
        assert any(s == "LEAK" and "0x0016" in t for s, t in check_capture.check(official)), check_capture.check(official)
        # identifiable info: a character list, a chat line typed and a known player, unscrubbed then scrubbed
        def w(s):
            return len(s).to_bytes(2, "big") + wstr_bytes(s)
        chars = rec(10, 1, "S2C", (b"\x00\x15\x01" + w("Somechar") + w("Standard") + bytes(14) + b"\x00\x18\x00\x00").hex())
        typed = rec(11, 3, "C2S", (b"\x00\x15" + w("hello there") + b"\x00").hex())
        player = rec(12, 3, "S2C", (b"\x00\xad" + w("Someone#1234") + w("") + b"\x01").hex())
        pi = good + [chars, typed, player]
        res = check_capture.check(copy.deepcopy(pi))
        for rule in ("character list", "chat", "known players"):
            assert any(s == "LEAK" and f"({rule})" in t for s, t in res), (rule, res)
        assert any(s == "LEAK" and t.startswith("chat:") for s, t in res), res
        assert any(s == "LEAK" and t.startswith("character list:") for s, t in res), res
        empty = rec(10, 1, "S2C", (b"\x00\x15\x00\x00\x18\x00\x00").hex())   # no characters: nothing to scrub
        assert all(s == "OK" for s, _ in check_capture.check(good + [empty])), check_capture.check(good + [empty])
        scrubbed = copy.deepcopy(pi)
        scrub_capture.Scrubber().scrub_all(scrubbed)
        assert all(s == "OK" for s, _ in check_capture.check(scrubbed)), check_capture.check(scrubbed)
        assert any(s == "LEAK" and "x.timeline.txt" in t   # names are learned from records not scrubbed yet
                   for s, t in check_capture.check(copy.deepcopy(pi), {"x.timeline.txt": "seq 10 somechar"})), "name in a text file"
        loose = copy.deepcopy(pi)   # a learned name anywhere else, in any encoding
        loose.append(rec(14, 3, "S2C", (b"\x00\x99\x00" + "Somechar".encode("utf-16-le")).hex()))
        assert any(s == "LEAK" and "(names)" in t for s, t in check_capture.check(loose)), check_capture.check(loose)

    def test_login_char_list_0x0017(self):   # 3.30 login S2C 0x0017 character list (+2 from 3.29's 0x0015)
        def mk(seq, conn, d, b, framed="send", kept=False):
            r = {"seq": seq, "t": seq, "conn": conn, "dir": d, "len": len(b), "hex": b.hex(), "framed": framed}
            if kept:
                r["kept"] = 2
            return r
        base = [mk(1, 1, "C2S", b"\x00\x02", "flush", True), mk(2, 1, "S2C", b"\x00\x04", kept=True),
                mk(3, 1, "S2C", b"\x00\x16", kept=True), mk(4, 2, "C2S", b"\x00\x0f", kept=True),
                mk(5, 2, "C2S", b"\x00\x0e", kept=True), mk(6, 2, "S2C", b"\x12\x34\xaa"),
                mk(7, 2, "C2S", b"\x01\x00\xbb"), mk(8, 2, "S2C", b"\x00\x27", kept=True),
                mk(9, 3, "C2S", b"\x00\x0f", kept=True)]
        payload = (b"\x00\x17\x02"
                   + w("Alt_Char") + w("Standard") + bytes(14)
                   + w("Main_Hero") + w("Solo Self-Found") + bytes(14)
                   + b"\x01\x18\x00\x00")
        chars17 = mk(10, 1, "S2C", payload)
        mention = mk(11, 2, "S2C", b"\x00\x99" + "Alt_Char".encode("utf-16-le"))
        # Unscrubbed 0x0017: both dry run and explicit character-list check flag LEAK, plus text leaks
        res = check_capture.check(copy.deepcopy(base + [chars17]), {"x.timeline.txt": "alt_char"})
        self.assertTrue(any(s == "LEAK" and "(character list)" in t for s, t in res), res)
        self.assertTrue(any(s == "LEAK" and t.startswith("character list:") for s, t in res), res)
        self.assertTrue(any(s == "LEAK" and "x.timeline.txt" in t for s, t in res), res)
        # Partially scrubbed 0x0017 (played character already blanked from 0x02cb, alt still plain): LEAK until rescrubbed
        partial = copy.deepcopy(chars17)
        pbytes = bytearray(payload)
        off = payload.index(b"Main_Hero")
        pbytes[off:off + 9] = b"X" * 9
        partial["hex"] = pbytes.hex()
        partial["scrubbed"] = [[off, off + 9]]
        res = check_capture.check(copy.deepcopy(base + [partial]))
        self.assertTrue(any(s == "LEAK" and "(character list)" in t for s, t in res), res)
        # Scrubbing blanks all entries, keeps leagues/trailer and length, learns names for other records, and is idempotent
        recs = copy.deepcopy(base + [chars17, mention])
        changed = scrub_capture.Scrubber().scrub_all(recs)
        self.assertEqual(changed["character list"], 1)
        self.assertEqual(changed["names"], 1)
        after = bytes.fromhex(recs[-2]["hex"])
        self.assertEqual(len(after), len(payload))
        for nm in ("Alt_Char", "Main_Hero"):
            self.assertNotIn(nm.encode(), after)
            self.assertNotIn(nm.encode("utf-16-le"), bytes.fromhex(recs[-1]["hex"]))
        self.assertIn(b"Standard", after)
        self.assertIn(b"Solo Self-Found", after)
        self.assertTrue(after.endswith(b"\x01\x18\x00\x00"))
        self.assertTrue(all(s == "OK" for s, _ in check_capture.check(recs)), check_capture.check(recs))
        again = scrub_capture.Scrubber().scrub_all(recs)
        self.assertFalse(any(again.values()), again)
        # Empty 0x0017 character list (7 bytes): OK and untouched
        empty17 = mk(10, 1, "S2C", b"\x00\x17\x00\x00\x18\x00\x00")
        self.assertTrue(all(s == "OK" for s, _ in check_capture.check(base + [empty17])))
        # Malformed 0x0017 character list (>= 7 bytes): fail-closed (zeroed after id) and idempotent
        bad17 = copy.deepcopy(base + [mk(10, 1, "S2C", b"\x00\x17\x01\x00\x09ab")])
        scrub_capture.Scrubber().scrub_all(bad17)
        self.assertEqual(bytes.fromhex(bad17[-1]["hex"]), b"\x00\x17" + bytes(5))
        self.assertEqual(bad17[-1]["scrubbed"], [[2, 7]])
        self.assertTrue(all(s == "OK" for s, _ in check_capture.check(bad17)))
        # Short non-character-list login packets at the same ids stay untouched (3.29 0x0017 disconnect reason = 4B,
        # 3.30 0x0015 create-character result = 5B) even when byte 2 is non-zero
        short_msgs = [mk(10, 1, "S2C", b"\x00\x17\x01\x02"), mk(11, 1, "S2C", b"\x00\x15\x01\x02\x00")]
        keep = copy.deepcopy(base + short_msgs)
        self.assertFalse(any(scrub_capture.Scrubber().scrub_all(keep).values()))
        self.assertEqual([r["hex"] for r in keep[-2:]], [r["hex"] for r in short_msgs])
        self.assertTrue(all("scrubbed" not in r for r in keep[-2:]))
        self.assertTrue(all(s == "OK" for s, _ in check_capture.check(keep)))
        # Multi-part session via check_path: 0x0017 in part 2 teaches names to part 1 (slim context)
        with tempfile.TemporaryDirectory() as d:
            f1, f2 = Path(d) / "cap.jsonl", Path(d) / "cap-part2.jsonl"
            write_jsonl(f1, base[:7] + [mention])
            write_jsonl(f2, [chars17] + base[7:])
            res1 = check_capture.check_path(f1)
            self.assertTrue(any(s == "LEAK" and "(names)" in t for s, t in res1), res1)
            quiet(scrub_capture.scrub_files, [f1, f2])
            self.assertTrue(all(s == "OK" for s, _ in check_capture.check_path(f1)))
            self.assertTrue(all(s == "OK" for s, _ in check_capture.check_path(f2)))

    def test_scrub_file(self):
        recs = [{"seq": 0, "t": 0, "conn": 1, "dir": "C2S", "len": 2, "hex": "0002", "framed": "flush", "kept": 2},
                {"seq": 1, "t": 0, "conn": 1, "dir": "S2C", "hex": (b"\x00\x15\x01" + w("Hero_One") + w("Standard")
                                                                    + bytes(14) + b"\x00\x18\x00\x00").hex()}]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.jsonl"
            p.write_text("\n".join(map(json.dumps, recs)) + "\n", encoding="utf-8")
            (Path(d) / "c.timeline.txt").write_text("seq 1 hero_one\n", encoding="utf-8")
            s = scrub_capture.Scrubber()   # shared, as in run.py: the blanked records can't teach the name again
            quiet(lambda: scrub_capture.scrub_files([p], s, texts=False))   # records only (run.py at a rotation)
            self.assertNotIn("Hero_One".encode().hex(), p.read_text(encoding="utf-8"))
            self.assertIn("hero_one", (Path(d) / "c.timeline.txt").read_text(encoding="utf-8"))
            quiet(scrub_capture.scrub_file, p, s)
            text = p.read_text(encoding="utf-8") + (Path(d) / "c.timeline.txt").read_text(encoding="utf-8")
            self.assertNotIn("Hero_One".encode().hex(), text)
            self.assertNotIn("hero_one", text.lower())
            self.assertIn('"scrubbed"', text)

    def test_text_and_records(self):
        names = {"Hero_One", "abc", "Abcd"}
        self.assertEqual(scrub_capture.scrub_text("seq 1 hero_one, xABCDy and abc.", names),
                         "seq 1 XXXXXXXX, xXXXXy and XXX.")   # case-insensitive, inside longer runs, overlaps merged
        self.assertEqual(scrub_capture.scrub_text("nothing here", names), "nothing here")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.jsonl"
            p.write_text('{"seq": 0}\n\n{"seq": 1}\n{"seq": 2, "he', encoding="utf-8")   # still being written
            self.assertEqual([r["seq"] for r in scrub_capture.records(p)], [0, 1])
            p.write_text('{"seq": 0}\n{"se\n{"seq": 2}\n', encoding="utf-8")   # broken mid-file: not silently skipped
            with self.assertRaises(json.JSONDecodeError):
                list(scrub_capture.records(p))

    def test_hideout_owner_item_notes_and_trade_tokens(self):
        # Purely synthetic fixtures covering version-aware 3.30 & 3.29 privacy layouts, structural Base 0x10 notes
        # (including 1-char, custom, nested skin-transfer & malformed), Unicode scalars/accounts/notes, short signed
        # JWTs, kept/scrubbed bypass rejection, split sessions, .timeline.txt hex and live Records.close() markers.
        mk = lambda seq, conn, d, b, framed="send", kept=False: rec(seq, conn, d, b, framed=framed, kept=kept)
        w32 = lambda s: (len(s.encode("utf-16-le")) // 2).to_bytes(4, "little") + s.encode("utf-16-le")

        def make_item_payload(note=None, nested_skin=None, corrupt_note_len=None):
            bf = (0x10 if (note is not None or corrupt_note_len is not None) else 0) | (0x40 if nested_skin else 0)
            out = bytearray(b"\x11\x22\x33\x44\x00\x00\x05\x00\x00\x00" + bf.to_bytes(2, "little") + b"\x00")
            if corrupt_note_len is not None:
                out += corrupt_note_len.to_bytes(4, "little") + b"A\x00"
            elif note is not None:
                out += w32(note)
            if nested_skin is not None:
                out += nested_skin
            return bytes(out)

        def make_inv_change(op, items):
            out = bytearray(op.to_bytes(2, "big") + b"\x00" + (1).to_bytes(4, "big") + (1).to_bytes(4, "big") + (0).to_bytes(4, "big"))
            out += len(items).to_bytes(4, "big")
            for idx, payload in enumerate(items, 1):
                out += idx.to_bytes(4, "big") + bytes([0, 0]) + len(payload).to_bytes(2, "big") + payload
            out += b"\x00"
            return bytes(out)

        def make_add_inv(op, items):
            out = bytearray(op.to_bytes(2, "big") + b"\x00" + (2).to_bytes(4, "big") + b"\x00\x01\x0c\x05\x00")
            out += bytes([len(items)])
            for idx, payload in enumerate(items, 1):
                out += idx.to_bytes(4, "big") + bytes([0, 0]) + len(payload).to_bytes(2, "big") + payload
            out += b"\x00\x00"
            return bytes(out)

        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlMTIzIn0.c2lnbmF0dXJlMTIzNDU"
        short_jwt = "eyJhbGciOiJIUzI1NiJ9.e30.c2lnMTIzNDU"   # short payload ("{}") signed JWT
        base_330 = [
            mk(0, 1, "C2S", b"\x00\x02", "flush", kept=True),
            mk(1, 1, "S2C", b"\x00\x04", kept=True),
            mk(2, 1, "S2C", b"\x00\x16", kept=True),
            mk(3, 2, "C2S", b"\x00\x0f", kept=True),
            mk(4, 2, "C2S", b"\x00\x0e", kept=True),
            mk(5, 2, "C2S", b"\x00\x1b\x00"),
            mk(6, 2, "S2C", b"\x00\x11"),
            mk(7, 2, "S2C", b"\x00\x27", kept=True),
            mk(8, 3, "C2S", b"\x00\x0f", kept=True),
        ]
        # 1. 3.30 Hideout owner (empty, ASCII, Unicode, malformed surrogate & >0x10FFFF fail-closed)
        owner_empty = mk(20, 2, "S2C", b"\x00\xac\x00\x00")
        owner_ascii = mk(21, 2, "S2C", b"\x00\xac" + w("FakeHost#9012"))
        owner_uni = mk(22, 2, "S2C", b"\x00\xac" + w("Игрок#4321"))
        owner_bad_surr = mk(23, 2, "S2C", b"\x00\xac\x00\x01\x80\x00\xd8")              # lone UTF-16 surrogate -> fail-closed
        owner_bad_hi = mk(24, 2, "S2C", b"\x00\xac\x00\x01\xc0\x01\x00\x11\x00")        # >0x10FFFF -> fail-closed
        owner_echo = mk(25, 2, "S2C", b"\x00\x99" + "visit FakeHost and Игрок".encode("utf-8") + wstr_bytes("Игрок"))
        # 2. 3.30 Item notes: 0x01af, 0x01ae, short 2-char note ("1c" must NOT corrupt 7B tick!), emoji note, 3.30 2B 0x01a2 kept
        note_list_330 = mk(30, 2, "C2S", b"\x01\xaf\x00\x00\x00\x00\x24" + w("~b/o 7 divine") + b"\x00\x00\x07\x00\x12\x34")
        note_short = mk(31, 2, "C2S", b"\x01\xae\x00\x00\x00\x01\x00\x00\x00\x02" + w("1c"))
        note_emoji = mk(32, 2, "C2S", b"\x01\xae\x00\x00\x00\x01\x00\x00\x00\x03" + w("🔥 sale note"))
        tick_with_1c = mk(33, 2, "C2S", b"\x00\x1b\x00\x31\x63\x00\x01")   # contains bytes b"1c": MUST stay untouched!
        keep_2b_1a2 = mk(34, 2, "C2S", b"\x01\xa2")
        note_bad = mk(35, 2, "C2S", b"\x01\xaf\x00\x00\x00\x00\x01\x00\x20short")
        # Structural Base 0x10 notes in 0x00c5 & 0x00c6: custom unlearned note, 1-char note, nested skin note, malformed note len
        nested_skin = make_item_payload(note="hidden skin note")
        inv_c5 = mk(36, 2, "S2C", make_inv_change(0x00C5, [
            make_item_payload(note="arbitrary unlearned custom note"),
            make_item_payload(note="Z"),
            make_item_payload(note="outer note", nested_skin=nested_skin),
        ]))
        inv_c6 = mk(37, 2, "S2C", make_add_inv(0x00C6, [make_item_payload(note="🔥 sale note")]))
        inv_c5_bad = mk(38, 2, "S2C", make_inv_change(0x00C5, [make_item_payload(corrupt_note_len=999)]))
        # 3. Complete 3.30 Trade Market family: 0x01ed/0x01ee, 0x01ef, 0x01f4, 0x01f5, 0x01f2, 3-byte truncated 0x01ef
        tm_open_c = mk(40, 2, "C2S", b"\x01\xed\x00\x00\x00\x00\x03")
        tm_open_s = mk(41, 2, "S2C", b"\x01\xee\x00\x00\x00\x00\x03opaque-secret-body")
        tm_search_3b = mk(42, 2, "C2S", b"\x01\xef\xaa")   # 3-byte truncated request -> fail-closed from byte 2
        tm_f4_s = mk(43, 2, "S2C", b"\x01\xf4\x00\x00\x00\x00\x06{\"whisper\":\"secret\"}")
        tm_visit = mk(44, 2, "C2S", b"\x01\xf5\x00\x00\x00\x00\x08\x00\x43" + fake_jwt.encode("ascii") + b"\x00")
        tm_reply = mk(45, 2, "S2C", b"\x01\xf2\x00\x00\x00\x00\x05\x40{\"account\":\"SellerOne#7788\",\"tok\":\"" + short_jwt.encode("ascii") + b"\"}")
        seller_echo = mk(46, 2, "S2C", b"\x00\x99" + b"hi SellerOne")
        # 4. Short signed JWT & Unicode account tag in UTF-16LE/BE & compact WStr
        raw_tok_uni = mk(50, 2, "S2C", b"\x00\x98" + short_jwt.encode("utf-16-le") + "Café#5678".encode("utf-16-be"))

        recs = copy.deepcopy(base_330 + [
            owner_empty, owner_ascii, owner_uni, owner_bad_surr, owner_bad_hi, owner_echo,
            note_list_330, note_short, note_emoji, tick_with_1c, keep_2b_1a2, note_bad,
            inv_c5, inv_c6, inv_c5_bad,
            tm_open_c, tm_open_s, tm_search_3b, tm_f4_s, tm_visit, tm_reply, seller_echo, raw_tok_uni,
        ])
        before_lens = [len(bytes.fromhex(r["hex"])) for r in recs]

        pre = check_capture.check(recs)
        pre_leaks = [t for st, t in pre if st == "LEAK"]
        self.assertTrue(any("token pattern" in t for t in pre_leaks), pre_leaks)
        self.assertTrue(any("account tag" in t for t in pre_leaks), pre_leaks)
        self.assertTrue(any("nested inventory Base 0x10" in t for t in pre_leaks), pre_leaks)
        self.assertTrue(any("hideout owner" in t for t in pre_leaks), pre_leaks)
        self.assertTrue(any("trade market" in t for t in pre_leaks), pre_leaks)

        s = scrub_capture.Scrubber()
        s.scrub_all(recs)
        by_seq = {r["seq"]: r for r in recs}
        self.assertEqual([len(bytes.fromhex(r["hex"])) for r in recs], before_lens)
        blob = b"".join(bytes.fromhex(r["hex"]) for r in recs)
        for secret in ("FakeHost", "9012", "Игрок", "4321", "SellerOne", "7788", "Café", "5678",
                       "~b/o 7 divine", "arbitrary unlearned custom note", "hidden skin note",
                       "outer note", "🔥 sale note", fake_jwt, short_jwt):
            for enc in (secret.encode("utf-8"), secret.encode("utf-16-le"), secret.encode("utf-16-be"), wstr_bytes(secret)):
                self.assertNotIn(enc, blob, (secret, enc))
        # Verify 1-char note "Z" inside Base 0x10 was blanked to "X"
        self.assertNotIn(b"\x01\x00\x00\x00Z\x00", bytes.fromhex(by_seq[36]["hex"]))
        self.assertIn(b"\x01\x00\x00\x00X\x00", bytes.fromhex(by_seq[36]["hex"]))
        # Verify short note "1c" did NOT corrupt 7-byte tick, and empty 0x00ac + 2B 0x01a2 stayed untouched
        for seq, orig in ((20, owner_empty), (33, tick_with_1c), (34, keep_2b_1a2), (40, tm_open_c)):
            self.assertEqual(by_seq[seq]["hex"], orig["hex"])
            self.assertNotIn("scrubbed", by_seq[seq])
        # Malformed records failed closed to zeros after opcode
        self.assertEqual(bytes.fromhex(by_seq[23]["hex"]), b"\x00\xac" + bytes(5))
        self.assertEqual(bytes.fromhex(by_seq[24]["hex"]), b"\x00\xac" + bytes(7))
        self.assertEqual(bytes.fromhex(by_seq[35]["hex"]), b"\x01\xaf" + bytes(12))
        self.assertEqual(bytes.fromhex(by_seq[38]["hex"])[2:], bytes(len(bytes.fromhex(inv_c5_bad["hex"])) - 2))
        self.assertEqual(bytes.fromhex(by_seq[42]["hex"]), b"\x01\xef\x00")
        # Trade Market 0x01ee & 0x01f4 kept ONLY safe 7-byte header and zeroed body
        self.assertEqual(bytes.fromhex(by_seq[41]["hex"])[:7], b"\x01\xee\x00\x00\x00\x00\x03")
        self.assertEqual(bytes.fromhex(by_seq[41]["hex"])[7:], bytes(len(bytes.fromhex(tm_open_s["hex"])) - 7))
        self.assertEqual(bytes.fromhex(by_seq[43]["hex"])[:7], b"\x01\xf4\x00\x00\x00\x00\x06")
        self.assertEqual(bytes.fromhex(by_seq[43]["hex"])[7:], bytes(len(bytes.fromhex(tm_f4_s["hex"])) - 7))
        # check_capture reports all OK and second scrub is idempotent
        post = check_capture.check(recs)
        self.assertTrue(all(st == "OK" for st, _ in post), post)
        self.assertFalse(any(scrub_capture.Scrubber().scrub_all(recs).values()))

        # 5. Version-aware 3.29 session: 3.29 S2C 0x01f4 (MTX list), S2C 0x01f6 (hideout unlocks), C2S 0x01ef (2B),
        # C2S 0x01f7 (3B) MUST NOT be corrupted, while 3.29 0x00a6 / 0x01a1 / 0x01a2 / 0x00bf / 0x01e8 ARE scrubbed!
        base_329 = [
            mk(0, 1, "C2S", b"\x00\x02", "flush", kept=True),
            mk(1, 1, "S2C", b"\x00\x04", kept=True),
            mk(2, 1, "S2C", b"\x00\x14", kept=True),
            mk(3, 2, "C2S", b"\x00\x0f", kept=True),
            mk(4, 2, "C2S", b"\x00\x0e", kept=True),
            mk(5, 2, "C2S", b"\x00\x1b\x00"),
            mk(6, 2, "S2C", b"\x00\x11"),
            mk(7, 2, "S2C", b"\x00\x27", kept=True),
            mk(8, 3, "C2S", b"\x00\x0f", kept=True),
        ]
        keep_329_f4 = mk(10, 2, "S2C", b"\x01\xf4\x00\x01\xde\xad\xbe\xef\x11\x22")
        keep_329_f6 = mk(11, 2, "S2C", b"\x01\xf6\x00\x00\x00\x00\xff\xff\x01\x02")
        keep_329_ef = mk(12, 2, "C2S", b"\x01\xef")
        keep_329_f7 = mk(13, 2, "C2S", b"\x01\xf7\x01")
        s329_owner = mk(14, 2, "S2C", b"\x00\xa6" + w("OldHost#3456"))
        s329_note = mk(15, 2, "C2S", b"\x01\xa2\x00\x00\x00\x00\x25" + w("legacy tab note") + b"\x00\x00\x07\x00\x12\x34")
        s329_inv = mk(16, 2, "S2C", make_inv_change(0x00BF, [make_item_payload(note="legacy tab note")]))
        s329_tm = mk(17, 2, "C2S", b"\x01\xe8\x00\x00\x00\x00\x09\x00\x43" + fake_jwt.encode("ascii") + b"\x00")
        recs_329 = copy.deepcopy(base_329 + [keep_329_f4, keep_329_f6, keep_329_ef, keep_329_f7, s329_owner, s329_note, s329_inv, s329_tm])
        scrub_capture.Scrubber().scrub_all(recs_329)
        by_329 = {r["seq"]: r for r in recs_329}
        for seq, orig in ((10, keep_329_f4), (11, keep_329_f6), (12, keep_329_ef), (13, keep_329_f7)):
            self.assertEqual(by_329[seq]["hex"], orig["hex"])
            self.assertNotIn("scrubbed", by_329[seq])
        self.assertTrue(all(st == "OK" for st, _ in check_capture.check(recs_329)), check_capture.check(recs_329))

        # 6. Redaction metadata bypass (kept=2 with full payload) & tampered 'scrubbed' marker on notes MUST fail check!
        bad_kept = copy.deepcopy(recs)
        spoof = copy.deepcopy(owner_ascii)
        spoof["seq"] = 99
        spoof["kept"] = 2   # fraudulent kept=2 on 15B owner packet
        bad_kept.append(spoof)
        res_kept = check_capture.check(bad_kept)
        self.assertTrue(any(st == "LEAK" and "kept/len mismatch" in t for st, t in res_kept), res_kept)
        tampered_note = copy.deepcopy(recs)
        fake_marked = copy.deepcopy(note_list_330)
        fake_marked["seq"] = 100
        fake_marked["scrubbed"] = [[2, 4]]   # marked scrubbed, but note text is still intact!
        tampered_note.append(fake_marked)
        res_note = check_capture.check(tampered_note)
        self.assertTrue(any(st == "LEAK" and "item note request" in t for st, t in res_note), res_note)

        # 7. Split-session + learned notes in text siblings + .timeline.txt hex + live Records.close() .markers.txt!
        sys.modules.setdefault("frida", types.ModuleType("frida"))
        import run
        with tempfile.TemporaryDirectory() as d:
            f1, f2 = Path(d) / "cap.jsonl", Path(d) / "cap-part2.jsonl"
            write_jsonl(f1, base_330[:8] + [owner_echo, inv_c5])
            write_jsonl(f2, [base_330[8], owner_ascii, note_list_330])
            (Path(d) / "cap.log").write_text(f"owner FakeHost#9012 note ~b/o 7 divine tok {short_jwt}\n", encoding="utf-8")
            (Path(d) / "cap.timeline.txt").write_text(
                f"0.0 S2C 0x00ac {owner_ascii['hex']}\n", encoding="utf-8"
            )
            (Path(d) / "cap.markers.txt").write_text(
                json.dumps({"marker": 1, "time": "2026-12-14T00:00:00Z", "label": f"met FakeHost#9012 note ~b/o 7 divine {short_jwt}"}) + "\n",
                encoding="utf-8",
            )
            res1 = check_capture.check_path(f1)
            self.assertTrue(any(st == "LEAK" and "unscrubbed hex payload" in t for st, t in res1), res1)
            quiet(scrub_capture.scrub_files, [f1, f2])
            self.assertTrue(all(st == "OK" for st, _ in check_capture.check_path(f1)), check_capture.check_path(f1))
            self.assertTrue(all(st == "OK" for st, _ in check_capture.check_path(f2)), check_capture.check_path(f2))
            self.assertNotIn("FakeHost", (Path(d) / "cap.log").read_text(encoding="utf-8"))
            self.assertNotIn("~b/o 7 divine", (Path(d) / "cap.log").read_text(encoding="utf-8"))
            self.assertNotIn(short_jwt, (Path(d) / "cap.log").read_text(encoding="utf-8"))
            self.assertNotIn(owner_ascii["hex"], (Path(d) / "cap.timeline.txt").read_text(encoding="utf-8"))
            self.assertNotIn("FakeHost", (Path(d) / "cap.markers.txt").read_text(encoding="utf-8"))
            self.assertNotIn("~b/o 7 divine", (Path(d) / "cap.markers.txt").read_text(encoding="utf-8"))
            # Live Records.close() must scrub .markers.txt with learned names/notes before exit
            live_base = Path(d) / "live-cap.jsonl"
            (Path(d) / "live-cap.markers.txt").write_text(
                json.dumps({"marker": 1, "time": "2026-12-14T00:00:00Z", "label": "visited FakeHost"}) + "\n",
                encoding="utf-8",
            )
            lr = run.Records(str(live_base), scrub_capture.Scrubber(), threading.Lock())
            owner_raw = bytes.fromhex(owner_ascii["hex"])
            lr.write({"records": [{"seq": 1, "t": 0, "conn": 2, "dir": "S2C", "len": len(owner_raw), "framed": "send"}]}, owner_raw)
            lr.close()
            self.assertNotIn("FakeHost", (Path(d) / "live-cap.markers.txt").read_text(encoding="utf-8"))

            # 8. Regression probes: 68-byte JWT in compact WStr (length byte 0x44 = 'D'), CJK U+4E00 account tag,
            # UTF-16LE tag right after opcode 0x0099, single-char '~'/'#' vs single-emoji note, real capture_decode
            # timeline format, live 3.29 Records.begin() header selection, and short kept=2 rejection.
            jwt68 = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0MTIzNDUifQ.c2lnbmF0dXJlMTIzNDU2"
            self.assertEqual(len(jwt68), 68)   # 0x0044 -> low length byte is ASCII 'D'
            jwt68_rec = mk(60, 2, "S2C", b"\x00\x98" + w(jwt68))
            cjk_tag_le = mk(61, 2, "S2C", b"\x00\x98" + "玩家一#4321".encode("utf-16-le"))
            cjk_tag_be = mk(62, 2, "S2C", b"\x00\x98" + "玩家一#4321".encode("utf-16-be"))
            op99_cyr = mk(63, 2, "S2C", b"\x00\x99" + "Игрок#4321".encode("utf-16-le"))
            tilde_note = mk(64, 2, "C2S", b"\x01\xae\x00\x00\x00\x01\x00\x00\x00\x04" + w("~"))
            hash_note = mk(65, 2, "C2S", b"\x01\xae\x00\x00\x00\x01\x00\x00\x00\x05" + w("#"))
            emoji_only = mk(66, 2, "C2S", b"\x01\xae\x00\x00\x00\x01\x00\x00\x00\x06" + w("🔥"))
            tick_th = mk(67, 2, "C2S", b"\x00\x1b\x7e\x23\x01\x02\x03")   # contains '~' & '#': MUST stay untouched!
            emoji_echo = mk(68, 2, "S2C", b"\x00\x98" + "🔥".encode("utf-8") + "🔥".encode("utf-16-le")
                            + "🔥".encode("utf-16-be") + wstr_bytes("🔥"))
            probe_recs = copy.deepcopy(base_330 + [
                jwt68_rec, cjk_tag_le, cjk_tag_be, op99_cyr, tilde_note, hash_note, emoji_only, tick_th, emoji_echo,
            ])
            pre_p = check_capture.check(probe_recs)
            self.assertTrue(any(st == "LEAK" and "token pattern" in t for st, t in pre_p), pre_p)
            self.assertTrue(any(st == "LEAK" and "account tag" in t for st, t in pre_p), pre_p)
            scrub_capture.Scrubber().scrub_all(probe_recs)
            p_by = {r["seq"]: bytes.fromhex(r["hex"]) for r in probe_recs}
            # Length prefix 0x0044 preserved, 68-byte JWT blanked
            self.assertEqual(p_by[60][:4], b"\x00\x98\x00\x44")
            self.assertEqual(p_by[60][4:], b"X" * 68)
            # CJK U+4E00 tags scrubbed in both UTF-16LE and UTF-16BE
            self.assertNotIn("玩家一".encode("utf-16-le"), p_by[61])
            self.assertNotIn("玩家一".encode("utf-16-be"), p_by[62])
            # Opcode 0x0099 preserved intact right before UTF-16LE Cyrillic tag
            self.assertEqual(p_by[63][:2], b"\x00\x99")
            self.assertNotIn("Игрок".encode("utf-16-le"), p_by[63])
            # Single-char '~' and '#' did NOT corrupt 7-byte tick
            self.assertEqual(p_by[67], bytes.fromhex(tick_th["hex"]))
            # Single-emoji note scrubbed in all 4 binary encodings AND marker labels
            for enc in ("🔥".encode("utf-8"), "🔥".encode("utf-16-le"), "🔥".encode("utf-16-be"), wstr_bytes("🔥")):
                self.assertNotIn(enc, p_by[68])
            self.assertNotIn("🔥", scrub_capture.scrub_markers(
                json.dumps({"marker": 1, "time": "2026-12-14T00:00:00Z", "label": "seen 🔥 here"}) + "\n",
                set(), {"🔥"},
            ))
            self.assertTrue(all(st == "OK" for st, _ in check_capture.check(probe_recs)), check_capture.check(probe_recs))
            # Short kept=2 (0-byte or 1-byte) MUST fail check_capture
            bad_short = copy.deepcopy(probe_recs)
            bad_short.append({"seq": 98, "t": 98, "conn": 2, "dir": "C2S", "len": 10, "hex": "00", "framed": "send", "kept": 2})
            self.assertTrue(any(st == "LEAK" and "kept/len mismatch" in t for st, t in check_capture.check(bad_short)))
            # Real capture_decode.py timeline format: opaque Trade Market body, short note, odd-byte truncated 0x00c5
            # note (--head 43 leaving byte 0x5a of 'Z') and nested Base 0x40 skin note (--head 59) caught & scrubbed,
            # while clean note-free truncated 0x00c5 passes check_capture without false positive.
            clean_c5 = make_inv_change(0x00C5, [make_item_payload(note=None)])
            z_c5 = make_inv_change(0x00C5, [make_item_payload(note="Z")])
            skin_1c_c5 = make_inv_change(0x00C5, [make_item_payload(note=None, nested_skin=make_item_payload(note="1c"))])
            tl_path = Path(d) / "tlcap.jsonl"
            write_jsonl(tl_path, copy.deepcopy(probe_recs))
            tl_txt = Path(d) / "tlcap.timeline.txt"
            tl_txt.write_text(
                f"    1.000 #2i S>C 0x01ee     25   0000000003deadbeefcafe\n"
                f"    1.100 #2i C>S 0x01ae     14   000000010000000200023163\n"
                f"    1.200 #2i S>C 0x00c5    100   {clean_c5[2:20].hex()}…\n"
                f"    1.300 #2i S>C 0x00c5    100   {z_c5[2:45].hex()}…\n"
                f"    1.400 #2i S>C 0x00c5    100   {skin_1c_c5[2:61].hex()}…\n",
                encoding="utf-8",
            )
            tl_pre = check_capture.check_path(tl_path)
            self.assertTrue(any(st == "LEAK" and "unscrubbed hex payload" in t for st, t in tl_pre), tl_pre)
            # Also verify odd-byte truncated --head 43 alone and nested skin --head 59 alone each fail check_capture!
            for single_line in (
                f"    1.300 #2i S>C 0x00c5    100   {z_c5[2:45].hex()}…\n",
                f"    1.400 #2i S>C 0x00c5    100   {skin_1c_c5[2:61].hex()}…\n",
            ):
                tl_txt.write_text(single_line, encoding="utf-8")
                self.assertTrue(any(st == "LEAK" and "unscrubbed hex payload" in t for st, t in check_capture.check_path(tl_path)))
            tl_txt.write_text(
                f"    1.000 #2i S>C 0x01ee     25   0000000003deadbeefcafe\n"
                f"    1.100 #2i C>S 0x01ae     14   000000010000000200023163\n"
                f"    1.200 #2i S>C 0x00c5    100   {clean_c5[2:20].hex()}…\n"
                f"    1.300 #2i S>C 0x00c5    100   {z_c5[2:45].hex()}…\n"
                f"    1.400 #2i S>C 0x00c5    100   {skin_1c_c5[2:61].hex()}…\n",
                encoding="utf-8",
            )
            quiet(scrub_capture.scrub_files, [tl_path])
            tl_post = check_capture.check_path(tl_path)
            self.assertTrue(all(st == "OK" for st, _ in tl_post), tl_post)
            tl_after = tl_txt.read_text(encoding="utf-8")
            self.assertNotIn("deadbeef", tl_after)
            self.assertNotIn("3163", tl_after)
            self.assertNotIn("010000005a", tl_after)
            self.assertNotIn("31006300", tl_after)
            # Live Records.begin() with explicit 3.29 header sets protocol='3.29' before any login packet
            live_329 = Path(d) / "live329.jsonl"
            s329 = scrub_capture.Scrubber()
            lr329 = run.Records(str(live_329), s329, threading.Lock())
            lr329.begin({"game_version": "3.29.3d", "exe": "Game.exe"})
            self.assertEqual(s329.protocol, "3.29")
            raw_f6 = bytes.fromhex(keep_329_f6["hex"])
            raw_e0 = b"\x01\xe0\x00\x00\x00\x00\x01secret"
            lr329.write({"records": [{"seq": 1, "t": 0, "conn": 2, "dir": "S2C", "len": len(raw_f6), "framed": "send"},
                                     {"seq": 2, "t": 1, "conn": 2, "dir": "C2S", "len": len(raw_e0), "framed": "send"}]},
                        raw_f6 + raw_e0)
            lr329.close()
            live_recs = scrub_capture.read(live_329)
            self.assertEqual(live_recs[0]["hex"], raw_f6.hex())
            self.assertEqual(bytes.fromhex(live_recs[1]["hex"])[:7], raw_e0[:7])
            self.assertEqual(bytes.fromhex(live_recs[1]["hex"])[7:], bytes(len(raw_e0) - 7))

    def test_review_hardening_regressions(self):
        # Regressions covering strict vs lenient wstr, 2-char ASCII guild/handle safety, UTF-16BE/LE/ASCII tokens
        # after ASCII-range opcodes, compact WStr length-byte preservation in account tag scanning, public stash tab
        # ~b/o compatibility, --head 32 truncated scrubbed timelines, hex-name timeline ordering & discriminator hygiene.
        import capture_summary

        # 1. wstr(strict=True) fails closed on surrogates & >0x10FFFF; wstr(strict=False) & capture_summary.area() skip them
        bad_hi = b"\x00\x01\xc0\xff\xff\xff\xff"
        bad_surr = b"\x00\x01\x80\x00\xd8"
        self.assertIsNone(scrub_capture.wstr(bad_hi, 0))
        self.assertIsNone(scrub_capture.wstr(bad_surr, 0))
        self.assertEqual(scrub_capture.wstr(bad_hi, 0, strict=False), (2, 7, "\ufffd"))
        area_hi = b"\x00\x1d\x00\x00\x00\x15\x56\x78" + bad_hi + bytes(11) + bytes([77]) + b"\x00\x00"
        self.assertEqual(capture_summary.area(area_hi), {"instance": "0x00000015", "area_hash": "0x5678", "level": 77})

        # 2. 2-char ASCII guild tags ("FF", "GG", "EU", "NA") & 2-char handle split from "Ed#1234" must NOT corrupt
        #    binary ticks or .timeline.txt hex, while "Ed#1234" itself and 2-char Unicode ("Иг", "玩家", "éa") still scrub.
        s = scrub_capture.Scrubber()
        for short_tag in ("FF", "GG", "EU", "NA", "Ed#1234", "---", '","'):
            s.learn(short_tag)
        self.assertNotIn("FF", s.names)
        self.assertNotIn("Ed", s.names)
        self.assertNotIn("---", s.names)
        self.assertNotIn('","', s.names)
        self.assertIn("Ed#1234", s.names)
        tick = rec(1, 2, "C2S", b"\x00\x1b\x00\x46\x46\x00\x01")
        s.scrub(tick)
        self.assertEqual(tick["hex"], "001b0046460001")
        self.assertNotIn("scrubbed", tick)
        self.assertEqual(scrub_capture.scrub_text("00ffffffff00", s.names), "00ffffffff00")
        self.assertEqual(scrub_capture.scrub_text("00ffffffff00", {"FF"}), "00ffffffff00")   # direct text_hits guard
        # 2-char Unicode names & Turkish İ case-folding offset preservation
        for uni_short in ("Иг", "玩家", "éa"):
            s.learn(uni_short)
            self.assertIn(uni_short, s.names)
        self.assertEqual(scrub_capture.scrub_text("İstanbul Иг ok", s.names), "İstanbul XX ok")

        # 3. find_token_spans() after ASCII-range opcodes (UTF-16BE \x00A, UTF-16LE A\x00, ASCII AB + 2B prefix)
        tok_3x12 = "abcdefghijkl.mnopqrstuvwx.yz0123456789"
        short_jwt = "eyJhbGciOiJIUzI1NiJ9.e30.c2lnMTIzNDU"
        for opcode, payload, want_rep in (
            (b"\x00A", tok_3x12.encode("utf-16-be"), b"\x00X" * len(tok_3x12)),
            (b"\x00A", short_jwt.encode("utf-16-be"), b"\x00X" * len(short_jwt)),
            (b"A\x00", tok_3x12.encode("utf-16-le"), b"X\x00" * len(tok_3x12)),
            (b"AB", b"12" + short_jwt.encode("ascii"), b"12" + b"X" * len(short_jwt)),
        ):
            pkt = opcode + payload
            spans = scrub_capture.find_token_spans(pkt, min_offset=2)
            self.assertTrue(spans, (opcode, payload[:12]))
            r = rec(10, 2, "S2C", pkt)
            scrub_capture.Scrubber().scrub(r)
            out = bytes.fromhex(r["hex"])
            self.assertEqual(out[:2], opcode)
            self.assertEqual(out[2:], want_rep)
            # check_capture independently flags the unscrubbed packet and accepts the scrubbed packet
            base_min = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 1, "S2C", b"\x00\x04", kept=True),
                        rec(2, 1, "S2C", b"\x00\x16", kept=True), rec(3, 2, "C2S", b"\x00\x0f", kept=True),
                        rec(4, 2, "C2S", b"\x00\x0e", kept=True), rec(5, 2, "C2S", b"\x00\x1b\x00"),
                        rec(6, 2, "S2C", b"\x00\x11"), rec(7, 2, "S2C", b"\x00\x27", kept=True),
                        rec(8, 3, "C2S", b"\x00\x0f", kept=True)]
            pre = check_capture.check(base_min + [rec(10, 2, "S2C", pkt)])
            self.assertTrue(any(st == "LEAK" and "token pattern" in t for st, t in pre), pre)
            post = check_capture.check(base_min + [r])
            self.assertTrue(all(st == "OK" for st, _ in post), post)
        # Empty / 1-byte input to _utf16_ascii_view never raises
        self.assertEqual(scrub_capture._utf16_ascii_view(b"", 1, le=True), b"")
        self.assertEqual(scrub_capture._utf16_ascii_view(b"a", 1, le=True), b"")

        # 4. find_account_tag_spans() preserves compact WStr length low byte in [\w-] (e.g. 0x0030 '0') for both ASCII
        #    and non-ASCII handles, while still scrubbing genuine "0Host#1234", NUL-padded data, and 256-char 0x0100 WStrs.
        w48_ascii = b"\x00\x99" + w("Host#1234" + " " * 39)   # len 48 = 0x0030 ('0')
        spans_a = scrub_capture.find_account_tag_spans(w48_ascii)
        self.assertEqual([(sp[0], sp[1], sp[3]) for sp in spans_a], [(4, 13, "Host#1234")])
        r_a = rec(1, 2, "S2C", w48_ascii)
        s_a = scrub_capture.Scrubber()
        s_a.scrub(r_a)
        out_a = bytes.fromhex(r_a["hex"])
        self.assertEqual(out_a[:4], b"\x00\x99\x00\x30")
        self.assertEqual(scrub_capture.wstr(out_a, 2)[2], "XXXXXXXXX" + " " * 39)
        self.assertIn("Host#1234", s_a.names)
        self.assertNotIn("0Host#1234", s_a.names)

        w48_uni = b"\x00\x99" + w("Игрок#1234" + " " * 38)   # len 48 = 0x0030 ('0')
        r_u = rec(2, 2, "S2C", w48_uni)
        s_u = scrub_capture.Scrubber()
        s_u.scrub(r_u)
        out_u = bytes.fromhex(r_u["hex"])
        self.assertEqual(out_u[:4], b"\x00\x99\x00\x30")
        self.assertEqual(scrub_capture.wstr(out_u, 2)[2], "X" * 10 + " " * 38)
        self.assertIn("Игрок#1234", s_u.names)

        # Length 128 = 0x0080 before ASCII "Host#1234" must NOT misread 0x80 'H' 'o' as a compact WStr BMP scalar
        w128_ascii = b"\x00\x99" + w("Host#1234" + " " * 119)
        r_128 = rec(3, 2, "S2C", w128_ascii)
        s_128 = scrub_capture.Scrubber()
        s_128.scrub(r_128)
        out_128 = bytes.fromhex(r_128["hex"])
        self.assertEqual(out_128[:4], b"\x00\x99\x00\x80")
        self.assertEqual(scrub_capture.wstr(out_128, 2)[2], "XXXXXXXXX" + " " * 119)
        self.assertEqual(s_128.names, {"Host#1234", "Host"})

        # Real "0Host#1234" after NUL (no valid printable 48-char WStr) and 256-char 0x0100 WStr with "AHost#1234"
        for raw_pkt, want_tag in (
            (b"\x00\x99\x000Host#1234", "0Host#1234"),
            (b"\x00\x99\x000Host#1234" + bytes(60), "0Host#1234"),
            (b"\x00\x99" + w("AHost#1234" + " " * 246), "AHost#1234"),
        ):
            spans_r = scrub_capture.find_account_tag_spans(raw_pkt)
            self.assertEqual([sp[3] for sp in spans_r], [want_tag], want_tag)

        # Global chat prefix "#FakeHost#1234" caught; chained "Foo#1234#5678" does NOT falsely learn "1234"
        self.assertEqual(scrub_capture.scrub_text("[global] #FakeHost#1234: hi", set()), "[global] #XXXXXXXXXXXXX: hi")
        self.assertEqual([sp[3] for sp in scrub_capture.find_account_tag_spans(b"\x00\x99#FakeHost#1234")], ["FakeHost#1234"])
        self.assertEqual([sp[3] for sp in scrub_capture.find_account_tag_spans(b"\x00\x99Foo#1234#5678")], ["Foo#1234"])

        # 5. Public stash tab S2C 0x013e named "~b/o 5 chaos" is kept on purpose without unfixable LEAK
        base_ok = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 1, "S2C", b"\x00\x04", kept=True),
                   rec(2, 1, "S2C", b"\x00\x16", kept=True), rec(3, 2, "C2S", b"\x00\x0f", kept=True),
                   rec(4, 2, "C2S", b"\x00\x0e", kept=True), rec(5, 2, "C2S", b"\x00\x1b\x00"),
                   rec(6, 2, "S2C", b"\x00\x11"), rec(7, 2, "S2C", b"\x00\x27", kept=True),
                   rec(8, 3, "C2S", b"\x00\x0f", kept=True)]
        stash_tab = rec(10, 2, "S2C", b"\x01\x3e\x01\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x02" + w("~b/o 5 chaos"))
        stash_recs = copy.deepcopy(base_ok + [stash_tab])
        self.assertFalse(any(scrub_capture.Scrubber().scrub_all(stash_recs).values()))
        self.assertTrue(all(st == "OK" for st, _ in check_capture.check(stash_recs)), check_capture.check(stash_recs))

        # 6. Scrubbed long notes/owners decoded by capture_decode.py (--head 32) produce truncated '…' lines that PASS
        #    check_capture and stay idempotent under scrub_capture, while unscrubbed truncated lines fail check_capture.
        long_list = rec(10, 2, "C2S", b"\x01\xaf\x00\x00\x00\x00\x24" + w("~b/o 150 divine orbs please") + b"\x00\x00\x07\x00\x12\x34")
        long_note = rec(11, 2, "C2S", b"\x01\xae\x00\x00\x00\x01\x00\x00\x00\x02" + w("a very long custom item note for testing"))
        long_owner = rec(12, 2, "S2C", b"\x00\xac" + w("ИгрокДлинноеИмя#9012"))
        # 7. Hex-shaped learned name ("Cafe") must NOT break TIMELINE_LINE before Trade Market payload zeroing;
        #    handle-only learned name ("SoloName") must NOT leave "#9012" behind in .timeline.txt hex columns.
        char_cafe = rec(13, 1, "S2C", b"\x00\x17\x02" + w("Cafe") + w("Standard") + bytes(14)
                        + w("SoloName") + w("Standard") + bytes(14) + b"\x00\x18\x00\x00")
        with tempfile.TemporaryDirectory() as d:
            cap = Path(d) / "cap.jsonl"
            all_r = copy.deepcopy(base_ok + [long_list, long_note, long_owner, char_cafe])
            write_jsonl(cap, all_r)
            quiet(scrub_capture.scrub_files, [cap])
            # Decode with real capture_decode.py (--head 32 default -> truncates long_list, long_note, long_owner with '…')
            run_dec = subprocess.run([sys.executable, str(SCRIPTS / "capture_decode.py"), str(cap)],
                                     capture_output=True, text=True)
            self.assertEqual(run_dec.returncode, 0, run_dec.stderr)
            tl_file = Path(d) / "cap.timeline.txt"
            tl_text = tl_file.read_text(encoding="utf-8")
            self.assertIn("…", tl_text)
            post_dec = check_capture.check_path(cap)
            self.assertTrue(all(st == "OK" for st, _ in post_dec), post_dec)
            # Re-running scrub_files after capture_decode is idempotent on truncated scrubbed lines
            self.assertFalse(any(scrub_capture.scrub_files([cap]).values()))
            # Inject unscrubbed Trade Market line containing "cafe" hex + SoloName#9012 hex + unscrubbed truncated 0x01af
            tl_file.write_text(
                tl_text
                + "    9.000 #2i S>C 0x01ee     25   0000000003deadbeefcafe\n"
                + f"    9.100 #2i S>C 0x0099     20   {b'SoloName#9012'.hex()}\n"
                + f"    9.200 #2i C>S 0x01af     40   {bytes.fromhex(long_list['hex'])[2:34].hex()}…\n",
                encoding="utf-8",
            )
            self.assertTrue(any(st == "LEAK" for st, _ in check_capture.check_path(cap)))
            s_live = scrub_capture.Scrubber()
            s_live.learn("Cafe")
            s_live.learn("SoloName")
            quiet(scrub_capture.scrub_files, [cap], s_live)
            cleaned_tl = tl_file.read_text(encoding="utf-8")
            self.assertNotIn("deadbeef", cleaned_tl)
            self.assertNotIn(b"#9012".hex(), cleaned_tl)
            self.assertTrue(all(st == "OK" for st, _ in check_capture.check_path(cap)), check_capture.check_path(cap))


class Parts(unittest.TestCase):
    """run.py --rotate-file: one session in several part files (<base>.jsonl, <base>-part2.jsonl, ...)."""

    def test_rotation_fake_stream(self):
        sys.modules.setdefault("frida", types.ModuleType("frida"))   # run.py imports it; Records doesn't use it
        import run
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "capture-x.jsonl"
            records = run.Records(str(base), scrub_capture.Scrubber(), threading.Lock())
            self.assertEqual(records.rotate(), {"rotated": None, "reason": "nothing recorded in this part yet"})

            def batch(*recs):   # as record-all.js sends one: metadata in the payload, the bytes back to back in data
                meta = [{k: v for k, v in r.items() if k != "hex"} for r in recs]
                records.write({"type": "records", "records": meta},
                              b"".join(bytes.fromhex(r["hex"])[:r.get("kept", r["len"])] for r in recs))

            seq = iter(range(10 ** 6))
            # part 1: login (its opener redacted, a raw S2C mentioning a name only learned in part 3), instance opens
            batch(rec(next(seq), 1, "C2S", b"\x00\x02" + bytes(8), "flush", kept=True),
                  rec(next(seq), 2, "C2S", b"\x00\x0f" + bytes(8), kept=True),
                  rec(next(seq), 2, "S2C", b"\x00\x99" + "Late_Name".encode("utf-16-le")))
            stop = threading.Event()

            def stream():   # a fake message stream on another thread, as Frida's callbacks
                while not stop.is_set():
                    batch(*[rec(next(seq), 2, "S2C", b"\x01\x23\x45") for _ in range(5)])

            t = threading.Thread(target=stream)
            t.start()
            r2 = records.rotate()
            r3 = records.rotate()
            stop.set()
            t.join()
            self.assertEqual((r2["rotated"], r2["records"], r2["finished"]), (2, "capture-x-part2.jsonl", "capture-x.jsonl"))
            self.assertEqual((r3["rotated"], r3["records"]), (3, "capture-x-part3.jsonl"))
            # part 3: a chat line from Late_Name: learned here, blanked in part 1 by the final pass
            batch(rec(next(seq), 2, "S2C", b"\x00\x17" + w("Late_Name") + w("hi") + w("") + bytes(4)))
            records.close()
            parts = scrub_capture.session_parts(base)
            self.assertEqual([p.name for p in parts], ["capture-x.jsonl", "capture-x-part2.jsonl", "capture-x-part3.jsonl"])
            seqs = [[r["seq"] for r in scrub_capture.read(p)] for p in parts]
            flat = [s for ss in seqs for s in ss]
            self.assertEqual(flat, list(range(len(flat))))   # none lost, none twice, parts in order
            self.assertEqual(len(flat), next(seq))
            self.assertEqual(r2["count"], len(seqs[0]))
            text = "".join(p.read_text(encoding="utf-8") for p in parts)
            self.assertNotIn("Late_Name".encode("utf-16-le").hex(), text)
            # an empty last part is removed at close
            records = run.Records(str(Path(d) / "capture-y.jsonl"), None, threading.Lock())
            batch(rec(0, 1, "S2C", b"\x00\x01"))
            records.rotate()
            records.close()
            self.assertEqual([p.name for p in scrub_capture.session_parts(Path(d) / "capture-y.jsonl")], ["capture-y.jsonl"])

    def test_scrub_and_check_across_parts(self):
        p1 = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True),
              rec(1, 1, "S2C", b"\x00\x04", kept=True),
              rec(2, 1, "S2C", b"\x00\x16", kept=True),
              rec(3, 2, "C2S", b"\x00\x0f", kept=True), rec(4, 2, "C2S", b"\x00\x0e", kept=True),
              rec(5, 2, "S2C", b"\x00\x99" + "Hero_One".encode("utf-16-le")),
              rec(6, 2, "C2S", b"\x01\x00\xbb")]
        # part 2 starts mid-session: no login, and a character list on the login connection opened in part 1
        p2 = [rec(7, 2, "S2C", b"\x12\x34\xaa"), rec(8, 2, "C2S", b"\x01\x00\xbb"),
              rec(9, 1, "S2C", b"\x00\x15\x01" + w("Hero_One") + w("Standard") + bytes(14) + b"\x00\x18\x00\x00"),
              rec(10, 2, "S2C", b"\x00\x27", kept=True), rec(11, 3, "C2S", b"\x00\x0f", kept=True)]
        with tempfile.TemporaryDirectory() as d:
            f1, f2 = Path(d) / "capture-z.jsonl", Path(d) / "capture-z-part2.jsonl"
            write_jsonl(f1, p1)
            write_jsonl(f2, p2)
            # checker, before scrubbing: part 2 leaks the name (a LEAK in part 2 only), part 1 leaks it via part 2's name
            ctx1, ctx2 = scrub_capture.read(f2), scrub_capture.read(f1)
            res2 = check_capture.check(scrub_capture.read(f2), None, ctx2)
            self.assertTrue(any(s == "LEAK" and "(character list)" in t for s, t in res2), res2)
            res1 = check_capture.check(scrub_capture.read(f1), None, ctx1)
            self.assertTrue(any(s == "LEAK" and "(names)" in t for s, t in res1), res1)
            # by path: the other part is streamed as slim context, its names still count
            run = subprocess.run([sys.executable, str(Path(check_capture.__file__)), str(f1)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
            self.assertIn("(names)", run.stdout)
            self.assertIn("(12 in the session)", run.stdout)
            quiet(scrub_capture.scrub_file, f2)   # one part: the other part is read as context (kinds), not written
            self.assertEqual(scrub_capture.read(f1), p1)
            after2 = bytes.fromhex(scrub_capture.read(f2)[2]["hex"])
            self.assertIn(b"Standard", after2)   # parsed as the login character list, not as a chat line
            self.assertNotIn(b"Hero_One", after2)
            write_jsonl(f2, p2)   # names are learned from unscrubbed records only (run.py keeps them in memory)
            quiet(scrub_capture.scrub_files, [f1, f2])
            self.assertNotIn("Hero_One".encode("utf-16-le").hex(), f1.read_text(encoding="utf-8"))
            # checker on a part without the login: every check OK with the session as context
            res2 = check_capture.check(scrub_capture.read(f2), None, scrub_capture.read(f1))
            self.assertTrue(all(s == "OK" for s, _ in res2), res2)
            self.assertIn(("OK", "5 messages recorded in this part (12 in the session)"), res2)
            res1 = check_capture.check(scrub_capture.read(f1), None, scrub_capture.read(f2))
            self.assertTrue(all(s == "OK" for s, _ in res1), res1)
            # a ticket left unredacted on part 1's login connection, recorded in part 2: a LEAK in part 2 only
            leak = scrub_capture.read(f2) + [rec(12, 1, "S2C", b"\x00\x16\xff")]
            self.assertTrue(any(s == "LEAK" and "0x0016" in t
                                for s, t in check_capture.check(leak, None, scrub_capture.read(f1))))
            self.assertFalse(any(s == "LEAK" for s, _ in check_capture.check(scrub_capture.read(f1), None, leak)))
            # by path (as the launcher calls it), the other parts of the session are found and used as context
            run = subprocess.run([sys.executable, str(Path(check_capture.__file__)), str(f2)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("in the session", run.stdout)
            # without the session, part 2 has no login: WAIT, never a false OK
            alone = check_capture.check(scrub_capture.read(f2))
            self.assertIn(("WAIT", "no login connection yet (log in)"), alone)


class Samples(unittest.TestCase):
    """run.py --samples K: per part, the first K records of each (connection kind, direction, id); openers always."""

    def test_samples(self):
        sys.modules.setdefault("frida", types.ModuleType("frida"))
        import run
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "capture-s.jsonl"
            records = run.Records(str(base), scrub_capture.Scrubber(), threading.Lock(), samples=2)

            def batch(*recs):
                meta = [{k: v for k, v in r.items() if k != "hex"} for r in recs]
                records.write({"type": "records", "records": meta},
                              b"".join(bytes.fromhex(r["hex"])[:r.get("kept", r["len"])] for r in recs))

            seq = iter(range(1000))
            batch(rec(next(seq), 1, "C2S", b"\x00\x02" + bytes(4), "flush", kept=True),   # login opener
                  # the opener counts as one of its id's K: 1 more kept, 1 dropped
                  *[rec(next(seq), 1, "C2S", b"\x00\x02" + bytes(4), "flush", kept=True) for _ in range(2)],
                  *[rec(next(seq), 1, "S2C", b"\x00\x05\x01") for _ in range(4)],          # login 0x0005 x4
                  rec(next(seq), 2, "C2S", b"\x00\x0f" + bytes(4), kept=True),            # instance opener
                  *[rec(next(seq), 2, "S2C", b"\x00\x05\x02") for _ in range(3)],          # instance 0x0005: another kind
                  *[rec(next(seq), 2, "C2S", b"\x01\x00\xbb") for _ in range(3)],
                  # the name is scrubbed everywhere, here in a record the scrubber learned nothing from
                  rec(next(seq), 2, "S2C", b"\x00\x99" + "Sample_Name".encode("utf-16-le")),
                  # past K, a chat line is kept only if it taught the scrubber a name (so the files alone still
                  # teach scrub_capture.py and check_capture.py every name): the third is kept, the fourth dropped
                  *[rec(next(seq), 2, "S2C", b"\x00\x17" + w(n) + w("hi") + w("") + bytes(4))
                    for n in ("Other_One", "Other_Two", "Sample_Name", "Other_One")])
            r2 = records.rotate()
            self.assertEqual(r2["count"], 2 + 2 + 1 + 2 + 2 + 1 + 3)
            self.assertEqual(r2["dropped"], 1 + 2 + 1 + 1 + 1)
            batch(*[rec(next(seq), 2, "S2C", b"\x00\x05\x02") for _ in range(3)],   # a new part: counts start again
                  *[rec(next(seq), 2, "S2C", b"\x00\x27", kept=True) for _ in range(4)],   # zone changes: all kept
                  *[rec(next(seq), 2, "S2C", b"\x00\x1d\x00\x00\x00\x01\x12\x34\x00\x00") for _ in range(4)])
            records.close()
            p1, p2 = scrub_capture.session_parts(base)
            ids = [(r["conn"], r["dir"], r["hex"][:4]) for r in scrub_capture.read(p1)]
            self.assertEqual(ids.count((1, "S2C", "0005")), 2)
            self.assertEqual(ids.count((2, "S2C", "0005")), 2)
            self.assertIn((2, "C2S", "000f"), ids)
            self.assertEqual(ids.count((1, "C2S", "0002")), 2)
            self.assertEqual(ids.count((2, "S2C", "0017")), 3)
            self.assertEqual(len(scrub_capture.read(p2)), 2 + 4 + 4)
            self.assertNotIn("Sample_Name".encode("utf-16-le").hex(), p1.read_text(encoding="utf-8"))

    def test_samples_needs_records(self):
        run = subprocess.run([sys.executable, str(SCRIPTS / "frida/run.py"), "1", "x.js", "--samples", "3"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("--samples needs --records", run.stderr)


class FakeObs(threading.Thread):
    """A tiny obs-websocket v5 server: upgrade, Hello (with a password challenge), Identify, a few requests."""

    def __init__(self, password="pw", chapters=True, active=False):
        super().__init__(daemon=True)
        import socket
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self.password, self.chapters, self.active = password, chapters, active
        self.calls = []

    def frame(self, conn, obj, op=1):
        data = json.dumps(obj).encode() if op == 1 else obj
        n = len(data)
        conn.sendall(bytes([0x80 | op]) + (bytes([n]) if n < 126 else bytes([126]) + n.to_bytes(2, "big")) + data)

    def read(self, conn):
        def get(n):
            out = b""
            while len(out) < n:
                got = conn.recv(n - len(out))
                if not got:
                    raise ConnectionError("client closed")
                out += got
            return out
        b0, b1 = get(2)
        n = b1 & 0x7F
        n = int.from_bytes(get(2), "big") if n == 126 else int.from_bytes(get(8), "big") if n == 127 else n
        assert b1 & 0x80, "client frames must be masked"
        mask = get(4)
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(get(n)))
        if b0 & 0x0F == 10:
            self.pongs = getattr(self, "pongs", 0) + 1
            return None
        return json.loads(data)

    def run(self):
        import base64
        import hashlib
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            with conn:
                head = b""
                while b"\r\n\r\n" not in head:
                    head += conn.recv(1024)
                key = next(x.split(":", 1)[1].strip() for x in head.decode().split("\r\n") if x.lower().startswith("sec-websocket-key"))
                acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                             f"Sec-WebSocket-Accept: {acc}\r\n\r\n".encode())
                salt, challenge = "s4lt", "ch4llenge"
                self.frame(conn, {"op": 0, "d": {"obsWebSocketVersion": "5.5.0", "rpcVersion": 1,
                                                 "authentication": {"salt": salt, "challenge": challenge}}})
                ident = self.read(conn)
                secret = base64.b64encode(hashlib.sha256((self.password + salt).encode()).digest()).decode()
                want = base64.b64encode(hashlib.sha256((secret + challenge).encode()).digest()).decode()
                if ident["d"].get("authentication") != want:
                    self.frame(conn, (4009).to_bytes(2, "big"), op=8)
                    continue
                self.frame(conn, {"op": 2, "d": {"negotiatedRpcVersion": 1}})
                self.frame(conn, b"hi", op=9)   # a ping: the client must answer and go on
                try:
                    while True:
                        req = self.read(conn)
                        if req is None:   # the pong
                            continue
                        self.reply(conn, req["d"])
                except (ConnectionError, OSError, ValueError, json.JSONDecodeError):
                    pass

    def reply(self, conn, d):
        kind = d["requestType"]
        self.calls.append(kind)
        ok, data = True, {}
        if kind == "GetRecordStatus" and self.active and getattr(self, "fail_status_after_start", False):
            raise ConnectionError("dropped")   # the server goes away mid-command
        if kind == "GetRecordStatus":
            data = {"outputActive": self.active, "outputDuration": 1500 if self.active else 0,
                    "outputTimecode": "00:00:01.500" if self.active else "00:00:00.000"}
        elif kind == "StartRecord":
            self.active = True
        elif kind == "StopRecord":
            self.active = False
            data = {"outputPath": "C:\\Users\\someone\\Videos\\2026-12-09 15-00-00.mp4"}
        elif kind == "CreateRecordChapter":
            ok = self.chapters
        self.frame(conn, {"op": 7, "d": {"requestType": kind, "requestId": d["requestId"], "responseData": data,
                                         "requestStatus": {"result": ok, "code": 100 if ok else 702,
                                                           "comment": None if ok else "not supported"}}})


class Obs(unittest.TestCase):
    """obs_sync.py against a fake obs-websocket server."""

    def setUp(self):
        import obs_sync
        self.obs = obs_sync
        self.env = unittest.mock.patch.dict(os.environ, {k: "" for k in
                                                         ("OBS_WEBSOCKET_PASSWORD", "OBS_WEBSOCKET_PORT", "OBS_WEBSOCKET_HOST")})
        self.env.start()
        self.addCleanup(self.env.stop)

    def config(self, d, port, password="pw"):
        cfg = Path(d) / "obs.json"
        cfg.write_text(json.dumps({"port": port, "password": password}), encoding="utf-8")
        return cfg

    def test_start_marker_stop(self):
        srv = FakeObs()
        srv.start()
        self.addCleanup(srv.srv.close)
        with tempfile.TemporaryDirectory() as d:
            base, cfg = str(Path(d) / "capture-o"), self.config(d, srv.port)
            self.assertEqual(self.obs.run("start", base, config=cfg), ("OBS: recording started", 0))
            text, code = self.obs.run("marker", base, "part 2", config=cfg)
            self.assertEqual(code, 0)
            self.assertIn("chapter 'part 2'", text)
            srv.chapters = False   # older OBS or not Hybrid MP4: the time is logged instead
            text, code = self.obs.run("marker", base, "part 3", config=cfg)
            self.assertEqual(code, 0)
            self.assertIn("logged; no chapter", text)
            self.assertEqual(self.obs.run("stop", base, config=cfg)[1], 0)
            lines = [json.loads(x) for x in Path(base + ".obs.txt").read_text(encoding="utf-8").splitlines()]
            self.assertEqual([x["obs"] for x in lines], ["start", "marker", "marker", "stop"])
            self.assertTrue(lines[0]["started"] and lines[0]["record_start"].endswith("Z"))
            self.assertEqual([x.get("chapter") for x in lines[1:3]], [True, False])
            self.assertEqual(lines[3]["file"], "2026-12-09 15-00-00.mp4")   # the name only, never the folder
            self.assertNotIn("someone", Path(base + ".obs.txt").read_text(encoding="utf-8"))
            self.assertIn("StopRecord", srv.calls)
            self.assertTrue(getattr(srv, "pongs", 0))   # the server's ping was answered

    def test_error_after_start_still_lets_stop_stop(self):
        srv = FakeObs()
        srv.fail_status_after_start = True   # GetRecordStatus breaks the connection once recording
        srv.start()
        self.addCleanup(srv.srv.close)
        with tempfile.TemporaryDirectory() as d:
            base, cfg = str(Path(d) / "capture-e"), self.config(d, srv.port)
            text, code = self.obs.run("start", base, config=cfg)
            self.assertEqual(code, 1, text)
            self.assertIn("recording started, then", text)
            line = json.loads(Path(base + ".obs.txt").read_text(encoding="utf-8"))
            self.assertTrue(line["started"] and line["error"])
            srv.fail_status_after_start = False
            self.assertEqual(self.obs.run("stop", base, config=cfg), ("OBS: recording stopped (2026-12-09 15-00-00.mp4)", 0))
            self.assertFalse(srv.active)

    def test_already_recording_is_left_running(self):
        srv = FakeObs(active=True)
        srv.start()
        self.addCleanup(srv.srv.close)
        with tempfile.TemporaryDirectory() as d:
            base, cfg = str(Path(d) / "capture-a"), self.config(d, srv.port)
            text, code = self.obs.run("start", base, config=cfg)
            self.assertEqual(code, 0)
            self.assertIn("already recording", text)
            self.assertEqual(self.obs.run("stop", base, config=cfg)[1], 0)
            self.assertNotIn("StopRecord", srv.calls)
            self.assertTrue(srv.active)

    def test_no_obs_or_wrong_password(self):
        srv = FakeObs()
        srv.start()
        self.addCleanup(srv.srv.close)
        with tempfile.TemporaryDirectory() as d:
            base = str(Path(d) / "capture-n")
            text, code = self.obs.run("start", base, config=self.config(d, srv.port, "wrong"))
            self.assertEqual(code, 4, text)   # OBS is there but set up wrong: shown in yellow, not grey
            self.assertIn("password", text)
            bad = Path(d) / "bad.json"
            bad.write_text("{port: 4455", encoding="utf-8")
            text, code = self.obs.run("start", base, config=bad)
            self.assertEqual(code, 4, text)
            self.assertIn("bad settings", text)
            import socket
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            free = s.getsockname()[1]
            s.close()
            text, code = self.obs.run("start", base, config=self.config(d, free))
            self.assertEqual(code, 3)
            self.assertIn("not running", text)
            self.assertFalse(Path(base + ".obs.txt").exists())   # nothing written without OBS
            os.environ["OBS_WEBSOCKET_PASSWORD"] = "pw"   # the env var beats obs.json
            os.environ["OBS_WEBSOCKET_PORT"] = str(srv.port)
            self.assertEqual(self.obs.run("start", base, config=self.config(d, free, "wrong"))[1], 0)


class Summary(unittest.TestCase):
    """capture_summary.py: the session summary, and check_capture.py's check that it holds no personal data."""

    def test_summary(self):
        import capture_summary
        try:
            import pefile
        except ImportError:
            self.skipTest("pefile not installed")
        exe = sys.executable   # a real PE file to read hook bytes from
        pe = pefile.PE(exe, fast_load=True)
        good_first = pe.get_data(0x1000, 16).hex(" ")
        p1 = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 1, "S2C", b"\x00\x04", kept=True),
              rec(2, 1, "S2C", b"\x00\x16", kept=True), rec(3, 2, "C2S", b"\x00\x0f", kept=True),
              rec(4, 2, "C2S", b"\x00\x0e", kept=True), rec(5, 2, "S2C", b"\x12\x34\xaa"), rec(6, 2, "C2S", b"\x01\x00\xbb")]
        p2 = [rec(7, 2, "S2C", b"\x12\x34\xaa"), rec(8, 2, "S2C", b"\x00\x27", kept=True), rec(9, 3, "C2S", b"\x00\x0f", kept=True)]
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.dict(os.environ, {"USERNAME": "Tester_Q"}):
            base = Path(d) / "capture-q"
            write_jsonl(Path(f"{base}.jsonl"), p1)
            write_jsonl(Path(f"{base}-part2.jsonl"), p2)
            hooks = {"recv_commit": {"hook": "0x1000", "fields": {}, "first": good_first},
                     "send_flush": {"hook": "0x1000", "fields": {}, "first": "00 " * 15 + "00"}}
            log = [{"attached": 1, "time": "2026-12-09T10:00:00Z", "message": "listening"},
                   {"type": "send", "payload": {"type": "recorder", "t0": "2026-12-09T09:59:59.000Z",
                                                "build_link_time": "0x1", "module": "x.exe", "hooks": hooks}},
                   {"type": "error", "description": "something"},
                   {"rotated": 2, "records": "capture-q-part2.jsonl", "finished": "capture-q.jsonl", "count": 7},
                   {"detached": 1, "time": "2026-12-09T10:05:00Z"}]
            Path(f"{base}.log").write_text("".join(json.dumps(x) + "\n" for x in log), encoding="utf-8")
            # with a BOM, as record.ps1's Add-Content -Encoding utf8 writes it (part 1's label was lost, 2026-12-09)
            Path(f"{base}.parts.txt").write_text("part 1\tcapture-q.jsonl\tcard exchange\n"
                                                 "part 2\tcapture-q-part2.jsonl\tmap 2\n", encoding="utf-8-sig")
            Path(f"{base}.obs.txt").write_text(json.dumps({"obs": "start", "time": "2026-12-09T10:00:01.000Z"}) + "\n",
                                               encoding="utf-8")
            sm, text = capture_summary.write(Path(f"{base}.jsonl"), exe, 0)
            self.assertEqual((sm["recorder"]["start"], sm["recorder"]["stop"], sm["recorder"]["errors"]),
                             ("2026-12-09T10:00:00Z", "2026-12-09T10:05:00Z", 1))
            self.assertEqual([p["messages"] for p in sm["parts"]], [7, 3])
            self.assertEqual([p["label"] for p in sm["parts"]], ["card exchange", "map 2"])
            self.assertIn("'card exchange'", text)
            self.assertEqual(sm["parts"][0]["by_direction"], {"C2S": 4, "S2C": 3})
            self.assertEqual(sm["parts"][1]["by_id"]["S2C"], {"instance 0x0027": 1, "instance 0x1234": 1})
            self.assertEqual(sm["zone_changes"], [{"part": 2, "seq": 8, "t": 8, "time": "2026-12-09T09:59:59.008Z"}])
            self.assertEqual((sm["hooks"]["recv_commit"]["same_as_file"], sm["hooks"]["send_flush"]["same_as_file"]),
                             (True, False))
            self.assertEqual(sm["client"]["size"], os.path.getsize(exe))
            self.assertEqual(sm["obs"][0]["obs"], "start")
            self.assertEqual(sm["scrub"], "ok")
            self.assertEqual([p["check"] for p in sm["parts"]], ["OK", "OK"])   # session-wide checks: part 2's zone change counts
            self.assertIn("DIFFERS from the exe", text)
            # no personal data: the summary is clean for check_capture.py (it checks it with part 1)
            home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
            files = [Path(f"{base}.summary.json"), Path(f"{base}.session.txt")]
            for f in files:
                t = f.read_text(encoding="utf-8")
                if exe.lower().startswith(home.lower()):
                    self.assertIn("%USERPROFILE%", t)
                self.assertNotIn(home.lower(), t.lower())
                self.assertNotIn(home.replace("\\", "\\\\").lower(), t.lower())
            res = check_capture.check_path(Path(f"{base}.jsonl"))
            self.assertFalse([x for x in res if x[0] == "LEAK"], res)
            # a user name or home folder in a summary file is a LEAK, and scrub_capture.py removes it
            with open(files[1], "a", encoding="utf-8") as f:
                f.write(f"by tester_q from D:\\Users\\tester_q\\Videos and {home}\\Videos\n")
            res = check_capture.check_path(Path(f"{base}.jsonl"))
            self.assertTrue(any(s == "LEAK" and "home folder or user name" in t for s, t in res), res)
            quiet(scrub_capture.scrub_files, [Path(f"{base}.jsonl")])
            # the user name in a path only: as a word it may be an ordinary one ("game", "admin")
            self.assertIn("by tester_q from D:\\Users\\<user>\\Videos and %USERPROFILE%\\Videos",
                          files[1].read_text(encoding="utf-8"))
            res = check_capture.check_path(Path(f"{base}.jsonl"))
            self.assertFalse([x for x in res if x[0] == "LEAK"], res)
            # the summary is checked once written: had its own scrub missed something, the session says LEAK
            real = capture_summary.summarize
            with unittest.mock.patch.object(capture_summary.scrub_capture, "scrub_local", lambda t: t), \
                    unittest.mock.patch.object(capture_summary, "summarize",
                                               lambda *a: real(*a) | {"client": {"path": home + "\\x.exe"}}):
                sm, text = capture_summary.write(Path(f"{base}.jsonl"), exe, 0)
            self.assertEqual(sm["check"], "LEAK")
            self.assertTrue(sm["summary_check"] and "LEAK" in text)
            self.assertEqual(json.loads(files[0].read_text(encoding="utf-8"))["check"], "LEAK")


    def test_zones_and_markers(self):
        import capture_summary

        def area(inst, h, level, league="Standard"):   # S2C 0x001d: instance, hash, league, seed, 4 u8, 3 flags, level
            return (b"\x00\x1d" + inst.to_bytes(4, "big") + h.to_bytes(2, "big") + w(league) + b"\x00\x00\x00\x01"
                    + b"\x01\x05\x00\x13" + b"\x48\x05\x00" + bytes([level]) + b"\x00\x3c\x00\x00")

        def at(ms):
            return f"2026-12-09T10:00:{ms // 1000:02d}.{ms % 1000:03d}Z"

        p1 = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 1, "S2C", b"\x00\x04", kept=True),
              rec(2, 2, "C2S", b"\x00\x0f", kept=True), rec(3, 2, "S2C", area(7, 0x88ce, 0)),
              rec(4, 2, "S2C", b"\x12\x34"), rec(5, 2, "S2C", b"\x00\x27", kept=True)]
        # zone 1 (conn 2) goes on into part 2; zone 2's league holds a 4-byte (0xC0) code point
        p2 = [rec(6, 2, "S2C", b"\x12\x34"), rec(7, 3, "C2S", b"\x00\x0f", kept=True),
              rec(8, 3, "S2C", area(9, 0x02e1, 83, "Café\U0001d11e")), rec(9, 3, "S2C", b"\x12\x34"),
              rec(10, 3, "S2C", b"\x00\x17" + w("Mark_Name") + w("hi") + w("") + bytes(4))]
        # short or garbled area messages: no crash, no made-up level
        self.assertIsNone(capture_summary.area(b"\x00\x1d\x00"))
        self.assertIsNone(capture_summary.area(b"\x00\x1d" + bytes(6) + b"\x00\x05AB"))   # string past the end
        self.assertIsNone(capture_summary.area(b"\x00\x1d" + bytes(6) + b"\x00\x02\x81AB" + bytes(12)))   # bad lead byte
        self.assertIsNone(capture_summary.area(b"\x00\x1d" + bytes(6) + b"\x00\x01A" + bytes(5))["level"])   # cut off
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "capture-z"
            write_jsonl(Path(f"{base}.jsonl"), p1)
            write_jsonl(Path(f"{base}-part2.jsonl"), p2)
            log = [{"attached": 1, "time": at(0)}, {"type": "send", "payload": {"type": "recorder", "t0": at(0)}},
                   {"rotated": 2, "records": "capture-z-part2.jsonl", "finished": "capture-z.jsonl", "count": 6},
                   {"detached": 1, "time": at(20)}]
            Path(f"{base}.log").write_text("".join(json.dumps(x) + "\n" for x in log), encoding="utf-8")
            # as record.ps1 writes them (PowerShell 5: a BOM); marker 2 at seq 8 (t 8 ms), 3 before any record,
            # 4 with an unreadable time
            Path(f"{base}.markers.txt").write_text(
                json.dumps({"marker": 1, "time": at(4), "label": "box"}) + "\n"
                + json.dumps({"label": "", "time": at(8), "marker": 2}) + "\nnot json\n"
                + json.dumps({"marker": 3, "time": "2026-12-09T09:59:59.000Z", "label": ""}) + "\n"
                + json.dumps({"marker": 4, "time": "x", "label": ""}) + "\n", encoding="utf-8-sig")
            # OBS started recording 2 s before t0: video time = 2 s + t
            Path(f"{base}.obs.txt").write_text(json.dumps({"obs": "start", "record_start": "2026-12-09T09:59:58.000Z"})
                                               + "\n", encoding="utf-8")
            sm, text = capture_summary.write(Path(f"{base}.jsonl"))
            z = sm["zones"]
            self.assertEqual([(x["zone"], x["conn"], x["area_hash"], x["instance"], x["level"]) for x in z],
                             [(1, 2, "0x88ce", "0x00000007", 0), (2, 3, "0x02e1", "0x00000009", 83)])
            self.assertEqual([(x["part"], x["first_seq"], x["last_part"], x["last_seq"], x["messages"]) for x in z],
                             [(1, 3, 2, 6, 4), (2, 8, 2, 10, 3)])
            self.assertEqual([x["markers"] for x in z], [[1], [2]])
            self.assertEqual(z[1]["video"], "0:00:02.008")
            m = sm["markers"]
            self.assertEqual([(x["marker"], x["label"], x["t"], x["part"], x["seq"]) for x in m],
                             [(1, "box", 4, 1, 4), (2, "", 8, 2, 8), (3, "", -1000, None, None), (4, "", None, None, None)])
            self.assertEqual(m[0]["video"], "0:00:02.004")
            self.assertIn("zone   1 area 0x88ce level 0 conn 2  part 1-2 seq 3-6", text)
            self.assertIn("zone   2 area 0x02e1 level 83 conn 3  part 2 seq 8-10", text)
            self.assertIn("marker 1 'box'", text)
            self.assertIn("marker 3 '': at 2026-12-09T09:59:59.000Z, video 0:00:01.000\n", text)
            self.assertEqual([(x["zone"], x["time"]) for x in m][2:], [(None, "2026-12-09T09:59:59.000Z"), (None, None)])
            self.assertEqual([x["zone"] for x in m][:2], [1, 2])   # time "x": not shown
            self.assertIn("part 2 seq 8, zone 2, video", text); self.assertIn("marker 4 '': at None\n", text)
            # a name learned from the records in a label: the check says LEAK, the scrub blanks it; the same name as
            # \\u escapes in a line not in record.ps1's shape: the check sees it, the scrub removes it; also nested
            # past the parser's limit or with a 5000-digit number; other numbers are kept as written; arrays are no marker
            deep = '{"a": ' * 1000 + '"\\u004dark_Name"' + '}' * 1000
            odd = (deep + "\n" + '{"a": ' * 100000 + '"\\u004dark_Name"' + '}' * 100000 + "\n"
                   + '{"n": ' + "9" * 5000 + ', "note": "\\u004dark_Name"}\n{"x": 1e400, "n": "\\u004dark_Name"}\n[1]\n[[1]]\n[["marker", 1]]\n')
            for text in ('{"marker": 2, "note": "\\u004dark_Name"}\n', '{"marker": 3, "label": "Mark_Name", "label": "x"}\n',
                         json.dumps({"marker": 1, "time": at(4), "label": "Mark_Name"}) + "\n"
                         + '{"marker": 2, "note": "\\u004dark_Name"}\n{"marker": 3, "label": "\\u004dark_Name", "label": "x"}\n'
                         + odd):
                Path(f"{base}.markers.txt").write_text(text, encoding="utf-8")
                self.assertTrue(any(s == "LEAK" and ".markers.txt" in t
                                    for s, t in check_capture.check_path(Path(f"{base}.jsonl"))), text)
            # while recording (C, N) the markers file is not checked yet, and run.py's close leaves it to record.ps1
            self.assertFalse([x for x in check_capture.check_path(Path(f"{base}.jsonl"), recording=True)
                              if x[0] == "LEAK" and ".markers.txt" in x[1]])
            with tempfile.TemporaryDirectory() as d2:   # on copies: the scrub rewrites the records it learns names from
                for e in (".jsonl", "-part2.jsonl", ".markers.txt"):
                    shutil.copy(f"{base}{e}", Path(d2) / f"c{e}")
                quiet(lambda: scrub_capture.scrub_files([Path(d2) / "c.jsonl", Path(d2) / "c-part2.jsonl"], skip=(".markers.txt",)))
                self.assertEqual((Path(d2) / "c.markers.txt").read_text(encoding="utf-8"), text)
            scrub_capture.scrub_files([Path(f"{base}.jsonl"), Path(f"{base}-part2.jsonl")])
            lines = Path(f"{base}.markers.txt").read_text(encoding="utf-8").splitlines()
            self.assertNotIn("Mark_Name", repr([json.loads(x, object_pairs_hook=list, parse_int=str) for x in lines if x and x[0] == "{" and len(x) < 9000]))   # duplicate keys too
            self.assertFalse([x for x in lines if "Mark_Name" in scrub_capture.UNESCAPE.sub(lambda m: chr(int(m[1], 16)), x)])
            self.assertIn('{"x": 1e400, "n": "XXXXXXXXX"}', lines)   # the number kept: strict JSON still
            self.assertEqual(lines[-3:], ["[1]", "[[1]]", '[["marker", 1]]'])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual([m["marker"] for m in capture_summary.write(Path(f"{base}.jsonl"))[0]["markers"]], [1])
            self.assertFalse([x for x in check_capture.check_path(Path(f"{base}.jsonl")) if x[0] == "LEAK"])

    def test_markers_scrub_preserves_json_keys_and_zone_edge_cases(self):
        import capture_summary

        def area(inst, h, level, league="Standard"):
            return (b"\x00\x1d" + inst.to_bytes(4, "big") + h.to_bytes(2, "big") + w(league) + b"\x00\x00\x00\x01"
                    + b"\x01\x05\x00\x13" + b"\x48\x05\x00" + bytes([level]) + b"\x00\x3c\x00\x00")

        def at(ms):
            return f"2026-12-09T10:00:{ms // 1000:02d}.{ms % 1000:03d}Z"

        # Learned names that collide with JSON keys ("Mark", "Tim", "Lab") or timestamp digits ("2026")
        # must not corrupt .markers.txt, while names/local paths inside marker labels must still be caught and scrubbed.
        chars = (b"\x00\x17\x04"
                 + w("Mark") + w("Standard") + bytes(14)
                 + w("Tim") + w("Standard") + bytes(14)
                 + w("Lab") + w("Standard") + bytes(14)
                 + w("HeroNine") + w("Standard") + bytes(14) + b"\x00\x18\x00\x00")
        p1 = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 1, "S2C", chars),
              rec(2, 2, "C2S", b"\x00\x0f", kept=True), rec(3, 2, "S2C", area(1, 0x1111, 10)),
              rec(4, 2, "S2C", b"\x00\x27", kept=True),
              rec(5, 3, "C2S", b"\x00\x0f", kept=True), rec(6, 3, "S2C", area(2, 0x2222, 20)),
              # Late teardown packet on conn 2 AFTER zone 2 started: overlaps [t_start, t_end]
              rec(8, 2, "S2C", b"\x12\x34")]
        # Zone 2 continues into part 2 (multi-part zone display)
        p2 = [rec(9, 3, "S2C", b"\x12\x34")]
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "capture-m"
            write_jsonl(Path(f"{base}.jsonl"), p1)
            write_jsonl(Path(f"{base}-part2.jsonl"), p2)
            log = [{"attached": 1, "time": at(0)}, {"type": "send", "payload": {"type": "recorder", "t0": at(0)}},
                   {"detached": 1, "time": at(30)}]
            Path(f"{base}.log").write_text("".join(json.dumps(x) + "\n" for x in log), encoding="utf-8")
            home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
            Path(f"{base}.markers.txt").write_text(
                json.dumps({"marker": 1, "time": at(7), "label": f"HeroNine at {home}/box"}) + "\n"
                + json.dumps({"marker": 2, "time": at(25), "label": "quiet tail"}) + "\n", encoding="utf-8-sig")
            # Before scrub: HeroNine + local path in label must be flagged LEAK
            res = check_capture.check_path(Path(f"{base}.jsonl"))
            self.assertTrue(any(st == "LEAK" and ".markers.txt" in t for st, t in res), res)
            quiet(scrub_capture.scrub_files, [Path(f"{base}.jsonl"), Path(f"{base}-part2.jsonl")])
            # Idempotent on second pass and no false-positive LEAK from Mark/Tim/Lab on JSON keys
            second = scrub_capture.scrub_files([Path(f"{base}.jsonl"), Path(f"{base}-part2.jsonl")])
            self.assertEqual(sum(second.values()), 0, second)
            res2 = check_capture.check_path(Path(f"{base}.jsonl"))
            self.assertFalse(any(st == "LEAK" and ".markers.txt" in t for st, t in res2), res2)
            # Even with Mark/Tim/Lab actively in learned names, clean .markers.txt must not false-positive on JSON keys
            m_raw = Path(f"{base}.markers.txt").read_text(encoding="utf-8")
            live_res = check_capture.pii([], {}, texts={"capture-m.markers.txt": m_raw}, names={"Mark", "Tim", "Lab"})
            self.assertFalse(any(st == "LEAK" for st, _ in live_res), live_res)
            sm = capture_summary.summarize(Path(f"{base}.jsonl"))
            # Both markers survived scrubbing; marker 1 (t=7, during conn 2 overlap) is ONLY in zone 2,
            # and marker 2 (t=25, past last record t=9) is still in zone 2.
            self.assertEqual([m["marker"] for m in sm["markers"]], [1, 2])
            self.assertNotIn("HeroNine", sm["markers"][0]["label"])
            self.assertNotIn(home, sm["markers"][0]["label"])
            self.assertEqual([z["markers"] for z in sm["zones"]], [[], [1, 2]])
            text = capture_summary.session_text(sm)
            self.assertIn("part 1-2", text)
        # Malformed compact wide string in 0x001d returns None cleanly
        self.assertIsNone(capture_summary.area(b"\x00\x1d\x00\x00\x00\x01\x11\x11\x00\x01\x99"))
        # Marker video time works from ISO timestamp even without t0
        obs = [{"obs": "start", "record_start": "2026-12-09T09:59:58.000Z"}]
        self.assertEqual(capture_summary.video_time(obs, None, None, iso="2026-12-09T10:00:01.005Z"), "0:00:03.005")


    def test_zone_and_marker_edges(self):
        import capture_summary

        def area(inst, h, level):
            return (b"\x00\x1d" + inst.to_bytes(4, "big") + h.to_bytes(2, "big") + w("Standard") + b"\x00\x00\x00\x01"
                    + b"\x01\x05\x00\x13" + b"\x48\x05\x00" + bytes([level]) + b"\x00\x3c\x00\x00")

        def at(ms):
            return f"2026-12-09T10:00:{ms // 1000:02d}.{ms % 1000:03d}Z"

        # two area messages on one connection: two zones on conn 2;
        # seq 6 has an earlier t than seq 5 (t is not ordered across connections)
        recs = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 2, "C2S", b"\x00\x0f", kept=True),
                rec(2, 2, "S2C", area(7, 0x88ce, 0)), rec(3, 2, "S2C", b"\x12\x34"),
                rec(4, 2, "C2S", b"\x00\x0f", kept=True), rec(5, 2, "S2C", area(9, 0x02e1, 83)),
                dict(rec(6, 4, "S2C", b"\x12\x34"), t=3)]
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "capture-e"
            write_jsonl(Path(f"{base}.jsonl"), recs)
            log = [{"attached": 1, "time": at(0)}, {"type": "send", "payload": {"type": "recorder", "t0": at(0)}}]
            Path(f"{base}.log").write_text("".join(json.dumps(x) + "\n" for x in log), encoding="utf-8")
            # marker 1 with a later label line; a time without UTC offset; NaN, a string, a bool and a list are not markers
            Path(f"{base}.markers.txt").write_text(
                json.dumps({"marker": 1, "time": at(4), "label": ""}) + "\n"
                + json.dumps({"marker": 2, "time": "2026-12-09T10:00:00.002", "label": 5}) + "\n"
                + '{"marker": NaN, "time": "2026-12-09T10:00:00.001Z"}\n{"marker": "x"}\n{"marker": true}\n{"marker": [1]}\n'
                + '{"marker": ' + "9" * 5000 + '}\n' + "[" * 100000 + "\n"   # too long for int(), too deep: skipped
                + json.dumps({"marker": 0, "time": at(1)}) + "\n" + json.dumps({"marker": -3, "time": at(1)}) + "\n"
                + json.dumps({"marker": 1, "time": at(1), "label": "again"}) + "\n"   # a number twice: the first stays
                + json.dumps({"marker": 1, "label": "boss"}) + "\n" + '{"marker": 1, "label": null}\n'   # damage: boss stays
                + '{"marker": 5, "time": NaN}\n{"marker": 6, "time": 1e999}\n{"marker": 7, "time": {"a": 1}}\n',
                encoding="utf-8")
            Path(f"{base}.obs.txt").write_text(json.dumps({"obs": "start", "record_start": "2026-12-09T09:59:58"}) + "\n",
                                               encoding="utf-8")
            sm, text = capture_summary.write(Path(f"{base}.jsonl"))
            self.assertEqual([(x["conn"], x["area_hash"], x["first_seq"], x["last_seq"], x["messages"], x["video"])
                              for x in sm["zones"]], [(2, "0x88ce", 2, 3, 2, None), (2, "0x02e1", 5, 5, 1, None)])
            self.assertEqual([(m["marker"], m["label"], m["t"], m["seq"]) for m in sm["markers"]],
                             [(1, "boss", 4, 4), (2, "", None, None)])   # 5-7: not record.ps1's shape
            self.assertEqual(sm["zones"][1]["markers"], [])   # marker 1 (t 4) is before zone 2 starts (t 5)
            json.loads(Path(f"{base}.summary.json").read_text(encoding="utf-8"),
                       parse_constant=lambda c: self.fail(f"{c} in summary.json"))
            # the latest record at or before a marker is chosen by t, not by file order
            Path(f"{base}.markers.txt").write_text(json.dumps({"marker": 1, "time": at(3)}) + "\n", encoding="utf-8")
            sm, _ = capture_summary.write(Path(f"{base}.jsonl"))
            self.assertEqual((sm["markers"][0]["seq"], sm["markers"][0]["part"]), (6, 1))
            Path(f"{base}.markers.txt").write_text("".join(json.dumps({"marker": n, "time": at(3)}) + "\n" for n in range(1, 203)),
                                                   encoding="utf-8")   # long lists are capped in the session text
            sm, text = capture_summary.write(Path(f"{base}.jsonl"))
            self.assertEqual(len(sm["markers"]), 202); self.assertIn("  ... 2 more (all in the .summary.json)\n", text)
            self.assertIn("marker 200 ", text); self.assertNotIn("marker 201 ", text)
            # a label line before its timed line; a time near year 9999 with a valid OBS start; a record without t
            Path(f"{base}.markers.txt").write_text(
                json.dumps({"marker": 1, "label": "x"}) + "\n" + json.dumps({"marker": 1, "time": at(3)}) + "\n"
                + json.dumps({"marker": 2, "time": "9999-12-31T23:59:59.999Z"}) + "\n"
                + json.dumps({"marker": 3, "time": at(2), "label": "\u7bb1"}) + "\n", encoding="utf-8")
            Path(f"{base}.obs.txt").write_text(json.dumps({"obs": "start", "record_start": at(0)}) + "\n", encoding="utf-8")
            write_jsonl(Path(f"{base}.jsonl"), recs + [{k: v for k, v in rec(7, 2, "S2C", b"\x12\x34").items() if k != "t"}])
            sm, _ = capture_summary.write(Path(f"{base}.jsonl"))
            self.assertEqual([(m["marker"], m["label"], m["t"], m["seq"]) for m in sm["markers"]][0], (1, "x", 3, 6))
            self.assertEqual((sm["markers"][1]["t"], sm["markers"][1]["seq"]), (None, None))   # past 2 days: not placed
            # the session text on a console without the label's character (record.ps1 reads it piped)
            env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
            res = subprocess.run([sys.executable, str(SCRIPTS / "capture_summary.py"), f"{base}.jsonl"], env=env,
                                 capture_output=True)
            self.assertNotIn(b"Traceback", res.stderr); self.assertIn(b"\\u7bb1", res.stdout)
            # the same area record twice (same conn and seq): two zones, not one
            write_jsonl(Path(f"{base}.jsonl"), recs + [rec(5, 2, "S2C", area(9, 0x02e1, 83))])
            sm, _ = capture_summary.write(Path(f"{base}.jsonl"))
            self.assertEqual([x["first_seq"] for x in sm["zones"]], [2, 5, 5])
            # a later record of zone 2 with an earlier t keeps the zone's end; an area record with a t past float range
            # is counted but makes no zone; a marker at the zone's end is in it
            write_jsonl(Path(f"{base}.jsonl"), recs + [dict(rec(7, 2, "S2C", b"\x12\x34"), t=1),
                                                       dict(rec(8, 2, "S2C", area(9, 0x02e1, 83)), t=10 ** 400)])
            Path(f"{base}.markers.txt").write_text(json.dumps({"marker": 1, "time": at(5)}) + "\n", encoding="utf-8")
            sm, text = capture_summary.write(Path(f"{base}.jsonl"))
            self.assertEqual([(x["first_seq"], x["t_end"], x["messages"], x["markers"]) for x in sm["zones"]],
                             [(2, 3, 2, []), (5, 5, 2, [1])])
            # many markers after the last record: each placed at it, without a scan per marker
            Path(f"{base}.markers.txt").write_text("".join(json.dumps({"marker": n, "time": at(9000 + n)}) + "\n"
                                                           for n in range(1, 50001)), encoding="utf-8")
            began = time.monotonic(); sm, _ = capture_summary.write(Path(f"{base}.jsonl"))
            self.assertLess(time.monotonic() - began, 20)
            self.assertEqual({(m["part"], m["seq"]) for m in sm["markers"]}, {(1, 5)})   # the record with the largest t
            # an unreadable markers file (here a folder): no markers, the summary is still written
            Path(f"{base}.markers.txt").unlink(); Path(f"{base}.markers.txt").mkdir()
            sm, _ = capture_summary.write(Path(f"{base}.jsonl"))
            self.assertEqual(sm["markers"], [])
            Path(f"{base}.markers.txt").rmdir()
            # a BOM in the middle of the file (files joined); full-width digits are no time; a label past 200 is cut
            Path(f"{base}.markers.txt").write_text(
                json.dumps({"marker": 1, "time": at(4)}) + "\n\ufeff" + json.dumps({"marker": 2, "time": at(4), "label": "y" * 10000})
                + "\n" + json.dumps({"marker": 3, "time": at(4).replace("0", "\uff10")}, ensure_ascii=False) + "\n",
                encoding="utf-8")
            sm, _ = capture_summary.write(Path(f"{base}.jsonl"))
            self.assertEqual([(m["marker"], len(m["label"]), m["time"] is None) for m in sm["markers"]],
                             [(1, 0, False), (2, 200, False), (3, 0, True)])
        # a line that is not JSON is scrubbed in place; it is blanked only if a \\u escape still spells a name
        names = {"Bobby", "Tim"}
        text = "note C:\\Users\\Tester\\updates\\x.txt\nBobby said \\u then left\n\\u0054im was here {\n"
        with unittest.mock.patch.dict(os.environ, {"USERPROFILE": r"C:\Users\Tester"}):
            out = scrub_capture.scrub_markers(text, names)
        lines = out.split("\n")
        self.assertNotIn("Tester", lines[0]); self.assertIn("updates\\x.txt", lines[0])
        self.assertEqual(lines[1], "XXXXX said \\u then left"); self.assertEqual(lines[2], "")
        # learned names inside the keys ("Mark" in marker, "Tim" in time, "abe" in label): only the values are scrubbed
        line = json.dumps({"marker": 1, "time": at(4), "label": "Tim box"}) + "\n"
        names = {"Mark", "Tim", "abe"}
        self.assertEqual(scrub_capture.marker_text(line), "Tim box")
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "capture-k"
            Path(f"{base}.markers.txt").write_text(scrub_capture.scrub_markers(line, names), encoding="utf-8")
            m = capture_summary.markers(str(base), at(0))
            self.assertEqual((m[0]["marker"], m[0]["t"]), (1, 4)); self.assertNotIn("Tim", m[0]["label"])
            self.assertFalse(scrub_capture.text_hits(scrub_capture.marker_text(json.dumps({"marker": 1, "time": at(4)})),
                                                     names))
        # the summary reads the same shape as the scrub: a duplicate key or an extra key is no marker;
        # U+2028 in a label is no line end; a damaged t (a string) on an instance 0x0027 makes no crash
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "capture-s"
            Path(f"{base}.markers.txt").write_text(
                json.dumps({"marker": 1, "time": at(4), "label": "a\u2028b"}, ensure_ascii=False) + "\n"
                + '{"marker": 4, "marker": 9, "time": "%s"}\n' % at(4)
                + '{"marker": 3, "time": "%s", "label": "", "extra": {"a": 1}}\n' % at(4)
                + json.dumps({"marker": 2, "time": at(5)}) + "\n", encoding="utf-8")
            self.assertEqual([(m["marker"], m["label"]) for m in capture_summary.markers(str(base), at(0))],
                             [(1, "a\u2028b"), (2, "")])
            text = Path(f"{base}.markers.txt").read_text(encoding="utf-8")
            self.assertEqual(scrub_capture.scrub_markers(text, {"Nobody"}), text)
            write_jsonl(Path(f"{base}.jsonl"), [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 2, "C2S", b"\x00\x0f", kept=True),
                                                dict(rec(2, 2, "S2C", b"\x00\x27"), t="5")])
            self.assertEqual(capture_summary.write(Path(f"{base}.jsonl"))[0]["zone_changes"][0]["time"], None)
            capture_summary.write(Path(f"{base}.jsonl"))
        # overlapping zones (an old connection's late messages): a marker is in one zone, the later one
        z = capture_summary.zone_index([{"t_start": 0, "t_end": 100}, {"t_start": 50, "t_end": 200}],
                                       [{"marker": 1, "t": 60}, {"marker": 2, "t": -5}], [], at(0))
        self.assertEqual([x["markers"] for x in z], [[], [1]])
        # a far-off OBS start or a video time past two days: no video time
        self.assertIsNone(capture_summary.video_time([{"obs": "start", "record_start": "0001-01-01T00:00:00Z"}], 0, at(0)))
        self.assertIsNone(capture_summary.video_time([{"obs": "start", "record_start": at(0)}], 3 * 86_400_000, at(0)))
        self.assertIsNone(capture_summary.ms_since("2026-01-01T00:00:00", "2026-01-01T00:00:01"))
        self.assertIsNone(capture_summary.ms_since(at(0), "2026-12-09T10:00:00+05:00"))
        # a lone surrogate in a label with a learned name: the rewritten line is ASCII and the file writable
        with tempfile.TemporaryDirectory() as d:
            mt = Path(d) / "capture-u.markers.txt"
            mt.write_text('{"marker": 1, "time": "%s", "label": "\\ud800 Bobby"}\n' % at(4), encoding="utf-8")
            new = scrub_capture.scrub_markers(mt.read_text(encoding="utf-8"), {"Bobby"})
            mt.write_text(new, encoding="utf-8")
            self.assertNotIn("Bobby", new); self.assertTrue(new.isascii())
            self.assertFalse(scrub_capture.text_hits(scrub_capture.marker_text(new), {"Bobby"}))
        # lines not in record.ps1's shape are scrubbed and checked whole: a duplicate key, a nested value, a name as key
        for line in ('{"marker": 1, "label": "Alice", "label": "x"}', '{"marker": 1, "note": {"who": "Alice"}}',
                     '{"marker": 1, "Alice": ""}'):
            self.assertNotIn("Alice", scrub_capture.scrub_markers(line, {"Alice"}))
            self.assertTrue(scrub_capture.text_hits(scrub_capture.marker_text(line), {"Alice"}))


class Scripts(unittest.TestCase):
    def test_compile(self):
        import py_compile
        with tempfile.TemporaryDirectory() as d:
            for f in ("frida/run.py", "capture_sigs.py", "scrub_capture.py", "check_capture.py", "obs_sync.py",
                      "capture_summary.py", "client_version.py", "consent.py", "tests/check_verified_versions.py",
                      "linux/proton_capture.py"):
                py_compile.compile(str(SCRIPTS / f), doraise=True, cfile=str(Path(d) / "x.pyc"))

    def test_run_refuses_recorder_without_records(self):
        run = subprocess.run([sys.executable, str(SCRIPTS / "frida/run.py"), "1", str(SCRIPTS / "frida/record-all.js")],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("needs --records", run.stderr)

    def test_run_rotate_needs_records(self):
        run = subprocess.run([sys.executable, str(SCRIPTS / "frida/run.py"), "1", "x.js", "--rotate-file", "r"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("--rotate-file needs --records", run.stderr)

    def test_run_stop_file_while_waiting(self):   # stopped before the game started: exit 1, no records file left
        with tempfile.TemporaryDirectory() as d:
            stop, records = Path(d) / "s.stop", Path(d) / "c.jsonl"
            stop.touch()
            run = subprocess.run([sys.executable, str(SCRIPTS / "frida/run.py"), "no-such-process-x.exe", "--follow",
                                  "--records", str(records), "--stop-file", str(stop), str(SCRIPTS / "frida/record-all.js")],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
            self.assertFalse(records.exists())


class Target(unittest.TestCase):
    """run.py's target as a full exe path: only a process started from that exe, not another copy of the game."""

    def test_pick_pid_by_path(self):
        sys.modules.setdefault("frida", types.ModuleType("frida"))
        import run
        with tempfile.TemporaryDirectory() as d:
            mine, other = Path(d) / "a" / "Game.exe", Path(d) / "b" / "Game.exe"
            procs = {11: other, 12: mine, 13: Path(d) / "c" / "Tool.exe"}

            class Proc:
                def __init__(self, pid):
                    self.pid, self.name = pid, procs[pid].name
                    self.parameters = {"path": str(procs[pid])}

            class Device:
                def enumerate_processes(self, pids=None, scope=None):
                    return [Proc(p) for p in (pids if pids is not None else procs) if p in procs]

            dev = Device()
            self.assertEqual(run.pick_pid(dev, str(mine)), 12)
            self.assertEqual(run.pick_pid(dev, str(other).upper()), 11)   # Windows paths: any case
            self.assertEqual(run.pick_pid(dev, "Game.exe"), 11)            # a name: the first one, as before
            self.assertEqual(run.pick_pid(dev, "13"), 13)
            with self.assertRaises(SystemExit):
                run.pick_pid(dev, str(Path(d) / "x" / "Game.exe"))
            del procs[12]   # it exited between the listing and the path lookup
            self.assertFalse(run.is_exe(dev, 12, str(mine)))


class ClientVersion(unittest.TestCase):
    """verified-versions.json: the recorder only records, and the checker only passes, verified client builds."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.exe = Path(self.dir.name) / "PathOfExileSteam.exe"
        self.exe.write_bytes(b"MZ not really a game")   # read as a file only, never run
        self.sha = client_version.identify(self.exe)["sha256"]
        self.entry = {"game_version": "3.30.0e", "exe": "PathOfExileSteam.exe", "file_version": None,
                      "sha256": self.sha.upper(), "verified": "2026-12-11"}

    def use(self, *entries):   # a verified-versions.json with these entries, for run.py and check_capture.py
        f = Path(self.dir.name) / "verified-versions.json"
        f.write_text(json.dumps({"verified": list(entries)}), encoding="utf-8")
        patch = unittest.mock.patch.object(client_version, "VERIFIED", f)
        patch.start()
        self.addCleanup(patch.stop)

    def test_shipped_list(self):
        entries = client_version.load()
        self.assertTrue(entries)
        for e in entries:
            self.assertEqual(len(e["sha256"]), 64)
            self.assertTrue({"game_version", "exe", "file_version", "size", "link_time", "verified", "redacted",
                             "scrubbed"} <= set(e), e)
            self.assertIn("0x0017", e["scrubbed"]["login S2C"])

    def test_cli_exit_codes(self):   # record.ps1 tells the user the cause by these codes
        def run(*argv):
            err = io.StringIO()
            with unittest.mock.patch.object(sys, "argv", ["client_version.py", *map(str, argv)]), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                return client_version.main(), err.getvalue()
        self.use(self.entry)
        self.assertEqual(run(self.exe)[0], 0)
        self.use(self.entry | {"sha256": "ab" * 32})
        self.assertEqual(run(self.exe)[0], 1)
        self.assertEqual(run(Path(self.dir.name) / "missing.exe")[0], 2)
        f = Path(self.dir.name) / "verified-versions.json"
        for text in (None, "{", '{"verified": [{}]}', '{"verified": {}}', '{"about": "x"}'):
            f.unlink(missing_ok=True)
            if text is not None:
                f.write_text(text, encoding="utf-8")
            code, err = run(self.exe)
            self.assertEqual(code, 4, text)
            self.assertIn("verified-versions.json", err, text)
        # the checkers say NOLIST (exit 4) and still run the leak checks: a LEAK wins (exit 1)
        import capture_summary
        import run as run_py
        ok = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True)]
        for recs, code, line in ((ok, 4, "NOLIST verified-versions.json: "),
                                 (ok + [rec(1, 1, "S2C", b"\x00\x16\xff")], 1, "LEAK ")):
            d = Path(tempfile.mkdtemp(dir=self.dir.name))
            cap = d / "capture-b.jsonl"
            write_jsonl(cap, recs)
            for argv, main in ((["check_capture.py", cap], check_capture.main),
                               (["capture_summary.py", cap], capture_summary.main)):
                out = io.StringIO()
                with unittest.mock.patch.object(sys, "argv", list(map(str, argv))), \
                        contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(), code, argv[0])
                if argv[0] == "check_capture.py":
                    self.assertIn(line, " ".join(out.getvalue().split()))
        err = io.StringIO()
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(err):
            run_py.gate(str(self.exe))
        self.assertEqual(cm.exception.code, 4)
        self.assertIn("verified-versions.json: ", err.getvalue())

    def test_verified_passes(self):
        build = client_version.check(self.exe, [self.entry])
        self.assertEqual(build["game_version"], "3.30.0e")
        self.assertEqual((build["exe"], build["sha256"], build["file_version"]), (self.exe.name, self.sha, None))
        self.assertNotIn(self.dir.name, json.dumps(build))   # the exe's name only, not its folder

    def test_unknown_version_fails(self):
        other = self.entry | {"sha256": "ab" * 32}
        with self.assertRaises(client_version.NotVerified) as cm:
            client_version.check(self.exe, [other])
        msg = str(cm.exception)
        # the test exe isn't a PE file: no link time, so it can't count as a past build
        self.assertIn("client build not verified for recording (no link time, so it can't be compared with the "
                      "verified builds): "
                      f"{self.exe.name}, file version none, link time none, SHA-256 {self.sha}", msg)
        self.assertIn("3.30.0e: PathOfExileSteam.exe, file version none, link time none, SHA-256 " + "ab" * 32, msg)
        self.assertIn("Update the recorder or verify this version", msg)
        with self.assertRaises(client_version.NotVerified) as cm:
            client_version.check(self.exe, [])
        self.assertIn("verified builds:\n  none", str(cm.exception))
        # the command line: exit 1, the build on stdout (a new entry's fields), the error on stderr
        self.use(other)
        run = subprocess.run([sys.executable, str(SCRIPTS / "client_version.py"), str(self.exe)], capture_output=True,
                             text=True, env=os.environ | {"PYTHONPATH": ""}, cwd=self.dir.name)
        self.assertNotEqual(run.returncode, 0)   # its own verified-versions.json lists another build anyway
        self.assertEqual(json.loads(run.stdout)["sha256"], self.sha)
        self.assertIn("update the recorder or verify this version", run.stderr.lower())

    def test_same_version_other_hash_newer_fails(self):
        # same game version, exe name and file version, another hash and a later link time (a hotfix): not verified
        e = VERIFIED_CLIENT | {"verified": "2026-12-11"}
        newer = VERIFIED_CLIENT | {"sha256": "ab" * 32, "link_time": "0x6b0cc6a4"}
        with self.assertRaises(client_version.NotVerified) as cm:
            client_version.verify(newer, [e])
        self.assertIn("newer than every verified build", str(cm.exception))
        # same hash, another file version, no link time: not the verified build either
        with self.assertRaises(client_version.NotVerified):
            client_version.check(self.exe, [self.entry | {"file_version": "3.30"}])
        # no link time at all (not a PE file): never counted as a past build
        with self.assertRaises(client_version.NotVerified):
            client_version.verify(VERIFIED_CLIENT | {"sha256": "ab" * 32, "link_time": None}, [e])

    def test_past_builds_accepted(self):
        # An unlisted hash is accepted up to and including the newest listed link time.
        for lt in ("0x6af26d5e", _manifest[-1]["link_time"]):
            old = VERIFIED_CLIENT | {"exe": "Game.exe", "sha256": "cd" * 32, "link_time": lt}
            self.assertEqual(client_version.verify(old), {"game_version": None, "not_newer_than": NEWEST_GAME_VERSION})
        # the newest entry decides, whatever the list's order
        older = VERIFIED_CLIENT | {"game_version": "3.29.3d", "sha256": "ef" * 32, "link_time": "0x6af26d5e",
                                   "verified": "2026-12-08"}
        e = VERIFIED_CLIENT | {"verified": "2026-12-11"}
        mid = VERIFIED_CLIENT | {"sha256": "cd" * 32, "link_time": "0x6b000000"}
        self.assertEqual(client_version.verify(mid, [e, older])["not_newer_than"], VERIFIED_CLIENT["game_version"])
        with self.assertRaises(client_version.NotVerified):
            client_version.verify(mid, [older])
        # run.py records it, with the header saying which verified build it is not newer than
        sys.modules.setdefault("frida", types.ModuleType("frida"))
        import run
        old = {k: v for k, v in VERIFIED_CLIENT.items() if k != "game_version"} | {"sha256": "cd" * 32,
                                                                                    "link_time": "0x6af26d5e"}
        with unittest.mock.patch.object(client_version, "identify", lambda exe: dict(old)):
            header = run.gate("Game.exe")
        self.assertEqual(header.pop("path"), scrub_capture.scrub_local(os.path.realpath("Game.exe")))
        self.assertEqual(header, {"not_newer_than": NEWEST_GAME_VERSION, "game_version": None} | old)

    def test_run_gate(self):
        sys.modules.setdefault("frida", types.ModuleType("frida"))
        import run
        self.use(self.entry)
        self.assertEqual(run.gate(str(self.exe))["game_version"], "3.30.0e")
        self.use(self.entry | {"sha256": "cd" * 32})
        with self.assertRaises(SystemExit) as cm:
            run.gate(str(self.exe))
        self.assertIn(self.sha, str(cm.exception.code))
        self.assertIn("update the recorder or verify this version", str(cm.exception.code).lower())
        with self.assertRaises(SystemExit) as cm:
            run.gate(None)   # the process's exe path unknown: not attached either
        self.assertIn("not attaching", str(cm.exception.code))

    def install(self, lib, installdir="Path of Exile"):   # a fake Steam library holding the game (files only)
        (Path(lib) / "steamapps" / "common" / installdir).mkdir(parents=True)
        (Path(lib) / "steamapps" / f"appmanifest_{client_version.STEAM_APP}.acf").write_text(
            f'"AppState"\n{{\n\t"appid"\t\t"238960"\n\t"installdir"\t\t"{installdir}"\n}}\n', encoding="utf-8")
        exe = Path(lib) / "steamapps" / "common" / installdir / "PathOfExileSteam.exe"
        exe.write_bytes(b"MZ")
        return str(exe)

    def test_pick_explicit_path(self):
        d = Path(self.dir.name)
        a, b = self.install(d / "libA"), self.install(d / "libB", "PoE")
        # the user's exe or install folder wins over a running game and over the installs found
        self.assertEqual(client_version.pick(a, running=[b], libraries=[d / "libA", d / "libB"], standalone=[]), a)
        self.assertEqual(client_version.pick(str(Path(b).parent), running=[a], libraries=[], standalone=[]), b)
        with self.assertRaises(client_version.NoInstall):   # a folder without the game
            client_version.pick(str(d / "libA"), libraries=[], standalone=[])
        with self.assertRaises(client_version.NoInstall):
            client_version.pick(str(d / "nope.exe"), libraries=[], standalone=[])
        # one install found and nothing running: that one (appmanifest's installdir, not a fixed folder name)
        self.assertEqual(client_version.pick(libraries=[d / "libB", d / "empty"], standalone=[]), b)

    def test_pick_from_process_path(self):
        d = Path(self.dir.name)
        a, b = self.install(d / "libA"), self.install(d / "libB")
        # two installs, the game running from one: that one (twice: the same exe through another spelling)
        self.assertEqual(client_version.pick(running=[b, b.upper()], libraries=[d / "libA", d / "libB"],
                                             standalone=[]), b)
        # run.py: the header's build and path come from the exe of the process it attaches to
        sys.modules.setdefault("frida", types.ModuleType("frida"))
        import run

        class Device:
            def enumerate_processes(self, pids=None, scope=None):
                return [types.SimpleNamespace(pid=7, name="PathOfExileSteam.exe", parameters={"path": b})]
        self.use({"game_version": "3.30.0e", "exe": "PathOfExileSteam.exe", "file_version": None, "verified": "x",
                  "sha256": client_version.identify(b)["sha256"]})
        header = run.gate(run.process_exe(Device(), 7))
        self.assertEqual(header["game_version"], "3.30.0e")
        self.assertEqual(header["path"], scrub_capture.scrub_local(os.path.realpath(b)))
        self.assertNotIn(os.environ.get("USERPROFILE", "\0"), header["path"])

    def test_pick_ambiguous_refused(self):
        d = Path(self.dir.name)
        a, b = self.install(d / "libA"), self.install(d / "libB")
        with self.assertRaises(client_version.NoInstall) as cm:
            client_version.pick(libraries=[d / "libA", d / "libB"], standalone=[])
        self.assertIn(a, str(cm.exception))
        self.assertIn(b, str(cm.exception))
        self.assertIn("give the exe or install folder to record", str(cm.exception))
        with self.assertRaises(client_version.NoInstall):   # running from two installs: no guess either
            client_version.pick(running=[a, b], libraries=[], standalone=[])
        with self.assertRaises(client_version.NoInstall):   # none at all
            client_version.pick(libraries=[], standalone=[])
        # the command line: exit 2, nothing on stdout (record.ps1 then asks); a given folder: its exe
        found = subprocess.run([sys.executable, str(SCRIPTS / "client_version.py"), "--find", "--running", a,
                                "--running", b], capture_output=True, text=True)
        self.assertEqual((found.returncode, found.stdout), (2, ""), found.stderr)
        found = subprocess.run([sys.executable, str(SCRIPTS / "client_version.py"), "--find", str(Path(a).parent)],
                               capture_output=True, text=True)
        self.assertEqual((found.returncode, found.stdout.strip()), (0, a), found.stderr)

    def test_run_refuses_unverified_exe_before_waiting(self):   # a full path: exit before the wait, no files left
        records = Path(self.dir.name) / "c.jsonl"
        run = subprocess.run([sys.executable, str(SCRIPTS / "frida/run.py"), str(self.exe), "--follow", "--records",
                              str(records), str(SCRIPTS / "frida/record-all.js")], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(self.sha, run.stderr)
        self.assertIn("update the recorder or verify this version", run.stderr.lower())
        self.assertFalse(records.exists())

    def test_header_in_every_part_and_kept_by_scrub(self):
        sys.modules.setdefault("frida", types.ModuleType("frida"))
        import run
        base = Path(self.dir.name) / "capture-h.jsonl"
        records = run.Records(str(base), scrub_capture.Scrubber(), threading.Lock())
        records.begin(VERIFIED_CLIENT)

        def one(r):
            records.write({"type": "records", "records": [{k: v for k, v in r.items() if k != "hex"}]},
                          bytes.fromhex(r["hex"]))
        one(rec(0, 1, "S2C", b"\x00\x01"))
        records.rotate()
        one(rec(1, 1, "S2C", b"\x00\x01"))
        records.close()
        parts = scrub_capture.session_parts(base)
        self.assertEqual(len(parts), 2)
        for p in parts:
            self.assertEqual(json.loads(p.read_text(encoding="utf-8").splitlines()[0]), {"client": VERIFIED_CLIENT})
            self.assertEqual(scrub_capture.header(p), VERIFIED_CLIENT)
            self.assertEqual(len(scrub_capture.read(p)), 1)   # the header is not a record
        quiet(scrub_capture.scrub_files, parts)
        self.assertEqual([scrub_capture.header(p) for p in parts], [VERIFIED_CLIENT] * 2)

    def test_check_capture_flags_unverified(self):
        p1 = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 1, "S2C", b"\x00\x04", kept=True),
              rec(2, 1, "S2C", b"\x00\x16", kept=True), rec(3, 2, "C2S", b"\x00\x0f", kept=True),
              rec(4, 2, "C2S", b"\x00\x0e", kept=True), rec(5, 2, "S2C", b"\x12\x34\xaa"), rec(6, 2, "C2S", b"\x01\x00\xbb"),
              rec(7, 2, "S2C", b"\x00\x27", kept=True), rec(8, 3, "C2S", b"\x00\x0f", kept=True)]
        f = Path(self.dir.name) / "capture-v.jsonl"
        cases = [(VERIFIED_CLIENT, 0, "OK client build verified: " + VERIFIED_CLIENT["game_version"]),
                 (None, 0, "OK no client build in the capture header (recorded before the version check: a past build)"),
                 (VERIFIED_CLIENT | {"sha256": "ef" * 32, "link_time": "0x6af26d5e"}, 0,
                  "OK client build not newer than verified " + NEWEST_GAME_VERSION),
                 (VERIFIED_CLIENT | {"sha256": "ef" * 32, "link_time": "0x6c000000"}, 3,
                  "UNVERIFIED client build not verified (newer than every verified build)"),
                 (VERIFIED_CLIENT | {"sha256": "ef" * 32, "link_time": None}, 3,
                  "UNVERIFIED client build not verified (no link time, so it can't be compared"),
                 ({"exe": "PathOfExileSteam.exe"}, 3, "UNVERIFIED client build not verified (invalid build info)"),
                 # a past link time doesn't make a build without a SHA-256 valid
                 (VERIFIED_CLIENT | {"sha256": None, "link_time": "0x6af26d5e"}, 3,
                  "UNVERIFIED client build not verified (invalid build info)"),
                 (VERIFIED_CLIENT | {"sha256": "", "link_time": "0x6af26d5e"}, 3,
                  "UNVERIFIED client build not verified (invalid build info)"),
                 (VERIFIED_CLIENT | {"sha256": " ", "link_time": "0x6af26d5e"}, 3,
                  "UNVERIFIED client build not verified (invalid build info)")]
        for client, code, line in cases:
            write_jsonl(f, p1, client)
            run = subprocess.run([sys.executable, str(Path(check_capture.__file__)), str(f)], capture_output=True, text=True)
            self.assertEqual(run.returncode, code, run.stdout + run.stderr)
            self.assertIn(line, " ".join(run.stdout.split()))   # the status column is padded
        # a LEAK still wins over UNVERIFIED
        write_jsonl(f, p1 + [rec(9, 1, "S2C", b"\x00\x16\xff")], VERIFIED_CLIENT | {"sha256": "ef" * 32,
                                                                                  "link_time": "0x6c000000"})
        self.assertEqual(check_capture.status(check_capture.check_path(f)), 1)

    def test_zero_or_invalid_link_time_and_malformed_headers_fail_closed(self):
        e = VERIFIED_CLIENT | {"verified": "2026-12-11"}
        # TimeDateStamp == 0 (/Brepro / stripped header) or negative hex must never count as a past build
        for bad_lt in ("0x00000000", "0x0", "-0x1", "0x100000000"):
            with self.assertRaises(client_version.NotVerified) as cm:
                client_version.verify(VERIFIED_CLIENT | {"sha256": "ab" * 32, "link_time": bad_lt}, [e])
            self.assertIn("(no link time, so it can't be compared with the verified builds)", str(cm.exception))
            self.assertNotIn("newer than every", str(cm.exception))
        # nothing to compare with: no verified build, or none with a link time
        for entries in ([], [e | {"link_time": None}]):
            with self.assertRaises(client_version.NotVerified) as cm:
                client_version.verify(VERIFIED_CLIENT | {"sha256": "ab" * 32, "link_time": "0x10"}, entries)
            self.assertIn("(no verified build has a link time to compare with)", str(cm.exception))
            self.assertNotIn("newer than every", str(cm.exception))
        # identify() turns PE TimeDateStamp == 0 into link_time=None and always closes the PE handle
        closed = []

        class FakePE:
            FILE_HEADER = types.SimpleNamespace(TimeDateStamp=0)

            def parse_data_directories(self, *a):
                pass

            def close(self):
                closed.append(True)

        zero_exe = Path(self.dir.name) / "zero.exe"
        zero_exe.write_bytes(b"MZ0")
        import pefile
        with unittest.mock.patch.object(pefile, "PE", lambda *a, **kw: FakePE()):
            info = client_version.identify(zero_exe)
        self.assertIsNone(info["link_time"])
        self.assertEqual(closed, [True])
        # Malformed headers must report UNVERIFIED (never crash or pass as headerless OK)
        f = Path(self.dir.name) / "capture-bad-hdr.jsonl"
        p1 = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 1, "S2C", b"\x00\x04", kept=True),
              rec(2, 1, "S2C", b"\x00\x16", kept=True), rec(3, 2, "C2S", b"\x00\x0f", kept=True),
              rec(4, 2, "C2S", b"\x00\x0e", kept=True), rec(5, 2, "S2C", b"\x12\x34\xaa"),
              rec(6, 2, "C2S", b"\x01\x00\xbb"), rec(7, 2, "S2C", b"\x00\x27", kept=True),
              rec(8, 3, "C2S", b"\x00\x0f", kept=True)]
        body = "".join(json.dumps(r) + "\n" for r in p1)
        for hdr in ('{"client": null}\n', '{"client": {}}\n', '{"client": "bad"}\n',
                    '\n' + json.dumps({"client": VERIFIED_CLIENT | {"sha256": "ef" * 32,
                                                                    "link_time": "0x6c000000"}}) + "\n"):
            f.write_text(hdr + body, encoding="utf-8")
            self.assertEqual(check_capture.status(check_capture.check_path(f)), 3, hdr)

    def test_header_path_scrubbed_and_checked(self):
        # Header path leaking a learned name or local home folder is flagged LEAK and fixed by scrub_capture.
        f = Path(self.dir.name) / "capture-hdr-pii.jsonl"
        home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
        char_list = b"\x00\x17\x01" + w("SecretHero") + w("Standard") + bytes(14) + b"\x00\x18\x00\x00"
        recs = [rec(0, 1, "C2S", b"\x00\x02", "flush", kept=True), rec(1, 1, "S2C", char_list)]
        hdr = VERIFIED_CLIENT | {"path": f"{home}/Games/SecretHero/PathOfExileSteam.exe"}
        write_jsonl(f, recs, hdr)
        res = check_capture.check_path(f)
        self.assertTrue(any(st == "LEAK" and "capture header path: name" in t for st, t in res), res)
        self.assertTrue(any(st == "LEAK" and "capture header path: this PC" in t for st, t in res), res)
        quiet(scrub_capture.scrub_files, [f])
        cleaned_path = scrub_capture.header(f)["path"]
        self.assertNotIn("SecretHero", cleaned_path)
        self.assertNotIn(home, cleaned_path)
        res2 = check_capture.check_path(f)
        self.assertFalse(any(st == "LEAK" for st, _ in res2), res2)

    def test_relative_folder_and_missing_exe_gate(self):
        d = Path(self.dir.name)
        exe = self.install(d / "rel")
        old_cwd = os.getcwd()
        try:
            os.chdir(Path(exe).parent)
            got = client_version.game_exe(".")
            self.assertTrue(os.path.dirname(got))
            self.assertEqual(os.path.realpath(got), os.path.realpath(exe))
        finally:
            os.chdir(old_cwd)
        sys.modules.setdefault("frida", types.ModuleType("frida"))
        import run
        with self.assertRaises(SystemExit):
            run.gate(str(d / "does-not-exist.exe"))


class Consent(unittest.TestCase):
    """The risk warning: asked on the first run, only yes goes on and is kept, then never asked again."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        patch = unittest.mock.patch.dict(os.environ, {"LOCALAPPDATA": d.name})
        patch.start()
        self.addCleanup(patch.stop)

    class Tty(io.StringIO):
        def isatty(self):
            return True

    def ask(self, answer):
        out = io.StringIO()
        consent.ensure(self.Tty(answer), out)
        return out.getvalue()

    def test_yes_stores_and_goes_on(self):
        for yes in ("yes\n", " Y \n"):
            consent.path().unlink(missing_ok=True)
            out = self.ask(yes)
            self.assertIn("may get your account banned", out)
            self.assertIn("(yes/no)", out)
            self.assertTrue(consent.accepted())
            self.assertEqual(json.loads(consent.path().read_text(encoding="utf-8"))["warning_sha256"], consent.sha())

    def test_no_exits(self):
        for answer in ("no\n", "\n", "", "yeah\n", "ok\n"):   # anything but yes/y, an empty line, EOF
            with self.assertRaises(SystemExit) as cm:
                self.ask(answer)
            self.assertTrue(cm.exception.code)   # nonzero
            self.assertFalse(consent.path().exists())

        # KeyboardInterrupt at the prompt exits cleanly without saving consent
        class InterruptTty(self.Tty):
            def readline(self, *a):
                raise KeyboardInterrupt
        with self.assertRaises(SystemExit) as cm:
            consent.ensure(InterruptTty(), io.StringIO())
        self.assertTrue(cm.exception.code)
        self.assertFalse(consent.path().exists())

    def test_second_run_doesnt_ask(self):
        self.ask("y\n")
        self.assertEqual(self.ask(""), "")   # nothing shown, nothing read
        # a changed warning is asked again
        with unittest.mock.patch.object(consent, "WARNING", consent.WARNING + " Changed."):
            with self.assertRaises(SystemExit):
                self.ask("")

    def test_non_interactive_refused(self):
        with self.assertRaises(SystemExit) as cm:
            consent.ensure(io.StringIO("yes\n"), io.StringIO())   # piped: never auto-accepted, even a "yes"
        self.assertIn("python consent.py", str(cm.exception.code))
        self.assertFalse(consent.path().exists())
        # run.py: refused before anything is detected, attached or written
        records = Path(os.environ["LOCALAPPDATA"]) / "c.jsonl"
        run = subprocess.run([sys.executable, str(SCRIPTS / "frida/run.py"), "no-such-process-x.exe", "--follow",
                              "--records", str(records), str(SCRIPTS / "frida/record-all.js")],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("has not been accepted yet", run.stderr)
        self.assertNotIn("waiting", run.stdout)
        self.assertFalse(records.exists())

    def test_readme_warning_matches(self):   # one text: the README's WARNING block is the prompt's
        readme = (SCRIPTS / "README.md").read_text(encoding="utf-8")
        block = []
        for line in readme.splitlines():
            if line.startswith("> **WARNING.**") or (block and line.startswith("> ")):
                block.append(line[2:])
            elif block:
                break
        if not block:
            self.skipTest("this README has no WARNING block")
        text = " ".join(block).replace("**", "").replace("[Frida](https://frida.re)", "Frida")
        self.assertEqual(" ".join(text.split()), consent.WARNING)


class VerifiedVersions(unittest.TestCase):   # tests/check_verified_versions.py, which CI runs
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(SCRIPTS / "tests"))
        import check_verified_versions
        cls.cvv = check_verified_versions

    def setUp(self):
        self.data = json.loads((SCRIPTS / "verified-versions.json").read_text(encoding="utf-8"))

    def test_repo_file_ok(self):
        self.assertEqual(self.cvv.problems(self.data), [])

    def newer(self, **changes):
        e = copy.deepcopy(self.data["verified"][-1])
        e.update(sha256="ab" * 32, link_time=f"0x{int(e['link_time'], 16) + 1:08x}", game_version="9.9.9")
        e.update(changes)
        return e

    def test_newer_entry_appended_ok(self):
        self.data["verified"].append(self.newer())
        self.assertEqual(self.cvv.problems(self.data), [])

    def test_unsorted_refused(self):
        self.data["verified"].insert(0, self.newer())
        self.assertIn("sorted by link_time", " ".join(self.cvv.problems(self.data)))

    def test_bad_fields_refused(self):
        for changes, says in (({"sha256": "AB" * 32}, "sha256"), ({"link_time": "6b0cc6a4"}, "link_time"),
                              ({"link_time": "0x00000000"}, "non-zero"), ({"file_version": 1234}, "file_version"),
                              ({"verified": "11/12/2026"}, "verified"), ({"exe": "Game.exe"}, "exe"),
                              ({"scrubbed": {"login S2C": ["0x17"]}}, "4 lowercase hex"),
                              ({"redacted": {"chat": "all"}}, "redacted")):
            data = copy.deepcopy(self.data)
            data["verified"].append(self.newer(**changes))
            self.assertIn(says, " ".join(self.cvv.problems(data)), changes)
        data = copy.deepcopy(self.data)
        del data["verified"][0]["verified"]
        self.assertIn("missing ['verified']", " ".join(self.cvv.problems(data)))

    def test_same_build_twice_refused(self):
        self.data["verified"].append(self.newer(sha256=self.data["verified"][-1]["sha256"]))
        self.assertIn("listed twice", " ".join(self.cvv.problems(self.data)))

    def test_equal_link_time_refused(self):   # strictly newer: two builds can't share the gate's horizon
        self.data["verified"].append(self.newer(link_time=self.data["verified"][-1]["link_time"]))
        self.assertIn("sorted by link_time", " ".join(self.cvv.problems(self.data)))

    def test_link_time_after_verified_refused(self):
        # a typo in the newest link_time would accept every future build: it can't be after the verified day
        for lt in ("0xffffffff", "0x7b0cc6a3"):
            data = copy.deepcopy(self.data)
            data["verified"].append(self.newer(link_time=lt, verified="2026-12-11"))
            self.assertIn(f"link_time {lt} is after its verified date 2026-12-11", " ".join(self.cvv.problems(data)))
        data = copy.deepcopy(self.data)
        data["verified"] = [self.newer(link_time="0x00000000")]
        self.assertRegex(" ".join(self.cvv.problems(data)), "no link time|non-zero")
        for day in ("2999-01-01", "9999-12-31"):   # the last day of all: no overflow
            data = copy.deepcopy(self.data)
            data["verified"].append(self.newer(verified=day))
            self.assertIn(f"verified date {day} is in the future", " ".join(self.cvv.problems(data)))

    def test_malformed_refused(self):
        entry = self.data["verified"][-1]
        for data, says in (([], "top level"), ({"about": "x", "verified": {}}, "top level"),
                           ({"about": "x", "verified": []}, "no verified builds"),
                           ({"about": "x", "verified": ["x"]}, "not an object"),
                           ({"about": "x", "verified": [entry | {"size": True}]}, "size"),
                           ({"about": "x", "verified": [entry | {"size": 0}]}, "size"),
                           ({"about": "x", "verified": [entry | {"file_version": "3.30"}]}, "file_version"),
                           ({"about": "x", "verified": [entry | {"scrubbed": {"login S2C": ["0X0017"]}}]},
                            "4 lowercase hex")):
            self.assertIn(says, " ".join(self.cvv.problems(data)), data)

    def test_unreadable_file_refused(self):   # exit 1 with the reason, never a traceback
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        text = (SCRIPTS / "verified-versions.json").read_text(encoding="utf-8")
        files = {"missing.json": None, "latin.json": b"{\"about\": \"\xe9\"}", "garbled.json": b"{\"about\": ",
                 "dupe.json": text.replace('"link_time":', '"link_time": "0x00000001",\n   "link_time":', 1).encode()}
        for name, says in (("missing.json", "missing.json"), ("latin.json", "utf-8"), ("garbled.json", "Expecting"),
                           ("dupe.json", "duplicate key link_time")):
            if files[name] is not None:
                (d / name).write_bytes(files[name])
            run = subprocess.run([sys.executable, str(SCRIPTS / "tests" / "check_verified_versions.py"), str(d / name)],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 1, name)
            self.assertIn(says, run.stdout, name)
            self.assertNotIn("Traceback", run.stderr, name)


class Proton(unittest.TestCase):
    """Linux/Proton receiver, writer, Steam library discovery and launch options (offline, no game or Proton)."""

    def _mod(self):
        linux_dir = str(SCRIPTS / "linux")
        if linux_dir not in sys.path:
            sys.path.insert(0, linux_dir)
        import proton_capture
        return proton_capture

    def test_writer_scrub_and_empty_cleanup(self):
        pc = self._mod()
        with tempfile.TemporaryDirectory() as d:
            # empty capture (even with a client header) removes its jsonl file on close
            empty = Path(d) / "empty.jsonl"
            w0 = pc.Writer(empty, scrub_capture.Scrubber())
            w0.begin(VERIFIED_CLIENT)
            self.assertEqual(w0.close(), 0)
            self.assertFalse(empty.exists())

            # live + final scrub across header, records and sibling .log
            cap = Path(d) / "proton-1.jsonl"
            w1 = pc.Writer(cap, scrub_capture.Scrubber())
            w1.begin(VERIFIED_CLIENT | {"path": "/games/HeroAlpha/PathOfExileSteam.exe"})
            w1.log_event({"attached": 1, "note": "HeroAlpha"})
            login_open = b"\x00\x02"
            char_list = (b"\x00\x17\x01" + w("HeroAlpha") + w("Standard") + bytes(14) + b"\x00\x18\x00\x00")
            earlier = b"\x00\x05" + b"HeroAlpha"
            w1.write({"records": [
                {"seq": 0, "t": 1, "dir": "C2S", "conn": 1, "len": 4, "kept": 2, "framed": "flush"},
                {"seq": 1, "t": 2, "dir": "S2C", "conn": 1, "len": len(earlier)},
                {"seq": 2, "t": 3, "dir": "S2C", "conn": 1, "len": len(char_list)},
            ]}, login_open + earlier + char_list)
            self.assertEqual(w1.close(), 3)
            # write after close is a safe no-op
            w1.write({"records": [{"seq": 3, "t": 4, "dir": "S2C", "conn": 1, "len": 2}]}, b"\x00\x05")
            self.assertEqual(scrub_capture.header(cap)["game_version"], VERIFIED_CLIENT["game_version"])
            self.assertNotIn("HeroAlpha", scrub_capture.header(cap)["path"])
            text = cap.read_text(encoding="utf-8")
            self.assertNotIn(b"HeroAlpha".hex(), text)
            self.assertNotIn("HeroAlpha", cap.with_suffix(".log").read_text(encoding="utf-8"))

            # Writer.begin() mirrors frida/run.py: derives protocol_for_header before any login record
            cap329 = Path(d) / "proton-329.jsonl"
            s329 = scrub_capture.Scrubber()
            w329 = pc.Writer(cap329, s329)
            w329.begin({"game_version": "3.29.3d", "exe": "PathOfExileSteam.exe"})
            self.assertEqual(s329.protocol, "3.29")
            keep_f6 = b"\x01\xf6\x00\x00\x00\x00\xff\xff\x01\x02"
            tm_e0 = b"\x01\xe0\x00\x00\x00\x00\x01secret"
            w329.write({"records": [
                {"seq": 0, "t": 1, "dir": "S2C", "conn": 2, "len": len(keep_f6)},
                {"seq": 1, "t": 2, "dir": "C2S", "conn": 2, "len": len(tm_e0), "framed": "send"},
            ]}, keep_f6 + tm_e0)
            self.assertEqual(w329.close(), 2)
            recs329 = scrub_capture.read(cap329)
            self.assertEqual(recs329[0]["hex"], keep_f6.hex())
            self.assertNotIn("scrubbed", recs329[0])
            self.assertEqual(bytes.fromhex(recs329[1]["hex"])[:7], tm_e0[:7])
            self.assertEqual(bytes.fromhex(recs329[1]["hex"])[7:], bytes(len(tm_e0) - 7))

    def test_consent_and_version_gate(self):
        pc = self._mod()
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "PathOfExileSteam.exe"
            exe.write_bytes(b"MZ not really a game")
            records = Path(d) / "out.jsonl"
            # Non-interactive unaccepted consent refuses before touching anything.
            env_no_consent = os.environ | {"LOCALAPPDATA": str(Path(d) / "empty-appdata")}
            r1 = subprocess.run([sys.executable, str(SCRIPTS / "linux/proton_capture.py"), "--exe", str(exe),
                                 "--records", str(records), "--steam-options"],
                                capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env_no_consent, timeout=30)
            self.assertNotEqual(r1.returncode, 0)
            self.assertIn("has not been accepted yet", r1.stderr)
            self.assertFalse(records.exists())
            # With consent accepted, an unverified exe is refused before building or writing records.
            r2 = subprocess.run([sys.executable, str(SCRIPTS / "linux/proton_capture.py"), "--exe", str(exe),
                                 "--records", str(records), "--steam-options"],
                                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("update the recorder or verify this version", r2.stderr.lower())
            self.assertFalse(records.exists())
            # gate() accepts a verified build and returns scrubbed path.
            old = {k: v for k, v in VERIFIED_CLIENT.items() if k != "game_version"} | {"sha256": "cd" * 32,
                                                                                        "link_time": "0x6af26d5e"}
            with unittest.mock.patch.object(client_version, "identify", lambda p: dict(old)):
                hdr = pc.gate(str(exe))
            self.assertEqual(hdr["not_newer_than"], client_version.load()[-1]["game_version"])
            self.assertEqual(hdr["path"], scrub_capture.scrub_local(os.path.realpath(exe)))

    def test_bad_list_at_startup(self):
        pc = self._mod()
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "PathOfExileSteam.exe"
            exe.write_bytes(b"MZ")
            records = Path(d) / "out.jsonl"
            for name, content in (("missing.json", None), ("broken.json", b"{not json")):
                bad = Path(d) / name
                if content is not None:
                    bad.write_bytes(content)
                err = io.StringIO()
                with (unittest.mock.patch.object(client_version, "VERIFIED", bad),
                      contextlib.redirect_stderr(err)):
                    with self.assertRaises(SystemExit) as cm:
                        pc.gate(str(exe))
                self.assertEqual(cm.exception.code, 4, name)
                self.assertIn(name, err.getvalue())
                self.assertIn("not attaching", err.getvalue())
                # Full main() startup path must also exit 4 without calling prepare() or creating records.
                err2 = io.StringIO()
                out2 = io.StringIO()
                with (unittest.mock.patch.object(client_version, "VERIFIED", bad),
                      unittest.mock.patch.object(pc, "prepare", side_effect=AssertionError("prepare called")),
                      contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2)):
                    with self.assertRaises(SystemExit) as cm2:
                        pc.main(["--exe", str(exe), "--records", str(records), "--steam-options"])
                self.assertEqual(cm2.exception.code, 4, name)
                self.assertIn(name, err2.getvalue())
                self.assertNotIn("Traceback", err2.getvalue())
                self.assertFalse(records.exists())

    def test_steam_discovery_and_launch_options(self):
        pc = self._mod()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "steam"
            extra = Path(d) / "extra"
            (root / "steamapps").mkdir(parents=True)
            vdf_extra = str(extra).replace("\\", "\\\\")
            (root / "steamapps/libraryfolders.vdf").write_text(
                f'"libraryfolders"\n{{\n\t"0"\n\t{{\n\t\t"path"\t\t"{vdf_extra}"\n\t}}\n}}\n', encoding="utf-8")
            (extra / "steamapps/common/PoE Custom").mkdir(parents=True)
            exe = extra / "steamapps/common/PoE Custom/PathOfExileSteam.exe"
            exe.write_bytes(b"MZ")
            (extra / "steamapps/appmanifest_238960.acf").write_text(
                '"AppState"\n{\n\t"installdir"\t\t"PoE Custom"\n}\n', encoding="utf-8")
            pfx = extra / "steamapps/compatdata/238960/pfx"
            pfx.mkdir(parents=True)
            libs = pc.steam_libraries([root])
            self.assertEqual(pc.default_game(libs), exe.resolve())
            self.assertEqual(pc.default_prefix(libs), pfx.resolve())
            opts = pc.launch_options({"CAPTURE_IMAGE": str(exe), "CAPTURE_EXE": exe.name,
                                      "CAPTURE_NO_REDACT": "1"}, "/tmp/a b.so")
            self.assertIn("LD_PRELOAD='/tmp/a b.so'\"${LD_PRELOAD:+:$LD_PRELOAD}\"", opts)
            self.assertNotIn("CAPTURE_NO_REDACT", opts)
            self.assertTrue(opts.endswith(" %command%"))

    def test_extract_devkit_dot_slash(self):
        import tarfile
        pc = self._mod()

        def make_tar(entries):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:xz") as tf:
                for name, data in entries:
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
            return buf.getvalue()

        with tempfile.TemporaryDirectory() as d:
            # Real 17.26.2 devkit stores members with a leading './'
            t1 = Path(d) / "dot"
            pc.extract_devkit(make_tar([("./frida-gumjs.h", b"hdr"), ("./libfrida-gumjs.a", b"lib")]), t1)
            self.assertEqual((t1 / "frida-gumjs.h").read_bytes(), b"hdr")
            self.assertEqual((t1 / "libfrida-gumjs.a").read_bytes(), b"lib")
            # Plain names also work; path-traversal or missing files fail closed
            t2 = Path(d) / "plain"
            pc.extract_devkit(make_tar([("frida-gumjs.h", b"h2"), ("libfrida-gumjs.a", b"l2")]), t2)
            self.assertEqual((t2 / "frida-gumjs.h").read_bytes(), b"h2")
            with self.assertRaises(SystemExit):
                pc.extract_devkit(make_tar([("../frida-gumjs.h", b"bad"), ("./libfrida-gumjs.a", b"lib")]),
                                  Path(d) / "bad")

    @unittest.skipUnless(sys.platform == "linux", "Linux AF_UNIX/SO_PEERCRED only")
    def test_receiver_protocol_and_lock_isolation(self):
        import socket as sockmod
        import struct
        pc = self._mod()
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            sock_path = Path(d) / "cap.sock"
            lock_path = Path(str(sock_path) + ".lock")
            cap = Path(d) / "proton-test.jsonl"
            writer = pc.Writer(cap, scrub_capture.Scrubber())
            # verify_client is required by construction (rules out header-less captures)
            with self.assertRaises(ValueError):
                pc.Receiver(sock_path, writer, verify_client=None)
            rec1 = pc.Receiver(sock_path, writer, verify_client=lambda: dict(VERIFIED_CLIENT))
            rec1.start()
            self.assertTrue(rec1.listening.wait(3))
            self.assertIsNone(rec1.error)
            # A second receiver must fail on flock without unlinking rec1's live socket or lock file.
            cap2 = Path(d) / "proton-test-2.jsonl"
            writer2 = pc.Writer(cap2, None)
            rec2 = pc.Receiver(sock_path, writer2, verify_client=lambda: dict(VERIFIED_CLIENT))
            rec2.start()
            self.assertTrue(rec2.closed.wait(3))
            self.assertIsNotNone(rec2.error)
            self.assertTrue(sock_path.exists())
            self.assertTrue(lock_path.exists())
            writer2.close()
            # Connect a fake agent over AF_UNIX and send recorder + records + handle finish control.
            cli = sockmod.socket(sockmod.AF_UNIX, sockmod.SOCK_STREAM)
            cli.connect(str(sock_path))

            def send_frame(sock, obj, binary=b""):
                body = json.dumps(obj).encode()
                sock.sendall(struct.pack("<II", len(body), len(binary)) + body + binary)

            def read_control(sock):
                (n,) = struct.unpack("<I", pc.recv_exact(sock, 4))
                return json.loads(pc.recv_exact(sock, n))

            # Receiver must send initial config before agent sends recorder/records.
            self.assertEqual(read_control(cli), {"type": "config", "redact": True})
            send_frame(cli, {"type": "send", "payload": {"type": "recorder", "t0": "2026-12-10T10:00:00.000Z",
                                                         "module": "PathOfExileSteam.exe",
                                                         "build_link_time": VERIFIED_CLIENT["link_time"],
                                                         "redact": True, "hooks": {}}})
            send_frame(cli, {"type": "send", "payload": {"type": "records", "records": [
                {"seq": 0, "t": 1, "dir": "C2S", "conn": 1, "len": 4, "kept": 2, "framed": "flush"},
            ]}}, b"\x00\x02")
            self.assertTrue(rec1.ready.wait(3))

            def respond_finish():
                ctrl = read_control(cli)
                if ctrl.get("type") == "finish":
                    send_frame(cli, {"type": "send", "payload": {"type": "finished", "seq": 1}})

            t = threading.Thread(target=respond_finish, daemon=True)
            t.start()
            rec1.finish(timeout=3)
            t.join(3)
            cli.close()
            self.assertTrue(rec1.finished.is_set())
            self.assertFalse(sock_path.exists())
            self.assertFalse(lock_path.exists())
            self.assertEqual(writer.close(), 1)
            self.assertEqual(scrub_capture.header(cap), VERIFIED_CLIENT)
            log_lines = [json.loads(x) for x in cap.with_suffix(".log").read_text(encoding="utf-8").splitlines()]
            self.assertTrue(any("attached" in x for x in log_lines))
            self.assertTrue(any(x.get("payload", {}).get("type") == "recorder" for x in log_lines))
            self.assertTrue(any("detached" in x for x in log_lines))

            # Mismatched agent redaction must abort before writing any records.
            cap_bad = Path(d) / "proton-bad.jsonl"
            w_bad = pc.Writer(cap_bad, scrub_capture.Scrubber())
            rec_bad = pc.Receiver(sock_path, w_bad, verify_client=lambda: dict(VERIFIED_CLIENT), redact=True)
            rec_bad.start()
            self.assertTrue(rec_bad.listening.wait(3))
            cli2 = sockmod.socket(sockmod.AF_UNIX, sockmod.SOCK_STREAM)
            cli2.connect(str(sock_path))
            self.assertEqual(read_control(cli2), {"type": "config", "redact": True})
            send_frame(cli2, {"type": "send", "payload": {"type": "recorder", "redact": False, "hooks": {}}})
            self.assertTrue(rec_bad.closed.wait(3))
            cli2.close()
            self.assertIsNotNone(rec_bad.error)
            self.assertIn("redaction mismatch", str(rec_bad.error))
            self.assertEqual(w_bad.close(), 0)
            self.assertFalse(cap_bad.exists())

            # Missing/zero or mismatched live build_link_time must also abort before writing any records.
            for label, payload_lt, expect in (
                ("missing", None, "missing valid build_link_time"),
                ("zero", "0x0", "missing valid build_link_time"),
                ("mismatch", "0x6c000000", "does not match verified exe"),
            ):
                cap_lt = Path(d) / f"proton-bad-lt-{label}.jsonl"
                w_lt = pc.Writer(cap_lt, scrub_capture.Scrubber())
                rec_lt = pc.Receiver(sock_path, w_lt, verify_client=lambda: dict(VERIFIED_CLIENT), redact=True)
                rec_lt.start()
                self.assertTrue(rec_lt.listening.wait(3))
                cli3 = sockmod.socket(sockmod.AF_UNIX, sockmod.SOCK_STREAM)
                cli3.connect(str(sock_path))
                self.assertEqual(read_control(cli3), {"type": "config", "redact": True})
                msg = {"type": "recorder", "redact": True, "hooks": {}}
                if payload_lt is not None:
                    msg["build_link_time"] = payload_lt
                send_frame(cli3, {"type": "send", "payload": msg})
                self.assertTrue(rec_lt.closed.wait(3))
                cli3.close()
                self.assertIsNotNone(rec_lt.error, label)
                self.assertIn(expect, str(rec_lt.error), label)
                self.assertEqual(w_lt.close(), 0, label)
                self.assertFalse(cap_lt.exists(), label)

    @unittest.skipUnless(sys.platform == "linux", "Linux AF_UNIX/SO_PEERCRED only")
    def test_bad_list_on_connect_and_final_check_exit_codes(self):
        import socket as sockmod
        import struct
        pc = self._mod()
        orig_list = (SCRIPTS / "verified-versions.json").read_text(encoding="utf-8")

        def read_control(sock):
            (n,) = struct.unpack("<I", pc.recv_exact(sock, 4))
            return json.loads(pc.recv_exact(sock, n))

        def send_frame(sock, obj, binary=b""):
            body = json.dumps(obj).encode()
            sock.sendall(struct.pack("<II", len(body), len(binary)) + body + binary)

        def connect_sock(path, deadline=5.0):
            end = time.monotonic() + deadline
            while time.monotonic() < end:
                cli = sockmod.socket(sockmod.AF_UNIX, sockmod.SOCK_STREAM)
                try:
                    cli.connect(str(path))
                    return cli
                except (FileNotFoundError, ConnectionRefusedError):
                    cli.close()
                    time.sleep(0.05)
            raise TimeoutError(f"timed out waiting for {path}")

        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "PathOfExileSteam.exe"
            exe.write_bytes(b"MZ")
            fake_so = Path(d) / "proton-recorder.so"
            fake_so.write_bytes(b"ELF")
            ident = {k: v for k, v in VERIFIED_CLIENT.items() if k != "game_version"}

            # 1. Direct BadList from verify_client on connect sets exit_code=4 and closes before config.
            sock_direct = Path(d) / "direct.sock"
            cap_direct = Path(d) / "direct.jsonl"
            w_direct = pc.Writer(cap_direct, scrub_capture.Scrubber())
            err_direct = io.StringIO()

            def raise_badlist():
                raise client_version.BadList("verified-versions.json: unreadable")

            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_direct):
                rec_d = pc.Receiver(sock_direct, w_direct, verify_client=raise_badlist)
                rec_d.start()
                self.assertTrue(rec_d.listening.wait(3))
                cli_d = sockmod.socket(sockmod.AF_UNIX, sockmod.SOCK_STREAM)
                cli_d.connect(str(sock_direct))
                with self.assertRaises(EOFError):
                    read_control(cli_d)
                cli_d.close()
                self.assertTrue(rec_d.closed.wait(3))
            self.assertEqual(rec_d.exit_code, 4)
            self.assertIn("verified-versions.json: unreadable", err_direct.getvalue())
            self.assertEqual(w_direct.close(), 0)
            self.assertFalse(cap_direct.exists())
            self.assertFalse(cap_direct.with_suffix(".log").exists())

            # 2. End-to-end main(): valid at startup, verified-versions.json breaks before client connects -> exit 4.
            tmp_root = Path(d) / "tmp-connect"
            tmp_root.mkdir()
            vlist = Path(d) / "verified-connect.json"
            vlist.write_text(orig_list, encoding="utf-8")
            rec_conn = Path(d) / "connect-badlist.jsonl"
            sock_conn = tmp_root / f"capture-poe-{os.getuid()}" / "capture.sock"
            client_eof = []

            def connect_after_break():
                # Wait until socket exists (past startup gate()), then break verified-versions.json before connecting.
                end = time.monotonic() + 5.0
                while time.monotonic() < end and not sock_conn.exists():
                    time.sleep(0.05)
                vlist.write_text("{broken", encoding="utf-8")
                cli = connect_sock(sock_conn)
                try:
                    try:
                        read_control(cli)
                    except EOFError:
                        client_eof.append(True)
                finally:
                    cli.close()

            t = threading.Thread(target=connect_after_break, daemon=True)
            t.start()
            out, err = io.StringIO(), io.StringIO()
            with (unittest.mock.patch.object(client_version, "VERIFIED", vlist),
                  unittest.mock.patch.object(client_version, "identify", lambda p: dict(ident)),
                  unittest.mock.patch.object(pc, "prepare", lambda: fake_so),
                  unittest.mock.patch.object(tempfile, "gettempdir", lambda: str(tmp_root)),
                  contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
                rc = pc.main(["--exe", str(exe), "--records", str(rec_conn), "--steam-options"])
            t.join(5)
            self.assertEqual(rc, 4)
            self.assertEqual(client_eof, [True])
            self.assertIn("verified-connect.json", err.getvalue())
            self.assertFalse(rec_conn.exists())
            self.assertFalse(rec_conn.with_suffix(".log").exists())
            self.assertFalse(sock_conn.exists())
            self.assertFalse(Path(str(sock_conn) + ".lock").exists())

            # 3. End-to-end main(): final check_capture.py exit codes (4 NOLIST, 1 LEAK, 3 UNVERIFIED, 2 WAIT, 0 OK).
            for check_rc, expect_rc, expect_out in (
                (4, 4, ("NOLIST", "do not use or share")),
                (1, 1, ("LEAK", "do not share")),
                (3, 3, ("UNVERIFIED", "do not use or share")),
                (2, 0, ()),
                (0, 0, ()),
                (5, 5, ("exit 5", "do not share")),
            ):
                tmp_c = Path(d) / f"tmp-check-{check_rc}"
                tmp_c.mkdir()
                vlist_c = Path(d) / f"verified-check-{check_rc}.json"
                vlist_c.write_text(orig_list, encoding="utf-8")
                rec_c = Path(d) / f"check-{check_rc}.jsonl"
                sock_c = tmp_c / f"capture-poe-{os.getuid()}" / "capture.sock"

                def send_one_and_close(sp=sock_c):
                    cli = connect_sock(sp)
                    try:
                        self.assertEqual(read_control(cli), {"type": "config", "redact": True})
                        send_frame(cli, {"type": "send", "payload": {
                            "type": "recorder", "t0": "2026-12-10T10:00:00.000Z", "module": "PathOfExileSteam.exe",
                            "build_link_time": VERIFIED_CLIENT["link_time"], "redact": True, "hooks": {}}})
                        send_frame(cli, {"type": "send", "payload": {"type": "records", "records": [
                            {"seq": 0, "t": 1, "dir": "C2S", "conn": 1, "len": 4, "kept": 2, "framed": "flush"},
                        ]}}, b"\x00\x02")
                    finally:
                        cli.close()

                def fake_run(cmd, *a, _rc=check_rc, **kw):
                    # Verify real check_capture.py returns 4 (NOLIST) when verified-versions.json is broken.
                    if _rc == 4 and len(cmd) >= 3 and Path(cmd[1]).name == "check_capture.py":
                        vlist_c.write_text("{broken", encoding="utf-8")
                        with unittest.mock.patch.object(client_version, "VERIFIED", vlist_c):
                            real_res = check_capture.check_path(cmd[2])
                        self.assertEqual(check_capture.status(real_res), 4)
                        return types.SimpleNamespace(returncode=check_capture.status(real_res))
                    return types.SimpleNamespace(returncode=_rc)

                tc = threading.Thread(target=send_one_and_close, daemon=True)
                tc.start()
                out_c, err_c = io.StringIO(), io.StringIO()
                with (unittest.mock.patch.object(client_version, "VERIFIED", vlist_c),
                      unittest.mock.patch.object(client_version, "identify", lambda p: dict(ident)),
                      unittest.mock.patch.object(pc, "prepare", lambda: fake_so),
                      unittest.mock.patch.object(tempfile, "gettempdir", lambda: str(tmp_c)),
                      unittest.mock.patch.object(subprocess, "run", fake_run),
                      contextlib.redirect_stdout(out_c), contextlib.redirect_stderr(err_c)):
                    got_rc = pc.main(["--exe", str(exe), "--records", str(rec_c), "--steam-options"])
                tc.join(5)
                self.assertEqual(got_rc, expect_rc, f"check_rc={check_rc}")
                for needle in expect_out:
                    self.assertIn(needle, out_c.getvalue(), f"check_rc={check_rc}")
                self.assertFalse(sock_c.exists(), f"check_rc={check_rc}")
                self.assertFalse(Path(str(sock_c) + ".lock").exists(), f"check_rc={check_rc}")


class Recorder(unittest.TestCase):
    def test_record_all_js(self):
        # the only test of framing and redaction: fail, not skip, without node
        self.assertIsNotNone(shutil.which("node"), "node not installed: record-all.js is not tested")
        js = Path(__file__).resolve().parent / "test-record-all.js"
        run = subprocess.run(["node", str(js)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)


if __name__ == "__main__":
    unittest.main()
