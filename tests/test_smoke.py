import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import memscan

TOOL = Path(__file__).resolve().parent.parent / "memscan.py"


class SmokeTest(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            capture_output=True, text=True, timeout=30,
        )

    def test_help(self):
        result = self.run_tool("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usage", (result.stdout + result.stderr).lower())

    def test_version(self):
        result = self.run_tool("--version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("2.0.0", result.stdout + result.stderr)

    def test_scan_bad_value(self):
        result = self.run_tool("scan", "--proc", "1", "--value", "notanumber")
        self.assertEqual(result.returncode, 1)
        self.assertIn("error", result.stderr.lower())


class HitsFileTest(unittest.TestCase):
    def test_v2_roundtrip(self):
        hits = [(0x1000, struct.pack("<f", 1.5)), (0x2000, struct.pack("<f", 2.5))]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "hits.bin"
            memscan.save_hits(path, "f32", hits)
            type_name, vlen, loaded = memscan.load_hits(path)
        self.assertEqual(type_name, "f32")
        self.assertEqual(vlen, 4)
        self.assertEqual(loaded, hits)

    def test_v1_file_still_loads(self):
        blob = memscan.U64.pack(2) + memscan.U64.pack(0x1111) + memscan.U64.pack(0x2222)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "old.bin"
            path.write_bytes(blob)
            type_name, vlen, loaded = memscan.load_hits(path)
        self.assertEqual(type_name, "f32")
        self.assertEqual([a for a, _ in loaded], [0x1111, 0x2222])
        self.assertTrue(all(v is None for _, v in loaded))

    def test_corrupt_file_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad.bin"
            path.write_bytes(b"MSH2" + b"\x01\x04\x00\x00" + memscan.U64.pack(5))
            with self.assertRaises(ValueError):
                memscan.load_hits(path)


class ParseTest(unittest.TestCase):
    def test_parse_int_hex(self):
        self.assertEqual(memscan.parse_value("i32", "0x10"), struct.pack("<i", 16))

    def test_parse_pattern(self):
        self.assertEqual(memscan.parse_value("pattern", "DE AD be ef"),
                         bytes.fromhex("deadbeef"))

    def test_parse_range(self):
        self.assertEqual(memscan.parse_range("1.5,2.5"), (1.5, 2.5))
        with self.assertRaises(ValueError):
            memscan.parse_range("2.5,1.5")


class MatcherTest(unittest.TestCase):
    def test_exact_float(self):
        m = memscan.Matcher("f32", struct.pack("<f", 3.25))
        data = struct.pack("<f", 1.0) + struct.pack("<f", 3.25) + struct.pack("<f", 3.25)
        hits = list(m.find_in(data, 0x4000))
        self.assertEqual([a for a, _ in hits], [0x4004, 0x4008])

    def test_epsilon(self):
        m = memscan.Matcher("f32", struct.pack("<f", 100.0), epsilon=0.5)
        data = struct.pack("<f", 99.7) + struct.pack("<f", 101.0)
        hits = list(m.find_in(data, 0))
        self.assertEqual([a for a, _ in hits], [0])

    def test_range_i32(self):
        m = memscan.Matcher("i32", struct.pack("<i", 0), value_range=(10, 20))
        data = struct.pack("<i", 5) + struct.pack("<i", 15) + struct.pack("<i", 25)
        hits = list(m.find_in(data, 0))
        self.assertEqual([a for a, _ in hits], [4])


if __name__ == "__main__":
    unittest.main()
