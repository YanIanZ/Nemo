import struct
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.check_client_cache import check


class ClientCacheTest(unittest.TestCase):
    def test_missing_mismatch_and_success(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            server = root / "server.dat"
            name = b"c_items1.rttex"
            data = struct.pack("<HIH", 27, 1, len(name)) + name + b"other_c_items2.rttex"
            server.write_bytes(data)
            (root / "items.dat").write_bytes(bytes(6))
            with self.assertRaisesRegex(ValueError, "differ"):
                check(root, root, server)
            (root / "items.dat").write_bytes(data)
            with self.assertRaisesRegex(ValueError, "missing tilesheets c_items1"):
                check(root, root, server)
            (root / "game").mkdir()
            (root / "game" / name.decode()).write_bytes(b"fixture")
            self.assertEqual(check(root, root, server), (27, 1, 1))
