import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from support import ROOT
from dfir_report.keystore import KeyStore, valid_key


KEY = "9abcDEF0" * 8


class KeyStoreTests(unittest.TestCase):
    def test_validation_and_environment_precedence(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            for invalid in ("", KEY[:63], KEY + "0", KEY + "\n", "g" * 64, None, 4):
                self.assertFalse(valid_key(invalid))
            self.assertTrue(valid_key(KEY))
            store = KeyStore(path, KEY)
            self.assertEqual(store.state(), "environment")
            self.assertEqual(store.get(), KEY)
            self.assertEqual(KeyStore(path, "invalid").state(), "invalid_environment")
            with self.assertRaises(ValueError):
                store.save(KEY)
            with self.assertRaises(ValueError):
                store.remove()
            self.assertEqual(list(path.iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_dpapi_round_trip_replace_and_remove(self):
        try:
            from dfir_report.keystore import dpapi
            dpapi(b"test", True)
        except FileNotFoundError:
            self.skipTest("Windows DPAPI user profile is unavailable in this environment")
        self.round_trip()

    def test_storage_round_trip_with_mock_dpapi(self):
        def transform(data, protect):
            if protect:
                return b"sealed:" + bytes(byte ^ 0xA5 for byte in data)
            if not data.startswith(b"sealed:"):
                raise ValueError
            return bytes(byte ^ 0xA5 for byte in data[7:])

        with patch.object(KeyStore, "supported", True), patch("dfir_report.keystore.dpapi", transform):
            self.round_trip()

    def round_trip(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            store = KeyStore(path)
            self.assertEqual(store.state(), "missing")
            with self.assertRaises(ValueError):
                store.save("not a key")
            store.save(KEY)
            self.assertNotIn(KEY.encode(), store.path.read_bytes())
            self.assertEqual(KeyStore(path).get(), KEY)
            self.assertEqual(KeyStore(path).state(), "saved")
            self.assertIsNone(KeyStore(path, "").get())
            self.assertEqual(KeyStore(path, "a" * 64).get(), "a" * 64)
            store.save("b" * 64)
            self.assertEqual(store.get(), "b" * 64)
            store.remove()
            self.assertEqual(store.state(), "missing")
            self.assertEqual(list(path.iterdir()), [])

    @unittest.skipIf(os.name == "nt", "Non-Windows storage")
    def test_unsupported_keystore(self):
        with TemporaryDirectory() as directory:
            store = KeyStore(Path(directory))
            self.assertEqual(store.state(), "unsupported")
            with self.assertRaises(ValueError):
                store.save(KEY)


if __name__ == "__main__":
    unittest.main()
