from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from nyx_sentinel.feeds import FeedStore
from nyx_sentinel.ranges import ListError


class FeedTests(unittest.TestCase):
    def test_import_verify_and_preserve_last_good(self):
        with TemporaryDirectory() as dir:
            store = FeedStore(dir)
            good = b"8.8.8.0/24\n"
            old, verdict = store.put("example-feed", good, fmt="cidr", provider="user", license="local")
            self.assertEqual(verdict.records, 1)
            with self.assertRaises(ListError):
                store.put("example-feed", b"8.8.8.0/0", fmt="cidr")
            with self.assertRaises(ListError):
                store.put("example-feed", b"this is not a network\n", fmt="cidr")
            current, raw = store.get("example-feed")
            self.assertEqual(current.sha256, old.sha256)
            self.assertEqual(raw, good)
            self.assertEqual(len(store.index("example-feed").lookup("8.8.8.4")), 1)

    def test_checksum_validation(self):
        with TemporaryDirectory() as dir:
            store = FeedStore(dir)
            meta, _ = store.put("source-a", b"8.8.8.8\n", fmt="cidr")
            (Path(dir) / meta.file).write_bytes(b"tampered")
            with self.assertRaises(ListError):
                store.get("source-a")

    def test_reimport_repairs_corrupt_old_content_before_manifest(self):
        with TemporaryDirectory() as directory:
            store = FeedStore(directory)
            original = b"8.8.8.8"
            old, _ = store.put("s1", original, fmt="cidr")
            store.put("s1", b"8.8.4.4", fmt="cidr")
            (Path(directory) / old.file).write_bytes(b"truncated")
            from unittest.mock import patch
            with patch.object(store, "_atomic", side_effect=OSError("write failed")):
                with self.assertRaises(OSError):
                    store.put("s1", original, fmt="cidr")
            self.assertEqual(store.get("s1")[1], b"8.8.4.4")
            repaired, _ = store.put("s1", original, fmt="cidr")
            self.assertEqual(repaired.sha256, old.sha256)
            self.assertEqual(store.get("s1")[1], original)

    def test_path_traversal_rejected(self):
        with TemporaryDirectory() as dir:
            for source in ("../bad", "/root", "a\\b", "", ".hidden"):
                with self.subTest(source=source), self.assertRaises(ListError):
                    FeedStore(dir).put(source, b"8.8.8.8", fmt="cidr")

    def test_valid_update_changes_manifest(self):
        with TemporaryDirectory() as dir:
            store = FeedStore(dir)
            old, _ = store.put("s1", b"8.8.8.8", fmt="cidr")
            new, _ = store.put("s1", b"8.8.4.4", fmt="cidr")
            self.assertNotEqual(old.sha256, new.sha256)
            self.assertEqual(store.get("s1")[1], b"8.8.4.4")
            self.assertTrue((Path(dir) / old.file).exists())


if __name__ == "__main__":
    unittest.main()
