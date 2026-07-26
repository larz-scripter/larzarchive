"""larzarchive test suite - pure stdlib unittest, zero dependencies."""

import os
import shutil
import tarfile
import tempfile
import unittest
import zipfile

from larzarchive import UnsafeArchive, create, extract, listing


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _make_source(self):
        src = os.path.join(self.dir, "src")
        os.makedirs(os.path.join(src, "sub"))
        with open(os.path.join(src, "a.txt"), "w") as f:
            f.write("hello")
        with open(os.path.join(src, "sub", "b.txt"), "w") as f:
            f.write("world")
        return src


class TestZip(Base):
    def test_create_list_extract(self):
        src = self._make_source()
        arc = os.path.join(self.dir, "out.zip")
        create(arc, src)
        names = listing(arc)
        self.assertIn("src/a.txt", names)
        self.assertIn("src/sub/b.txt", names)
        dest = os.path.join(self.dir, "out")
        extract(arc, dest)
        with open(os.path.join(dest, "src", "a.txt")) as f:
            self.assertEqual(f.read(), "hello")
        with open(os.path.join(dest, "src", "sub", "b.txt")) as f:
            self.assertEqual(f.read(), "world")

    def test_create_from_list(self):
        f1 = os.path.join(self.dir, "x.txt")
        open(f1, "w").write("data")
        arc = os.path.join(self.dir, "list.zip")
        create(arc, [f1])
        self.assertEqual(listing(arc), ["x.txt"])


class TestTar(Base):
    def test_targz_roundtrip(self):
        src = self._make_source()
        arc = os.path.join(self.dir, "out.tar.gz")
        create(arc, src)
        self.assertIn("src/a.txt", listing(arc))
        dest = os.path.join(self.dir, "out")
        extract(arc, dest)
        with open(os.path.join(dest, "src", "a.txt")) as f:
            self.assertEqual(f.read(), "hello")


class TestZipSlip(Base):
    def test_zip_slip_rejected(self):
        # craft a malicious zip whose member escapes the destination
        arc = os.path.join(self.dir, "evil.zip")
        with zipfile.ZipFile(arc, "w") as zf:
            zf.writestr("../escaped.txt", "pwned")
        dest = os.path.join(self.dir, "safe")
        with self.assertRaises(UnsafeArchive):
            extract(arc, dest)
        # the file must NOT have been written outside dest
        self.assertFalse(os.path.exists(os.path.join(self.dir, "escaped.txt")))

    def test_absolute_path_rejected(self):
        arc = os.path.join(self.dir, "abs.zip")
        with zipfile.ZipFile(arc, "w") as zf:
            # zipfile normalizes absolute names; simulate traversal instead
            zf.writestr("a/../../../../etc/x", "bad")
        with self.assertRaises(UnsafeArchive):
            extract(arc, os.path.join(self.dir, "d"))

    def test_tar_slip_rejected(self):
        arc = os.path.join(self.dir, "evil.tar")
        with tarfile.open(arc, "w") as tf:
            data = b"pwned"
            info = tarfile.TarInfo("../escaped.txt")
            info.size = len(data)
            import io
            tf.addfile(info, io.BytesIO(data))
        with self.assertRaises(UnsafeArchive):
            extract(arc, os.path.join(self.dir, "safe"))

    def test_unsafe_mode_allows(self):
        # safe=False lets it through (documented escape hatch)
        src = self._make_source()
        arc = os.path.join(self.dir, "ok.zip")
        create(arc, src)
        dest = os.path.join(self.dir, "u")
        files = extract(arc, dest, safe=False)
        self.assertTrue(files)


if __name__ == "__main__":
    unittest.main()
