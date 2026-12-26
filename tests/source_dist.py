"""Check release metadata, archive safety and byte-for-byte reproducibility."""

import hashlib
import posixpath
import re
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import source_dist as dist


def member(name):
    entry = tarfile.TarInfo(f"project/{name}")
    entry.size = 1
    return entry


class SourceDistribution(unittest.TestCase):
    def check_guides(self, archive, files):
        # Validate the actual archive, so a link to a local-only document fails.
        pages = {
            name: archive.extractfile(name).read().decode("utf-8")
            for name in files
            if name.endswith(".md")
        }
        for name, text in pages.items():
            body = re.sub(r"^```.*?^```", "", text, flags=re.MULTILINE | re.DOTALL)
            links = re.findall(r"\]\(([^)\n]+)\)", body)
            links.extend(re.findall(r'<img\s+src="([^"]+)"', body))
            for link in links:
                ref = urlsplit(link)
                if ref.scheme or ref.netloc:
                    continue
                path = (
                    posixpath.normpath(
                        posixpath.join(posixpath.dirname(name), unquote(ref.path))
                    )
                    if ref.path
                    else name
                )
                with self.subTest(page=name, link=link):
                    self.assertIn(path, files)
                    if ref.fragment and path in pages:
                        headings = re.findall(
                            r"^#{1,6} (.+)$", pages[path], re.MULTILINE
                        )
                        anchors = {
                            re.sub(r"[^\w -]", "", h.strip().lower()).replace(" ", "-")
                            for h in headings
                        }
                        self.assertIn(unquote(ref.fragment), anchors)

    def test_version(self):
        def cmake(version):
            return f"project(FlayerConnect VERSION {version} LANGUAGES C CXX)"

        self.assertEqual(dist.project_version(cmake("0.10.2")), "0.10.2")
        for invalid in ("00.1.0", "1.0", "1.2.3.4", "1.0.0-rc", "../a"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                dist.project_version(cmake(invalid))
        with self.assertRaises(ValueError):
            dist.project_version(cmake("1.2.3") + "\n" + cmake("1.2.4"))

    def test_safety(self):
        required = [member(name) for name in dist.REQUIRED]
        dist.validate(required, "project")
        for entry in required:
            with self.subTest(missing=entry.name), self.assertRaises(ValueError):
                dist.validate([file for file in required if file != entry], "project")
        for name in (
            "../a",
            "a\\b",
            "AGENTS.md",
            "local/private.key",
            "private.PEM",
            "private.p12",
            ".env",
            "CMakeUserPresets.json",
            "compile_commands.json",
            "out/raw.pcap",
            "test.pool-state",
            "tokens/test.invite",
            "nodes/client.json",
            "owner/control.sqlite3-journal",
            "nodes/membership.signed",
            "nodes/.membership-state",
            "nodes/.membership-new.5353",
        ):
            with self.subTest(file=name), self.assertRaises(ValueError):
                dist.validate([*required, member(name)], "project")
        link = member("alias")
        link.type = tarfile.SYMTYPE
        link.linkname = "../private"
        with self.assertRaises(ValueError):
            dist.validate([*required, link], "project")

    def test_committed_source(self):
        version = dist.project_version(dist.git("show", "HEAD:CMakeLists.txt").decode())
        prefix = f"flayerconnect-{version}"
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "first", Path(tmp) / "second"
            with self.assertRaises(ValueError):
                dist.package(first, "mismatch")
            self.assertFalse(first.exists())
            archive, checksum = dist.package(first, version)
            other, other_checksum = dist.package(second)
            self.assertEqual(archive.name, f"{prefix}.tar.gz")
            self.assertEqual(archive.read_bytes(), other.read_bytes())
            self.assertEqual(checksum.read_bytes(), other_checksum.read_bytes())
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            self.assertEqual(checksum.read_text(), f"{digest}  {archive.name}\n")
            with tarfile.open(archive) as source:
                files = [entry.name for entry in source if entry.isfile()]
                self.check_guides(source, files)
                self.assertEqual(
                    source.pax_headers["comment"],
                    dist.git("rev-parse", "HEAD").decode().strip(),
                )
            names = (
                dist.git("ls-tree", "-r", "--name-only", "-z", "HEAD")
                .decode()
                .split("\0")
            )
            self.assertCountEqual(files, [f"{prefix}/{name}" for name in names if name])
            archive.unlink()
            with self.assertRaises(FileExistsError):
                dist.package(first)
            self.assertFalse(archive.exists())
            self.assertEqual(checksum.read_bytes(), other_checksum.read_bytes())


if __name__ == "__main__":
    unittest.main()
