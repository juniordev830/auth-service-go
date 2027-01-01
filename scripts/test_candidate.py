"""Check archive integrity and real extracted demo/HTTP regression."""
from hashlib import sha256
import json
import os
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile
from unittest.mock import patch

from package_candidate import FILES, build


class CandidateTest(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX permissions and links")
    def test_private_archive_and_exclusive_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "candidate.zip"
            before_umask = os.umask(0o022)
            try:
                build(output)
            finally:
                os.umask(before_umask)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode) & 0o077, 0)
            before = output.read_bytes()
            alias = root / "output-alias.zip"
            alias.symlink_to(output)
            with self.assertRaises(FileExistsError):
                build(alias)
            self.assertTrue(alias.is_symlink())
            self.assertEqual(output.read_bytes(), before)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions and links")
    def test_linked_source_rejected_without_modifying_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checkout = root / "checkout"
            checkout.mkdir()
            private = root / "synthetic.txt"
            private.write_bytes(b"SYNTHETIC_PRIVATE_FIXTURE")
            linked = checkout / "README.md"
            output = root / "candidate.zip"
            # Real user files are never touched.
            for create_link in (lambda: linked.symlink_to(private),
                                lambda: os.link(private, linked)):
                create_link()
                with patch("package_candidate.ROOT", checkout), patch("package_candidate.FILES", ("README.md",)):
                    with self.assertRaises(ValueError):
                        build(output)
                self.assertFalse(output.exists())
                self.assertEqual(private.read_bytes(), b"SYNTHETIC_PRIVATE_FIXTURE")
                linked.unlink()

    def test_candidate_source_byte_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "README.md"
            output = root / "candidate.zip"
            limit = 2 * 1024 * 1024
            with patch("package_candidate.ROOT", root), patch("package_candidate.FILES", ("README.md",)):
                source.write_bytes(b"x" * (limit + 1))
                with self.assertRaisesRegex(ValueError, "2 MiB"):
                    build(output)
                self.assertFalse(output.exists())
                self.assertEqual(source.stat().st_size, limit + 1)
                source.write_bytes(b"x" * limit)
                build(output)
                with ZipFile(output) as archive:
                    self.assertEqual(len(archive.read("README.md")), limit)

    def test_candidate_rejects_actual_bytes_past_limit_with_stale_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "README.md"
            source.write_bytes(b"x" * (2 * 1024 * 1024 + 1))
            output = root / "candidate.zip"
            stale = list(source.stat())
            stale[6] = 1
            with patch("package_candidate.ROOT", root), patch("package_candidate.FILES", ("README.md",)):
                with patch("package_candidate.os.fstat", return_value=os.stat_result(stale)):
                    with self.assertRaisesRegex(ValueError, "2 MiB"):
                        build(output)
            self.assertFalse(output.exists())

    @unittest.skipUnless(os.name == "posix", "POSIX source identity")
    def test_source_changed_during_read_is_rejected(self):
        for replace in (False, True):
            with self.subTest(replace=replace), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source = root / "README.md"
                output = root / "candidate.zip"
                source.write_bytes(b"first")
                original_open = os.fdopen

                class ChangingReader:
                    def __init__(self, stream):
                        self.stream = stream

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        self.stream.close()

                    def fileno(self):
                        return self.stream.fileno()

                    def read(self, size):
                        data = self.stream.read(size)
                        if replace:
                            replacement = root / "replacement"
                            replacement.write_bytes(b"other")
                            replacement.replace(source)
                        else:
                            source.write_bytes(b"other")
                            # Force a distinct mtime even on coarse filesystems.
                            info = source.stat()
                            os.utime(source, ns=(info.st_atime_ns, info.st_mtime_ns + 2000000000))
                        return data

                def reopen(fd, mode):
                    return ChangingReader(original_open(fd, mode)) if mode == "rb" else original_open(fd, mode)

                with patch("package_candidate.ROOT", root), patch("package_candidate.FILES", ("README.md",)):
                    with patch("package_candidate.os.fdopen", side_effect=reopen):
                        with self.assertRaisesRegex(ValueError, "source changed"):
                            build(output)
                self.assertFalse(output.exists())
                self.assertEqual(source.read_bytes(), b"other")

    def test_source_changed_after_read_before_publish(self):
        for stage in ("later-source", "zip-write"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source, second = root / "README.md", root / "go.mod"
                source.write_bytes(b"first")
                second.write_bytes(b"second")
                output = root / "candidate.zip"
                original_open = os.open
                original_write = ZipFile.writestr

                def change():
                    source.write_bytes(b"changed after first source was read")

                def observe_open(path, *args, **kwargs):
                    if stage == "later-source" and Path(path) == second:
                        change()
                    return original_open(path, *args, **kwargs)

                def observe_write(archive, *args, **kwargs):
                    if stage == "zip-write":
                        change()
                    return original_write(archive, *args, **kwargs)

                with patch("package_candidate.ROOT", root), patch("package_candidate.FILES", ("README.md", "go.mod")):
                    with patch("package_candidate.os.open", side_effect=observe_open), patch("package_candidate.ZipFile.writestr", new=observe_write):
                        with self.assertRaisesRegex(ValueError, "source changed"):
                            build(output)
                self.assertFalse(output.exists())
                self.assertEqual(source.read_bytes(), b"changed after first source was read")
                self.assertEqual(set(root.iterdir()), {source, second})

    def test_failed_archive_write_does_not_leave_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "candidate.zip"
            previous = root / "previous.zip"
            previous.write_bytes(b"previous fixture")
            with patch("package_candidate.ZipFile.writestr", side_effect=OSError("synthetic write failure")):
                with self.assertRaises(OSError):
                    build(output)
            self.assertFalse(output.exists())
            self.assertEqual(previous.read_bytes(), b"previous fixture")

    def test_publish_only_complete_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "candidate.zip"
            original = ZipFile.writestr

            def observe(archive, *args, **kwargs):
                self.assertFalse(output.exists(), "partial archive was visible")
                return original(archive, *args, **kwargs)

            with patch("package_candidate.ZipFile.writestr", new=observe):
                digest = build(output)
            self.assertEqual(sha256(output.read_bytes()).hexdigest(), digest)
            self.assertEqual(set(root.iterdir()), {output})
            with ZipFile(output) as archive:
                self.assertIsNone(archive.testzip())

    def test_concurrent_destination_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "candidate.zip"
            original = ZipFile.writestr

            def concurrent(archive, *args, **kwargs):
                if not output.exists():
                    output.write_bytes(b"other candidate")
                return original(archive, *args, **kwargs)

            with patch("package_candidate.ZipFile.writestr", new=concurrent):
                with self.assertRaises(FileExistsError):
                    build(output)
            self.assertEqual(output.read_bytes(), b"other candidate")
            self.assertEqual(set(root.iterdir()), {output})

    def test_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = root / "a.zip", root / "b.zip"
            digest = build(a)
            self.assertEqual(digest, build(b))
            self.assertEqual(a.read_bytes(), b.read_bytes())
            with self.assertRaises(FileExistsError):
                build(a)
            clean = root / "clean"
            with ZipFile(a) as archive:
                self.assertIsNone(archive.testzip())
                manifest = json.loads(archive.read("MANIFEST.json"))
                self.assertEqual(set(archive.namelist()), set(FILES) | {"MANIFEST.json"})
                self.assertEqual(set(manifest["sha256"]), set(FILES))
                for name, checksum in manifest["sha256"].items():
                    self.assertEqual(sha256(archive.read(name)).hexdigest(), checksum)
                archive.extractall(clean)
            rebuilt = root / "rebuilt.zip"
            subprocess.run([sys.executable, "scripts/package_candidate.py", str(rebuilt)],
                           cwd=clean, check=True)
            self.assertEqual(a.read_bytes(), rebuilt.read_bytes())
            self.assertEqual(
                {path.name for path in clean.glob("*_test.go")},
                {path.name for path in Path(__file__).resolve().parents[1].glob("*_test.go")},
            )
            env = {**os.environ, "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off"}
            demo = subprocess.check_output(["go", "run", "."], cwd=clean, env=env, text=True)
            self.assertIn("Auth Service Go: library demo.", demo)
            binary = root / ("demo.exe" if os.name == "nt" else "demo")
            subprocess.run(["go", "build", "-buildvcs=false", "-o", str(binary), "."], cwd=clean, env=env, check=True)
            sample = subprocess.run([str(binary), "--demo"], cwd=clean, env=env,
                                    check=True, capture_output=True, text=True)
            self.assertEqual(sample.stdout, "Missing credential: 401\nUser credential: 403\nAdmin credential: 204\n")
            self.assertEqual(sample.stderr, "")
            help_result = subprocess.run([str(binary), "--help"], cwd=clean, env=env,
                                         check=True, capture_output=True, text=True)
            self.assertIn("--demo", help_result.stdout)
            rejected = subprocess.run([str(binary), "--unknown"], cwd=clean, env=env,
                                      capture_output=True, text=True)
            self.assertEqual(rejected.returncode, 2)
            self.assertEqual(rejected.stdout, "")
            self.assertIn("Usage:", rejected.stderr)
            subprocess.run(["go", "test", "-count=1", "-v", "./..."],
                           cwd=clean, env=env, check=True)
            print(f"Candidate 2x: {a.stat().st_size} bytes SHA256 {digest}")


if __name__ == "__main__":
    unittest.main()
