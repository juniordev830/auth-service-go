"""Check archive integrity and real extracted demo/HTTP regression."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from zipfile import ZipFile

from package_candidate import FILES, build


class CandidateTest(unittest.TestCase):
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
            env = {**os.environ, "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off"}
            demo = subprocess.check_output(["go", "run", "."], cwd=clean, env=env, text=True)
            self.assertIn("Auth Service Go: library demo.", demo)
            subprocess.run(["go", "test", "-run", "TestAuthorizationBoundaryOverHTTP|TestVerifyJWTRejectsAmbiguousJSONObjects",
                            "-v", "./..."], cwd=clean, env=env, check=True)
            print(f"Candidate 2x: {a.stat().st_size} bytes SHA256 {digest}")


if __name__ == "__main__":
    unittest.main()
