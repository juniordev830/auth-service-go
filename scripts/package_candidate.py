"""Build a deterministic internal source-only candidate."""
import argparse
from hashlib import sha256
import json
import os
import stat
import tempfile
from pathlib import Path
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
MAX_SOURCE_BYTES = 2 * 1024 * 1024
FILES = (
    "README.md", "go.mod", "main.go", "authorization.go", "http_authorization.go",
    "middleware.go", "jwt_object.go", "authorization_test.go", "claims_bounds_test.go",
    "http_authorization_test.go", "main_test.go", "middleware_test.go",
    "jwt_object_test.go", "jwt_benchmark_test.go", "docs/CANDIDATO.md",
    "docs/ENGENHARIA_REVERSA.md", "docs/GUIA_DE_VALIDACAO.md",
    "scripts/package_candidate.py", "scripts/test_candidate.py",
)


def source_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def verify_sources(identities):
    """Reject detectable cross-file changes; this is not an atomic snapshot."""
    for name, expected in identities.items():
        path = ROOT / name
        try:
            if path.resolve() != path or source_identity(path.lstat()) != expected:
                raise ValueError("candidate source changed during packaging")
        except OSError as exc:
            raise ValueError("candidate source changed during packaging") from exc


def build(destination):
    entries = {}
    identities = {}
    for name in FILES:
        path = ROOT / name
        if not path.is_file() or path.resolve() != path:
            raise ValueError("candidate requires regular source files")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("candidate requires regular source files with one hard link")
            if info.st_size > MAX_SOURCE_BYTES:
                raise ValueError("candidate source exceeds 2 MiB")
            data = source.read(MAX_SOURCE_BYTES + 1)
            if len(data) > MAX_SOURCE_BYTES:
                raise ValueError("candidate source exceeds 2 MiB")
            # Refuse detectable edits or replacement during the read before
            # committing bytes to the manifest. This is not an atomic snapshot
            # of the whole checkout; callers must stop concurrent editing.
            after = os.fstat(source.fileno())
            try:
                named = path.lstat()
            except OSError as exc:
                raise ValueError("candidate source changed during read") from exc
            if (len(data) != info.st_size or path.resolve() != path
                    or source_identity(info) != source_identity(after)
                    or source_identity(after) != source_identity(named)):
                raise ValueError("candidate source changed during read")
            entries[name] = data
            identities[name] = source_identity(after)
    verify_sources(identities)
    entries["MANIFEST.json"] = (json.dumps({
        "version": "0.1.1", "status": "internal-educational-source-candidate",
        "sha256": {name: sha256(data).hexdigest() for name, data in entries.items()},
    }, sort_keys=True, indent=2) + "\n").encode("utf-8")
    # The final name must never expose partially written bytes. Stage in a
    # private sibling directory, then publish the completed archive exclusively.
    # A trusted destination parent and hard-link support are required.
    destination = Path(destination)
    with tempfile.TemporaryDirectory(prefix=".auth-candidate-", dir=destination.parent) as temporary:
        staged = Path(temporary) / "candidate.zip"
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(staged, flags, 0o600), "w+b") as output:
            with ZipFile(output, "w") as archive:
                for name, data in sorted(entries.items()):
                    info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    archive.writestr(info, data)
            output.seek(0)
            digest = sha256(output.read()).hexdigest()
        verify_sources(identities)
        os.link(staged, destination)
    return digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    print(build(parser.parse_args().output))
