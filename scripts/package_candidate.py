"""Build a deterministic internal source-only candidate."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "README.md", "go.mod", "main.go", "authorization.go", "http_authorization.go",
    "middleware.go", "jwt_object.go", "authorization_test.go", "claims_bounds_test.go",
    "http_authorization_test.go", "main_test.go", "middleware_test.go",
    "jwt_object_test.go", "jwt_benchmark_test.go", "docs/CANDIDATO.md",
    "docs/ENGENHARIA_REVERSA.md", "docs/GUIA_DE_VALIDACAO.md",
)


def build(destination):
    entries = {}
    for name in FILES:
        path = ROOT / name
        if not path.is_file() or path.resolve() != path:
            raise ValueError("candidate requires regular source files")
        entries[name] = path.read_bytes()
    entries["MANIFEST.json"] = (json.dumps({
        "version": "0.1.1", "status": "internal-educational-source-candidate",
        "sha256": {name: sha256(data).hexdigest() for name, data in entries.items()},
    }, sort_keys=True, indent=2) + "\n").encode("utf-8")
    with ZipFile(destination, "x") as archive:
        for name, data in sorted(entries.items()):
            info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    return sha256(destination.read_bytes()).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    print(build(parser.parse_args().output))
