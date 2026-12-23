"""Freeze SHA-256 checksums of every existing V1 receipt under artifacts/eval/.

Run from the repository root. Writes artifacts/v2/v1_receipt_checksums.json.
"""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL_DIR = ROOT / "artifacts" / "eval"
OUT = ROOT / "artifacts" / "v2" / "v1_receipt_checksums.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    entries = {}
    for path in sorted(p for p in EVAL_DIR.rglob("*") if p.is_file()):
        rel = path.relative_to(ROOT).as_posix()
        entries[rel] = {"sha256": sha256(path), "bytes": path.stat().st_size}
    payload = {
        "schema": "aegismcp.v1_receipt_checksums.v1",
        "frozen_at_commit": "v1.0-baseline",
        "root": "artifacts/eval",
        "file_count": len(entries),
        "files": entries,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} with {len(entries)} files")


if __name__ == "__main__":
    main()
