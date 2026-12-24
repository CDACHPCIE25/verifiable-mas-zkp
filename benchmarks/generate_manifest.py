"""Generate reproducible artifact manifest with SHA-256 hashes, LOC counts, and build commands."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def count_nonempty_loc(paths: list[Path]) -> tuple[int, int]:
    total = 0
    for p in paths:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        total += sum(1 for ln in lines if ln.strip())
    return len(paths), total


def main() -> None:
    categories = {
        "circom": sorted((REPO_ROOT / "circuits").glob("*.circom")),
        "solidity": sorted(
            [p for p in (REPO_ROOT / "contracts").glob("*.sol") if p.name != "Groth16Verifier.sol"]
        ),
        "ml_and_scripts": sorted(
            [*(REPO_ROOT / "python_ref").glob("*.py"), *(REPO_ROOT / "scripts").glob("*.*")]
        ),
        "interop": sorted((REPO_ROOT / "interop").glob("*.py")),
        "benchmarks": sorted(
            [p for p in (REPO_ROOT / "benchmarks").glob("*") if p.suffix in {".py", ".mjs"}]
        ),
        "tests": sorted(
            [
                *(REPO_ROOT / "tests").glob("*.py"),
                *(REPO_ROOT / "tests" / "contracts").glob("*.js"),
            ]
        ),
    }

    loc_summary = {}
    total_files = 0
    total_loc = 0
    for cat, files in categories.items():
        n_files, n_loc = count_nonempty_loc(files)
        loc_summary[cat] = {
            "files": n_files,
            "nonEmptyLoc": n_loc,
            "paths": [str(f.relative_to(REPO_ROOT)).replace("\\", "/") for f in files],
        }
        total_files += n_files
        total_loc += n_loc

    hashed_artifacts = [
        "circuits/mlp_inference.circom",
        "circuits/small.circom",
        "circuits/medium.circom",
        "circuits/large.circom",
        "circuits/small_unpacked.circom",
        "contracts/AgentRegistry.sol",
        "contracts/InferenceVerifier.sol",
        "contracts/Groth16Verifier.sol",
        "build/ptau/pot16_final.ptau",
        "build/small/verification_key.json",
        "build/medium/verification_key.json",
        "build/large/verification_key.json",
        "build/small_unpacked/verification_key.json",
    ]

    hashes = {}
    for rel in hashed_artifacts:
        p = REPO_ROOT / rel
        if p.exists():
            hashes[rel] = {
                "bytes": p.stat().st_size,
                "sha256": sha256_file(p),
            }

    manifest = {
        "repositoryName": "verifiable-mas-zkp",
        "publicUrl": "https://github.com/CDACHPCIE25/verifiable-mas-zkp",
        "releaseTag": "v1.1.0",
        "toolchain": {
            "circom": "2.2.3 (--O2 optimization)",
            "snarkjs": "0.7.5 (Groth16, BN254 / bn128)",
            "solidity": "0.8.20 (Hardhat, optimizer 200 runs, evmVersion: paris)",
            "pythonVenv": "Python 3.10.11",
        },
        "powersOfTauSetup": {
            "file": "build/ptau/pot16_final.ptau",
            "power": 16,
            "maxConstraints": 65536,
            "warning": "Local deterministic single-contributor setup for reproducible benchmarking only; NOT production multiparty ceremony security.",
            "phase2Command": "node scripts/setup_tiers.mjs --tier all (snarkjs zKey.newZKey -> zKey.contribute('LocalPhase2', 'verifiable-mas-zkp-<tier>-seed') -> zKey.exportVerificationKey)",
        },
        "sourceInventory": {
            "totalFiles": total_files,
            "totalNonEmptyLoc": total_loc,
            "byCategory": loc_summary,
        },
        "sha256": hashes,
    }

    out_path = REPO_ROOT / "benchmarks" / "artifact_manifest.json"
    out_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Wrote {out_path} ({total_files} files, {total_loc} non-empty LOC)")


if __name__ == "__main__":
    main()
