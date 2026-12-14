"""Single deterministic entry point generating splits/, negative_noise/, and documents/."""

from __future__ import annotations

import argparse
from pathlib import Path

try:
    from .gen_documents import write_documents
    from .gen_negative_noise import PER_FILE_TARGET_BYTES, write_negative_noise
    from .gen_splits import write_splits
except ImportError:
    from gen_documents import write_documents
    from gen_negative_noise import PER_FILE_TARGET_BYTES, write_negative_noise
    from gen_splits import write_splits


def generate_all(
    out_root: Path,
    *,
    splits_seed: int = 20250101,
    noise_seed: int = 20250202,
    docs_seed: int = 20250303,
    per_file_noise_bytes: int = PER_FILE_TARGET_BYTES,
    docs_per_format: int = 6,
) -> dict[str, object]:
    """Deterministically generate splits, negative_noise, and documents under out_root."""
    split_counts = write_splits(out_root, base_seed=splits_seed)
    noise_stats = write_negative_noise(out_root, seed=noise_seed, per_file_bytes=per_file_noise_bytes)
    manifest = write_documents(out_root, seed=docs_seed, docs_per_format=docs_per_format)
    return {
        "splits": split_counts,
        "negative_noise_bytes": sum(noise_stats.values()),
        "documents_count": len(manifest),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Deterministically generate all angryscan-benchmarks datasets.")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent.parent, help="Output root directory")
    parser.add_argument("--splits-seed", type=int, default=20250101)
    parser.add_argument("--noise-seed", type=int, default=20250202)
    parser.add_argument("--docs-seed", type=int, default=20250303)
    parser.add_argument("--docs-per-format", type=int, default=6)
    args = parser.parse_args()

    summary = generate_all(
        args.out,
        splits_seed=args.splits_seed,
        noise_seed=args.noise_seed,
        docs_seed=args.docs_seed,
        docs_per_format=args.docs_per_format,
    )
    print(
        f"Generated all datasets under {args.out}: "
        f"splits={summary['splits']}, "
        f"negative_noise={summary['negative_noise_bytes']} bytes, "
        f"documents={summary['documents_count']}"
    )


if __name__ == "__main__":
    main()
