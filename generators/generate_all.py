"""Single deterministic entry point generating Tier S or v2 (.cache/) benchmark datasets."""

from __future__ import annotations

import argparse
import importlib
from pathlib import Path
from typing import Any

try:
    from .gen_documents import write_documents
    from .gen_hosted_splits import (
        ALLOWED_TIER_A_HOST_SOURCES,
        ALLOWED_TIER_B_HOST_SOURCES,
        DEFAULT_HOLDOUT_PER_DETECTOR,
        write_hosted_splits,
    )
    from .gen_negative_noise import PER_FILE_TARGET_BYTES, write_negative_noise
    from .gen_splits import write_splits
except ImportError:
    from gen_documents import write_documents
    from gen_hosted_splits import (
        ALLOWED_TIER_A_HOST_SOURCES,
        ALLOWED_TIER_B_HOST_SOURCES,
        DEFAULT_HOLDOUT_PER_DETECTOR,
        write_hosted_splits,
    )
    from gen_negative_noise import PER_FILE_TARGET_BYTES, write_negative_noise
    from gen_splits import write_splits


def _discover_default_host_sources(hosts_dir: Path, *, allow_restricted: bool) -> list[str]:
    if not hosts_dir.is_dir():
        return []
    found: set[str] = set()
    roots: list[tuple[Path, set[str]]] = [
        (hosts_dir, set(ALLOWED_TIER_A_HOST_SOURCES) | (set(ALLOWED_TIER_B_HOST_SOURCES) if allow_restricted else set())),
        (hosts_dir / "tier_a", set(ALLOWED_TIER_A_HOST_SOURCES)),
    ]
    if allow_restricted:
        roots.append((hosts_dir / "tier_b", set(ALLOWED_TIER_B_HOST_SOURCES)))

    for root, allowed in roots:
        if not root.is_dir():
            continue
        for child in sorted(root.iterdir()):
            if child.is_dir() and child.name.lower() in allowed:
                found.add(child.name.lower())
    return sorted(found)


def _lazy_import_documents_v2() -> Any | None:
    for mod_name in ("generators.gen_documents_v2", "gen_documents_v2"):
        try:
            return importlib.import_module(mod_name)
        except ModuleNotFoundError as exc:
            if exc.name in (mod_name, "generators", "gen_documents_v2"):
                continue
            raise
    return None


def generate_all(
    out_root: Path,
    *,
    mode: str = "tier_s",
    splits_seed: int = 20250101,
    noise_seed: int = 20250202,
    docs_seed: int = 20250303,
    per_file_noise_bytes: int = PER_FILE_TARGET_BYTES,
    docs_per_format: int = 6,
    hosts_dir: Path | None = None,
    hosted_out: Path | None = None,
    hosted_seed: int = 20250404,
    holdout_per_detector: int = DEFAULT_HOLDOUT_PER_DETECTOR,
    allow_restricted: bool = False,
    host_sources: list[str] | tuple[str, ...] | None = None,
    documents_v2_out: Path | None = None,
) -> dict[str, object]:
    """Deterministically generate Tier S datasets (`--mode tier_s`) or v2 `.cache/` datasets (`--mode v2`)."""
    if mode not in ("tier_s", "v2"):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'tier_s' or 'v2'")

    if mode == "tier_s":
        split_counts = write_splits(out_root, base_seed=splits_seed)
        noise_stats = write_negative_noise(out_root, seed=noise_seed, per_file_bytes=per_file_noise_bytes)
        manifest = write_documents(out_root, seed=docs_seed, docs_per_format=docs_per_format)
        return {
            "mode": "tier_s",
            "splits": split_counts,
            "negative_noise_bytes": sum(noise_stats.values()),
            "documents_count": len(manifest),
        }

    # mode == "v2": build .cache/hosted_splits/ (if hosts exist) and optional .cache/documents_v2/
    resolved_hosts_dir = hosts_dir if hosts_dir is not None else (out_root / ".cache")
    resolved_hosted_out = hosted_out if hosted_out is not None else (out_root / ".cache" / "hosted_splits")
    resolved_docs_v2_out = documents_v2_out if documents_v2_out is not None else (out_root / ".cache" / "documents_v2")

    hosted_result: dict[str, Any]
    effective_host_sources = host_sources
    discovered_default: list[str] | None = None
    if hosts_dir is None and host_sources is None:
        discovered_default = _discover_default_host_sources(resolved_hosts_dir, allow_restricted=allow_restricted)
        effective_host_sources = discovered_default

    if hosts_dir is None and host_sources is None and not discovered_default:
        hosted_result = {"skipped": "no_hosts_found", "hosts_dir": str(resolved_hosts_dir)}
    else:
        hosted_result = write_hosted_splits(
            resolved_hosts_dir,
            resolved_hosted_out,
            seed=hosted_seed,
            holdout_per_detector=holdout_per_detector,
            allow_restricted=allow_restricted,
            host_sources=effective_host_sources,
            repo_root=out_root,
        )

    docs_v2_mod = _lazy_import_documents_v2()
    docs_v2_result: dict[str, Any]
    if docs_v2_mod is not None and hasattr(docs_v2_mod, "write_documents_v2"):
        v2_manifest = docs_v2_mod.write_documents_v2(resolved_docs_v2_out, seed=docs_seed)
        docs_v2_result = {"documents_count": len(v2_manifest), "out": str(resolved_docs_v2_out)}
    else:
        docs_v2_result = {"skipped": "gen_documents_v2_not_available"}

    return {
        "mode": "v2",
        "hosted_splits": hosted_result,
        "documents_v2": docs_v2_result,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Deterministically generate angryscan-benchmarks datasets.")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent.parent, help="Output root directory")
    parser.add_argument(
        "--mode",
        choices=("tier_s", "v2"),
        default="tier_s",
        help="Generation contour: frozen 'tier_s' (default) or local '.cache/' 'v2'",
    )
    parser.add_argument("--splits-seed", type=int, default=20250101)
    parser.add_argument("--noise-seed", type=int, default=20250202)
    parser.add_argument("--docs-seed", type=int, default=20250303)
    parser.add_argument("--docs-per-format", type=int, default=6)
    parser.add_argument("--hosts-dir", type=Path, default=None, help="v2 hosts directory (default: <out>/.cache)")
    parser.add_argument("--hosted-out", type=Path, default=None, help="v2 hosted splits output directory")
    parser.add_argument("--hosted-seed", type=int, default=20250404)
    parser.add_argument("--holdout-per-detector", type=int, default=DEFAULT_HOLDOUT_PER_DETECTOR)
    parser.add_argument("--allow-restricted", action="store_true")
    parser.add_argument(
        "--host-sources",
        nargs="+",
        default=None,
        help="Optional explicit list of host source IDs for v2 mode (e.g. nerel tab creddata)",
    )
    parser.add_argument("--documents-v2-out", type=Path, default=None, help="v2 documents output directory")
    args = parser.parse_args()

    parsed_sources: list[str] | None = None
    if args.host_sources:
        parsed_sources = [tok.strip() for raw in args.host_sources for tok in raw.split(",") if tok.strip()]

    summary = generate_all(
        args.out,
        mode=args.mode,
        splits_seed=args.splits_seed,
        noise_seed=args.noise_seed,
        docs_seed=args.docs_seed,
        docs_per_format=args.docs_per_format,
        hosts_dir=args.hosts_dir,
        hosted_out=args.hosted_out,
        hosted_seed=args.hosted_seed,
        holdout_per_detector=args.holdout_per_detector,
        allow_restricted=args.allow_restricted,
        host_sources=parsed_sources,
        documents_v2_out=args.documents_v2_out,
    )
    if args.mode == "tier_s":
        print(
            f"Generated all datasets under {args.out}: "
            f"splits={summary['splits']}, "
            f"negative_noise={summary['negative_noise_bytes']} bytes, "
            f"documents={summary['documents_count']}"
        )
    else:
        print(
            f"Generated v2 datasets under {args.out}: "
            f"hosted_splits={summary['hosted_splits']}, "
            f"documents_v2={summary['documents_v2']}"
        )


if __name__ == "__main__":
    main()
