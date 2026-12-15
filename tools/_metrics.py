"""Shared statistical, matching, provenance, and privacy metrics for Boundary 1 & 2 (Python 3 stdlib)."""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import random
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REGISTRY_PATH = REPO_ROOT / "datasets" / "registry.toml"
DEFAULT_ANGRYSCAN_ROOT = REPO_ROOT.parent / "angryscan"
WILSON_Z_95 = 1.959963984540054
WILSON_ALLOWED_METRICS: frozenset[str] = frozenset({"recall", "precision", "clean_doc_fp_rate"})
WILSON_FORBIDDEN_METRICS: frozenset[str] = frozenset(
    {"f1", "fp_per_mib", "fp/mib", "fp_per_1000_docs", "fp/1000 docs"}
)


class PrivacyPolicyError(PermissionError):
    """Raised when a privacy or tier access guardrail is violated."""


class StatisticalGuardError(ValueError):
    """Raised when a statistical estimator is invoked outside its valid assumptions."""


def prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    """Compute (precision, recall, f1) using design.md §6.1 zero-denominator rules."""
    if tp + fp == 0:
        precision = 1.0 if fn == 0 else 0.0
    else:
        precision = tp / (tp + fp)
    if tp + fn == 0:
        recall = 1.0
    else:
        recall = tp / (tp + fn)
    f1 = 0.0 if (precision + recall) == 0.0 else (2.0 * precision * recall / (precision + recall))
    return precision, recall, f1


def prf_dict(tp: int, fp: int, fn: int) -> dict[str, Any]:
    """Return rounded TP/FP/FN + precision/recall/f1 summary dictionary."""
    precision, recall, f1 = prf(tp, fp, fn)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "support": tp + fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
    }


def compute_micro_macro(
    per_detector_counts: dict[str, tuple[int, int, int]],
    *,
    n_min: int = 10,
) -> dict[str, Any]:
    """Compute Micro, Macro_all (support >= 1), and Macro_supported (support >= n_min)."""
    total_tp = 0
    total_fp = 0
    total_fn = 0
    all_rows: list[tuple[float, float, float]] = []
    sup_rows: list[tuple[float, float, float]] = []

    for det_key in sorted(per_detector_counts):
        tp, fp, fn = per_detector_counts[det_key]
        total_tp += tp
        total_fp += fp
        total_fn += fn
        support = tp + fn
        if support >= 1:
            p_d, r_d, f1_d = prf(tp, fp, fn)
            all_rows.append((p_d, r_d, f1_d))
            if support >= n_min:
                sup_rows.append((p_d, r_d, f1_d))

    def _avg_macro(rows: list[tuple[float, float, float]]) -> dict[str, Any]:
        if not rows:
            return {
                "detectors_count": 0,
                "precision": None,
                "recall": None,
                "f1": None,
            }
        n = len(rows)
        return {
            "detectors_count": n,
            "precision": round(sum(r[0] for r in rows) / n, 6),
            "recall": round(sum(r[1] for r in rows) / n, 6),
            "f1": round(sum(r[2] for r in rows) / n, 6),
        }

    return {
        "micro": prf_dict(total_tp, total_fp, total_fn),
        "macro_all": _avg_macro(all_rows),
        "macro_supported": {
            "n_min": n_min,
            **_avg_macro(sup_rows),
        },
    }


def _percentile(sorted_vals: Sequence[float], q: float) -> float:
    n = len(sorted_vals)
    if n == 1:
        return sorted_vals[0]
    idx = q * (n - 1)
    lo = int(math.floor(idx))
    hi = min(lo + 1, n - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _finalize_bootstrap_values(
    valid_vals: list[float],
    *,
    degenerate: int,
    n_bootstrap: int,
    max_degenerate_rate: float,
) -> dict[str, Any] | None:
    degenerate_rate = degenerate / n_bootstrap
    if degenerate_rate > max_degenerate_rate or not valid_vals:
        return None
    valid_vals.sort()
    return {
        "low": round(_percentile(valid_vals, 0.025), 6),
        "high": round(_percentile(valid_vals, 0.975), 6),
        "method": "percentile",
        "b": n_bootstrap,
        "valid_b": len(valid_vals),
        "degenerate_count": degenerate,
        "degenerate_rate": round(degenerate_rate, 6),
    }


def cluster_block_bootstrap_ci(
    clusters: Sequence[Any],
    metric_fn: Callable[[Sequence[Any]], float | None],
    *,
    n_bootstrap: int = 1000,
    seed: int = 20250404,
    max_degenerate_rate: float = 0.05,
) -> dict[str, Any] | None:
    """Compute percentile 95% CI [2.5%, 97.5%] by resampling clusters with replacement.

    `metric_fn(sampled_clusters)` must return `None` for degenerate iterations (`support == 0`).
    If no clusters exist or the degenerate fraction exceeds `max_degenerate_rate`, returns `None`.
    """
    return cluster_block_bootstrap_multi_ci(
        clusters,
        {"_single": metric_fn},
        n_bootstrap=n_bootstrap,
        seed=seed,
        max_degenerate_rate=max_degenerate_rate,
    )["_single"]


def cluster_block_bootstrap_multi_ci(
    clusters: Sequence[Any],
    metric_fns: dict[str, Callable[[Sequence[Any]], float | None]],
    *,
    n_bootstrap: int = 1000,
    seed: int = 20250404,
    max_degenerate_rate: float = 0.05,
) -> dict[str, dict[str, Any] | None]:
    """Compute percentile 95% CIs across multiple metrics using shared cluster bootstrap draws."""
    if n_bootstrap < 1000:
        raise ValueError(f"n_bootstrap must be >= 1000, got {n_bootstrap}")
    n_clusters = len(clusters)
    out: dict[str, dict[str, Any] | None] = {name: None for name in metric_fns}
    if n_clusters == 0:
        return out

    active_names = [name for name, fn in metric_fns.items() if fn(clusters) is not None]
    if not active_names:
        return out

    rng = random.Random(seed)
    valid_by_name: dict[str, list[float]] = {name: [] for name in active_names}
    degenerate_by_name: dict[str, int] = {name: 0 for name in active_names}

    for _ in range(n_bootstrap):
        sample = [clusters[rng.randrange(n_clusters)] for _ in range(n_clusters)]
        for name in active_names:
            val = metric_fns[name](sample)
            if val is None or not math.isfinite(val):
                degenerate_by_name[name] += 1
            else:
                valid_by_name[name].append(float(val))

    for name in active_names:
        out[name] = _finalize_bootstrap_values(
            valid_by_name[name],
            degenerate=degenerate_by_name[name],
            n_bootstrap=n_bootstrap,
            max_degenerate_rate=max_degenerate_rate,
        )
    return out


def wilson_ci(
    successes: int,
    trials: int,
    *,
    metric_name: str,
    clustered: bool = False,
    z: float = WILSON_Z_95,
) -> dict[str, float] | None:
    """Compute Wilson 95% CI strictly for independent i.i.d. binomial proportions."""
    if clustered:
        raise StatisticalGuardError(
            "Wilson CI is forbidden on clustered data (source_group_id clusters); use cluster block-bootstrap CI"
        )
    norm_metric = metric_name.strip().lower()
    if norm_metric in WILSON_FORBIDDEN_METRICS or norm_metric not in WILSON_ALLOWED_METRICS:
        raise StatisticalGuardError(
            f"Wilson CI is strictly forbidden for metric {metric_name!r}; allowed: {sorted(WILSON_ALLOWED_METRICS)}"
        )
    if trials < 0 or successes < 0 or successes > trials:
        raise ValueError(f"Invalid binomial counts: successes={successes}, trials={trials}")
    if trials == 0:
        return None

    p = successes / trials
    z2 = z * z
    denom = 1.0 + z2 / trials
    center = (p + z2 / (2.0 * trials)) / denom
    rad = (z * math.sqrt((p * (1.0 - p) / trials) + (z2 / (4.0 * trials * trials)))) / denom
    return {
        "low": round(max(0.0, center - rad), 6),
        "high": round(min(1.0, center + rad), 6),
        "trials": trials,
        "successes": successes,
    }


@dataclass
class ClusterStats:
    """Per-source_group_id sufficient statistics for Cluster Block-Bootstrap."""

    group_id: str
    per_detector: dict[str, list[int]] = field(default_factory=dict)  # det -> [tp, fp, fn]
    total_tp: int = 0
    total_fp: int = 0
    total_fn: int = 0
    noise_fp: int = 0
    total_bytes: int = 0
    total_docs: int = 0
    clean_docs_total: int = 0
    clean_docs_with_fp: int = 0
    clean_fp: int = 0
    clean_bytes: int = 0

    def add_det(self, det_key: str, tp: int = 0, fp: int = 0, fn: int = 0) -> None:
        bucket = self.per_detector.get(det_key)
        if bucket is None:
            self.per_detector[det_key] = [tp, fp, fn]
        else:
            bucket[0] += tp
            bucket[1] += fp
            bucket[2] += fn
        self.total_tp += tp
        self.total_fp += fp
        self.total_fn += fn


def compute_noise_metrics(
    *,
    fp: int,
    total_bytes: int,
    total_docs: int,
    clean_docs_total: int,
    clean_docs_with_fp: int,
    clean_fp: int = 0,
    clean_bytes: int = 0,
) -> dict[str, Any]:
    """Compute triple noise normalization: FP/MiB, FP/1000 docs, and Clean-Doc FP Rate."""
    fp_per_mib = round((fp * 1_048_576.0) / total_bytes, 6) if total_bytes > 0 else None
    fp_per_1000_docs = round((fp * 1000.0) / total_docs, 6) if total_docs > 0 else None
    clean_doc_fp_rate = (
        round(clean_docs_with_fp / clean_docs_total, 6) if clean_docs_total > 0 else None
    )
    clean_fp_per_mib = (
        round((clean_fp * 1_048_576.0) / clean_bytes, 6) if clean_bytes > 0 else None
    )
    return {
        "fp": fp,
        "total_bytes": total_bytes,
        "total_docs": total_docs,
        "fp_per_mib": fp_per_mib,
        "fp_per_1000_docs": fp_per_1000_docs,
        "clean_docs_total": clean_docs_total,
        "clean_docs_with_fp": clean_docs_with_fp,
        "clean_doc_fp_rate": clean_doc_fp_rate,
        "clean_fp": clean_fp,
        "clean_bytes": clean_bytes,
        "clean_fp_per_mib": clean_fp_per_mib,
    }


def compute_ece_and_brier(samples: Iterable[tuple[float, bool]]) -> tuple[float, float]:
    """Compute 10-bin equal-width ECE and Brier score."""
    sample_list = list(samples)
    if not sample_list:
        return 0.0, 0.0
    bin_counts = [0] * 10
    bin_conf_sum = [0.0] * 10
    bin_tp_sum = [0.0] * 10
    brier_sum = 0.0
    for conf, is_tp in sample_list:
        p = min(max(conf, 0.0), 1.0) if math.isfinite(conf) else 0.0
        y = 1.0 if is_tp else 0.0
        diff = p - y
        brier_sum += diff * diff
        b = min(int(math.floor(p * 10.0)), 9)
        bin_counts[b] += 1
        bin_conf_sum[b] += p
        bin_tp_sum[b] += y

    n = float(len(sample_list))
    brier = brier_sum / n
    ece = 0.0
    for m in range(10):
        c = bin_counts[m]
        if c > 0:
            acc = bin_tp_sum[m] / c
            mean_conf = bin_conf_sum[m] / c
            ece += (c / n) * abs(acc - mean_conf)
    return round(ece, 6), round(brier, 6)


class EphemeralHmacRedactor:
    """In-RAM ephemeral 256-bit salted HMAC-SHA256 span redactor (never persisted to disk)."""

    def __init__(self) -> None:
        self._salt: bytes = os.urandom(32)

    def hmac_span(self, raw_bytes: bytes) -> str:
        """Compute keyed HMAC-SHA256 hex digest for a raw UTF-8 span."""
        return hmac.new(self._salt, raw_bytes, "sha256").hexdigest()

    def make_miss(
        self,
        *,
        kind: str,
        doc_id: str,
        detector_key: str,
        start: int,
        end: int,
        raw_bytes: bytes,
        profile: str,
        medium: str,
        field_index: int | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        """Build a sanitized miss entry without raw values or unsalted hashes."""
        entry: dict[str, Any] = {
            "kind": kind,
            "doc_id": doc_id,
            "profile": profile,
            "medium": medium,
            "detector_key": detector_key,
            "start": start,
            "end": end,
            "span_hmac": self.hmac_span(raw_bytes),
        }
        if field_index is not None:
            entry["field_index"] = field_index
        if reason:
            entry["reason"] = reason
        return entry


def span_iou(a_start: int, a_end: int, b_start: int, b_end: int) -> float:
    """Compute byte-span Intersection-over-Union for half-open intervals [start, end)."""
    inter = min(a_end, b_end) - max(a_start, b_start)
    if inter <= 0:
        return 0.0
    union = (a_end - a_start) + (b_end - b_start) - inter
    return inter / union if union > 0 else 0.0


def _git_sha(repo_dir: Path) -> str | None:
    if not repo_dir.is_dir():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha or None


def file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def detect_python_env_lock_sha256(repo_root: Path = REPO_ROOT) -> str:
    """Return 'stdlib-only' outside .venv, or SHA-256 of requirements-venv.lock inside .venv."""
    in_venv = (sys.prefix != sys.base_prefix) or (".venv" in Path(sys.executable).parts)
    if not in_venv:
        return "stdlib-only"
    lock_path = repo_root / "requirements-venv.lock"
    if lock_path.is_file():
        return file_sha256(lock_path)
    return "venv-unlocked"


def load_registry_sources_config(
    registry_path: Path = DEFAULT_REGISTRY_PATH,
) -> dict[str, dict[str, Any]]:
    """Load per-source evaluation defaults (schema_scope, eval_only, etc.) from registry.toml."""
    configs: dict[str, dict[str, Any]] = {}
    if not registry_path.is_file():
        return configs
    data = tomllib.loads(registry_path.read_text(encoding="utf-8"))
    for src in data.get("sources") or []:
        if not isinstance(src, dict):
            continue
        sid = str(src.get("id") or "").strip()
        if not sid:
            continue
        entry = {
            "id": sid,
            "tier": str(src.get("tier") or ""),
            "eval_only": bool(src.get("eval_only", False)),
            "schema_scope_mode": str(src.get("schema_scope_mode") or "whitelist"),
            "schema_scope": [str(x) for x in (src.get("schema_scope") or [])],
            "out_of_schema_candidates": [str(x) for x in (src.get("out_of_schema_candidates") or [])],
            "clean_sentence_fp_all_detectors": bool(src.get("clean_sentence_fp_all_detectors", False)),
        }
        configs[sid] = entry
        if sid == "creddata":
            configs["creddata_f"] = entry
    return configs


def load_dataset_pins(
    source_ids: Iterable[str],
    registry_path: Path = DEFAULT_REGISTRY_PATH,
) -> dict[str, dict[str, Any]]:
    """Load dataset provenance pins from datasets/registry.toml for evaluated source_ids."""
    wanted = {s for s in source_ids if s}
    pins: dict[str, dict[str, Any]] = {}
    if not wanted or not registry_path.is_file():
        return pins
    data = tomllib.loads(registry_path.read_text(encoding="utf-8"))
    for src in data.get("sources") or []:
        if not isinstance(src, dict):
            continue
        sid = str(src.get("id") or "")
        # hosted_splits may record source_id="creddata_f" which maps to registry source "creddata"
        match_keys = [sid]
        if sid == "creddata" and "creddata_f" in wanted:
            match_keys.append("creddata_f")
        for key in match_keys:
            if key in wanted:
                pins[key] = {
                    "registry_id": sid,
                    "tier": src.get("tier"),
                    "license": src.get("license"),
                    "pin": src.get("pin"),
                    "commit": src.get("commit"),
                    "sha256": src.get("sha256"),
                    "snapshot_date": src.get("snapshot_date"),
                    "eval_only": src.get("eval_only"),
                }
    return pins


def collect_provenance_metadata(
    *,
    provenance_tier: str,
    eval_only: bool,
    splits_evaluated: Sequence[str],
    pack_paths: Sequence[Path],
    source_ids: Iterable[str],
    repo_root: Path = REPO_ROOT,
    angryscan_root: Path = DEFAULT_ANGRYSCAN_ROOT,
    registry_path: Path = DEFAULT_REGISTRY_PATH,
) -> dict[str, Any]:
    """Assemble provenance and reproducibility metadata for Boundary 1/2 reports."""
    packs_sha256: dict[str, str] = {}
    for p in sorted(pack_paths, key=lambda x: x.name):
        if p.is_file():
            packs_sha256[p.name] = file_sha256(p)
    return {
        "provenance_tier": provenance_tier,
        "eval_only": bool(eval_only),
        "splits_evaluated": sorted(set(splits_evaluated)),
        "angryscan_git_sha": _git_sha(angryscan_root),
        "packs_sha256": packs_sha256,
        "benchmark_git_sha": _git_sha(repo_root),
        "dataset_pins": load_dataset_pins(source_ids, registry_path=registry_path),
        "python_env_lock_sha256": detect_python_env_lock_sha256(repo_root),
    }
