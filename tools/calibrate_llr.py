#!/usr/bin/env python3
"""Offline LLR calibration analyzer for angryscan-benchmarks (report-only, never edits YAML)."""

from __future__ import annotations

import argparse
import json
import math
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PACKS_DIR = Path("/home/stellalupus/work/ads/angryscan-detectors/packs")

HOLDOUT_REFUSAL_MSG = "refusing to calibrate on frozen holdout split"
DEFAULT_TARGET_THRESHOLD = 0.70
DEFAULT_HIGH_RECALL_THRESHOLD = 0.35
DELTA_PRIOR_MIN = -3.0
DELTA_PRIOR_MAX = 3.0

ALLOWED_SPLITS: frozenset[str] = frozenset({"train", "dev"})
ALLOWED_PROVENANCE_TIERS: frozenset[str] = frozenset({"tier_s", "tier_a"})
FORBIDDEN_TIERS: frozenset[str] = frozenset({"tier_b", "tier_c"})
FORBIDDEN_PATH_TOKENS: frozenset[str] = frozenset(
    {"tier_b", "tier_c", "documents_v2", "local_corpus", "byod"}
)
_FORBIDDEN_TOKEN_RE = re.compile(
    r"(?:^|[._-])(tier_b|tier_c|documents_v2|local_corpus|byod)(?:$|[._-])"
)


def _clip_prob(p: float, eps: float = 1e-6) -> float:
    if not math.isfinite(p):
        return 0.5
    return min(max(p, eps), 1.0 - eps)


def _logit(p: float, eps: float = 1e-6) -> float:
    cp = _clip_prob(p, eps=eps)
    return math.log(cp / (1.0 - cp))


def _sigmoid(x: float) -> float:
    if x > 500.0:
        return 1.0
    if x < -500.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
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


def _normalize_tier_mode(tier_mode: str | None) -> str | None:
    if tier_mode is None:
        return None
    norm = tier_mode.strip().lower()
    if norm in ("s", "tier_s"):
        return "tier_s"
    if norm in ("a", "tier_a"):
        return "tier_a"
    raise ValueError(f"unsupported --tier {tier_mode!r}; allowed: s, a, tier_s, tier_a")


def _normalize_profile(raw: Any) -> str:
    if raw is None:
        return "balanced"
    s = str(raw).strip().lower().replace("-", "_")
    if s in ("balanced", "bal"):
        return "balanced"
    if s in ("high_recall", "highrecall"):
        return "high_recall"
    raise ValueError(f"unsupported profile {raw!r}; expected balanced or high_recall")


def _normalize_medium(raw: Any) -> str:
    if raw is None:
        return "text"
    s = str(raw).strip().lower()
    if s in ("text", "record"):
        return s
    raise ValueError(f"unsupported medium {raw!r}; expected text or record")


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _has_cache_part(path: Path) -> bool:
    return any(part.lower() == ".cache" for part in path.parts)


def _check_path_parts_allowlist(path: Path) -> None:
    for part in path.parts:
        pl = part.lower()
        if pl.startswith("holdout"):
            raise ValueError(HOLDOUT_REFUSAL_MSG)
        if pl in FORBIDDEN_PATH_TOKENS or _FORBIDDEN_TOKEN_RE.search(pl):
            raise ValueError(f"refusing calibration on forbidden tier/corpus path: {path}")


def _validate_input_path(
    path: Path,
    *,
    tier_mode: str | None,
    role: str,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Resolve `path` (following symlinks) and enforce allowlist path & tier containment."""
    norm_mode = _normalize_tier_mode(tier_mode)
    abs_p = path.absolute()
    _check_path_parts_allowlist(abs_p)
    try:
        res_p = path.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"refusing unresolvable path {path}: {exc}") from exc
    _check_path_parts_allowlist(res_p)

    if norm_mode == "tier_s":
        if _has_cache_part(abs_p) or _has_cache_part(res_p):
            raise ValueError(f"refusing .cache/ path in Tier S calibration mode: {path}")
        if role in ("splits_dir", "splits", "split_file"):
            splits_root = (repo_root / "splits").resolve()
            train_root = (splits_root / "train").resolve()
            dev_root = (splits_root / "dev").resolve()
            in_train_or_dev = _is_within(res_p, train_root) or _is_within(res_p, dev_root)
            if role == "splits_dir":
                if not (in_train_or_dev or res_p == splits_root):
                    raise ValueError(
                        f"Tier S requires --splits-dir inside {splits_root}/{{train,dev}}, got {res_p}"
                    )
            elif not in_train_or_dev:
                raise ValueError(
                    f"Tier S requires --splits strictly inside {splits_root}/{{train,dev}}, got {res_p}"
                )
    else:
        if _has_cache_part(res_p) and not _has_cache_part(abs_p):
            raise ValueError(f"refusing symlink resolving into .cache/: {path} -> {res_p}")

    return res_p


def _validate_split_value(split_val: Any, context: str) -> str:
    if not isinstance(split_val, str) or not split_val.strip():
        raise ValueError(f"{context}: refusing record with missing or null split")
    norm = split_val.strip().lower()
    if norm.startswith("holdout"):
        raise ValueError(HOLDOUT_REFUSAL_MSG)
    if norm not in ALLOWED_SPLITS:
        raise ValueError(
            f"{context}: refusing record with disallowed split {split_val!r} (allowed: train, dev)"
        )
    return norm


def _validate_provenance_record(
    rec: dict[str, Any],
    *,
    tier_mode: str | None,
    context: str,
) -> str:
    """Enforce `provenance_tier in {tier_s, tier_a} AND eval_only == false`."""
    norm_mode = _normalize_tier_mode(tier_mode)
    raw_eval_only = rec.get("eval_only")
    if raw_eval_only is True:
        raise ValueError(f"{context}: refusing eval_only=true record")

    raw_tier = rec.get("provenance_tier")
    if norm_mode == "tier_s":
        if raw_tier is not None:
            tier_str = str(raw_tier).strip().lower()
            if tier_str != "tier_s":
                raise ValueError(f"{context}: Tier S mode refuses provenance_tier={raw_tier!r}")
        if "eval_only" in rec and raw_eval_only is not False:
            raise ValueError(f"{context}: Tier S mode requires eval_only=false when present")
        return "tier_s"

    if not isinstance(raw_tier, str) or not raw_tier.strip():
        raise ValueError(f"{context}: missing provenance_tier (pass --tier s for Tier S)")
    tier_str = raw_tier.strip().lower()
    if tier_str in FORBIDDEN_TIERS or tier_str not in ALLOWED_PROVENANCE_TIERS:
        raise ValueError(f"{context}: refusing provenance_tier={raw_tier!r}")
    if norm_mode == "tier_a" and tier_str != "tier_a":
        raise ValueError(f"{context}: Tier A mode refuses provenance_tier={raw_tier!r}")
    if "eval_only" not in rec or not isinstance(raw_eval_only, bool) or raw_eval_only is not False:
        raise ValueError(f"{context}: refusing record without explicit eval_only=false")
    return tier_str


def _validate_report_payload(
    data: dict[str, Any],
    *,
    tier_mode: str | None,
    source: str,
) -> str:
    """Validate --report provenance block and format for Tier A (eval_boundary1) vs --tier s."""
    norm_mode = _normalize_tier_mode(tier_mode)
    has_prov_keys = any(
        k in data for k in ("provenance_tier", "eval_only", "splits_evaluated")
    )

    if norm_mode == "tier_s":
        if has_prov_keys:
            raw_tier = data.get("provenance_tier")
            if not isinstance(raw_tier, str) or raw_tier.strip().lower() != "tier_s":
                raise ValueError(f"{source}: Tier S report has invalid provenance_tier={raw_tier!r}")
            if data.get("eval_only") is not False:
                raise ValueError(f"{source}: Tier S report must have eval_only=false")
            splits_eval = data.get("splits_evaluated")
            if not isinstance(splits_eval, list) or len(splits_eval) == 0:
                raise ValueError(f"{source}: report splits_evaluated must be a non-empty list")
            for sp in splits_eval:
                _validate_split_value(sp, source)
        elif "headline" in data:
            raise ValueError(f"{source}: eval_boundary1 report missing provenance metadata")
        return "tier_s"

    raw_tier = data.get("provenance_tier")
    if not isinstance(raw_tier, str) or not raw_tier.strip():
        raise ValueError(f"{source}: report missing provenance_tier (pass --tier s for Tier S)")
    tier_str = raw_tier.strip().lower()
    if tier_str != "tier_a":
        raise ValueError(
            f"{source}: Tier A mode requires provenance_tier='tier_a', got {raw_tier!r}"
        )

    eval_only = data.get("eval_only")
    if not isinstance(eval_only, bool) or eval_only is not False:
        raise ValueError(f"{source}: report must have eval_only=false, got {eval_only!r}")

    splits_eval = data.get("splits_evaluated")
    if not isinstance(splits_eval, list) or len(splits_eval) == 0:
        raise ValueError(f"{source}: report must have non-empty splits_evaluated subset of {{train, dev}}")
    for sp in splits_eval:
        _validate_split_value(sp, f"{source} splits_evaluated")

    headline = data.get("headline")
    if not isinstance(headline, dict):
        raise ValueError(f"{source}: Tier A report must follow eval_boundary1.py JSON format ('headline' missing)")

    return "tier_a"


def compute_ece_and_brier(samples: list[tuple[float, bool]]) -> tuple[float, float]:
    """Compute 10-bin equal-width ECE and Brier score matching ads-cli/src/corpus.rs."""
    if not samples:
        return 0.0, 0.0
    bin_counts = [0] * 10
    bin_conf_sum = [0.0] * 10
    bin_tp_sum = [0.0] * 10
    brier_sum = 0.0
    for conf, is_tp in samples:
        p = min(max(conf, 0.0), 1.0) if math.isfinite(conf) else 0.0
        y = 1.0 if is_tp else 0.0
        diff = p - y
        brier_sum += diff * diff
        b = min(int(math.floor(p * 10.0)), 9)
        bin_counts[b] += 1
        bin_conf_sum[b] += p
        bin_tp_sum[b] += y

    n = float(len(samples))
    brier = brier_sum / n
    ece = 0.0
    for m in range(10):
        c = bin_counts[m]
        if c > 0:
            acc = bin_tp_sum[m] / c
            mean_conf = bin_conf_sum[m] / c
            ece += (c / n) * abs(acc - mean_conf)
    return ece, brier


def summarize_confidences(values: list[float]) -> dict[str, Any] | None:
    """Return summary statistics (count, mean, min, p50, p90, max) for confidence values."""
    if not values:
        return None
    s = sorted(values)
    n = len(s)

    def _pct(q: float) -> float:
        if n == 1:
            return s[0]
        idx = q * (n - 1)
        lo = int(math.floor(idx))
        hi = min(lo + 1, n - 1)
        frac = idx - lo
        return s[lo] * (1.0 - frac) + s[hi] * frac

    return {
        "count": n,
        "mean": sum(s) / n,
        "min": s[0],
        "p50": _pct(0.50),
        "p90": _pct(0.90),
        "max": s[-1],
    }


def grid_search_temperature(
    samples: list[tuple[float, bool]],
    t_min: float = 0.25,
    t_max: float = 5.0,
    step: float = 0.05,
) -> dict[str, float]:
    """1D grid search over temperature T > 0 minimizing binary NLL (cross-entropy) on scores."""
    if not samples:
        return {
            "temperature": 1.0,
            "nll_before": 0.0,
            "nll_after": 0.0,
            "brier_before": 0.0,
            "brier_after": 0.0,
        }

    logits = [(_logit(p, eps=1e-6), 1.0 if y else 0.0) for p, y in samples]

    def _eval_t(t: float) -> tuple[float, float]:
        nll_sum = 0.0
        brier_sum = 0.0
        for z, y in logits:
            q = _clip_prob(_sigmoid(z / t), eps=1e-9)
            nll_sum -= y * math.log(q) + (1.0 - y) * math.log(1.0 - q)
            d = q - y
            brier_sum += d * d
        n = float(len(logits))
        return nll_sum / n, brier_sum / n

    nll_before, brier_before = _eval_t(1.0)
    best_t = 1.0
    best_nll = nll_before
    best_brier = brier_before

    steps_count = int(round((t_max - t_min) / step))
    candidates = [round(t_min + i * step, 4) for i in range(steps_count + 1)]
    if 1.0 not in candidates:
        candidates.append(1.0)

    for t in candidates:
        if t <= 0.0:
            continue
        nll_t, brier_t = _eval_t(t)
        if nll_t + 1e-9 < best_nll or (
            abs(nll_t - best_nll) <= 1e-9 and abs(t - 1.0) < abs(best_t - 1.0)
        ):
            best_t = t
            best_nll = nll_t
            best_brier = brier_t

    return {
        "temperature": round(best_t, 4),
        "nll_before": round(nll_before, 6),
        "nll_after": round(best_nll, 6),
        "brier_before": round(brier_before, 6),
        "brier_after": round(best_brier, 6),
    }


def _strip_yaml_scalar(raw: str) -> str:
    s = raw.strip()
    if not s:
        return ""
    if s[0] in ('"', "'"):
        quote = s[0]
        end_idx = s.find(quote, 1)
        if end_idx != -1:
            return s[1:end_idx].strip()
    if "#" in s:
        s = s.split("#", 1)[0].strip()
    return s


def parse_detector_yaml_thresholds(
    yaml_text: str,
    *,
    source_name: str = "<yaml>",
) -> tuple[str, float, float] | None:
    """Parse `(detector_key, bal_thr_d, hr_thr_d)` from a DetectorIR YAML file using stdlib only."""
    det_key: str | None = None
    bal_thr: float | None = None
    hr_thr: float | None = None
    in_scoring = False
    scoring_indent: int | None = None

    for raw_line in yaml_text.splitlines():
        line = raw_line.rstrip("\r")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            in_scoring = False
            scoring_indent = None
            if line.startswith("key:"):
                val = _strip_yaml_scalar(line[len("key:") :])
                if val:
                    det_key = val
            elif re.match(r"^scoring:\s*(?:#.*)?$", line):
                in_scoring = True
            continue

        if not in_scoring:
            continue

        if scoring_indent is None:
            if stripped.startswith("-"):
                continue
            scoring_indent = indent

        if indent != scoring_indent:
            continue

        if stripped.startswith("report_threshold:"):
            val_str = _strip_yaml_scalar(stripped[len("report_threshold:") :])
            try:
                bal_thr = float(val_str)
            except ValueError as exc:
                raise ValueError(f"{source_name}: invalid report_threshold {val_str!r}") from exc
        elif stripped.startswith("high_recall_threshold:"):
            val_str = _strip_yaml_scalar(stripped[len("high_recall_threshold:") :])
            if val_str.lower() in ("", "null", "~", "none"):
                hr_thr = None
            else:
                try:
                    hr_thr = float(val_str)
                except ValueError as exc:
                    raise ValueError(
                        f"{source_name}: invalid high_recall_threshold {val_str!r}"
                    ) from exc

    if det_key is None or bal_thr is None:
        return None
    eff_hr = hr_thr if hr_thr is not None else bal_thr
    if not (0.0 < bal_thr < 1.0):
        raise ValueError(f"{source_name}: report_threshold must be in (0, 1), got {bal_thr}")
    if not (0.0 < eff_hr < 1.0):
        raise ValueError(f"{source_name}: high_recall_threshold must be in (0, 1), got {eff_hr}")
    return det_key, bal_thr, eff_hr


def load_pack_thresholds(packs_dir: Path) -> dict[str, tuple[float, float]]:
    """Load per-detector `(bal_thr_d, hr_thr_d)` thresholds from `angryscan-detectors/packs/` YAMLs."""
    if not packs_dir.is_dir():
        raise FileNotFoundError(f"packs directory not found: {packs_dir}")

    yaml_files: list[Path] = []
    for pattern in ("*/detectors/*.yaml", "*/detectors/*.yml", "detectors/*.yaml", "detectors/*.yml", "*.yaml", "*.yml"):
        matched = sorted(packs_dir.glob(pattern))
        if matched:
            yaml_files = matched
            break

    thresholds: dict[str, tuple[float, float]] = {}
    for ypath in yaml_files:
        parsed = parse_detector_yaml_thresholds(
            ypath.read_text(encoding="utf-8"),
            source_name=str(ypath),
        )
        if parsed is not None:
            det_key, bal_thr, hr_thr = parsed
            thresholds[det_key] = (bal_thr, hr_thr)

    if not thresholds:
        raise ValueError(f"no detector scoring thresholds found in packs directory: {packs_dir}")
    return thresholds


def load_scores(
    scores_path: Path,
    *,
    tier_mode: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> list[dict[str, Any]]:
    """Load ScoreDumpRecord JSONL and enforce strict allowlist after Path.resolve()."""
    resolved_path = _validate_input_path(
        scores_path, tier_mode=tier_mode, role="scores", repo_root=repo_root
    )
    if not resolved_path.is_file():
        raise FileNotFoundError(f"scores file not found: {scores_path}")

    records: list[dict[str, Any]] = []
    with resolved_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"{scores_path}:{line_no}: score record must be a JSON object")
            ctx = f"{scores_path}:{line_no}"
            _validate_provenance_record(obj, tier_mode=tier_mode, context=ctx)
            _validate_split_value(obj.get("split"), ctx)
            if "detector_key" not in obj or "is_tp" not in obj or "confidence" not in obj:
                raise ValueError(
                    f"{ctx}: missing required fields (detector_key, is_tp, confidence)"
                )
            records.append(obj)
    return records


def load_report(
    report_path: Path,
    *,
    tier_mode: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Load evaluation report JSON and enforce Tier A / --tier s provenance rules."""
    resolved_path = _validate_input_path(
        report_path, tier_mode=tier_mode, role="report", repo_root=repo_root
    )
    if not resolved_path.is_file():
        raise FileNotFoundError(f"report file not found: {report_path}")
    data = json.loads(resolved_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{report_path}: report JSON must be an object")
    _validate_report_payload(data, tier_mode=tier_mode, source=str(report_path))
    return data


def _collect_split_files(
    splits_dir: Path | None,
    split_paths: list[Path],
    *,
    tier_mode: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> list[Path]:
    files: list[Path] = []
    if splits_dir is not None:
        _validate_input_path(
            splits_dir, tier_mode=tier_mode, role="splits_dir", repo_root=repo_root
        )
        if not splits_dir.is_dir():
            raise FileNotFoundError(f"splits directory not found: {splits_dir}")
        train_dir = splits_dir / "train"
        dev_dir = splits_dir / "dev"
        if train_dir.is_dir() or dev_dir.is_dir():
            for sub in (train_dir, dev_dir):
                if sub.is_dir():
                    _validate_input_path(
                        sub, tier_mode=tier_mode, role="splits", repo_root=repo_root
                    )
                    for jpath in sorted(sub.glob("*.jsonl")):
                        _validate_input_path(
                            jpath, tier_mode=tier_mode, role="split_file", repo_root=repo_root
                        )
                        files.append(jpath)
        else:
            for jpath in sorted(splits_dir.rglob("*.jsonl")):
                _validate_input_path(
                    jpath, tier_mode=tier_mode, role="split_file", repo_root=repo_root
                )
                files.append(jpath)

    for sp in split_paths:
        _validate_input_path(sp, tier_mode=tier_mode, role="splits", repo_root=repo_root)
        if sp.is_dir():
            for jpath in sorted(sp.rglob("*.jsonl")):
                _validate_input_path(
                    jpath, tier_mode=tier_mode, role="split_file", repo_root=repo_root
                )
                files.append(jpath)
        elif sp.is_file():
            files.append(sp)
        else:
            raise FileNotFoundError(f"split path not found: {sp}")

    deduped: list[Path] = []
    seen: set[Path] = set()
    for f in files:
        rf = f.resolve()
        if rf not in seen:
            seen.add(rf)
            deduped.append(f)
    return deduped


def load_splits(
    splits_dir: Path | None,
    split_paths: list[Path] | None = None,
    *,
    tier_mode: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Load train/dev split JSONL cases, enforcing strict allowlist after Path.resolve()."""
    files = _collect_split_files(
        splits_dir, split_paths or [], tier_mode=tier_mode, repo_root=repo_root
    )
    cases: list[dict[str, Any]] = []
    splits_seen: set[str] = set()
    for jpath in files:
        with jpath.open("r", encoding="utf-8") as fh:
            for line_no, raw in enumerate(fh, start=1):
                stripped = raw.strip()
                if not stripped:
                    continue
                obj = json.loads(stripped)
                if not isinstance(obj, dict):
                    raise ValueError(f"{jpath}:{line_no}: case must be a JSON object")
                ctx = f"{jpath}:{line_no}"
                _validate_provenance_record(obj, tier_mode=tier_mode, context=ctx)
                split_norm = _validate_split_value(obj.get("split"), ctx)
                splits_seen.add(split_norm)
                cases.append(obj)
    return cases, sorted(splits_seen)


def _medium_stats(rows: list[dict[str, Any]]) -> dict[str, Any]:
    count = len(rows)
    if count == 0:
        return {
            "count": 0,
            "tp": 0,
            "fp": 0,
            "precision": 1.0,
            "fp_rate": 0.0,
            "mean_conf": None,
            "tp_mean_conf": None,
            "fp_mean_conf": None,
        }
    tp_confs = [float(r["confidence"]) for r in rows if r["is_tp"]]
    fp_confs = [float(r["confidence"]) for r in rows if not r["is_tp"]]
    all_confs = [float(r["confidence"]) for r in rows]
    tp = len(tp_confs)
    fp = len(fp_confs)
    return {
        "count": count,
        "tp": tp,
        "fp": fp,
        "precision": tp / count,
        "fp_rate": fp / count,
        "mean_conf": sum(all_confs) / count,
        "tp_mean_conf": (sum(tp_confs) / tp) if tp else None,
        "fp_mean_conf": (sum(fp_confs) / fp) if fp else None,
    }


def compute_stratum_delta_prior(
    *,
    profile: str,
    tp: int,
    fp: int,
    fn: int,
    mean_conf: float | None,
    b_hr_confs: list[float],
    bal_thr: float,
    hr_thr: float,
    sub_fn_logits: list[float] | None = None,
) -> tuple[float, bool, float | None]:
    """Compute exact `delta_prior`, `non_score_fn`, and `obs_prec` per design.md §6.2."""
    norm_prof = _normalize_profile(profile)
    b_hr_count = len(b_hr_confs)
    sub_logits = list(sub_fn_logits or ())

    if fp > 0:
        obs_prec = (tp + 0.5) / (tp + fp + 1.0)
        ref_conf = mean_conf if mean_conf is not None else (bal_thr if norm_prof == "balanced" else hr_thr)
        raw_delta = _logit(obs_prec) - _logit(ref_conf)
        delta_prior = round(min(max(raw_delta, DELTA_PRIOR_MIN), DELTA_PRIOR_MAX), 6)
        non_score_fn = (fn > 0) if norm_prof == "high_recall" else (fn > b_hr_count)
        return delta_prior, non_score_fn, obs_prec

    if fn == 0:
        return 0.0, False, None

    if sub_logits:
        target_thr = bal_thr if norm_prof == "balanced" else hr_thr
        med_sub = float(statistics.median(sub_logits))
        raw_delta = _logit(target_thr) - med_sub + 0.15
        delta_prior = round(min(max(raw_delta, 0.0), DELTA_PRIOR_MAX), 6)
        non_score_fn = fn > len(sub_logits)
        return delta_prior, non_score_fn, None

    if norm_prof == "balanced" and b_hr_count > 0:
        med_b_hr = float(statistics.median(b_hr_confs))
        raw_delta = _logit(bal_thr) - _logit(med_b_hr) + 0.15
        delta_prior = round(min(max(raw_delta, 0.0), DELTA_PRIOR_MAX), 6)
        non_score_fn = fn > b_hr_count
        return delta_prior, non_score_fn, None

    return 0.0, True, None


def _resolve_thresholds_map(
    *,
    packs_dir: Path | None,
    detector_thresholds: dict[str, tuple[float, float]] | None,
) -> tuple[dict[str, tuple[float, float]], str]:
    if detector_thresholds is not None:
        resolved: dict[str, tuple[float, float]] = {}
        for k, pair in detector_thresholds.items():
            bal, hr = float(pair[0]), float(pair[1])
            if not (0.0 < bal < 1.0) or not (0.0 < hr < 1.0):
                raise ValueError(f"invalid thresholds for {k}: {(bal, hr)}")
            resolved[k] = (bal, hr)
        return resolved, "provided"
    if packs_dir is not None:
        return load_pack_thresholds(packs_dir), "yaml"
    if DEFAULT_PACKS_DIR.is_dir():
        return load_pack_thresholds(DEFAULT_PACKS_DIR), "yaml"
    return {}, "fallback"


def _extract_boundary1_stratum_counts(
    report: dict[str, Any] | None,
) -> dict[tuple[str, str, str], tuple[int, int, int]]:
    if not report or not isinstance(report.get("headline"), dict):
        return {}
    by_dpm = report["headline"].get("by_detector_profile_medium")
    if not isinstance(by_dpm, dict):
        return {}
    out: dict[tuple[str, str, str], tuple[int, int, int]] = {}
    for det, prof_map in by_dpm.items():
        if not isinstance(prof_map, dict):
            continue
        for raw_prof, med_map in prof_map.items():
            if not isinstance(med_map, dict):
                continue
            prof = _normalize_profile(raw_prof)
            for raw_med, slice_map in med_map.items():
                if not isinstance(slice_map, dict):
                    continue
                med = _normalize_medium(raw_med)
                exact = slice_map.get("exact") if isinstance(slice_map.get("exact"), dict) else slice_map
                tp = int(exact.get("tp", 0))
                fp = int(exact.get("fp", 0))
                fn = int(exact.get("fn", exact.get("fn_count", 0)))
                out[(str(det), prof, med)] = (tp, fp, fn)
    return out


def analyze_calibration(
    scores: list[dict[str, Any]],
    report: dict[str, Any] | None = None,
    cases: list[dict[str, Any]] | None = None,
    splits_loaded: list[str] | None = None,
    target_threshold: float = DEFAULT_TARGET_THRESHOLD,
    *,
    tier_mode: str | None = None,
    packs_dir: Path | None = None,
    detector_thresholds: dict[str, tuple[float, float]] | None = None,
    default_hr_threshold: float = DEFAULT_HIGH_RECALL_THRESHOLD,
) -> dict[str, Any]:
    """Run stratified calibration analysis on validated Tier S / Tier A scores, report, and splits."""
    if not (0.0 < target_threshold < 1.0):
        raise ValueError(f"target_threshold must be in (0.0, 1.0), got {target_threshold}")
    if not (0.0 < default_hr_threshold < 1.0):
        raise ValueError(
            f"default_hr_threshold must be in (0.0, 1.0), got {default_hr_threshold}"
        )

    norm_mode = _normalize_tier_mode(tier_mode)
    tiers_seen: set[str] = set()
    score_splits: set[str] = set()

    for idx, rec in enumerate(scores):
        ctx = f"scores[{idx}]"
        tier_val = _validate_provenance_record(rec, tier_mode=norm_mode, context=ctx)
        tiers_seen.add(tier_val)
        score_splits.add(_validate_split_value(rec.get("split"), ctx))

    if report is not None:
        rep_tier = _validate_report_payload(report, tier_mode=norm_mode, source="report")
        tiers_seen.add(rep_tier)

    case_list = cases or []
    expected_by_stratum: Counter[tuple[str, str, str]] = Counter()
    expected_by_det: Counter[str] = Counter()
    for idx, c in enumerate(case_list):
        ctx = f"cases[{idx}]"
        c_tier = _validate_provenance_record(c, tier_mode=norm_mode, context=ctx)
        tiers_seen.add(c_tier)
        c_split = _validate_split_value(c.get("split"), ctx)
        if score_splits and c_split not in score_splits:
            continue
        c_prof = _normalize_profile(c.get("profile"))
        c_med = _normalize_medium(c.get("medium"))
        for exp in c.get("expected") or []:
            det = exp.get("detector_key")
            if isinstance(det, str) and det:
                expected_by_det[det] += 1
                expected_by_stratum[(det, c_prof, c_med)] += 1

    if len(tiers_seen) > 1:
        raise ValueError(
            f"refusing mixed provenance tiers in single calibration run: {sorted(tiers_seen)}"
        )
    effective_tier = next(iter(tiers_seen)) if tiers_seen else (norm_mode or "tier_a")

    thresholds_map, thr_origin = _resolve_thresholds_map(
        packs_dir=packs_dir, detector_thresholds=detector_thresholds
    )
    fallback_hr_thr = min(target_threshold, default_hr_threshold)

    scores_by_det: dict[str, list[dict[str, Any]]] = defaultdict(list)
    scores_by_stratum: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    sub_fn_logits_by_stratum: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    seen_sub_fn_gold: dict[tuple[str, str, str, str], float] = {}
    all_samples: list[tuple[float, bool]] = []
    tp_confs_all: list[float] = []
    fp_confs_all: list[float] = []
    by_medium_all: dict[str, list[dict[str, Any]]] = {"text": [], "record": []}

    for rec in scores:
        det = str(rec["detector_key"])
        conf = float(rec["confidence"])
        is_tp = bool(rec["is_tp"])
        prof = _normalize_profile(rec.get("profile"))
        med = _normalize_medium(rec.get("medium"))
        passed_thr = bool(rec.get("passed_threshold", True))
        survived_arb = bool(rec.get("survived_arbitration", True))
        if not (passed_thr and survived_arb):
            if not passed_thr and is_tp:
                raw_logit = rec.get("raw_logit")
                if isinstance(raw_logit, (int, float)) and not isinstance(raw_logit, bool) and math.isfinite(float(raw_logit)):
                    logit_f = float(raw_logit)
                    g_span_id = rec.get("gold_span_id")
                    if isinstance(g_span_id, str) and g_span_id:
                        g_key = (det, prof, med, g_span_id)
                        if g_key not in seen_sub_fn_gold or logit_f > seen_sub_fn_gold[g_key]:
                            seen_sub_fn_gold[g_key] = logit_f
                    else:
                        sub_fn_logits_by_stratum[(det, prof, med)].append(logit_f)
            continue
        norm_rec = {
            **rec,
            "profile": prof,
            "medium": med,
            "confidence": conf,
            "is_tp": is_tp,
            "passed_threshold": passed_thr,
            "survived_arbitration": survived_arb,
        }
        scores_by_det[det].append(norm_rec)
        scores_by_stratum[(det, prof, med)].append(norm_rec)
        all_samples.append((conf, is_tp))
        if is_tp:
            tp_confs_all.append(conf)
        else:
            fp_confs_all.append(conf)
        by_medium_all[med].append(norm_rec)

    for (det, prof, med, _), logit_f in seen_sub_fn_gold.items():
        sub_fn_logits_by_stratum[(det, prof, med)].append(logit_f)

    ece_all, brier_all = compute_ece_and_brier(all_samples)
    temp_all = grid_search_temperature(all_samples)

    b1_stratum_counts = _extract_boundary1_stratum_counts(report)
    is_b1_report = bool(report and isinstance(report.get("headline"), dict))
    corpus_per_det = {} if is_b1_report else ((report or {}).get("per_detector") or {})

    all_detectors = sorted(
        set(scores_by_det.keys())
        | {k[0] for k in sub_fn_logits_by_stratum}
        | {k[0] for k in b1_stratum_counts}
        | set(corpus_per_det.keys())
        | set(expected_by_det.keys())
    )

    per_detector_out: dict[str, dict[str, Any]] = {}
    per_stratum_out: dict[str, dict[str, Any]] = {}
    recommendations: list[dict[str, Any]] = []
    stratum_recommendations: list[dict[str, Any]] = []

    total_tp_fallback = 0
    total_fp_fallback = 0
    total_fn_fallback = 0

    for det in all_detectors:
        if det in thresholds_map:
            bal_thr_d, hr_thr_d = thresholds_map[det]
            det_thr_source = "yaml" if thr_origin == "yaml" else thr_origin
        else:
            bal_thr_d, hr_thr_d = target_threshold, fallback_hr_thr
            det_thr_source = "fallback"

        det_scores = scores_by_det.get(det, [])
        det_samples = [(float(r["confidence"]), bool(r["is_tp"])) for r in det_scores]
        det_ece, det_brier = compute_ece_and_brier(det_samples)
        det_temp = grid_search_temperature(det_samples)

        det_tp_confs = [float(r["confidence"]) for r in det_scores if r["is_tp"]]
        det_fp_confs = [float(r["confidence"]) for r in det_scores if not r["is_tp"]]
        det_rec_rows = [r for r in det_scores if r["medium"] == "record"]
        det_txt_rows = [r for r in det_scores if r["medium"] == "text"]
        rec_stats = _medium_stats(det_rec_rows)
        txt_stats = _medium_stats(det_txt_rows)

        # Collect all (profile, medium) strata for this detector
        det_strata_keys: set[tuple[str, str]] = {
            (k[1], k[2]) for k in scores_by_stratum if k[0] == det
        }
        det_strata_keys |= {(k[1], k[2]) for k in sub_fn_logits_by_stratum if k[0] == det}
        det_strata_keys |= {(k[1], k[2]) for k in b1_stratum_counts if k[0] == det}
        det_strata_keys |= {(k[1], k[2]) for k in expected_by_stratum if k[0] == det}

        rep_corpus_m = corpus_per_det.get(det) if not is_b1_report else None
        if not det_strata_keys:
            det_strata_keys.add(("balanced", "text"))

        by_profile_medium: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        det_strata_list: list[dict[str, Any]] = []

        for prof, med in sorted(det_strata_keys):
            s_rows = scores_by_stratum.get((det, prof, med), [])
            s_samples = [(float(r["confidence"]), bool(r["is_tp"])) for r in s_rows]
            s_ece, s_brier = compute_ece_and_brier(s_samples)
            s_temp = grid_search_temperature(s_samples)
            s_confs = [c for c, _ in s_samples]
            s_mean_conf = (sum(s_confs) / len(s_confs)) if s_confs else None

            if (det, prof, med) in b1_stratum_counts:
                s_tp, s_fp, s_fn = b1_stratum_counts[(det, prof, med)]
            elif isinstance(rep_corpus_m, dict) and len(det_strata_keys) == 1:
                s_tp = int(rep_corpus_m.get("tp", 0))
                s_fp = int(rep_corpus_m.get("fp", 0))
                s_fn = int(rep_corpus_m.get("fn_count", rep_corpus_m.get("fn", 0)))
            else:
                s_tp = sum(1 for _, is_tp in s_samples if is_tp)
                s_fp = sum(1 for _, is_tp in s_samples if not is_tp)
                if (det, prof, med) in expected_by_stratum:
                    s_fn = max(0, expected_by_stratum[(det, prof, med)] - s_tp)
                elif isinstance(rep_corpus_m, dict):
                    s_fn = int(rep_corpus_m.get("fn_count", rep_corpus_m.get("fn", 0))) if prof == "balanced" and med == "text" else 0
                else:
                    s_fn = 0

            s_prec, s_rec, s_f1 = _prf(s_tp, s_fp, s_fn)

            # B_hr strictly from HighRecall TP findings in [hr_thr_d, bal_thr_d) for same (detector, medium)
            hr_med_rows = scores_by_stratum.get((det, "high_recall", med), [])
            b_hr_confs = [
                float(r["confidence"])
                for r in hr_med_rows
                if bool(r["is_tp"]) is True
                and hr_thr_d <= float(r["confidence"]) < bal_thr_d
            ]

            s_sub_fn_logits = sub_fn_logits_by_stratum.get((det, prof, med), [])
            s_delta_prior, s_non_score_fn, s_obs_prec = compute_stratum_delta_prior(
                profile=prof,
                tp=s_tp,
                fp=s_fp,
                fn=s_fn,
                mean_conf=s_mean_conf,
                b_hr_confs=b_hr_confs,
                bal_thr=bal_thr_d,
                hr_thr=hr_thr_d,
                sub_fn_logits=s_sub_fn_logits,
            )

            s_thr = bal_thr_d if prof == "balanced" else hr_thr_d
            s_reduce_fc = False
            s_delta_fc: float | None = None
            s_reasons: list[str] = []
            if med == "record" and s_fp > 0:
                s_rec_total = max(len(s_rows), s_tp + s_fp)
                s_rec_fp_rate = s_fp / s_rec_total if s_rec_total > 0 else 0.0
                if s_rec_fp_rate >= 0.25 or (s_fp >= 2 and s_fp >= max(1, len(det_fp_confs)) * 0.5):
                    s_reduce_fc = True
                    s_fp_confs = [float(r["confidence"]) for r in s_rows if not r["is_tp"]]
                    fp_p = (sum(s_fp_confs) / len(s_fp_confs)) if s_fp_confs else s_thr
                    excess = max(0.0, _logit(fp_p) - _logit(s_thr))
                    s_delta_fc = round(-min(3.5, max(0.5, excess + 0.25)), 4)
                    s_reasons.append(
                        f"high record FP rate ({s_fp}/{s_rec_total} = {s_rec_fp_rate:.1%}): consider lowering full_cell_llr"
                    )

            if s_fp > 0:
                s_reasons.append(f"[{prof}/{med}] FP={s_fp} (precision={s_prec:.3f})")
            if s_fn > 0:
                s_reasons.append(
                    f"[{prof}/{med}] FN={s_fn} (recall={s_rec:.3f}, B_hr={len(b_hr_confs)}, non_score_fn={s_non_score_fn})"
                )
            if s_non_score_fn and s_fn > 0:
                s_reasons.append(
                    f"[{prof}/{med}] non-score FN detected (pattern/dictionary/context gap; prior shift cannot fix)"
                )

            stratum_entry = {
                "detector_key": det,
                "profile": prof,
                "medium": med,
                "bal_threshold": bal_thr_d,
                "hr_threshold": hr_thr_d,
                "threshold_source": det_thr_source,
                "tp": s_tp,
                "fp": s_fp,
                "fn": s_fn,
                "precision": round(s_prec, 6),
                "recall": round(s_rec, 6),
                "f1": round(s_f1, 6),
                "scores_count": len(s_samples),
                "ece": round(s_ece, 6),
                "brier_score": round(s_brier, 6),
                "mean_confidence": round(s_mean_conf, 6) if s_mean_conf is not None else None,
                "observed_precision_smoothed": round(s_obs_prec, 6) if s_obs_prec is not None else None,
                "b_hr_count": len(b_hr_confs),
                "b_hr_median": round(float(statistics.median(b_hr_confs)), 6) if b_hr_confs else None,
                "sub_fn_count": len(s_sub_fn_logits),
                "sub_fn_median_logit": round(float(statistics.median(s_sub_fn_logits)), 6) if s_sub_fn_logits else None,
                "delta_prior": s_delta_prior,
                "non_score_fn": s_non_score_fn,
                "reduce_full_cell_llr": s_reduce_fc,
                "recommended_delta_full_cell_llr": s_delta_fc,
                "temperature": s_temp["temperature"],
                "temperature_nll_before": s_temp["nll_before"],
                "temperature_nll_after": s_temp["nll_after"],
                "reasons": s_reasons,
            }
            by_profile_medium[prof][med] = stratum_entry
            per_stratum_out[f"{det}|{prof}|{med}"] = stratum_entry
            det_strata_list.append(stratum_entry)

            if (
                s_fp > 0
                or s_fn > 0
                or s_ece > 0.05 + 1e-9
                or s_brier > 0.10 + 1e-9
                or s_prec < 0.95 - 1e-9
                or s_rec < 0.95 - 1e-9
            ):
                sev = (s_fp + s_fn) * 1.0 + max(0.0, 1.0 - s_f1) * 10.0 + s_ece * 5.0
                stratum_recommendations.append(
                    {
                        **stratum_entry,
                        "severity_score": round(sev, 6),
                    }
                )

        # Detector-level aggregate summary (Balanced strata preferred when both profiles exist in Boundary 1)
        agg_strata = [s for s in det_strata_list if s["profile"] == "balanced"] or det_strata_list
        if isinstance(rep_corpus_m, dict):
            tp = int(rep_corpus_m.get("tp", 0))
            fp = int(rep_corpus_m.get("fp", 0))
            fn_count = int(rep_corpus_m.get("fn_count", 0))
            precision = float(rep_corpus_m.get("precision", _prf(tp, fp, fn_count)[0]))
            recall = float(rep_corpus_m.get("recall", _prf(tp, fp, fn_count)[1]))
            f1 = float(rep_corpus_m.get("f1", _prf(tp, fp, fn_count)[2]))
        else:
            tp = sum(s["tp"] for s in agg_strata)
            fp = sum(s["fp"] for s in agg_strata)
            fn_count = sum(s["fn"] for s in agg_strata)
            precision, recall, f1 = _prf(tp, fp, fn_count)

        total_tp_fallback += tp
        total_fp_fallback += fp
        total_fn_fallback += fn_count

        all_det_confs = [c for c, _ in det_samples]
        mean_conf = (sum(all_det_confs) / len(all_det_confs)) if all_det_confs else None

        # Detector-level delta_prior & non_score_fn summary
        det_b_hr_all = [
            float(r["confidence"])
            for r in det_scores
            if r["profile"] == "high_recall"
            and bool(r["is_tp"]) is True
            and hr_thr_d <= float(r["confidence"]) < bal_thr_d
        ]
        if len(det_strata_list) == 1:
            delta_prior = det_strata_list[0]["delta_prior"]
            non_score_fn = det_strata_list[0]["non_score_fn"]
        else:
            agg_prof = "balanced" if any(s["profile"] == "balanced" for s in det_strata_list) else det_strata_list[0]["profile"]
            agg_rows = [r for r in det_scores if r["profile"] == agg_prof] or det_scores
            agg_confs = [float(r["confidence"]) for r in agg_rows]
            agg_mean_conf = (sum(agg_confs) / len(agg_confs)) if agg_confs else None
            agg_sub_fn_logits = (
                sub_fn_logits_by_stratum.get((det, agg_prof, "text"), [])
                + sub_fn_logits_by_stratum.get((det, agg_prof, "record"), [])
            )
            delta_prior, _, _ = compute_stratum_delta_prior(
                profile=agg_prof,
                tp=tp,
                fp=fp,
                fn=fn_count,
                mean_conf=agg_mean_conf,
                b_hr_confs=det_b_hr_all,
                bal_thr=bal_thr_d,
                hr_thr=hr_thr_d,
                sub_fn_logits=agg_sub_fn_logits,
            )
            non_score_fn = any(s["non_score_fn"] for s in det_strata_list)

        reasons: list[str] = []
        rec_total = rec_stats["count"]
        rec_fp = rec_stats["fp"]
        rec_fp_rate = rec_stats["fp_rate"]
        reduce_full_cell_llr = False
        recommended_delta_full_cell_llr: float | None = None
        if rec_fp > 0 and (
            rec_fp_rate >= 0.25 or (rec_fp >= 2 and rec_fp >= max(1, len(det_fp_confs)) * 0.5)
        ):
            reduce_full_cell_llr = True
            fp_p = rec_stats["fp_mean_conf"] if rec_stats["fp_mean_conf"] is not None else bal_thr_d
            excess = max(0.0, _logit(fp_p) - _logit(bal_thr_d))
            recommended_delta_full_cell_llr = round(-min(3.5, max(0.5, excess + 0.25)), 4)
            reasons.append(
                f"high record FP rate ({rec_fp}/{rec_total} = {rec_fp_rate:.1%}): consider lowering full_cell_llr"
            )

        if fp > 0:
            reasons.append(f"FP={fp} (precision={precision:.3f})")
        if fn_count > 0:
            reasons.append(f"FN={fn_count} (recall={recall:.3f})")
        if non_score_fn:
            reasons.append("non_score_fn=true (pattern/dictionary/context issue in >=1 stratum)")
        if det_ece > 0.05 + 1e-9:
            reasons.append(f"high ECE={det_ece:.4f}")
        if det_brier > 0.10 + 1e-9:
            reasons.append(f"high Brier={det_brier:.4f}")

        if det_tp_confs and delta_prior < -0.5:
            mean_tp_c = sum(det_tp_confs) / len(det_tp_confs)
            projected_tp_c = _sigmoid(_logit(mean_tp_c) + delta_prior)
            if projected_tp_c < bal_thr_d:
                reasons.append(
                    f"caution: delta_prior={delta_prior:+.3f} may push mean TP conf ({mean_tp_c:.3f}->{projected_tp_c:.3f}) below {bal_thr_d:.2f}; tune field/context/full_cell_llr first"
                )

        det_entry = {
            "bal_threshold": bal_thr_d,
            "hr_threshold": hr_thr_d,
            "threshold_source": det_thr_source,
            "tp": tp,
            "fp": fp,
            "fn": fn_count,
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "f1": round(f1, 6),
            "scores_count": len(det_samples),
            "ece": round(det_ece, 6),
            "brier_score": round(det_brier, 6),
            "mean_confidence": round(mean_conf, 6) if mean_conf is not None else None,
            "confidence_tp": summarize_confidences(det_tp_confs),
            "confidence_fp": summarize_confidences(det_fp_confs),
            "by_medium": {
                "text": txt_stats,
                "record": rec_stats,
            },
            "by_profile_medium": {p: dict(m) for p, m in sorted(by_profile_medium.items())},
            "b_hr_count": len(det_b_hr_all),
            "delta_prior": delta_prior,
            "non_score_fn": non_score_fn,
            "reduce_full_cell_llr": reduce_full_cell_llr,
            "recommended_delta_full_cell_llr": recommended_delta_full_cell_llr,
            "temperature": det_temp["temperature"],
            "temperature_nll_before": det_temp["nll_before"],
            "temperature_nll_after": det_temp["nll_after"],
        }
        per_detector_out[det] = det_entry

        is_problematic = (
            fp > 0
            or fn_count > 0
            or any(s["fp"] > 0 or s["fn"] > 0 for s in det_strata_list)
            or det_ece > 0.05 + 1e-9
            or det_brier > 0.10 + 1e-9
            or precision < 0.95 - 1e-9
            or recall < 0.95 - 1e-9
        )
        if is_problematic:
            severity_score = (fp + fn_count) * 1.0 + max(0.0, 1.0 - f1) * 10.0 + det_ece * 5.0
            recommendations.append(
                {
                    "detector_key": det,
                    "severity_score": round(severity_score, 6),
                    "bal_threshold": bal_thr_d,
                    "hr_threshold": hr_thr_d,
                    "threshold_source": det_thr_source,
                    "tp": tp,
                    "fp": fp,
                    "fn": fn_count,
                    "precision": round(precision, 6),
                    "recall": round(recall, 6),
                    "f1": round(f1, 6),
                    "ece": round(det_ece, 6),
                    "brier_score": round(det_brier, 6),
                    "record_fp": rec_fp,
                    "record_total": rec_total,
                    "record_fp_rate": round(rec_fp_rate, 6),
                    "text_fp": txt_stats["fp"],
                    "text_total": txt_stats["count"],
                    "delta_prior": delta_prior,
                    "non_score_fn": non_score_fn,
                    "reduce_full_cell_llr": reduce_full_cell_llr,
                    "recommended_delta_full_cell_llr": recommended_delta_full_cell_llr,
                    "temperature": det_temp["temperature"],
                    "strata": det_strata_list,
                    "reasons": reasons,
                }
            )

    recommendations.sort(
        key=lambda r: (-(r["fp"] + r["fn"]), -(1.0 - r["f1"]), -r["ece"], r["detector_key"])
    )
    for idx, rec in enumerate(recommendations, start=1):
        rec["priority"] = idx

    stratum_recommendations.sort(
        key=lambda r: (
            -(r["fp"] + r["fn"]),
            -(1.0 - r["f1"]),
            -r["ece"],
            r["detector_key"],
            r["profile"],
            r["medium"],
        )
    )
    for idx, srec in enumerate(stratum_recommendations, start=1):
        srec["priority"] = idx

    if is_b1_report:
        b1_profiles = (report or {})["headline"].get("profiles") or {}
        bal_micro = ((b1_profiles.get("balanced") or {}).get("exact") or {}).get("micro")
        if isinstance(bal_micro, dict):
            sum_tp = int(bal_micro.get("tp", 0))
            sum_fp = int(bal_micro.get("fp", 0))
            sum_fn = int(bal_micro.get("fn", 0))
            sum_p = float(bal_micro.get("precision", _prf(sum_tp, sum_fp, sum_fn)[0]))
            sum_r = float(bal_micro.get("recall", _prf(sum_tp, sum_fp, sum_fn)[1]))
            sum_f1 = float(bal_micro.get("f1", _prf(sum_tp, sum_fp, sum_fn)[2]))
        else:
            sum_tp, sum_fp, sum_fn = total_tp_fallback, total_fp_fallback, total_fn_fallback
            sum_p, sum_r, sum_f1 = _prf(sum_tp, sum_fp, sum_fn)
    else:
        rep_summary = (report or {}).get("summary")
        if isinstance(rep_summary, dict):
            sum_tp = int(rep_summary.get("tp", 0))
            sum_fp = int(rep_summary.get("fp", 0))
            sum_fn = int(rep_summary.get("fn_count", 0))
            sum_p = float(rep_summary.get("precision", _prf(sum_tp, sum_fp, sum_fn)[0]))
            sum_r = float(rep_summary.get("recall", _prf(sum_tp, sum_fp, sum_fn)[1]))
            sum_f1 = float(rep_summary.get("f1", _prf(sum_tp, sum_fp, sum_fn)[2]))
        else:
            sum_tp, sum_fp, sum_fn = total_tp_fallback, total_fp_fallback, total_fn_fallback
            sum_p, sum_r, sum_f1 = _prf(sum_tp, sum_fp, sum_fn)

    resolved_splits = splits_loaded if splits_loaded is not None else sorted(score_splits)

    return {
        "tier_mode": effective_tier,
        "target_threshold": target_threshold,
        "default_high_recall_threshold": fallback_hr_thr,
        "threshold_source": thr_origin,
        "thresholds_loaded_count": len(thresholds_map),
        "splits_loaded": resolved_splits,
        "cases_loaded": len(case_list),
        "scores_count": len(all_samples),
        "raw_scores_count": len(scores),
        "summary": {
            "tp": sum_tp,
            "fp": sum_fp,
            "fn": sum_fn,
            "precision": round(sum_p, 6),
            "recall": round(sum_r, 6),
            "f1": round(sum_f1, 6),
            "ece": round(ece_all, 6),
            "brier_score": round(brier_all, 6),
            "report_ece": (report or {}).get("ece"),
            "report_brier_score": (report or {}).get("brier_score"),
            "negative_fp_per_mib": (report or {}).get("negative_fp_per_mib"),
            "global_temperature": temp_all["temperature"],
            "global_nll_before": temp_all["nll_before"],
            "global_nll_after": temp_all["nll_after"],
            "global_brier_before": temp_all["brier_before"],
            "global_brier_after": temp_all["brier_after"],
            "confidence_tp": summarize_confidences(tp_confs_all),
            "confidence_fp": summarize_confidences(fp_confs_all),
            "by_medium": {
                "text": _medium_stats(by_medium_all["text"]),
                "record": _medium_stats(by_medium_all["record"]),
            },
        },
        "per_detector": per_detector_out,
        "per_stratum": per_stratum_out,
        "recommendations": recommendations,
        "stratum_recommendations": stratum_recommendations,
    }


def format_text_report(result: dict[str, Any]) -> str:
    """Format calibration analysis dictionary into a human-readable text report."""
    s = result["summary"]
    lines = [
        f"Calibration Summary (tier={result.get('tier_mode', 'unknown')}, "
        f"target_threshold={result['target_threshold']:.2f}, "
        f"splits={result['splits_loaded']}, cases={result['cases_loaded']}, scores={result['scores_count']})",
        f"  Metrics: TP={s['tp']} FP={s['fp']} FN={s['fn']}  "
        f"P={s['precision']:.4f} R={s['recall']:.4f} F1={s['f1']:.4f}",
        f"  Calibration: ECE={s['ece']:.4f} Brier={s['brier_score']:.4f}  "
        f"Temperature={s['global_temperature']:.2f} "
        f"(NLL {s['global_nll_before']:.4f} -> {s['global_nll_after']:.4f})",
    ]
    tp_c = s.get("confidence_tp")
    fp_c = s.get("confidence_fp")
    tp_str = f"mean={tp_c['mean']:.4f} min={tp_c['min']:.4f} p50={tp_c['p50']:.4f}" if tp_c else "n/a"
    fp_str = f"mean={fp_c['mean']:.4f} min={fp_c['min']:.4f} p50={fp_c['p50']:.4f}" if fp_c else "n/a"
    lines.append(f"  Confidence: TP({tp_str}) | FP({fp_str})")

    med_rec = s["by_medium"]["record"]
    med_txt = s["by_medium"]["text"]
    rec_mean = f"{med_rec['mean_conf']:.4f}" if med_rec["mean_conf"] is not None else "n/a"
    txt_mean = f"{med_txt['mean_conf']:.4f}" if med_txt["mean_conf"] is not None else "n/a"
    lines.append(
        f"  Medium: record(n={med_rec['count']}, FP={med_rec['fp']}, mean_conf={rec_mean}) | "
        f"text(n={med_txt['count']}, FP={med_txt['fp']}, mean_conf={txt_mean})"
    )

    recs = result.get("recommendations") or []
    lines.append("")
    if not recs:
        lines.append("Problematic detectors: none (all detectors meet precision/recall >= 0.95 and ECE <= 0.05)")
        return "\n".join(lines)

    lines.append(f"Calibration Recommendations ({len(recs)} problematic detectors, ordered by priority):")
    header = (
        f"{'#':>3}  {'Detector':<28} {'TP':>4} {'FP':>4} {'FN':>4} "
        f"{'Prec':>6} {'Rec':>6} {'ECE':>6} {'dPrior':>7} {'NonScr':>6} {'Temp':>5}  {'FullCell'}"
    )
    lines.append(header)
    lines.append("-" * len(header))
    for r in recs:
        fc_str = (
            f"REDUCE({r['recommended_delta_full_cell_llr']:+.2f})"
            if r["reduce_full_cell_llr"] and r["recommended_delta_full_cell_llr"] is not None
            else "-"
        )
        ns_str = "yes" if r.get("non_score_fn") else "no"
        lines.append(
            f"{r['priority']:>3}  {r['detector_key']:<28} {r['tp']:>4} {r['fp']:>4} {r['fn']:>4} "
            f"{r['precision']:>6.3f} {r['recall']:>6.3f} {r['ece']:>6.4f} "
            f"{r['delta_prior']:>+7.3f} {ns_str:>6} {r['temperature']:>5.2f}  {fc_str}"
        )
        for st in r.get("strata") or []:
            lines.append(
                f"       stratum [{st['profile']}/{st['medium']}] "
                f"thr=({st['hr_threshold']:.2f}, {st['bal_threshold']:.2f}) "
                f"TP={st['tp']} FP={st['fp']} FN={st['fn']} B_hr={st['b_hr_count']} "
                f"dPrior={st['delta_prior']:+.4f} non_score_fn={st['non_score_fn']}"
            )
        for reason in r.get("reasons") or []:
            lines.append(f"       note: {reason}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze Tier S / Tier A calibration scores + report + train/dev splits and suggest LLR shifts (report-only)."
    )
    parser.add_argument(
        "--scores",
        type=Path,
        required=True,
        help="Path to JSONL scores from eval_boundary1.py --scores or `angryscan pack test --dump-scores` (with --tier s).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Path to eval_boundary1.py JSON report (or CorpusCliReport JSON when --tier s is passed).",
    )
    parser.add_argument(
        "--tier",
        choices=("s", "a", "tier_s", "tier_a"),
        default=None,
        help="Explicit calibration tier mode (pass --tier s for frozen Tier S splits/{train,dev}).",
    )
    parser.add_argument(
        "--splits-dir",
        type=Path,
        default=None,
        help="Directory containing train/ and dev/ split subdirectories (holdout is strictly refused).",
    )
    parser.add_argument(
        "--splits",
        type=Path,
        action="append",
        default=[],
        help="Additional split JSONL file or directory (repeatable; holdout is strictly refused).",
    )
    parser.add_argument(
        "--packs-dir",
        type=Path,
        default=None,
        help=f"Path to detector YAML packs directory for per-detector (bal_thr_d, hr_thr_d) (default: {DEFAULT_PACKS_DIR} if present).",
    )
    parser.add_argument("--out", type=Path, default=None, help="Optional path to write calibration JSON report.")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Stdout output format (default: text).",
    )
    parser.add_argument(
        "--target-threshold",
        type=float,
        default=DEFAULT_TARGET_THRESHOLD,
        help=f"Fallback Balanced reporting threshold when detector is absent from YAML (default: {DEFAULT_TARGET_THRESHOLD}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        tier_mode = _normalize_tier_mode(args.tier)
        if args.splits_dir is not None:
            _validate_input_path(
                args.splits_dir, tier_mode=tier_mode, role="splits_dir", repo_root=REPO_ROOT
            )
        for sp in args.splits:
            _validate_input_path(
                sp, tier_mode=tier_mode, role="splits", repo_root=REPO_ROOT
            )

        scores = load_scores(args.scores, tier_mode=tier_mode, repo_root=REPO_ROOT)
        report = (
            load_report(args.report, tier_mode=tier_mode, repo_root=REPO_ROOT)
            if args.report is not None
            else None
        )
        cases, splits_loaded = load_splits(
            args.splits_dir, args.splits, tier_mode=tier_mode, repo_root=REPO_ROOT
        )
        result = analyze_calibration(
            scores=scores,
            report=report,
            cases=cases,
            splits_loaded=splits_loaded if (args.splits_dir is not None or args.splits) else None,
            target_threshold=args.target_threshold,
            tier_mode=tier_mode,
            packs_dir=args.packs_dir,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(format_text_report(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
