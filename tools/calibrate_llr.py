#!/usr/bin/env python3
"""Offline LLR calibration analyzer for angryscan-benchmarks (report-only, never edits YAML)."""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

HOLDOUT_REFUSAL_MSG = "refusing to calibrate on frozen holdout split"
DEFAULT_TARGET_THRESHOLD = 0.70
DELTA_PRIOR_MIN = -3.0
DELTA_PRIOR_MAX = 3.0


def _clip_prob(p: float, eps: float = 1e-6) -> float:
    if not math.isfinite(p):
        return 0.5
    return min(max(p, eps), 1.0 - eps)


def _logit(p: float, eps: float = 1e-4) -> float:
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


def _check_no_holdout_path(path: Path) -> None:
    if any(part.lower() == "holdout" for part in path.parts):
        raise ValueError(HOLDOUT_REFUSAL_MSG)
    if path.name.lower() == "holdout":
        raise ValueError(HOLDOUT_REFUSAL_MSG)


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


def load_scores(scores_path: Path) -> list[dict[str, Any]]:
    """Load ScoreDumpRecord JSONL and immediately refuse any holdout record."""
    if not scores_path.is_file():
        raise FileNotFoundError(f"scores file not found: {scores_path}")
    records: list[dict[str, Any]] = []
    with scores_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"{scores_path}:{line_no}: score record must be a JSON object")
            if str(obj.get("split") or "").lower() == "holdout":
                raise ValueError(HOLDOUT_REFUSAL_MSG)
            if "detector_key" not in obj or "is_tp" not in obj or "confidence" not in obj:
                raise ValueError(
                    f"{scores_path}:{line_no}: missing required fields (detector_key, is_tp, confidence)"
                )
            records.append(obj)
    return records


def load_report(report_path: Path) -> dict[str, Any]:
    """Load CorpusCliReport JSON emitted by `angryscan pack test --report-out`."""
    if not report_path.is_file():
        raise FileNotFoundError(f"report file not found: {report_path}")
    data = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{report_path}: report JSON must be an object")
    return data


def _collect_split_files(splits_dir: Path | None, split_paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    if splits_dir is not None:
        _check_no_holdout_path(splits_dir)
        if not splits_dir.is_dir():
            raise FileNotFoundError(f"splits directory not found: {splits_dir}")
        train_dir = splits_dir / "train"
        dev_dir = splits_dir / "dev"
        if train_dir.is_dir() or dev_dir.is_dir():
            for sub in (train_dir, dev_dir):
                if sub.is_dir():
                    files.extend(sorted(sub.glob("*.jsonl")))
        else:
            for jpath in sorted(splits_dir.rglob("*.jsonl")):
                _check_no_holdout_path(jpath)
                files.append(jpath)

    for sp in split_paths:
        _check_no_holdout_path(sp)
        if sp.is_dir():
            for jpath in sorted(sp.rglob("*.jsonl")):
                _check_no_holdout_path(jpath)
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
) -> tuple[list[dict[str, Any]], list[str]]:
    """Load train/dev split JSONL cases, strictly refusing any holdout path or case."""
    files = _collect_split_files(splits_dir, split_paths or [])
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
                split_val = obj.get("split")
                if isinstance(split_val, str):
                    if split_val.lower() == "holdout":
                        raise ValueError(HOLDOUT_REFUSAL_MSG)
                    splits_seen.add(split_val)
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


def analyze_calibration(
    scores: list[dict[str, Any]],
    report: dict[str, Any] | None = None,
    cases: list[dict[str, Any]] | None = None,
    splits_loaded: list[str] | None = None,
    target_threshold: float = DEFAULT_TARGET_THRESHOLD,
) -> dict[str, Any]:
    """Run joint calibration analysis on scores, report, and train/dev splits."""
    if not (0.0 < target_threshold < 1.0):
        raise ValueError(f"target_threshold must be in (0.0, 1.0), got {target_threshold}")

    for rec in scores:
        if str(rec.get("split") or "").lower() == "holdout":
            raise ValueError(HOLDOUT_REFUSAL_MSG)

    case_list = cases or []
    expected_by_det: Counter[str] = Counter()
    score_splits = {str(r["split"]) for r in scores if r.get("split")}
    for c in case_list:
        c_split = c.get("split")
        if isinstance(c_split, str) and c_split.lower() == "holdout":
            raise ValueError(HOLDOUT_REFUSAL_MSG)
        if score_splits and isinstance(c_split, str) and c_split not in score_splits:
            continue
        for exp in c.get("expected") or []:
            det = exp.get("detector_key")
            if isinstance(det, str) and det:
                expected_by_det[det] += 1

    scores_by_det: dict[str, list[dict[str, Any]]] = defaultdict(list)
    all_samples: list[tuple[float, bool]] = []
    tp_confs_all: list[float] = []
    fp_confs_all: list[float] = []
    by_medium_all: dict[str, list[dict[str, Any]]] = {"text": [], "record": []}

    for rec in scores:
        det = str(rec["detector_key"])
        conf = float(rec["confidence"])
        is_tp = bool(rec["is_tp"])
        med = str(rec.get("medium") or "text")
        scores_by_det[det].append(rec)
        all_samples.append((conf, is_tp))
        if is_tp:
            tp_confs_all.append(conf)
        else:
            fp_confs_all.append(conf)
        if med in by_medium_all:
            by_medium_all[med].append(rec)

    ece_all, brier_all = compute_ece_and_brier(all_samples)
    temp_all = grid_search_temperature(all_samples)

    report_per_det = (report or {}).get("per_detector") or {}
    all_detectors = sorted(
        set(scores_by_det.keys()) | set(report_per_det.keys()) | set(expected_by_det.keys())
    )

    per_detector_out: dict[str, dict[str, Any]] = {}
    recommendations: list[dict[str, Any]] = []

    total_tp_fallback = 0
    total_fp_fallback = 0
    total_fn_fallback = 0

    for det in all_detectors:
        det_scores = scores_by_det.get(det, [])
        det_samples = [(float(r["confidence"]), bool(r["is_tp"])) for r in det_scores]
        det_ece, det_brier = compute_ece_and_brier(det_samples)
        det_temp = grid_search_temperature(det_samples)

        det_tp_confs = [float(r["confidence"]) for r in det_scores if r["is_tp"]]
        det_fp_confs = [float(r["confidence"]) for r in det_scores if not r["is_tp"]]
        det_rec_rows = [r for r in det_scores if r.get("medium") == "record"]
        det_txt_rows = [r for r in det_scores if r.get("medium") == "text"]
        rec_stats = _medium_stats(det_rec_rows)
        txt_stats = _medium_stats(det_txt_rows)

        rep_m = report_per_det.get(det)
        if isinstance(rep_m, dict):
            tp = int(rep_m.get("tp", 0))
            fp = int(rep_m.get("fp", 0))
            fn_count = int(rep_m.get("fn_count", 0))
            precision = float(rep_m.get("precision", _prf(tp, fp, fn_count)[0]))
            recall = float(rep_m.get("recall", _prf(tp, fp, fn_count)[1]))
            f1 = float(rep_m.get("f1", _prf(tp, fp, fn_count)[2]))
        else:
            tp = len(det_tp_confs)
            fp = len(det_fp_confs)
            exp_total = expected_by_det.get(det, 0)
            fn_count = max(0, exp_total - tp)
            precision, recall, f1 = _prf(tp, fp, fn_count)

        total_tp_fallback += tp
        total_fp_fallback += fp
        total_fn_fallback += fn_count

        all_det_confs = [c for c, _ in det_samples]
        mean_conf = (sum(all_det_confs) / len(all_det_confs)) if all_det_confs else None

        # Recommended prior shift (delta_prior)
        reasons: list[str] = []
        if det_samples:
            obs_acc_smoothed = (tp + 0.5) / (tp + fp + 1.0)
            raw_delta_prior = _logit(obs_acc_smoothed) - _logit(mean_conf)  # type: ignore[arg-type]
            # If recall has misses and no FPs exist, nudge upward gently.
            if fn_count > 0 and fp == 0 and raw_delta_prior < 0.0:
                raw_delta_prior = min(1.0, 0.25 * fn_count)
            delta_prior = round(
                min(max(raw_delta_prior, DELTA_PRIOR_MIN), DELTA_PRIOR_MAX), 4
            )
        elif fn_count > 0:
            delta_prior = 1.0
            reasons.append(f"no findings emitted above threshold {target_threshold:.2f} with FN={fn_count}")
        else:
            delta_prior = 0.0

        # Check whether record medium drives high FP rate -> recommend lowering full_cell_llr
        rec_total = rec_stats["count"]
        rec_fp = rec_stats["fp"]
        rec_fp_rate = rec_stats["fp_rate"]
        reduce_full_cell_llr = False
        recommended_delta_full_cell_llr: float | None = None
        if rec_fp > 0 and (
            rec_fp_rate >= 0.25 or (rec_fp >= 2 and rec_fp >= max(1, len(det_fp_confs)) * 0.5)
        ):
            reduce_full_cell_llr = True
            fp_p = rec_stats["fp_mean_conf"] if rec_stats["fp_mean_conf"] is not None else target_threshold
            excess = max(0.0, _logit(fp_p) - _logit(target_threshold))
            recommended_delta_full_cell_llr = round(-min(3.5, max(0.5, excess + 0.25)), 4)
            reasons.append(
                f"high record FP rate ({rec_fp}/{rec_total} = {rec_fp_rate:.1%}): consider lowering full_cell_llr"
            )

        if fp > 0:
            reasons.append(f"FP={fp} (precision={precision:.3f})")
        if fn_count > 0:
            reasons.append(f"FN={fn_count} (recall={recall:.3f})")
        if det_ece > 0.05 + 1e-9:
            reasons.append(f"high ECE={det_ece:.4f}")
        if det_brier > 0.10 + 1e-9:
            reasons.append(f"high Brier={det_brier:.4f}")

        if det_tp_confs and delta_prior < -0.5:
            mean_tp_c = sum(det_tp_confs) / len(det_tp_confs)
            projected_tp_c = _sigmoid(_logit(mean_tp_c) + delta_prior)
            if projected_tp_c < target_threshold:
                reasons.append(
                    f"caution: delta_prior={delta_prior:+.3f} may push mean TP conf ({mean_tp_c:.3f}->{projected_tp_c:.3f}) below {target_threshold:.2f}; tune field/context/full_cell_llr first"
                )

        det_entry = {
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
            "delta_prior": delta_prior,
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
                    "reduce_full_cell_llr": reduce_full_cell_llr,
                    "recommended_delta_full_cell_llr": recommended_delta_full_cell_llr,
                    "temperature": det_temp["temperature"],
                    "reasons": reasons,
                }
            )

    recommendations.sort(
        key=lambda r: (-(r["fp"] + r["fn"]), -(1.0 - r["f1"]), -r["ece"], r["detector_key"])
    )
    for idx, rec in enumerate(recommendations, start=1):
        rec["priority"] = idx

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

    return {
        "target_threshold": target_threshold,
        "splits_loaded": splits_loaded if splits_loaded is not None else sorted(score_splits),
        "cases_loaded": len(case_list),
        "scores_count": len(scores),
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
        "recommendations": recommendations,
    }


def format_text_report(result: dict[str, Any]) -> str:
    """Format calibration analysis dictionary into a human-readable text report."""
    s = result["summary"]
    lines = [
        f"Calibration Summary (target_threshold={result['target_threshold']:.2f}, "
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
        f"{'Prec':>6} {'Rec':>6} {'ECE':>6} {'dPrior':>7} {'Temp':>5}  {'FullCell'}"
    )
    lines.append(header)
    lines.append("-" * len(header))
    for r in recs:
        fc_str = (
            f"REDUCE({r['recommended_delta_full_cell_llr']:+.2f})"
            if r["reduce_full_cell_llr"] and r["recommended_delta_full_cell_llr"] is not None
            else "-"
        )
        lines.append(
            f"{r['priority']:>3}  {r['detector_key']:<28} {r['tp']:>4} {r['fp']:>4} {r['fn']:>4} "
            f"{r['precision']:>6.3f} {r['recall']:>6.3f} {r['ece']:>6.4f} "
            f"{r['delta_prior']:>+7.3f} {r['temperature']:>5.2f}  {fc_str}"
        )
        for reason in r.get("reasons") or []:
            lines.append(f"       note: {reason}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze angryscan dump-scores + report-out + train/dev splits and suggest LLR calibration shifts (report-only)."
    )
    parser.add_argument("--scores", type=Path, required=True, help="Path to JSONL from `angryscan pack test --dump-scores`.")
    parser.add_argument("--report", type=Path, default=None, help="Path to JSON from `angryscan pack test --report-out`.")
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
        help=f"Target Balanced reporting threshold (default: {DEFAULT_TARGET_THRESHOLD}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.splits_dir is not None:
            _check_no_holdout_path(args.splits_dir)
        for sp in args.splits:
            _check_no_holdout_path(sp)

        scores = load_scores(args.scores)
        report = load_report(args.report) if args.report is not None else None
        cases, splits_loaded = load_splits(args.splits_dir, args.splits)
        result = analyze_calibration(
            scores=scores,
            report=report,
            cases=cases,
            splits_loaded=splits_loaded,
            target_threshold=args.target_threshold,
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
