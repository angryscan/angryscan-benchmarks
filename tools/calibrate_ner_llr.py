#!/usr/bin/env python3
"""NER LLR & standalone threshold calibrator strictly on `splits/dev` (pure Python 3 stdlib).

Hard firewall: NEVER reads or calibrates on `holdout` splits/files, Tier B/C corpora,
or raw PII strings. Calls `angryscan eval-text --scores` on `dev` + `negative_noise`
and solves for `(pi_cal, standalone_prior, standalone_llr_weight, external_llr_weight,
standalone_threshold_override, standalone_high_recall_threshold_override)` across the
5 NER detectors with a hard `negative_noise FP == 0` constraint in `Balanced` (`org_mode=boost`).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

from _metrics import DEFAULT_REGISTRY_PATH, load_registry_sources_config, prf, span_iou  # noqa: E402
from eval_boundary1 import (  # noqa: E402
    DEFAULT_LABEL_GROUPS,
    DEFAULT_PACKS_PATH,
    DEFAULT_PUBKEY_PATH,
    DEFAULT_SCRATCH_MAX_BYTES,
    EvalTextClient,
    EvalTextError,
    ScanFinding,
    _extract_doc_bytes_and_gold,
    _record_to_eval_text_input,
    _resolve_default_bin,
    _resolve_record_scope_and_provenance,
    _scope_detectors_for_source,
    is_detector_in_schema_scope,
)

HOLDOUT_REFUSAL_MSG = "refusing to calibrate on frozen holdout split"

TARGET_NER_DETECTORS: tuple[str, ...] = (
    "ru.full_name",
    "ru.legal_entity_name",
    "ru.address",
    "us.full_name",
    "us.address",
)

DETECTOR_DEFAULTS: dict[str, dict[str, Any]] = {
    "ru.full_name": {
        "allow_standalone": True,
        "entity_class": "per",
        "prior": -0.5,
        "report_threshold": 0.70,
        "high_recall_threshold": 0.40,
        "standalone_prior": -2.0,
        "standalone_llr_weight": 1.0,
        "external_llr_weight": 1.0,
        "standalone_threshold_override": 0.70,
        "standalone_high_recall_threshold_override": 0.45,
    },
    "ru.legal_entity_name": {
        "allow_standalone": True,
        "entity_class": "org",
        "prior": -0.5,
        "report_threshold": 0.70,
        "high_recall_threshold": 0.45,
        "standalone_prior": -2.2,
        "standalone_llr_weight": 1.0,
        "external_llr_weight": 1.0,
        "standalone_threshold_override": 0.75,
        "standalone_high_recall_threshold_override": 0.50,
    },
    "ru.address": {
        "allow_standalone": False,
        "entity_class": "loc",
        "prior": -0.5,
        "report_threshold": 0.70,
        "high_recall_threshold": 0.45,
        "standalone_prior": -2.0,
        "standalone_llr_weight": 0.0,
        "external_llr_weight": 1.0,
        "standalone_threshold_override": 0.70,
        "standalone_high_recall_threshold_override": 0.45,
    },
    "us.full_name": {
        "allow_standalone": True,
        "entity_class": "per",
        "prior": -0.5,
        "report_threshold": 0.70,
        "high_recall_threshold": 0.40,
        "standalone_prior": -2.0,
        "standalone_llr_weight": 1.0,
        "external_llr_weight": 1.0,
        "standalone_threshold_override": 0.70,
        "standalone_high_recall_threshold_override": 0.45,
    },
    "us.address": {
        "allow_standalone": False,
        "entity_class": "loc",
        "prior": -0.5,
        "report_threshold": 0.70,
        "high_recall_threshold": 0.45,
        "standalone_prior": -2.0,
        "standalone_llr_weight": 0.0,
        "external_llr_weight": 1.0,
        "standalone_threshold_override": 0.70,
        "standalone_high_recall_threshold_override": 0.45,
    },
}

DEFAULT_PLUGIN_ID = "ads-analyzer-onnx-ner"
DEFAULT_PLUGIN_PI_CAL = 0.15
DEFAULT_PLUGIN_TEMPERATURE = 1.0
FINDING_FLAG_EXTERNAL_ANALYZER = 1 << 1

FORBIDDEN_PATH_TOKENS: frozenset[str] = frozenset(
    {"tier_b", "tier_c", "documents_v2", "local_corpus", "byod"}
)
_FORBIDDEN_TOKEN_RE = re.compile(
    r"(?:^|[._-])(tier_b|tier_c|documents_v2|local_corpus|byod)(?:$|[._-])"
)
_HOLDOUT_TOKEN_RE = re.compile(r"(?:^|[._-])holdout(?:$|[._-])")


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


# ---------------------------------------------------------------------------
# Strict Holdout & Privacy Firewall
# ---------------------------------------------------------------------------


def _check_path_firewall(path: Path) -> None:
    for part in path.parts:
        pl = part.lower()
        if pl.startswith("holdout") or _HOLDOUT_TOKEN_RE.search(pl):
            raise ValueError(HOLDOUT_REFUSAL_MSG)
        if pl in FORBIDDEN_PATH_TOKENS or _FORBIDDEN_TOKEN_RE.search(pl):
            raise ValueError(f"refusing NER calibration on forbidden tier/corpus path: {path}")


def validate_dev_input_path(path: Path) -> Path:
    """Resolve `path` (following symlinks) and enforce strict holdout / Tier B/C firewall."""
    abs_p = path.absolute()
    _check_path_firewall(abs_p)
    try:
        res_p = path.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"refusing unresolvable path {path}: {exc}") from exc
    _check_path_firewall(res_p)
    return res_p


def _collect_validated_jsonl_files(paths: Sequence[Path]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for p in paths:
        res = validate_dev_input_path(p)
        if res.is_dir():
            cands = sorted(res.rglob("*.jsonl"))
            if not cands:
                raise FileNotFoundError(f"No *.jsonl files found under {p}")
            for fp in cands:
                rfp = validate_dev_input_path(fp)
                if rfp not in seen:
                    seen.add(rfp)
                    files.append(fp)
        elif res.is_file():
            if res not in seen:
                seen.add(res)
                files.append(p)
        else:
            raise FileNotFoundError(f"Input path not found: {p}")
    return files


def load_dev_records(
    paths: Sequence[Path],
    *,
    allow_mixed_eval_file: bool = False,
) -> list[dict[str, Any]]:
    """Load strictly `split == 'dev'` JSONL records with hard holdout firewall.

    - When `allow_mixed_eval_file=False` (e.g. `splits/dev`, `.cache/hosted_splits/dev`),
      ANY record whose `split` is `holdout` (or not `dev`) immediately raises `ValueError`.
    - When `allow_mixed_eval_file=True` (e.g. `.cache/tier_a_norm/{nerel_eval,tab_eval}.jsonl`),
      ONLY lines with `split == 'dev'` are kept; non-dev lines are skipped without inspection,
      and a file with 0 `dev` records is rejected as a disguised holdout file.
    """
    records: list[dict[str, Any]] = []
    for jpath in _collect_validated_jsonl_files(paths):
        file_dev_count = 0
        file_non_empty = 0
        with jpath.open("r", encoding="utf-8") as fh:
            for line_no, raw in enumerate(fh, start=1):
                stripped = raw.strip()
                if not stripped:
                    continue
                file_non_empty += 1
                obj = json.loads(stripped)
                if not isinstance(obj, dict):
                    raise ValueError(f"{jpath}:{line_no}: JSONL line must be an object")

                raw_tier = obj.get("provenance_tier")
                if isinstance(raw_tier, str) and raw_tier.strip().lower() in ("tier_b", "tier_c"):
                    raise ValueError(f"{jpath}:{line_no}: refusing provenance_tier={raw_tier!r}")
                if obj.get("eval_only") is True:
                    raise ValueError(f"{jpath}:{line_no}: refusing eval_only=true record")

                raw_split = obj.get("split")
                split_norm = raw_split.strip().lower() if isinstance(raw_split, str) else ""
                if split_norm != "dev":
                    if not allow_mixed_eval_file:
                        if split_norm.startswith("holdout"):
                            raise ValueError(HOLDOUT_REFUSAL_MSG)
                        raise ValueError(
                            f"{jpath}:{line_no}: refusing non-dev split={raw_split!r} in strict dev loader"
                        )
                    continue

                file_dev_count += 1
                records.append(obj)

        if file_non_empty > 0 and file_dev_count == 0:
            raise ValueError(f"{HOLDOUT_REFUSAL_MSG} (no split=='dev' records in {jpath.name})")
    return records


def load_negative_noise_records(paths: Sequence[Path]) -> list[dict[str, Any]]:
    """Load clean `negative_noise/` JSONL records with holdout firewall."""
    records: list[dict[str, Any]] = []
    for jpath in _collect_validated_jsonl_files(paths):
        with jpath.open("r", encoding="utf-8") as fh:
            for line_no, raw in enumerate(fh, start=1):
                stripped = raw.strip()
                if not stripped:
                    continue
                obj = json.loads(stripped)
                if not isinstance(obj, dict):
                    raise ValueError(f"{jpath}:{line_no}: JSONL line must be an object")
                raw_tier = obj.get("provenance_tier")
                if isinstance(raw_tier, str) and raw_tier.strip().lower() in ("tier_b", "tier_c"):
                    raise ValueError(f"{jpath}:{line_no}: refusing provenance_tier={raw_tier!r}")
                if obj.get("eval_only") is True:
                    raise ValueError(f"{jpath}:{line_no}: refusing eval_only=true record")
                raw_split = obj.get("split")
                if isinstance(raw_split, str) and raw_split.strip().lower().startswith("holdout"):
                    raise ValueError(HOLDOUT_REFUSAL_MSG)
                records.append(obj)
    return records


# ---------------------------------------------------------------------------
# Candidate Extraction & Gold Alignment
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CandidateSample:
    """Minimal PII-free calibration sample for one NER detector candidate."""

    detector_key: str
    doc_idx: int
    field_index: int | None
    start: int
    end: int
    raw_logit: float
    is_standalone: bool
    is_tp_exact: bool
    is_tp_overlap: bool
    is_noise: bool
    in_scope: bool
    boost_delta: float = 0.0
    base_logit: float | None = None


def _run_eval_text_pass(
    records: Sequence[dict[str, Any]],
    *,
    angryscan_bin: Path,
    packs_dir: Path,
    pubkeys: Sequence[str | Path],
    plugin_dirs: Sequence[Path],
    plugin_pubkeys: Sequence[str | Path],
    plugin_configs: Sequence[str],
    no_analyzers: bool,
    max_scratch_bytes: int = DEFAULT_SCRATCH_MAX_BYTES,
    client_factory: Callable[..., Any] | None = None,
) -> tuple[list[list[ScanFinding]], float]:
    """Run `angryscan eval-text --profile balanced --scores` and return `(per_doc_candidates, peak_rss_mib)`."""
    ctor = client_factory if client_factory is not None else EvalTextClient
    client = ctor(
        angryscan_bin=angryscan_bin,
        packs_dir=packs_dir,
        pubkeys=pubkeys,
        profile="balanced",
        scores=True,
        no_analyzers=no_analyzers,
        plugin_dirs=plugin_dirs,
        plugin_pubkeys=plugin_pubkeys,
        plugin_configs=plugin_configs,
        max_scratch_bytes=max_scratch_bytes,
    )
    per_doc: list[list[ScanFinding]] = []
    try:
        for idx, rec in enumerate(records):
            doc_id, mode, text, fields, _ = _record_to_eval_text_input(rec, idx)
            res = client.eval_doc(doc_id, mode=mode, text=text, fields=fields)
            prof = res.balanced
            if prof is None:
                per_doc.append([])
            elif prof.candidates is not None:
                per_doc.append(list(prof.candidates))
            else:
                per_doc.append(list(prof.findings))
        summary = client.close()
        return per_doc, summary.peak_rss_mib
    except Exception:
        client.terminate()
        raise


def _enforce_calibration_record_firewall(
    rec: dict[str, Any],
    *,
    idx: int,
    is_clean_doc: bool,
    is_noise_corpus: bool,
    registry_sources: dict[str, dict[str, Any]],
) -> tuple[str, list[str], str, list[str]]:
    """Enforce provenance_tier, eval_only (including registry.toml), and split firewall."""
    tier, rec_eval_only, split_val, doc_id, source_id, _, schema_scope, schema_scope_mode, oos_cfg = (
        _resolve_record_scope_and_provenance(
            rec,
            idx=idx,
            is_clean_doc=is_clean_doc,
            allow_restricted=False,
            registry_sources=registry_sources,
        )
    )
    if tier in ("tier_b", "tier_c"):
        raise ValueError(f"refusing NER calibration on provenance_tier={tier!r} (doc_id={doc_id!r})")
    if rec_eval_only:
        raise ValueError(
            f"refusing NER calibration on eval_only=true record (doc_id={doc_id!r}, source_id={source_id!r})"
        )
    split_norm = split_val.strip().lower() if isinstance(split_val, str) else ""
    if is_noise_corpus:
        if split_norm.startswith("holdout"):
            raise ValueError(HOLDOUT_REFUSAL_MSG)
    else:
        if split_norm.startswith("holdout"):
            raise ValueError(HOLDOUT_REFUSAL_MSG)
        if split_norm != "dev":
            raise ValueError(
                f"refusing NER calibration on non-dev split={split_val!r} (doc_id={doc_id!r})"
            )
    return source_id, schema_scope, schema_scope_mode, oos_cfg


def _gold_target_detectors_for_span(
    gold_span: Any,
    target_detectors: frozenset[str],
) -> frozenset[str]:
    """Resolve which target NER detector(s) a gold span belongs to, splitting PERSON by script."""
    if gold_span.detector_key:
        if gold_span.detector_key in target_detectors:
            return frozenset({gold_span.detector_key})
        return frozenset()
    matched = gold_span.compatible_detectors & target_detectors
    if {"ru.full_name", "us.full_name"}.issubset(matched):
        span_text = gold_span.raw_bytes.decode("utf-8", errors="ignore")
        cyr_cnt = sum(1 for ch in span_text if "\u0400" <= ch <= "\u04ff")
        lat_cnt = sum(
            1
            for ch in span_text
            if ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ("\u00c0" <= ch <= "\u024f")
        )
        if cyr_cnt > 0 and cyr_cnt >= lat_cnt:
            return matched - {"us.full_name"}
        if lat_cnt > 0:
            return matched - {"ru.full_name"}
    return matched


def _extract_samples_from_pass(
    records: Sequence[dict[str, Any]],
    per_doc_candidates: Sequence[Sequence[ScanFinding]],
    *,
    base_per_doc_candidates: Sequence[Sequence[ScanFinding]] | None = None,
    is_noise_corpus: bool = False,
    registry_sources: dict[str, dict[str, Any]],
    target_detectors: frozenset[str] = frozenset(TARGET_NER_DETECTORS),
) -> tuple[dict[str, list[CandidateSample]], dict[str, int]]:
    """Convert raw `eval-text` candidates into PII-free `CandidateSample` lists and gold counts."""
    samples_by_det: dict[str, list[CandidateSample]] = defaultdict(list)
    gold_counts_by_det: dict[str, int] = defaultdict(int)

    for idx, rec in enumerate(records):
        medium, _, _, gold_spans = _extract_doc_bytes_and_gold(rec, DEFAULT_LABEL_GROUPS)
        is_clean_doc = len(gold_spans) == 0
        source_id, schema_scope, schema_scope_mode, oos_cfg = _enforce_calibration_record_firewall(
            rec,
            idx=idx,
            is_clean_doc=is_clean_doc,
            is_noise_corpus=is_noise_corpus,
            registry_sources=registry_sources,
        )
        scope_labels = _scope_detectors_for_source(source_id, DEFAULT_LABEL_GROUPS)
        active_dets = frozenset(g.detector_key for g in gold_spans if g.is_evaluable and g.detector_key)

        if not is_noise_corpus:
            for g in gold_spans:
                if not g.is_evaluable:
                    continue
                for dk in _gold_target_detectors_for_span(g, target_detectors):
                    gold_counts_by_det[dk] += 1

        base_map: dict[tuple[str, int | None, int, int], float] = {}
        if base_per_doc_candidates is not None:
            for bc in base_per_doc_candidates[idx]:
                if bc.detector_key in target_detectors and bc.raw_logit is not None:
                    base_map[(bc.detector_key, bc.field_index, bc.start, bc.end)] = bc.raw_logit

        for cand in per_doc_candidates[idx]:
            dk = cand.detector_key
            if dk not in target_detectors:
                continue
            if cand.raw_logit is None or not math.isfinite(cand.raw_logit):
                continue

            is_standalone = bool(cand.flags & FINDING_FLAG_EXTERNAL_ANALYZER)
            if is_noise_corpus:
                in_scope = True
                is_tp_exact = False
                is_tp_overlap = False
            else:
                in_scope = is_detector_in_schema_scope(
                    dk,
                    schema_scope=schema_scope,
                    schema_scope_mode=schema_scope_mode,
                    out_of_schema_candidates=oos_cfg,
                    injected_detectors=active_dets,
                    label_scope_detectors=scope_labels,
                )
                is_tp_exact = False
                is_tp_overlap = False
                for g in gold_spans:
                    if not g.is_evaluable:
                        continue
                    if medium == "record" and cand.field_index != g.field_index:
                        continue
                    if dk not in g.compatible_detectors:
                        continue
                    if cand.start == g.start and cand.end == g.end:
                        is_tp_exact = True
                        is_tp_overlap = True
                        break
                    if span_iou(cand.start, cand.end, g.start, g.end) >= 0.5:
                        is_tp_overlap = True

            base_logit = None
            boost_delta = 0.0
            if not is_standalone:
                base_logit = base_map.get((dk, cand.field_index, cand.start, cand.end))
                if base_logit is not None:
                    boost_delta = max(0.0, cand.raw_logit - base_logit)

            samples_by_det[dk].append(
                CandidateSample(
                    detector_key=dk,
                    doc_idx=idx,
                    field_index=cand.field_index,
                    start=cand.start,
                    end=cand.end,
                    raw_logit=cand.raw_logit,
                    is_standalone=is_standalone,
                    is_tp_exact=is_tp_exact,
                    is_tp_overlap=is_tp_overlap,
                    is_noise=is_noise_corpus,
                    in_scope=in_scope,
                    boost_delta=boost_delta,
                    base_logit=base_logit,
                )
            )

    return samples_by_det, gold_counts_by_det


# ---------------------------------------------------------------------------
# Optimization Over `dev` with Hard `negative_noise FP == 0` Constraint
# ---------------------------------------------------------------------------


def _estimate_pi_cal(
    dev_samples: Sequence[CandidateSample],
    default_pi: float = DEFAULT_PLUGIN_PI_CAL,
) -> float:
    """Estimate span-level positive rate `pi_cal` on `dev` standalone candidates."""
    scoped = [s for s in dev_samples if s.is_standalone and (s.in_scope or s.is_tp_overlap)]
    if len(scoped) < 5:
        return default_pi
    pos = sum(1 for s in scoped if s.is_tp_overlap)
    # Laplace-smoothed empirical span-level positive rate clamped to [0.02, 0.50]
    raw = (pos + 1.0) / (len(scoped) + 2.0)
    return round(min(max(raw, 0.02), 0.50), 4)


def _eval_standalone_params(
    dev_standalone: Sequence[CandidateSample],
    noise_standalone: Sequence[CandidateSample],
    *,
    gold_total: int,
    prior_0: float,
    w_0: float,
    pi_0: float,
    pi_cal: float,
    standalone_prior: float,
    standalone_llr_weight: float,
    threshold: float,
) -> tuple[int, int, int, int, int, int, int]:
    """Return `(noise_fp, ex_tp, ex_fp, ex_fn, ov_tp, ov_fp, ov_fn)` for standalone candidates."""
    pi_shift = _logit(pi_0) - _logit(pi_cal)
    thr_logit = _logit(threshold)
    ratio = standalone_llr_weight / w_0 if w_0 > 0.0 else 0.0

    noise_fp = 0
    for s in noise_standalone:
        new_logit = standalone_prior + ratio * (s.raw_logit - prior_0) + standalone_llr_weight * pi_shift
        if new_logit >= thr_logit:
            noise_fp += 1

    ex_tp = 0
    ex_fp = 0
    ov_tp = 0
    ov_fp = 0
    for s in dev_standalone:
        new_logit = standalone_prior + ratio * (s.raw_logit - prior_0) + standalone_llr_weight * pi_shift
        if new_logit < thr_logit:
            continue
        if s.is_tp_exact:
            ex_tp += 1
        elif s.in_scope:
            ex_fp += 1
        if s.is_tp_overlap:
            ov_tp += 1
        elif s.in_scope:
            ov_fp += 1

    ex_fn = max(0, gold_total - ex_tp)
    ov_fn = max(0, gold_total - ov_tp)
    return noise_fp, ex_tp, ex_fp, ex_fn, ov_tp, ov_fp, ov_fn


def calibrate_detector(
    detector_key: str,
    *,
    dev_samples: Sequence[CandidateSample],
    noise_samples: Sequence[CandidateSample],
    gold_total: int,
    enforce_noise_zero_standalone: bool = True,
    pi_0: float = DEFAULT_PLUGIN_PI_CAL,
    pi_cal_override: float | None = None,
) -> dict[str, Any]:
    """Grid-search calibrated parameters for a single NER detector on `dev` + `negative_noise`."""
    defaults = DETECTOR_DEFAULTS[detector_key]
    allow_standalone = bool(defaults["allow_standalone"])
    prior_0 = float(defaults["standalone_prior"])
    w_0 = float(defaults["standalone_llr_weight"]) if allow_standalone else 1.0
    default_thr = float(defaults["standalone_threshold_override"])
    default_hr_thr = float(defaults["standalone_high_recall_threshold_override"])
    default_ext_w = float(defaults["external_llr_weight"])
    reg_thr = float(defaults["report_threshold"])

    dev_standalone = [s for s in dev_samples if s.is_standalone]
    noise_standalone = [s for s in noise_samples if s.is_standalone]
    dev_boost = [s for s in dev_samples if not s.is_standalone and s.base_logit is not None]
    noise_boost = [s for s in noise_samples if not s.is_standalone and s.base_logit is not None]

    if pi_cal_override is not None:
        pi_cal = round(float(pi_cal_override), 4)
    elif allow_standalone:
        pi_cal = _estimate_pi_cal(dev_standalone, default_pi=pi_0)
    else:
        pi_cal = pi_0
    pi_shift = _logit(pi_0) - _logit(pi_cal)

    # 1. Calibrate boost `external_llr_weight` (>= 0.0) with hard noise FP == 0 in Balanced.
    best_ext_w = default_ext_w
    best_boost_score = (-1.0, -1.0, -999.0)
    boost_noise_fp = 0
    reg_thr_logit = _logit(reg_thr)
    for ext_w in (0.0, 0.25, 0.5, 0.75, 1.0, 1.25, 1.5):
        n_fp = 0
        for s in noise_boost:
            assert s.base_logit is not None
            adj_boost = max(0.0, s.boost_delta + pi_shift) if s.boost_delta > 0.0 else 0.0
            if (s.base_logit + adj_boost * ext_w) >= reg_thr_logit:
                n_fp += 1
        if n_fp > 0:
            continue
        b_tp = 0
        b_fp = 0
        for s in dev_boost:
            assert s.base_logit is not None
            adj_boost = max(0.0, s.boost_delta + pi_shift) if s.boost_delta > 0.0 else 0.0
            if (s.base_logit + adj_boost * ext_w) >= reg_thr_logit:
                if s.is_tp_overlap:
                    b_tp += 1
                elif s.in_scope:
                    b_fp += 1
        b_fn = max(0, gold_total - b_tp)
        _, _, b_f1 = prf(b_tp, b_fp, b_fn)
        cand_score = (round(b_f1, 6), float(b_tp), -abs(ext_w - default_ext_w))
        if cand_score > best_boost_score:
            best_boost_score = cand_score
            best_ext_w = ext_w
            boost_noise_fp = n_fp

    if best_boost_score[0] < 0.0:
        # Fallback if even ext_w=0.0 had pre-existing regex noise FP (should not happen).
        best_ext_w = 0.0
        boost_noise_fp = sum(
            1 for s in noise_boost if s.base_logit is not None and s.base_logit >= reg_thr_logit
        )

    # 2. Calibrate standalone parameters for detectors with `allow_standalone=True`.
    if not allow_standalone:
        return {
            "allow_standalone": False,
            "entity_class": defaults["entity_class"],
            "pi_cal": pi_cal,
            "standalone_prior": prior_0,
            "standalone_llr_weight": 0.0,
            "external_llr_weight": round(best_ext_w, 4),
            "standalone_threshold_override": default_thr,
            "standalone_high_recall_threshold_override": default_hr_thr,
            "dev_candidates_standalone": len(dev_standalone),
            "dev_candidates_boost": len(dev_boost),
            "noise_candidates_standalone": len(noise_standalone),
            "noise_candidates_boost": len(noise_boost),
            "noise_fp_balanced_boost": boost_noise_fp,
            "dev_metrics_standalone": None,
        }

    weight_grid = (0.5, 0.75, 1.0, 1.25, 1.5)
    prior_grid = [round(-5.0 + 0.25 * i, 2) for i in range(21)]  # -5.00 .. 0.00
    thr_grid = [round(0.50 + 0.05 * i, 2) for i in range(10)]  # 0.50 .. 0.95

    best_params: tuple[float, float, float] = (prior_0, w_0, default_thr)
    best_obj: tuple[float, float, float, float] | None = None
    best_stats: dict[str, Any] = {}

    for w in weight_grid:
        for sp in prior_grid:
            for thr in thr_grid:
                n_fp, ex_tp, ex_fp, ex_fn, ov_tp, ov_fp, ov_fn = _eval_standalone_params(
                    dev_standalone,
                    noise_standalone,
                    gold_total=gold_total,
                    prior_0=prior_0,
                    w_0=w_0,
                    pi_0=pi_0,
                    pi_cal=pi_cal,
                    standalone_prior=sp,
                    standalone_llr_weight=w,
                    threshold=thr,
                )
                if enforce_noise_zero_standalone and n_fp > 0:
                    continue
                ex_p, ex_r, ex_f1 = prf(ex_tp, ex_fp, ex_fn)
                ov_p, ov_r, ov_f1 = prf(ov_tp, ov_fp, ov_fn)
                blended_f1 = 0.5 * ex_f1 + 0.5 * ov_f1
                reg_penalty = -(abs(w - w_0) * 0.01 + abs(thr - default_thr) * 0.01 + abs(sp - prior_0) * 0.001)
                obj = (round(blended_f1, 6), round(ov_f1, 6), round(ex_f1, 6), reg_penalty)
                if best_obj is None or obj > best_obj:
                    best_obj = obj
                    best_params = (sp, w, thr)
                    best_stats = {
                        "noise_fp_standalone": n_fp,
                        "exact": {
                            "tp": ex_tp,
                            "fp": ex_fp,
                            "fn": ex_fn,
                            "precision": round(ex_p, 6),
                            "recall": round(ex_r, 6),
                            "f1": round(ex_f1, 6),
                        },
                        "overlap": {
                            "tp": ov_tp,
                            "fp": ov_fp,
                            "fn": ov_fn,
                            "precision": round(ov_p, 6),
                            "recall": round(ov_r, 6),
                            "f1": round(ov_f1, 6),
                        },
                    }

    if best_obj is None:
        # Strict fallback: raise standalone_threshold_override / lower prior, and zero weight if needed to guarantee noise_fp == 0.
        chosen_sp = -5.0
        chosen_w = 0.5
        chosen_thr = 0.99
        n_fp, ex_tp, ex_fp, ex_fn, ov_tp, ov_fp, ov_fn = _eval_standalone_params(
            dev_standalone,
            noise_standalone,
            gold_total=gold_total,
            prior_0=prior_0,
            w_0=w_0,
            pi_0=pi_0,
            pi_cal=pi_cal,
            standalone_prior=chosen_sp,
            standalone_llr_weight=chosen_w,
            threshold=chosen_thr,
        )
        if enforce_noise_zero_standalone and n_fp > 0:
            chosen_w = 0.0
            n_fp, ex_tp, ex_fp, ex_fn, ov_tp, ov_fp, ov_fn = _eval_standalone_params(
                dev_standalone,
                noise_standalone,
                gold_total=gold_total,
                prior_0=prior_0,
                w_0=w_0,
                pi_0=pi_0,
                pi_cal=pi_cal,
                standalone_prior=chosen_sp,
                standalone_llr_weight=chosen_w,
                threshold=chosen_thr,
            )
        ex_p, ex_r, ex_f1 = prf(ex_tp, ex_fp, ex_fn)
        ov_p, ov_r, ov_f1 = prf(ov_tp, ov_fp, ov_fn)
        best_params = (chosen_sp, chosen_w, chosen_thr)
        best_stats = {
            "noise_fp_standalone": n_fp,
            "exact": {"tp": ex_tp, "fp": ex_fp, "fn": ex_fn, "precision": round(ex_p, 6), "recall": round(ex_r, 6), "f1": round(ex_f1, 6)},
            "overlap": {"tp": ov_tp, "fp": ov_fp, "fn": ov_fn, "precision": round(ov_p, 6), "recall": round(ov_r, 6), "f1": round(ov_f1, 6)},
        }

    chosen_sp, chosen_w, chosen_thr = best_params

    # 3. Pick `standalone_high_recall_threshold_override` in [0.30, chosen_thr] maximizing overlap F1/recall.
    hr_grid = [round(0.30 + 0.05 * i, 2) for i in range(14) if round(0.30 + 0.05 * i, 2) <= chosen_thr]
    if not hr_grid:
        hr_grid = [chosen_thr]
    best_hr_thr = min(default_hr_thr, chosen_thr)
    best_hr_obj: tuple[float, float, float] | None = None
    for hr_thr in hr_grid:
        _, ex_tp, ex_fp, ex_fn, ov_tp, ov_fp, ov_fn = _eval_standalone_params(
            dev_standalone,
            [],
            gold_total=gold_total,
            prior_0=prior_0,
            w_0=w_0,
            pi_0=pi_0,
            pi_cal=pi_cal,
            standalone_prior=chosen_sp,
            standalone_llr_weight=chosen_w,
            threshold=hr_thr,
        )
        _, ov_r, ov_f1 = prf(ov_tp, ov_fp, ov_fn)
        # F1.5-style objective favoring recall in HighRecall without collapsing precision
        hr_obj = (round(0.7 * ov_f1 + 0.3 * ov_r, 6), round(ov_f1, 6), -abs(hr_thr - default_hr_thr))
        if best_hr_obj is None or hr_obj > best_hr_obj:
            best_hr_obj = hr_obj
            best_hr_thr = hr_thr

    total_noise_fp_boost = boost_noise_fp + (
        int(best_stats.get("noise_fp_standalone", 0)) if enforce_noise_zero_standalone else 0
    )

    return {
        "allow_standalone": True,
        "entity_class": defaults["entity_class"],
        "pi_cal": round(pi_cal, 4),
        "standalone_prior": round(chosen_sp, 4),
        "standalone_llr_weight": round(max(0.0, chosen_w), 4),
        "external_llr_weight": round(max(0.0, best_ext_w), 4),
        "standalone_threshold_override": round(min(max(chosen_thr, 0.0), 1.0), 4),
        "standalone_high_recall_threshold_override": round(min(max(best_hr_thr, 0.0), 1.0), 4),
        "dev_candidates_standalone": len(dev_standalone),
        "dev_candidates_boost": len(dev_boost),
        "noise_candidates_standalone": len(noise_standalone),
        "noise_candidates_boost": len(noise_boost),
        "noise_fp_balanced_boost": total_noise_fp_boost,
        "dev_metrics_standalone": best_stats,
    }


def run_ner_calibration(
    *,
    dev_records: Sequence[dict[str, Any]],
    noise_records: Sequence[dict[str, Any]],
    angryscan_bin: Path,
    packs_dir: Path,
    pubkeys: Sequence[str | Path],
    plugin_dirs: Sequence[Path],
    plugin_pubkeys: Sequence[str | Path],
    plugin_id: str = DEFAULT_PLUGIN_ID,
    max_scratch_bytes: int = DEFAULT_SCRATCH_MAX_BYTES,
    registry_path: Path = DEFAULT_REGISTRY_PATH,
    client_factory: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run 3-pass `eval-text --scores` calibration strictly on `dev` + `negative_noise`."""
    if not dev_records:
        raise ValueError("No dev records provided for NER calibration")

    registry_sources = load_registry_sources_config(registry_path)

    # Enforce provenance/eval_only/split firewall strictly BEFORE spawning eval-text.
    for idx, rec in enumerate(dev_records):
        _enforce_calibration_record_firewall(
            rec,
            idx=idx,
            is_clean_doc=False,
            is_noise_corpus=False,
            registry_sources=registry_sources,
        )
    for idx, rec in enumerate(noise_records):
        _enforce_calibration_record_firewall(
            rec,
            idx=idx,
            is_clean_doc=True,
            is_noise_corpus=True,
            registry_sources=registry_sources,
        )

    # Pass 1: --no-analyzers baseline for exact regex logit_base and baseline RSS
    base_dev_cands, base_rss_dev = _run_eval_text_pass(
        dev_records,
        angryscan_bin=angryscan_bin,
        packs_dir=packs_dir,
        pubkeys=pubkeys,
        plugin_dirs=(),
        plugin_pubkeys=(),
        plugin_configs=(),
        no_analyzers=True,
        max_scratch_bytes=max_scratch_bytes,
        client_factory=client_factory,
    )
    base_noise_cands, base_rss_noise = (
        _run_eval_text_pass(
            noise_records,
            angryscan_bin=angryscan_bin,
            packs_dir=packs_dir,
            pubkeys=pubkeys,
            plugin_dirs=(),
            plugin_pubkeys=(),
            plugin_configs=(),
            no_analyzers=True,
            max_scratch_bytes=max_scratch_bytes,
            client_factory=client_factory,
        )
        if noise_records
        else ([], 0.0)
    )

    base_pi_cfg = {
        "pi_cal_per": DEFAULT_PLUGIN_PI_CAL,
        "pi_cal_org": DEFAULT_PLUGIN_PI_CAL,
        "pi_cal_loc": DEFAULT_PLUGIN_PI_CAL,
    }

    # Pass 2: org_mode="boost" (default production mode) on dev + negative_noise
    boost_cfg = [f'{plugin_id}={json.dumps({"org_mode": "boost", **base_pi_cfg})}']
    boost_dev_cands, boost_rss_dev = _run_eval_text_pass(
        dev_records,
        angryscan_bin=angryscan_bin,
        packs_dir=packs_dir,
        pubkeys=pubkeys,
        plugin_dirs=plugin_dirs,
        plugin_pubkeys=plugin_pubkeys,
        plugin_configs=boost_cfg,
        no_analyzers=False,
        max_scratch_bytes=max_scratch_bytes,
        client_factory=client_factory,
    )
    boost_noise_cands, boost_rss_noise = (
        _run_eval_text_pass(
            noise_records,
            angryscan_bin=angryscan_bin,
            packs_dir=packs_dir,
            pubkeys=pubkeys,
            plugin_dirs=plugin_dirs,
            plugin_pubkeys=plugin_pubkeys,
            plugin_configs=boost_cfg,
            no_analyzers=False,
            max_scratch_bytes=max_scratch_bytes,
            client_factory=client_factory,
        )
        if noise_records
        else ([], 0.0)
    )

    # Pass 3: org_mode="standalone" on dev (for calibrating ru.legal_entity_name standalone branch)
    standalone_cfg = [f'{plugin_id}={json.dumps({"org_mode": "standalone", **base_pi_cfg})}']
    standalone_dev_cands, standalone_rss_dev = _run_eval_text_pass(
        dev_records,
        angryscan_bin=angryscan_bin,
        packs_dir=packs_dir,
        pubkeys=pubkeys,
        plugin_dirs=plugin_dirs,
        plugin_pubkeys=plugin_pubkeys,
        plugin_configs=standalone_cfg,
        no_analyzers=False,
        max_scratch_bytes=max_scratch_bytes,
        client_factory=client_factory,
    )

    dev_samples_boost, gold_counts = _extract_samples_from_pass(
        dev_records,
        boost_dev_cands,
        base_per_doc_candidates=base_dev_cands,
        is_noise_corpus=False,
        registry_sources=registry_sources,
    )
    noise_samples_boost, _ = _extract_samples_from_pass(
        noise_records,
        boost_noise_cands,
        base_per_doc_candidates=base_noise_cands,
        is_noise_corpus=True,
        registry_sources=registry_sources,
    )
    dev_samples_org_standalone, _ = _extract_samples_from_pass(
        dev_records,
        standalone_dev_cands,
        base_per_doc_candidates=base_dev_cands,
        is_noise_corpus=False,
        registry_sources=registry_sources,
        target_detectors=frozenset({"ru.legal_entity_name"}),
    )

    # Estimate shared per-category pi_cal BEFORE per-detector optimization so runtime plugin
    # pi_cal_per / pi_cal_org / pi_cal_loc matches the exact pi_cal used in noise/dev checks.
    per_standalone_all = [
        s
        for dk in ("ru.full_name", "us.full_name")
        for s in dev_samples_boost.get(dk, [])
        if s.is_standalone
    ]
    org_standalone_all = [
        s for s in dev_samples_org_standalone.get("ru.legal_entity_name", []) if s.is_standalone
    ]
    pi_cal_per = _estimate_pi_cal(per_standalone_all, default_pi=DEFAULT_PLUGIN_PI_CAL)
    pi_cal_org = _estimate_pi_cal(org_standalone_all, default_pi=DEFAULT_PLUGIN_PI_CAL)
    pi_cal_loc = DEFAULT_PLUGIN_PI_CAL
    pi_cal_by_class = {"per": pi_cal_per, "org": pi_cal_org, "loc": pi_cal_loc}

    detectors_out: dict[str, Any] = {}
    noise_fp_by_det: dict[str, int] = {}
    for dk in TARGET_NER_DETECTORS:
        if dk == "ru.legal_entity_name":
            # Use standalone dev candidates from org_mode="standalone", boost candidates from org_mode="boost"
            combined_dev = [
                s for s in dev_samples_boost.get(dk, []) if not s.is_standalone
            ] + [
                s for s in dev_samples_org_standalone.get(dk, []) if s.is_standalone
            ]
            enforce_standalone_noise = False
        else:
            combined_dev = list(dev_samples_boost.get(dk, []))
            enforce_standalone_noise = True

        cal = calibrate_detector(
            dk,
            dev_samples=combined_dev,
            noise_samples=noise_samples_boost.get(dk, []),
            gold_total=gold_counts.get(dk, 0),
            enforce_noise_zero_standalone=enforce_standalone_noise,
            pi_cal_override=pi_cal_by_class[DETECTOR_DEFAULTS[dk]["entity_class"]],
        )
        detectors_out[dk] = cal
        noise_fp_by_det[dk] = int(cal["noise_fp_balanced_boost"])

    total_noise_fp = sum(noise_fp_by_det.values())

    peak_base_rss = max(base_rss_dev, base_rss_noise)
    peak_plugin_rss = max(boost_rss_dev, boost_rss_noise, standalone_rss_dev)

    return {
        "schema_version": "m3b-ner-calibration-dev-v1",
        "calibration_splits": ["dev"],
        "holdout_excluded": True,
        "dev_docs_count": len(dev_records),
        "negative_noise_docs_count": len(noise_records),
        "negative_noise_fp": total_noise_fp,
        "negative_noise_fp_by_detector": noise_fp_by_det,
        "negative_noise_gate_passed": total_noise_fp == 0,
        "plugin_recommended_config": {
            "plugin_id": plugin_id,
            "temperature": DEFAULT_PLUGIN_TEMPERATURE,
            "pi_cal": DEFAULT_PLUGIN_PI_CAL,
            "pi_cal_per": pi_cal_per,
            "pi_cal_org": pi_cal_org,
            "pi_cal_loc": pi_cal_loc,
        },
        "rss_telemetry": {
            "baseline_peak_rss_mib": round(peak_base_rss, 4),
            "plugin_peak_rss_mib": round(peak_plugin_rss, 4),
            "delta_ml_rss_mib": round(peak_plugin_rss - peak_base_rss, 4),
        },
        "detectors": detectors_out,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Calibrate NER LLR & standalone parameters strictly on dev splits "
            "with hard holdout firewall and negative_noise FP == 0 gate (org_mode=boost)."
        )
    )
    parser.add_argument(
        "--dev-splits",
        type=Path,
        action="append",
        default=[],
        help="Strict dev split directories/files (default: splits/dev, .cache/hosted_splits/dev).",
    )
    parser.add_argument(
        "--tier-a-eval",
        type=Path,
        action="append",
        default=[],
        help="Tier A eval JSONL files filtered strictly to split=='dev' (default: .cache/tier_a_norm/{nerel_eval,tab_eval}.jsonl).",
    )
    parser.add_argument(
        "--negative-noise",
        type=Path,
        action="append",
        default=[],
        help="Negative noise directory/files for FP == 0 gate in Balanced at org_mode=boost (default: negative_noise).",
    )
    parser.add_argument(
        "--angryscan-bin",
        "--eval-text-bin",
        dest="angryscan_bin",
        type=Path,
        default=_resolve_default_bin(),
        help="Path to angryscan CLI binary.",
    )
    parser.add_argument(
        "--packs-dir",
        type=Path,
        default=DEFAULT_PACKS_PATH,
        help=f"Directory of signed .adspack files (default: {DEFAULT_PACKS_PATH}).",
    )
    parser.add_argument(
        "--pubkey",
        type=str,
        action="append",
        default=[],
        help=f"Ed25519 pack verifying key (64-hex or .pub file; default: {DEFAULT_PUBKEY_PATH}).",
    )
    parser.add_argument(
        "--plugin-dir",
        type=Path,
        action="append",
        default=[],
        required=True,
        help="Unpacked analyzer plugin module directory for `angryscan eval-text`.",
    )
    parser.add_argument(
        "--plugin-pubkey",
        type=str,
        action="append",
        default=[],
        required=True,
        help="Ed25519 plugin verifying key (64-hex or .pub file).",
    )
    parser.add_argument(
        "--plugin-id",
        type=str,
        default=DEFAULT_PLUGIN_ID,
        help=f"Analyzer plugin identifier for --plugin-config (default: {DEFAULT_PLUGIN_ID}).",
    )
    parser.add_argument(
        "--max-scratch-bytes",
        type=int,
        default=DEFAULT_SCRATCH_MAX_BYTES,
        help=f"Per-scan scratch budget in bytes (default: {DEFAULT_SCRATCH_MAX_BYTES}).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output JSON path (MUST be outside git / in .cache).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        dev_split_paths = list(args.dev_splits)
        tier_a_paths = list(args.tier_a_eval)
        if not dev_split_paths and not tier_a_paths:
            for cand in (REPO_ROOT / "splits" / "dev", REPO_ROOT / ".cache" / "hosted_splits" / "dev"):
                if cand.exists():
                    dev_split_paths.append(cand)
            for cand in (
                REPO_ROOT / ".cache" / "tier_a_norm" / "nerel_eval.jsonl",
                REPO_ROOT / ".cache" / "tier_a_norm" / "tab_eval.jsonl",
            ):
                if cand.is_file():
                    tier_a_paths.append(cand)

        noise_paths = list(args.negative_noise)
        if not noise_paths and (REPO_ROOT / "negative_noise").is_dir():
            noise_paths.append(REPO_ROOT / "negative_noise")

        dev_records: list[dict[str, Any]] = []
        if dev_split_paths:
            dev_records.extend(load_dev_records(dev_split_paths, allow_mixed_eval_file=False))
        if tier_a_paths:
            dev_records.extend(load_dev_records(tier_a_paths, allow_mixed_eval_file=True))
        noise_records = load_negative_noise_records(noise_paths) if noise_paths else []

        pubkeys = list(args.pubkey) if args.pubkey else ([str(DEFAULT_PUBKEY_PATH)] if DEFAULT_PUBKEY_PATH.exists() else [])

        result = run_ner_calibration(
            dev_records=dev_records,
            noise_records=noise_records,
            angryscan_bin=args.angryscan_bin,
            packs_dir=args.packs_dir,
            pubkeys=pubkeys,
            plugin_dirs=args.plugin_dir,
            plugin_pubkeys=args.plugin_pubkey,
            plugin_id=args.plugin_id,
            max_scratch_bytes=args.max_scratch_bytes,
        )
    except (ValueError, FileNotFoundError, OSError, EvalTextError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    if not result.get("negative_noise_gate_passed", False):
        print(
            f"error: negative_noise FP gate failed (negative_noise_fp={result.get('negative_noise_fp')})",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
