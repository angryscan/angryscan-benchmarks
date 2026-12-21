#!/usr/bin/env python3
"""Reproducible assembler for sanitized `baselines/<name>.{json,md}` reports (pure Python 3 stdlib)."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

from _metrics import DEFAULT_ANGRYSCAN_ROOT, DEFAULT_REGISTRY_PATH, _git_sha, collect_provenance_metadata  # noqa: E402
from bench_vectorscan import (  # noqa: E402
    FORBIDDEN_RAW_PII_KEYS as _FORBIDDEN_RAW_PII_KEYS,
    evaluate_bench_gates as _evaluate_vectorscan_bench_gates,
    sanitize_vectorscan_payload as _sanitize_vectorscan_payload,
)

_B2_TIERS_ORDERED: tuple[str, ...] = ("builtin", "official_plugins", "future_plugin_ocr", "future_plugin")
_PLUGIN_RUN_SUFFIXES: tuple[str, ...] = (
    "_with_plugins",
    "_official_plugins",
    "_plugins",
    "_ner_boost",
    "_ner_standalone",
    "_vectorscan",
)
_M3B_MAX_DELTA_RSS_MIB: float = 400.0
_M3A_TIER_SHIFT_NOTES: tuple[str, ...] = (
    "Built-in tier expanded from 18 to 22 extractors (`eml`, `mbox`, `rtf`, `epub`, and pure-stdlib `lzma` `7z` moved from `future_plugin` to `builtin`), shifting the `builtin` denominator.",
    "Previous `future_plugin` tier split into `official_plugins` (`pdf_complex`, `sqlite`, `parquet`, `ole2`, `doc`, `xls`, `ppt`, `msg`, `rar`) and `future_plugin_ocr` (`pdf_scanned`, `png`, `tiff`).",
    "`ole2` fixture upgraded from minimal escalation marker to valid CFBF v3 + Word97 FIB `0xA5EC` + `1Table` `Clx`/`PlcPcd` with synthetic PII for paired extraction parity.",
)


def _is_forbidden_kv(key: str, val: Any) -> bool:
    if key in _FORBIDDEN_RAW_PII_KEYS:
        return True
    if key == "text" and isinstance(val, str):
        return True
    if key == "fields" and isinstance(val, list):
        return True
    return False


def _sanitize_value(obj: Any) -> Any:
    """Recursively strip raw PII / local path fields without dropping `diagnostics.*` metrics."""
    if isinstance(obj, dict):
        return {
            k: _sanitize_value(v)
            for k, v in obj.items()
            if not _is_forbidden_kv(k, v)
        }
    if isinstance(obj, list):
        return [_sanitize_value(item) for item in obj]
    return obj


def _sanitize_boundary1_report(rep: dict[str, Any]) -> dict[str, Any]:
    cleaned = _sanitize_value(rep)
    diag = cleaned.get("diagnostics")
    if isinstance(diag, dict):
        # Strip per-item miss/OOS diagnostic item lists if present, keeping aggregate counts & strata.
        for key in ("out_of_schema_candidates", "suppressed_by_out_of_schema"):
            sec = diag.get(key)
            if isinstance(sec, dict) and "items" in sec:
                sec = dict(sec)
                sec["items"] = []
                diag[key] = sec
    tel = cleaned.get("telemetry")
    if isinstance(tel, dict):
        tel = dict(tel)
        if isinstance(tel.get("engine_diagnostics"), dict):
            tel["engine_diagnostics"] = _sanitize_vectorscan_payload(tel["engine_diagnostics"])
        if isinstance(tel.get("engine_diagnostics_by_profile"), dict):
            tel["engine_diagnostics_by_profile"] = _sanitize_vectorscan_payload(
                tel["engine_diagnostics_by_profile"]
            )
        cleaned["telemetry"] = tel
    return cleaned


def _sanitize_boundary2_report(rep: dict[str, Any], *, allow_disabled_reveal: bool = False) -> dict[str, Any]:
    diag = rep.get("diagnostics")
    if not isinstance(diag, dict):
        raise ValueError("Boundary 2 report missing 'diagnostics' dictionary")
    attempted_only = diag.get("attempted_only")
    reveal_check = diag.get("reveal_check")
    if not isinstance(attempted_only, dict) or not attempted_only:
        raise ValueError("Boundary 2 report missing unfiltered 'diagnostics.attempted_only'")
    if not isinstance(reveal_check, dict) or not reveal_check:
        raise ValueError("Boundary 2 report missing 'diagnostics.reveal_check'")
    if not allow_disabled_reveal:
        if reveal_check.get("enabled") is not True:
            raise ValueError("Boundary 2 report must be generated with --check-reveal (reveal_check.enabled == True)")
        if reveal_check.get("consistent") is not True:
            raise ValueError("Boundary 2 report reveal_check.consistent must be True")

    cleaned = _sanitize_value(rep)
    # Explicitly guarantee unfiltered diagnostics.attempted_only and diagnostics.reveal_check are preserved verbatim.
    cleaned_diag = dict(cleaned.get("diagnostics") or {})
    cleaned_diag["attempted_only"] = _sanitize_value(attempted_only)
    cleaned_diag["reveal_check"] = _sanitize_value(reveal_check)
    if isinstance(cleaned_diag.get("engine_telemetry"), dict):
        cleaned_diag["engine_telemetry"] = _sanitize_vectorscan_payload(cleaned_diag["engine_telemetry"])
    if isinstance(cleaned_diag.get("scan_summaries"), dict):
        clean_ss = dict(cleaned_diag["scan_summaries"])
        for prof_k, ss_val in clean_ss.items():
            if isinstance(ss_val, dict) and isinstance(ss_val.get("engine_diagnostics"), dict):
                ss_copy = dict(ss_val)
                ss_copy["engine_diagnostics"] = _sanitize_vectorscan_payload(ss_copy["engine_diagnostics"])
                clean_ss[prof_k] = ss_copy
        cleaned_diag["scan_summaries"] = clean_ss
    cleaned["diagnostics"] = cleaned_diag
    return cleaned


def _sanitize_tier_s_report(rep: dict[str, Any]) -> dict[str, Any]:
    cleaned = _sanitize_value(rep)
    # `eval_documents.py` emits local CLI paths under `scan` (`bin`, `packs`, `pubkeys`, `manifest`).
    cleaned.pop("scan", None)
    return cleaned


def parse_plugin_config_entry(spec: str) -> tuple[str, dict[str, Any]]:
    """Parse and validate a repeatable `--plugin-config <plugin_id>=<json>` entry."""
    if "=" not in spec:
        raise ValueError(f"Expected --plugin-config '<plugin_id>=<json>', got {spec!r}")
    plugin_id, raw_json = spec.split("=", 1)
    plugin_id = plugin_id.strip()
    if not plugin_id:
        raise ValueError(f"Empty plugin_id in --plugin-config {spec!r}")
    parsed = json.loads(raw_json)
    if not isinstance(parsed, dict):
        raise ValueError(f"--plugin-config value for {plugin_id!r} must be a JSON object")
    return plugin_id, _sanitize_value(parsed)


def build_plugin_cli_args(
    *,
    plugin_dirs: list[str | Path] | None = None,
    plugin_pubkeys: list[str | Path] | None = None,
    plugin_configs: list[str] | None = None,
) -> list[str]:
    """Build repeatable CLI forwarding arguments for eval_boundary1.py / eval_boundary2.py."""
    args: list[str] = []
    for pdir in plugin_dirs or []:
        s = str(pdir).strip()
        if s:
            args.extend(["--plugin-dir", s])
    for pkey in plugin_pubkeys or []:
        s = str(pkey).strip()
        if s:
            args.extend(["--plugin-pubkey", s])
    for pcfg in plugin_configs or []:
        s = str(pcfg).strip()
        if s:
            parse_plugin_config_entry(s)
            args.extend(["--plugin-config", s])
    return args


def _sanitize_plugin_options(
    *,
    plugin_dirs: list[str | Path] | None = None,
    plugin_pubkeys: list[str | Path] | None = None,
    plugin_configs: list[str] | None = None,
) -> dict[str, Any]:
    """Return a privacy-safe plugin options summary with zero local host paths."""
    plugin_names = [Path(str(p).strip()).name for p in (plugin_dirs or []) if str(p).strip()]
    pubkey_items = [str(p).strip() for p in (plugin_pubkeys or []) if str(p).strip()]
    parsed_configs: dict[str, dict[str, Any]] = {}
    for pcfg in plugin_configs or []:
        s = str(pcfg).strip()
        if s:
            pid, cfg_obj = parse_plugin_config_entry(s)
            parsed_configs.setdefault(pid, {}).update(cfg_obj)
    return {
        "plugin_names": plugin_names,
        "pubkey_provided": bool(pubkey_items),
        "pubkey_count": len(pubkey_items),
        "plugin_configs": parsed_configs,
    }


def _load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _extract_b1_summary(rep: dict[str, Any], prof: str) -> dict[str, Any] | None:
    prof_d = ((rep.get("headline") or {}).get("profiles") or {}).get(prof)
    if not isinstance(prof_d, dict):
        return None
    ex_m = (prof_d.get("exact") or {}).get("micro") or {}
    ov_m = (prof_d.get("overlap") or {}).get("micro") or {}
    macro = (prof_d.get("exact") or {}).get("macro_supported") or {}
    return {
        "precision": ex_m.get("precision"),
        "recall": ex_m.get("recall"),
        "f1": ex_m.get("f1"),
        "overlap_recall": ov_m.get("recall"),
        "macro_recall": macro.get("recall"),
    }


def _extract_b2_summary(rep: dict[str, Any], prof: str, tier: str) -> dict[str, Any] | None:
    prof_d = ((rep.get("headline") or {}).get("profiles") or {}).get(prof)
    if not isinstance(prof_d, dict):
        return None
    tier_d = prof_d.get(tier)
    if not isinstance(tier_d, dict):
        return None
    micro = tier_d.get("micro") or {}
    noise = tier_d.get("noise") or {}
    att_micro = (
        ((((rep.get("diagnostics") or {}).get("attempted_only") or {}).get(prof) or {}).get(tier) or {}).get("micro")
        or {}
    )
    return {
        "precision": micro.get("precision"),
        "recall": micro.get("recall"),
        "f1": micro.get("f1"),
        "attempted_recall": att_micro.get("recall"),
        "fp_per_raw_file_mib": noise.get("fp_per_raw_file_mib"),
    }


def _metric_delta(prev_val: Any, curr_val: Any) -> float | None:
    if isinstance(prev_val, (int, float)) and isinstance(curr_val, (int, float)):
        return round(float(curr_val) - float(prev_val), 6)
    return None


def _resolve_prev_b2_report(prev_b2: dict[str, Any], key: str) -> tuple[str | None, dict[str, Any] | None]:
    direct = prev_b2.get(key)
    if isinstance(direct, dict):
        return key, direct
    for suffix in _PLUGIN_RUN_SUFFIXES:
        if key.endswith(suffix):
            base_key = key[: -len(suffix)]
            cand = prev_b2.get(base_key)
            if isinstance(cand, dict):
                return base_key, cand
    return None, None


def _comparison_label(prev_schema: Any, curr_schema: Any) -> str:
    prev_s = str(prev_schema or "")
    curr_s = str(curr_schema or "")
    if prev_s.startswith("m3a") and curr_s.startswith("m3b"):
        return "M3a -> M3b"
    if prev_s.startswith("m2-5f") and curr_s.startswith("m3a"):
        return "M2.5f -> M3a"
    if prev_s.startswith("m2-5e") and curr_s.startswith("m2-5f"):
        return "M2.5e -> M2.5f"
    if prev_s and curr_s:
        return f"{prev_s} -> {curr_s}"
    return "Previous -> Current"


def _build_comparison(
    *,
    prev_baseline: dict[str, Any],
    curr_b1: dict[str, dict[str, Any]],
    curr_b2: dict[str, dict[str, Any]],
    curr_schema_version: str = "",
) -> dict[str, Any]:
    prev_b1 = prev_baseline.get("boundary1") or {}
    prev_b2 = prev_baseline.get("boundary2") or {}

    b1_cmp: dict[str, Any] = {}
    for key, curr_rep in curr_b1.items():
        prev_rep = prev_b1.get(key)
        if not isinstance(prev_rep, dict):
            continue
        b1_cmp[key] = {}
        for prof in ("balanced", "high_recall"):
            p_sum = _extract_b1_summary(prev_rep, prof)
            c_sum = _extract_b1_summary(curr_rep, prof)
            if p_sum and c_sum:
                b1_cmp[key][prof] = {
                    "prev": p_sum,
                    "curr": c_sum,
                    "delta": {m: _metric_delta(p_sum.get(m), c_sum.get(m)) for m in c_sum},
                }

    b2_cmp: dict[str, Any] = {}
    saw_tier_shift = False
    for key, curr_rep in curr_b2.items():
        prev_key, prev_rep = _resolve_prev_b2_report(prev_b2, key)
        if not isinstance(prev_rep, dict):
            continue
        b2_cmp[key] = {}
        for prof in ("balanced", "high_recall"):
            curr_prof = ((curr_rep.get("headline") or {}).get("profiles") or {}).get(prof) or {}
            prev_prof = ((prev_rep.get("headline") or {}).get("profiles") or {}).get(prof) or {}
            is_m3a_split = ("future_plugin" in prev_prof) and (
                "official_plugins" in curr_prof or "future_plugin_ocr" in curr_prof
            )
            if is_m3a_split:
                saw_tier_shift = True

            for stier in _B2_TIERS_ORDERED:
                c_sum = _extract_b2_summary(curr_rep, prof, stier)
                if not c_sum:
                    continue
                prev_tier = stier
                p_sum = _extract_b2_summary(prev_rep, prof, prev_tier)
                if p_sum is None and stier in ("official_plugins", "future_plugin_ocr"):
                    prev_tier = "future_plugin"
                    p_sum = _extract_b2_summary(prev_rep, prof, prev_tier)
                if p_sum and c_sum:
                    entry: dict[str, Any] = {
                        "prev": p_sum,
                        "curr": c_sum,
                        "delta": {m: _metric_delta(p_sum.get(m), c_sum.get(m)) for m in c_sum},
                    }
                    if prev_key != key:
                        entry["prev_suite"] = prev_key
                    if prev_tier != stier:
                        entry["prev_tier"] = prev_tier
                    if is_m3a_split:
                        entry["denominator_shifted"] = True
                    b2_cmp[key][f"{prof}/{stier}"] = entry

    label = _comparison_label(prev_baseline.get("schema_version"), curr_schema_version)
    if label == "M2.5f -> M3a":
        saw_tier_shift = True

    out: dict[str, Any] = {
        "label": label,
        "prev_schema_version": prev_baseline.get("schema_version"),
        "curr_schema_version": curr_schema_version or None,
        "boundary1": b1_cmp,
        "boundary2": b2_cmp,
    }
    if saw_tier_shift:
        out["tier_shift_notes"] = list(_M3A_TIER_SHIFT_NOTES)
    return out


def _extract_b1_profile_detail(rep: dict[str, Any], prof: str) -> dict[str, Any] | None:
    prof_d = ((rep.get("headline") or {}).get("profiles") or {}).get(prof)
    if not isinstance(prof_d, dict):
        return None
    ex_m = (prof_d.get("exact") or {}).get("micro") or {}
    ov_m = (prof_d.get("overlap") or {}).get("micro") or {}
    return {
        "exact": {
            "precision": ex_m.get("precision"),
            "recall": ex_m.get("recall"),
            "f1": ex_m.get("f1"),
            "tp": ex_m.get("tp"),
            "fp": ex_m.get("fp"),
            "fn": ex_m.get("fn"),
        },
        "overlap": {
            "precision": ov_m.get("precision"),
            "recall": ov_m.get("recall"),
            "f1": ov_m.get("f1"),
            "tp": ov_m.get("tp"),
            "fp": ov_m.get("fp"),
            "fn": ov_m.get("fn"),
        },
    }


def _extract_b1_telemetry(rep: dict[str, Any]) -> dict[str, Any]:
    tel = rep.get("telemetry")
    if not isinstance(tel, dict):
        return {}
    org_mode: str | None = None
    max_conc: int | None = None
    raw_cfgs = tel.get("plugin_configs")
    if isinstance(raw_cfgs, list):
        for item in raw_cfgs:
            if isinstance(item, str) and "=" in item:
                try:
                    _, cfg_obj = parse_plugin_config_entry(item)
                except (ValueError, json.JSONDecodeError):
                    continue
                if isinstance(cfg_obj.get("org_mode"), str):
                    org_mode = cfg_obj["org_mode"]
                raw_max_conc = cfg_obj.get("max_concurrent_inferences")
                if isinstance(raw_max_conc, int) and not isinstance(raw_max_conc, bool):
                    max_conc = raw_max_conc
    faults = tel.get("plugin_faults")
    fault_count = len(faults) if isinstance(faults, list) else 0
    baseline_rss = tel.get("baseline_rss_mib")
    peak_by_prof_raw = tel.get("peak_rss_mib_by_profile")
    peak_by_prof: dict[str, float] = {}
    delta_by_prof: dict[str, float] = {}
    if isinstance(peak_by_prof_raw, dict):
        for prof in ("balanced", "high_recall"):
            val = peak_by_prof_raw.get(prof)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                peak_by_prof[prof] = float(val)
                if isinstance(baseline_rss, (int, float)) and not isinstance(baseline_rss, bool):
                    delta_by_prof[prof] = round(float(val) - float(baseline_rss), 4)
    tp_by_prof_raw = tel.get("throughput_by_profile")
    tp_by_prof: dict[str, dict[str, Any]] = {}
    if isinstance(tp_by_prof_raw, dict):
        for prof in ("balanced", "high_recall"):
            p_tp = tp_by_prof_raw.get(prof)
            if isinstance(p_tp, dict):
                tp_by_prof[prof] = {
                    "throughput_mib_per_s": p_tp.get("throughput_mib_per_s"),
                    "docs_per_s": p_tp.get("docs_per_s"),
                }
    out_tel: dict[str, Any] = {
        "backend": tel.get("backend"),
        "no_analyzers": tel.get("no_analyzers"),
        "plugins_enabled": bool(tel.get("plugins_enabled")),
        "org_mode": org_mode,
        "max_concurrent_inferences": max_conc,
        "peak_rss_mib": tel.get("peak_rss_mib"),
        "baseline_rss_mib": baseline_rss,
        "delta_ml_rss_mib": tel.get("delta_ml_rss_mib"),
        "throughput_mib_per_s": tel.get("throughput_mib_per_s"),
        "docs_per_s": tel.get("docs_per_s"),
        "plugin_faults_count": fault_count,
    }
    if peak_by_prof:
        out_tel["peak_rss_mib_by_profile"] = peak_by_prof
    if delta_by_prof:
        out_tel["delta_ml_rss_mib_by_profile"] = delta_by_prof
    if tp_by_prof:
        out_tel["throughput_by_profile"] = tp_by_prof
    return out_tel


def _extract_b2_locator_stats(rep: dict[str, Any]) -> dict[str, Any]:
    loc_sum = (rep.get("diagnostics") or {}).get("locator_summary")
    if not isinstance(loc_sum, dict):
        return {}
    profiles_out: dict[str, Any] = {}
    for prof in ("balanced", "high_recall"):
        p_loc = loc_sum.get(prof)
        if not isinstance(p_loc, dict):
            continue
        kinds = p_loc.get("segment_kind_counts") or {}
        profiles_out[prof] = {
            "total_findings": p_loc.get("total_findings", 0),
            "valid_locator_count": p_loc.get("valid_locator_count", 0),
            "missing_or_empty_count": p_loc.get("missing_or_empty_count", 0),
            "unrecognized_count": p_loc.get("unrecognized_count", 0),
            "utf8_span_count": kinds.get("utf8_span", 0) if isinstance(kinds, dict) else 0,
        }
    return profiles_out


def _is_exact_zero(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and float(val) == 0.0


def _is_exact_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _parse_parity_entry(
    raw: dict[str, Any],
    *,
    default_contour: str,
    default_profile: str,
) -> dict[str, Any]:
    contour = str(raw.get("contour") or raw.get("corpus") or raw.get("name") or default_contour)
    profile = str(raw.get("profile") or raw.get("mode") or default_profile)
    raw_diff = raw.get("diff_count")
    valid_diff = _is_exact_int(raw_diff) and int(raw_diff) >= 0
    diff_count: int | None = int(raw_diff) if valid_diff else None
    passed = raw.get("passed") is True and valid_diff and diff_count == 0
    return {
        "contour": contour,
        "profile": profile,
        "passed": passed,
        "diff_count": diff_count,
    }


def _normalize_parity_checks(
    parity_gate: dict[str, Any] | None,
    b1_out: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Normalize parity gate entries from explicit parity_gate JSON and Boundary 1 diagnostics."""
    checks: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}

    def _add(entry: dict[str, Any]) -> None:
        key = (entry["contour"], entry["profile"])
        existing = by_key.get(key)
        if existing is not None:
            existing["passed"] = bool(existing["passed"]) and bool(entry["passed"])
            if _is_exact_int(existing["diff_count"]) and _is_exact_int(entry["diff_count"]):
                existing["diff_count"] = int(existing["diff_count"]) + int(entry["diff_count"])
                if existing["diff_count"] != 0:
                    existing["passed"] = False
            else:
                existing["diff_count"] = None
                existing["passed"] = False
            return
        by_key[key] = entry
        checks.append(entry)

    if isinstance(parity_gate, dict):
        list_items = None
        for list_key in ("checks", "entries", "results"):
            cand = parity_gate.get(list_key)
            if isinstance(cand, list):
                list_items = cand
                break
        if list_items is not None:
            for idx, item in enumerate(list_items):
                if not isinstance(item, dict):
                    _add(
                        {
                            "contour": f"check_{idx}",
                            "profile": "all",
                            "passed": False,
                            "diff_count": None,
                        }
                    )
                    continue
                _add(
                    _parse_parity_entry(
                        item,
                        default_contour=f"check_{idx}",
                        default_profile="all",
                    )
                )
        elif "passed" in parity_gate:
            _add(
                _parse_parity_entry(
                    parity_gate,
                    default_contour="parity_gate",
                    default_profile="balanced+high_recall",
                )
            )
        else:
            for k, val in sorted(parity_gate.items()):
                if not isinstance(val, dict) or "passed" not in val:
                    continue
                _add(
                    _parse_parity_entry(
                        val,
                        default_contour=str(k),
                        default_profile="balanced+high_recall",
                    )
                )

    for b1_key, rep in sorted(b1_out.items()):
        pcheck = (rep.get("diagnostics") or {}).get("parity_check")
        if isinstance(pcheck, dict) and "passed" in pcheck:
            _add(
                _parse_parity_entry(
                    pcheck,
                    default_contour=f"B1 {b1_key}",
                    default_profile="balanced+high_recall",
                )
            )

    return checks


def _and_optional_bools(*vals: Any) -> bool | None:
    bools = [v for v in vals if isinstance(v, bool)]
    return all(bools) if bools else None


def _b2_suite_expects_vectorscan(suite_key: str, rep: dict[str, Any]) -> bool:
    if "vectorscan" in suite_key.lower():
        return True
    plugins_meta = rep.get("plugins")
    if isinstance(plugins_meta, dict) and plugins_meta.get("no_engines") is False:
        bundles = plugins_meta.get("bundles_installed")
        if isinstance(bundles, list) and any("vectorscan" in str(b).lower() for b in bundles):
            return True
    return False


def _build_m3b_vectorscan_summary(
    *,
    vectorscan_bench: dict[str, Any] | None,
    parity_gate: dict[str, Any] | None,
    b1_out: dict[str, dict[str, Any]],
    b2_out: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Build sanitized `m3b_vectorscan_summary` from pack bench, parity gate, and Boundary 2 reports."""
    sanitized_bench = _sanitize_vectorscan_payload(vectorscan_bench) if isinstance(vectorscan_bench, dict) else None
    sanitized_parity = _sanitize_vectorscan_payload(parity_gate) if isinstance(parity_gate, dict) else None

    parity_checks = _normalize_parity_checks(sanitized_parity, b1_out)

    combined_b2_engine_telemetry: dict[str, Any] = {}
    all_reveal_consistent: list[bool] = []
    all_unrecognized_zero: list[bool] = []
    b2_hgu_zero_checks: list[bool] = []
    b2_vs_no_fallback_checks: list[bool] = []

    for suite_key, rep in sorted(b2_out.items()):
        diag = rep.get("diagnostics") or {}
        rev = diag.get("reveal_check") or {}
        reveal_consistent = rev.get("consistent")
        if isinstance(reveal_consistent, bool):
            all_reveal_consistent.append(reveal_consistent)

        loc_profiles = _extract_b2_locator_stats(rep)
        eng_tel_raw = diag.get("engine_telemetry")
        eng_tel_profiles = eng_tel_raw if isinstance(eng_tel_raw, dict) else {}
        expects_vs = _b2_suite_expects_vectorscan(suite_key, rep)

        headline_raw = rep.get("headline")
        headline_profiles = (
            headline_raw.get("profiles")
            if isinstance(headline_raw, dict) and isinstance(headline_raw.get("profiles"), dict)
            else {}
        )
        attempted_profiles = diag.get("attempted_only") if isinstance(diag.get("attempted_only"), dict) else {}
        expected_vs_profiles: set[str] = {str(k) for k in headline_profiles.keys()} | {
            str(k) for k in attempted_profiles.keys()
        }

        suite_profiles: dict[str, Any] = {}
        for prof in ("balanced", "high_recall"):
            et = eng_tel_profiles.get(prof) if isinstance(eng_tel_profiles.get(prof), dict) else None
            lt = loc_profiles.get(prof) if isinstance(loc_profiles.get(prof), dict) else None
            if et is None and lt is None:
                if expects_vs and prof in expected_vs_profiles:
                    b2_vs_no_fallback_checks.append(False)
                    b2_hgu_zero_checks.append(False)
                continue

            hgu_val: int | None = None
            rust_tier: str | None = None
            active_backends: list[dict[str, Any]] = []
            if isinstance(et, dict):
                rt = et.get("rust_tier")
                if isinstance(rt, str):
                    rust_tier = rt
                raw_ab = et.get("active_backends")
                if isinstance(raw_ab, list):
                    active_backends = [
                        _sanitize_vectorscan_payload(b)
                        for b in raw_ab
                        if isinstance(b, dict)
                    ]
                vs_backends = [b for b in active_backends if b.get("backend_id") == "vectorscan"]
                raw_hgu = et.get("hybrid_gave_up_count")
                if _is_exact_int(raw_hgu):
                    hgu_val = int(raw_hgu)
                if expects_vs or vs_backends:
                    if hgu_val is not None:
                        b2_hgu_zero_checks.append(hgu_val == 0)
                    else:
                        b2_hgu_zero_checks.append(False)
                    if not vs_backends:
                        b2_vs_no_fallback_checks.append(False)
                    else:
                        for b in vs_backends:
                            frc = b.get("fallback_rule_count")
                            b2_vs_no_fallback_checks.append(
                                b.get("compact_fallback_active") is False
                                and _is_exact_int(frc)
                                and int(frc) == 0
                            )
                    ed_sub = et.get("engine_diagnostics") if isinstance(et.get("engine_diagnostics"), dict) else {}
                    if "estimated_rust_fallback_rules" in et:
                        raw_erf = et.get("estimated_rust_fallback_rules")
                    elif "estimated_rust_fallback_rules" in ed_sub:
                        raw_erf = ed_sub.get("estimated_rust_fallback_rules")
                    else:
                        raw_erf = None
                    b2_vs_no_fallback_checks.append(_is_exact_int(raw_erf) and int(raw_erf) == 0)
            elif expects_vs:
                b2_vs_no_fallback_checks.append(False)
                b2_hgu_zero_checks.append(False)

            if isinstance(lt, dict):
                utf8_span_count: int | None = int(lt.get("utf8_span_count") or 0)
                unrecognized_count: int | None = int(lt.get("unrecognized_count") or 0)
                all_unrecognized_zero.append(unrecognized_count == 0)
            else:
                utf8_span_count = None
                unrecognized_count = None

            suite_profiles[prof] = {
                "hybrid_gave_up_count": hgu_val,
                "rust_tier": rust_tier,
                "active_backends": active_backends,
                "reveal_consistent": reveal_consistent,
                "utf8_span_count": utf8_span_count,
                "unrecognized_count": unrecognized_count,
            }

        if expects_vs:
            for extra_prof in sorted(expected_vs_profiles - {"balanced", "high_recall"}):
                if not isinstance(eng_tel_profiles.get(extra_prof), dict):
                    b2_vs_no_fallback_checks.append(False)
                    b2_hgu_zero_checks.append(False)
            if not suite_profiles:
                b2_vs_no_fallback_checks.append(False)
                b2_hgu_zero_checks.append(False)

        if suite_profiles:
            combined_b2_engine_telemetry[suite_key] = suite_profiles

    has_bench = isinstance(sanitized_bench, dict)
    bench_runs = (
        sanitized_bench.get("runs")
        if has_bench and isinstance(sanitized_bench.get("runs"), list)
        else []
    )
    reported_bench_gates = (
        sanitized_bench.get("gates")
        if has_bench and isinstance(sanitized_bench.get("gates"), dict)
        else {}
    )
    recomputed_bench_gates = _evaluate_vectorscan_bench_gates(bench_runs) if bench_runs else {}

    def _bench_gate(name: str) -> bool | None:
        return _and_optional_bools(
            recomputed_bench_gates.get(name),
            reported_bench_gates.get(name),
        )

    parity_gate_flags: list[bool] = [
        bool(item["passed"]) and _is_exact_int(item["diff_count"]) and int(item["diff_count"]) == 0
        for item in parity_checks
    ]
    if isinstance(sanitized_parity, dict) and sanitized_parity.get("all_passed") is False:
        parity_gate_flags.append(False)
    bench_findings_parity = _bench_gate("findings_parity_zero_diff")
    if isinstance(bench_findings_parity, bool):
        parity_gate_flags.append(bench_findings_parity)
    parity_zero_diff = all(parity_gate_flags) if parity_gate_flags else None

    vs_active_flags: list[bool] = list(b2_vs_no_fallback_checks)
    bench_vs_active = _bench_gate("vectorscan_active_no_fallback")
    if isinstance(bench_vs_active, bool):
        vs_active_flags.append(bench_vs_active)
    vectorscan_active_no_fallback = all(vs_active_flags) if vs_active_flags else None

    hgu_flags: list[bool] = list(b2_hgu_zero_checks)
    bench_hgu = _bench_gate("hybrid_gave_up_zero")
    if isinstance(bench_hgu, bool):
        hgu_flags.append(bench_hgu)
    hybrid_gave_up_zero = all(hgu_flags) if hgu_flags else None

    speedup_clean_and_hosted = _bench_gate("speedup_clean_and_hosted_ge_1_5x")
    speedup_nerel = _bench_gate("speedup_nerel_ge_1_25x")
    b2_reveal_gate = all(all_reveal_consistent) if all_reveal_consistent else None
    b2_unrec_gate = all(all_unrecognized_zero) if all_unrecognized_zero else None

    gate_values = (
        parity_zero_diff,
        vectorscan_active_no_fallback,
        hybrid_gave_up_zero,
        speedup_clean_and_hosted,
        speedup_nerel,
        b2_reveal_gate,
        b2_unrec_gate,
    )
    applicable = [g for g in gate_values if g is not None]
    all_passed = bool(applicable) and all(applicable)
    if has_bench and (not bench_runs or reported_bench_gates.get("all_passed") is False):
        all_passed = False

    gates: dict[str, Any] = {
        "parity_zero_diff": parity_zero_diff,
        "vectorscan_active_no_fallback": vectorscan_active_no_fallback,
        "hybrid_gave_up_zero": hybrid_gave_up_zero,
        "speedup_clean_and_hosted_ge_1_5x": speedup_clean_and_hosted,
        "speedup_nerel_ge_1_25x": speedup_nerel,
        "boundary2_reveal_consistent": b2_reveal_gate,
        "boundary2_utf8_span_unrecognized_zero": b2_unrec_gate,
        "all_passed": all_passed,
    }

    return {
        "parity_checks": parity_checks,
        "bench_config": sanitized_bench.get("config") if isinstance(sanitized_bench, dict) else None,
        "bench_runs": bench_runs,
        "combined_b2_engine_telemetry": combined_b2_engine_telemetry,
        "gates": gates,
    }


def _b1_has_ml_ner_signal(rep: dict[str, Any], *, is_vectorscan_schema: bool) -> bool:
    tel = _extract_b1_telemetry(rep)
    if not tel.get("plugins_enabled"):
        return False
    if not is_vectorscan_schema:
        return True
    raw_tel = rep.get("telemetry") if isinstance(rep.get("telemetry"), dict) else {}
    if raw_tel.get("engines_enabled") is True:
        raw_cfgs = raw_tel.get("plugin_configs")
        has_analyzer_cfg = isinstance(raw_cfgs, list) and any(
            isinstance(item, str) and "analyzer" in item.lower() for item in raw_cfgs
        )
        return (
            tel.get("org_mode") is not None
            or tel.get("delta_ml_rss_mib") is not None
            or has_analyzer_cfg
        )
    return True


def _build_m3b_ner_summary(
    *,
    b1_out: dict[str, dict[str, Any]],
    b2_out: dict[str, dict[str, Any]],
    comparison: dict[str, Any] | None,
    model_info: dict[str, Any] | None,
) -> dict[str, Any]:
    modes: list[dict[str, Any]] = []
    delta_rss_values: list[float] = []
    noise_boost_bal_fps: list[int] = []

    for key, rep in sorted(b1_out.items()):
        tel = _extract_b1_telemetry(rep)
        is_ml = bool(tel.get("plugins_enabled"))
        bal = _extract_b1_profile_detail(rep, "balanced")
        hr = _extract_b1_profile_detail(rep, "high_recall")
        entry: dict[str, Any] = {
            "key": key,
            "mode": "ml_ner" if is_ml else "pure_rust",
            "org_mode": tel.get("org_mode"),
            "max_concurrent_inferences": tel.get("max_concurrent_inferences"),
            "balanced": bal,
            "high_recall": hr,
            "telemetry": tel,
        }
        modes.append(entry)
        delta_rss = tel.get("delta_ml_rss_mib")
        if is_ml and isinstance(delta_rss, (int, float)) and not isinstance(delta_rss, bool):
            delta_rss_values.append(float(delta_rss))
        if (
            is_ml
            and tel.get("org_mode") == "boost"
            and "noise" in key.lower()
            and isinstance(bal, dict)
        ):
            fp_val = bal["exact"].get("fp")
            if isinstance(fp_val, int) and not isinstance(fp_val, bool):
                noise_boost_bal_fps.append(fp_val)

    noise_boost_bal_fp: int | None = max(noise_boost_bal_fps) if noise_boost_bal_fps else None

    b2_utf8: dict[str, Any] = {}
    all_reveal_consistent: list[bool] = []
    all_unrecognized_zero: list[bool] = []
    total_utf8_spans = 0
    for key, rep in sorted(b2_out.items()):
        rev = (rep.get("diagnostics") or {}).get("reveal_check") or {}
        consistent = rev.get("consistent")
        if isinstance(consistent, bool):
            all_reveal_consistent.append(consistent)
        loc_profiles = _extract_b2_locator_stats(rep)
        for p_stats in loc_profiles.values():
            unrec = int(p_stats.get("unrecognized_count") or 0)
            all_unrecognized_zero.append(unrec == 0)
            total_utf8_spans += int(p_stats.get("utf8_span_count") or 0)
        b2_utf8[key] = {
            "reveal_consistent": consistent,
            "checked_objects": rev.get("checked_objects"),
            "verified_findings": rev.get("verified_findings"),
            "profiles": loc_profiles,
        }

    pure_rust_zero_reg: bool | None = None
    if isinstance(comparison, dict):
        b1_cmp = comparison.get("boundary1") or {}
        pure_deltas: list[bool] = []
        for k, profs in b1_cmp.items():
            rep = b1_out.get(k) or {}
            if _extract_b1_telemetry(rep).get("plugins_enabled"):
                continue
            for p_entry in profs.values():
                d = p_entry.get("delta") or {}
                core_ok = all(_is_exact_zero(d.get(m)) for m in ("precision", "recall", "f1"))
                ov_val = d.get("overlap_recall")
                ov_ok = True if ov_val is None else _is_exact_zero(ov_val)
                pure_deltas.append(core_ok and ov_ok)
        if pure_deltas:
            pure_rust_zero_reg = all(pure_deltas)

    max_delta_rss = round(max(delta_rss_values), 4) if delta_rss_values else None
    gates = {
        "pure_rust_zero_regression": pure_rust_zero_reg,
        "negative_noise_boost_balanced_fp": noise_boost_bal_fp,
        "negative_noise_boost_fp_zero": (noise_boost_bal_fp == 0) if noise_boost_bal_fp is not None else None,
        "max_delta_ml_rss_mib": max_delta_rss,
        "delta_ml_rss_budget_mib": _M3B_MAX_DELTA_RSS_MIB,
        "delta_ml_rss_within_budget": (
            max_delta_rss <= _M3B_MAX_DELTA_RSS_MIB if max_delta_rss is not None else None
        ),
        "boundary2_reveal_consistent": all(all_reveal_consistent) if all_reveal_consistent else None,
        "boundary2_utf8_span_unrecognized_zero": (
            all(all_unrecognized_zero) if all_unrecognized_zero else None
        ),
        "boundary2_utf8_span_total": total_utf8_spans,
    }
    summary: dict[str, Any] = {
        "modes": modes,
        "boundary2_utf8_span": b2_utf8,
        "gates": gates,
    }
    if isinstance(model_info, dict) and model_info:
        summary["model_provenance"] = _sanitize_value(model_info)
    return summary


def build_baseline_report(
    *,
    boundary1_paths: dict[str, Path] | None = None,
    boundary2_paths: dict[str, Path] | None = None,
    tier_s_paths: dict[str, Path] | None = None,
    prev_baseline_path: Path | None = None,
    schema_version: str = "m2-5f-baseline-v1",
    title: str = "M2.5f Real Benchmarks & Format Parity",
    external_tier_a_notes: str = (
        "DocLayNet (~7.5 GiB) and SpamAssassin external binary runs are covered by protected Tier A/C mode."
    ),
    allow_disabled_reveal: bool = False,
    plugin_dirs: list[str | Path] | None = None,
    plugin_pubkeys: list[str | Path] | None = None,
    plugin_configs: list[str] | None = None,
    model_info: dict[str, Any] | None = None,
    vectorscan_bench_path: Path | None = None,
    parity_gate_path: Path | None = None,
    repo_root: Path = REPO_ROOT,
    angryscan_root: Path = DEFAULT_ANGRYSCAN_ROOT,
    detectors_root: Path | None = None,
    plugins_root: Path | None = None,
    registry_path: Path = DEFAULT_REGISTRY_PATH,
) -> dict[str, Any]:
    """Assemble a sanitized baseline JSON report from Boundary 1 & Boundary 2 JSON reports."""
    b1_out: dict[str, Any] = {}
    for key, path in sorted((boundary1_paths or {}).items()):
        b1_out[key] = _sanitize_boundary1_report(_load_json(path))

    b2_out: dict[str, Any] = {}
    for key, path in sorted((boundary2_paths or {}).items()):
        b2_out[key] = _sanitize_boundary2_report(_load_json(path), allow_disabled_reveal=allow_disabled_reveal)

    tier_s_out: dict[str, Any] = {}
    for key, path in sorted((tier_s_paths or {}).items()):
        tier_s_out[key] = _sanitize_tier_s_report(_load_json(path))

    provenance = collect_provenance_metadata(
        provenance_tier="tier_a",
        eval_only=False,
        splits_evaluated=["holdout"],
        pack_paths=[],
        source_ids=[],
        repo_root=repo_root,
        angryscan_root=angryscan_root,
        registry_path=registry_path,
    )
    eff_detectors_root = detectors_root or (angryscan_root.parent / "angryscan-detectors")
    eff_plugins_root = plugins_root or (angryscan_root.parent / "angryscan-plugins")

    merged_packs_sha256: dict[str, str] = {}
    merged_dataset_pins: dict[str, Any] = {}
    stdlib_env_sha: Any = provenance.get("python_env_lock_sha256")
    venv_env_sha: Any = None
    angryscan_sha: Any = provenance.get("angryscan_git_sha")
    benchmark_sha: Any = provenance.get("benchmark_git_sha")
    detectors_sha: Any = _git_sha(eff_detectors_root)
    plugins_sha: Any = _git_sha(eff_plugins_root)

    for rep_key, rep in [*sorted(b1_out.items()), *sorted(b2_out.items())]:
        if isinstance(rep.get("packs_sha256"), dict):
            for pk, sha in rep["packs_sha256"].items():
                if isinstance(pk, str) and isinstance(sha, str) and sha:
                    merged_packs_sha256[pk] = sha
        if isinstance(rep.get("dataset_pins"), dict):
            for dk, pin in rep["dataset_pins"].items():
                if isinstance(dk, str) and isinstance(pin, dict):
                    merged_dataset_pins[dk] = pin
        if not angryscan_sha and rep.get("angryscan_git_sha"):
            angryscan_sha = rep["angryscan_git_sha"]
        if not benchmark_sha and rep.get("benchmark_git_sha"):
            benchmark_sha = rep["benchmark_git_sha"]
        if not detectors_sha and rep.get("angryscan_detectors_git_sha"):
            detectors_sha = rep["angryscan_detectors_git_sha"]
        env_sha = rep.get("python_env_lock_sha256")
        if isinstance(env_sha, str) and env_sha:
            if "real_writers" in rep_key or "venv" in rep_key:
                venv_env_sha = env_sha
            else:
                stdlib_env_sha = env_sha

    env_lock_map: dict[str, Any] = {"stdlib_ci_and_boundary1": stdlib_env_sha}
    if venv_env_sha is not None:
        env_lock_map["venv_real_writers"] = venv_env_sha

    reproducibility: dict[str, Any] = {
        "angryscan_git_sha": angryscan_sha,
        "angryscan_detectors_git_sha": detectors_sha,
        "benchmark_git_sha": benchmark_sha,
        "packs_sha256": dict(sorted(merged_packs_sha256.items())),
        "python_env_lock_sha256": env_lock_map,
        "dataset_pins": dict(sorted(merged_dataset_pins.items())),
    }
    if plugins_sha:
        reproducibility["angryscan_plugins_git_sha"] = plugins_sha
    if plugin_dirs or plugin_pubkeys or plugin_configs:
        reproducibility["plugin_options"] = _sanitize_plugin_options(
            plugin_dirs=plugin_dirs,
            plugin_pubkeys=plugin_pubkeys,
            plugin_configs=plugin_configs,
        )

    baseline: dict[str, Any] = {
        "schema_version": schema_version,
        "title": title,
        "reproducibility": reproducibility,
        "tier_s_regression_gate": tier_s_out,
        "boundary1": b1_out,
        "boundary2": {
            **b2_out,
            "external_tier_a_notes": external_tier_a_notes,
        },
    }

    if prev_baseline_path is not None:
        prev_data = _load_json(prev_baseline_path)
        baseline["comparison"] = _build_comparison(
            prev_baseline=prev_data,
            curr_b1=b1_out,
            curr_b2=b2_out,
            curr_schema_version=schema_version,
        )

    is_vectorscan_schema = str(schema_version).startswith("m3b-vectorscan")
    has_m3b_signals = (
        (str(schema_version).startswith("m3b") and not is_vectorscan_schema)
        or any(_b1_has_ml_ner_signal(rep, is_vectorscan_schema=is_vectorscan_schema) for rep in b1_out.values())
        or bool(model_info)
    )
    if has_m3b_signals:
        baseline["m3b_ner_summary"] = _build_m3b_ner_summary(
            b1_out=b1_out,
            b2_out=b2_out,
            comparison=baseline.get("comparison"),
            model_info=model_info,
        )

    if vectorscan_bench_path is not None or parity_gate_path is not None or is_vectorscan_schema:
        vs_bench_data = _load_json(vectorscan_bench_path) if vectorscan_bench_path is not None else None
        parity_data = _load_json(parity_gate_path) if parity_gate_path is not None else None
        baseline["m3b_vectorscan_summary"] = _build_m3b_vectorscan_summary(
            vectorscan_bench=vs_bench_data,
            parity_gate=parity_data,
            b1_out=b1_out,
            b2_out=b2_out,
        )

    return baseline


def _fmt_bytes(val: Any) -> str:
    if not isinstance(val, int) or isinstance(val, bool):
        return "n/a"
    if val >= 1_048_576:
        return f"{val / 1_048_576.0:.2f} MiB"
    if val >= 1024:
        return f"{val / 1024.0:.1f} KiB"
    return f"{val} B"


def _fmt_opt(val: Any) -> str:
    return "n/a" if val is None else str(val)


def _fmt_num(val: Any) -> str:
    if isinstance(val, (int, float)):
        return f"{val:.4f}"
    return "n/a"


def _fmt_delta(val: Any) -> str:
    if isinstance(val, (int, float)):
        return f"{val:+.4f}"
    return "n/a"


def format_baseline_markdown(baseline: dict[str, Any]) -> str:
    """Render a sanitized baseline JSON into Markdown with M2.5e -> M2.5f comparison tables."""
    title = str(baseline.get("title") or "Baseline Report")
    has_eval_text = isinstance(baseline.get("m3b_ner_summary"), dict) or any(
        isinstance(rep, dict) and (rep.get("telemetry") or {}).get("backend") == "eval_text"
        for rep in (baseline.get("boundary1") or {}).values()
    )
    b1_heading = (
        "## 1. Boundary 1 (`libangryscan.so` C-ABI / `angryscan eval-text`)"
        if has_eval_text
        else "## 1. Boundary 1 (`libangryscan.so` C-ABI)"
    )
    lines: list[str] = [
        f"# Baseline Report: {title}",
        "",
        "Sanitized deterministic baseline report (zero raw PII, zero secrets, zero local host paths).",
        "",
        b1_heading,
        "",
        "| Corpus | Profile | Exact Micro (P / R / F1) | Overlap (IoU>=0.5) R | Macro_sup R |",
        "|---|---|---|---|---|",
    ]
    for key, rep in (baseline.get("boundary1") or {}).items():
        if not isinstance(rep, dict):
            continue
        for prof in ("balanced", "high_recall"):
            s = _extract_b1_summary(rep, prof)
            if not s:
                continue
            lines.append(
                f"| `{key}` | `{prof}` | {_fmt_num(s['precision'])} / {_fmt_num(s['recall'])} / {_fmt_num(s['f1'])} "
                f"| {_fmt_num(s['overlap_recall'])} | {_fmt_num(s['macro_recall'])} |"
            )

    lines.extend(
        [
            "",
            "## 2. Boundary 2 (`documents_v2`: Paired Format Parity & Reveal Check)",
            "",
            "| Suite | Profile | Tier | End-to-End (P / R / F1) | Attempted-Only R | FP/raw_MiB | Reveal Check |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for key, rep in (baseline.get("boundary2") or {}).items():
        if not isinstance(rep, dict):
            continue
        rev = (rep.get("diagnostics") or {}).get("reveal_check") or {}
        rev_str = f"enabled={rev.get('enabled')} consistent={rev.get('consistent')} objs={rev.get('checked_objects')}"
        for prof in ("balanced", "high_recall"):
            for stier in _B2_TIERS_ORDERED:
                s = _extract_b2_summary(rep, prof, stier)
                if not s:
                    continue
                lines.append(
                    f"| `{key}` | `{prof}` | `{stier}` | {_fmt_num(s['precision'])} / {_fmt_num(s['recall'])} / {_fmt_num(s['f1'])} "
                    f"| {_fmt_num(s['attempted_recall'])} | {_fmt_num(s['fp_per_raw_file_mib'])} | {rev_str} |"
                )

    cmp_data = baseline.get("comparison")
    if isinstance(cmp_data, dict):
        cmp_label = str(cmp_data.get("label") or "M2.5e -> M2.5f")
        lines.extend(
            [
                "",
                f"## 3. Comparison Table (`{cmp_label}`)",
                "",
                "| Contour | Slice | Prev F1 | Curr F1 | Delta F1 | Prev R | Curr R | Delta R |",
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for key, profs in (cmp_data.get("boundary1") or {}).items():
            for prof, entry in profs.items():
                p, c, d = entry["prev"], entry["curr"], entry["delta"]
                lines.append(
                    f"| B1 `{key}` | `{prof}` | {_fmt_num(p.get('f1'))} | {_fmt_num(c.get('f1'))} | {_fmt_delta(d.get('f1'))} "
                    f"| {_fmt_num(p.get('recall'))} | {_fmt_num(c.get('recall'))} | {_fmt_delta(d.get('recall'))} |"
                )
        for key, slices in (cmp_data.get("boundary2") or {}).items():
            for sl, entry in slices.items():
                p, c, d = entry["prev"], entry["curr"], entry["delta"]
                prev_tier_note = f" (vs `{entry['prev_tier']}`)" if entry.get("prev_tier") else ""
                lines.append(
                    f"| B2 `{key}` | `{sl}`{prev_tier_note} | {_fmt_num(p.get('f1'))} | {_fmt_num(c.get('f1'))} | {_fmt_delta(d.get('f1'))} "
                    f"| {_fmt_num(p.get('recall'))} | {_fmt_num(c.get('recall'))} | {_fmt_delta(d.get('recall'))} |"
                )
        tier_notes = cmp_data.get("tier_shift_notes")
        if isinstance(tier_notes, list) and tier_notes:
            lines.extend(["", "### Tier Denominator & Fixture Notes", ""])
            for note in tier_notes:
                lines.append(f"- {note}")

    m3b_sec = baseline.get("m3b_ner_summary")
    if isinstance(m3b_sec, dict):
        lines.extend(
            [
                "",
                "## 4. M3b ML NER Modes, Telemetry & Gates",
                "",
            ]
        )
        model_prov = m3b_sec.get("model_provenance")
        if isinstance(model_prov, dict) and model_prov:
            lines.extend(
                [
                    "### Model Provenance",
                    "",
                    f"- `model_id`: `{model_prov.get('model_id', 'n/a')}`",
                    f"- `size_mb`: `{model_prov.get('size_mb', 'n/a')}`",
                    f"- `license`: `{model_prov.get('license', 'n/a')}`",
                    f"- `holdout_overlap`: `{model_prov.get('holdout_overlap', 'n/a')}`",
                    "",
                ]
            )
        modes = m3b_sec.get("modes") or []
        if modes:
            lines.extend(
                [
                    "### Boundary 1 Modes (`pure-Rust` vs `ads-analyzer-onnx-ner`)",
                    "",
                    "| Run Key | Mode | `org_mode` | Conc | Profile | Exact (P / R / F1) | Overlap IoU>=0.5 (P / R / F1) | Peak RSS (MiB) | Delta ML RSS (MiB) | MiB/s | docs/s |",
                    "|---|---|---|---|---|---|---|---|---|---|---|",
                ]
            )
            for item in modes:
                tel = item.get("telemetry") or {}
                peak_by_prof = tel.get("peak_rss_mib_by_profile") or {}
                delta_by_prof = tel.get("delta_ml_rss_mib_by_profile") or {}
                tp_by_prof = tel.get("throughput_by_profile") or {}
                org_s = str(item.get("org_mode") or "-")
                conc_s = str(item.get("max_concurrent_inferences") or "-")
                for prof in ("balanced", "high_recall"):
                    p_det = item.get(prof)
                    if not isinstance(p_det, dict):
                        continue
                    ex = p_det.get("exact") or {}
                    ov = p_det.get("overlap") or {}
                    p_peak = peak_by_prof.get(prof, tel.get("peak_rss_mib"))
                    p_delta = delta_by_prof.get(prof, tel.get("delta_ml_rss_mib"))
                    p_tp = tp_by_prof.get(prof) if isinstance(tp_by_prof.get(prof), dict) else {}
                    p_mib_s = p_tp.get("throughput_mib_per_s", tel.get("throughput_mib_per_s"))
                    p_docs_s = p_tp.get("docs_per_s", tel.get("docs_per_s"))
                    lines.append(
                        f"| `{item['key']}` | `{item['mode']}` | `{org_s}` | `{conc_s}` | `{prof}` "
                        f"| {_fmt_num(ex.get('precision'))} / {_fmt_num(ex.get('recall'))} / {_fmt_num(ex.get('f1'))} "
                        f"| {_fmt_num(ov.get('precision'))} / {_fmt_num(ov.get('recall'))} / {_fmt_num(ov.get('f1'))} "
                        f"| {_fmt_num(p_peak)} | {_fmt_num(p_delta)} "
                        f"| {_fmt_num(p_mib_s)} | {_fmt_num(p_docs_s)} |"
                    )

        b2_utf8 = m3b_sec.get("boundary2_utf8_span") or {}
        if b2_utf8:
            lines.extend(
                [
                    "",
                    "### Boundary 2 Offline Reveal & `Utf8Span` Locator Diagnostics",
                    "",
                    "| Suite | Profile | Total Findings | `Utf8Span` | Unrecognized | Reveal Consistent | Verified Findings |",
                    "|---|---|---|---|---|---|---|",
                ]
            )
            for suite_key, s_info in sorted(b2_utf8.items()):
                profiles_map = s_info.get("profiles") or {}
                for prof in ("balanced", "high_recall"):
                    p_st = profiles_map.get(prof)
                    if not isinstance(p_st, dict):
                        continue
                    lines.append(
                        f"| `{suite_key}` | `{prof}` | {p_st.get('total_findings', 0)} "
                        f"| {p_st.get('utf8_span_count', 0)} | {p_st.get('unrecognized_count', 0)} "
                        f"| `{s_info.get('reveal_consistent')}` | {s_info.get('verified_findings', 'n/a')} |"
                    )

        gates = m3b_sec.get("gates") or {}
        if gates:
            lines.extend(
                [
                    "",
                    "### M3b Verification Gates",
                    "",
                    f"- `pure_rust_zero_regression`: `{gates.get('pure_rust_zero_regression')}`",
                    f"- `negative_noise_boost_balanced_fp`: `{gates.get('negative_noise_boost_balanced_fp')}` (`fp_zero={gates.get('negative_noise_boost_fp_zero')}`)",
                    f"- `max_delta_ml_rss_mib`: `{_fmt_num(gates.get('max_delta_ml_rss_mib'))}` MiB (budget `<= {gates.get('delta_ml_rss_budget_mib')} MiB`, within_budget=`{gates.get('delta_ml_rss_within_budget')}`)",
                    f"- `boundary2_reveal_consistent`: `{gates.get('boundary2_reveal_consistent')}`",
                    f"- `boundary2_utf8_span_unrecognized_zero`: `{gates.get('boundary2_utf8_span_unrecognized_zero')}` (total `Utf8Span` findings: `{gates.get('boundary2_utf8_span_total')}`)",
                ]
            )

    vs_sec = baseline.get("m3b_vectorscan_summary")
    if isinstance(vs_sec, dict):
        vs_sec_num = 5 if isinstance(m3b_sec, dict) else 4
        lines.extend(
            [
                "",
                f"## {vs_sec_num}. M3b Vectorscan Engine Parity, Throughput & Memory",
                "",
            ]
        )
        parity_checks = vs_sec.get("parity_checks") or []
        if parity_checks:
            lines.extend(
                [
                    "### Parity Gate",
                    "",
                    "| Contour / Corpus | Profile / Mode | Parity Passed | Diff Count |",
                    "|---|---|---|---|",
                ]
            )
            for item in parity_checks:
                if not isinstance(item, dict):
                    continue
                lines.append(
                    f"| `{item.get('contour', 'n/a')}` | `{item.get('profile', 'n/a')}` "
                    f"| `{item.get('passed')}` | {_fmt_opt(item.get('diff_count'))} |"
                )

        bench_runs = vs_sec.get("bench_runs") or []
        if bench_runs:
            lines.extend(
                [
                    "",
                    "### Throughput & Memory (`1T` / `4T`)",
                    "",
                    "| Corpus | Threads | Pure-Rust MiB/s | Vectorscan MiB/s | Speedup | Rust RSS (MiB) | VS RSS (MiB) | DB / Scratch | Rust Tier (VS) | Fallback Rules | Hybrid Gave Up |",
                    "|---|---|---|---|---|---|---|---|---|---|---|",
                ]
            )
            for run in bench_runs:
                if not isinstance(run, dict):
                    continue
                rust = run.get("pure_rust") or {}
                vs = run.get("vectorscan") or {}
                vs_ed = vs.get("engine_diagnostics") or {}
                raw_vs_backends = vs_ed.get("active_backends") or []
                vs_backends = [
                    b
                    for b in raw_vs_backends
                    if isinstance(b, dict) and b.get("backend_id") == "vectorscan"
                ]
                if vs_backends:
                    db_vals = [
                        int(b["database_bytes"])
                        for b in vs_backends
                        if _is_exact_int(b.get("database_bytes"))
                    ]
                    sc_vals = [
                        int(b["scratch_bytes"])
                        for b in vs_backends
                        if _is_exact_int(b.get("scratch_bytes"))
                    ]
                    db_scratch = (
                        f"{_fmt_bytes(sum(db_vals) if db_vals else None)} / "
                        f"{_fmt_bytes(sum(sc_vals) if sc_vals else None)}"
                    )
                    frc_vals = [
                        int(b["fallback_rule_count"])
                        for b in vs_backends
                        if _is_exact_int(b.get("fallback_rule_count"))
                    ]
                    frc_total: int | None = sum(frc_vals) if frc_vals else None
                else:
                    db_scratch = "n/a"
                    frc_total = None
                rust_tier = vs_ed.get("rust_tier") or "n/a"
                erf_raw = vs_ed.get("estimated_rust_fallback_rules")
                erf_val: int | None = int(erf_raw) if _is_exact_int(erf_raw) else None
                if frc_total is not None and erf_val is not None:
                    fallback_rules: int | None = max(frc_total, erf_val)
                elif frc_total is not None:
                    fallback_rules = frc_total
                else:
                    fallback_rules = erf_val
                speedup = run.get("speedup_ratio")
                speedup_str = (
                    f"{float(speedup):.2f}x"
                    if isinstance(speedup, (int, float))
                    and not isinstance(speedup, bool)
                    and math.isfinite(float(speedup))
                    else "n/a"
                )
                lines.append(
                    f"| `{run.get('corpus', 'n/a')}` | `{run.get('threads', 'n/a')}T` "
                    f"| {_fmt_num(rust.get('throughput_mib_s'))} | {_fmt_num(vs.get('throughput_mib_s'))} "
                    f"| {speedup_str} | {_fmt_num(rust.get('peak_rss_mib'))} | {_fmt_num(vs.get('peak_rss_mib'))} "
                    f"| {db_scratch} | `{rust_tier}` | {_fmt_opt(fallback_rules)} | {_fmt_opt(vs.get('hybrid_gave_up_count'))} |"
                )

        b2_eng = vs_sec.get("combined_b2_engine_telemetry") or {}
        if b2_eng:
            lines.extend(
                [
                    "",
                    "### Boundary 2 Combined Engine Telemetry",
                    "",
                    "| Suite | Profile | Rust Tier | Active Backends | Hybrid Gave Up | `Utf8Span` | Unrecognized | Reveal Consistent |",
                    "|---|---|---|---|---|---|---|---|",
                ]
            )
            for suite_key, profs in sorted(b2_eng.items()):
                if not isinstance(profs, dict):
                    continue
                for prof in ("balanced", "high_recall"):
                    p_info = profs.get(prof)
                    if not isinstance(p_info, dict):
                        continue
                    backend_ids = [
                        str(b.get("backend_id"))
                        for b in (p_info.get("active_backends") or [])
                        if isinstance(b, dict) and b.get("backend_id")
                    ]
                    backends_str = ", ".join(backend_ids) if backend_ids else "none"
                    lines.append(
                        f"| `{suite_key}` | `{prof}` | `{p_info.get('rust_tier') or 'n/a'}` "
                        f"| `{backends_str}` | {_fmt_opt(p_info.get('hybrid_gave_up_count'))} "
                        f"| {_fmt_opt(p_info.get('utf8_span_count'))} | {_fmt_opt(p_info.get('unrecognized_count'))} "
                        f"| {_fmt_opt(p_info.get('reveal_consistent'))} |"
                    )

        vs_gates = vs_sec.get("gates") or {}
        if vs_gates:
            lines.extend(
                [
                    "",
                    "### M3b Vectorscan Verification Gates",
                    "",
                    f"- `parity_zero_diff`: `{vs_gates.get('parity_zero_diff')}`",
                    f"- `vectorscan_active_no_fallback`: `{vs_gates.get('vectorscan_active_no_fallback')}`",
                    f"- `hybrid_gave_up_zero`: `{vs_gates.get('hybrid_gave_up_zero')}`",
                    f"- `speedup_clean_and_hosted_ge_1_5x`: `{vs_gates.get('speedup_clean_and_hosted_ge_1_5x')}`",
                    f"- `speedup_nerel_ge_1_25x`: `{vs_gates.get('speedup_nerel_ge_1_25x')}`",
                    f"- `boundary2_reveal_consistent`: `{vs_gates.get('boundary2_reveal_consistent')}`",
                    f"- `boundary2_utf8_span_unrecognized_zero`: `{vs_gates.get('boundary2_utf8_span_unrecognized_zero')}`",
                    f"- `all_passed`: `{vs_gates.get('all_passed')}`",
                ]
            )

    lines.append("")
    return "\n".join(lines)


def _parse_kv_pairs(items: list[str]) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Expected key=path argument, got {item!r}")
        k, v = item.split("=", 1)
        out[k.strip()] = Path(v.strip())
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Assemble sanitized baselines/<name>.json and baselines/<name>.md from Boundary 1 & Boundary 2 reports."
    )
    parser.add_argument("--b1", action="append", default=[], help="Boundary 1 report as key=path (repeatable).")
    parser.add_argument("--b2", action="append", default=[], help="Boundary 2 report as key=path (repeatable).")
    parser.add_argument("--tier-s", action="append", default=[], help="Tier S gate report as key=path (repeatable).")
    parser.add_argument("--prev-baseline", type=Path, default=None, help="Previous baseline JSON for comparison table.")
    parser.add_argument("--schema-version", default="m2-5f-baseline-v1", help="Baseline schema_version tag.")
    parser.add_argument("--title", default="M2.5f Real Benchmarks & Format Parity", help="Markdown report title.")
    parser.add_argument("--allow-disabled-reveal", action="store_true", help="Allow Boundary 2 reports without enabled reveal_check.")
    parser.add_argument("--plugin-dir", action="append", default=[], help="Optional plugin directory or .adsbundle path (repeatable; sanitized to basename).")
    parser.add_argument("--plugin-pubkey", action="append", default=[], help="Optional Ed25519 verifying key path/hex (repeatable; never emitted as host path).")
    parser.add_argument("--plugin-config", action="append", default=[], help="Optional per-plugin JSON config override '<plugin_id>=<json>' (repeatable).")
    parser.add_argument("--plugins-root", type=Path, default=None, help="Optional angryscan-plugins repo root for git SHA metadata.")
    parser.add_argument("--model-info", type=str, default=None, help="Optional JSON object string describing ML model provenance.")
    parser.add_argument("--vectorscan-bench", type=Path, default=None, help="Optional bench_vectorscan.py JSON report path.")
    parser.add_argument("--parity-gate", type=Path, default=None, help="Optional Vectorscan parity gate JSON report path.")
    parser.add_argument("--out-json", type=Path, required=True, help="Output sanitized baseline JSON path.")
    parser.add_argument("--out-md", type=Path, required=True, help="Output sanitized baseline Markdown path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        b1_paths = _parse_kv_pairs(args.b1)
        b2_paths = _parse_kv_pairs(args.b2)
        ts_paths = _parse_kv_pairs(args.tier_s)
        model_info_obj: dict[str, Any] | None = None
        if args.model_info:
            parsed_mi = json.loads(args.model_info)
            if not isinstance(parsed_mi, dict):
                raise ValueError("--model-info must be a JSON object")
            model_info_obj = parsed_mi
        baseline = build_baseline_report(
            boundary1_paths=b1_paths,
            boundary2_paths=b2_paths,
            tier_s_paths=ts_paths,
            prev_baseline_path=args.prev_baseline,
            schema_version=args.schema_version,
            title=args.title,
            allow_disabled_reveal=args.allow_disabled_reveal,
            plugin_dirs=args.plugin_dir,
            plugin_pubkeys=args.plugin_pubkey,
            plugin_configs=args.plugin_config,
            model_info=model_info_obj,
            vectorscan_bench_path=args.vectorscan_bench,
            parity_gate_path=args.parity_gate,
            plugins_root=args.plugins_root,
        )
        md_text = format_baseline_markdown(baseline)
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(baseline, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text(md_text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
