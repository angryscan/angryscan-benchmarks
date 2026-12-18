#!/usr/bin/env python3
"""Reproducible assembler for sanitized `baselines/<name>.{json,md}` reports (pure Python 3 stdlib)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

from _metrics import DEFAULT_ANGRYSCAN_ROOT, DEFAULT_REGISTRY_PATH, _git_sha, collect_provenance_metadata  # noqa: E402

_FORBIDDEN_RAW_PII_KEYS: frozenset[str] = frozenset(
    {
        "misses",
        "raw_value",
        "masked_preview",
        "source_uri",
        "matched_value",
    }
)

_B2_TIERS_ORDERED: tuple[str, ...] = ("builtin", "official_plugins", "future_plugin_ocr", "future_plugin")
_PLUGIN_RUN_SUFFIXES: tuple[str, ...] = (
    "_with_plugins",
    "_official_plugins",
    "_plugins",
    "_ner_boost",
    "_ner_standalone",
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

    has_m3b_signals = (
        str(schema_version).startswith("m3b")
        or any(_extract_b1_telemetry(rep).get("plugins_enabled") for rep in b1_out.values())
        or bool(model_info)
    )
    if has_m3b_signals:
        baseline["m3b_ner_summary"] = _build_m3b_ner_summary(
            b1_out=b1_out,
            b2_out=b2_out,
            comparison=baseline.get("comparison"),
            model_info=model_info,
        )

    return baseline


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
