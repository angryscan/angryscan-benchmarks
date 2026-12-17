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
_PLUGIN_RUN_SUFFIXES: tuple[str, ...] = ("_with_plugins", "_official_plugins", "_plugins")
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
    repo_root: Path = REPO_ROOT,
    angryscan_root: Path = DEFAULT_ANGRYSCAN_ROOT,
    detectors_root: Path | None = None,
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
        tier_s_out[key] = _sanitize_value(_load_json(path))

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

    merged_packs_sha256: dict[str, str] = {}
    merged_dataset_pins: dict[str, Any] = {}
    stdlib_env_sha: Any = provenance.get("python_env_lock_sha256")
    venv_env_sha: Any = None
    angryscan_sha: Any = provenance.get("angryscan_git_sha")
    benchmark_sha: Any = provenance.get("benchmark_git_sha")
    detectors_sha: Any = _git_sha(eff_detectors_root)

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
            if "real_writers" in rep_key:
                venv_env_sha = env_sha
            else:
                stdlib_env_sha = env_sha

    env_lock_map: dict[str, Any] = {"stdlib_ci_and_boundary1": stdlib_env_sha}
    if venv_env_sha is not None:
        env_lock_map["venv_real_writers"] = venv_env_sha

    reproducibility = {
        "angryscan_git_sha": angryscan_sha,
        "angryscan_detectors_git_sha": detectors_sha,
        "benchmark_git_sha": benchmark_sha,
        "packs_sha256": dict(sorted(merged_packs_sha256.items())),
        "python_env_lock_sha256": env_lock_map,
        "dataset_pins": dict(sorted(merged_dataset_pins.items())),
    }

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
    lines: list[str] = [
        f"# Baseline Report: {title}",
        "",
        "Sanitized deterministic baseline report (zero raw PII, zero secrets, zero local host paths).",
        "",
        "## 1. Boundary 1 (`libangryscan.so` C-ABI)",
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
        baseline = build_baseline_report(
            boundary1_paths=b1_paths,
            boundary2_paths=b2_paths,
            tier_s_paths=ts_paths,
            prev_baseline_path=args.prev_baseline,
            schema_version=args.schema_version,
            title=args.title,
            allow_disabled_reveal=args.allow_disabled_reveal,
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
