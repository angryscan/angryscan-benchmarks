#!/usr/bin/env python3
"""Reproducible stdlib runner for `angryscan pack bench --format json` (pure Python 3 stdlib)."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ANGRYSCAN_ROOT = REPO_ROOT.parent / "angryscan"
DEFAULT_BIN_CANDIDATES: tuple[Path, ...] = (
    DEFAULT_ANGRYSCAN_ROOT / "target" / "release" / "angryscan",
    DEFAULT_ANGRYSCAN_ROOT / "target" / "debug" / "angryscan",
)

MIB_BYTES: float = 1_048_576.0
DEFAULT_CLEAN_BYTES: int = 32 * 1024 * 1024
DEFAULT_STRIPE_BYTES: int = 262_144
DEFAULT_ITERATIONS: int = 5
DEFAULT_THREADS: tuple[int, ...] = (1, 4)

SCHEMA_VERSION: str = "m3b-vectorscan-bench-v1"
CLEAN_AND_HOSTED_CORPORA: frozenset[str] = frozenset(
    {
        "negative_noise",
        "clean_32mib",
        "hosted_splits_holdout",
    }
)
NEREL_CORPUS_NAME: str = "nerel_v1_1_holdout"
SPEEDUP_CLEAN_AND_HOSTED_MIN: float = 1.5
SPEEDUP_NEREL_MIN: float = 1.25

FORBIDDEN_RAW_PII_KEYS: frozenset[str] = frozenset(
    {
        "misses",
        "raw_value",
        "masked_preview",
        "source_uri",
        "matched_value",
    }
)
HOST_PATH_KEYS: frozenset[str] = frozenset(
    {
        "input_path",
        "reference_path",
        "candidate_path",
        "report_path",
        "manifest",
        "bin",
        "pubkeys",
        "plugin_dirs",
        "plugin_pubkeys",
    }
)
HOST_PATH_RE = re.compile(
    r"(?:file://)?(?:/(?:home|tmp|var|Users|root|mnt|opt|srv|private|etc)/[^\s\"',;:)\]]+|[A-Za-z]:\\[^\s\"',;:)\]]+)"
)

# Neutral technical prose paragraphs without digits, person names, emails, keys, or PII-like tokens.
_CLEAN_PARAGRAPHS: tuple[str, ...] = (
    "Distributed storage services periodically compact immutable log segments to reclaim disk capacity while preserving sequential read throughput across replicas.",
    "During scheduled maintenance windows the scheduler drains pending background tasks, verifies checksums on archived snapshots, and rotates internal telemetry buffers.",
    "Configuration parsers validate structural invariants before activating a new routing table so transient syntax mistakes never disrupt active traffic flows.",
    "Streaming pipelines partition incoming payloads into fixed stripes, evaluate stateless filters independently, and merge ordered diagnostics at the aggregation stage.",
    "Deterministic replay harnesses record execution metadata and timing histograms to detect latency regressions without retaining sensitive operational payloads.",
    "Memory allocators preallocate scratch buffers per worker thread to avoid contention on shared locks when scanning large text archives concurrently.",
    "Compiler backends lower declarative matching rules into compact finite automata, balancing table density against cache locality on modern processors.",
    "Observability dashboards track median execution latency, aggregate throughput, and peak resident memory across single-threaded and multi-threaded workloads.",
)

_CLEAN_TOPICS: tuple[str, ...] = (
    "storage subsystem",
    "query planner",
    "cache hierarchy",
    "network fabric",
    "scheduler loop",
    "archive reader",
    "metric collector",
    "build pipeline",
)

_CLEAN_MODES: tuple[str, ...] = (
    "steady state",
    "burst load",
    "cold start",
    "warm cache",
    "compaction phase",
    "replay cycle",
)


def strip_host_paths(text: str) -> str:
    return HOST_PATH_RE.sub("<redacted_path>", text)


def _is_forbidden_kv(key: str, val: Any) -> bool:
    if key in FORBIDDEN_RAW_PII_KEYS:
        return True
    if key == "text" and isinstance(val, str):
        return True
    if key == "fields" and isinstance(val, list):
        return True
    return False


def _is_exact_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _safe_int(val: Any, default: int = 0) -> int:
    return int(val) if _is_exact_int(val) else default


def _opt_int(val: Any) -> int | None:
    return int(val) if _is_exact_int(val) else None


def _safe_float(val: Any, default: float = 0.0) -> float:
    return float(val) if _is_number(val) and math.isfinite(float(val)) else default


def sanitize_vectorscan_payload(obj: Any) -> Any:
    """Recursively strip forbidden raw-PII keys, path-bearing keys, and host paths in keys/values."""
    if isinstance(obj, str):
        return strip_host_paths(obj)
    if isinstance(obj, list):
        return [sanitize_vectorscan_payload(item) for item in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if _is_forbidden_kv(key_str, v):
                continue
            if key_str in HOST_PATH_KEYS:
                continue
            if key_str == "packs" and isinstance(v, (str, list)):
                continue
            out[strip_host_paths(key_str)] = sanitize_vectorscan_payload(v)
        return out
    return obj


def generate_clean_32mib_payload(dest: Path, *, target_bytes: int = DEFAULT_CLEAN_BYTES) -> int:
    """Deterministically generate clean non-PII UTF-8/ASCII prose of exactly `target_bytes` bytes."""
    if not _is_exact_int(target_bytes) or target_bytes < 0:
        raise ValueError(f"target_bytes must be a non-negative integer, got {target_bytes!r}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    if target_bytes == 0:
        dest.write_bytes(b"")
        return 0

    # Build a deterministic ~64 KiB cycle of varied neutral ASCII paragraphs.
    parts: list[str] = []
    block_size = 0
    idx = 0
    min_cycle_bytes = min(target_bytes, 64 * 1024)
    while block_size < min_cycle_bytes or idx < len(_CLEAN_PARAGRAPHS):
        para = _CLEAN_PARAGRAPHS[idx % len(_CLEAN_PARAGRAPHS)]
        topic = _CLEAN_TOPICS[(idx // len(_CLEAN_PARAGRAPHS) + idx) % len(_CLEAN_TOPICS)]
        mode = _CLEAN_MODES[(idx // 3 + idx) % len(_CLEAN_MODES)]
        line = f"[{topic} / {mode}] {para}\n"
        parts.append(line)
        block_size += len(line)
        idx += 1

    cycle_bytes = "".join(parts).encode("ascii")
    remaining = target_bytes
    with dest.open("wb") as fh:
        while remaining >= len(cycle_bytes):
            fh.write(cycle_bytes)
            remaining -= len(cycle_bytes)
        if remaining > 0:
            tail = cycle_bytes[:remaining]
            if remaining >= 1 and tail[-1:] != b"\n":
                tail = tail[:-1] + b"\n"
            fh.write(tail)

    written = dest.stat().st_size
    if written != target_bytes:
        raise RuntimeError(f"Expected {target_bytes} bytes written to {dest.name}, got {written}")
    return written


def _extract_jsonl_doc_text(rec: dict[str, Any]) -> str | None:
    text = rec.get("text")
    if isinstance(text, str):
        return text
    fields = rec.get("fields")
    if isinstance(fields, list):
        field_lines: list[str] = []
        for f in fields:
            if isinstance(f, dict):
                name = str(f.get("name") or "")
                value = str(f.get("value") or "")
                field_lines.append(f"{name}: {value}")
        return "\n".join(field_lines)
    return None


def materialize_corpus_payload(src: Path, dest: Path) -> int:
    """Materialize a JSONL file, directory of JSONL files, or raw file into a flat text payload."""
    if not src.exists():
        raise FileNotFoundError(f"Corpus path not found: {src}")

    dest.parent.mkdir(parents=True, exist_ok=True)

    if src.is_dir():
        jsonl_files = sorted(src.glob("*.jsonl"))
        if not jsonl_files:
            raise FileNotFoundError(f"No *.jsonl files found in {src}")
    elif src.is_file() and src.suffix.lower() == ".jsonl":
        jsonl_files = [src]
    elif src.is_file():
        if src.resolve() != dest.resolve():
            shutil.copyfile(src, dest)
        return dest.stat().st_size
    else:
        raise FileNotFoundError(f"Unsupported corpus path: {src}")

    with dest.open("w", encoding="utf-8") as out_fh:
        for jf in jsonl_files:
            with jf.open("r", encoding="utf-8") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    if not isinstance(rec, dict):
                        continue
                    doc_text = _extract_jsonl_doc_text(rec)
                    if doc_text is not None:
                        out_fh.write(doc_text)
                        out_fh.write("\n")

    return dest.stat().st_size


def _sanitize_engine_diagnostics(raw_ed: Any) -> dict[str, Any]:
    if not isinstance(raw_ed, dict):
        return {}
    raw_backends = raw_ed.get("active_backends")
    clean_backends: list[dict[str, Any]] = []
    if isinstance(raw_backends, list):
        for item in raw_backends:
            if not isinstance(item, dict):
                continue
            raw_cfb = item.get("compact_fallback_active")
            clean_backends.append(
                {
                    "backend_id": str(item.get("backend_id") or ""),
                    "database_bytes": _safe_int(item.get("database_bytes")),
                    "scratch_bytes": _safe_int(item.get("scratch_bytes")),
                    "claimed_rule_count": _safe_int(item.get("claimed_rule_count")),
                    "som_rule_count": _safe_int(item.get("som_rule_count")),
                    "end_only_rule_count": _safe_int(item.get("end_only_rule_count")),
                    "fallback_rule_count": _opt_int(item.get("fallback_rule_count")),
                    "compact_fallback_active": raw_cfb if isinstance(raw_cfb, bool) else None,
                }
            )

    raw_warnings = raw_ed.get("warnings")
    clean_warnings = (
        [
            strip_host_paths(w)
            if isinstance(w, str)
            else json.dumps(sanitize_vectorscan_payload(w), ensure_ascii=False, sort_keys=True)
            for w in raw_warnings
        ]
        if isinstance(raw_warnings, list)
        else []
    )
    raw_user_regex = raw_ed.get("user_regex_diagnostics")
    clean_user_regex = (
        sanitize_vectorscan_payload(raw_user_regex)
        if isinstance(raw_user_regex, list)
        else []
    )

    rust_tier = raw_ed.get("rust_tier")
    dense_dfa_status = raw_ed.get("dense_dfa_status")
    return {
        "rust_tier": str(rust_tier) if isinstance(rust_tier, str) else None,
        "dense_dfa_status": str(dense_dfa_status) if isinstance(dense_dfa_status, str) else None,
        "regex_lane_rule_count": _safe_int(raw_ed.get("regex_lane_rule_count")),
        "anchor_lane_rule_count": _safe_int(raw_ed.get("anchor_lane_rule_count")),
        "token_lane_rule_count": _safe_int(raw_ed.get("token_lane_rule_count")),
        "active_backends": clean_backends,
        "total_rules": _safe_int(raw_ed.get("total_rules")),
        "user_regex_diagnostics": clean_user_regex,
        "estimated_rust_fallback_rules": _opt_int(raw_ed.get("estimated_rust_fallback_rules")),
        "warnings": clean_warnings,
    }


def sanitize_bench_run(raw: dict[str, Any]) -> dict[str, Any]:
    """Sanitize a `PackBenchJsonReport` dictionary, removing host paths and computing MiB RSS."""
    if not isinstance(raw, dict):
        raise ValueError("Expected JSON object from `angryscan pack bench --format json`")

    raw_rss = raw.get("peak_rss_bytes")
    peak_rss_bytes: int | None = int(raw_rss) if _is_exact_int(raw_rss) else None
    peak_rss_mib: float | None = (
        round(peak_rss_bytes / MIB_BYTES, 4) if peak_rss_bytes is not None else None
    )

    if "plugin_warnings" in raw and isinstance(raw.get("plugin_warnings"), list):
        plugin_warnings: list[str] = [
            strip_host_paths(w)
            if isinstance(w, str)
            else json.dumps(sanitize_vectorscan_payload(w), ensure_ascii=False, sort_keys=True)
            for w in raw["plugin_warnings"]
        ]
    else:
        raw_pw = raw.get("plugin_warnings")
        marker = (
            "<invalid_plugin_warnings>"
            if raw_pw is None
            else f"<invalid_plugin_warnings:{type(raw_pw).__name__}>"
        )
        plugin_warnings = [marker]

    return {
        "packs": _safe_int(raw.get("packs")),
        "detectors": _safe_int(raw.get("detectors")),
        "input_bytes": _safe_int(raw.get("input_bytes")),
        "threads": _safe_int(raw.get("threads")),
        "stripe_bytes": _safe_int(raw.get("stripe_bytes")),
        "aggregate_bytes": _safe_int(raw.get("aggregate_bytes")),
        "iterations": _safe_int(raw.get("iterations")),
        "warmup": _safe_int(raw.get("warmup")),
        "findings": _opt_int(raw.get("findings")),
        "compile_ms": _safe_float(raw.get("compile_ms")),
        "median_ms": _safe_float(raw.get("median_ms")),
        "mean_ms": _safe_float(raw.get("mean_ms")),
        "throughput_mb_s": _safe_float(raw.get("throughput_mb_s")),
        "throughput_mib_s": _safe_float(raw.get("throughput_mib_s")),
        "peak_rss_bytes": peak_rss_bytes,
        "peak_rss_mib": peak_rss_mib,
        "hybrid_gave_up_count": _opt_int(raw.get("hybrid_gave_up_count")),
        "engine_diagnostics": _sanitize_engine_diagnostics(raw.get("engine_diagnostics")),
        "plugin_warnings": plugin_warnings,
    }


def _check_vectorscan_active_no_fallback(vs_run: dict[str, Any]) -> bool:
    ed = vs_run.get("engine_diagnostics")
    if not isinstance(ed, dict):
        return False
    raw_backends = ed.get("active_backends")
    if not isinstance(raw_backends, list):
        return False
    vs_backends = [
        b for b in raw_backends if isinstance(b, dict) and b.get("backend_id") == "vectorscan"
    ]
    if not vs_backends:
        return False
    for vs_backend in vs_backends:
        if vs_backend.get("compact_fallback_active") is not False:
            return False
        frc = vs_backend.get("fallback_rule_count")
        if not _is_exact_int(frc) or frc != 0:
            return False
    erf = ed.get("estimated_rust_fallback_rules")
    if not _is_exact_int(erf) or erf != 0:
        return False
    pw = vs_run.get("plugin_warnings")
    if isinstance(pw, list):
        return len(pw) == 0
    if _is_exact_int(pw):
        return pw == 0
    return False


def evaluate_bench_gates(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate Vectorscan parity, fallback, hybrid-gave-up, and speedup gates."""
    if not results:
        return {
            "findings_parity_zero_diff": None,
            "vectorscan_active_no_fallback": None,
            "hybrid_gave_up_zero": None,
            "speedup_clean_and_hosted_ge_1_5x": None,
            "speedup_nerel_ge_1_25x": None,
            "all_passed": False,
        }

    findings_parity_checks: list[bool] = []
    vs_active_checks: list[bool] = []
    hgu_checks: list[bool] = []
    clean_hosted_speedups: list[bool] = []
    nerel_speedups: list[bool] = []

    for entry in results:
        if not isinstance(entry, dict):
            findings_parity_checks.append(False)
            vs_active_checks.append(False)
            hgu_checks.append(False)
            continue
        corpus = str(entry.get("corpus") or "")
        rust = entry.get("pure_rust") if isinstance(entry.get("pure_rust"), dict) else {}
        vs = entry.get("vectorscan") if isinstance(entry.get("vectorscan"), dict) else {}

        findings_parity_checks.append(
            _is_exact_int(vs.get("findings"))
            and _is_exact_int(rust.get("findings"))
            and vs.get("findings") == rust.get("findings")
        )
        vs_active_checks.append(_check_vectorscan_active_no_fallback(vs))
        hgu = vs.get("hybrid_gave_up_count")
        hgu_checks.append(_is_exact_int(hgu) and hgu == 0)

        raw_ratio = entry.get("speedup_ratio")
        recorded_ok = _is_number(raw_ratio) and math.isfinite(float(raw_ratio)) and float(raw_ratio) > 0.0
        has_rust_tp = "throughput_mib_s" in rust
        has_vs_tp = "throughput_mib_s" in vs
        if has_rust_tp or has_vs_tp:
            rust_tp = rust.get("throughput_mib_s")
            vs_tp = vs.get("throughput_mib_s")
            rust_tp_ok = _is_number(rust_tp) and math.isfinite(float(rust_tp)) and float(rust_tp) > 0.0
            vs_tp_ok = _is_number(vs_tp) and math.isfinite(float(vs_tp)) and float(vs_tp) > 0.0
            if rust_tp_ok and vs_tp_ok and recorded_ok:
                recomputed = float(vs_tp) / float(rust_tp)
                ratio_ok = math.isfinite(recomputed) and recomputed > 0.0
                ratio_val = min(float(raw_ratio), recomputed) if ratio_ok else 0.0
            else:
                ratio_ok = False
                ratio_val = 0.0
        else:
            ratio_ok = recorded_ok
            ratio_val = float(raw_ratio) if ratio_ok else 0.0
        if corpus in CLEAN_AND_HOSTED_CORPORA:
            clean_hosted_speedups.append(ratio_ok and ratio_val >= SPEEDUP_CLEAN_AND_HOSTED_MIN)
        if corpus == NEREL_CORPUS_NAME:
            nerel_speedups.append(ratio_ok and ratio_val >= SPEEDUP_NEREL_MIN)

    findings_parity_zero_diff = all(findings_parity_checks)
    vectorscan_active_no_fallback = all(vs_active_checks)
    hybrid_gave_up_zero = all(hgu_checks)
    speedup_clean_and_hosted = all(clean_hosted_speedups) if clean_hosted_speedups else None
    speedup_nerel = all(nerel_speedups) if nerel_speedups else None

    applicable = [
        g
        for g in (
            findings_parity_zero_diff,
            vectorscan_active_no_fallback,
            hybrid_gave_up_zero,
            speedup_clean_and_hosted,
            speedup_nerel,
        )
        if g is not None
    ]
    all_passed = bool(applicable) and all(applicable)

    return {
        "findings_parity_zero_diff": findings_parity_zero_diff,
        "vectorscan_active_no_fallback": vectorscan_active_no_fallback,
        "hybrid_gave_up_zero": hybrid_gave_up_zero,
        "speedup_clean_and_hosted_ge_1_5x": speedup_clean_and_hosted,
        "speedup_nerel_ge_1_25x": speedup_nerel,
        "all_passed": all_passed,
    }


def _resolve_pack_args(packs: Path | Sequence[Path], *, strict_exists: bool) -> list[Path]:
    raw_list = [packs] if isinstance(packs, (str, Path)) else list(packs)
    if not raw_list:
        raise ValueError("At least one pack file or directory is required")
    resolved: list[Path] = []
    seen: set[str] = set()
    for item in raw_list:
        p = Path(item)
        if p.is_dir():
            files = sorted(p.glob("*.adspack"))
            if not files:
                raise FileNotFoundError(f"No *.adspack files found in {p}")
            for fp in files:
                key = str(fp.resolve())
                if key not in seen:
                    seen.add(key)
                    resolved.append(fp)
        elif p.is_file() or not strict_exists:
            key = str(p.resolve()) if p.exists() else str(p)
            if key not in seen:
                seen.add(key)
                resolved.append(p)
        else:
            raise FileNotFoundError(f"Pack path not found: {p}")
    return resolved


def _default_cli_runner(cmd: list[str]) -> dict[str, Any]:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        err = strip_host_paths((proc.stderr or proc.stdout or "").strip())
        raise RuntimeError(f"angryscan pack bench failed (rc={proc.returncode}): {err}")
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed, dict):
        raise ValueError("angryscan pack bench did not emit a JSON object")
    return parsed


def _build_bench_cmd(
    *,
    angryscan_bin: Path,
    pack_paths: Sequence[Path],
    pubkeys: Sequence[str | Path],
    input_path: Path,
    iterations: int,
    threads: int,
    stripe_bytes: int,
    no_engines: bool,
    plugin_dirs: Sequence[str | Path],
    plugin_pubkeys: Sequence[str | Path],
) -> list[str]:
    cmd: list[str] = [
        str(angryscan_bin),
        "pack",
        "bench",
        "--packs",
        *[str(p) for p in pack_paths],
    ]
    for pk in pubkeys:
        s = str(pk).strip()
        if s:
            cmd.extend(["--pubkey", s])
    cmd.extend(
        [
            "--input",
            str(input_path),
            "--iterations",
            str(iterations),
            "--threads",
            str(threads),
            "--stripe-bytes",
            str(stripe_bytes),
        ]
    )
    if no_engines:
        cmd.append("--no-engines")
    else:
        for pdir in plugin_dirs:
            s = str(pdir).strip()
            if s:
                cmd.extend(["--plugin-dir", s])
        for ppk in plugin_pubkeys:
            s = str(ppk).strip()
            if s:
                cmd.extend(["--plugin-pubkey", s])
    cmd.extend(["--format", "json"])
    return cmd


def run_vectorscan_benchmarks(
    *,
    angryscan_bin: Path,
    packs: Path | Sequence[Path],
    pubkeys: Sequence[str | Path] = (),
    plugin_dirs: Sequence[str | Path] = (),
    plugin_pubkeys: Sequence[str | Path] = (),
    corpora: dict[str, Path] | None = None,
    include_clean_32mib: bool = True,
    clean_bytes: int = DEFAULT_CLEAN_BYTES,
    threads_list: Sequence[int] = DEFAULT_THREADS,
    iterations: int = DEFAULT_ITERATIONS,
    stripe_bytes: int = DEFAULT_STRIPE_BYTES,
    _cli_runner: Callable[[list[str]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run paired `pure_rust` vs `vectorscan` `pack bench` sweeps and return a sanitized report."""
    if not _is_exact_int(iterations) or iterations < 5:
        raise ValueError(f"iterations must be an integer >= 5, got {iterations!r}")
    if not _is_exact_int(stripe_bytes) or stripe_bytes < 1:
        raise ValueError(f"stripe_bytes must be a positive integer, got {stripe_bytes!r}")
    if not threads_list:
        raise ValueError("threads_list must not be empty")
    norm_threads: list[int] = []
    for t in threads_list:
        if not _is_exact_int(t) or t < 1:
            raise ValueError(f"thread count must be a positive integer, got {t!r}")
        norm_threads.append(int(t))

    if include_clean_32mib and "clean_32mib" in (corpora or {}):
        raise ValueError(
            "Corpus name 'clean_32mib' collides with --include-clean-32mib; pass --no-clean-32mib to override"
        )

    runner = _cli_runner or _default_cli_runner
    resolved_packs = _resolve_pack_args(packs, strict_exists=_cli_runner is None)

    tmp_dir_obj = tempfile.TemporaryDirectory(prefix="ads_vectorscan_bench_")
    try:
        tmp_path = Path(tmp_dir_obj.name)
        os.chmod(tmp_path, 0o700)

        payload_paths: dict[str, Path] = {}
        if include_clean_32mib:
            clean_file = tmp_path / "clean_32mib.txt"
            generate_clean_32mib_payload(clean_file, target_bytes=clean_bytes)
            payload_paths["clean_32mib"] = clean_file

        for idx, (corpus_name, src_path) in enumerate(sorted((corpora or {}).items())):
            src = Path(src_path)
            if src.is_dir() or src.suffix.lower() == ".jsonl":
                dest = tmp_path / f"corpus_{idx}.txt"
                materialize_corpus_payload(src, dest)
                payload_paths[corpus_name] = dest
            else:
                if not src.exists():
                    raise FileNotFoundError(f"Corpus path not found: {src}")
                payload_paths[corpus_name] = src

        if not payload_paths:
            raise ValueError("No corpora configured (pass --corpus or enable --include-clean-32mib)")

        runs: list[dict[str, Any]] = []
        corpus_names = sorted(payload_paths.keys())
        for corpus_name in corpus_names:
            payload_path = payload_paths[corpus_name]
            for threads in norm_threads:
                rust_cmd = _build_bench_cmd(
                    angryscan_bin=angryscan_bin,
                    pack_paths=resolved_packs,
                    pubkeys=pubkeys,
                    input_path=payload_path,
                    iterations=iterations,
                    threads=threads,
                    stripe_bytes=stripe_bytes,
                    no_engines=True,
                    plugin_dirs=(),
                    plugin_pubkeys=(),
                )
                vs_cmd = _build_bench_cmd(
                    angryscan_bin=angryscan_bin,
                    pack_paths=resolved_packs,
                    pubkeys=pubkeys,
                    input_path=payload_path,
                    iterations=iterations,
                    threads=threads,
                    stripe_bytes=stripe_bytes,
                    no_engines=False,
                    plugin_dirs=plugin_dirs,
                    plugin_pubkeys=plugin_pubkeys,
                )

                sanitized_rust = sanitize_bench_run(runner(rust_cmd))
                sanitized_vs = sanitize_bench_run(runner(vs_cmd))

                rust_tp = sanitized_rust["throughput_mib_s"]
                vs_tp = sanitized_vs["throughput_mib_s"]
                speedup_ratio = round(vs_tp / rust_tp, 4) if rust_tp > 0.0 else 0.0
                rust_findings = sanitized_rust["findings"]
                vs_findings = sanitized_vs["findings"]
                findings_diff = (
                    vs_findings - rust_findings
                    if _is_exact_int(vs_findings) and _is_exact_int(rust_findings)
                    else None
                )

                runs.append(
                    {
                        "corpus": corpus_name,
                        "threads": threads,
                        "pure_rust": sanitized_rust,
                        "vectorscan": sanitized_vs,
                        "speedup_ratio": speedup_ratio,
                        "findings_diff": findings_diff,
                    }
                )

        gates = evaluate_bench_gates(runs)
        return {
            "schema_version": SCHEMA_VERSION,
            "config": {
                "threads": norm_threads,
                "iterations": int(iterations),
                "stripe_bytes": int(stripe_bytes),
                "corpora": corpus_names,
            },
            "runs": runs,
            "gates": gates,
        }
    finally:
        tmp_dir_obj.cleanup()


def format_text_report(report: dict[str, Any]) -> str:
    """Format a sanitized benchmark report as a concise human-readable text table."""
    lines: list[str] = [
        f"Vectorscan Benchmark Report ({report.get('schema_version')})",
        "",
        "Corpus                  Threads  Rust MiB/s  VS MiB/s  Speedup  Findings (R/VS)  HGU",
        "----------------------  -------  ----------  --------  -------  ---------------  ---",
    ]
    for run in report.get("runs") or []:
        rust = run.get("pure_rust") or {}
        vs = run.get("vectorscan") or {}
        r_find = str(rust["findings"]) if _is_exact_int(rust.get("findings")) else "n/a"
        v_find = str(vs["findings"]) if _is_exact_int(vs.get("findings")) else "n/a"
        hgu_s = str(vs["hybrid_gave_up_count"]) if _is_exact_int(vs.get("hybrid_gave_up_count")) else "n/a"
        lines.append(
            f"{str(run.get('corpus') or ''):22s}  {int(run.get('threads') or 0):7d}  "
            f"{float(rust.get('throughput_mib_s') or 0.0):10.2f}  "
            f"{float(vs.get('throughput_mib_s') or 0.0):8.2f}  "
            f"{float(run.get('speedup_ratio') or 0.0):6.2f}x  "
            f"{r_find:>6s} / {v_find:<6s}  "
            f"{hgu_s:>3s}"
        )
    gates = report.get("gates") or {}
    lines.extend(["", "Gates:"])
    for key, val in gates.items():
        lines.append(f"  - {key}: {val}")
    return "\n".join(lines) + "\n"


def _default_angryscan_bin() -> Path:
    for cand in DEFAULT_BIN_CANDIDATES:
        if cand.exists():
            return cand
    return DEFAULT_BIN_CANDIDATES[0]


def _parse_corpora(items: Sequence[str]) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Expected --corpus '<name>=<path>', got {item!r}")
        name, raw_path = item.split("=", 1)
        name = name.strip()
        raw_path = raw_path.strip()
        if not name or not raw_path:
            raise ValueError(f"Invalid --corpus specification: {item!r}")
        out[name] = Path(raw_path)
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run reproducible paired pure-Rust vs Vectorscan `angryscan pack bench --format json` benchmarks."
    )
    parser.add_argument(
        "--angryscan-bin",
        type=Path,
        default=_default_angryscan_bin(),
        help="Path to angryscan CLI binary.",
    )
    parser.add_argument(
        "--packs",
        nargs="+",
        type=Path,
        required=True,
        help="Detector pack .adspack file(s) or directory containing *.adspack.",
    )
    parser.add_argument(
        "--pubkey",
        action="append",
        default=[],
        help="Pack Ed25519 verifying key path or hex (repeatable).",
    )
    parser.add_argument(
        "--plugin-dir",
        action="append",
        default=[],
        help="Engine plugin directory or .adsbundle path (repeatable).",
    )
    parser.add_argument(
        "--plugin-pubkey",
        action="append",
        default=[],
        help="Plugin Ed25519 verifying key path or hex (repeatable).",
    )
    parser.add_argument(
        "--corpus",
        action="append",
        default=[],
        help="Named corpus as '<name>=<path>' (JSONL file, JSONL directory, or raw text file; repeatable).",
    )
    parser.add_argument(
        "--include-clean-32mib",
        dest="include_clean_32mib",
        action="store_true",
        default=True,
        help="Include deterministic synthetic clean_32mib payload (default: enabled).",
    )
    parser.add_argument(
        "--no-clean-32mib",
        dest="include_clean_32mib",
        action="store_false",
        help="Disable synthetic clean_32mib payload.",
    )
    parser.add_argument(
        "--clean-bytes",
        type=int,
        default=DEFAULT_CLEAN_BYTES,
        help=f"Size in bytes of synthetic clean_32mib payload (default: {DEFAULT_CLEAN_BYTES}).",
    )
    parser.add_argument(
        "--threads",
        nargs="+",
        type=int,
        default=list(DEFAULT_THREADS),
        help="Thread counts to benchmark (default: 1 4).",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"Measured benchmark iterations per run, must be >= 5 (default: {DEFAULT_ITERATIONS}).",
    )
    parser.add_argument(
        "--stripe-bytes",
        type=int,
        default=DEFAULT_STRIPE_BYTES,
        help=f"Stripe size in bytes for pack bench (default: {DEFAULT_STRIPE_BYTES}).",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Optional path to write sanitized JSON benchmark report.",
    )
    parser.add_argument(
        "--enforce-gates",
        action="store_true",
        help="Return exit code 1 if any applicable benchmark gate fails.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Stdout output format (default: text).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        corpora = _parse_corpora(args.corpus)
        report = run_vectorscan_benchmarks(
            angryscan_bin=args.angryscan_bin,
            packs=args.packs,
            pubkeys=args.pubkey,
            plugin_dirs=args.plugin_dir,
            plugin_pubkeys=args.plugin_pubkey,
            corpora=corpora,
            include_clean_32mib=args.include_clean_32mib,
            clean_bytes=args.clean_bytes,
            threads_list=args.threads,
            iterations=args.iterations,
            stripe_bytes=args.stripe_bytes,
        )
    except (FileNotFoundError, ValueError, OSError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(format_text_report(report))

    if args.enforce_gates and not (report.get("gates") or {}).get("all_passed"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
