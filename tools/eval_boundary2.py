#!/usr/bin/env python3
"""Boundary 2 paired format-parity & external binary evaluation runner (pure Python 3 stdlib)."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))
if str(REPO_ROOT / "generators") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "generators"))

from _metrics import (  # noqa: E402
    DEFAULT_ANGRYSCAN_ROOT,
    DEFAULT_REGISTRY_PATH,
    EphemeralHmacRedactor,
    PrivacyPolicyError,
    cluster_block_bootstrap_multi_ci,
    collect_provenance_metadata,
    compute_micro_macro,
    prf,
    prf_dict,
    wilson_ci,
)
from bench_vectorscan import sanitize_vectorscan_payload  # noqa: E402
from eval_boundary1 import (  # noqa: E402
    ADS_PROFILE_BALANCED,
    ADS_PROFILE_HIGH_RECALL,
    DEFAULT_PACKS_PATH,
    DEFAULT_PUBKEY_PATH,
    AngryscanCapi,
    ScanFinding,
    _resolve_default_lib,
)

try:
    from gen_documents_v2 import BUILTIN_EXTRACTOR_IDS, FORMAT_REGISTRY  # noqa: E402
except ImportError:
    FORMAT_REGISTRY = {}
    BUILTIN_EXTRACTOR_IDS = frozenset()

DEFAULT_DOCUMENTS_V2_DIR = REPO_ROOT / ".cache" / "documents_v2"
DEFAULT_BIN_CANDIDATES: tuple[Path, ...] = (
    DEFAULT_ANGRYSCAN_ROOT / "target" / "release" / "angryscan",
    DEFAULT_ANGRYSCAN_ROOT / "target" / "debug" / "angryscan",
)
DEFAULT_BOOTSTRAP_B = 1000
DEFAULT_SEED = 20250404

CLI_PROFILES: tuple[tuple[str, str, int], ...] = (
    ("balanced", "balanced", ADS_PROFILE_BALANCED),
    ("high_recall", "high_recall", ADS_PROFILE_HIGH_RECALL),
)

PER_FILE_CONTROL_FORMATS: frozenset[str] = frozenset({"ole2", "pdf_complex", "pdf_scanned"})
STRUCTURED_TABLE_FORMATS: frozenset[str] = frozenset(
    {"csv", "tsv", "xlsx", "ods", "json", "jsonl", "yaml", "xml", "html", "sqlite", "parquet", "xls"}
)
STRUCTURED_CONFIG_FORMATS: frozenset[str] = frozenset({"json", "jsonl", "yaml", "xml"})

SUPPORT_TIERS: tuple[str, ...] = ("builtin", "official_plugins", "future_plugin_ocr")
NEW_BUILTIN_REVEAL_FORMATS: tuple[str, ...] = ("eml", "mbox", "rtf", "7z")
OFFICIAL_PLUGIN_REVEAL_FORMATS: tuple[str, ...] = (
    "pdf_complex",
    "sqlite",
    "parquet",
    "ole2",
    "xls",
    "doc",
    "rar",
    "ppt",
    "msg",
)

EXPECTED_22_BUILTIN_EXTRACTORS: frozenset[str] = frozenset(
    {
        "builtin.text",
        "builtin.csv",
        "builtin.json",
        "builtin.yaml",
        "builtin.xml",
        "builtin.html",
        "builtin.zip",
        "builtin.tar",
        "builtin.gzip",
        "builtin.zstd",
        "builtin.bzip2",
        "builtin.xlsx",
        "builtin.docx",
        "builtin.pptx",
        "builtin.ods",
        "builtin.odt",
        "builtin.odp",
        "builtin.pdf.fast",
        "builtin.eml",
        "builtin.mbox",
        "builtin.rtf",
        "builtin.sevenz",
    }
)

REVEAL_MAX_LOCATORS_PER_OBJECT = 100_000
REVEAL_SUBSET_MAX_OBJECTS = 5

FORBIDDEN_SYNTHETIC_PATH_PARTS: frozenset[str] = frozenset({"tier_a", "tier_b", "tier_c", "local_corpus", "byod"})
_FORBIDDEN_SYNTHETIC_RE = re.compile(r"(?:^|[._-])(tier_a|tier_b|tier_c|local_corpus|byod)(?:$|[._-])")

_LOCATOR_BYTE_RANGE_RE = re.compile(r"^bytes \d+\.\.\d+$")
_LOCATOR_UTF8_SPAN_RE = re.compile(r"^utf8 \d+\.\.\d+$")
_LOCATOR_ARCHIVE_ENTRY_RE = re.compile(r"^entry:.+$")
_LOCATOR_PAGE_RE = re.compile(r"^page:\d+$")
_LOCATOR_SPREADSHEET_CELL_RE = re.compile(r"^.+!R\d+C\d+$")
_LOCATOR_JSON_PATH_RE = re.compile(r"^json:.+$")
_LOCATOR_DB_CELL_RE = re.compile(r"^[^#]+\.[^#]+#[0-9a-fA-F]{8}$")
_LOCATOR_DB_RECORD_RE = re.compile(r"^[^#]+\.[^#]+#.+$")

MIB_BYTES = 1_048_576.0


@dataclass(frozen=True)
class CliResult:
    """Minimal subprocess result interface for real and mocked angryscan CLI invocations."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


CliRunner = Callable[[list[str]], CliResult]
RecordScanner = Callable[[Sequence[tuple[str, str]], str], list[ScanFinding]]


def _resolve_default_bin() -> Path:
    for cand in DEFAULT_BIN_CANDIDATES:
        if cand.is_file():
            return cand
    return DEFAULT_BIN_CANDIDATES[1]


def _default_cli_runner(cmd: list[str]) -> CliResult:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return CliResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def _chmod_0700(path: Path) -> None:
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _write_private_text(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _touch_private_file(path: Path) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _normalize_skipped_by_reason(raw: Any) -> dict[str, int]:
    """Normalize low-cardinality `skipped_by_reason` map from angryscan `--json` summary."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, int] = {}
    for k, v in sorted(raw.items()):
        if isinstance(k, str) and k:
            try:
                out[k] = int(v)
            except (TypeError, ValueError):
                continue
    return out


def _summarize_object_telemetry(telemetry_path: Path) -> dict[str, Any]:
    """Aggregate low-cardinality object telemetry without retaining `source_uri` or `error_message`."""
    total_objects = 0
    total_bytes = 0
    total_occurrences = 0
    by_status: Counter[str] = Counter()
    by_format: Counter[str] = Counter()
    by_skip_reason: Counter[str] = Counter()
    by_error_kind: Counter[str] = Counter()

    if telemetry_path.is_file():
        with telemetry_path.open("r", encoding="utf-8") as fh:
            for raw_line in fh:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                row = json.loads(stripped)
                if not isinstance(row, dict):
                    continue
                total_objects += 1
                total_bytes += _int_or(row, "total_bytes", 0)
                total_occurrences += _int_or(row, "occurrence_count", 0)
                status = row.get("status")
                if isinstance(status, str) and status:
                    by_status[status] += 1
                fmt = row.get("format")
                if isinstance(fmt, str) and fmt:
                    by_format[fmt] += 1
                skip_reason = row.get("skip_reason")
                if isinstance(skip_reason, str) and skip_reason:
                    by_skip_reason[skip_reason] += 1
                error_kind = row.get("error_kind")
                if isinstance(error_kind, str) and error_kind:
                    by_error_kind[error_kind] += 1

    return {
        "total_objects": total_objects,
        "total_bytes": total_bytes,
        "total_occurrences": total_occurrences,
        "by_status": dict(sorted(by_status.items())),
        "by_format": dict(sorted(by_format.items())),
        "by_skip_reason": dict(sorted(by_skip_reason.items())),
        "by_error_kind": dict(sorted(by_error_kind.items())),
    }


def create_temp_workspace(ws_dir: Path) -> tuple[Path, Path]:
    """Create an isolated temporary angryscan workspace with a 0600 hex key_file."""
    ws_dir.mkdir(parents=True, exist_ok=True)
    _chmod_0700(ws_dir)
    keys_dir = ws_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    _chmod_0700(keys_dir)

    key_path = keys_dir / "master.key"
    _write_private_text(key_path, secrets.token_hex(32) + "\n")

    config_path = ws_dir / "config.toml"
    key_path_toml = json.dumps(str(key_path.resolve()))
    config_toml = (
        "schema_version = 1\n"
        f'key_provider = {{ mode = "key_file", path = {key_path_toml} }}\n'
    )
    _write_private_text(config_path, config_toml)
    return config_path, key_path


def build_profile_toml(profile_id: str, scan_profile: str, *, include_raw_values: bool) -> str:
    """Render a strict ScanProfileConfig TOML (`schema_version = 1`)."""
    raw_flag = "true" if include_raw_values else "false"
    return (
        "schema_version = 1\n"
        f'id = "{profile_id}"\n'
        f'scan_profile = "{scan_profile}"\n'
        'read_plan = "full"\n'
        f"include_raw_values = {raw_flag}\n"
    )


def _check_synthetic_path_guard(path: Path, *, label: str) -> None:
    candidates = [path.absolute()]
    try:
        candidates.append(path.resolve())
    except (OSError, RuntimeError) as exc:
        raise PrivacyPolicyError(f"Unresolvable path in synthetic mode ({label}): {str(path)!r}: {exc}") from exc

    for candidate in candidates:
        for part in candidate.parts:
            pl = part.lower()
            if pl in FORBIDDEN_SYNTHETIC_PATH_PARTS or _FORBIDDEN_SYNTHETIC_RE.search(pl):
                raise PrivacyPolicyError(
                    f"Refusing Tier A/B/C path in synthetic mode ({label}): {str(path)!r}"
                )


def _validate_synthetic_manifest_subpath(
    documents_dir: Path,
    docs_resolved: Path,
    rel_str: str,
    *,
    label: str,
) -> Path:
    """Ensure manifest subpaths stay strictly inside `documents_dir` and never target Tier A/B/C."""
    rel_p = Path(rel_str)
    if rel_p.is_absolute():
        raise PrivacyPolicyError(f"Refusing absolute path in synthetic manifest ({label}): {rel_str!r}")
    joined = documents_dir / rel_p
    _check_synthetic_path_guard(joined, label=label)
    try:
        resolved = joined.resolve()
    except (OSError, RuntimeError) as exc:
        raise PrivacyPolicyError(f"Unresolvable path in synthetic manifest ({label}): {rel_str!r}: {exc}") from exc
    if resolved == docs_resolved or not resolved.is_relative_to(docs_resolved):
        raise PrivacyPolicyError(
            f"Refusing path escaping synthetic documents_dir ({label}): {rel_str!r} -> {str(resolved)!r}"
        )
    return joined


def _file_uri_to_path_str(source_uri: str) -> str:
    if source_uri.startswith("file://"):
        rest = source_uri[len("file://") :]
        if rest.startswith("localhost/"):
            rest = rest[len("localhost") :]
        if len(rest) >= 3 and rest[0] == "/" and rest[1].isalpha() and rest[2] == ":":
            return rest[1:]
        return rest
    return source_uri


def resolve_source_uri_to_rel_path(source_uri: str, base_dir: Path) -> str:
    """Resolve an ExportFindingDto `source_uri` to a POSIX path relative to `base_dir`."""
    raw_path_str = _file_uri_to_path_str(source_uri)
    base_abs = base_dir.absolute()
    base_res = base_dir.resolve()

    candidates = [raw_path_str]
    unquoted = unquote(raw_path_str)
    if unquoted != raw_path_str:
        candidates.append(unquoted)

    for cand in candidates:
        p = Path(cand)
        if not p.is_absolute():
            return p.as_posix().lstrip("./")
        for base in (base_abs, base_res):
            try:
                return p.relative_to(base).as_posix()
            except ValueError:
                pass
            try:
                return p.resolve().relative_to(base).as_posix()
            except (ValueError, OSError):
                pass
    return Path(raw_path_str).as_posix()


def classify_locator_segment(segment: str) -> str:
    """Classify a single `format_locator` segment string from crates/ads-export/src/format_util.rs."""
    seg = segment.strip()
    if not seg:
        return "empty"
    if _LOCATOR_BYTE_RANGE_RE.match(seg):
        return "file_byte_range"
    if _LOCATOR_UTF8_SPAN_RE.match(seg):
        return "utf8_span"
    if _LOCATOR_ARCHIVE_ENTRY_RE.match(seg):
        return "archive_entry"
    if _LOCATOR_PAGE_RE.match(seg):
        return "document_page"
    if _LOCATOR_SPREADSHEET_CELL_RE.match(seg):
        return "spreadsheet_cell"
    if _LOCATOR_JSON_PATH_RE.match(seg):
        return "json_path"
    if _LOCATOR_DB_CELL_RE.match(seg):
        return "db_cell"
    if _LOCATOR_DB_RECORD_RE.match(seg):
        return "db_record"
    return "unrecognized"


class _LocatorStats:
    """Tracks ExportFindingDto Locator presence, validity, and segment kinds."""

    def __init__(self) -> None:
        self.total_findings = 0
        self.valid_locator_count = 0
        self.missing_or_empty_count = 0
        self.unrecognized_count = 0
        self.segment_kind_counts: Counter[str] = Counter()
        self.by_format: dict[str, dict[str, Any]] = {}

    def record(self, fmt: str, locator: Any) -> None:
        self.total_findings += 1
        fmt_bucket = self.by_format.setdefault(
            fmt,
            {
                "total_findings": 0,
                "valid_locator_count": 0,
                "missing_or_empty_count": 0,
                "unrecognized_count": 0,
                "segment_kinds": Counter(),
            },
        )
        fmt_bucket["total_findings"] += 1

        if not isinstance(locator, str) or not locator.strip():
            self.missing_or_empty_count += 1
            fmt_bucket["missing_or_empty_count"] += 1
            return

        parts = [p.strip() for p in locator.split(" > ")]
        kinds = [classify_locator_segment(p) for p in parts]
        if any(k in ("empty", "unrecognized") for k in kinds):
            self.unrecognized_count += 1
            fmt_bucket["unrecognized_count"] += 1
        else:
            self.valid_locator_count += 1
            fmt_bucket["valid_locator_count"] += 1

        for k in kinds:
            self.segment_kind_counts[k] += 1
            fmt_bucket["segment_kinds"][k] += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_findings": self.total_findings,
            "valid_locator_count": self.valid_locator_count,
            "missing_or_empty_count": self.missing_or_empty_count,
            "unrecognized_count": self.unrecognized_count,
            "segment_kind_counts": dict(sorted(self.segment_kind_counts.items())),
            "by_format": {
                fmt: {
                    "total_findings": b["total_findings"],
                    "valid_locator_count": b["valid_locator_count"],
                    "missing_or_empty_count": b["missing_or_empty_count"],
                    "unrecognized_count": b["unrecognized_count"],
                    "segment_kinds": dict(sorted(b["segment_kinds"].items())),
                }
                for fmt, b in sorted(self.by_format.items())
            },
        }


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{line_no}: JSONL line must be a JSON object")
            rows.append(obj)
    return rows


def _parse_json_stdout(stdout: str) -> dict[str, Any] | None:
    text = stdout.strip()
    if not text:
        return None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _int_or(mapping: dict[str, Any], key: str, fallback: int) -> int:
    val = mapping.get(key)
    return int(val) if val is not None else fallback


def _float_or(mapping: dict[str, Any], key: str, fallback: float) -> float:
    val = mapping.get(key)
    return float(val) if val is not None else fallback


def _resolve_baseline_kind(entry: dict[str, Any]) -> str:
    raw = str(entry.get("baseline_kind") or "").strip()
    if raw in ("txt", "canonical_record", "txt_rendered"):
        return raw
    archetype = str(entry.get("archetype") or "prose")
    fmt = str(entry.get("format") or "")
    inner_fmt = str(entry.get("inner_format") or "")
    b_rel = str(entry.get("baseline_rel_path") or "")
    if b_rel.endswith(".records.jsonl"):
        return "canonical_record"
    if archetype == "prose":
        return "txt"
    if archetype in ("tables_with_headers", "tables_headerless"):
        if inner_fmt in STRUCTURED_TABLE_FORMATS or fmt in STRUCTURED_TABLE_FORMATS:
            return "canonical_record"
        return "txt_rendered"
    if archetype == "configs_logs":
        if inner_fmt in STRUCTURED_CONFIG_FORMATS or fmt in STRUCTURED_CONFIG_FORMATS:
            return "canonical_record"
        return "txt"
    return "txt"


def _resolve_support_tier(entry: dict[str, Any]) -> str:
    tier = entry.get("support_tier")
    if tier in SUPPORT_TIERS:
        return str(tier)
    fmt = str(entry.get("format") or "")
    spec = FORMAT_REGISTRY.get(fmt)
    if spec is not None and spec.support_tier in SUPPORT_TIERS:
        return spec.support_tier
    return "future_plugin_ocr"


@dataclass
class _B2ClusterStats:
    """Per-cluster sufficient statistics for Boundary 2 Cluster Block-Bootstrap."""

    group_id: str
    per_detector: dict[str, list[int]] = field(default_factory=dict)
    total_tp: int = 0
    total_fp: int = 0
    total_fn: int = 0
    raw_file_bytes: int = 0
    canonical_utf8_bytes: int = 0
    total_docs: int = 0
    clean_docs_total: int = 0
    clean_docs_with_fp: int = 0

    def add_doc(
        self,
        *,
        det_counts: dict[str, tuple[int, int, int]],
        raw_bytes: int,
        canon_bytes: int,
        is_clean: bool,
        doc_fp: int,
    ) -> None:
        self.total_docs += 1
        self.raw_file_bytes += raw_bytes
        self.canonical_utf8_bytes += canon_bytes
        if is_clean:
            self.clean_docs_total += 1
            if doc_fp > 0:
                self.clean_docs_with_fp += 1
        for det_key, (tp, fp, fn) in det_counts.items():
            b = self.per_detector.get(det_key)
            if b is None:
                self.per_detector[det_key] = [tp, fp, fn]
            else:
                b[0] += tp
                b[1] += fp
                b[2] += fn
            self.total_tp += tp
            self.total_fp += fp
            self.total_fn += fn


def _b2_micro_metric(metric: str) -> Callable[[Sequence[_B2ClusterStats]], float | None]:
    def _fn(sampled: Sequence[_B2ClusterStats]) -> float | None:
        tp = sum(c.total_tp for c in sampled)
        fp = sum(c.total_fp for c in sampled)
        fn = sum(c.total_fn for c in sampled)
        if tp + fn == 0:
            return None
        p, r, f1 = prf(tp, fp, fn)
        if metric == "precision":
            return p
        if metric == "recall":
            return r
        return f1

    return _fn


def _b2_macro_f1_indexed(
    n_min: int,
    n_dets: int,
    det_rows_by_cluster: dict[int, list[tuple[int, int, int, int]]],
) -> Callable[[Sequence[_B2ClusterStats]], float | None]:
    def _fn(sampled: Sequence[_B2ClusterStats]) -> float | None:
        tps = [0] * n_dets
        fps = [0] * n_dets
        fns = [0] * n_dets
        for cl in sampled:
            for d_idx, tp, fp, fn in det_rows_by_cluster[id(cl)]:
                tps[d_idx] += tp
                fps[d_idx] += fp
                fns[d_idx] += fn
        f1_sum = 0.0
        f1_cnt = 0
        for d_idx in range(n_dets):
            tp = tps[d_idx]
            fn = fns[d_idx]
            if tp + fn >= n_min:
                f1_sum += prf(tp, fps[d_idx], fn)[2]
                f1_cnt += 1
        if f1_cnt == 0:
            return None
        return f1_sum / f1_cnt

    return _fn


def _b2_noise_metric(metric: str) -> Callable[[Sequence[_B2ClusterStats]], float | None]:
    def _fn(sampled: Sequence[_B2ClusterStats]) -> float | None:
        if metric == "fp_per_raw_file_mib":
            rb = sum(c.raw_file_bytes for c in sampled)
            return ((sum(c.total_fp for c in sampled) * MIB_BYTES) / rb) if rb > 0 else None
        if metric == "fp_per_canonical_utf8_mib":
            cb = sum(c.canonical_utf8_bytes for c in sampled)
            return ((sum(c.total_fp for c in sampled) * MIB_BYTES) / cb) if cb > 0 else None
        if metric == "fp_per_1000_docs":
            td = sum(c.total_docs for c in sampled)
            return ((sum(c.total_fp for c in sampled) * 1000.0) / td) if td > 0 else None
        if metric == "clean_doc_fp_rate":
            cd = sum(c.clean_docs_total for c in sampled)
            return (sum(c.clean_docs_with_fp for c in sampled) / cd) if cd > 0 else None
        return None

    return _fn


def _compute_dual_noise(
    *,
    fp: int,
    raw_file_bytes: int,
    canonical_utf8_bytes: int,
    total_docs: int,
    clean_docs_total: int,
    clean_docs_with_fp: int,
    clean_fp: int,
    clean_raw_file_bytes: int,
    clean_canonical_utf8_bytes: int,
    clusters: Sequence[_B2ClusterStats] | None = None,
    is_clustered: bool = False,
    bootstrap_b: int = DEFAULT_BOOTSTRAP_B,
    seed: int = DEFAULT_SEED,
    include_cis: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "fp": fp,
        "total_docs": total_docs,
        "raw_file_bytes": raw_file_bytes,
        "raw_file_mib": round(raw_file_bytes / MIB_BYTES, 6) if raw_file_bytes > 0 else 0.0,
        "canonical_utf8_bytes": canonical_utf8_bytes,
        "canonical_utf8_mib": round(canonical_utf8_bytes / MIB_BYTES, 6) if canonical_utf8_bytes > 0 else 0.0,
        "fp_per_raw_file_mib": round((fp * MIB_BYTES) / raw_file_bytes, 6) if raw_file_bytes > 0 else None,
        "fp_per_canonical_utf8_mib": (
            round((fp * MIB_BYTES) / canonical_utf8_bytes, 6) if canonical_utf8_bytes > 0 else None
        ),
        "fp_per_1000_docs": round((fp * 1000.0) / total_docs, 6) if total_docs > 0 else None,
        "clean_docs_total": clean_docs_total,
        "clean_docs_with_fp": clean_docs_with_fp,
        "clean_doc_fp_rate": round(clean_docs_with_fp / clean_docs_total, 6) if clean_docs_total > 0 else None,
        "clean_fp": clean_fp,
        "clean_fp_per_raw_file_mib": (
            round((clean_fp * MIB_BYTES) / clean_raw_file_bytes, 6) if clean_raw_file_bytes > 0 else None
        ),
        "clean_fp_per_canonical_utf8_mib": (
            round((clean_fp * MIB_BYTES) / clean_canonical_utf8_bytes, 6)
            if clean_canonical_utf8_bytes > 0
            else None
        ),
    }
    if include_cis:
        cluster_seq = list(clusters or ())
        out["bootstrap_ci"] = cluster_block_bootstrap_multi_ci(
            cluster_seq,
            {
                "fp_per_raw_file_mib": _b2_noise_metric("fp_per_raw_file_mib"),
                "fp_per_canonical_utf8_mib": _b2_noise_metric("fp_per_canonical_utf8_mib"),
                "fp_per_1000_docs": _b2_noise_metric("fp_per_1000_docs"),
                "clean_doc_fp_rate": _b2_noise_metric("clean_doc_fp_rate"),
            },
            n_bootstrap=bootstrap_b,
            seed=seed + 10,
        )
        if not is_clustered and clean_docs_total > 0:
            out["wilson_ci"] = {
                "clean_doc_fp_rate": wilson_ci(
                    clean_docs_with_fp,
                    clean_docs_total,
                    metric_name="clean_doc_fp_rate",
                    clustered=False,
                )
            }
        else:
            out["wilson_ci"] = None
    return out


def _match_expected_by_value(
    expected_values: Sequence[dict[str, Any]],
    findings: Sequence[dict[str, Any]],
) -> tuple[list[bool], list[bool]]:
    matched_exp = [False] * len(expected_values)
    matched_find = [False] * len(findings)
    for j, finding in enumerate(findings):
        f_det = str(finding.get("detector_key") or "")
        f_val = finding.get("raw_value")
        if not isinstance(f_val, str):
            continue
        for i, exp in enumerate(expected_values):
            if matched_exp[i]:
                continue
            if exp.get("detector_key") == f_det and exp.get("value") == f_val:
                matched_exp[i] = True
                matched_find[j] = True
                break
    return matched_exp, matched_find


def _match_record_findings(
    expected: Sequence[dict[str, Any]],
    findings: Sequence[ScanFinding],
    fields: Sequence[tuple[str, str]],
) -> tuple[int, int, int]:
    """1:1 match of ads_scan_record_ex findings against canonical record expected spans."""
    matched_exp = [False] * len(expected)
    matched_find = [False] * len(findings)

    for j, f in enumerate(findings):
        for i, exp in enumerate(expected):
            if matched_exp[i]:
                continue
            if (
                exp.get("detector_key") == f.detector_key
                and exp.get("field_index") == f.field_index
                and exp.get("start") == f.start
                and exp.get("end") == f.end
            ):
                matched_exp[i] = True
                matched_find[j] = True
                break

    for j, f in enumerate(findings):
        if matched_find[j] or f.field_index is None or f.field_index >= len(fields):
            continue
        val_bytes = fields[f.field_index][1].encode("utf-8")
        if f.start < 0 or f.end > len(val_bytes) or f.start >= f.end:
            continue
        slice_str = val_bytes[f.start : f.end].decode("utf-8", errors="replace")
        for i, exp in enumerate(expected):
            if matched_exp[i]:
                continue
            if (
                exp.get("detector_key") == f.detector_key
                and exp.get("field_index") == f.field_index
                and exp.get("value") == slice_str
            ):
                matched_exp[i] = True
                matched_find[j] = True
                break

    tp = sum(1 for m in matched_exp if m)
    fp = sum(1 for m in matched_find if not m)
    fn = len(expected) - tp
    return tp, fp, fn


def _evaluate_canonical_record_baseline(
    baseline_path: Path,
    *,
    headerless: bool,
    profile_name: str,
    record_scanner: RecordScanner,
) -> tuple[int, int, int]:
    rows = _load_jsonl(baseline_path)
    total_tp = 0
    total_fp = 0
    total_fn = 0
    for row in rows:
        raw_fields = row.get("fields") or []
        fields: list[tuple[str, str]] = [
            ("" if headerless else str(fld.get("name") or ""), str(fld.get("value") or ""))
            for fld in raw_fields
        ]
        expected = row.get("expected") or []
        findings = record_scanner(fields, profile_name)
        tp, fp, fn = _match_record_findings(expected, findings, fields)
        total_tp += tp
        total_fp += fp
        total_fn += fn
    return total_tp, total_fp, total_fn


def _compute_scan_targets(documents_dir: Path, generated_entries: Sequence[dict[str, Any]]) -> list[Path]:
    """Select paths covering all generated entries without scanning manifest.jsonl or baselines/."""
    by_top: dict[str, list[Path]] = defaultdict(list)
    root_files: list[Path] = []
    for entry in generated_entries:
        rel_p = Path(entry["rel_path"])
        if len(rel_p.parts) == 1:
            root_files.append(documents_dir / rel_p)
        else:
            by_top[rel_p.parts[0]].append(documents_dir / rel_p)

    targets: list[Path] = []
    for top_name in sorted(by_top):
        top_dir = documents_dir / top_name
        if top_name in ("baselines", "manifest.jsonl"):
            targets.extend(sorted(by_top[top_name]))
            continue
        actual_files = {p.resolve() for p in top_dir.rglob("*") if p.is_file()}
        expected_files = {p.resolve() for p in by_top[top_name]}
        if actual_files == expected_files:
            targets.append(top_dir)
        else:
            targets.extend(sorted(by_top[top_name]))
    targets.extend(sorted(root_files))
    return targets


def _run_cli_checked(cli_runner: CliRunner, cmd: list[str], *, context: str) -> CliResult:
    res = cli_runner(cmd)
    if res.returncode != 0:
        raise RuntimeError(f"{context} failed (exit={res.returncode}): {res.stderr.strip()}")
    return res


def _resolve_plugin_bundles(plugin_dir: Path | Sequence[Path] | None) -> list[Path]:
    """Resolve repeatable `--plugin-dir` (directory of `*.adsbundle` or `.adsbundle` file) to bundle paths."""
    if plugin_dir is None:
        return []
    raw_dirs: Sequence[Path] = (plugin_dir,) if isinstance(plugin_dir, (Path, str)) else plugin_dir
    resolved_bundles: list[Path] = []
    seen: set[Path] = set()
    for item in raw_dirs:
        p = Path(item)
        if p.is_file():
            key = p.resolve()
            if key not in seen:
                seen.add(key)
                resolved_bundles.append(p)
        elif p.is_dir():
            bundles = sorted(b for b in p.glob("*.adsbundle") if b.is_file())
            if not bundles:
                raise FileNotFoundError(f"No *.adsbundle files found in plugin directory: {p}")
            for b in bundles:
                key = b.resolve()
                if key not in seen:
                    seen.add(key)
                    resolved_bundles.append(b)
        else:
            raise FileNotFoundError(f"Plugin path not found: {p}")
    return resolved_bundles


def _normalize_plugin_pubkeys(plugin_pubkey: str | Path | Sequence[str | Path] | None) -> list[str]:
    """Normalize single or repeatable `--plugin-pubkey` values into non-empty strings."""
    if plugin_pubkey is None:
        return []
    items: Sequence[str | Path] = (
        (plugin_pubkey,) if isinstance(plugin_pubkey, (str, Path)) else plugin_pubkey
    )
    out: list[str] = []
    for pk in items:
        s = str(pk).strip()
        if s:
            out.append(s)
    return out


def parse_plugin_configs(raw_configs: Sequence[str] | None) -> dict[str, dict[str, Any]]:
    """Parse repeatable `--plugin-config <plugin_id>=<json>` arguments into `{plugin_id: dict}`."""
    parsed: dict[str, dict[str, Any]] = {}
    for raw in raw_configs or ():
        if "=" not in raw:
            raise ValueError(f"Invalid --plugin-config {raw!r}: expected <plugin_id>=<json>")
        plugin_id, json_str = raw.split("=", 1)
        plugin_id = plugin_id.strip()
        if not plugin_id:
            raise ValueError(f"Invalid --plugin-config {raw!r}: empty plugin_id")
        try:
            val = json.loads(json_str)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in --plugin-config for {plugin_id!r}: {exc}") from exc
        if not isinstance(val, dict):
            raise ValueError(f"Invalid --plugin-config for {plugin_id!r}: JSON root must be an object")
        existing = parsed.get(plugin_id)
        if existing is None:
            parsed[plugin_id] = dict(val)
        else:
            existing.update(val)
    return parsed


def _flatten_plugin_config_sets(cfg: dict[str, Any], prefix: str = "") -> list[str]:
    pairs: list[str] = []
    for key in sorted(cfg):
        val = cfg[key]
        full_key = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(val, dict):
            pairs.extend(_flatten_plugin_config_sets(val, prefix=full_key))
        elif isinstance(val, bool):
            pairs.append(f"{full_key}={'true' if val else 'false'}")
        elif isinstance(val, (int, float)):
            pairs.append(f"{full_key}={val}")
        elif isinstance(val, str):
            pairs.append(f"{full_key}={val}")
        else:
            pairs.append(f"{full_key}={json.dumps(val, ensure_ascii=False)}")
    return pairs


def _apply_plugin_configs_in_workspace(
    *,
    angryscan_bin: Path,
    ws_dir: Path,
    plugin_configs: dict[str, dict[str, Any]],
    cli_runner: CliRunner,
) -> None:
    """Apply parsed plugin configs into `<ws_dir>/plugins/config/<id>.toml` via `angryscan plugin config`."""
    for plugin_id in sorted(plugin_configs):
        set_pairs = _flatten_plugin_config_sets(plugin_configs[plugin_id])
        if not set_pairs:
            continue
        cmd = [
            str(angryscan_bin),
            "--workspace",
            str(ws_dir),
            "plugin",
            "config",
            plugin_id,
        ]
        for pair in set_pairs:
            cmd.extend(["--set", pair])
        _run_cli_checked(cli_runner, cmd, context=f"angryscan plugin config ({plugin_id})")


def _install_plugins_in_workspace(
    *,
    angryscan_bin: Path,
    ws_dir: Path,
    bundles: Sequence[Path],
    plugin_pubkey: str | Path | Sequence[str | Path] | None,
    cli_runner: CliRunner,
    plugin_configs: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Install and enable `.adsbundle` packages into a temporary workspace via `angryscan plugin install`."""
    installed_names: list[str] = []
    pubkeys = _normalize_plugin_pubkeys(plugin_pubkey)
    for bundle in bundles:
        cmd = [
            str(angryscan_bin),
            "--workspace",
            str(ws_dir),
            "plugin",
            "install",
            str(bundle),
        ]
        if pubkeys:
            for pk in pubkeys:
                cmd.extend(["--pubkey", pk])
            cmd.append("--trust")
        cmd.append("--enable")
        _run_cli_checked(cli_runner, cmd, context=f"angryscan plugin install ({bundle.name})")
        installed_names.append(bundle.name)
    if plugin_configs:
        _apply_plugin_configs_in_workspace(
            angryscan_bin=angryscan_bin,
            ws_dir=ws_dir,
            plugin_configs=plugin_configs,
            cli_runner=cli_runner,
        )
    return installed_names


def _select_reveal_subset(
    *,
    generated_entries: Sequence[dict[str, Any]],
    skipped_rel_paths: set[str],
    findings_by_rel: dict[str, list[dict[str, Any]]] | None,
    plugins_enabled: bool,
) -> list[dict[str, Any]]:
    """Select a stratified reveal subset across classic builtin, new M3a builtin, and official_plugins."""
    eligible: list[dict[str, Any]] = []
    for e in generated_entries:
        rel = Path(e["rel_path"]).as_posix()
        if e.get("is_clean_noise", False):
            continue
        if rel in skipped_rel_paths:
            continue
        exp_len = len(e.get("expected_values") or [])
        if not (0 < exp_len < REVEAL_MAX_LOCATORS_PER_OBJECT):
            continue
        eligible.append(e)

    def _has_findings(entry: dict[str, Any]) -> bool:
        if findings_by_rel is None:
            return True
        rel = Path(entry["rel_path"]).as_posix()
        return len(findings_by_rel.get(rel, [])) > 0

    selected: list[dict[str, Any]] = []
    selected_rels: set[str] = set()

    def _pick_first(pred: Callable[[dict[str, Any]], bool], *, require_findings: bool = False) -> bool:
        # Prefer entries that actually produced findings when findings_by_rel is known.
        for require_hit in (True, False):
            if require_findings and not require_hit:
                break
            for entry in eligible:
                rel = Path(entry["rel_path"]).as_posix()
                if rel in selected_rels:
                    continue
                if not pred(entry):
                    continue
                if require_hit and not _has_findings(entry):
                    continue
                selected.append(entry)
                selected_rels.add(rel)
                return True
        return False

    # 1. Classic builtin samples (up to REVEAL_SUBSET_MAX_OBJECTS)
    classic_count = 0
    for entry in eligible:
        if classic_count >= REVEAL_SUBSET_MAX_OBJECTS:
            break
        rel = Path(entry["rel_path"]).as_posix()
        fmt = str(entry.get("format") or "")
        if _resolve_support_tier(entry) != "builtin" or fmt in NEW_BUILTIN_REVEAL_FORMATS:
            continue
        if rel in selected_rels:
            continue
        if findings_by_rel is not None and not _has_findings(entry):
            continue
        selected.append(entry)
        selected_rels.add(rel)
        classic_count += 1

    # Fallback if findings_by_rel had no classic builtin hits
    if classic_count == 0:
        for entry in eligible:
            if classic_count >= REVEAL_SUBSET_MAX_OBJECTS:
                break
            rel = Path(entry["rel_path"]).as_posix()
            fmt = str(entry.get("format") or "")
            if _resolve_support_tier(entry) != "builtin" or fmt in NEW_BUILTIN_REVEAL_FORMATS:
                continue
            if rel in selected_rels:
                continue
            selected.append(entry)
            selected_rels.add(rel)
            classic_count += 1

    # 2. New M3a builtin formats (eml, mbox, rtf, 7z): up to 1 per format
    for fmt in NEW_BUILTIN_REVEAL_FORMATS:
        _pick_first(lambda e, f=fmt: _resolve_support_tier(e) == "builtin" and str(e.get("format") or "") == f)

    # 3. Official plugin formats when --plugin-dir is active: up to 1 per format with findings
    if plugins_enabled:
        for fmt in OFFICIAL_PLUGIN_REVEAL_FORMATS:
            _pick_first(
                lambda e, f=fmt: _resolve_support_tier(e) == "official_plugins" and str(e.get("format") or "") == f,
                require_findings=True,
            )

    return selected


def _extract_engine_telemetry(summary: dict[str, Any]) -> dict[str, Any]:
    """Extract sanitized engine telemetry from `angryscan scan --json` summary."""
    raw_hgu = summary.get("hybrid_gave_up_count")
    hybrid_gave_up_count: int | None = (
        int(raw_hgu)
        if isinstance(raw_hgu, int) and not isinstance(raw_hgu, bool)
        else None
    )
    raw_ed = summary.get("engine_diagnostics")
    engine_diagnostics = (
        sanitize_vectorscan_payload(raw_ed) if isinstance(raw_ed, dict) else None
    )

    rust_tier: str | None = None
    active_backends: list[dict[str, Any]] = []
    estimated_rust_fallback_rules: int | None = None
    if engine_diagnostics is not None:
        rt = engine_diagnostics.get("rust_tier")
        if isinstance(rt, str):
            rust_tier = rt
        raw_ab = engine_diagnostics.get("active_backends")
        if isinstance(raw_ab, list):
            active_backends = [b for b in raw_ab if isinstance(b, dict)]
        raw_erf = engine_diagnostics.get("estimated_rust_fallback_rules")
        if isinstance(raw_erf, int) and not isinstance(raw_erf, bool):
            estimated_rust_fallback_rules = int(raw_erf)

    return {
        "hybrid_gave_up_count": hybrid_gave_up_count,
        "rust_tier": rust_tier,
        "active_backends": active_backends,
        "estimated_rust_fallback_rules": estimated_rust_fallback_rules,
        "engine_diagnostics": engine_diagnostics,
    }


def _validate_required_engine(
    engine_telemetry: dict[str, Any],
    *,
    require_engine: str,
    prof_name: str,
) -> None:
    """Enforce `--require-engine <backend_id>` on a single profile's engine telemetry."""
    ed = engine_telemetry.get("engine_diagnostics")
    if not isinstance(ed, dict):
        raise RuntimeError(
            f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
            "missing engine_diagnostics in scan summary"
        )
    active_backends = engine_telemetry.get("active_backends") or []
    matched_backends = [
        b for b in active_backends if isinstance(b, dict) and b.get("backend_id") == require_engine
    ]
    if not matched_backends:
        found_ids = [b.get("backend_id") for b in active_backends if isinstance(b, dict)]
        raise RuntimeError(
            f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
            f"backend not active (active_backends={found_ids})"
        )
    for matched in matched_backends:
        if matched.get("compact_fallback_active") is not False:
            raise RuntimeError(
                f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
                f"compact_fallback_active={matched.get('compact_fallback_active')!r}"
            )
        frc = matched.get("fallback_rule_count")
        if not isinstance(frc, int) or isinstance(frc, bool) or frc != 0:
            raise RuntimeError(
                f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
                f"fallback_rule_count={frc!r} (expected 0)"
            )
    if "estimated_rust_fallback_rules" in engine_telemetry:
        erf = engine_telemetry.get("estimated_rust_fallback_rules")
    else:
        erf = ed.get("estimated_rust_fallback_rules")
    if not isinstance(erf, int) or isinstance(erf, bool) or erf != 0:
        raise RuntimeError(
            f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
            f"estimated_rust_fallback_rules={erf!r} (expected 0)"
        )


def _run_reveal_sanity_check(
    *,
    angryscan_bin: Path,
    tmp_dir: Path,
    documents_dir: Path,
    generated_entries: Sequence[dict[str, Any]],
    skipped_rel_paths: set[str],
    findings_by_rel: dict[str, list[dict[str, Any]]] | None = None,
    plugin_bundles: Sequence[Path] = (),
    plugin_pubkey: str | Path | Sequence[str | Path] | None = None,
    plugin_configs: dict[str, dict[str, Any]] | None = None,
    no_engines: bool = False,
    profile_toml: Path,
    pack_flags: Sequence[str],
    pubkey_flags: Sequence[str],
    cli_runner: CliRunner,
) -> dict[str, Any]:
    """Run synthetic `--save-store` + `angryscan reveal` consistency check and remove temp store."""
    subset = _select_reveal_subset(
        generated_entries=generated_entries,
        skipped_rel_paths=skipped_rel_paths,
        findings_by_rel=findings_by_rel,
        plugins_enabled=bool(plugin_bundles),
    )
    selected_by_tier: dict[str, list[str]] = defaultdict(list)
    for e in subset:
        selected_by_tier[_resolve_support_tier(e)].append(str(e.get("format") or "unknown"))
    selected_formats = sorted({str(e.get("format") or "unknown") for e in subset})
    selected_by_tier_clean = {k: sorted(set(v)) for k, v in sorted(selected_by_tier.items())}

    if not subset:
        return {
            "enabled": True,
            "checked_objects": 0,
            "verified_findings": 0,
            "selected_formats": [],
            "selected_by_tier": {},
            "consistent": True,
        }

    reveal_ws_dir = tmp_dir / "reveal_ws"
    reveal_stream_jsonl = tmp_dir / "reveal_stream.jsonl"
    try:
        create_temp_workspace(reveal_ws_dir)
        if plugin_bundles:
            _install_plugins_in_workspace(
                angryscan_bin=angryscan_bin,
                ws_dir=reveal_ws_dir,
                bundles=plugin_bundles,
                plugin_pubkey=plugin_pubkey,
                cli_runner=cli_runner,
                plugin_configs=plugin_configs,
            )
        _touch_private_file(reveal_stream_jsonl)
        subset_paths = [str(documents_dir / e["rel_path"]) for e in subset]
        no_engines_flags = ["--no-engines"] if no_engines else []
        scan_cmd = [
            str(angryscan_bin),
            "--workspace",
            str(reveal_ws_dir),
            "--json",
            "scan",
            "--profile",
            str(profile_toml),
            "--stream-out",
            "jsonl",
            "-o",
            str(reveal_stream_jsonl),
            "--save-store",
            *no_engines_flags,
            *subset_paths,
            *pack_flags,
            *pubkey_flags,
        ]
        scan_res = _run_cli_checked(cli_runner, scan_cmd, context="angryscan scan --save-store (reveal check)")
        scan_json = _parse_json_stdout(scan_res.stdout) or {}
        scan_ulid = scan_json.get("scan_ulid")
        if not isinstance(scan_ulid, str) or not scan_ulid:
            raise RuntimeError(f"Missing scan_ulid in --save-store --json output: {scan_res.stdout!r}")

        streamed = _load_jsonl(reveal_stream_jsonl)
        by_object: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for row in streamed:
            obj_id = row.get("object_id")
            if isinstance(obj_id, int):
                by_object[obj_id].append(row)

        checked_objects = 0
        verified_findings = 0
        mismatches: list[str] = []
        skipped_over_limit = 0

        for obj_id in sorted(by_object):
            obj_findings = by_object[obj_id]
            if len(obj_findings) >= REVEAL_MAX_LOCATORS_PER_OBJECT:
                skipped_over_limit += 1
                continue
            reveal_cmd = [
                str(angryscan_bin),
                "--workspace",
                str(reveal_ws_dir),
                "--json",
                "reveal",
                "--scan",
                scan_ulid,
                "--object",
                str(obj_id),
                *pack_flags,
                *pubkey_flags,
            ]
            rev_res = _run_cli_checked(cli_runner, reveal_cmd, context=f"angryscan reveal --object {obj_id}")
            rev_json = _parse_json_stdout(rev_res.stdout)
            if rev_json is None:
                raise RuntimeError(f"Invalid JSON from angryscan reveal --object {obj_id}")
            if rev_json.get("scan_ulid") != scan_ulid or rev_json.get("object_id") != obj_id:
                mismatches.append(f"object {obj_id}: scan_ulid/object_id mismatch in reveal response")
                continue

            rev_findings = rev_json.get("findings")
            if not isinstance(rev_findings, list) or len(rev_findings) != len(obj_findings):
                mismatches.append(
                    f"object {obj_id}: reveal count {len(rev_findings) if isinstance(rev_findings, list) else None} != streamed {len(obj_findings)}"
                )
                continue

            checked_objects += 1
            for idx, (s_row, r_row) in enumerate(zip(obj_findings, rev_findings)):
                if r_row.get("detector_key") != s_row.get("detector_key"):
                    mismatches.append(f"object {obj_id}#{idx}: detector_key mismatch")
                    continue
                if r_row.get("outcome") != "revealed" or r_row.get("verify_status") != "verified":
                    mismatches.append(
                        f"object {obj_id}#{idx}: outcome={r_row.get('outcome')!r} verify_status={r_row.get('verify_status')!r}"
                    )
                    continue
                if isinstance(s_row.get("raw_value"), str) and r_row.get("matched_value") != s_row.get("raw_value"):
                    mismatches.append(f"object {obj_id}#{idx}: matched_value != raw_value")
                    continue
                verified_findings += 1

        if mismatches:
            raise RuntimeError(f"Reveal sanity-check consistency failed: {'; '.join(mismatches[:5])}")

        return {
            "enabled": True,
            "scan_ulid": scan_ulid,
            "checked_objects": checked_objects,
            "verified_findings": verified_findings,
            "skipped_over_limit": skipped_over_limit,
            "selected_formats": selected_formats,
            "selected_by_tier": selected_by_tier_clean,
            "consistent": True,
        }
    finally:
        shutil.rmtree(reveal_ws_dir, ignore_errors=True)
        if reveal_stream_jsonl.exists():
            try:
                reveal_stream_jsonl.unlink()
            except OSError:
                pass


class _SliceAccumulator:
    """Sufficient statistics for End-to-End / Attempted-Only slices, clusters, and noise."""

    def __init__(self) -> None:
        self.per_det: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
        self.per_fmt: dict[str, dict[str, Any]] = {}
        self.det_x_fmt: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(lambda: [0, 0, 0]))
        self.det_x_fmt_skip_fn: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.det_x_fmt_err_fn: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.clusters: dict[str, _B2ClusterStats] = {}
        self.raw_file_bytes = 0
        self.canonical_utf8_bytes = 0
        self.total_docs = 0
        self.clean_docs_total = 0
        self.clean_docs_with_fp = 0
        self.clean_fp = 0
        self.clean_raw_file_bytes = 0
        self.clean_canonical_utf8_bytes = 0
        self.skipped_objects = 0
        self.errored_objects = 0
        self.processed_objects = 0

    def _fmt_bucket(self, fmt: str) -> dict[str, Any]:
        bucket = self.per_fmt.get(fmt)
        if bucket is None:
            bucket = {
                "tp": 0,
                "fp": 0,
                "fn": 0,
                "skipped_fn": 0,
                "errored_fn": 0,
                "raw_file_bytes": 0,
                "canonical_utf8_bytes": 0,
                "total_docs": 0,
                "clean_docs_total": 0,
                "clean_docs_with_fp": 0,
                "clean_fp": 0,
                "clean_raw_file_bytes": 0,
                "clean_canonical_utf8_bytes": 0,
                "skipped_objects": 0,
                "errored_objects": 0,
                "processed_objects": 0,
                "baseline_tp": 0,
                "baseline_fp": 0,
                "baseline_fn": 0,
                "baseline_available": True,
                "baseline_kinds": set(),
            }
            self.per_fmt[fmt] = bucket
        return bucket

    def add_doc(
        self,
        *,
        fmt: str,
        group_id: str,
        raw_bytes: int,
        canon_bytes: int,
        is_clean: bool,
        obj_status: str,
        det_counts: dict[str, tuple[int, int, int]],
        doc_fp: int,
        skipped_det_fn: dict[str, int] | None = None,
        errored_det_fn: dict[str, int] | None = None,
        baseline_kind: str | None = None,
        baseline_counts: tuple[int, int, int] | None = None,
    ) -> None:
        fb = self._fmt_bucket(fmt)
        self.total_docs += 1
        self.raw_file_bytes += raw_bytes
        self.canonical_utf8_bytes += canon_bytes
        fb["total_docs"] += 1
        fb["raw_file_bytes"] += raw_bytes
        fb["canonical_utf8_bytes"] += canon_bytes

        cs = self.clusters.get(group_id)
        if cs is None:
            cs = _B2ClusterStats(group_id=group_id)
            self.clusters[group_id] = cs
        cs.add_doc(
            det_counts=det_counts,
            raw_bytes=raw_bytes,
            canon_bytes=canon_bytes,
            is_clean=is_clean,
            doc_fp=doc_fp,
        )

        if obj_status == "skipped":
            self.skipped_objects += 1
            fb["skipped_objects"] += 1
        elif obj_status == "errored":
            self.errored_objects += 1
            fb["errored_objects"] += 1
        else:
            self.processed_objects += 1
            fb["processed_objects"] += 1

        if is_clean:
            self.clean_docs_total += 1
            self.clean_raw_file_bytes += raw_bytes
            self.clean_canonical_utf8_bytes += canon_bytes
            fb["clean_docs_total"] += 1
            fb["clean_raw_file_bytes"] += raw_bytes
            fb["clean_canonical_utf8_bytes"] += canon_bytes
            if doc_fp > 0:
                self.clean_docs_with_fp += 1
                self.clean_fp += doc_fp
                fb["clean_docs_with_fp"] += 1
                fb["clean_fp"] += doc_fp

        for det_key, (tp, fp, fn) in det_counts.items():
            b = self.per_det[det_key]
            b[0] += tp
            b[1] += fp
            b[2] += fn
            cell = self.det_x_fmt[det_key][fmt]
            cell[0] += tp
            cell[1] += fp
            cell[2] += fn
            fb["tp"] += tp
            fb["fp"] += fp
            fb["fn"] += fn

        if skipped_det_fn:
            for det_key, cnt in skipped_det_fn.items():
                self.det_x_fmt_skip_fn[det_key][fmt] += cnt
                fb["skipped_fn"] += cnt
        if errored_det_fn:
            for det_key, cnt in errored_det_fn.items():
                self.det_x_fmt_err_fn[det_key][fmt] += cnt
                fb["errored_fn"] += cnt

        if baseline_kind is not None:
            fb["baseline_kinds"].add(baseline_kind)
        if baseline_counts is None:
            fb["baseline_available"] = False
        else:
            fb["baseline_tp"] += baseline_counts[0]
            fb["baseline_fp"] += baseline_counts[1]
            fb["baseline_fn"] += baseline_counts[2]

    def summarize(
        self,
        *,
        missing_tool_by_fmt: Counter[str] | None = None,
        is_clustered: bool = False,
        bootstrap_b: int = DEFAULT_BOOTSTRAP_B,
        seed: int = DEFAULT_SEED,
        include_cis: bool = True,
    ) -> dict[str, Any]:
        counts_map = {k: (v[0], v[1], v[2]) for k, v in self.per_det.items()}
        agg = compute_micro_macro(counts_map, n_min=10)
        m = agg["micro"]
        cluster_list = [self.clusters[k] for k in sorted(self.clusters)]
        eff_clustered = is_clustered or (len(cluster_list) < self.total_docs)

        if include_cis:
            det_to_idx = {det_key: idx for idx, det_key in enumerate(sorted(self.per_det))}
            n_dets = len(det_to_idx)
            det_rows_by_cluster = {
                id(cl): [
                    (det_to_idx[dk], counts[0], counts[1], counts[2])
                    for dk, counts in cl.per_detector.items()
                ]
                for cl in cluster_list
            }
            agg["bootstrap_ci"] = cluster_block_bootstrap_multi_ci(
                cluster_list,
                {
                    "micro_precision": _b2_micro_metric("precision"),
                    "micro_recall": _b2_micro_metric("recall"),
                    "micro_f1": _b2_micro_metric("f1"),
                    "macro_all_f1": _b2_macro_f1_indexed(1, n_dets, det_rows_by_cluster),
                    "macro_supported_f1": _b2_macro_f1_indexed(10, n_dets, det_rows_by_cluster),
                },
                n_bootstrap=bootstrap_b,
                seed=seed,
            )
            if not eff_clustered:
                tp = int(m["tp"])
                fp = int(m["fp"])
                fn = int(m["fn"])
                agg["wilson_ci"] = {
                    "precision": (
                        wilson_ci(tp, tp + fp, metric_name="precision", clustered=False) if (tp + fp) > 0 else None
                    ),
                    "recall": (
                        wilson_ci(tp, tp + fn, metric_name="recall", clustered=False) if (tp + fn) > 0 else None
                    ),
                }
            else:
                agg["wilson_ci"] = None

        noise = _compute_dual_noise(
            fp=m["fp"],
            raw_file_bytes=self.raw_file_bytes,
            canonical_utf8_bytes=self.canonical_utf8_bytes,
            total_docs=self.total_docs,
            clean_docs_total=self.clean_docs_total,
            clean_docs_with_fp=self.clean_docs_with_fp,
            clean_fp=self.clean_fp,
            clean_raw_file_bytes=self.clean_raw_file_bytes,
            clean_canonical_utf8_bytes=self.clean_canonical_utf8_bytes,
            clusters=cluster_list,
            is_clustered=eff_clustered,
            bootstrap_b=bootstrap_b,
            seed=seed,
            include_cis=include_cis,
        )

        per_format: dict[str, Any] = {}
        all_fmts = set(self.per_fmt.keys())
        if missing_tool_by_fmt:
            all_fmts |= set(missing_tool_by_fmt.keys())

        for fmt in sorted(all_fmts):
            fb = self.per_fmt.get(fmt)
            miss_tool_cnt = int((missing_tool_by_fmt or {}).get(fmt, 0))
            if fb is None:
                per_format[fmt] = {
                    "documents": 0,
                    "not_generated_missing_tool": miss_tool_cnt,
                    "skipped_objects": 0,
                    "errored_objects": 0,
                    "processed_objects": 0,
                    "tp": 0,
                    "fp": 0,
                    "fn": 0,
                    "precision": None,
                    "recall": None,
                    "f1": None,
                    "baseline": None,
                    "delta_recall": None,
                    "delta_fp": None,
                }
                continue

            metrics = prf_dict(fb["tp"], fb["fp"], fb["fn"])
            fmt_noise = _compute_dual_noise(
                fp=fb["fp"],
                raw_file_bytes=fb["raw_file_bytes"],
                canonical_utf8_bytes=fb["canonical_utf8_bytes"],
                total_docs=fb["total_docs"],
                clean_docs_total=fb["clean_docs_total"],
                clean_docs_with_fp=fb["clean_docs_with_fp"],
                clean_fp=fb["clean_fp"],
                clean_raw_file_bytes=fb["clean_raw_file_bytes"],
                clean_canonical_utf8_bytes=fb["clean_canonical_utf8_bytes"],
                is_clustered=eff_clustered,
                include_cis=False,
            )
            baseline_summary: dict[str, Any] | None = None
            delta_recall: float | None = None
            delta_fp: int | None = None
            if fb["baseline_available"] and fb["total_docs"] > 0:
                b_metrics = prf_dict(fb["baseline_tp"], fb["baseline_fp"], fb["baseline_fn"])
                baseline_summary = {
                    "kinds": sorted(fb["baseline_kinds"]),
                    **b_metrics,
                }
                delta_recall = round(metrics["recall"] - b_metrics["recall"], 6)
                delta_fp = metrics["fp"] - b_metrics["fp"]

            per_format[fmt] = {
                "documents": fb["total_docs"],
                "not_generated_missing_tool": miss_tool_cnt,
                "skipped_objects": fb["skipped_objects"],
                "errored_objects": fb["errored_objects"],
                "processed_objects": fb["processed_objects"],
                "skipped_fn": fb["skipped_fn"],
                "errored_fn": fb["errored_fn"],
                **metrics,
                "noise": fmt_noise,
                "baseline": baseline_summary,
                "delta_recall": delta_recall,
                "delta_fp": delta_fp,
            }

        return {
            **agg,
            "clustered": eff_clustered,
            "clusters_count": len(cluster_list),
            "noise": noise,
            "counts": {
                "documents": self.total_docs,
                "processed_objects": self.processed_objects,
                "skipped_objects": self.skipped_objects,
                "errored_objects": self.errored_objects,
                "not_generated_missing_tool": sum((missing_tool_by_fmt or {}).values()),
            },
            "per_format": per_format,
        }

    def detector_x_format_dict(self) -> dict[str, dict[str, Any]]:
        matrix: dict[str, dict[str, Any]] = {}
        for det_key in sorted(self.det_x_fmt):
            row: dict[str, Any] = {}
            for fmt in sorted(self.det_x_fmt[det_key]):
                tp, fp, fn = self.det_x_fmt[det_key][fmt]
                row[fmt] = {
                    **prf_dict(tp, fp, fn),
                    "skipped_fn": self.det_x_fmt_skip_fn[det_key].get(fmt, 0),
                    "errored_fn": self.det_x_fmt_err_fn[det_key].get(fmt, 0),
                }
            matrix[det_key] = row
        return matrix


def _resolve_pack_and_pubkey_flags(
    *,
    packs: Sequence[Path] | None,
    pubkeys: Sequence[Path] | None,
    require_existing_files: bool,
) -> tuple[list[Path], list[Path], list[str], list[str]]:
    pack_inputs = list(packs) if packs is not None else [DEFAULT_PACKS_PATH]
    resolved_pack_files: list[Path] = []
    pack_flags: list[str] = []

    for p in pack_inputs:
        if p.is_dir():
            files = sorted(p.glob("*.adspack"))
            if not files and require_existing_files:
                raise FileNotFoundError(f"No *.adspack files found in {p}")
            resolved_pack_files.extend(files)
            pack_flags.extend(["--packs", str(p)])
        elif p.is_file():
            resolved_pack_files.append(p)
            pack_flags.extend(["--packs", str(p)])
        elif require_existing_files:
            raise FileNotFoundError(f"Pack path not found: {p}")
        else:
            pack_flags.extend(["--packs", str(p)])

    if pubkeys is not None:
        pk_inputs = list(pubkeys)
    else:
        default_pks = [p for p in (DEFAULT_PACKS_PATH / "ci.pub", DEFAULT_PACKS_PATH / "dev.pub") if p.exists()]
        pk_inputs = default_pks if default_pks else ([DEFAULT_PUBKEY_PATH] if DEFAULT_PUBKEY_PATH.exists() else [])

    resolved_pubkey_files: list[Path] = []
    pubkey_flags: list[str] = []
    for pk in pk_inputs:
        if pk.is_dir():
            pub_files = sorted(pk.glob("*.pub"))
            if not pub_files and require_existing_files:
                raise FileNotFoundError(f"No *.pub files found in {pk}")
            for pf in pub_files:
                resolved_pubkey_files.append(pf)
                pubkey_flags.extend(["--pubkey", str(pf)])
        elif pk.is_file():
            resolved_pubkey_files.append(pk)
            pubkey_flags.extend(["--pubkey", str(pk)])
        elif require_existing_files:
            raise FileNotFoundError(f"Pubkey path not found: {pk}")
        else:
            resolved_pubkey_files.append(pk)
            pubkey_flags.extend(["--pubkey", str(pk)])

    return resolved_pack_files, resolved_pubkey_files, pack_flags, pubkey_flags


def _load_registry_fp_exclusion(registry_path: Path, source_id: str | None) -> bool:
    if not source_id:
        return False
    if source_id.strip().lower() == "spamassassin":
        return True
    if not registry_path.is_file():
        return False
    data = tomllib.loads(registry_path.read_text(encoding="utf-8"))
    for src in data.get("sources") or []:
        if isinstance(src, dict) and str(src.get("id") or "").strip() == source_id:
            return bool(src.get("fp_mib_excluded", False))
    return False


def _load_and_validate_synthetic_manifest(
    manifest_path: Path,
    documents_dir: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Counter[str]], Counter[str], dict[str, Path]]:
    docs_resolved = documents_dir.resolve()
    all_entries = _load_jsonl(manifest_path)
    if not all_entries:
        raise ValueError(f"Empty manifest: {manifest_path}")

    generated_entries: list[dict[str, Any]] = []
    missing_tool_entries: list[dict[str, Any]] = []
    missing_by_tier_fmt: dict[str, Counter[str]] = defaultdict(Counter)
    missing_by_fmt: Counter[str] = Counter()
    unique_txt_baselines: dict[str, Path] = {}

    for idx, entry in enumerate(all_entries):
        tier_meta = entry.get("provenance_tier")
        if tier_meta is not None and str(tier_meta).strip().lower() != "tier_s":
            raise PrivacyPolicyError(
                f"{manifest_path}:{idx + 1}: refusing provenance_tier={tier_meta!r} in synthetic mode"
            )
        rel = entry.get("rel_path")
        if not isinstance(rel, str) or not rel:
            raise ValueError(f"{manifest_path}:{idx + 1}: missing rel_path")

        file_path = _validate_synthetic_manifest_subpath(
            documents_dir,
            docs_resolved,
            rel,
            label=f"{manifest_path}:{idx + 1} rel_path",
        )
        brel = entry.get("baseline_rel_path")
        baseline_path: Path | None = None
        if isinstance(brel, str) and brel:
            baseline_path = _validate_synthetic_manifest_subpath(
                documents_dir,
                docs_resolved,
                brel,
                label=f"{manifest_path}:{idx + 1} baseline_rel_path",
            )

        status = str(entry.get("status") or "generated")
        fmt = str(entry.get("format") or Path(rel).suffix.lstrip(".").lower() or "unknown")
        stier = _resolve_support_tier(entry)
        if status == "not_generated_missing_tool":
            missing_tool_entries.append(entry)
            missing_by_tier_fmt[stier][fmt] += 1
            missing_by_fmt[fmt] += 1
            continue
        if status != "generated":
            raise ValueError(f"{manifest_path}:{idx + 1}: invalid status={status!r}")
        if not file_path.is_file():
            raise FileNotFoundError(f"{manifest_path}:{idx + 1}: missing generated file {file_path}")

        generated_entries.append(entry)
        if baseline_path is not None and _resolve_baseline_kind(entry) in ("txt", "txt_rendered"):
            if baseline_path.is_file():
                unique_txt_baselines[Path(str(brel)).as_posix()] = baseline_path

    return generated_entries, missing_tool_entries, missing_by_tier_fmt, missing_by_fmt, unique_txt_baselines


def _collect_per_file_statuses(
    *,
    generated_entries: Sequence[dict[str, Any]],
    documents_dir: Path,
    angryscan_bin: Path,
    ws_dir: Path,
    profile_toml: Path,
    pack_flags: Sequence[str],
    pubkey_flags: Sequence[str],
    findings_by_rel: dict[str, list[dict[str, Any]]],
    batch_summary: dict[str, Any],
    cli_runner: CliRunner,
    no_engines: bool = False,
) -> dict[str, tuple[int, int]]:
    """Run mandatory per-file `--json scan --no-store` checks and bounded fallback checks."""
    per_file_status: dict[str, tuple[int, int]] = {}
    checked_skipped = 0
    checked_errored = 0
    fallback_candidates: list[str] = []
    no_engines_flags = ["--no-engines"] if no_engines else []

    def _check_one(rel: str) -> tuple[int, int]:
        ctl_cmd = [
            str(angryscan_bin),
            "--workspace",
            str(ws_dir),
            "--json",
            "scan",
            "--profile",
            str(profile_toml),
            str(documents_dir / rel),
            "--no-store",
            *no_engines_flags,
            *pack_flags,
            *pubkey_flags,
        ]
        ctl_res = _run_cli_checked(cli_runner, ctl_cmd, context=f"per-file scan ({rel})")
        ctl_json = _parse_json_stdout(ctl_res.stdout) or {}
        return (
            _int_or(ctl_json, "skipped_objects", 0),
            _int_or(ctl_json, "errored_objects", 0),
        )

    for entry in generated_entries:
        rel = Path(entry["rel_path"]).as_posix()
        fmt = str(entry.get("format") or "unknown")
        stier = _resolve_support_tier(entry)
        must_check = (fmt in PER_FILE_CONTROL_FORMATS) or (stier in ("official_plugins", "future_plugin_ocr"))
        if must_check:
            sk, er = _check_one(rel)
            per_file_status[rel] = (sk, er)
            if sk >= 1:
                checked_skipped += 1
            if er >= 1:
                checked_errored += 1
        elif len(findings_by_rel.get(rel, [])) == 0:
            fallback_candidates.append(rel)

    batch_skipped = _int_or(batch_summary, "skipped_objects", 0)
    batch_errored = _int_or(batch_summary, "errored_objects", 0)
    if checked_skipped < batch_skipped or checked_errored < batch_errored:
        for rel in fallback_candidates:
            if checked_skipped >= batch_skipped and checked_errored >= batch_errored:
                break
            sk, er = _check_one(rel)
            per_file_status[rel] = (sk, er)
            if sk >= 1:
                checked_skipped += 1
            if er >= 1:
                checked_errored += 1

    return per_file_status


def _score_synthetic_profile(
    *,
    prof_name: str,
    generated_entries: Sequence[dict[str, Any]],
    documents_dir: Path,
    findings_by_rel: dict[str, list[dict[str, Any]]],
    per_file_status: dict[str, tuple[int, int]],
    unique_txt_baselines: dict[str, Path],
    txt_baseline_findings: dict[str, list[dict[str, Any]]],
    active_record_scanner: RecordScanner | None,
    redactor: EphemeralHmacRedactor,
    misses: list[dict[str, Any]],
    max_diagnostic_items: int,
    missing_by_tier_fmt: dict[str, Counter[str]],
    missing_by_fmt: Counter[str],
    bootstrap_b: int,
    seed: int,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], set[str]]:
    rec_baseline_cache: dict[tuple[str, bool], tuple[int, int, int] | None] = {}
    e2e_by_tier: dict[str, _SliceAccumulator] = {
        "builtin": _SliceAccumulator(),
        "official_plugins": _SliceAccumulator(),
        "future_plugin_ocr": _SliceAccumulator(),
        "overall": _SliceAccumulator(),
    }
    att_by_tier: dict[str, _SliceAccumulator] = {
        "builtin": _SliceAccumulator(),
        "official_plugins": _SliceAccumulator(),
        "future_plugin_ocr": _SliceAccumulator(),
        "overall": _SliceAccumulator(),
    }
    skipped_rels_for_reveal: set[str] = set()
    group_ids_seen = {
        str(e.get("source_group_id") or e.get("id") or Path(e["rel_path"]).as_posix())
        for e in generated_entries
    }
    is_clustered = len(group_ids_seen) < len(generated_entries)

    for entry in generated_entries:
        rel = Path(entry["rel_path"]).as_posix()
        fmt = str(entry.get("format") or "unknown")
        stier = _resolve_support_tier(entry)
        archetype = str(entry.get("archetype") or "prose")
        group_id = str(entry.get("source_group_id") or entry.get("id") or rel)
        expected_values = list(entry.get("expected_values") or [])
        is_clean = bool(entry.get("is_clean_noise", len(expected_values) == 0))
        raw_bytes = _int_or(entry, "raw_file_bytes", (documents_dir / rel).stat().st_size)
        canon_bytes = _int_or(entry, "canonical_utf8_bytes", 0)
        doc_findings = findings_by_rel.get(rel, [])

        sk_cnt, er_cnt = per_file_status.get(rel, (0, 0))
        if sk_cnt >= 1:
            obj_status = "skipped"
            skipped_rels_for_reveal.add(rel)
        elif er_cnt >= 1:
            obj_status = "errored"
            skipped_rels_for_reveal.add(rel)
        else:
            obj_status = "processed"

        bkind = _resolve_baseline_kind(entry)
        brel = str(entry.get("baseline_rel_path") or "")
        b_counts: tuple[int, int, int] | None = None
        if brel:
            brel_norm = Path(brel).as_posix()
            b_full = documents_dir / brel_norm
            if bkind == "canonical_record":
                is_headerless = archetype == "tables_headerless"
                ckey = (brel_norm, is_headerless)
                if ckey not in rec_baseline_cache:
                    if active_record_scanner is not None and b_full.is_file():
                        rec_baseline_cache[ckey] = _evaluate_canonical_record_baseline(
                            b_full,
                            headerless=is_headerless,
                            profile_name=prof_name,
                            record_scanner=active_record_scanner,
                        )
                    else:
                        rec_baseline_cache[ckey] = None
                b_counts = rec_baseline_cache[ckey]
            elif bkind in ("txt", "txt_rendered"):
                if brel_norm in unique_txt_baselines:
                    b_findings = txt_baseline_findings.get(brel_norm, [])
                    m_exp, m_find = _match_expected_by_value(expected_values, b_findings)
                    b_tp = sum(1 for x in m_exp if x)
                    b_fp = sum(1 for x in m_find if not x)
                    b_counts = (b_tp, b_fp, len(expected_values) - b_tp)

        det_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
        skipped_det_fn: Counter[str] = Counter()
        errored_det_fn: Counter[str] = Counter()

        if obj_status in ("skipped", "errored"):
            for exp in expected_values:
                dk = str(exp.get("detector_key") or "")
                det_counts[dk][2] += 1
                if obj_status == "skipped":
                    skipped_det_fn[dk] += 1
                else:
                    errored_det_fn[dk] += 1
                if max_diagnostic_items < 0 or len(misses) < max_diagnostic_items:
                    misses.append(
                        redactor.make_miss(
                            kind=obj_status.upper(),
                            doc_id=rel,
                            detector_key=dk,
                            start=0,
                            end=0,
                            raw_bytes=str(exp.get("value") or "").encode("utf-8"),
                            profile=prof_name,
                            medium=fmt,
                            reason=obj_status,
                        )
                    )
            doc_fp = len(doc_findings)
            for df in doc_findings:
                det_counts[str(df.get("detector_key") or "")][1] += 1
        else:
            m_exp, m_find = _match_expected_by_value(expected_values, doc_findings)
            for i, exp in enumerate(expected_values):
                dk = str(exp.get("detector_key") or "")
                if m_exp[i]:
                    det_counts[dk][0] += 1
                else:
                    det_counts[dk][2] += 1
                    if max_diagnostic_items < 0 or len(misses) < max_diagnostic_items:
                        misses.append(
                            redactor.make_miss(
                                kind="FN",
                                doc_id=rel,
                                detector_key=dk,
                                start=0,
                                end=0,
                                raw_bytes=str(exp.get("value") or "").encode("utf-8"),
                                profile=prof_name,
                                medium=fmt,
                                reason="fn",
                            )
                        )
            doc_fp = 0
            for j, df in enumerate(doc_findings):
                if m_find[j]:
                    continue
                doc_fp += 1
                dk = str(df.get("detector_key") or "")
                det_counts[dk][1] += 1
                if max_diagnostic_items < 0 or len(misses) < max_diagnostic_items:
                    misses.append(
                        redactor.make_miss(
                            kind="FP",
                            doc_id=rel,
                            detector_key=dk,
                            start=0,
                            end=0,
                            raw_bytes=str(df.get("raw_value") or "").encode("utf-8"),
                            profile=prof_name,
                            medium=fmt,
                            reason="fp",
                        )
                    )

        frozen_det_counts = {k: (v[0], v[1], v[2]) for k, v in det_counts.items()}
        for target_tier in (stier, "overall"):
            e2e_by_tier[target_tier].add_doc(
                fmt=fmt,
                group_id=group_id,
                raw_bytes=raw_bytes,
                canon_bytes=canon_bytes,
                is_clean=is_clean,
                obj_status=obj_status,
                det_counts=frozen_det_counts,
                doc_fp=doc_fp,
                skipped_det_fn=dict(skipped_det_fn),
                errored_det_fn=dict(errored_det_fn),
                baseline_kind=bkind,
                baseline_counts=b_counts,
            )
            if obj_status == "processed":
                att_by_tier[target_tier].add_doc(
                    fmt=fmt,
                    group_id=group_id,
                    raw_bytes=raw_bytes,
                    canon_bytes=canon_bytes,
                    is_clean=is_clean,
                    obj_status=obj_status,
                    det_counts=frozen_det_counts,
                    doc_fp=doc_fp,
                    baseline_kind=bkind,
                    baseline_counts=b_counts,
                )

    headline_prof = {
        "builtin": e2e_by_tier["builtin"].summarize(
            missing_tool_by_fmt=missing_by_tier_fmt["builtin"],
            is_clustered=is_clustered,
            bootstrap_b=bootstrap_b,
            seed=seed,
            include_cis=True,
        ),
        "official_plugins": e2e_by_tier["official_plugins"].summarize(
            missing_tool_by_fmt=missing_by_tier_fmt["official_plugins"],
            is_clustered=is_clustered,
            bootstrap_b=bootstrap_b,
            seed=seed + 100,
            include_cis=True,
        ),
        "future_plugin_ocr": e2e_by_tier["future_plugin_ocr"].summarize(
            missing_tool_by_fmt=missing_by_tier_fmt["future_plugin_ocr"],
            is_clustered=is_clustered,
            bootstrap_b=bootstrap_b,
            seed=seed + 200,
            include_cis=True,
        ),
        "overall": e2e_by_tier["overall"].summarize(
            missing_tool_by_fmt=missing_by_fmt,
            is_clustered=is_clustered,
            bootstrap_b=bootstrap_b,
            seed=seed + 300,
            include_cis=True,
        ),
    }
    attempted_prof = {
        "builtin": att_by_tier["builtin"].summarize(
            missing_tool_by_fmt=missing_by_tier_fmt["builtin"],
            is_clustered=is_clustered,
            include_cis=False,
        ),
        "official_plugins": att_by_tier["official_plugins"].summarize(
            missing_tool_by_fmt=missing_by_tier_fmt["official_plugins"],
            is_clustered=is_clustered,
            include_cis=False,
        ),
        "future_plugin_ocr": att_by_tier["future_plugin_ocr"].summarize(
            missing_tool_by_fmt=missing_by_tier_fmt["future_plugin_ocr"],
            is_clustered=is_clustered,
            include_cis=False,
        ),
        "overall": att_by_tier["overall"].summarize(
            missing_tool_by_fmt=missing_by_fmt,
            is_clustered=is_clustered,
            include_cis=False,
        ),
    }
    det_x_fmt_prof = {
        "builtin": e2e_by_tier["builtin"].detector_x_format_dict(),
        "official_plugins": e2e_by_tier["official_plugins"].detector_x_format_dict(),
        "future_plugin_ocr": e2e_by_tier["future_plugin_ocr"].detector_x_format_dict(),
        "overall": e2e_by_tier["overall"].detector_x_format_dict(),
    }
    return headline_prof, attempted_prof, det_x_fmt_prof, skipped_rels_for_reveal


def _evaluate_synthetic_boundary2(
    *,
    manifest_path: Path,
    documents_dir: Path,
    angryscan_bin: Path,
    lib_path: Path | None,
    lib_path_explicit: bool,
    packs: Sequence[Path] | None,
    pubkeys: Sequence[Path] | None,
    check_reveal: bool,
    cli_runner: CliRunner,
    record_scanner: RecordScanner | None,
    _capi_lib_override: Any,
    repo_root: Path,
    angryscan_root: Path,
    registry_path: Path,
    max_diagnostic_items: int,
    bootstrap_b: int,
    seed: int,
    object_telemetry: bool = False,
    include_value_hmac: bool = False,
    plugin_dir: Path | Sequence[Path] | None = None,
    plugin_pubkey: str | Path | Sequence[str | Path] | None = None,
    plugin_configs: Sequence[str] = (),
    no_engines: bool = False,
    require_engine: str | None = None,
) -> dict[str, Any]:
    _check_synthetic_path_guard(manifest_path, label="--manifest")
    _check_synthetic_path_guard(documents_dir, label="--documents-dir")
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")
    if not documents_dir.is_dir():
        raise FileNotFoundError(f"Documents directory not found: {documents_dir}")

    is_mocked_cli = cli_runner is not _default_cli_runner
    if not is_mocked_cli and not angryscan_bin.is_file():
        raise FileNotFoundError(f"angryscan binary not found: {angryscan_bin}")

    parsed_plugin_configs = parse_plugin_configs(plugin_configs)
    plugin_bundles = _resolve_plugin_bundles(plugin_dir)
    if parsed_plugin_configs and not plugin_bundles:
        raise ValueError("--plugin-config requires --plugin-dir")
    resolved_pack_files, resolved_pubkey_files, pack_flags, pubkey_flags = _resolve_pack_and_pubkey_flags(
        packs=packs,
        pubkeys=pubkeys,
        require_existing_files=not is_mocked_cli,
    )

    (
        generated_entries,
        missing_tool_entries,
        missing_by_tier_fmt,
        missing_by_fmt,
        unique_txt_baselines,
    ) = _load_and_validate_synthetic_manifest(manifest_path, documents_dir)

    needs_canonical_record = any(
        _resolve_baseline_kind(e) == "canonical_record"
        and isinstance(e.get("baseline_rel_path"), str)
        and (documents_dir / str(e["baseline_rel_path"])).is_file()
        for e in generated_entries
    )
    if (
        lib_path_explicit
        and record_scanner is None
        and _capi_lib_override is None
        and needs_canonical_record
        and (lib_path is None or not lib_path.is_file())
    ):
        raise FileNotFoundError(f"libangryscan.so not found: {lib_path}")

    redactor = EphemeralHmacRedactor()
    manifest_rel = resolve_source_uri_to_rel_path(str(manifest_path.resolve()), documents_dir)
    scan_targets = _compute_scan_targets(documents_dir, generated_entries)

    headline_profiles: dict[str, Any] = {}
    attempted_profiles: dict[str, Any] = {}
    det_x_fmt_profiles: dict[str, Any] = {}
    locator_profiles: dict[str, Any] = {}
    telemetry_profiles: dict[str, Any] = {}
    engine_telemetry_profiles: dict[str, Any] = {}
    scan_summaries: dict[str, Any] = {}
    misses: list[dict[str, Any]] = []
    reveal_check_report: dict[str, Any] = {"enabled": bool(check_reveal)}
    canonical_record_baseline_status = "ready" if record_scanner is not None else "not_needed"

    installed_bundle_names: list[str] = []
    tmp_dir_obj = tempfile.TemporaryDirectory(prefix="ads_eval_b2_")
    tmp_dir = Path(tmp_dir_obj.name)
    _chmod_0700(tmp_dir)
    try:
        ws_dir = tmp_dir / "ws"
        create_temp_workspace(ws_dir)
        if plugin_bundles:
            installed_bundle_names = _install_plugins_in_workspace(
                angryscan_bin=angryscan_bin,
                ws_dir=ws_dir,
                bundles=plugin_bundles,
                plugin_pubkey=plugin_pubkey,
                cli_runner=cli_runner,
                plugin_configs=parsed_plugin_configs,
            )
        profiles_dir = tmp_dir / "profiles"
        profiles_dir.mkdir(parents=True, exist_ok=True)
        _chmod_0700(profiles_dir)

        capi_engine: AngryscanCapi | None = None
        active_record_scanner = record_scanner
        try:
            if active_record_scanner is None and needs_canonical_record:
                if _capi_lib_override is not None and resolved_pack_files:
                    capi_engine = AngryscanCapi(
                        lib_path=lib_path,
                        pack_paths=resolved_pack_files,
                        pubkey_paths=resolved_pubkey_files,
                        _lib_override=_capi_lib_override,
                    )
                elif _capi_lib_override is None and lib_path is not None and lib_path.is_file() and resolved_pack_files:
                    capi_engine = AngryscanCapi(
                        lib_path=lib_path,
                        pack_paths=resolved_pack_files,
                        pubkey_paths=resolved_pubkey_files,
                    )
                elif _capi_lib_override is not None and not resolved_pack_files:
                    canonical_record_baseline_status = "unavailable_missing_packs"
                elif lib_path is None or not lib_path.is_file():
                    canonical_record_baseline_status = "unavailable_missing_lib"
                else:
                    canonical_record_baseline_status = "unavailable_missing_packs"

                if capi_engine is not None:
                    canonical_record_baseline_status = "ready_capi"

                    def _capi_record_scanner(fields: Sequence[tuple[str, str]], prof_name: str) -> list[ScanFinding]:
                        assert capi_engine is not None
                        code = ADS_PROFILE_BALANCED if prof_name == "balanced" else ADS_PROFILE_HIGH_RECALL
                        encoded_fields = [(n.encode("utf-8"), v.encode("utf-8")) for n, v in fields]
                        return capi_engine.scan_record(encoded_fields, code)

                    active_record_scanner = _capi_record_scanner

            for prof_name, scan_prof_setting, _ in CLI_PROFILES:
                profile_toml = profiles_dir / f"{prof_name}.toml"
                _write_private_text(
                    profile_toml,
                    build_profile_toml(prof_name, scan_prof_setting, include_raw_values=True),
                )

                stream_jsonl = tmp_dir / f"stream_{prof_name}.jsonl"
                _touch_private_file(stream_jsonl)

                telemetry_jsonl: Path | None = None
                telemetry_flags: list[str] = []
                if object_telemetry:
                    telemetry_jsonl = tmp_dir / f"telemetry_{prof_name}.jsonl"
                    _touch_private_file(telemetry_jsonl)
                    telemetry_flags = ["--object-telemetry", str(telemetry_jsonl)]

                hmac_flags = ["--include-value-hmac"] if include_value_hmac else []
                no_engines_flags = ["--no-engines"] if no_engines else []
                target_args = [str(p) for p in scan_targets]
                scan_cmd = [
                    str(angryscan_bin),
                    "--workspace",
                    str(ws_dir),
                    "--json",
                    "scan",
                    "--profile",
                    str(profile_toml),
                    "--stream-out",
                    "jsonl",
                    "-o",
                    str(stream_jsonl),
                    "--no-store",
                    *no_engines_flags,
                    *telemetry_flags,
                    *hmac_flags,
                    *target_args,
                    *pack_flags,
                    *pubkey_flags,
                ]
                t0 = time.monotonic()
                batch_res = _run_cli_checked(cli_runner, scan_cmd, context=f"angryscan scan ({prof_name})")
                wall_ms = round((time.monotonic() - t0) * 1000.0, 2)
                batch_summary = _parse_json_stdout(batch_res.stdout) or {}
                eng_tel = _extract_engine_telemetry(batch_summary)
                engine_telemetry_profiles[prof_name] = eng_tel
                if require_engine:
                    _validate_required_engine(
                        eng_tel,
                        require_engine=require_engine,
                        prof_name=prof_name,
                    )
                skipped_by_reason = _normalize_skipped_by_reason(batch_summary.get("skipped_by_reason"))
                if telemetry_jsonl is not None:
                    tel_summary = _summarize_object_telemetry(telemetry_jsonl)
                    telemetry_profiles[prof_name] = tel_summary
                    if not skipped_by_reason and tel_summary["by_skip_reason"]:
                        skipped_by_reason = dict(tel_summary["by_skip_reason"])
                sanitized_batch_summary = dict(batch_summary)
                if isinstance(sanitized_batch_summary.get("engine_diagnostics"), dict):
                    sanitized_batch_summary["engine_diagnostics"] = sanitize_vectorscan_payload(
                        sanitized_batch_summary["engine_diagnostics"]
                    )
                scan_summaries[prof_name] = {
                    **sanitized_batch_summary,
                    "skipped_by_reason": skipped_by_reason,
                    "wall_ms": wall_ms,
                }

                stream_rows = _load_jsonl(stream_jsonl) if stream_jsonl.is_file() else []
                loc_stats = _LocatorStats()
                findings_by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)

                rel_to_fmt = {
                    Path(e["rel_path"]).as_posix(): str(e.get("format") or "unknown")
                    for e in generated_entries
                }
                for row in stream_rows:
                    src_uri = str(row.get("source_uri") or "")
                    rel = resolve_source_uri_to_rel_path(src_uri, documents_dir)
                    if rel == manifest_rel or rel.startswith("baselines/"):
                        continue
                    fmt = rel_to_fmt.get(rel) or str(row.get("format") or Path(rel).suffix.lstrip(".").lower() or "unknown")
                    loc_stats.record(fmt, row.get("locator"))
                    findings_by_rel[rel].append(row)

                per_file_status = _collect_per_file_statuses(
                    generated_entries=generated_entries,
                    documents_dir=documents_dir,
                    angryscan_bin=angryscan_bin,
                    ws_dir=ws_dir,
                    profile_toml=profile_toml,
                    pack_flags=pack_flags,
                    pubkey_flags=pubkey_flags,
                    findings_by_rel=findings_by_rel,
                    batch_summary=batch_summary,
                    cli_runner=cli_runner,
                    no_engines=no_engines,
                )

                txt_baseline_findings: dict[str, list[dict[str, Any]]] = defaultdict(list)
                if unique_txt_baselines:
                    b_jsonl = tmp_dir / f"baseline_txt_{prof_name}.jsonl"
                    _touch_private_file(b_jsonl)
                    b_cmd = [
                        str(angryscan_bin),
                        "--workspace",
                        str(ws_dir),
                        "--json",
                        "scan",
                        "--profile",
                        str(profile_toml),
                        "--stream-out",
                        "jsonl",
                        "-o",
                        str(b_jsonl),
                        "--no-store",
                        *no_engines_flags,
                        *[str(unique_txt_baselines[k]) for k in sorted(unique_txt_baselines)],
                        *pack_flags,
                        *pubkey_flags,
                    ]
                    _run_cli_checked(cli_runner, b_cmd, context=f"baseline txt scan ({prof_name})")
                    b_rows = _load_jsonl(b_jsonl) if b_jsonl.is_file() else []
                    for row in b_rows:
                        brel = resolve_source_uri_to_rel_path(str(row.get("source_uri") or ""), documents_dir)
                        txt_baseline_findings[brel].append(row)

                headline_prof, attempted_prof, det_x_fmt_prof, skipped_rels_for_reveal = _score_synthetic_profile(
                    prof_name=prof_name,
                    generated_entries=generated_entries,
                    documents_dir=documents_dir,
                    findings_by_rel=findings_by_rel,
                    per_file_status=per_file_status,
                    unique_txt_baselines=unique_txt_baselines,
                    txt_baseline_findings=txt_baseline_findings,
                    active_record_scanner=active_record_scanner,
                    redactor=redactor,
                    misses=misses,
                    max_diagnostic_items=max_diagnostic_items,
                    missing_by_tier_fmt=missing_by_tier_fmt,
                    missing_by_fmt=missing_by_fmt,
                    bootstrap_b=bootstrap_b,
                    seed=seed,
                )
                headline_profiles[prof_name] = headline_prof
                attempted_profiles[prof_name] = attempted_prof
                det_x_fmt_profiles[prof_name] = det_x_fmt_prof
                locator_profiles[prof_name] = loc_stats.to_dict()

                if check_reveal and prof_name == "balanced":
                    reveal_check_report = _run_reveal_sanity_check(
                        angryscan_bin=angryscan_bin,
                        tmp_dir=tmp_dir,
                        documents_dir=documents_dir,
                        generated_entries=generated_entries,
                        skipped_rel_paths=skipped_rels_for_reveal,
                        findings_by_rel=findings_by_rel,
                        plugin_bundles=plugin_bundles,
                        plugin_pubkey=plugin_pubkey,
                        plugin_configs=parsed_plugin_configs,
                        no_engines=no_engines,
                        profile_toml=profile_toml,
                        pack_flags=pack_flags,
                        pubkey_flags=pubkey_flags,
                        cli_runner=cli_runner,
                    )
        finally:
            if capi_engine is not None:
                capi_engine.close()
    finally:
        try:
            tmp_dir_obj.cleanup()
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    provenance = collect_provenance_metadata(
        provenance_tier="tier_s",
        eval_only=True,
        splits_evaluated=[],
        pack_paths=resolved_pack_files,
        source_ids=[],
        repo_root=repo_root,
        angryscan_root=angryscan_root,
        registry_path=registry_path,
    )

    builtin_extractors_seen = sorted(
        {
            str(e.get("extractor_id"))
            for e in generated_entries
            if _resolve_support_tier(e) == "builtin" and e.get("extractor_id")
        }
    )
    encodings_seen = sorted(
        {
            str(e.get("encoding"))
            for e in generated_entries
            if _resolve_support_tier(e) == "builtin" and e.get("encoding")
        }
    )

    syn_diagnostics: dict[str, Any] = {
        "attempted_only": attempted_profiles,
        "detector_x_format": det_x_fmt_profiles,
        "locator_summary": locator_profiles,
        "canonical_record_baseline_status": canonical_record_baseline_status,
        "scan_summaries": scan_summaries,
        "engine_telemetry": engine_telemetry_profiles,
        "not_generated_missing_tool": {
            "total": len(missing_tool_entries),
            "by_support_tier": {k: dict(sorted(v.items())) for k, v in sorted(missing_by_tier_fmt.items())},
            "by_format": dict(sorted(missing_by_fmt.items())),
        },
        "coverage": {
            "builtin_extractors_expected": len(BUILTIN_EXTRACTOR_IDS or EXPECTED_22_BUILTIN_EXTRACTORS),
            "builtin_extractors_seen": builtin_extractors_seen,
            "encodings_seen": encodings_seen,
        },
        "reveal_check": reveal_check_report,
    }
    if object_telemetry:
        syn_diagnostics["object_telemetry"] = telemetry_profiles

    plugin_meta: dict[str, Any] = {
        "enabled": bool(installed_bundle_names),
        "bundle_count": len(installed_bundle_names),
        "bundles_installed": list(installed_bundle_names),
        "pubkey_provided": bool(_normalize_plugin_pubkeys(plugin_pubkey)),
        "no_engines": bool(no_engines),
    }
    if parsed_plugin_configs:
        plugin_meta["configs_applied"] = parsed_plugin_configs

    return {
        "boundary": "boundary_2",
        "tier": "synthetic",
        "include_value_hmac": bool(include_value_hmac),
        "plugins": plugin_meta,
        "bootstrap_b": bootstrap_b,
        "seed": seed,
        **provenance,
        "headline": {
            "metric": "end_to_end_recall",
            "profiles": headline_profiles,
        },
        "diagnostics": syn_diagnostics,
        "misses": misses,
    }


def _evaluate_protected_external_boundary2(
    *,
    tier: str,
    external_dir: Path,
    source_id: str | None,
    angryscan_bin: Path,
    packs: Sequence[Path] | None,
    pubkeys: Sequence[Path] | None,
    cli_runner: CliRunner,
    repo_root: Path,
    angryscan_root: Path,
    registry_path: Path,
    object_telemetry: bool = False,
    include_value_hmac: bool = False,
    plugin_dir: Path | Sequence[Path] | None = None,
    plugin_pubkey: str | Path | Sequence[str | Path] | None = None,
    plugin_configs: Sequence[str] = (),
    no_engines: bool = False,
    require_engine: str | None = None,
) -> dict[str, Any]:
    if not external_dir.exists():
        raise FileNotFoundError(f"External corpus path not found: {external_dir}")

    is_mocked_cli = cli_runner is not _default_cli_runner
    if not is_mocked_cli and not angryscan_bin.is_file():
        raise FileNotFoundError(f"angryscan binary not found: {angryscan_bin}")

    parsed_plugin_configs = parse_plugin_configs(plugin_configs)
    plugin_bundles = _resolve_plugin_bundles(plugin_dir)
    if parsed_plugin_configs and not plugin_bundles:
        raise ValueError("--plugin-config requires --plugin-dir")
    resolved_pack_files, _, pack_flags, pubkey_flags = _resolve_pack_and_pubkey_flags(
        packs=packs,
        pubkeys=pubkeys,
        require_existing_files=not is_mocked_cli,
    )

    eff_source_id = source_id or ("local_byod" if tier == "tier_c" else "external_tier_a")
    fp_mib_excluded = _load_registry_fp_exclusion(registry_path, eff_source_id)

    if external_dir.is_file():
        raw_files = [external_dir]
    else:
        raw_files = sorted(p for p in external_dir.rglob("*") if p.is_file())
    total_files = len(raw_files)
    total_raw_bytes = sum(p.stat().st_size for p in raw_files)

    redactor = EphemeralHmacRedactor()
    profiles_out: dict[str, Any] = {}
    locator_profiles: dict[str, Any] = {}
    telemetry_profiles: dict[str, Any] = {}
    engine_telemetry_profiles: dict[str, Any] = {}

    installed_bundle_names: list[str] = []
    tmp_dir_obj = tempfile.TemporaryDirectory(prefix="ads_eval_b2_prot_")
    tmp_dir = Path(tmp_dir_obj.name)
    _chmod_0700(tmp_dir)
    try:
        ws_dir = tmp_dir / "ws"
        create_temp_workspace(ws_dir)
        if plugin_bundles:
            installed_bundle_names = _install_plugins_in_workspace(
                angryscan_bin=angryscan_bin,
                ws_dir=ws_dir,
                bundles=plugin_bundles,
                plugin_pubkey=plugin_pubkey,
                cli_runner=cli_runner,
                plugin_configs=parsed_plugin_configs,
            )
        profiles_dir = tmp_dir / "profiles"
        profiles_dir.mkdir(parents=True, exist_ok=True)
        _chmod_0700(profiles_dir)

        for prof_name, scan_prof_setting, _ in CLI_PROFILES:
            profile_toml = profiles_dir / f"{prof_name}.toml"
            _write_private_text(
                profile_toml,
                build_profile_toml(prof_name, scan_prof_setting, include_raw_values=False),
            )
            stream_jsonl = tmp_dir / f"stream_{prof_name}.jsonl"
            _touch_private_file(stream_jsonl)

            telemetry_jsonl: Path | None = None
            telemetry_flags: list[str] = []
            if object_telemetry:
                telemetry_jsonl = tmp_dir / f"telemetry_{prof_name}.jsonl"
                _touch_private_file(telemetry_jsonl)
                telemetry_flags = ["--object-telemetry", str(telemetry_jsonl)]

            hmac_flags = ["--include-value-hmac"] if include_value_hmac else []
            no_engines_flags = ["--no-engines"] if no_engines else []
            scan_cmd = [
                str(angryscan_bin),
                "--workspace",
                str(ws_dir),
                "--json",
                "scan",
                "--profile",
                str(profile_toml),
                "--stream-out",
                "jsonl",
                "-o",
                str(stream_jsonl),
                "--no-store",
                *no_engines_flags,
                *telemetry_flags,
                *hmac_flags,
                str(external_dir),
                *pack_flags,
                *pubkey_flags,
            ]
            t0 = time.monotonic()
            res = _run_cli_checked(cli_runner, scan_cmd, context=f"protected angryscan scan ({prof_name})")
            wall_secs = max(time.monotonic() - t0, 1e-9)
            summary = _parse_json_stdout(res.stdout) or {}
            eng_tel = _extract_engine_telemetry(summary)
            engine_telemetry_profiles[prof_name] = eng_tel
            if require_engine:
                _validate_required_engine(
                    eng_tel,
                    require_engine=require_engine,
                    prof_name=prof_name,
                )
            skipped_by_reason = _normalize_skipped_by_reason(summary.get("skipped_by_reason"))
            if telemetry_jsonl is not None:
                tel_summary = _summarize_object_telemetry(telemetry_jsonl)
                telemetry_profiles[prof_name] = tel_summary
                if not skipped_by_reason and tel_summary["by_skip_reason"]:
                    skipped_by_reason = dict(tel_summary["by_skip_reason"])

            duration_ms = _float_or(summary, "duration_ms", wall_secs * 1000.0)
            duration_secs = max(duration_ms / 1000.0, 1e-9)

            loc_stats = _LocatorStats()
            det_counts: Counter[str] = Counter()
            fmt_counts: Counter[str] = Counter()
            anon_object_ids: set[str] = set()
            value_hmac_rows_count = 0
            distinct_value_hmacs: set[str] = set()
            total_findings = 0

            if stream_jsonl.is_file():
                with stream_jsonl.open("r", encoding="utf-8") as fh:
                    for raw_line in fh:
                        stripped = raw_line.strip()
                        if not stripped:
                            continue
                        row = json.loads(stripped)
                        if not isinstance(row, dict):
                            continue
                        total_findings += 1
                        src_uri = str(row.get("source_uri") or "")
                        if src_uri:
                            anon_object_ids.add(f"anon_{redactor.hmac_span(src_uri.encode('utf-8'))[:16]}")
                        vhmac = row.get("value_hmac")
                        if isinstance(vhmac, str) and vhmac:
                            value_hmac_rows_count += 1
                            distinct_value_hmacs.add(vhmac)
                        det_key = str(row.get("detector_key") or "unknown")
                        fmt = str(row.get("format") or "unknown")
                        det_counts[det_key] += 1
                        fmt_counts[fmt] += 1
                        loc_stats.record(fmt, row.get("locator"))

            discovered_objects = _int_or(summary, "discovered_objects", total_files)
            discovered_bytes = _int_or(summary, "discovered_bytes", total_raw_bytes)
            affected_objects = _int_or(summary, "affected_objects", len(anon_object_ids))
            skipped_objects = _int_or(summary, "skipped_objects", 0)
            errored_objects = _int_or(summary, "errored_objects", 0)
            clean_objects = _int_or(
                summary,
                "clean_objects",
                max(0, discovered_objects - affected_objects - skipped_objects - errored_objects),
            )
            parsed_objects = max(0, discovered_objects - skipped_objects - errored_objects)
            parse_success_rate = (
                round(parsed_objects / discovered_objects, 6) if discovered_objects > 0 else None
            )

            raw_mib = round(discovered_bytes / MIB_BYTES, 6) if discovered_bytes > 0 else 0.0
            speed = {
                "duration_ms": round(duration_ms, 3),
                "wall_ms": round(wall_secs * 1000.0, 3),
                "docs_per_sec": round(discovered_objects / duration_secs, 3) if discovered_objects > 0 else 0.0,
                "raw_mib_per_sec": round((discovered_bytes / MIB_BYTES) / duration_secs, 6)
                if discovered_bytes > 0
                else 0.0,
            }

            if fp_mib_excluded:
                noise_section: dict[str, Any] = {
                    "fp_mib_excluded": True,
                    "fp_per_raw_file_mib": None,
                    "fp_per_canonical_utf8_mib": None,
                    "fp_per_1000_docs": None,
                    "clean_doc_fp_rate": None,
                }
            else:
                noise_section = {
                    "fp_mib_excluded": False,
                    "total_findings": total_findings,
                    "raw_file_bytes": discovered_bytes,
                    "raw_file_mib": raw_mib,
                    "findings_per_raw_file_mib": (
                        round((total_findings * MIB_BYTES) / discovered_bytes, 6)
                        if discovered_bytes > 0
                        else None
                    ),
                    "affected_object_rate": (
                        round(affected_objects / discovered_objects, 6) if discovered_objects > 0 else None
                    ),
                    "fp_per_raw_file_mib": None,
                    "fp_per_canonical_utf8_mib": None,
                }

            prof_entry: dict[str, Any] = {
                "include_raw_values": False,
                "include_value_hmac": bool(include_value_hmac),
                "no_store": True,
                "scan_summary": {
                    "discovered_objects": discovered_objects,
                    "discovered_bytes": discovered_bytes,
                    "affected_objects": affected_objects,
                    "clean_objects": clean_objects,
                    "skipped_objects": skipped_objects,
                    "skipped_by_reason": skipped_by_reason,
                    "errored_objects": errored_objects,
                    "parsed_objects": parsed_objects,
                    "parse_success_rate": parse_success_rate,
                    "total_occurrences": _int_or(summary, "total_occurrences", total_findings),
                },
                "speed": speed,
                "noise": noise_section,
                "findings_count": total_findings,
                "affected_anon_ids_count": len(anon_object_ids),
                "findings_by_detector": dict(sorted(det_counts.items())),
                "findings_by_format": dict(sorted(fmt_counts.items())),
            }
            if include_value_hmac:
                prof_entry["value_hmac_rows_count"] = value_hmac_rows_count
                prof_entry["distinct_value_hmac_count"] = len(distinct_value_hmacs)
            profiles_out[prof_name] = prof_entry
            locator_profiles[prof_name] = loc_stats.to_dict()
    finally:
        try:
            tmp_dir_obj.cleanup()
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    provenance = collect_provenance_metadata(
        provenance_tier=tier,
        eval_only=True,
        splits_evaluated=[],
        pack_paths=resolved_pack_files,
        source_ids=[eff_source_id] if tier == "tier_a" else [],
        repo_root=repo_root,
        angryscan_root=angryscan_root,
        registry_path=registry_path,
    )

    metrics_scope = (
        ["parse", "speed", "skipped", "errored", "locator"]
        if fp_mib_excluded
        else ["parse", "speed", "skipped", "errored", "locator", "findings_density"]
    )

    prot_diagnostics: dict[str, Any] = {
        "locator_summary": locator_profiles,
        "engine_telemetry": engine_telemetry_profiles,
    }
    if object_telemetry:
        prot_diagnostics["object_telemetry"] = telemetry_profiles

    plugin_meta: dict[str, Any] = {
        "enabled": bool(installed_bundle_names),
        "bundle_count": len(installed_bundle_names),
        "bundles_installed": list(installed_bundle_names),
        "pubkey_provided": bool(_normalize_plugin_pubkeys(plugin_pubkey)),
        "no_engines": bool(no_engines),
    }
    if parsed_plugin_configs:
        plugin_meta["configs_applied"] = parsed_plugin_configs

    return {
        "boundary": "boundary_2",
        "tier": tier,
        "source_id": eff_source_id,
        "fp_mib_excluded": fp_mib_excluded,
        "metrics_scope": metrics_scope,
        "protected_mode": True,
        "include_raw_values": False,
        "include_value_hmac": bool(include_value_hmac),
        "plugins": plugin_meta,
        "no_store": True,
        "external_target_redacted": redactor.hmac_span(str(external_dir).encode("utf-8"))[:16],
        **provenance,
        "headline": {
            "metric": "parse_and_operational_summary",
            "profiles": profiles_out,
        },
        "diagnostics": prot_diagnostics,
        "misses": [],
    }


def evaluate_boundary2(
    *,
    tier: str = "synthetic",
    manifest_path: Path | None = None,
    documents_dir: Path = DEFAULT_DOCUMENTS_V2_DIR,
    external_dir: Path | None = None,
    source_id: str | None = None,
    angryscan_bin: Path | None = None,
    lib_path: Path | None = None,
    packs: Sequence[Path] | None = None,
    pubkeys: Sequence[Path] | None = None,
    check_reveal: bool = False,
    include_raw_values: bool | None = None,
    cli_runner: CliRunner | None = None,
    record_scanner: RecordScanner | None = None,
    _capi_lib_override: Any = None,
    repo_root: Path = REPO_ROOT,
    angryscan_root: Path = DEFAULT_ANGRYSCAN_ROOT,
    registry_path: Path = DEFAULT_REGISTRY_PATH,
    max_diagnostic_items: int = 1000,
    bootstrap_b: int = DEFAULT_BOOTSTRAP_B,
    seed: int = DEFAULT_SEED,
    object_telemetry: bool = False,
    include_value_hmac: bool = False,
    plugin_dir: Path | Sequence[Path] | None = None,
    plugin_pubkey: str | Path | Sequence[str | Path] | None = None,
    plugin_configs: Sequence[str] = (),
    no_engines: bool = False,
    require_engine: str | None = None,
) -> dict[str, Any]:
    """Run Boundary 2 evaluation in `synthetic` or protected `tier_a`/`tier_c` mode."""
    if bootstrap_b < 1000:
        raise ValueError(f"bootstrap_b must be >= 1000, got {bootstrap_b}")
    norm_tier = tier.strip().lower()
    if norm_tier not in ("synthetic", "tier_a", "tier_c"):
        raise ValueError(f"Unsupported tier {tier!r}; expected 'synthetic', 'tier_a', or 'tier_c'")

    if norm_tier in ("tier_a", "tier_c"):
        if include_raw_values is True:
            raise PrivacyPolicyError(
                f"--include-raw-values is strictly forbidden in {norm_tier} protected mode"
            )
        if check_reveal:
            raise PrivacyPolicyError(
                f"--check-reveal is strictly forbidden in {norm_tier} protected mode"
            )
        if external_dir is None:
            raise ValueError(f"--external-dir (or --local-corpus) is required for tier={norm_tier}")
        return _evaluate_protected_external_boundary2(
            tier=norm_tier,
            external_dir=external_dir,
            source_id=source_id,
            angryscan_bin=angryscan_bin or _resolve_default_bin(),
            packs=packs,
            pubkeys=pubkeys,
            cli_runner=cli_runner or _default_cli_runner,
            repo_root=repo_root,
            angryscan_root=angryscan_root,
            registry_path=registry_path,
            object_telemetry=object_telemetry,
            include_value_hmac=include_value_hmac,
            plugin_dir=plugin_dir,
            plugin_pubkey=plugin_pubkey,
            plugin_configs=plugin_configs,
            no_engines=no_engines,
            require_engine=require_engine,
        )

    if external_dir is not None:
        raise PrivacyPolicyError("--external-dir / --local-corpus cannot be used with --tier synthetic")

    eff_manifest = manifest_path or (documents_dir / "manifest.jsonl")
    lib_path_explicit = lib_path is not None
    eff_lib = lib_path if lib_path_explicit else _resolve_default_lib()
    return _evaluate_synthetic_boundary2(
        manifest_path=eff_manifest,
        documents_dir=documents_dir,
        angryscan_bin=angryscan_bin or _resolve_default_bin(),
        lib_path=eff_lib,
        lib_path_explicit=lib_path_explicit,
        packs=packs,
        pubkeys=pubkeys,
        check_reveal=check_reveal,
        cli_runner=cli_runner or _default_cli_runner,
        record_scanner=record_scanner,
        _capi_lib_override=_capi_lib_override,
        repo_root=repo_root,
        angryscan_root=angryscan_root,
        registry_path=registry_path,
        max_diagnostic_items=max_diagnostic_items,
        bootstrap_b=bootstrap_b,
        seed=seed,
        object_telemetry=object_telemetry,
        include_value_hmac=include_value_hmac,
        plugin_dir=plugin_dir,
        plugin_pubkey=plugin_pubkey,
        plugin_configs=plugin_configs,
        no_engines=no_engines,
        require_engine=require_engine,
    )


def format_text_report(report: dict[str, Any]) -> str:
    """Format Boundary 2 evaluation report with Headline Score prominently first."""
    tier = report.get("tier")
    if tier in ("tier_a", "tier_c"):
        lines = [
            f"Boundary 2 Protected Evaluation (tier={tier}, provenance_tier={report['provenance_tier']}, "
            f"source_id={report.get('source_id')}, fp_mib_excluded={report.get('fp_mib_excluded')}, "
            f"eval_only={report['eval_only']})",
        ]
        for prof_name in ("balanced", "high_recall"):
            p = report["headline"]["profiles"][prof_name]
            ss = p["scan_summary"]
            sp = p["speed"]
            lines.append(
                f"  [{prof_name}] Objects: total={ss['discovered_objects']} affected={ss['affected_objects']} "
                f"clean={ss['clean_objects']} skipped={ss['skipped_objects']} errored={ss['errored_objects']} "
                f"parse_rate={ss['parse_success_rate']} | speed={sp['docs_per_sec']} docs/s ({sp['raw_mib_per_sec']} MiB/s)"
            )
            if p["noise"].get("fp_mib_excluded"):
                lines.append(f"  [{prof_name}] Noise: FP/MiB EXCLUDED (fp_mib_excluded=true)")
            else:
                lines.append(
                    f"  [{prof_name}] Findings density: total={p['findings_count']} "
                    f"findings/MiB={p['noise'].get('findings_per_raw_file_mib')}"
                )
        return "\n".join(lines)

    lines = [
        f"Boundary 2 Headline Score: End-to-End Recall (tier={report['provenance_tier']}, eval_only={report['eval_only']})",
    ]
    profiles = report["headline"]["profiles"]
    for prof_name in ("balanced", "high_recall"):
        for stier in SUPPORT_TIERS:
            if stier not in profiles[prof_name]:
                continue
            s = profiles[prof_name][stier]
            m = s["micro"]
            nz = s["noise"]
            lines.append(
                f"  [{prof_name}][{stier}] End-to-End Micro: TP={m['tp']} FP={m['fp']} FN={m['fn']} "
                f"P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f} | "
                f"Macro_all R={s['macro_all']['recall']} Macro_sup R={s['macro_supported']['recall']}"
            )
            lines.append(
                f"  [{prof_name}][{stier}] Noise: FP/raw_MiB={nz['fp_per_raw_file_mib']} "
                f"FP/canon_MiB={nz['fp_per_canonical_utf8_mib']} "
                f"FP/1000docs={nz['fp_per_1000_docs']} CleanDocFPRate={nz['clean_doc_fp_rate']}"
            )
            att = report["diagnostics"]["attempted_only"][prof_name][stier]["micro"]
            cnts = s["counts"]
            lines.append(
                f"  [{prof_name}][{stier}] Attempted-Only Recall={att['recall']:.4f} "
                f"(processed={cnts['processed_objects']} skipped={cnts['skipped_objects']} "
                f"errored={cnts['errored_objects']} missing_tool={cnts['not_generated_missing_tool']})"
            )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Boundary 2 evaluation runner for documents_v2 and Tier A/C external binaries."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to documents_v2 manifest.jsonl (default: <documents-dir>/manifest.jsonl).",
    )
    parser.add_argument(
        "--documents-dir",
        type=Path,
        default=DEFAULT_DOCUMENTS_V2_DIR,
        help=f"Path to synthetic documents_v2 directory (default: {DEFAULT_DOCUMENTS_V2_DIR}).",
    )
    parser.add_argument(
        "--external-dir",
        type=Path,
        default=None,
        help="Path to external Tier A (DocLayNet, SpamAssassin) or Tier C binary corpus.",
    )
    parser.add_argument(
        "--local-corpus",
        type=Path,
        default=None,
        help="Alias for Tier C BYOD local corpus path (implies --tier tier_c unless overridden).",
    )
    parser.add_argument(
        "--tier",
        choices=("synthetic", "tier_a", "tier_c"),
        default=None,
        help="Evaluation tier: synthetic, tier_a, or tier_c (default: synthetic; tier_c with --local-corpus).",
    )
    parser.add_argument(
        "--source-id",
        type=str,
        default=None,
        help="Dataset source_id from registry.toml (e.g. doclaynet, spamassassin).",
    )
    parser.add_argument(
        "--angryscan-bin",
        type=Path,
        default=_resolve_default_bin(),
        help="Path to angryscan CLI binary.",
    )
    parser.add_argument(
        "--lib-path",
        "--lib",
        dest="lib_path",
        type=Path,
        default=None,
        help="Path to libangryscan.so for canonical_record baselines.",
    )
    parser.add_argument(
        "--packs",
        type=Path,
        action="extend",
        nargs="+",
        default=None,
        help=f"Pack directory or .adspack file(s) (default: {DEFAULT_PACKS_PATH}).",
    )
    parser.add_argument(
        "--pubkey",
        type=Path,
        action="append",
        default=None,
        help=f"Ed25519 .pub key file or directory (default: {DEFAULT_PUBKEY_PATH}).",
    )
    parser.add_argument(
        "--out-report",
        "--report",
        dest="out_report",
        type=Path,
        default=None,
        help="Optional output path for JSON evaluation report.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Stdout output format (default: text).",
    )
    parser.add_argument(
        "--check-reveal",
        action="store_true",
        help="Run synthetic --save-store + reveal sanity check (<100k locators/object; forbidden on Tier A/C).",
    )
    parser.add_argument(
        "--include-raw-values",
        action="store_true",
        help="Explicitly request raw values (allowed only in synthetic mode; rejected on Tier A/C).",
    )
    parser.add_argument(
        "--object-telemetry",
        action="store_true",
        help="Collect aggregated O(1)-RAM --object-telemetry inside 0700 temp dir (deleted in finally; zero source_uri in report).",
    )
    parser.add_argument(
        "--include-value-hmac",
        action="store_true",
        help="Pass --include-value-hmac to angryscan scan (opt-in keyed HMAC without raw PII).",
    )
    parser.add_argument(
        "--plugin-dir",
        type=Path,
        action="append",
        default=None,
        help="Optional repeatable directory of signed *.adsbundle files (or single .adsbundle file) to install in temp workspace.",
    )
    parser.add_argument(
        "--plugin-pubkey",
        type=str,
        action="append",
        default=None,
        help="Optional repeatable Ed25519 hex public key or .pub file passed to `angryscan plugin install --pubkey --trust`.",
    )
    parser.add_argument(
        "--plugin-config",
        type=str,
        action="append",
        default=[],
        metavar="PLUGIN_ID=JSON",
        help="Repeatable per-plugin JSON configuration override applied via `angryscan plugin config <ID> --set ...`.",
    )
    parser.add_argument(
        "--no-engines",
        action="store_true",
        help="Pass --no-engines to angryscan scan (force pure-Rust engine).",
    )
    parser.add_argument(
        "--require-engine",
        type=str,
        default=None,
        help="Fail unless engine backend `<backend_id>` is active with compact_fallback_active=false and fallback_rule_count=0.",
    )
    parser.add_argument(
        "--bootstrap-b",
        type=int,
        default=DEFAULT_BOOTSTRAP_B,
        help=f"Cluster block-bootstrap iterations B >= 1000 (default: {DEFAULT_BOOTSTRAP_B}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic bootstrap PRNG seed (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--max-diagnostic-items",
        type=int,
        default=1000,
        help="Maximum diagnostic miss entries stored in synthetic reports (-1 for unlimited).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.external_dir is not None and args.local_corpus is not None:
            raise ValueError("Pass either --external-dir or --local-corpus, not both")
        external_dir = args.external_dir if args.external_dir is not None else args.local_corpus
        if args.tier is not None:
            eff_tier = args.tier
            if external_dir is not None and eff_tier == "synthetic":
                raise PrivacyPolicyError("--external-dir / --local-corpus cannot be used with --tier synthetic")
        elif args.local_corpus is not None:
            eff_tier = "tier_c"
        elif args.external_dir is not None:
            eff_tier = "tier_a"
        else:
            eff_tier = "synthetic"

        report = evaluate_boundary2(
            tier=eff_tier,
            manifest_path=args.manifest,
            documents_dir=args.documents_dir,
            external_dir=external_dir,
            source_id=args.source_id,
            angryscan_bin=args.angryscan_bin,
            lib_path=args.lib_path,
            packs=args.packs,
            pubkeys=args.pubkey,
            check_reveal=args.check_reveal,
            include_raw_values=True if args.include_raw_values else None,
            max_diagnostic_items=args.max_diagnostic_items,
            bootstrap_b=args.bootstrap_b,
            seed=args.seed,
            object_telemetry=args.object_telemetry,
            include_value_hmac=args.include_value_hmac,
            plugin_dir=args.plugin_dir,
            plugin_pubkey=args.plugin_pubkey,
            plugin_configs=args.plugin_config,
            no_engines=args.no_engines,
            require_engine=args.require_engine,
        )
    except PrivacyPolicyError as exc:
        print(f"privacy error: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError, OSError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.out_report is not None:
        args.out_report.parent.mkdir(parents=True, exist_ok=True)
        args.out_report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_text_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
