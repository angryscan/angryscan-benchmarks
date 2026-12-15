#!/usr/bin/env python3
"""End-to-end multi-format document evaluation driver for angryscan."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = Path("/home/stellalupus/work/ads/angryscan/target/debug/angryscan")
DEFAULT_PACKS = Path("/home/stellalupus/work/ads/angryscan-detectors/dist")
DEFAULT_PUBKEY = Path("/home/stellalupus/work/ads/angryscan-detectors/dist/ci.pub")
DEFAULT_DOCUMENTS_DIR = REPO_ROOT / "documents"
DEFAULT_MANIFEST = DEFAULT_DOCUMENTS_DIR / "manifest.jsonl"

FORBIDDEN_TIER_S_PATH_PARTS: frozenset[str] = frozenset(
    {
        ".cache",
        "tier_a",
        "tier_b",
        "tier_c",
        "hosted_splits",
        "documents_v2",
        "local_corpus",
        "byod",
    }
)
_FORBIDDEN_TOKEN_RE = re.compile(
    r"(?:^|[._-])(tier_a|tier_b|tier_c|hosted_splits|documents_v2|local_corpus|byod)(?:$|[._-])"
)
FORBIDDEN_ORIGINS: frozenset[str] = frozenset(
    {
        "host_gold",
        "real_hosted_injection",
        "real_court_cases",
        "real_news_wikinews",
        "real_news_chaskor_wikinews",
        "real_code_regex_obfuscated",
        "real_oss_code",
        "real_zh_ner",
        "real_system_logs",
        "valid_synthetic",
        "local_byod",
    }
)


class TierPolicyError(ValueError):
    """Raised when a non-Tier-S path or Tier A/B/C provenance is passed to eval_documents.py."""


def _check_path_parts(path: Path, *, label: str) -> None:
    for part in path.parts:
        pl = part.lower()
        if pl in FORBIDDEN_TIER_S_PATH_PARTS or _FORBIDDEN_TOKEN_RE.search(pl):
            raise TierPolicyError(
                f"refusing non-Tier-S {label} {str(path)!r}: eval_documents.py is restricted strictly to Tier S documents/"
            )


def validate_tier_s_path(path: Path, *, label: str = "input path") -> Path:
    """Validate both raw and resolved path (following symlinks) against forbidden .cache/ and Tier A/B/C locations."""
    abs_path = path.absolute()
    _check_path_parts(abs_path, label=label)
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError) as exc:
        raise TierPolicyError(f"refusing unresolvable {label} {str(path)!r}: {exc}") from exc
    _check_path_parts(resolved, label=f"resolved {label}")
    return resolved


def validate_tier_s_metadata(obj: dict[str, Any], *, context: str) -> None:
    """Reject records carrying Tier A/B/C provenance metadata or eval_only=true."""
    for field_name in ("provenance_tier", "tier"):
        raw_tier = obj.get(field_name)
        if raw_tier is not None:
            norm = str(raw_tier).strip().lower()
            if norm != "tier_s":
                raise TierPolicyError(
                    f"{context}: refusing {field_name}={raw_tier!r} (eval_documents.py only accepts Tier S)"
                )
    if obj.get("eval_only") is True:
        raise TierPolicyError(f"{context}: refusing eval_only=true record in Tier S eval_documents.py")
    raw_source_id = obj.get("source_id")
    if isinstance(raw_source_id, str) and raw_source_id.strip().lower() in {"local_corpus", "byod"}:
        raise TierPolicyError(f"{context}: refusing source_id={raw_source_id!r} in Tier S eval_documents.py")
    raw_origin = obj.get("origin")
    if isinstance(raw_origin, str) and raw_origin.strip().lower() in FORBIDDEN_ORIGINS:
        raise TierPolicyError(f"{context}: refusing real/hosted origin={raw_origin!r} in Tier S eval_documents.py")


def validate_documents_tree(documents_dir: Path) -> None:
    """Ensure documents_dir and every file/symlink inside it stay inside Tier S and never resolve to .cache/ or Tier A/B/C."""
    docs_res = validate_tier_s_path(documents_dir, label="--documents-dir")
    if not documents_dir.is_dir():
        return
    for root, dirnames, filenames in os.walk(documents_dir, followlinks=False):
        root_path = Path(root)
        for name in dirnames + filenames:
            item = root_path / name
            item_res = validate_tier_s_path(item, label="document entry")
            if item.is_symlink():
                if item_res != docs_res and docs_res not in item_res.parents:
                    raise TierPolicyError(
                        f"refusing symlink {str(item)!r} escaping documents directory to {str(item_res)!r}"
                    )

FORMATS_ORDER: tuple[str, ...] = (
    "txt",
    "csv",
    "tsv",
    "json",
    "jsonl",
    "yaml",
    "xml",
    "html",
    "docx",
    "xlsx",
    "ods",
    "odt",
    "pdf",
    "zip",
)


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


def create_temp_workspace(ws_dir: Path) -> tuple[Path, Path]:
    """Create a temporary angryscan workspace with 0600 hex key_file and config.toml.

    Uses `config.toml` matching `crates/ads-config/src/paths.rs` (`WorkspacePaths::config_file`)
    and `crates/ads-config/src/model.rs` (`WorkspaceConfig`, `KeyProviderSetting::KeyFile`),
    ensuring zero OS keystore calls.
    """
    ws_dir.mkdir(parents=True, exist_ok=True)
    keys_dir = ws_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(keys_dir, 0o700)
    except OSError:
        pass

    key_path = keys_dir / "master.key"
    key_hex = secrets.token_hex(32)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (key_hex + "\n").encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(key_path, 0o600)

    config_path = ws_dir / "config.toml"
    key_path_toml = json.dumps(str(key_path.resolve()))
    config_toml = (
        "schema_version = 1\n"
        f'key_provider = {{ mode = "key_file", path = {key_path_toml} }}\n'
    )
    config_path.write_text(config_toml, encoding="utf-8")
    return config_path, key_path


def _file_uri_to_path_str(source_uri: str) -> str:
    if source_uri.startswith("file://"):
        rest = source_uri[len("file://") :]
        if rest.startswith("localhost/"):
            rest = rest[len("localhost") :]
        if len(rest) >= 3 and rest[0] == "/" and rest[1].isalpha() and rest[2] == ":":
            return rest[1:]
        return rest
    return source_uri


def resolve_source_uri_to_rel_path(source_uri: str, documents_dir: Path) -> str:
    """Resolve an ExportFindingDto `source_uri` to a POSIX path relative to `documents_dir`."""
    raw_path_str = _file_uri_to_path_str(source_uri)
    docs_abs = documents_dir.absolute()
    docs_res = documents_dir.resolve()

    candidates = [raw_path_str]
    unquoted = unquote(raw_path_str)
    if unquoted != raw_path_str:
        candidates.append(unquoted)

    for cand in candidates:
        p = Path(cand)
        if not p.is_absolute():
            return p.as_posix().lstrip("./")
        for base in (docs_abs, docs_res):
            try:
                return p.relative_to(base).as_posix()
            except ValueError:
                pass
            try:
                return p.resolve().relative_to(base).as_posix()
            except (ValueError, OSError):
                pass
    return Path(raw_path_str).as_posix()


def load_manifest(manifest_path: Path, *, documents_dir: Path | None = None) -> list[dict[str, Any]]:
    """Load documents/manifest.jsonl entries after enforcing Tier S path and provenance guards."""
    validate_tier_s_path(manifest_path, label="--manifest")
    if documents_dir is not None:
        validate_tier_s_path(documents_dir, label="--documents-dir")
    if not manifest_path.is_file():
        raise FileNotFoundError(f"manifest file not found: {manifest_path}")
    entries: list[dict[str, Any]] = []
    with manifest_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict) or not isinstance(obj.get("rel_path"), str):
                raise ValueError(f"{manifest_path}:{line_no}: invalid manifest entry")
            ctx = f"{manifest_path}:{line_no}"
            validate_tier_s_metadata(obj, context=ctx)
            rel_p = Path(obj["rel_path"])
            _check_path_parts(rel_p, label=f"{ctx} rel_path")
            if documents_dir is not None:
                validate_tier_s_path(documents_dir / rel_p, label=f"{ctx} document path")
            entries.append(obj)
    return entries


def load_exported_findings(export_jsonl_path: Path) -> list[dict[str, Any]]:
    """Load ExportFindingDto JSONL records produced by `angryscan export --format jsonl`."""
    validate_tier_s_path(export_jsonl_path, label="export JSONL")
    if not export_jsonl_path.is_file():
        raise FileNotFoundError(f"exported JSONL file not found: {export_jsonl_path}")
    findings: list[dict[str, Any]] = []
    with export_jsonl_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"{export_jsonl_path}:{line_no}: finding line must be an object")
            validate_tier_s_metadata(obj, context=f"{export_jsonl_path}:{line_no}")
            findings.append(obj)
    return findings


def _matches_negative_trap(raw_value: str | None, trap: str) -> bool:
    if not isinstance(raw_value, str) or not raw_value:
        return False
    trap_rhs = trap.split("=", 1)[1] if "=" in trap else trap
    if raw_value == trap or raw_value == trap_rhs:
        return True
    if len(raw_value) >= 3 and (raw_value in trap_rhs or trap_rhs in raw_value):
        return True
    return False


def evaluate_documents(
    manifest_entries: list[dict[str, Any]],
    exported_findings: list[dict[str, Any]],
    documents_dir: Path,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Match exported findings against manifest.jsonl and aggregate metrics."""
    validate_tier_s_path(documents_dir, label="--documents-dir")
    if manifest_path is not None:
        validate_tier_s_path(manifest_path, label="--manifest")

    manifest_rel: str | None = None
    if manifest_path is not None:
        manifest_rel = resolve_source_uri_to_rel_path(str(manifest_path.resolve()), documents_dir)

    manifest_by_rel: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(manifest_entries):
        validate_tier_s_metadata(entry, context=f"manifest_entries[{idx}]")
        rel_p = Path(entry["rel_path"])
        _check_path_parts(rel_p, label=f"manifest_entries[{idx}] rel_path")
        validate_tier_s_path(documents_dir / rel_p, label=f"manifest_entries[{idx}] document path")
        rel = rel_p.as_posix()
        manifest_by_rel[rel] = entry

    findings_by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for idx, finding in enumerate(exported_findings):
        validate_tier_s_metadata(finding, context=f"exported_findings[{idx}]")
        src_uri = str(finding.get("source_uri") or "")
        if src_uri:
            _check_path_parts(Path(_file_uri_to_path_str(src_uri)), label=f"exported_findings[{idx}] source_uri")
        rel = resolve_source_uri_to_rel_path(src_uri, documents_dir)
        if manifest_rel is not None and rel == manifest_rel:
            # Skip findings inside manifest.jsonl itself when manifest lives inside documents_dir.
            continue
        findings_by_rel[rel].append(finding)

    fmt_counts: dict[str, dict[str, int]] = defaultdict(
        lambda: {"documents": 0, "tp": 0, "fp": 0, "fn": 0, "negative_trap_hits": 0}
    )
    det_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    negative_trap_hits: list[dict[str, Any]] = []
    misses: list[dict[str, Any]] = []

    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_findings_evaluated = 0

    for entry in manifest_entries:
        rel = Path(entry["rel_path"]).as_posix()
        fmt = str(entry.get("format") or Path(rel).suffix.lstrip(".").lower() or "unknown")
        expected_values = list(entry.get("expected_values") or [])
        traps = [str(t) for t in (entry.get("negative_traps") or [])]
        doc_findings = findings_by_rel.get(rel, [])
        total_findings_evaluated += len(doc_findings)

        fmt_counts[fmt]["documents"] += 1

        matched_exp = [False] * len(expected_values)
        matched_find = [False] * len(doc_findings)

        for j, finding in enumerate(doc_findings):
            f_det = str(finding.get("detector_key") or "")
            f_val = finding.get("raw_value")
            for i, exp in enumerate(expected_values):
                if matched_exp[i]:
                    continue
                if exp.get("detector_key") == f_det and exp.get("value") == f_val:
                    matched_exp[i] = True
                    matched_find[j] = True
                    fmt_counts[fmt]["tp"] += 1
                    det_counts[f_det]["tp"] += 1
                    total_tp += 1
                    break

        for j, finding in enumerate(doc_findings):
            if matched_find[j]:
                continue
            f_det = str(finding.get("detector_key") or "")
            f_val = finding.get("raw_value")
            fmt_counts[fmt]["fp"] += 1
            det_counts[f_det]["fp"] += 1
            total_fp += 1

            matched_traps = [t for t in traps if _matches_negative_trap(f_val, t)]
            if matched_traps:
                fmt_counts[fmt]["negative_trap_hits"] += 1
                negative_trap_hits.append(
                    {
                        "rel_path": rel,
                        "format": fmt,
                        "detector_key": f_det,
                        "raw_value": f_val,
                        "trap": matched_traps[0],
                    }
                )
            misses.append(
                {
                    "kind": "FP",
                    "rel_path": rel,
                    "format": fmt,
                    "detector_key": f_det,
                    "raw_value": f_val,
                    "locator": finding.get("locator"),
                }
            )

        for i, exp in enumerate(expected_values):
            if matched_exp[i]:
                continue
            e_det = str(exp.get("detector_key") or "")
            e_val = exp.get("value")
            fmt_counts[fmt]["fn"] += 1
            det_counts[e_det]["fn"] += 1
            total_fn += 1
            misses.append(
                {
                    "kind": "FN",
                    "rel_path": rel,
                    "format": fmt,
                    "detector_key": e_det,
                    "expected_value": e_val,
                }
            )

    # Also account for findings from any extra files not listed in manifest (other than manifest itself)
    for rel, extra_findings in sorted(findings_by_rel.items()):
        if rel in manifest_by_rel:
            continue
        fmt = Path(rel).suffix.lstrip(".").lower() or "unknown"
        for finding in extra_findings:
            total_findings_evaluated += 1
            f_det = str(finding.get("detector_key") or "")
            fmt_counts[fmt]["fp"] += 1
            det_counts[f_det]["fp"] += 1
            total_fp += 1
            misses.append(
                {
                    "kind": "FP",
                    "rel_path": rel,
                    "format": fmt,
                    "detector_key": f_det,
                    "raw_value": finding.get("raw_value"),
                    "locator": finding.get("locator"),
                    "details": "finding in unlisted file",
                }
            )

    per_format: dict[str, dict[str, Any]] = {}
    ordered_fmts = [f for f in FORMATS_ORDER if f in fmt_counts] + sorted(
        f for f in fmt_counts if f not in FORMATS_ORDER
    )
    for fmt in ordered_fmts:
        c = fmt_counts[fmt]
        p, r, f1 = _prf(c["tp"], c["fp"], c["fn"])
        per_format[fmt] = {
            "documents": c["documents"],
            "tp": c["tp"],
            "fp": c["fp"],
            "fn": c["fn"],
            "precision": round(p, 6),
            "recall": round(r, 6),
            "f1": round(f1, 6),
            "negative_trap_hits": c["negative_trap_hits"],
        }

    per_detector: dict[str, dict[str, Any]] = {}
    for det in sorted(det_counts):
        c = det_counts[det]
        p, r, f1 = _prf(c["tp"], c["fp"], c["fn"])
        per_detector[det] = {
            "tp": c["tp"],
            "fp": c["fp"],
            "fn": c["fn"],
            "precision": round(p, 6),
            "recall": round(r, 6),
            "f1": round(f1, 6),
        }

    sum_p, sum_r, sum_f1 = _prf(total_tp, total_fp, total_fn)
    return {
        "summary": {
            "documents_count": len(manifest_entries),
            "findings_count": total_findings_evaluated,
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "precision": round(sum_p, 6),
            "recall": round(sum_r, 6),
            "f1": round(sum_f1, 6),
            "negative_trap_hits": len(negative_trap_hits),
        },
        "per_format": per_format,
        "per_detector": per_detector,
        "negative_trap_hits": negative_trap_hits,
        "misses": misses,
    }


def _resolve_pack_paths(raw_packs: list[Path] | None) -> list[Path]:
    targets = raw_packs if raw_packs else [DEFAULT_PACKS]
    resolved: list[Path] = []
    for t in targets:
        if t.is_dir():
            files = sorted(t.glob("*.adspack"))
            if not files:
                raise FileNotFoundError(f"no *.adspack files found in {t}")
            resolved.append(t)
        elif t.is_file():
            resolved.append(t)
        else:
            raise FileNotFoundError(f"pack path not found: {t}")
    return resolved


def run_eval(
    bin_path: Path,
    packs: list[Path] | None,
    pubkeys: list[Path] | None,
    documents_dir: Path,
    manifest_path: Path,
) -> dict[str, Any]:
    """Execute angryscan scan + export in an isolated temp workspace and evaluate against manifest."""
    validate_tier_s_path(documents_dir, label="--documents-dir")
    validate_tier_s_path(manifest_path, label="--manifest")
    validate_documents_tree(documents_dir)

    if not bin_path.is_file():
        raise FileNotFoundError(f"angryscan binary not found: {bin_path}")
    if not documents_dir.is_dir():
        raise FileNotFoundError(f"documents directory not found: {documents_dir}")

    pack_paths = _resolve_pack_paths(packs)
    pubkey_paths = pubkeys if pubkeys else [DEFAULT_PUBKEY]
    for pk in pubkey_paths:
        if not pk.exists():
            raise FileNotFoundError(f"pubkey path not found: {pk}")

    manifest_entries = load_manifest(manifest_path, documents_dir=documents_dir)

    pack_flags: list[str] = []
    for p in pack_paths:
        pack_flags.extend(["--packs", str(p)])
    pubkey_flags: list[str] = []
    for pk in pubkey_paths:
        pubkey_flags.extend(["--pubkey", str(pk)])

    with tempfile.TemporaryDirectory(prefix="ads_eval_docs_") as tmp:
        tmp_path = Path(tmp)
        ws_dir = tmp_path / "ws"
        create_temp_workspace(ws_dir)

        scan_cmd = [
            str(bin_path),
            "--workspace",
            str(ws_dir),
            "--json",
            "scan",
            str(documents_dir),
            "--include-raw-values",
            *pack_flags,
            *pubkey_flags,
        ]
        scan_proc = subprocess.run(scan_cmd, capture_output=True, text=True, check=False)
        if scan_proc.returncode != 0:
            raise RuntimeError(
                f"angryscan scan failed (exit={scan_proc.returncode}): {scan_proc.stderr.strip()}"
            )
        scan_payload = json.loads(scan_proc.stdout)
        scan_id = scan_payload.get("scan_ulid") or scan_payload.get("scan_id")
        if not isinstance(scan_id, str) or not scan_id:
            raise RuntimeError(f"missing scan_ulid in angryscan scan --json output: {scan_proc.stdout}")

        export_jsonl_path = tmp_path / "export.jsonl"
        export_cmd = [
            str(bin_path),
            "--workspace",
            str(ws_dir),
            "export",
            scan_id,
            "--format",
            "jsonl",
            "--include-raw-values",
            "-o",
            str(export_jsonl_path),
            *pack_flags,
            *pubkey_flags,
        ]
        export_proc = subprocess.run(export_cmd, capture_output=True, text=True, check=False)
        if export_proc.returncode != 0:
            raise RuntimeError(
                f"angryscan export failed (exit={export_proc.returncode}): {export_proc.stderr.strip()}"
            )

        exported_findings = load_exported_findings(export_jsonl_path)

    result = evaluate_documents(
        manifest_entries=manifest_entries,
        exported_findings=exported_findings,
        documents_dir=documents_dir,
        manifest_path=manifest_path,
    )
    result["scan"] = {
        "scan_id": scan_id,
        "bin": str(bin_path),
        "packs": [str(p) for p in pack_paths],
        "pubkeys": [str(pk) for pk in pubkey_paths],
        "documents_dir": str(documents_dir),
        "manifest": str(manifest_path),
    }
    return result


def format_text_report(result: dict[str, Any]) -> str:
    """Format document evaluation metrics into readable tables."""
    s = result["summary"]
    lines = [
        f"Documents Evaluation Summary (docs={s['documents_count']}, findings={s['findings_count']})",
        f"  Overall: TP={s['tp']} FP={s['fp']} FN={s['fn']}  "
        f"Precision={s['precision']:.4f} Recall={s['recall']:.4f} F1={s['f1']:.4f}  "
        f"negative_trap_hits={s['negative_trap_hits']}",
        "",
        "By Format:",
    ]
    fmt_hdr = f"{'Format':<8} {'Docs':>5} {'TP':>5} {'FP':>5} {'FN':>5} {'Prec':>7} {'Rec':>7} {'F1':>7} {'Traps':>6}"
    lines.append(fmt_hdr)
    lines.append("-" * len(fmt_hdr))
    for fmt, m in result["per_format"].items():
        lines.append(
            f"{'.' + fmt:<8} {m['documents']:>5} {m['tp']:>5} {m['fp']:>5} {m['fn']:>5} "
            f"{m['precision']:>7.4f} {m['recall']:>7.4f} {m['f1']:>7.4f} {m['negative_trap_hits']:>6}"
        )

    lines.append("")
    lines.append("By Detector:")
    det_hdr = f"{'Detector':<30} {'TP':>5} {'FP':>5} {'FN':>5} {'Prec':>7} {'Rec':>7} {'F1':>7}"
    lines.append(det_hdr)
    lines.append("-" * len(det_hdr))
    for det, m in result["per_detector"].items():
        lines.append(
            f"{det:<30} {m['tp']:>5} {m['fp']:>5} {m['fn']:>5} "
            f"{m['precision']:>7.4f} {m['recall']:>7.4f} {m['f1']:>7.4f}"
        )

    traps = result.get("negative_trap_hits") or []
    if traps:
        lines.append("")
        lines.append(f"Negative Trap Hits ({len(traps)}):")
        for hit in traps[:20]:
            lines.append(
                f"  {hit['rel_path']} [{hit['detector_key']}] value={hit['raw_value']!r} matched trap {hit['trap']!r}"
            )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run angryscan scan + jsonl export on documents/ and evaluate against manifest.jsonl."
    )
    parser.add_argument("--bin", type=Path, default=DEFAULT_BIN, help=f"Path to angryscan binary (default: {DEFAULT_BIN}).")
    parser.add_argument(
        "--packs",
        type=Path,
        action="extend",
        nargs="+",
        default=None,
        help=f"Pack directory or .adspack file(s) (default: {DEFAULT_PACKS}).",
    )
    parser.add_argument(
        "--pubkey",
        type=Path,
        action="append",
        default=None,
        help=f"Ed25519 .pub key file or directory (default: {DEFAULT_PUBKEY}).",
    )
    parser.add_argument(
        "--documents-dir",
        "--docs-dir",
        dest="documents_dir",
        type=Path,
        default=DEFAULT_DOCUMENTS_DIR,
        help=f"Directory of Tier S test documents (default: {DEFAULT_DOCUMENTS_DIR}).",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help=f"Path to manifest.jsonl (default: {DEFAULT_MANIFEST}).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Stdout output format (default: text).",
    )
    parser.add_argument("--out", type=Path, default=None, help="Optional path to write JSON evaluation report.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = run_eval(
            bin_path=args.bin,
            packs=args.packs,
            pubkeys=args.pubkey,
            documents_dir=args.documents_dir,
            manifest_path=args.manifest,
        )
    except TierPolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (PermissionError, FileNotFoundError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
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
