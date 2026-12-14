"""Integrity and leakage checks for angryscan-benchmarks splits, negative_noise, and documents."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from ._synth import ALL_103_DETECTORS
except ImportError:
    from _synth import ALL_103_DETECTORS

DEFAULT_PACKS_DIR = Path("/home/stellalupus/work/ads/angryscan-detectors/packs")
SPLITS: tuple[str, ...] = ("train", "dev", "holdout")
REQUIRED_14_FORMATS: frozenset[str] = frozenset({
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
})
MIN_NEGATIVE_NOISE_BYTES = 5 * 1024 * 1024  # 5 MiB


def load_expected_detectors(packs_dir: Path | None, explicit: bool) -> set[str]:
    """Load canonical detector keys from packs_dir YAML files or fallback to ALL_103_DETECTORS."""
    if packs_dir is not None and packs_dir.is_dir():
        keys: set[str] = set()
        for yaml_path in sorted(packs_dir.glob("*/detectors/*.yaml")):
            text = yaml_path.read_text(encoding="utf-8")
            m = re.search(r'^key:\s*"?([^"\n]+)"?', text, re.MULTILINE)
            if m:
                keys.add(m.group(1).strip())
        if keys:
            return keys
        raise ValueError(f"No detector YAML files found in packs directory: {packs_dir}")
    if explicit:
        raise FileNotFoundError(f"Packs directory does not exist: {packs_dir}")
    return set(ALL_103_DETECTORS)


def _iter_jsonl(path: Path) -> list[tuple[int, dict[str, Any]]]:
    rows: list[tuple[int, dict[str, Any]]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{line_no}: JSONL entry must be an object")
            rows.append((line_no, obj))
    return rows


def _validate_case_payload(loc: str, obj: dict[str, Any]) -> None:
    medium = obj.get("medium")
    if medium not in ("text", "record"):
        raise ValueError(f"{loc}: invalid or missing 'medium' ({medium!r})")
    if medium == "text":
        if not isinstance(obj.get("text"), str):
            raise ValueError(f"{loc}: medium='text' requires string 'text'")
    else:
        fields = obj.get("fields")
        if not isinstance(fields, list) or not fields:
            raise ValueError(f"{loc}: medium='record' requires non-empty list 'fields'")
        for idx, fld in enumerate(fields):
            if not isinstance(fld, dict) or not isinstance(fld.get("name"), str) or not isinstance(fld.get("value"), str):
                raise ValueError(f"{loc}: fields[{idx}] must have string 'name' and 'value'")


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _validate_expected_spans(loc: str, obj: dict[str, Any]) -> list[str]:
    expected = obj.get("expected")
    if not isinstance(expected, list):
        raise ValueError(f"{loc}: 'expected' must be a list")
    medium = obj["medium"]
    keys: list[str] = []
    for idx, exp in enumerate(expected):
        if not isinstance(exp, dict):
            raise ValueError(f"{loc}: expected[{idx}] must be an object")
        det = exp.get("detector_key")
        val = exp.get("value")
        if not isinstance(det, str) or not det or not isinstance(val, str):
            raise ValueError(f"{loc}: expected[{idx}] requires non-empty 'detector_key' and string 'value'")
        keys.append(det)

        start = exp.get("start")
        end = exp.get("end")
        if start is None or end is None:
            raise ValueError(f"{loc}: expected[{idx}] must specify both integer 'start' and 'end'")
        if not _is_int(start) or not _is_int(end) or start < 0 or start >= end:
            raise ValueError(f"{loc}: expected[{idx}] invalid span start={start!r}, end={end!r}")

        if medium == "text":
            raw_bytes = obj["text"].encode("utf-8")
        else:
            fidx = exp.get("field_index")
            fields = obj["fields"]
            if not _is_int(fidx) or fidx < 0 or fidx >= len(fields):
                raise ValueError(f"{loc}: expected[{idx}] invalid field_index={fidx!r}")
            raw_bytes = fields[fidx]["value"].encode("utf-8")

        if end > len(raw_bytes):
            raise ValueError(f"{loc}: expected[{idx}] end={end} exceeds UTF-8 byte length {len(raw_bytes)}")
        try:
            sliced = raw_bytes[start:end].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{loc}: expected[{idx}] span [{start}:{end}] is not valid UTF-8: {exc}") from exc
        if sliced != val:
            raise ValueError(
                f"{loc}: expected[{idx}] span mismatch: bytes[{start}:{end}]={sliced!r} != value={val!r}"
            )
    return keys


def _norm_record_sig(fields: list[dict[str, str]]) -> tuple[tuple[str, str], ...]:
    return tuple((f["name"].strip().lower(), f["value"].strip()) for f in fields)


def check_splits(root: Path, expected_detectors: set[str]) -> list[str]:
    """Validate splits/{train,dev,holdout} schema, spans, cross-split disjointness, and coverage."""
    errors: list[str] = []
    splits_dir = root / "splits"
    if not splits_dir.is_dir():
        return [f"Missing splits directory: {splits_dir}"]

    seen_ids: dict[str, str] = {}
    seen_texts: dict[str, str] = {}
    seen_records: dict[tuple[tuple[str, str], ...], str] = {}
    all_covered: set[str] = set()

    for split in SPLITS:
        sdir = splits_dir / split
        if not sdir.is_dir():
            errors.append(f"Missing split directory: {sdir}")
            continue
        jsonl_files = sorted(sdir.glob("*.jsonl"))
        if not jsonl_files:
            errors.append(f"No .jsonl files found in {sdir}")
            continue

        split_covered: set[str] = set()
        saw_tier1 = False

        for jpath in jsonl_files:
            try:
                rows = _iter_jsonl(jpath)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            if not rows:
                errors.append(f"Empty JSONL file: {jpath}")
                continue
            for line_no, obj in rows:
                loc = f"{jpath}:{line_no}"
                cid = obj.get("id")
                if not isinstance(cid, str) or not cid:
                    errors.append(f"{loc}: missing or empty 'id'")
                    continue
                if cid in seen_ids:
                    errors.append(f"{loc}: duplicate case id '{cid}' (already in {seen_ids[cid]})")
                else:
                    seen_ids[cid] = f"{split}/{jpath.name}"

                if obj.get("split") != split:
                    errors.append(f"{loc}: field 'split'={obj.get('split')!r} != '{split}'")

                tags = obj.get("tags", [])
                if not isinstance(tags, list):
                    errors.append(f"{loc}: 'tags' must be a list")
                elif "tier1" in tags:
                    saw_tier1 = True

                try:
                    _validate_case_payload(loc, obj)
                    det_keys = _validate_expected_spans(loc, obj)
                except ValueError as exc:
                    errors.append(str(exc))
                    continue

                split_covered.update(det_keys)
                all_covered.update(det_keys)

                if obj["medium"] == "text":
                    txt = obj["text"]
                    prev_split = seen_texts.get(txt)
                    if prev_split is not None and prev_split != split:
                        errors.append(f"{loc}: text overlap between '{prev_split}' and '{split}'")
                    elif prev_split is None:
                        seen_texts[txt] = split
                else:
                    sig = _norm_record_sig(obj["fields"])
                    prev_split = seen_records.get(sig)
                    if prev_split is not None and prev_split != split:
                        errors.append(f"{loc}: record fields overlap between '{prev_split}' and '{split}'")
                    elif prev_split is None:
                        seen_records[sig] = split

        if not saw_tier1:
            errors.append(f"Split '{split}' has no cases tagged with 'tier1'")
        missing_in_split = sorted(expected_detectors - split_covered)
        if missing_in_split:
            errors.append(
                f"Split '{split}' missing {len(missing_in_split)} detector(s): {missing_in_split[:10]}"
            )

    missing_global = sorted(expected_detectors - all_covered)
    if missing_global:
        errors.append(f"Global splits missing {len(missing_global)} detector(s): {missing_global[:10]}")

    return errors


def check_negative_noise(root: Path, min_bytes: int = MIN_NEGATIVE_NOISE_BYTES) -> tuple[list[str], int]:
    """Validate negative_noise/*.jsonl has expected == [] and >= 5 MiB payload bytes."""
    errors: list[str] = []
    noise_dir = root / "negative_noise"
    if not noise_dir.is_dir():
        return [f"Missing negative_noise directory: {noise_dir}"], 0

    files = sorted(noise_dir.glob("*.jsonl"))
    if not files:
        return [f"No .jsonl files found in {noise_dir}"], 0

    total_bytes = 0
    seen_ids: set[str] = set()
    for jpath in files:
        try:
            rows = _iter_jsonl(jpath)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        for line_no, obj in rows:
            loc = f"{jpath}:{line_no}"
            cid = obj.get("id")
            if not isinstance(cid, str) or not cid:
                errors.append(f"{loc}: missing or empty 'id'")
            elif cid in seen_ids:
                errors.append(f"{loc}: duplicate negative_noise id '{cid}'")
            else:
                seen_ids.add(cid)

            if obj.get("expected") != []:
                errors.append(f"{loc}: negative_noise case must have expected == []")
                continue

            try:
                _validate_case_payload(loc, obj)
            except ValueError as exc:
                errors.append(str(exc))
                continue

            if obj["medium"] == "text":
                total_bytes += len(obj["text"].encode("utf-8"))
            else:
                total_bytes += sum(
                    len(f["name"].encode("utf-8")) + len(f["value"].encode("utf-8"))
                    for f in obj["fields"]
                )

    if total_bytes < min_bytes:
        errors.append(
            f"negative_noise payload bytes {total_bytes} < required {min_bytes} (5 MiB)"
        )
    return errors, total_bytes


def check_documents(root: Path) -> list[str]:
    """Validate documents/manifest.jsonl if present (60..100 files, all 14 formats, existing paths)."""
    manifest_path = root / "documents" / "manifest.jsonl"
    if not manifest_path.exists():
        return []

    errors: list[str] = []
    docs_root = root / "documents"
    try:
        rows = _iter_jsonl(manifest_path)
    except ValueError as exc:
        return [str(exc)]

    if not (60 <= len(rows) <= 100):
        errors.append(f"documents/manifest.jsonl count {len(rows)} not in [60, 100]")

    seen_formats: set[str] = set()
    seen_paths: set[str] = set()
    for line_no, obj in rows:
        loc = f"{manifest_path}:{line_no}"
        rel_path = obj.get("rel_path")
        fmt = obj.get("format")
        profile = obj.get("profile")
        counts = obj.get("expected_counts_by_detector")
        values = obj.get("expected_values")
        traps = obj.get("negative_traps")

        if not isinstance(rel_path, str) or not rel_path:
            errors.append(f"{loc}: missing 'rel_path'")
            continue
        if rel_path in seen_paths:
            errors.append(f"{loc}: duplicate rel_path '{rel_path}'")
        seen_paths.add(rel_path)

        fpath = docs_root / rel_path
        if not fpath.is_file() or fpath.stat().st_size == 0:
            errors.append(f"{loc}: missing or empty document file '{fpath}'")

        if not isinstance(fmt, str) or fmt not in REQUIRED_14_FORMATS:
            errors.append(f"{loc}: unknown format '{fmt}'")
        else:
            seen_formats.add(fmt)

        if profile not in ("balanced", "high_recall"):
            errors.append(f"{loc}: invalid profile '{profile}'")

        if not isinstance(counts, dict) or not isinstance(values, list) or not isinstance(traps, list):
            errors.append(f"{loc}: expected_counts_by_detector/expected_values/negative_traps invalid types")
            continue

        actual_counts = Counter(v.get("detector_key") for v in values if isinstance(v, dict))
        if dict(actual_counts) != counts:
            errors.append(f"{loc}: expected_counts_by_detector {counts} != values counts {dict(actual_counts)}")

    missing_formats = sorted(REQUIRED_14_FORMATS - seen_formats)
    if missing_formats:
        errors.append(f"documents/manifest.jsonl missing formats: {missing_formats}")

    return errors


def run_checks(root: Path, packs_dir: Path | None = DEFAULT_PACKS_DIR, packs_explicit: bool = False) -> tuple[bool, list[str], dict[str, Any]]:
    """Run all benchmark validation checks and return (ok, errors, stats)."""
    expected_detectors = load_expected_detectors(packs_dir, explicit=packs_explicit)
    errors: list[str] = []
    errors.extend(check_splits(root, expected_detectors))
    noise_errors, noise_bytes = check_negative_noise(root)
    errors.extend(noise_errors)
    errors.extend(check_documents(root))
    stats = {
        "detectors_expected": len(expected_detectors),
        "negative_noise_bytes": noise_bytes,
    }
    return (len(errors) == 0), errors, stats


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate angryscan-benchmarks splits, negative_noise, and documents.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="Benchmark repo root")
    parser.add_argument("--packs-dir", type=Path, default=None, help="Path to angryscan-detectors/packs")
    args = parser.parse_args()

    packs_explicit = args.packs_dir is not None
    packs_dir = args.packs_dir if packs_explicit else DEFAULT_PACKS_DIR
    try:
        ok, errors, stats = run_checks(args.root, packs_dir=packs_dir, packs_explicit=packs_explicit)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not ok:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: splits validated (detectors={stats['detectors_expected']}), "
        f"negative_noise={stats['negative_noise_bytes']} bytes, documents verified"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
