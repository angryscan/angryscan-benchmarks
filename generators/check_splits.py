"""Integrity and leakage checks for angryscan-benchmarks splits, negative_noise, documents, and optional .cache/ v2 artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter, defaultdict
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

# Known external/real host markers strictly forbidden inside Git-tracked Tier S `splits/`.
FORBIDDEN_TIER_S_PROVENANCE: frozenset[str] = frozenset({"tier_a", "tier_b", "tier_c"})
FORBIDDEN_TIER_S_ORIGINS: frozenset[str] = frozenset({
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
})
FORBIDDEN_HOSTED_OSS_SOURCES: frozenset[str] = frozenset({"code_search_net_mit", "oss_tarballs", "the_stack_smol"})

# Built-in (22 extractors) + official_plugins + future_plugin_ocr format registry fallback (M3a).
BUILTIN_V2_FORMATS: frozenset[str] = frozenset({
    "txt",
    "log",
    "env",
    "ini",
    "toml",
    "py",
    "rs",
    "csv",
    "tsv",
    "json",
    "jsonl",
    "yaml",
    "xml",
    "html",
    "docx",
    "xlsx",
    "pptx",
    "ods",
    "odt",
    "odp",
    "pdf",
    "zip",
    "tar",
    "gz",
    "tgz",
    "zst",
    "tzst",
    "bz2",
    "tbz2",
    "7z",
    "eml",
    "mbox",
    "rtf",
    "epub",
})
OFFICIAL_PLUGIN_V2_FORMATS: frozenset[str] = frozenset({
    "ole2",
    "pdf_complex",
    "sqlite",
    "parquet",
    "rar",
    "doc",
    "xls",
    "ppt",
    "msg",
})
FUTURE_PLUGIN_OCR_V2_FORMATS: frozenset[str] = frozenset({
    "pdf_scanned",
    "png",
    "tiff",
})
VALID_V2_SUPPORT_TIERS: frozenset[str] = frozenset({"builtin", "official_plugins", "future_plugin_ocr"})
EXPECTED_22_BUILTIN_EXTRACTORS: frozenset[str] = frozenset({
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
})
MAX_CROSS_SPLIT_MINHASH_JACCARD = 0.80
_MINHASH_NUM_PERM = 128
_MINHASH_LSH_BANDS = 32
_MINHASH_LSH_ROWS = 4
_MASK64 = 0xFFFFFFFFFFFFFFFF


def _build_minhash_coeffs(num_perm: int = _MINHASH_NUM_PERM) -> tuple[tuple[int, int], ...]:
    rng = random.Random(0x5EED2025)
    coeffs: list[tuple[int, int]] = []
    for _ in range(num_perm):
        a = rng.getrandbits(64) | 1
        b = rng.getrandbits(64)
        coeffs.append((a, b))
    return tuple(coeffs)


_MINHASH_COEFFS = _build_minhash_coeffs()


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


def _validate_expected_spans(
    loc: str,
    obj: dict[str, Any],
    *,
    field_name: str = "expected",
    allow_host_gold_none_detector: bool = False,
) -> list[str]:
    expected = obj.get(field_name)
    if not isinstance(expected, list):
        raise ValueError(f"{loc}: '{field_name}' must be a list")
    medium = obj["medium"]
    keys: list[str] = []
    for idx, exp in enumerate(expected):
        if not isinstance(exp, dict):
            raise ValueError(f"{loc}: {field_name}[{idx}] must be an object")
        det = exp.get("detector_key")
        val = exp.get("value")
        origin = exp.get("origin")
        label = exp.get("label")

        if not isinstance(val, str):
            raise ValueError(f"{loc}: {field_name}[{idx}] requires string 'value'")

        if allow_host_gold_none_detector and origin == "host_gold" and det is None:
            if not isinstance(label, str) or not label:
                raise ValueError(
                    f"{loc}: {field_name}[{idx}] host_gold span with detector_key=None requires non-empty 'label'"
                )
        else:
            if not isinstance(det, str) or not det:
                raise ValueError(
                    f"{loc}: {field_name}[{idx}] requires non-empty 'detector_key' and string 'value'"
                )
            keys.append(det)

        start = exp.get("start")
        end = exp.get("end")
        if start is None or end is None:
            raise ValueError(f"{loc}: {field_name}[{idx}] must specify both integer 'start' and 'end'")
        if not _is_int(start) or not _is_int(end) or start < 0 or start >= end:
            raise ValueError(f"{loc}: {field_name}[{idx}] invalid span start={start!r}, end={end!r}")

        if medium == "text":
            raw_bytes = obj["text"].encode("utf-8")
        else:
            fidx = exp.get("field_index")
            fields = obj["fields"]
            if not _is_int(fidx) or fidx < 0 or fidx >= len(fields):
                raise ValueError(f"{loc}: {field_name}[{idx}] invalid field_index={fidx!r}")
            raw_bytes = fields[fidx]["value"].encode("utf-8")

        if end > len(raw_bytes):
            raise ValueError(f"{loc}: {field_name}[{idx}] end={end} exceeds UTF-8 byte length {len(raw_bytes)}")
        try:
            sliced = raw_bytes[start:end].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{loc}: {field_name}[{idx}] span [{start}:{end}] is not valid UTF-8: {exc}") from exc
        if sliced != val:
            raise ValueError(
                f"{loc}: {field_name}[{idx}] span mismatch: bytes[{start}:{end}]={sliced!r} != value={val!r}"
            )
    return keys


def _norm_record_sig(fields: list[dict[str, str]]) -> tuple[tuple[str, str], ...]:
    return tuple((f["name"].strip().lower(), f["value"].strip()) for f in fields)


def _check_no_real_host_in_tier_s(loc: str, obj: dict[str, Any]) -> str | None:
    """Reject any real-host provenance or hosted-injection markers inside Git `splits/`."""
    prov = obj.get("provenance_tier")
    if isinstance(prov, str) and prov.strip().lower() in FORBIDDEN_TIER_S_PROVENANCE:
        return f"{loc}: real host provenance_tier={prov!r} is forbidden in Git splits/"
    if prov is not None and str(prov).strip().lower() != "tier_s":
        return f"{loc}: unexpected provenance_tier={prov!r} in Git splits/"

    for host_key in ("host_source", "host_doc_id", "host_skeleton_hash", "source_group_id"):
        if obj.get(host_key):
            return f"{loc}: real host field '{host_key}' is forbidden in Git splits/"

    src_id = obj.get("source_id")
    if isinstance(src_id, str) and src_id.strip():
        return f"{loc}: external source_id={src_id!r} is forbidden in Git splits/"

    origin = obj.get("origin")
    if isinstance(origin, str) and origin.strip().lower() in FORBIDDEN_TIER_S_ORIGINS:
        return f"{loc}: external origin={origin!r} is forbidden in Git splits/"

    tags = obj.get("tags")
    if isinstance(tags, list):
        for t in tags:
            if isinstance(t, str) and (t == "real_hosted_injection" or t.startswith("host:")):
                return f"{loc}: real host tag {t!r} is forbidden in Git splits/"

    for span_field in ("expected", "spans"):
        items = obj.get(span_field)
        if isinstance(items, list):
            for sp in items:
                if isinstance(sp, dict) and sp.get("origin") in ("host_gold", "injected"):
                    return f"{loc}: hosted span origin={sp.get('origin')!r} is forbidden in Git splits/"
    return None


def check_splits(root: Path, expected_detectors: set[str]) -> list[str]:
    """Validate splits/{train,dev,holdout} schema, spans, cross-split disjointness, zero real hosts, and coverage."""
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
                real_host_err = _check_no_real_host_in_tier_s(loc, obj)
                if real_host_err:
                    errors.append(real_host_err)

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


# ---------------------------------------------------------------------------
# Hosted splits (.cache/hosted_splits/) validation & MinHash 5-gram check
# ---------------------------------------------------------------------------


def normalize_skeleton_text(text: str) -> str:
    """Normalize case and collapse whitespace prior to UTF-8 5-gram shingling."""
    return re.sub(r"\s+", " ", text.lower()).strip()


def char_utf8_5gram_shingles(norm_text: str) -> set[bytes]:
    """Build character-level UTF-8 5-gram shingles from normalized text."""
    if not norm_text:
        return set()
    if len(norm_text) < 5:
        return {norm_text.encode("utf-8")}
    return {norm_text[i : i + 5].encode("utf-8") for i in range(len(norm_text) - 4)}


def compute_minhash_signature(shingles: set[bytes], num_perm: int = _MINHASH_NUM_PERM) -> tuple[int, ...]:
    """Compute a deterministic 64-bit MinHash signature over UTF-8 5-gram shingles."""
    if not shingles:
        return (0,) * num_perm
    base_hashes = [
        int.from_bytes(hashlib.blake2b(sh, digest_size=8).digest(), "little")
        for sh in shingles
    ]
    sig: list[int] = []
    for a, b in _MINHASH_COEFFS[:num_perm]:
        sig.append(min(((a * h + b) & _MASK64) for h in base_hashes))
    return tuple(sig)


def minhash_jaccard(sig_a: tuple[int, ...], sig_b: tuple[int, ...]) -> float:
    if not sig_a or len(sig_a) != len(sig_b):
        return 0.0
    matches = sum(1 for x, y in zip(sig_a, sig_b) if x == y)
    return matches / len(sig_a)


def exact_jaccard(shingles_a: set[bytes], shingles_b: set[bytes]) -> float:
    if not shingles_a or not shingles_b:
        return 0.0
    union_len = len(shingles_a | shingles_b)
    if union_len == 0:
        return 0.0
    return len(shingles_a & shingles_b) / union_len


def _strip_byte_ranges(text: str, ranges: list[tuple[int, int]]) -> str:
    if not ranges:
        return text
    raw = text.encode("utf-8")
    merged: list[tuple[int, int]] = []
    for s, e in sorted(ranges):
        s_clamped = max(0, min(s, len(raw)))
        e_clamped = max(s_clamped, min(e, len(raw)))
        if merged and s_clamped <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e_clamped))
        else:
            merged.append((s_clamped, e_clamped))
    parts: list[bytes] = []
    cur = 0
    for s, e in merged:
        if s > cur:
            parts.append(raw[cur:s])
            parts.append(b" ")
        cur = e
    if cur < len(raw):
        parts.append(raw[cur:])
    return b"".join(parts).decode("utf-8", errors="ignore")


def _extract_host_skeleton(obj: dict[str, Any]) -> str:
    """Recover normalized host skeleton by masking out injected block/fields or `origin == 'injected'` spans."""
    spans = obj.get("expected") if isinstance(obj.get("expected"), list) else obj.get("spans") or []
    if obj["medium"] == "text":
        block_span = obj.get("injected_block_span")
        if (
            isinstance(block_span, list)
            and len(block_span) == 2
            and _is_int(block_span[0])
            and _is_int(block_span[1])
            and 0 <= block_span[0] < block_span[1]
        ):
            inj_ranges = [(int(block_span[0]), int(block_span[1]))]
        else:
            inj_ranges = [
                (int(sp["start"]), int(sp["end"]))
                for sp in spans
                if isinstance(sp, dict)
                and sp.get("origin") == "injected"
                and _is_int(sp.get("start"))
                and _is_int(sp.get("end"))
            ]
        stripped = _strip_byte_ranges(obj["text"], inj_ranges)
        return normalize_skeleton_text(stripped)

    fields = obj["fields"]
    inj_by_field: dict[int, list[tuple[int, int]]] = defaultdict(list)
    inj_fields: set[int] = set()
    gold_fields: set[int] = set()

    for sp in spans:
        if not isinstance(sp, dict) or not _is_int(sp.get("field_index")):
            continue
        fidx = int(sp["field_index"])
        if sp.get("origin") == "host_gold":
            gold_fields.add(fidx)
        elif sp.get("origin") == "injected":
            if _is_int(sp.get("start")) and _is_int(sp.get("end")):
                inj_by_field[fidx].append((int(sp["start"]), int(sp["end"])))
            inj_fields.add(fidx)

    explicit_inj_fidx = obj.get("injected_field_index")
    if _is_int(explicit_inj_fidx) and 0 <= explicit_inj_fidx < len(fields):
        inj_fields.add(int(explicit_inj_fidx))
    inj_fields -= gold_fields

    parts: list[str] = []
    for idx, fld in enumerate(fields):
        if idx in inj_fields:
            continue
        val = _strip_byte_ranges(fld["value"], inj_by_field.get(idx, []))
        if val.strip():
            parts.append(val)
    if not parts:
        parts = [_strip_byte_ranges(fld["value"], inj_by_field.get(idx, [])) for idx, fld in enumerate(fields)]
    return normalize_skeleton_text(" ".join(parts))


def check_hosted_splits(
    hosted_dir: Path,
    expected_detectors: set[str],
    *,
    max_jaccard: float = MAX_CROSS_SPLIT_MINHASH_JACCARD,
    check_coverage: bool = True,
) -> list[str]:
    """Validate `.cache/hosted_splits/` schema, spans, group/doc disjointness, and MinHash <= 0.80."""
    if not hosted_dir.is_dir():
        return [f"Missing hosted_splits directory: {hosted_dir}"]

    errors: list[str] = []
    seen_ids: dict[str, str] = {}
    seen_source_groups: dict[str, str] = {}
    seen_host_docs: dict[str, str] = {}
    seen_skeleton_hashes: dict[str, tuple[str, str]] = {}
    skeletons_by_split: dict[str, dict[str, str]] = {s: {} for s in SPLITS}
    covered_by_split: dict[str, set[str]] = {s: set() for s in SPLITS}
    all_covered: set[str] = set()

    for split in SPLITS:
        sdir = hosted_dir / split
        if not sdir.is_dir():
            errors.append(f"Missing hosted split directory: {sdir}")
            continue
        jsonl_files = sorted(sdir.glob("*.jsonl"))
        if not jsonl_files:
            errors.append(f"No .jsonl files found in {sdir}")
            continue

        for jpath in jsonl_files:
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
                    continue
                if cid in seen_ids:
                    errors.append(f"{loc}: duplicate hosted case id '{cid}' (already in {seen_ids[cid]})")
                else:
                    seen_ids[cid] = f"{split}/{jpath.name}"

                if obj.get("split") != split:
                    errors.append(f"{loc}: field 'split'={obj.get('split')!r} != '{split}'")

                prov = obj.get("provenance_tier")
                if prov not in ("tier_a", "tier_b"):
                    errors.append(f"{loc}: invalid hosted provenance_tier={prov!r}")

                eval_only = obj.get("eval_only")
                if not isinstance(eval_only, bool):
                    errors.append(f"{loc}: 'eval_only' must be a bool")
                raw_source_id = obj.get("source_id")
                raw_host_source = obj.get("host_source")
                norm_source_id = raw_source_id.strip().lower() if isinstance(raw_source_id, str) else ""
                norm_host_source = raw_host_source.strip().lower() if isinstance(raw_host_source, str) else ""
                if norm_source_id and norm_host_source and norm_source_id != norm_host_source:
                    errors.append(
                        f"{loc}: mismatched source_id={norm_source_id!r} and host_source={norm_host_source!r}"
                    )
                present_sources = {s for s in (norm_source_id, norm_host_source) if s}
                if not present_sources:
                    errors.append(f"{loc}: missing 'source_id' and 'host_source'")
                for s_val in sorted(present_sources):
                    if s_val in FORBIDDEN_HOSTED_OSS_SOURCES:
                        errors.append(f"{loc}: forbidden unlabeled OSS host source={s_val!r}")
                if (present_sources & {"cluener2020", "loghub"}) and prov != "tier_b":
                    errors.append(
                        f"{loc}: Tier B host source={sorted(present_sources)!r} must set provenance_tier='tier_b'"
                    )
                if (prov == "tier_b" or (present_sources & {"cluener2020", "loghub"})) and eval_only is not True:
                    errors.append(f"{loc}: Tier B hosted record must set eval_only=True")

                sgid = obj.get("source_group_id")
                if not isinstance(sgid, str) or not sgid:
                    errors.append(f"{loc}: missing or empty 'source_group_id'")
                else:
                    prev_sg = seen_source_groups.get(sgid)
                    if prev_sg is not None and prev_sg != split:
                        errors.append(
                            f"{loc}: cross-split source_group_id overlap '{sgid}' between '{prev_sg}' and '{split}'"
                        )
                    elif prev_sg is None:
                        seen_source_groups[sgid] = split

                hdid = obj.get("host_doc_id")
                if not isinstance(hdid, str) or not hdid:
                    errors.append(f"{loc}: missing or empty 'host_doc_id'")
                else:
                    prev_hd = seen_host_docs.get(hdid)
                    if prev_hd is not None and prev_hd != split:
                        errors.append(
                            f"{loc}: cross-split host_doc_id overlap '{hdid}' between '{prev_hd}' and '{split}'"
                        )
                    elif prev_hd is None:
                        seen_host_docs[hdid] = split

                skel_hash = obj.get("host_skeleton_hash")
                if isinstance(skel_hash, str) and skel_hash:
                    prev_sh = seen_skeleton_hashes.get(skel_hash)
                    if prev_sh is not None and prev_sh[0] != split:
                        errors.append(
                            f"{loc}: cross-split host_skeleton_hash overlap '{skel_hash}' "
                            f"between '{prev_sh[0]}' ({prev_sh[1]}) and '{split}'"
                        )
                    elif prev_sh is None:
                        seen_skeleton_hashes[skel_hash] = (split, loc)

                try:
                    _validate_case_payload(loc, obj)
                    span_field = "expected" if "expected" in obj else "spans"
                    det_keys = _validate_expected_spans(
                        loc,
                        obj,
                        field_name=span_field,
                        allow_host_gold_none_detector=True,
                    )
                    if "expected" in obj and "spans" in obj:
                        _validate_expected_spans(
                            loc,
                            obj,
                            field_name="spans",
                            allow_host_gold_none_detector=True,
                        )
                except ValueError as exc:
                    errors.append(str(exc))
                    continue

                spans_list = obj.get(span_field, [])
                inj_keys = [
                    sp["detector_key"]
                    for sp in spans_list
                    if isinstance(sp, dict)
                    and sp.get("origin", "injected") == "injected"
                    and isinstance(sp.get("detector_key"), str)
                ]
                covered_keys = inj_keys if inj_keys else det_keys
                covered_by_split[split].update(covered_keys)
                all_covered.update(covered_keys)

                norm_skel = _extract_host_skeleton(obj)
                if norm_skel and norm_skel not in skeletons_by_split[split]:
                    skeletons_by_split[split][norm_skel] = loc

    if check_coverage:
        missing_holdout = sorted(expected_detectors - covered_by_split["holdout"])
        if missing_holdout:
            errors.append(
                f"Hosted holdout split missing {len(missing_holdout)} detector(s): {missing_holdout[:10]}"
            )
        missing_global = sorted(expected_detectors - all_covered)
        if missing_global:
            errors.append(
                f"Hosted splits globally missing {len(missing_global)} detector(s): {missing_global[:10]}"
            )

    # Cross-split host skeleton similarity check via UTF-8 5-gram shingles + MinHash LSH
    entries: list[tuple[str, str, str, set[bytes], tuple[int, ...]]] = []
    for split in SPLITS:
        for norm_skel, loc in sorted(skeletons_by_split[split].items(), key=lambda item: item[1]):
            shingles = char_utf8_5gram_shingles(norm_skel)
            if not shingles:
                continue
            sig = compute_minhash_signature(shingles)
            entries.append((split, loc, norm_skel, shingles, sig))

    candidate_pairs: set[tuple[int, int]] = set()
    if len(entries) <= 300:
        for i in range(len(entries)):
            for j in range(i + 1, len(entries)):
                if entries[i][0] != entries[j][0]:
                    candidate_pairs.add((i, j))
    else:
        buckets: dict[tuple[int, tuple[int, ...]], list[int]] = defaultdict(list)
        for idx, entry in enumerate(entries):
            sig = entry[4]
            for b in range(_MINHASH_LSH_BANDS):
                start = b * _MINHASH_LSH_ROWS
                band_key = (b, sig[start : start + _MINHASH_LSH_ROWS])
                buckets[band_key].append(idx)
        for idxs in buckets.values():
            if len(idxs) < 2:
                continue
            for pos_a in range(len(idxs)):
                ia = idxs[pos_a]
                for pos_b in range(pos_a + 1, len(idxs)):
                    ib = idxs[pos_b]
                    if entries[ia][0] != entries[ib][0]:
                        pair = (ia, ib) if ia < ib else (ib, ia)
                        candidate_pairs.add(pair)

    dup_reports = 0
    for ia, ib in sorted(candidate_pairs):
        sp_a, loc_a, _, sh_a, sig_a = entries[ia]
        sp_b, loc_b, _, sh_b, sig_b = entries[ib]
        mh_est = minhash_jaccard(sig_a, sig_b)
        ex_jac = exact_jaccard(sh_a, sh_b)
        if ex_jac > max_jaccard:
            errors.append(
                f"Cross-split MinHash 5-gram host skeleton duplicate (jaccard={ex_jac:.3f} > {max_jaccard:.2f}, "
                f"minhash={mh_est:.3f}) between {sp_a} ({loc_a}) and {sp_b} ({loc_b})"
            )
            dup_reports += 1
            if dup_reports >= 20:
                break

    return errors


# ---------------------------------------------------------------------------
# Negative noise & documents (Tier S + optional v2 FORMAT_REGISTRY)
# ---------------------------------------------------------------------------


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


def _load_v2_format_registry(
    custom_registry: dict[str, Any] | list[Any] | tuple[Any, ...] | None = None,
) -> dict[str, str]:
    """Return `{format_id: support_tier}` combining defaults with extensible FORMAT_REGISTRY."""
    mapping: dict[str, str] = {fmt: "builtin" for fmt in BUILTIN_V2_FORMATS}
    for fmt in OFFICIAL_PLUGIN_V2_FORMATS:
        mapping[fmt] = "official_plugins"
    for fmt in FUTURE_PLUGIN_OCR_V2_FORMATS:
        mapping[fmt] = "future_plugin_ocr"

    reg = custom_registry
    if reg is None:
        try:
            from .gen_documents_v2 import FORMAT_REGISTRY  # type: ignore[import-not-found]
            reg = FORMAT_REGISTRY
        except ImportError:
            try:
                from gen_documents_v2 import FORMAT_REGISTRY  # type: ignore[import-not-found]
                reg = FORMAT_REGISTRY
            except ImportError:
                reg = None

    if isinstance(reg, dict):
        for fmt_id, spec in reg.items():
            tier = spec.get("support_tier") if isinstance(spec, dict) else getattr(spec, "support_tier", None)
            if isinstance(fmt_id, str) and fmt_id:
                mapping[fmt_id] = str(tier or "future_plugin_ocr")
    elif isinstance(reg, (list, tuple)):
        for spec in reg:
            fmt_id = spec.get("id") if isinstance(spec, dict) else getattr(spec, "id", None)
            tier = spec.get("support_tier") if isinstance(spec, dict) else getattr(spec, "support_tier", None)
            if isinstance(fmt_id, str) and fmt_id:
                mapping[fmt_id] = str(tier or "future_plugin_ocr")
    return mapping


def check_v2_format_registry() -> list[str]:
    """Verify `gen_documents_v2.FORMAT_REGISTRY` matches 22 built-in extractors and 3 M3a tiers."""
    errors: list[str] = []
    try:
        from .gen_documents_v2 import (  # type: ignore[import-not-found]
            BUILTIN_EXTRACTOR_IDS,
            FORMAT_REGISTRY,
            VALID_SUPPORT_TIERS,
        )
    except ImportError:
        try:
            from gen_documents_v2 import (  # type: ignore[import-not-found]
                BUILTIN_EXTRACTOR_IDS,
                FORMAT_REGISTRY,
                VALID_SUPPORT_TIERS,
            )
        except ImportError:
            return []

    if set(VALID_SUPPORT_TIERS) != set(VALID_V2_SUPPORT_TIERS):
        errors.append(
            f"VALID_SUPPORT_TIERS {sorted(VALID_SUPPORT_TIERS)} != expected {sorted(VALID_V2_SUPPORT_TIERS)}"
        )
    if set(BUILTIN_EXTRACTOR_IDS) != set(EXPECTED_22_BUILTIN_EXTRACTORS):
        missing = sorted(EXPECTED_22_BUILTIN_EXTRACTORS - set(BUILTIN_EXTRACTOR_IDS))
        extra = sorted(set(BUILTIN_EXTRACTOR_IDS) - EXPECTED_22_BUILTIN_EXTRACTORS)
        errors.append(
            f"BUILTIN_EXTRACTOR_IDS count={len(BUILTIN_EXTRACTOR_IDS)} mismatch (missing={missing}, extra={extra})"
        )
    ole2_spec = FORMAT_REGISTRY.get("ole2")
    if ole2_spec is None or ole2_spec.support_tier != "official_plugins":
        errors.append("FORMAT_REGISTRY['ole2'] must have support_tier='official_plugins'")
    sevenz_spec = FORMAT_REGISTRY.get("7z")
    if (
        sevenz_spec is None
        or sevenz_spec.support_tier != "builtin"
        or sevenz_spec.generator_mode != "stdlib_stress"
        or sevenz_spec.extractor_id != "builtin.sevenz"
    ):
        errors.append("FORMAT_REGISTRY['7z'] must be builtin + stdlib_stress + builtin.sevenz")
    return errors


def check_documents_v2(
    docs_v2_dir: Path,
    *,
    format_registry: dict[str, Any] | list[Any] | tuple[Any, ...] | None = None,
) -> list[str]:
    """Validate `.cache/documents_v2/manifest.jsonl` with extensible FORMAT_REGISTRY & missing-tool handling."""
    if not docs_v2_dir.is_dir():
        return [f"Missing documents_v2 directory: {docs_v2_dir}"]
    manifest_path = docs_v2_dir / "manifest.jsonl"
    if not manifest_path.is_file():
        return [f"Missing documents_v2 manifest: {manifest_path}"]

    try:
        rows = _iter_jsonl(manifest_path)
    except ValueError as exc:
        return [str(exc)]
    if not rows:
        return [f"Empty documents_v2 manifest: {manifest_path}"]

    registry_map = _load_v2_format_registry(format_registry)
    docs_v2_resolved = docs_v2_dir.resolve()
    errors: list[str] = []
    seen_paths: set[str] = set()

    for line_no, obj in rows:
        loc = f"{manifest_path}:{line_no}"
        rel_path = obj.get("rel_path")
        fmt = obj.get("format")
        support_tier = obj.get("support_tier")
        status = obj.get("status", "generated")

        if not isinstance(rel_path, str) or not rel_path:
            errors.append(f"{loc}: missing or empty 'rel_path'")
            continue
        rel_obj = Path(rel_path)
        if rel_obj.is_absolute():
            errors.append(f"{loc}: rel_path must be relative, got '{rel_path}'")
            continue
        fpath = docs_v2_dir / rel_obj
        try:
            fpath_resolved = fpath.resolve()
        except OSError as exc:
            errors.append(f"{loc}: invalid rel_path '{rel_path}': {exc}")
            continue
        if not fpath_resolved.is_relative_to(docs_v2_resolved) or fpath_resolved == docs_v2_resolved:
            errors.append(f"{loc}: rel_path escapes documents_v2 directory: '{rel_path}'")
            continue
        if rel_path in seen_paths:
            errors.append(f"{loc}: duplicate rel_path '{rel_path}'")
        seen_paths.add(rel_path)

        if not isinstance(fmt, str) or not fmt:
            errors.append(f"{loc}: missing or empty 'format'")
        elif fmt not in registry_map:
            errors.append(f"{loc}: unknown format '{fmt}' not in FORMAT_REGISTRY")

        if support_tier is not None and support_tier not in VALID_V2_SUPPORT_TIERS:
            errors.append(f"{loc}: invalid support_tier '{support_tier}'")
        elif fmt in registry_map and support_tier is not None and registry_map[fmt] != support_tier:
            errors.append(
                f"{loc}: support_tier '{support_tier}' mismatches FORMAT_REGISTRY tier '{registry_map[fmt]}' for '{fmt}'"
            )

        if status not in ("generated", "not_generated_missing_tool"):
            errors.append(f"{loc}: invalid status '{status}'")
            continue

        if status == "not_generated_missing_tool":
            # Missing external CLI tool (e.g. 7z, rar, soffice) must not fail validation.
            continue

        if not fpath.is_file() or fpath.stat().st_size == 0:
            errors.append(f"{loc}: missing or empty documents_v2 file '{fpath}'")

        counts = obj.get("expected_counts_by_detector")
        values = obj.get("expected_values")
        if counts is not None or values is not None:
            if not isinstance(counts, dict) or not isinstance(values, list):
                errors.append(f"{loc}: expected_counts_by_detector/expected_values invalid types")
            else:
                bad_val = False
                det_keys: list[str] = []
                for idx, v in enumerate(values):
                    if not isinstance(v, dict):
                        errors.append(f"{loc}: expected_values[{idx}] must be an object")
                        bad_val = True
                        continue
                    dk = v.get("detector_key")
                    val = v.get("value")
                    if not isinstance(dk, str) or not dk or not isinstance(val, str):
                        errors.append(
                            f"{loc}: expected_values[{idx}] must have non-empty string 'detector_key' and string 'value'"
                        )
                        bad_val = True
                        continue
                    det_keys.append(dk)
                if not bad_val:
                    actual_counts = Counter(det_keys)
                    if dict(actual_counts) != counts:
                        errors.append(
                            f"{loc}: expected_counts_by_detector {counts} != values counts {dict(actual_counts)}"
                        )

    return errors


def run_checks(
    root: Path,
    packs_dir: Path | None = DEFAULT_PACKS_DIR,
    packs_explicit: bool = False,
    *,
    hosted_dir: Path | None = None,
    hosted_explicit: bool = False,
    documents_v2_dir: Path | None = None,
    documents_v2_explicit: bool = False,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Run all benchmark validation checks and return (ok, errors, stats)."""
    expected_detectors = load_expected_detectors(packs_dir, explicit=packs_explicit)
    errors: list[str] = []
    errors.extend(check_splits(root, expected_detectors))
    noise_errors, noise_bytes = check_negative_noise(root)
    errors.extend(noise_errors)
    errors.extend(check_documents(root))
    errors.extend(check_v2_format_registry())

    resolved_hosted = hosted_dir if hosted_explicit else (root / ".cache" / "hosted_splits")
    hosted_checked = False
    if resolved_hosted is not None and (hosted_explicit or resolved_hosted.exists()):
        hosted_checked = True
        errors.extend(check_hosted_splits(resolved_hosted, expected_detectors))

    resolved_docs_v2 = documents_v2_dir if documents_v2_explicit else (root / ".cache" / "documents_v2")
    docs_v2_checked = False
    if resolved_docs_v2 is not None and (documents_v2_explicit or resolved_docs_v2.exists()):
        docs_v2_checked = True
        errors.extend(check_documents_v2(resolved_docs_v2))

    stats = {
        "detectors_expected": len(expected_detectors),
        "negative_noise_bytes": noise_bytes,
        "hosted_splits_checked": hosted_checked,
        "documents_v2_checked": docs_v2_checked,
    }
    return (len(errors) == 0), errors, stats


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate angryscan-benchmarks Tier S splits/noise/documents and optional .cache/ v2 artifacts."
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="Benchmark repo root")
    parser.add_argument("--packs-dir", type=Path, default=None, help="Path to angryscan-detectors/packs")
    parser.add_argument("--hosted-dir", type=Path, default=None, help="Optional path to .cache/hosted_splits/")
    parser.add_argument("--documents-v2-dir", type=Path, default=None, help="Optional path to .cache/documents_v2/")
    args = parser.parse_args()

    packs_explicit = args.packs_dir is not None
    packs_dir = args.packs_dir if packs_explicit else DEFAULT_PACKS_DIR
    hosted_explicit = args.hosted_dir is not None
    docs_v2_explicit = args.documents_v2_dir is not None
    try:
        ok, errors, stats = run_checks(
            args.root,
            packs_dir=packs_dir,
            packs_explicit=packs_explicit,
            hosted_dir=args.hosted_dir,
            hosted_explicit=hosted_explicit,
            documents_v2_dir=args.documents_v2_dir,
            documents_v2_explicit=docs_v2_explicit,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not ok:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    extras: list[str] = []
    if stats["hosted_splits_checked"]:
        extras.append("hosted_splits verified")
    if stats["documents_v2_checked"]:
        extras.append("documents_v2 verified")
    extra_msg = f", {', '.join(extras)}" if extras else ""
    print(
        f"OK: splits validated (detectors={stats['detectors_expected']}), "
        f"negative_noise={stats['negative_noise_bytes']} bytes, documents verified{extra_msg}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
