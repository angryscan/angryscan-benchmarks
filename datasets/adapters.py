"""Normalization adapters, UTF-8 byte offset conversion, and data hygiene filters (pure Python 3 stdlib)."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

CREDDATA_PERMISSIVE_LICENSES: frozenset[str] = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "CC0-1.0",
        "Unlicense",
    }
)

_CREDDATA_LICENSE_CANONICAL: dict[str, str] = {
    "mit": "MIT",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "isc": "ISC",
    "cc0-1.0": "CC0-1.0",
    "unlicense": "Unlicense",
}

_TAB_LABEL_TO_DETECTOR: dict[str, str] = {
    "PERSON": "us.full_name",
}

_NEREL_LABEL_TO_DETECTOR: dict[str, str] = {
    "PERSON": "ru.full_name",
    "PER": "ru.full_name",
    "ORGANIZATION": "ru.legal_entity_name",
    "ORG": "ru.legal_entity_name",
}

_FACTRUEVAL_LABEL_TO_DETECTOR: dict[str, str] = {
    "person": "ru.full_name",
    "per": "ru.full_name",
    "org": "ru.legal_entity_name",
    "organization": "ru.legal_entity_name",
    "locorg": "ru.legal_entity_name",
    "location": "ru.address",
    "loc": "ru.address",
}

_RU_INDIVIDUAL_MARKERS: frozenset[str] = frozenset(
    {
        "ип",
        "ip",
        "фл",
        "fl",
        "individual",
        "sole_proprietor",
        "sole proprietor",
        "индивидуальный предприниматель",
        "физическое лицо",
        "глава крестьянского (фермерского) хозяйства",
        "кфх",
    }
)

_PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:\*+|x+|X+|0+|a+|1+|your[_-]?.*|example[_-]?.*|dummy[_-]?.*|redacted|changeme|<[^>]+>)$",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_BRAT_ENTITY_RE = re.compile(r"^(T\d+)\t([^\s]+)\s+([^\t]+)\t(.*)$")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_ascii_digits(value: str) -> bool:
    return value.isascii() and value.isdigit()


def char_span_to_utf8_bytes(text: str, char_start: int, char_end: int) -> tuple[int, int]:
    """Convert Unicode codepoint indices [char_start, char_end) in `text` to UTF-8 byte offsets."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if not _is_int(char_start) or not _is_int(char_end):
        raise TypeError("char_start and char_end must be integers")
    n_chars = len(text)
    if char_start < 0 or char_end > n_chars or char_start >= char_end:
        raise ValueError(
            f"Invalid char span [{char_start}, {char_end}) for text of length {n_chars}"
        )
    byte_start = len(text[:char_start].encode("utf-8"))
    byte_len = len(text[char_start:char_end].encode("utf-8"))
    return byte_start, byte_start + byte_len


def build_char_to_byte_offsets(text: str) -> list[int]:
    """Build an O(N) lookup table mapping Python codepoint index i -> UTF-8 byte offset."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    offsets = [0] * (len(text) + 1)
    acc = 0
    for idx, ch in enumerate(text):
        acc += len(ch.encode("utf-8"))
        offsets[idx + 1] = acc
    return offsets


def _char_span_from_table(offsets: list[int], n_chars: int, char_start: int, char_end: int) -> tuple[int, int]:
    if not _is_int(char_start) or not _is_int(char_end):
        raise TypeError("char_start and char_end must be integers")
    if char_start < 0 or char_end > n_chars or char_start >= char_end:
        raise ValueError(f"Invalid char span [{char_start}, {char_end}) for text of length {n_chars}")
    return offsets[char_start], offsets[char_end]


def build_boundary1_record(
    *,
    doc_id: str,
    source_id: str,
    source_group_id: str,
    provenance_tier: str,
    eval_only: bool,
    split: str | None,
    text: str,
    spans: list[dict[str, Any]],
    schema_scope: list[str],
    origin: str = "",
    out_of_schema_candidates: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build and validate a unified Boundary 1 JSONL document record."""
    if not isinstance(doc_id, str) or not doc_id:
        raise ValueError("doc_id must be a non-empty string")
    if not isinstance(source_group_id, str) or not source_group_id:
        raise ValueError("source_group_id must be a non-empty string")
    if provenance_tier not in {"tier_a", "tier_b", "tier_c"}:
        raise ValueError(f"Invalid provenance_tier: {provenance_tier!r}")
    if not isinstance(eval_only, bool):
        raise TypeError("eval_only must be a bool")
    if not isinstance(text, str):
        raise TypeError("text must be a str")

    raw_bytes = text.encode("utf-8")
    n_bytes = len(raw_bytes)
    validated_spans: list[dict[str, Any]] = []
    for idx, sp in enumerate(spans):
        start = sp.get("start")
        end = sp.get("end")
        if not _is_int(start) or not _is_int(end) or start < 0 or end > n_bytes or start >= end:
            raise ValueError(f"Invalid UTF-8 byte span at index {idx}: start={start!r}, end={end!r}, len={n_bytes}")
        slice_text = raw_bytes[start:end].decode("utf-8")
        entry = {
            "start": start,
            "end": end,
            "label": str(sp.get("label", "")),
            "detector_key": sp.get("detector_key"),
            "value": sp.get("value", slice_text),
            "artifact_valid": bool(sp.get("artifact_valid", True)),
        }
        validated_spans.append(entry)

    record: dict[str, Any] = {
        "doc_id": doc_id,
        "source_id": source_id,
        "source_group_id": source_group_id,
        "provenance_tier": provenance_tier,
        "eval_only": eval_only,
        "split": split,
        "medium": "text",
        "text": text,
        "spans": validated_spans,
        "schema_scope": list(schema_scope),
    }
    if origin:
        record["origin"] = origin
    if out_of_schema_candidates:
        record["out_of_schema_candidates"] = list(out_of_schema_candidates)
    if metadata:
        record["metadata"] = dict(metadata)
    return record


def write_boundary1_jsonl(records: Iterable[dict[str, Any]], output_path: Path) -> int:
    """Write normalized Boundary 1 records to a UTF-8 JSONL file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with output_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            count += 1
    return count


# ============================================================================
# TAB Adapter (MIT, exclude NO_MASK)
# ============================================================================


def _get_tab_offsets(mention: dict[str, Any]) -> tuple[Any, Any]:
    c_start = mention.get("start_offset")
    if c_start is None:
        c_start = mention.get("start")
    c_end = mention.get("end_offset")
    if c_end is None:
        c_end = mention.get("end")
    return c_start, c_end


def _extract_tab_mentions(doc: dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(doc.get("entity_mentions"), list):
        return [m for m in doc["entity_mentions"] if isinstance(m, dict)]
    annotations = doc.get("annotations")
    if isinstance(annotations, dict):
        # Deterministically merge unique (start, end, entity_type) after dropping NO_MASK
        seen: set[tuple[int, int, str]] = set()
        merged: list[dict[str, Any]] = []
        for annotator in sorted(annotations):
            ann_obj = annotations[annotator]
            if not isinstance(ann_obj, dict):
                continue
            for mention in ann_obj.get("entity_mentions", []):
                if not isinstance(mention, dict):
                    continue
                id_type = str(mention.get("identifier_type") or "").strip().upper()
                entity_type = str(mention.get("entity_type") or "").strip()
                if id_type == "NO_MASK" or entity_type.upper() == "NO_MASK":
                    continue
                c_start, c_end = _get_tab_offsets(mention)
                if not _is_int(c_start) or not _is_int(c_end):
                    raise ValueError(f"TAB mention missing integer offsets: {mention!r}")
                key = (c_start, c_end, entity_type)
                if key not in seen:
                    seen.add(key)
                    merged.append(mention)
        return merged
    return []


def normalize_tab_document(
    doc: dict[str, Any],
    *,
    split: str | None = None,
    schema_scope: list[str] | None = None,
) -> dict[str, Any]:
    """Normalize a single TAB JSON document, excluding NO_MASK mentions and converting spans to UTF-8 bytes."""
    doc_id = str(doc.get("doc_id") or doc.get("id") or "")
    if not doc_id:
        raise ValueError("TAB document missing doc_id")
    text = doc.get("text")
    if not isinstance(text, str):
        raise ValueError(f"TAB document {doc_id} missing string text")

    offsets = build_char_to_byte_offsets(text)
    n_chars = len(text)
    spans: list[dict[str, Any]] = []

    for mention in _extract_tab_mentions(doc):
        if not isinstance(mention, dict):
            continue
        id_type = str(mention.get("identifier_type") or "").strip().upper()
        entity_type = str(mention.get("entity_type") or "").strip()
        if id_type == "NO_MASK" or entity_type.upper() == "NO_MASK":
            continue
        c_start, c_end = _get_tab_offsets(mention)
        b_start, b_end = _char_span_from_table(offsets, n_chars, c_start, c_end)
        spans.append(
            {
                "start": b_start,
                "end": b_end,
                "label": entity_type or id_type or "UNKNOWN",
                "detector_key": _TAB_LABEL_TO_DETECTOR.get(entity_type),
                "value": text[c_start:c_end],
                "artifact_valid": True,
            }
        )

    source_group_id = str(doc.get("case_id") or doc.get("source_group_id") or doc_id)
    scope = schema_scope if schema_scope is not None else [
        "PERSON", "CODE", "LOC", "ORG", "DEM", "DATETIME", "QUANTITY", "MISC"
    ]
    return build_boundary1_record(
        doc_id=doc_id,
        source_id="tab",
        source_group_id=source_group_id,
        provenance_tier="tier_a",
        eval_only=False,
        split=split or doc.get("split"),
        text=text,
        spans=spans,
        schema_scope=scope,
        origin="real_court_cases",
    )


# ============================================================================
# NEREL Adapter (CC-BY-2.5, BRAT .txt + .ann)
# ============================================================================


def parse_brat_ann(ann_text: str) -> list[dict[str, Any]]:
    """Parse BRAT .ann entity annotations (`T*` lines), ignoring relations/events/notes."""
    entities: list[dict[str, Any]] = []
    for raw_line in ann_text.splitlines():
        line = raw_line.rstrip("\r\n")
        if not line or not line.startswith("T"):
            continue
        m = _BRAT_ENTITY_RE.match(line)
        if not m:
            continue
        ann_id, label, ranges_str, surface = m.groups()
        segments: list[tuple[int, int]] = []
        for seg in ranges_str.split(";"):
            parts = seg.strip().split()
            if len(parts) != 2:
                raise ValueError(f"Invalid BRAT span segment in {ann_id}: {seg!r}")
            segments.append((int(parts[0]), int(parts[1])))
        entities.append(
            {
                "ann_id": ann_id,
                "label": label,
                "segments": segments,
                "surface": surface,
            }
        )
    return entities


def normalize_nerel_document(
    *,
    doc_id: str,
    text: str,
    ann_text: str,
    split: str | None = None,
    source_group_id: str | None = None,
    schema_scope: list[str] | None = None,
) -> dict[str, Any]:
    """Normalize a NEREL (.txt + .ann) document into Boundary 1 JSONL format with UTF-8 byte spans."""
    offsets = build_char_to_byte_offsets(text)
    n_chars = len(text)
    spans: list[dict[str, Any]] = []

    for ent in parse_brat_ann(ann_text):
        label = ent["label"]
        for c_start, c_end in ent["segments"]:
            b_start, b_end = _char_span_from_table(offsets, n_chars, c_start, c_end)
            spans.append(
                {
                    "start": b_start,
                    "end": b_end,
                    "label": label,
                    "detector_key": _NEREL_LABEL_TO_DETECTOR.get(label),
                    "value": text[c_start:c_end],
                    "artifact_valid": True,
                }
            )

    scope = schema_scope if schema_scope is not None else [
        "PERSON", "ORGANIZATION", "LOCATION", "CITY", "COUNTRY", "DATE", "NUMBER", "MONEY", "TIME"
    ]
    return build_boundary1_record(
        doc_id=doc_id,
        source_id="nerel",
        source_group_id=source_group_id or doc_id,
        provenance_tier="tier_a",
        eval_only=False,
        split=split,
        text=text,
        spans=spans,
        schema_scope=scope,
        origin="real_news_wikinews",
        metadata={"attribution": "Wikinews Russian texts via NEREL (CC-BY-2.5)"},
    )


# ============================================================================
# FactRuEval-2016 Adapter (eval_only = True)
# ============================================================================


def parse_factrueval_spans(spans_text: str) -> list[dict[str, Any]]:
    """Parse FactRuEval-2016 `.spans` (`<id> <type> <char_start> <char_len> ...`) or `.task1` (`<type> <char_start> <char_len>`)."""
    parsed: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(spans_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        head = line.split("#", 1)[0].strip()
        parts = head.split()
        if len(parts) == 3:
            span_id = f"task1_{idx}"
            label = parts[0]
            char_start = int(parts[1])
            char_len = int(parts[2])
        elif len(parts) >= 4:
            span_id = parts[0]
            label = parts[1]
            char_start = int(parts[2])
            char_len = int(parts[3])
        else:
            continue
        if char_len <= 0:
            continue
        parsed.append(
            {
                "span_id": span_id,
                "label": label,
                "start": char_start,
                "end": char_start + char_len,
            }
        )
    return parsed


def normalize_factrueval_document(
    *,
    doc_id: str,
    text: str,
    spans_data: list[dict[str, Any]] | str,
    split: str | None = None,
    source_group_id: str | None = None,
    schema_scope: list[str] | None = None,
) -> dict[str, Any]:
    """Normalize a FactRuEval-2016 document (`eval_only = True`, UTF-8 byte spans)."""
    raw_spans = parse_factrueval_spans(spans_data) if isinstance(spans_data, str) else spans_data
    offsets = build_char_to_byte_offsets(text)
    n_chars = len(text)
    spans: list[dict[str, Any]] = []

    for sp in raw_spans:
        c_start = sp["start"]
        c_end = sp["end"]
        label = str(sp.get("label") or sp.get("type") or "")
        b_start, b_end = _char_span_from_table(offsets, n_chars, c_start, c_end)
        spans.append(
            {
                "start": b_start,
                "end": b_end,
                "label": label,
                "detector_key": _FACTRUEVAL_LABEL_TO_DETECTOR.get(label.strip().lower()),
                "value": text[c_start:c_end],
                "artifact_valid": True,
            }
        )

    scope = schema_scope if schema_scope is not None else ["PER", "ORG", "LOC"]
    return build_boundary1_record(
        doc_id=doc_id,
        source_id="factrueval_2016",
        source_group_id=source_group_id or doc_id,
        provenance_tier="tier_a",
        eval_only=True,
        split=split,
        text=text,
        spans=spans,
        schema_scope=scope,
        origin="real_news_chaskor_wikinews",
    )


# ============================================================================
# Samsung/CredData Adapter (permissive license/<RepoID> + artifact_valid)
# ============================================================================


def normalize_spdx_license(license_name: str | None) -> str | None:
    """Canonicalize an SPDX license token if it is in the CredData permissive allowlist."""
    if not isinstance(license_name, str):
        return None
    cleaned = license_name.strip()
    if not cleaned:
        return None
    if cleaned in CREDDATA_PERMISSIVE_LICENSES:
        return cleaned
    return _CREDDATA_LICENSE_CANONICAL.get(cleaned.lower())


def is_permissive_repo_license(license_name: str | None) -> bool:
    """Return True strictly when license/<RepoID> belongs to the 7-license permissive allowlist."""
    return normalize_spdx_license(license_name) is not None


def _is_luhn_valid(digits: str) -> bool:
    if not _is_ascii_digits(digits) or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_mod97_valid(alnum: str, *, rearrange: bool = True) -> bool:
    seq = (alnum[4:] + alnum[:4]) if rearrange else alnum
    expanded = []
    for ch in seq.upper():
        if _is_ascii_digits(ch):
            expanded.append(ch)
        elif "A" <= ch <= "Z":
            expanded.append(str(ord(ch) - ord("A") + 10))
        else:
            return False
    rem = 0
    for ch in "".join(expanded):
        rem = (rem * 10 + int(ch)) % 97
    return rem == 1


def _is_inn_valid(digits: str) -> bool:
    if not _is_ascii_digits(digits):
        return False
    if len(digits) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        chk = (sum(int(d) * w for d, w in zip(digits[:9], weights)) % 11) % 10
        return chk == int(digits[9])
    if len(digits) == 12:
        w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c1 = (sum(int(d) * w for d, w in zip(digits[:10], w1)) % 11) % 10
        c2 = (sum(int(d) * w for d, w in zip(digits[:11], w2)) % 11) % 10
        return c1 == int(digits[10]) and c2 == int(digits[11])
    return False


def _is_snils_valid(digits: str) -> bool:
    if not _is_ascii_digits(digits) or len(digits) != 11:
        return False
    body = digits[:9]
    if int(body) <= 1001998:
        return False
    s = sum(int(d) * (9 - idx) for idx, d in enumerate(body))
    chk = s % 101
    if chk == 100:
        chk = 0
    return chk == int(digits[9:11])


def _is_ogrn_valid(digits: str) -> bool:
    if not _is_ascii_digits(digits):
        return False
    if len(digits) == 13:
        return (int(digits[:12]) % 11) % 10 == int(digits[12])
    if len(digits) == 15:
        return (int(digits[:14]) % 13) % 10 == int(digits[14])
    return False


def _is_aba_rtn_valid(digits: str) -> bool:
    if not _is_ascii_digits(digits) or len(digits) != 9:
        return False
    w = (3, 7, 1, 3, 7, 1, 3, 7, 1)
    return sum(int(d) * m for d, m in zip(digits, w)) % 10 == 0


def _decode_b64url_json(segment: str) -> dict[str, Any] | None:
    if not segment or not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        return None
    pad = "=" * ((4 - len(segment) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(segment + pad)
        obj = json.loads(decoded.decode("utf-8"))
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def _is_valid_jwt(token: str) -> bool:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return False
    header = _decode_b64url_json(parts[0])
    payload = _decode_b64url_json(parts[1])
    if header is None or payload is None:
        return False
    sig = parts[2]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", sig) or _PLACEHOLDER_VALUE_RE.match(sig):
        return False
    return "alg" in header or "typ" in header


def _is_valid_pem(value: str) -> bool:
    lines = [ln.strip() for ln in value.strip().splitlines() if ln.strip()]
    if len(lines) < 3:
        return False
    if not (lines[0].startswith("-----BEGIN ") and lines[0].endswith("-----")):
        return False
    if not (lines[-1].startswith("-----END ") and lines[-1].endswith("-----")):
        return False
    body = "".join(ln for ln in lines[1:-1] if ":" not in ln)
    if not body:
        return False
    try:
        raw = base64.b64decode(body, validate=True)
    except Exception:
        return False
    return len(raw) >= 16


def check_artifact_valid(label: str, value: str) -> bool:
    """Validate whether a credential/PII value is mathematically/structurally valid (vs broken by regex obfuscation)."""
    if not isinstance(value, str):
        return False
    val = value.strip()
    if not val or _PLACEHOLDER_VALUE_RE.match(val):
        return False
    if len(set(val)) == 1 and len(val) >= 4:
        return False

    norm_label = label.strip().lower()
    digits = re.sub(r"[\s-]", "", val)

    if norm_label in {"card.pan", "pan", "credit_card", "bank_card", "bank card"}:
        return _is_luhn_valid(digits)
    if norm_label in {"finance.iban", "iban"}:
        compact = re.sub(r"\s+", "", val)
        return (
            len(compact) >= 15
            and compact[:2].isascii()
            and compact[:2].isalpha()
            and _is_ascii_digits(compact[2:4])
            and _is_mod97_valid(compact, rearrange=True)
        )
    if norm_label in {"finance.lei", "lei"}:
        return (
            len(val) == 20
            and val[:18].isascii()
            and val[:18].isalnum()
            and _is_ascii_digits(val[18:])
            and _is_mod97_valid(val, rearrange=False)
        )
    if norm_label in {"ru.inn.10", "ru.inn.12", "inn"}:
        return _is_inn_valid(digits)
    if norm_label in {"ru.snils", "snils"}:
        return _is_snils_valid(digits)
    if norm_label in {"ru.ogrn", "ru.ogrnip", "ogrn", "ogrnip"}:
        return _is_ogrn_valid(digits)
    if norm_label in {"us.npi", "npi"}:
        return _is_ascii_digits(digits) and len(digits) == 10 and _is_luhn_valid("80840" + digits)
    if norm_label in {"us.rtn", "rtn"}:
        return _is_aba_rtn_valid(digits)
    if norm_label in {"secret.jwt", "jwt", "json web token"}:
        return _is_valid_jwt(val)
    if norm_label in {"secret.pem_private_key", "it.pem_certificate", "private key", "private_key", "pem"}:
        return _is_valid_pem(val)
    if norm_label in {"pii.email", "email"}:
        return bool(_EMAIL_RE.match(val))
    if norm_label in {"net.ipv4", "ipv4"}:
        try:
            ipaddress.IPv4Address(val)
            return True
        except ValueError:
            return False
    if norm_label in {"net.ipv6", "ipv6"}:
        try:
            ipaddress.IPv6Address(val)
            return True
        except ValueError:
            return False
    if norm_label in {"secret.dsn_uri", "dsn"}:
        parsed = urlparse(val)
        return bool(parsed.scheme and parsed.netloc)
    if norm_label in {"secret.aws_access_key", "aws_access_key"}:
        return bool(re.fullmatch(r"(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}", val))
    if norm_label in {"secret.github_pat", "github_pat"}:
        return bool(re.fullmatch(r"(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})", val))

    # Generic tokens / passwords / API keys: must have >= 8 chars and >= 3 distinct characters
    return len(val) >= 8 and len(set(val)) >= 3


def normalize_creddata_records(
    records: Iterable[dict[str, Any]],
    *,
    license_by_repo: dict[str, str] | None = None,
    schema_scope: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Normalize Samsung/CredData entries, enforcing permissive license/<RepoID> and artifact_valid tagging."""
    scope = schema_scope if schema_scope is not None else [
        "auth.*", "secret.*", "it.pem_certificate", "pii.email"
    ]
    normalized: list[dict[str, Any]] = []
    for idx, rec in enumerate(records):
        repo_id = str(rec.get("repo_id") or rec.get("RepoID") or "").strip()
        raw_license = rec.get("repo_license") or rec.get("license")
        if not raw_license and license_by_repo and repo_id:
            raw_license = license_by_repo.get(repo_id)
        canon_license = normalize_spdx_license(raw_license)
        if canon_license is None:
            continue

        text = rec.get("text")
        if not isinstance(text, str):
            continue
        doc_id = str(rec.get("doc_id") or rec.get("id") or f"creddata_{idx}")
        ground_truth = str(rec.get("ground_truth") or rec.get("GroundTruth") or "T").strip().upper()
        offsets = build_char_to_byte_offsets(text)
        n_chars = len(text)

        spans: list[dict[str, Any]] = []
        raw_spans = rec.get("spans")
        if raw_spans is None and "char_start" in rec and "char_end" in rec:
            raw_spans = [
                {
                    "start": rec["char_start"],
                    "end": rec["char_end"],
                    "label": rec.get("category") or rec.get("label") or "secret.generic_api_key",
                    "detector_key": rec.get("detector_key"),
                    "value": rec.get("value"),
                }
            ]

        if isinstance(raw_spans, list) and ground_truth != "F":
            for sp in raw_spans:
                c_start = sp["start"]
                c_end = sp["end"]
                b_start, b_end = _char_span_from_table(offsets, n_chars, c_start, c_end)
                val = sp.get("value")
                if not isinstance(val, str):
                    val = text[c_start:c_end]
                label = str(sp.get("label") or sp.get("category") or "secret.generic_api_key")
                det_key = sp.get("detector_key")
                valid_flag = check_artifact_valid(det_key or label, val)
                spans.append(
                    {
                        "start": b_start,
                        "end": b_end,
                        "label": label,
                        "detector_key": det_key,
                        "value": val,
                        "artifact_valid": valid_flag,
                    }
                )

        normalized.append(
            build_boundary1_record(
                doc_id=doc_id,
                source_id="creddata",
                source_group_id=repo_id or doc_id,
                provenance_tier="tier_a",
                eval_only=False,
                split=rec.get("split"),
                text=text,
                spans=spans,
                schema_scope=scope,
                origin="real_code_regex_obfuscated",
                metadata={
                    "repo_id": repo_id,
                    "repo_license": canon_license,
                    "ground_truth": ground_truth,
                },
            )
        )
    return normalized


# ============================================================================
# hivetrace/pii-bench Adapter (eval_only = True, origin = "valid_synthetic")
# ============================================================================


def normalize_hivetrace_record(
    rec: dict[str, Any],
    *,
    split: str | None = None,
    schema_scope: list[str] | None = None,
) -> dict[str, Any]:
    """Normalize a hivetrace/pii-bench record (`eval_only = True`, `origin = "valid_synthetic"`)."""
    doc_id = str(rec.get("doc_id") or rec.get("id") or "")
    if not doc_id:
        raise ValueError("hivetrace record missing id/doc_id")
    text = rec.get("text") if isinstance(rec.get("text"), str) else rec.get("prompt")
    if not isinstance(text, str):
        raise ValueError(f"hivetrace record {doc_id} missing string text/prompt")

    offsets = build_char_to_byte_offsets(text)
    n_chars = len(text)
    raw_spans = rec.get("spans") if isinstance(rec.get("spans"), list) else rec.get("entities", [])
    spans: list[dict[str, Any]] = []
    for sp in raw_spans:
        c_start = sp.get("start", sp.get("start_offset"))
        c_end = sp.get("end", sp.get("end_offset"))
        b_start, b_end = _char_span_from_table(offsets, n_chars, c_start, c_end)
        label = str(sp.get("label") or sp.get("entity_type") or sp.get("type") or "")
        spans.append(
            {
                "start": b_start,
                "end": b_end,
                "label": label,
                "detector_key": sp.get("detector_key"),
                "value": text[c_start:c_end],
                "artifact_valid": True,
            }
        )

    scope = schema_scope if schema_scope is not None else [
        "ru.full_name", "ru.phone", "ru.passport", "ru.inn.10", "ru.inn.12",
        "ru.snils", "ru.address", "ru.birth_date", "ru.bank_account", "card.pan", "pii.email",
    ]
    return build_boundary1_record(
        doc_id=doc_id,
        source_id="hivetrace_pii_bench",
        source_group_id=str(rec.get("source_group_id") or doc_id),
        provenance_tier="tier_a",
        eval_only=True,
        split=split or rec.get("split"),
        text=text,
        spans=spans,
        schema_scope=scope,
        origin="valid_synthetic",
    )


# ============================================================================
# Russian Open Data UL-Only Filter & XML Passport Parser
# ============================================================================


def is_ru_ul_record(record: dict[str, Any]) -> bool:
    """Return True strictly for Russian Legal Entities (ЮЛ) with 10-digit INN / 13-digit OGRN; drop IP/FL."""
    if not isinstance(record, dict):
        return False

    for field_name in ("entity_type", "type", "kind", "opf", "subject_type"):
        raw_type = record.get(field_name)
        if isinstance(raw_type, str) and raw_type.strip().lower() in _RU_INDIVIDUAL_MARKERS:
            return False

    name_val = str(record.get("name") or record.get("full_name") or record.get("org_name") or "").strip()
    lower_name = name_val.lower()
    if lower_name.startswith("ип ") or lower_name.startswith("индивидуальный предприниматель "):
        return False

    ogrnip = str(record.get("ogrnip") or "").strip()
    if ogrnip:
        return False

    inn = str(record.get("inn") or "").strip()
    ogrn = str(record.get("ogrn") or "").strip()

    if inn:
        if not _is_ascii_digits(inn) or len(inn) != 10:
            return False
    if ogrn:
        if not _is_ascii_digits(ogrn) or len(ogrn) != 13:
            return False

    return bool(inn or ogrn)


def filter_ru_ul_records(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter an iterable of Russian registry records down to strictly ЮЛ-only entries."""
    return [rec for rec in records if is_ru_ul_record(rec)]


@dataclass(frozen=True)
class RuPassportInfo:
    """Parsed metadata from a Russian Open Data XML passport (8-FZ)."""

    identifier: str
    title: str
    creator: str
    data_url: str
    modified: str
    dataversions: tuple[tuple[str, str], ...] = field(default_factory=tuple)


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _find_first_text(root: ET.Element, *names: str) -> str:
    wanted = {n.lower() for n in names}
    for elem in root.iter():
        if _local_tag(elem.tag) in wanted and elem.text:
            text = elem.text.strip()
            if text:
                return text
    return ""


def _ru_passport_date_sort_key(date_str: str) -> tuple[int, tuple[int, int, int], str]:
    """Normalize YYYYMMDD, YYYY-MM-DD, and DD.MM.YYYY passport dates to sortable (YYYY, MM, DD)."""
    cleaned = date_str.strip()
    m_compact = re.fullmatch(r"(\d{4})(\d{2})(\d{2})(?:[T\s].*)?", cleaned)
    if m_compact:
        return (1, (int(m_compact.group(1)), int(m_compact.group(2)), int(m_compact.group(3))), "")
    m_iso = re.fullmatch(r"(\d{4})-(\d{1,2})-(\d{1,2})(?:[T\s].*)?", cleaned)
    if m_iso:
        return (1, (int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))), "")
    m_ru = re.fullmatch(r"(\d{1,2})\.(\d{1,2})\.(\d{4})(?:\s.*)?", cleaned)
    if m_ru:
        return (1, (int(m_ru.group(3)), int(m_ru.group(2)), int(m_ru.group(1))), "")
    return (0, (0, 0, 0), cleaned)


def parse_ru_opendata_passport(xml_payload: str | bytes) -> RuPassportInfo:
    """Parse a standard Russian Open Data XML passport (meta.xml / passport.xml) and select latest data URL."""
    if isinstance(xml_payload, bytes):
        stripped: str | bytes = xml_payload.lstrip(b"\xef\xbb\xbf").strip()
    elif isinstance(xml_payload, str):
        stripped = xml_payload.lstrip("\ufeff").strip()
    else:
        raise TypeError("xml_payload must be str or bytes")

    if not stripped:
        raise ValueError("Empty Russian open data XML passport")

    try:
        root = ET.fromstring(stripped)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid Russian open data XML passport: {exc}") from exc

    identifier = _find_first_text(root, "identifier", "id", "code")
    title = _find_first_text(root, "title", "name")
    creator = _find_first_text(root, "creator", "publisher", "owner", "organization")
    modified = _find_first_text(root, "modified", "updated", "created", "provenance")

    versions: list[tuple[str, str]] = []
    for elem in root.iter():
        if _local_tag(elem.tag) == "dataversion":
            src = ""
            created = ""
            for child in elem:
                ctag = _local_tag(child.tag)
                if ctag in {"source", "url", "href"} and child.text:
                    src = child.text.strip()
                elif ctag in {"created", "date", "modified"} and child.text:
                    created = child.text.strip()
            if src:
                versions.append((created, src))

    if not versions:
        # Fallback for flat <data><source>...</source></data> or <url>...</url>
        fallback_url = _find_first_text(root, "source", "data_url", "download_url")
        if fallback_url:
            versions.append((modified, fallback_url))

    if not versions:
        raise ValueError("Russian open data XML passport contains no dataversion source URL")

    # Sort descending by normalized date (YYYYMMDD / YYYY-MM-DD / DD.MM.YYYY) preserving order on ties
    sorted_versions = sorted(versions, key=lambda item: _ru_passport_date_sort_key(item[0]), reverse=True)
    latest_date, latest_url = sorted_versions[0]

    parsed = urlparse(latest_url)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise ValueError(f"Invalid data URL in XML passport: {latest_url!r}")

    return RuPassportInfo(
        identifier=identifier,
        title=title,
        creator=creator,
        data_url=latest_url,
        modified=modified or latest_date,
        dataversions=tuple(sorted_versions),
    )
