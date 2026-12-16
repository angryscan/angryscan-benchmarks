"""Real-Hosted Valid Injection generator for `.cache/hosted_splits/` (M2.5e).

Injects all 103 detectors across 3 context levels (`strong`, `weak`, `bare`),
4 surface strata (`generators/_synth_v2.py`), and `text` + `record` mediums
strictly into gold-annotated host segments (`NEREL`, `TAB` without `NO_MASK`,
`Samsung/CredData` `F`-lines from permissive `RepoID`s; optional `Tier B` hosts
`cluener2020`/`loghub` strictly behind `--allow-restricted` with
`provenance_tier="tier_b"` and `eval_only=True`).

Hard invariants:
- Zero calls to `angryscan` and zero circular host scrubbing.
- Unlabeled OSS code (`code_search_net_mit`, `oss_tarballs`) is strictly rejected.
- Splits `source_group_id` groups (train 40% / dev 20% / holdout 40%) BEFORE
  any injection, guaranteeing 0 cross-split `source_group_id` / `host_doc_id` leaks.
- Refuses to write into tracked `splits/`.
- Pure Python 3 stdlib and deterministic `random.Random(seed)`.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    from ._synth import ALL_103_DETECTORS
    from ._synth_v2 import SURFACE_STRATA, gen_value_with_meta_v2, split_password_combo
    from .check_splits import (
        _MINHASH_LSH_BANDS,
        _MINHASH_LSH_ROWS,
        MAX_CROSS_SPLIT_MINHASH_JACCARD,
        char_utf8_5gram_shingles,
        compute_minhash_signature,
        exact_jaccard,
        normalize_skeleton_text,
    )
except ImportError:
    from _synth import ALL_103_DETECTORS
    from _synth_v2 import SURFACE_STRATA, gen_value_with_meta_v2, split_password_combo
    from check_splits import (
        _MINHASH_LSH_BANDS,
        _MINHASH_LSH_ROWS,
        MAX_CROSS_SPLIT_MINHASH_JACCARD,
        char_utf8_5gram_shingles,
        compute_minhash_signature,
        exact_jaccard,
        normalize_skeleton_text,
    )

from datasets.adapters import (  # noqa: E402
    build_char_to_byte_offsets,
    normalize_creddata_records,
    normalize_nerel_document,
    normalize_spdx_license,
    normalize_tab_document,
)

SPLITS: tuple[str, ...] = ("train", "dev", "holdout")
CONTEXT_LEVELS: tuple[str, ...] = ("strong", "weak", "bare")
MEDIUMS: tuple[str, ...] = ("text", "record")

DEFAULT_HOLDOUT_PER_DETECTOR = 50
MIN_HOLDOUT_PER_DETECTOR = 30
DEFAULT_SEED = 20250404
MIN_HOST_SEGMENT_CHARS = 20

ALLOWED_TIER_A_HOST_SOURCES: frozenset[str] = frozenset({"nerel", "tab", "creddata", "creddata_f"})
ALLOWED_TIER_B_HOST_SOURCES: frozenset[str] = frozenset({"cluener2020", "loghub"})
FORBIDDEN_OSS_HOST_SOURCES: frozenset[str] = frozenset({"code_search_net_mit", "oss_tarballs", "the_stack_smol"})
NON_HOST_REGISTRY_SOURCES: frozenset[str] = frozenset({
    "factrueval_2016",
    "gleif",
    "ffiec_nic",
    "cms_nppes",
    "fdic",
    "irs_eo_bmf",
    "sec_edgar",
    "ofac_sdn",
    "fns_opendata_ul",
    "cbr_bik_ed807",
    "rosobrnadzor_fbdrl",
    "doclaynet",
    "cuad",
    "spamassassin",
    "geonames",
    "code_search_net_mit",
    "oss_tarballs",
    "hivetrace_pii_bench",
    "secretbench",
    "fpsecretbench",
    "bigcode_pii",
    "the_stack_smol",
    "rurebus",
    "wikipedia",
    "local_corpus",
})

_NEREL_SCHEMA_SCOPE: tuple[str, ...] = ALL_103_DETECTORS
_TAB_SCHEMA_SCOPE: tuple[str, ...] = ("PERSON", "CODE", "LOC", "ORG", "DEM", "DATETIME", "QUANTITY", "MISC")
_CREDDATA_SCHEMA_SCOPE: tuple[str, ...] = ("auth.*", "secret.*", "it.pem_certificate", "pii.email")
_CLUENER_SCHEMA_SCOPE: tuple[str, ...] = ("PER", "ORG", "LOC", "ADDRESS", "NAME")
_LOGHUB_SCHEMA_SCOPE: tuple[str, ...] = ("net.*", "auth.*", "pii.email")

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")


class HostPolicyError(PermissionError):
    """Raised when forbidden OSS hosts, unapproved Tier B hosts, or protected paths are used."""


@dataclass(frozen=True)
class HostSpan:
    """Character-indexed gold span inside a host segment."""

    char_start: int
    char_end: int
    label: str
    detector_key: str | None
    value: str
    artifact_valid: bool = True


@dataclass(frozen=True)
class HostSegment:
    """Single gold-annotated host segment ready for split-then-inject."""

    host_doc_id: str
    source_id: str
    source_group_id: str
    provenance_tier: str
    eval_only: bool
    text: str
    gold_spans: tuple[HostSpan, ...]
    excluded_char_ranges: tuple[tuple[int, int], ...]
    schema_scope: tuple[str, ...]
    schema_scope_mode: str = "whitelist"
    origin_dataset: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Strong and weak context templates across all 103 detectors
# ---------------------------------------------------------------------------

_STRONG_TEXT_CUES: dict[str, tuple[str, str]] = {
    "auth.login": ("логин: {val}", "username: {val}"),
    "auth.password": ("пароль={val}", "password={val}"),
    "auth.password_combo": ("учётные данные: {val}", "credentials: {val}"),
    "card.cvv": ("код безопасности CVV: {val}", "security code CVC: {val}"),
    "card.pan": ("номер банковской карты {val}", "payment card PAN {val}"),
    "cn.rin": ("居民身份证号码 {val}", "Chinese Resident ID {val}"),
    "crypto.bip39_seed": ("сид-фраза BIP39: {val}", "mnemonic seed phrase: {val}"),
    "crypto.wallet.bch": ("BCH кошелёк: {val}", "Bitcoin Cash wallet {val}"),
    "crypto.wallet.btc_base58": ("BTC кошелёк: {val}", "Bitcoin address {val}"),
    "crypto.wallet.btc_bech32": ("BTC bech32 адрес: {val}", "Bitcoin bech32 wallet {val}"),
    "crypto.wallet.dash": ("DASH кошелёк: {val}", "Dash address {val}"),
    "crypto.wallet.doge": ("DOGE кошелёк: {val}", "Dogecoin wallet {val}"),
    "crypto.wallet.eth": ("ETH кошелёк: {val}", "Ethereum address {val}"),
    "crypto.wallet.ltc_bech32": ("LTC bech32 адрес: {val}", "Litecoin bech32 {val}"),
    "crypto.wallet.ltc_legacy": ("LTC кошелёк: {val}", "Litecoin address {val}"),
    "crypto.wallet.terra": ("Terra кошелёк: {val}", "Terra address {val}"),
    "crypto.wallet.tezos": ("Tezos кошелёк: {val}", "Tezos XTZ address {val}"),
    "crypto.wallet.ton": ("TON кошелёк: {val}", "Toncoin address {val}"),
    "crypto.wallet.trx": ("TRON кошелёк: {val}", "TRC20 wallet {val}"),
    "crypto.wallet.xrp": ("XRP кошелёк: {val}", "Ripple address {val}"),
    "crypto.wallet.zcash": ("ZEC кошелёк: {val}", "Zcash address {val}"),
    "finance.iban": ("счёт IBAN: {val}", "wire IBAN {val}"),
    "finance.lei": ("код LEI: {val}", "entity LEI {val}"),
    "it.hash.md5": ("MD5: {val}", "md5sum={val}"),
    "it.hash.sha1": ("SHA1: {val}", "sha1={val}"),
    "it.hash.sha256": ("SHA256: {val}", "sha256={val}"),
    "it.hash.sha384": ("SHA384: {val}", "sha384={val}"),
    "it.hash.sha512": ("SHA512: {val}", "sha512={val}"),
    "it.pem_certificate": ("сертификат:\n{val}", "certificate:\n{val}"),
    "net.ipv4": ("IP-адрес {val}", "host IPv4 {val}"),
    "net.ipv6": ("IPv6 адрес {val}", "ipv6={val}"),
    "pii.email": ("электронная почта {val}", "email: {val}"),
    "pii.geo_coords": ("координаты: {val}", "GPS coordinates: {val}"),
    "pii.social_user_id": ("профиль соцсети {val}", "social handle {val}"),
    "pii.vin": ("VIN автомобиля {val}", "vehicle VIN {val}"),
    "ru.address": ("адрес регистрации: {val}", "residential address: {val}"),
    "ru.bank_account": ("банковский счёт физлица {val}", "personal account {val}"),
    "ru.bank_account_le": ("расчётный счёт организации {val}", "corporate account {val}"),
    "ru.birth_date": ("дата рождения: {val}", "born on {val}"),
    "ru.cadastral": ("кадастровый номер {val}", "cadastral ID {val}"),
    "ru.certificate_zags": ("свидетельство ЗАГС {val}", "civil registry cert {val}"),
    "ru.death_date": ("дата смерти: {val}", "date of death: {val}"),
    "ru.driver_license": ("водительское удостоверение {val}", "driver license {val}"),
    "ru.education_doc": ("номер диплома {val}", "education certificate {val}"),
    "ru.education_level": ("уровень образования: {val}", "education level: {val}"),
    "ru.education_license": ("лицензия на образование {val}", "education license {val}"),
    "ru.exec_doc": ("исполнительный лист {val}", "enforcement writ {val}"),
    "ru.full_name": ("ФИО заявителя: {val}", "applicant: {val}"),
    "ru.identity_doc_type": ("документ: {val}", "identity document: {val}"),
    "ru.inn.10": ("ИНН организации {val}", "company INN {val}"),
    "ru.inn.12": ("ИНН физлица {val}", "taxpayer INN {val}"),
    "ru.legal_entity_name": ("организация {val}", "legal entity {val}"),
    "ru.marital_status": ("семейное положение: {val}", "marital status: {val}"),
    "ru.military_id": ("военный билет {val}", "military ID {val}"),
    "ru.military_rank": ("воинское звание: {val}", "military rank: {val}"),
    "ru.ogrn": ("ОГРН {val}", "OGRN {val}"),
    "ru.ogrnip": ("ОГРНИП {val}", "OGRNIP {val}"),
    "ru.okpo.10": ("код ОКПО {val}", "OKPO-10 {val}"),
    "ru.okpo.8": ("код ОКПО {val}", "OKPO-8 {val}"),
    "ru.oms": ("полис ОМС {val}", "OMS policy {val}"),
    "ru.osago": ("полис ОСАГО {val}", "OSAGO policy {val}"),
    "ru.passport": ("паспорт гражданина РФ {val}", "Russian passport {val}"),
    "ru.phone": ("контактный телефон {val}", "phone: {val}"),
    "ru.residence_permit": ("вид на жительство {val}", "residence permit {val}"),
    "ru.sberbook": ("сберегательная книжка {val}", "savings book {val}"),
    "ru.security_affiliation": ("ведомство: {val}", "agency: {val}"),
    "ru.snils": ("СНИЛС {val}", "SNILS {val}"),
    "ru.state_reg_contract": ("реестровый номер госконтракта {val}", "state contract {val}"),
    "ru.vehicle_reg": ("госномер ТС {val}", "license plate {val}"),
    "secret.aws_access_key": ("AWS_ACCESS_KEY_ID={val}", "aws_access_key_id: {val}"),
    "secret.aws_secret_key": ("AWS_SECRET_ACCESS_KEY={val}", "aws_secret_access_key: {val}"),
    "secret.dsn_uri": ("DATABASE_URL={val}", "dsn: {val}"),
    "secret.gcp_api_key": ("GOOGLE_API_KEY={val}", "gcp_api_key: {val}"),
    "secret.generic_api_key": ("api_key={val}", "x-api-key: {val}"),
    "secret.github_pat": ("GITHUB_TOKEN={val}", "github_pat: {val}"),
    "secret.gitlab_pat": ("GITLAB_TOKEN={val}", "gitlab_token: {val}"),
    "secret.jwt": ("Authorization: Bearer {val}", "jwt={val}"),
    "secret.npm_token": ("NPM_TOKEN={val}", "npm_auth: {val}"),
    "secret.openai_key": ("OPENAI_API_KEY={val}", "openai_key: {val}"),
    "secret.pem_private_key": ("приватный ключ:\n{val}", "private key:\n{val}"),
    "secret.pypi_token": ("PYPI_TOKEN={val}", "pypi_password={val}"),
    "secret.slack_token": ("SLACK_BOT_TOKEN={val}", "slack_token: {val}"),
    "secret.stripe_key": ("STRIPE_SECRET_KEY={val}", "stripe_key: {val}"),
    "secret.telegram_bot_token": ("TG_BOT_TOKEN={val}", "telegram_token: {val}"),
    "us.address": ("US address: {val}", "адрес в США: {val}"),
    "us.alien_reg": ("Alien Registration Number {val}", "USCIS A-Number {val}"),
    "us.apo_fpo_dpo": ("APO/FPO address: {val}", "military mail {val}"),
    "us.dod_id": ("DoD ID / EDIPI: {val}", "EDIPI {val}"),
    "us.driver_license": ("US driver license {val}", "DL# {val}"),
    "us.ein": ("Employer EIN {val}", "FEIN: {val}"),
    "us.full_name": ("full name: {val}", "имя: {val}"),
    "us.itin": ("ITIN: {val}", "IRS ITIN {val}"),
    "us.medicare_mbi": ("Medicare MBI: {val}", "MBI {val}"),
    "us.npi": ("NPI provider ID {val}", "NPI: {val}"),
    "us.nsn": ("NATO NSN {val}", "NSN: {val}"),
    "us.passport": ("US passport {val}", "passport no. {val}"),
    "us.phone": ("US phone {val}", "tel: {val}"),
    "us.rtn": ("ABA routing number {val}", "RTN: {val}"),
    "us.sevis": ("SEVIS ID {val}", "SEVIS: {val}"),
    "us.ssn": ("SSN: {val}", "Social Security Number {val}"),
    "us.tcn": ("TCN: {val}", "transportation control {val}"),
    "us.uscis": ("USCIS receipt {val}", "receipt number {val}"),
    "us.visa": ("US visa number {val}", "visa: {val}"),
}

_WEAK_TEXT_CUES: tuple[str, ...] = (
    "данные: {val}",
    "запись {val}",
    "значение={val}",
    "ref: {val}",
    "entry {val}",
    "item: {val}",
)

_WEAK_RECORD_COLS: tuple[str, ...] = ("value", "data", "identifier", "entry", "поле", "значение")


def _strong_record_col(detector_key: str) -> str:
    return detector_key.replace(".", "_")


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Path and source firewall helpers
# ---------------------------------------------------------------------------


def validate_output_dir(out_dir: Path, repo_root: Path = REPO_ROOT) -> Path:
    """Protect tracked repository paths and `splits/` from any real-hosted writes."""
    resolved = out_dir.expanduser().resolve()
    resolved_root = repo_root.resolve()
    allowed_cache = (repo_root / ".cache").resolve()
    if resolved == resolved_root or resolved.is_relative_to(resolved_root):
        if resolved != allowed_cache and not resolved.is_relative_to(allowed_cache):
            raise HostPolicyError(
                f"Refusing to write real-hosted data inside repository outside .cache/: {out_dir}"
            )
    tracked_splits = (repo_root / "splits").resolve()
    if resolved == tracked_splits or resolved.is_relative_to(tracked_splits):
        raise HostPolicyError(f"Refusing to write real-hosted data into tracked splits/: {out_dir}")
    if out_dir.name == "splits" or resolved.name == "splits":
        raise HostPolicyError(f"Refusing to write real-hosted data into protected directory named 'splits': {out_dir}")
    if "splits" in resolved.parts and "hosted_splits" not in resolved.parts:
        raise HostPolicyError(f"Refusing to write real-hosted data inside a 'splits' path: {out_dir}")
    return resolved


def _split_into_segments(
    text: str,
    protected_ranges: Iterable[tuple[int, int]] = (),
) -> list[tuple[int, int, str]]:
    """Split document text into clean sentence/paragraph segments without cutting protected spans."""
    protected = tuple((s, e) for s, e in protected_ranges if s < e)
    segments: list[tuple[int, int, str]] = []
    pos = 0
    for match in _SENTENCE_SPLIT_RE.finditer(text):
        m_start, m_end = match.start(), match.end()
        if any(s < m_end and m_start < e for s, e in protected):
            continue
        if m_start > pos:
            chunk = text[pos:m_start]
            stripped = chunk.strip()
            if stripped:
                ltrim = len(chunk) - len(chunk.lstrip())
                rtrim = len(chunk) - len(chunk.rstrip())
                s_idx = pos + ltrim
                e_idx = m_start - rtrim
                segments.append((s_idx, e_idx, text[s_idx:e_idx]))
        pos = m_end
    if pos < len(text):
        chunk = text[pos:]
        stripped = chunk.strip()
        if stripped:
            ltrim = len(chunk) - len(chunk.lstrip())
            rtrim = len(chunk) - len(chunk.rstrip())
            s_idx = pos + ltrim
            e_idx = len(text) - rtrim
            segments.append((s_idx, e_idx, text[s_idx:e_idx]))
    if not segments and text.strip():
        ltrim = len(text) - len(text.lstrip())
        rtrim = len(text) - len(text.rstrip())
        s_idx = ltrim
        e_idx = len(text) - rtrim
        segments.append((s_idx, e_idx, text[s_idx:e_idx]))
    return segments


def _byte_spans_to_char_spans(
    text: str,
    byte_spans: list[dict[str, Any]],
) -> list[HostSpan]:
    """Convert UTF-8 byte spans from adapters back into codepoint HostSpan entries."""
    offsets = build_char_to_byte_offsets(text)
    byte_to_char = {b_off: c_idx for c_idx, b_off in enumerate(offsets)}
    out: list[HostSpan] = []
    for sp in byte_spans:
        b_start = sp["start"]
        b_end = sp["end"]
        c_start = byte_to_char.get(b_start)
        c_end = byte_to_char.get(b_end)
        if c_start is None or c_end is None:
            raise ValueError(f"Span [{b_start}, {b_end}) is not aligned to UTF-8 codepoint boundaries")
        out.append(
            HostSpan(
                char_start=c_start,
                char_end=c_end,
                label=str(sp.get("label", "")),
                detector_key=sp.get("detector_key"),
                value=text[c_start:c_end],
                artifact_valid=bool(sp.get("artifact_valid", True)),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Host loaders (NEREL, TAB without NO_MASK, CredData F permissive, optional Tier B)
# ---------------------------------------------------------------------------


def _tab_no_mask_char_ranges(doc: dict[str, Any]) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    raw_lists: list[list[Any]] = []
    if isinstance(doc.get("entity_mentions"), list):
        raw_lists.append(doc["entity_mentions"])
    annotations = doc.get("annotations")
    if isinstance(annotations, dict):
        for ann in annotations.values():
            if isinstance(ann, dict) and isinstance(ann.get("entity_mentions"), list):
                raw_lists.append(ann["entity_mentions"])
    for mentions in raw_lists:
        for m in mentions:
            if not isinstance(m, dict):
                continue
            id_type = str(m.get("identifier_type") or "").strip().upper()
            ent_type = str(m.get("entity_type") or "").strip().upper()
            if id_type == "NO_MASK" or ent_type == "NO_MASK":
                s = m.get("start_offset", m.get("start"))
                e = m.get("end_offset", m.get("end"))
                if isinstance(s, int) and not isinstance(s, bool) and isinstance(e, int) and not isinstance(e, bool) and 0 <= s < e:
                    ranges.append((s, e))
    return ranges


def _overlaps(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def _segments_from_normalized(
    *,
    base_doc_id: str,
    source_id: str,
    source_group_id: str,
    provenance_tier: str,
    eval_only: bool,
    text: str,
    char_spans: list[HostSpan],
    excluded_ranges: list[tuple[int, int]],
    schema_scope: tuple[str, ...],
    schema_scope_mode: str,
    origin_dataset: str,
    drop_excluded_segments: bool = False,
) -> list[HostSegment]:
    protected = [(sp.char_start, sp.char_end) for sp in char_spans] + list(excluded_ranges)
    segs = _split_into_segments(text, protected_ranges=protected)
    if not segs:
        return []
    out: list[HostSegment] = []
    for idx, (seg_s, seg_e, seg_text) in enumerate(segs):
        seg_range = (seg_s, seg_e)
        seg_excluded = [
            (max(0, ex_s - seg_s), min(seg_e - seg_s, ex_e - seg_s))
            for ex_s, ex_e in excluded_ranges
            if _overlaps(seg_range, (ex_s, ex_e))
        ]
        if drop_excluded_segments and seg_excluded:
            continue
        seg_gold: list[HostSpan] = []
        for sp in char_spans:
            if sp.char_start >= seg_s and sp.char_end <= seg_e:
                seg_gold.append(
                    HostSpan(
                        char_start=sp.char_start - seg_s,
                        char_end=sp.char_end - seg_s,
                        label=sp.label,
                        detector_key=sp.detector_key,
                        value=sp.value,
                        artifact_valid=sp.artifact_valid,
                    )
                )
        out.append(
            HostSegment(
                host_doc_id=f"{source_id}:{base_doc_id}:seg{idx}",
                source_id=source_id,
                source_group_id=source_group_id,
                provenance_tier=provenance_tier,
                eval_only=eval_only,
                text=seg_text,
                gold_spans=tuple(seg_gold),
                excluded_char_ranges=tuple(seg_excluded),
                schema_scope=schema_scope,
                schema_scope_mode=schema_scope_mode,
                origin_dataset=origin_dataset,
            )
        )
    return out


def _load_json_or_jsonl(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".jsonl":
        items: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    items.append(obj)
        return items
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if isinstance(data, dict):
        return [data]
    return []


def _spans_are_utf8_bytes(text: str, obj: dict[str, Any], raw_spans: list[Any]) -> bool:
    """Detect whether JSON/JSONL spans follow adapters.py UTF-8 byte offsets vs char indices."""
    if obj.get("provenance_tier") or obj.get("source_id") == "nerel":
        return True
    raw_bytes = text.encode("utf-8")
    for sp in raw_spans:
        if not isinstance(sp, dict):
            continue
        s, e = sp.get("start"), sp.get("end")
        val = sp.get("value")
        if (
            not isinstance(s, int)
            or isinstance(s, bool)
            or not isinstance(e, int)
            or isinstance(e, bool)
            or not isinstance(val, str)
        ):
            continue
        byte_match = e <= len(raw_bytes) and raw_bytes[s:e].decode("utf-8", errors="ignore") == val
        char_match = e <= len(text) and text[s:e] == val
        if byte_match and not char_match:
            return True
        if char_match and not byte_match:
            return False
    return False


def _load_nerel_hosts(src_dir: Path) -> list[HostSegment]:
    segments: list[HostSegment] = []
    txt_files = sorted(src_dir.rglob("*.txt"))
    for txt_path in txt_files:
        ann_path = txt_path.with_suffix(".ann")
        if not ann_path.is_file():
            continue
        text = txt_path.read_text(encoding="utf-8")
        ann_text = ann_path.read_text(encoding="utf-8")
        doc_id = txt_path.relative_to(src_dir).with_suffix("").as_posix()
        norm = normalize_nerel_document(
            doc_id=doc_id,
            text=text,
            ann_text=ann_text,
            source_group_id=f"nerel:{doc_id}",
        )
        char_spans = _byte_spans_to_char_spans(norm["text"], norm["spans"])
        segments.extend(
            _segments_from_normalized(
                base_doc_id=doc_id,
                source_id="nerel",
                source_group_id=norm["source_group_id"],
                provenance_tier="tier_a",
                eval_only=False,
                text=norm["text"],
                char_spans=char_spans,
                excluded_ranges=[],
                schema_scope=_NEREL_SCHEMA_SCOPE,
                schema_scope_mode="all",
                origin_dataset=norm.get("origin", "real_news_wikinews"),
            )
        )

    for jpath in sorted(list(src_dir.rglob("*.jsonl")) + list(src_dir.rglob("*.json"))):
        for idx, obj in enumerate(_load_json_or_jsonl(jpath)):
            doc_id = str(obj.get("doc_id") or obj.get("id") or f"{jpath.stem}_{idx}")
            text = str(obj.get("text") or "")
            if not text.strip():
                continue
            raw_ann_text = obj.get("ann_text")
            raw_spans = obj.get("spans")
            has_ann_text = isinstance(raw_ann_text, str)
            has_spans_list = isinstance(raw_spans, list)
            if not has_ann_text and not has_spans_list:
                continue
            group_id = str(obj.get("source_group_id") or f"nerel:{doc_id}")
            if has_ann_text and (raw_ann_text.strip() or not has_spans_list):
                norm = normalize_nerel_document(
                    doc_id=doc_id,
                    text=text,
                    ann_text=raw_ann_text,
                    source_group_id=group_id,
                )
                char_spans = _byte_spans_to_char_spans(norm["text"], norm["spans"])
            elif _spans_are_utf8_bytes(text, obj, raw_spans):
                char_spans = _byte_spans_to_char_spans(text, raw_spans)
            else:
                char_spans = [
                    HostSpan(
                        char_start=int(sp["start"]),
                        char_end=int(sp["end"]),
                        label=str(sp.get("label", "")),
                        detector_key=sp.get("detector_key"),
                        value=text[int(sp["start"]):int(sp["end"])],
                        artifact_valid=bool(sp.get("artifact_valid", True)),
                    )
                    for sp in raw_spans
                ]
            segments.extend(
                _segments_from_normalized(
                    base_doc_id=doc_id,
                    source_id="nerel",
                    source_group_id=group_id,
                    provenance_tier="tier_a",
                    eval_only=False,
                    text=text,
                    char_spans=char_spans,
                    excluded_ranges=[],
                    schema_scope=_NEREL_SCHEMA_SCOPE,
                    schema_scope_mode="all",
                    origin_dataset="real_news_wikinews",
                )
            )
    return segments


def _load_tab_hosts(src_dir: Path) -> list[HostSegment]:
    clean_segments: list[HostSegment] = []
    files = sorted(list(src_dir.rglob("*.json")) + list(src_dir.rglob("*.jsonl")))
    for fpath in files:
        for idx, doc in enumerate(_load_json_or_jsonl(fpath)):
            if not isinstance(doc.get("text"), str) or not doc["text"].strip():
                continue
            has_raw_tab = isinstance(doc.get("entity_mentions"), list) or isinstance(doc.get("annotations"), dict)
            has_norm_spans = isinstance(doc.get("spans"), list)
            if not has_raw_tab and not has_norm_spans:
                continue

            if has_raw_tab:
                no_mask_ranges = _tab_no_mask_char_ranges(doc)
                norm = normalize_tab_document(doc)
                base_doc_id = norm["doc_id"]
                text = norm["text"]
                char_spans = _byte_spans_to_char_spans(text, norm["spans"])
                group_id = str(norm["source_group_id"])
            else:
                base_doc_id = str(doc.get("doc_id") or doc.get("id") or f"{fpath.stem}_{idx}")
                text = doc["text"]
                raw_spans = doc["spans"]
                if doc.get("provenance_tier") or doc.get("source_id") == "tab" or _spans_are_utf8_bytes(text, doc, raw_spans):
                    all_spans = _byte_spans_to_char_spans(text, raw_spans)
                else:
                    all_spans = [
                        HostSpan(
                            char_start=int(sp["start"]),
                            char_end=int(sp["end"]),
                            label=str(sp.get("label", "")),
                            detector_key=sp.get("detector_key"),
                            value=text[int(sp["start"]):int(sp["end"])],
                            artifact_valid=bool(sp.get("artifact_valid", True)),
                        )
                        for sp in raw_spans
                        if isinstance(sp, dict)
                    ]
                no_mask_ranges = [
                    (sp.char_start, sp.char_end)
                    for sp in all_spans
                    if sp.label.strip().upper() == "NO_MASK"
                ]
                char_spans = [sp for sp in all_spans if sp.label.strip().upper() != "NO_MASK"]
                group_id = str(doc.get("case_id") or doc.get("source_group_id") or base_doc_id)

            if not group_id.startswith("tab:"):
                group_id = f"tab:{group_id}"

            clean_segments.extend(
                _segments_from_normalized(
                    base_doc_id=base_doc_id,
                    source_id="tab",
                    source_group_id=group_id,
                    provenance_tier="tier_a",
                    eval_only=False,
                    text=text,
                    char_spans=char_spans,
                    excluded_ranges=no_mask_ranges,
                    schema_scope=_TAB_SCHEMA_SCOPE,
                    schema_scope_mode="whitelist",
                    origin_dataset="real_court_cases",
                    drop_excluded_segments=True,
                )
            )
    return clean_segments


def _load_creddata_f_hosts(src_dir: Path) -> list[HostSegment]:
    license_by_repo: dict[str, str] = {}
    for lic_name in ("licenses.json", "repo_licenses.json", "license_by_repo.json"):
        lic_path = src_dir / lic_name
        if lic_path.is_file():
            loaded = json.loads(lic_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                license_by_repo.update({str(k): str(v) for k, v in loaded.items()})

    raw_f_records: list[dict[str, Any]] = []
    files = sorted(list(src_dir.rglob("*.jsonl")) + list(src_dir.rglob("*.json")) + list(src_dir.rglob("*.csv")))
    for fpath in files:
        if fpath.name in ("licenses.json", "repo_licenses.json", "license_by_repo.json"):
            continue
        if fpath.suffix.lower() == ".csv":
            with fpath.open("r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
        else:
            rows = _load_json_or_jsonl(fpath)
        for rec in rows:
            meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
            gt = str(rec.get("ground_truth") or rec.get("GroundTruth") or meta.get("ground_truth") or "").strip().upper()
            if gt != "F":
                continue
            prepared = dict(rec)
            if not prepared.get("repo_id") and not prepared.get("RepoID") and meta.get("repo_id"):
                prepared["repo_id"] = meta["repo_id"]
            if not prepared.get("repo_license") and not prepared.get("license") and meta.get("repo_license"):
                prepared["repo_license"] = meta["repo_license"]
            prepared["ground_truth"] = "F"
            raw_f_records.append(prepared)

    if not raw_f_records:
        return []

    normalized = normalize_creddata_records(raw_f_records, license_by_repo=license_by_repo)
    segments: list[HostSegment] = []
    for norm in normalized:
        repo_lic = (norm.get("metadata") or {}).get("repo_license")
        if normalize_spdx_license(repo_lic) is None:
            continue
        text = norm["text"].strip()
        if not text:
            continue
        group_id = str(norm["source_group_id"])
        if not group_id.startswith("creddata:"):
            group_id = f"creddata:{group_id}"
        segments.append(
            HostSegment(
                host_doc_id=f"creddata_f:{norm['doc_id']}",
                source_id="creddata_f",
                source_group_id=group_id,
                provenance_tier="tier_a",
                eval_only=False,
                text=text,
                gold_spans=(),
                excluded_char_ranges=(),
                schema_scope=_CREDDATA_SCHEMA_SCOPE,
                schema_scope_mode="whitelist",
                origin_dataset="real_code_regex_obfuscated",
                metadata=dict(norm.get("metadata") or {}),
            )
        )
    return segments


def _load_cluener2020_hosts(src_dir: Path) -> list[HostSegment]:
    segments: list[HostSegment] = []
    files = sorted(list(src_dir.rglob("*.jsonl")) + list(src_dir.rglob("*.json")))
    for fpath in files:
        for idx, obj in enumerate(_load_json_or_jsonl(fpath)):
            raw_text = str(obj.get("text") or "")
            if not raw_text.strip():
                continue
            ltrim = len(raw_text) - len(raw_text.lstrip())
            rtrim = len(raw_text) - len(raw_text.rstrip())
            trimmed_end = len(raw_text) - rtrim
            text = raw_text[ltrim:trimmed_end]

            doc_id = str(obj.get("doc_id") or obj.get("id") or f"{fpath.stem}_{idx}")
            group_id = str(obj.get("source_group_id") or f"cluener2020:{doc_id}")
            label_dict = obj.get("label")
            if not isinstance(label_dict, dict):
                continue
            gold: list[HostSpan] = []
            for ent_type, mentions in sorted(label_dict.items()):
                if not isinstance(mentions, dict):
                    continue
                for surface, spans in mentions.items():
                    if not isinstance(spans, list):
                        continue
                    for pair in spans:
                        if not isinstance(pair, list) or len(pair) != 2:
                            continue
                        s_raw, e_raw = int(pair[0]), int(pair[1])
                        e_excl = e_raw + 1 if raw_text[s_raw : e_raw + 1] == surface else e_raw
                        if ltrim <= s_raw < e_excl <= trimmed_end:
                            c_s = s_raw - ltrim
                            c_e = e_excl - ltrim
                            gold.append(
                                HostSpan(
                                    char_start=c_s,
                                    char_end=c_e,
                                    label=str(ent_type).upper(),
                                    detector_key=None,
                                    value=text[c_s:c_e],
                                )
                            )
            segments.append(
                HostSegment(
                    host_doc_id=f"cluener2020:{doc_id}",
                    source_id="cluener2020",
                    source_group_id=group_id,
                    provenance_tier="tier_b",
                    eval_only=True,
                    text=text,
                    gold_spans=tuple(gold),
                    excluded_char_ranges=(),
                    schema_scope=_CLUENER_SCHEMA_SCOPE,
                    schema_scope_mode="whitelist",
                    origin_dataset="real_zh_ner",
                )
            )
    return segments


def _load_loghub_hosts(src_dir: Path) -> list[HostSegment]:
    segments: list[HostSegment] = []
    files = sorted(
        list(src_dir.rglob("*.log"))
        + list(src_dir.rglob("*.txt"))
        + list(src_dir.rglob("*.jsonl"))
        + list(src_dir.rglob("*.json"))
        + list(src_dir.rglob("*.csv"))
    )
    for fpath in files:
        rel_stem = fpath.relative_to(src_dir).with_suffix("").as_posix()
        if fpath.suffix.lower() in (".log", ".txt"):
            for lidx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines()):
                cleaned = line.strip()
                if not cleaned:
                    continue
                segments.append(
                    HostSegment(
                        host_doc_id=f"loghub:{rel_stem}:{lidx}",
                        source_id="loghub",
                        source_group_id=f"loghub:{rel_stem}",
                        provenance_tier="tier_b",
                        eval_only=True,
                        text=cleaned,
                        gold_spans=(),
                        excluded_char_ranges=(),
                        schema_scope=_LOGHUB_SCHEMA_SCOPE,
                        schema_scope_mode="whitelist",
                        origin_dataset="real_system_logs",
                    )
                )
        elif fpath.suffix.lower() == ".csv":
            with fpath.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                for lidx, row in enumerate(csv.DictReader(fh)):
                    cleaned = str(row.get("Content") or row.get("text") or "").strip()
                    if not cleaned:
                        continue
                    segments.append(
                        HostSegment(
                            host_doc_id=f"loghub:{rel_stem}:{lidx}",
                            source_id="loghub",
                            source_group_id=str(row.get("source_group_id") or f"loghub:{rel_stem}"),
                            provenance_tier="tier_b",
                            eval_only=True,
                            text=cleaned,
                            gold_spans=(),
                            excluded_char_ranges=(),
                            schema_scope=_LOGHUB_SCHEMA_SCOPE,
                            schema_scope_mode="whitelist",
                            origin_dataset="real_system_logs",
                        )
                    )
        else:
            for lidx, obj in enumerate(_load_json_or_jsonl(fpath)):
                cleaned = str(obj.get("text") or obj.get("Content") or "").strip()
                if not cleaned:
                    continue
                doc_id = str(obj.get("doc_id") or obj.get("id") or f"{rel_stem}:{lidx}")
                segments.append(
                    HostSegment(
                        host_doc_id=f"loghub:{doc_id}",
                        source_id="loghub",
                        source_group_id=str(obj.get("source_group_id") or f"loghub:{rel_stem}"),
                        provenance_tier="tier_b",
                        eval_only=True,
                        text=cleaned,
                        gold_spans=(),
                        excluded_char_ranges=(),
                        schema_scope=_LOGHUB_SCHEMA_SCOPE,
                        schema_scope_mode="whitelist",
                        origin_dataset="real_system_logs",
                    )
                )
    return segments


def _resolve_source_dirs(
    hosts_dir: Path,
    *,
    allow_restricted: bool,
    host_sources: Iterable[str] | None,
) -> list[tuple[str, Path]]:
    """Discover and policy-check host source directories under `hosts_dir`."""
    allowed_all = ALLOWED_TIER_A_HOST_SOURCES | ALLOWED_TIER_B_HOST_SOURCES
    requested = tuple(s.strip().lower() for s in host_sources if s.strip()) if host_sources is not None else None
    if requested is not None:
        if not requested:
            raise ValueError("host_sources must not be empty when specified")
        for src_id in requested:
            if src_id in FORBIDDEN_OSS_HOST_SOURCES or src_id in NON_HOST_REGISTRY_SOURCES:
                raise HostPolicyError(
                    f"Source {src_id!r} is forbidden as a Real-Hosted Valid Injection host."
                )
            if src_id not in allowed_all:
                raise ValueError(f"Unknown host source {src_id!r}; expected one of {sorted(allowed_all)}")
            if src_id in ALLOWED_TIER_B_HOST_SOURCES and not allow_restricted:
                raise HostPolicyError(
                    f"Tier B host {src_id!r} requires --allow-restricted and must carry eval_only=true."
                )

    if not hosts_dir.exists() or not hosts_dir.is_dir():
        raise FileNotFoundError(f"Hosts directory does not exist: {hosts_dir}")

    # Check if hosts_dir itself is named as a forbidden or Tier B source
    dir_name = hosts_dir.name.lower()
    if dir_name in FORBIDDEN_OSS_HOST_SOURCES:
        raise HostPolicyError(
            f"Unlabeled OSS repository {dir_name!r} is strictly forbidden as a Real-Hosted Valid Injection host."
        )
    if dir_name in ALLOWED_TIER_B_HOST_SOURCES and not allow_restricted:
        raise HostPolicyError(
            f"Tier B host {dir_name!r} requires --allow-restricted."
        )
    if dir_name in allowed_all:
        if requested is not None:
            missing = [
                src_id
                for src_id in requested
                if src_id != dir_name and not (dir_name == "creddata" and src_id == "creddata_f")
            ]
            if missing:
                raise ValueError(f"Requested host source(s) not found under {hosts_dir}: {missing}")
        return [(dir_name, hosts_dir)]

    candidate_roots = [hosts_dir]
    for tier_sub in ("tier_a", "tier_b"):
        sub_path = hosts_dir / tier_sub
        if sub_path.is_dir():
            if tier_sub == "tier_b" and requested is None and not allow_restricted:
                for child in sorted(sub_path.iterdir()):
                    if child.is_dir() and child.name.lower() in ALLOWED_TIER_B_HOST_SOURCES and any(child.rglob("*")):
                        raise HostPolicyError(
                            f"Tier B host {child.name!r} in {sub_path} requires --allow-restricted."
                        )
            candidate_roots.append(sub_path)

    discovered: dict[str, Path] = {}
    saw_forbidden_oss: list[str] = []
    for root in candidate_roots:
        root_name = root.name.lower()
        is_tier_a_cache = root_name == "tier_a"
        is_tier_b_cache = root_name == "tier_b"
        for child in sorted(root.iterdir()):
            if not child.is_dir():
                continue
            cname = child.name.lower()
            if cname in ("tier_a", "tier_b"):
                continue
            if requested is None:
                if cname in FORBIDDEN_OSS_HOST_SOURCES:
                    saw_forbidden_oss.append(cname)
                    is_expected_cache_oss = (
                        (is_tier_a_cache and cname in ("code_search_net_mit", "oss_tarballs"))
                        or (is_tier_b_cache and cname == "the_stack_smol")
                    )
                    if not is_expected_cache_oss:
                        raise HostPolicyError(
                            f"Unlabeled OSS repository {cname!r} is strictly forbidden as a Real-Hosted Valid Injection host."
                        )
                    continue
                if cname in ALLOWED_TIER_B_HOST_SOURCES and not allow_restricted:
                    raise HostPolicyError(
                        f"Tier B host {cname!r} requires --allow-restricted."
                    )
            else:
                matches_requested = cname in requested or (cname == "creddata" and "creddata_f" in requested)
                if not matches_requested:
                    continue
            if cname in ALLOWED_TIER_A_HOST_SOURCES or (allow_restricted and cname in ALLOWED_TIER_B_HOST_SOURCES):
                discovered[cname] = child

    if requested is not None:
        missing = [
            src_id
            for src_id in requested
            if src_id not in discovered and not (src_id == "creddata_f" and "creddata" in discovered)
        ]
        if missing:
            raise ValueError(f"Requested host source(s) not found under {hosts_dir}: {missing}")

    if not discovered and saw_forbidden_oss:
        raise HostPolicyError(
            f"Unlabeled OSS repository {saw_forbidden_oss[0]!r} is strictly forbidden as a Real-Hosted Valid Injection host."
        )

    return sorted(discovered.items())


def load_host_segments(
    hosts_dir: Path,
    *,
    allow_restricted: bool = False,
    host_sources: Iterable[str] | None = None,
) -> list[HostSegment]:
    """Load and validate gold-annotated host segments from `hosts_dir`."""
    source_dirs = _resolve_source_dirs(
        hosts_dir,
        allow_restricted=allow_restricted,
        host_sources=host_sources,
    )
    segments: list[HostSegment] = []
    for src_id, src_path in source_dirs:
        if src_id == "nerel":
            segments.extend(_load_nerel_hosts(src_path))
        elif src_id == "tab":
            segments.extend(_load_tab_hosts(src_path))
        elif src_id in ("creddata", "creddata_f"):
            segments.extend(_load_creddata_f_hosts(src_path))
        elif src_id == "cluener2020":
            segments.extend(_load_cluener2020_hosts(src_path))
        elif src_id == "loghub":
            segments.extend(_load_loghub_hosts(src_path))

    if not segments:
        raise ValueError(f"No valid gold-annotated host segments found under {hosts_dir}")
    return segments


# ---------------------------------------------------------------------------
# Pre-injection source_group_id splitting (train 40% / dev 20% / holdout 40%)
# ---------------------------------------------------------------------------


def split_groups_pre_injection(
    segments: list[HostSegment],
    rng: random.Random,
) -> dict[str, list[HostSegment]]:
    """Deterministically partition host segments by `source_group_id` 40/20/40 before injection."""
    by_group: dict[str, list[HostSegment]] = defaultdict(list)
    for seg in segments:
        by_group[seg.source_group_id].append(seg)

    group_ids = sorted(by_group.keys())
    if len(group_ids) < 3:
        raise ValueError(
            f"Need at least 3 distinct source_group_id groups for disjoint train/dev/holdout split, got {len(group_ids)}"
        )

    rng.shuffle(group_ids)
    n = len(group_ids)
    n_train = max(1, round(n * 0.40))
    n_dev = max(1, round(n * 0.20))
    n_holdout = n - n_train - n_dev
    if n_holdout < 1:
        if n_train > n_dev and n_train > 1:
            n_train -= 1
        elif n_dev > 1:
            n_dev -= 1
        n_holdout = n - n_train - n_dev

    train_groups = set(group_ids[:n_train])
    dev_groups = set(group_ids[n_train : n_train + n_dev])
    holdout_groups = set(group_ids[n_train + n_dev :])

    assert not (train_groups & dev_groups)
    assert not (train_groups & holdout_groups)
    assert not (dev_groups & holdout_groups)

    split_map: dict[str, list[HostSegment]] = {"train": [], "dev": [], "holdout": []}
    for gid in sorted(train_groups):
        split_map["train"].extend(by_group[gid])
    for gid in sorted(dev_groups):
        split_map["dev"].extend(by_group[gid])
    for gid in sorted(holdout_groups):
        split_map["holdout"].extend(by_group[gid])
    return split_map


# ---------------------------------------------------------------------------
# Injection into text and record mediums with exact UTF-8 byte offsets
# ---------------------------------------------------------------------------


def _safe_insertion_points(seg: HostSegment) -> list[int]:
    """Find character offsets in `seg.text` strictly outside gold and excluded spans."""
    forbidden = [(sp.char_start, sp.char_end) for sp in seg.gold_spans] + list(seg.excluded_char_ranges)

    def _is_inside(pos: int) -> bool:
        return any(s < pos < e for s, e in forbidden)

    points: list[int] = [len(seg.text)]
    if not _is_inside(0):
        points.append(0)
    for idx, ch in enumerate(seg.text):
        if ch.isspace() and not _is_inside(idx):
            points.append(idx)
    return sorted(set(points))


def _format_injected_fragment(
    rng: random.Random,
    detector_key: str,
    val: str,
    context_level: str,
) -> tuple[str, int, int]:
    """Return `(fragment_text, val_char_start, val_char_end)` inside fragment."""
    if context_level == "bare":
        return val, 0, len(val)
    if context_level == "weak":
        tmpl = rng.choice(_WEAK_TEXT_CUES)
    elif context_level == "strong":
        tmpl = rng.choice(_STRONG_TEXT_CUES[detector_key])
    else:
        raise ValueError(f"Invalid context_level: {context_level!r}")

    marker = "{val}"
    pos = tmpl.index(marker)
    prefix = tmpl[:pos]
    suffix = tmpl[pos + len(marker) :]
    frag = prefix + val + suffix
    return frag, len(prefix), len(prefix) + len(val)


def _build_injected_spans(
    *,
    detector_key: str,
    val: str,
    c_start: int,
    c_end: int,
    offsets: list[int],
    field_index: int | None = None,
) -> list[dict[str, Any]]:
    """Build injected span(s), expanding `auth.password_combo` into `(pii.email, auth.password_combo)`."""
    if detector_key == "auth.password_combo":
        email_part, pass_part = split_password_combo(val)
        email_c_end = c_start + len(email_part)
        pass_c_start = email_c_end + 1
        raw_items = [
            ("pii.email", email_part, c_start, email_c_end),
            ("auth.password_combo", pass_part, pass_c_start, c_end),
        ]
    else:
        raw_items = [(detector_key, val, c_start, c_end)]

    out: list[dict[str, Any]] = []
    for dk, span_val, cs, ce in raw_items:
        sp: dict[str, Any] = {
            "detector_key": dk,
            "label": dk,
            "value": span_val,
            "start": offsets[cs],
            "end": offsets[ce],
            "origin": "injected",
            "artifact_valid": True,
        }
        if field_index is not None:
            sp["field_index"] = field_index
        out.append(sp)
    return out


def _inject_text_case(
    rng: random.Random,
    seg: HostSegment,
    *,
    split: str,
    case_id: str,
    detector_key: str,
    context_level: str,
    surface: str,
    context_groups: dict[str, str] | None = None,
) -> dict[str, Any]:
    val_meta = gen_value_with_meta_v2(rng, detector_key, surface=surface)
    val = val_meta.value
    frag, frag_val_s, frag_val_e = _format_injected_fragment(rng, detector_key, val, context_level)

    points = _safe_insertion_points(seg)
    ins_pos = rng.choice(points)
    host_before = seg.text[:ins_pos]
    host_after = seg.text[ins_pos:]

    left_sep = "" if (not host_before or host_before[-1].isspace()) else " "
    right_sep = "" if (not host_after or host_after[0].isspace()) else " "
    inserted_block = left_sep + frag + right_sep

    new_text = host_before + inserted_block + host_after
    offsets = build_char_to_byte_offsets(new_text)

    block_b_start = offsets[ins_pos]
    block_b_end = offsets[ins_pos + len(inserted_block)]
    inj_c_start = ins_pos + len(left_sep) + frag_val_s
    inj_c_end = ins_pos + len(left_sep) + frag_val_e

    spans: list[dict[str, Any]] = []
    shift = len(inserted_block)
    for gsp in seg.gold_spans:
        cs = gsp.char_start + (shift if gsp.char_start >= ins_pos else 0)
        ce = gsp.char_end + (shift if gsp.char_start >= ins_pos else 0)
        bs, be = offsets[cs], offsets[ce]
        spans.append(
            {
                "detector_key": gsp.detector_key,
                "label": gsp.label,
                "value": new_text[cs:ce],
                "start": bs,
                "end": be,
                "origin": "host_gold",
                "artifact_valid": gsp.artifact_valid,
            }
        )

    spans.extend(
        _build_injected_spans(
            detector_key=detector_key,
            val=val,
            c_start=inj_c_start,
            c_end=inj_c_end,
            offsets=offsets,
        )
    )
    spans.sort(key=lambda sp: (sp["start"], sp["end"], sp["origin"]))

    tags = [
        "real_hosted_injection",
        f"ctx:{context_level}",
        surface,
        f"host:{seg.source_id}",
    ]
    ctx_group = context_groups.get(detector_key) if context_groups else None
    if ctx_group:
        tags.append(f"group:{ctx_group}")
    if val_meta.case_name:
        tags.append(f"case:{val_meta.case_name}")

    rec: dict[str, Any] = {
        "id": case_id,
        "doc_id": case_id,
        "split": split,
        "provenance_tier": seg.provenance_tier,
        "eval_only": seg.eval_only,
        "source_id": seg.source_id,
        "host_source": seg.source_id,
        "source_group_id": seg.source_group_id,
        "host_doc_id": seg.host_doc_id,
        "host_skeleton_hash": _sha256_hex(normalize_skeleton_text(seg.text)),
        "injected_block_span": [block_b_start, block_b_end],
        "medium": "text",
        "profile": "high_recall" if context_level == "bare" else "balanced",
        "context_level": context_level,
        "surface": surface,
        "injected_detector": detector_key,
        "schema_scope": list(seg.schema_scope),
        "schema_scope_mode": seg.schema_scope_mode,
        "tags": tags,
        "text": new_text,
        "expected": spans,
        "spans": spans,
    }
    if ctx_group:
        rec["context_group"] = ctx_group
    if val_meta.sub_stratum is not None:
        rec["sub_stratum"] = val_meta.sub_stratum
    return rec


def _inject_record_case(
    rng: random.Random,
    seg: HostSegment,
    *,
    split: str,
    case_id: str,
    detector_key: str,
    context_level: str,
    surface: str,
    context_groups: dict[str, str] | None = None,
) -> dict[str, Any]:
    val_meta = gen_value_with_meta_v2(rng, detector_key, surface=surface)
    val = val_meta.value

    if context_level == "strong":
        target_col = _strong_record_col(detector_key)
        cell_val = val
        c_s, c_e = 0, len(val)
    elif context_level == "weak":
        target_col = rng.choice(_WEAK_RECORD_COLS)
        cell_val, c_s, c_e = _format_injected_fragment(rng, detector_key, val, "weak")
    else:
        target_col = ""
        cell_val = val
        c_s, c_e = 0, len(val)

    host_col = rng.choice(("context", "notes", "body", "source_text"))
    target_first = rng.random() < 0.5
    if target_first:
        fields = [{"name": target_col, "value": cell_val}, {"name": host_col, "value": seg.text}]
        target_idx, host_idx = 0, 1
    else:
        fields = [{"name": host_col, "value": seg.text}, {"name": target_col, "value": cell_val}]
        target_idx, host_idx = 1, 0

    host_offsets = build_char_to_byte_offsets(seg.text)
    cell_offsets = build_char_to_byte_offsets(cell_val)

    spans: list[dict[str, Any]] = []
    for gsp in seg.gold_spans:
        spans.append(
            {
                "detector_key": gsp.detector_key,
                "label": gsp.label,
                "value": gsp.value,
                "field_index": host_idx,
                "start": host_offsets[gsp.char_start],
                "end": host_offsets[gsp.char_end],
                "origin": "host_gold",
                "artifact_valid": gsp.artifact_valid,
            }
        )
    spans.extend(
        _build_injected_spans(
            detector_key=detector_key,
            val=val,
            c_start=c_s,
            c_end=c_e,
            offsets=cell_offsets,
            field_index=target_idx,
        )
    )
    spans.sort(key=lambda sp: (sp["field_index"], sp["start"], sp["end"], sp["origin"]))

    tags = [
        "real_hosted_injection",
        f"ctx:{context_level}",
        surface,
        f"host:{seg.source_id}",
    ]
    ctx_group = context_groups.get(detector_key) if context_groups else None
    if ctx_group:
        tags.append(f"group:{ctx_group}")
    if val_meta.case_name:
        tags.append(f"case:{val_meta.case_name}")

    rec: dict[str, Any] = {
        "id": case_id,
        "doc_id": case_id,
        "split": split,
        "provenance_tier": seg.provenance_tier,
        "eval_only": seg.eval_only,
        "source_id": seg.source_id,
        "host_source": seg.source_id,
        "source_group_id": seg.source_group_id,
        "host_doc_id": seg.host_doc_id,
        "host_skeleton_hash": _sha256_hex(normalize_skeleton_text(seg.text)),
        "injected_field_index": target_idx,
        "medium": "record",
        "profile": "high_recall" if context_level == "bare" else "balanced",
        "context_level": context_level,
        "surface": surface,
        "injected_detector": detector_key,
        "schema_scope": list(seg.schema_scope),
        "schema_scope_mode": seg.schema_scope_mode,
        "tags": tags,
        "fields": fields,
        "expected": spans,
        "spans": spans,
    }
    if ctx_group:
        rec["context_group"] = ctx_group
    if val_meta.sub_stratum is not None:
        rec["sub_stratum"] = val_meta.sub_stratum
    return rec


def _deduplicate_splits_by_skeleton(
    split_segments: dict[str, list[HostSegment]],
    *,
    max_jaccard: float = MAX_CROSS_SPLIT_MINHASH_JACCARD,
) -> dict[str, list[HostSegment]]:
    """Drop segments whose normalized skeleton or 5-gram Jaccard > max_jaccard is taken by a higher-priority split."""
    prior_hashes: set[str] = set()
    prior_shingles: list[set[bytes]] = []
    lsh_buckets: dict[tuple[int, tuple[int, ...]], list[int]] = defaultdict(list)
    deduped: dict[str, list[HostSegment]] = {}

    for split in ("holdout", "dev", "train"):
        kept: list[HostSegment] = []
        decision_cache: dict[str, bool] = {}
        accepted_this_split: dict[str, tuple[str, set[bytes], tuple[int, ...]]] = {}

        for seg in split_segments[split]:
            norm_skel = normalize_skeleton_text(seg.text)
            if not norm_skel:
                continue
            if norm_skel in decision_cache:
                if decision_cache[norm_skel]:
                    kept.append(seg)
                continue

            skel_hash = _sha256_hex(norm_skel)
            if skel_hash in prior_hashes:
                decision_cache[norm_skel] = False
                continue

            shingles = char_utf8_5gram_shingles(norm_skel)
            sig = compute_minhash_signature(shingles)
            if len(prior_shingles) <= 300:
                candidates: Iterable[int] = range(len(prior_shingles))
            else:
                cand_set: set[int] = set()
                for band_idx in range(_MINHASH_LSH_BANDS):
                    start = band_idx * _MINHASH_LSH_ROWS
                    band_key = (band_idx, sig[start : start + _MINHASH_LSH_ROWS])
                    cand_set.update(lsh_buckets.get(band_key, ()))
                candidates = cand_set

            is_dup = any(exact_jaccard(shingles, prior_shingles[idx]) > max_jaccard for idx in candidates)
            if is_dup:
                decision_cache[norm_skel] = False
                continue

            decision_cache[norm_skel] = True
            kept.append(seg)
            if norm_skel not in accepted_this_split:
                accepted_this_split[norm_skel] = (skel_hash, shingles, sig)

        if not kept:
            raise ValueError(
                f"Split {split!r} has no remaining host segments after cross-split skeleton deduplication"
            )
        deduped[split] = kept

        for skel_hash, shingles, sig in accepted_this_split.values():
            prior_hashes.add(skel_hash)
            idx = len(prior_shingles)
            prior_shingles.append(shingles)
            for band_idx in range(_MINHASH_LSH_BANDS):
                start = band_idx * _MINHASH_LSH_ROWS
                lsh_buckets[(band_idx, sig[start : start + _MINHASH_LSH_ROWS])].append(idx)

    return deduped


def generate_hosted_splits(
    hosts_dir: Path,
    *,
    seed: int = DEFAULT_SEED,
    holdout_per_detector: int = DEFAULT_HOLDOUT_PER_DETECTOR,
    allow_restricted: bool = False,
    host_sources: Iterable[str] | None = None,
    context_groups: dict[str, str] | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Build deterministic train/dev/holdout Real-Hosted Valid Injection records."""
    if holdout_per_detector < MIN_HOLDOUT_PER_DETECTOR:
        raise ValueError(
            f"holdout_per_detector must be >= {MIN_HOLDOUT_PER_DETECTOR}, got {holdout_per_detector}"
        )

    rng = random.Random(seed)
    raw_segments = load_host_segments(
        hosts_dir,
        allow_restricted=allow_restricted,
        host_sources=host_sources,
    )
    segments = [
        seg
        for seg in raw_segments
        if len(normalize_skeleton_text(seg.text)) >= MIN_HOST_SEGMENT_CHARS
    ]
    if not segments:
        raise ValueError(
            f"No host segments >= {MIN_HOST_SEGMENT_CHARS} normalized chars found under {hosts_dir}"
        )
    split_segments = _deduplicate_splits_by_skeleton(split_groups_pre_injection(segments, rng))

    per_split_counts: dict[str, int] = {
        "train": holdout_per_detector,
        "dev": max(1, round(holdout_per_detector * 0.5)),
        "holdout": holdout_per_detector,
    }

    combos: list[tuple[str, str, str]] = [
        (ctx, surf, med)
        for ctx in CONTEXT_LEVELS
        for surf in SURFACE_STRATA
        for med in MEDIUMS
    ]

    output: dict[str, list[dict[str, Any]]] = {s: [] for s in SPLITS}
    sources_used: set[str] = set()
    provenance_tiers: set[str] = set()
    eval_only_vals: set[bool] = set()
    source_groups_by_split: dict[str, set[str]] = {s: set() for s in SPLITS}

    for split in SPLITS:
        pool = list(split_segments[split])
        rng.shuffle(pool)
        n_per_det = per_split_counts[split]
        pool_idx = 0

        for det_idx, det in enumerate(ALL_103_DETECTORS):
            det_slug = det.replace(".", "_")
            for inj_idx in range(n_per_det):
                seg = pool[(pool_idx + det_idx) % len(pool)]
                pool_idx += 1
                ctx, surf, med = combos[(det_idx * 7 + inj_idx) % len(combos)]
                case_id = f"hosted_{split}_{det_slug}_{inj_idx:04d}"

                if med == "text":
                    rec = _inject_text_case(
                        rng,
                        seg,
                        split=split,
                        case_id=case_id,
                        detector_key=det,
                        context_level=ctx,
                        surface=surf,
                        context_groups=context_groups,
                    )
                else:
                    rec = _inject_record_case(
                        rng,
                        seg,
                        split=split,
                        case_id=case_id,
                        detector_key=det,
                        context_level=ctx,
                        surface=surf,
                        context_groups=context_groups,
                    )

                output[split].append(rec)
                sources_used.add(seg.source_id)
                provenance_tiers.add(seg.provenance_tier)
                eval_only_vals.add(seg.eval_only)
                source_groups_by_split[split].add(seg.source_group_id)

    summary = {
        "seed": seed,
        "holdout_per_detector": holdout_per_detector,
        "per_split_per_detector": per_split_counts,
        "detectors_covered": len(ALL_103_DETECTORS),
        "sources_used": sorted(sources_used),
        "provenance_tiers": sorted(provenance_tiers),
        "eval_only_values": sorted(eval_only_vals),
        "counts_by_split": {s: len(output[s]) for s in SPLITS},
        "source_group_counts": {s: len(source_groups_by_split[s]) for s in SPLITS},
    }
    return output, summary


def write_hosted_splits(
    hosts_dir: Path,
    out_dir: Path,
    *,
    seed: int = DEFAULT_SEED,
    holdout_per_detector: int = DEFAULT_HOLDOUT_PER_DETECTOR,
    allow_restricted: bool = False,
    host_sources: Iterable[str] | None = None,
    context_groups: dict[str, str] | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Generate and write `.cache/hosted_splits/{train,dev,holdout}/` safely."""
    resolved_out = validate_output_dir(out_dir, repo_root=repo_root)
    records_by_split, summary = generate_hosted_splits(
        hosts_dir,
        seed=seed,
        holdout_per_detector=holdout_per_detector,
        allow_restricted=allow_restricted,
        host_sources=host_sources,
        context_groups=context_groups,
    )

    for split in SPLITS:
        sdir = resolved_out / split
        sdir.mkdir(parents=True, exist_ok=True)
        text_rows = [r for r in records_by_split[split] if r["medium"] == "text"]
        rec_rows = [r for r in records_by_split[split] if r["medium"] == "record"]
        (sdir / "text.jsonl").write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in text_rows),
            encoding="utf-8",
        )
        (sdir / "record.jsonl").write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rec_rows),
            encoding="utf-8",
        )

    manifest_path = resolved_out / "manifest.json"
    manifest_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate Real-Hosted Valid Injection splits under .cache/hosted_splits/ (zero angryscan calls)."
    )
    parser.add_argument(
        "--hosts-dir",
        type=Path,
        default=REPO_ROOT / ".cache" / "tier_a",
        help="Directory containing gold-annotated host datasets (NEREL, TAB, CredData F)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=REPO_ROOT / ".cache" / "hosted_splits",
        help="Output directory (never inside tracked splits/)",
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Deterministic PRNG seed")
    parser.add_argument(
        "--holdout-per-detector",
        type=int,
        default=DEFAULT_HOLDOUT_PER_DETECTOR,
        help=f"Injections per detector in holdout (default: {DEFAULT_HOLDOUT_PER_DETECTOR}, min: {MIN_HOLDOUT_PER_DETECTOR})",
    )
    parser.add_argument(
        "--allow-restricted",
        action="store_true",
        help="Allow Tier B hosts (cluener2020, loghub); outputs receive provenance_tier='tier_b' and eval_only=true",
    )
    parser.add_argument(
        "--host-sources",
        nargs="+",
        default=None,
        help="Optional explicit list of host source IDs (e.g. nerel tab creddata)",
    )
    args = parser.parse_args()

    parsed_sources: list[str] | None = None
    if args.host_sources:
        parsed_sources = [tok.strip() for raw in args.host_sources for tok in raw.split(",") if tok.strip()]

    try:
        summary = write_hosted_splits(
            args.hosts_dir,
            args.out,
            seed=args.seed,
            holdout_per_detector=args.holdout_per_detector,
            allow_restricted=args.allow_restricted,
            host_sources=parsed_sources,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(
        f"Generated hosted splits under {args.out}: "
        f"counts={summary['counts_by_split']}, "
        f"detectors={summary['detectors_covered']}, "
        f"sources={summary['sources_used']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
