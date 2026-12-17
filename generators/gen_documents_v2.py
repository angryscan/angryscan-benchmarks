"""Extensible `FORMAT_REGISTRY` and paired Boundary 2 generator for `.cache/documents_v2/` (`m2-5e`).

Generates paired canonical documents across:
- All 22 built-in `ads-extract` extractors (`support_tier="builtin"`) + 5 text encodings
  (`UTF-8`, `CP1251`, `KOI8-R`, `Windows-1252`, `UTF-16LE/BE`), including `eml`, `mbox`,
  `rtf`, `epub`, and pure-stdlib `lzma` `7z`.
- Official M3a plugin formats (`support_tier="official_plugins"`): `ole2` (valid CFBF v3 +
  Word97 FIB `0xA5EC`), `pdf_complex`, `sqlite`, `parquet`, plus `external_cli` (`rar`,
  `doc`, `xls`, `ppt`) and `optional_fixture` (`msg`).
- Future OCR plugin formats (`support_tier="future_plugin_ocr"`): `pdf_scanned`, `png`, `tiff`.
- All 103 detectors from `generators/_synth_v2.py` across 4 surface strata, NBSP/linebreaks,
  6 Russian grammatical cases, and without anti-collision filtering, plus clean noise.
- Three content archetypes (`prose` including `64 KiB` / `256 KiB` chunk-boundary traps,
  `tables_with_headers` / `tables_headerless`, and `configs_logs`), saving mode-matched
  baselines (`txt`, `canonical_record`, `txt_rendered`) under `<out>/baselines/`.

Pure Python 3 standard library only for `--suite stdlib_stress`; never writes to tracked
repository directories outside `.cache/`.
"""

from __future__ import annotations

import argparse
import json
import random
import shutil
import sys
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    from ._format_writers import (
        MissingToolError,
        build_7z_stdlib,
        build_bzip2_bytes,
        build_csv_bytes,
        build_docx_real,
        build_docx_stdlib,
        build_eml_stdlib,
        build_env_bytes,
        build_epub_stdlib,
        build_external_cli_bytes,
        build_gzip_bytes,
        build_html_configs,
        build_html_prose,
        build_html_table,
        build_image_real,
        build_ini_bytes,
        build_json_bytes,
        build_jsonl_bytes,
        build_log_bytes,
        build_mbox_stdlib,
        build_odp_real,
        build_odp_stdlib,
        build_ods_real,
        build_ods_stdlib,
        build_odt_real,
        build_odt_stdlib,
        build_ole2_escalation_marker,
        build_parquet_real,
        build_pdf_complex_real,
        build_pdf_complex_stdlib,
        build_pdf_fast_real,
        build_pdf_fast_stdlib,
        build_pdf_scanned_real,
        build_pdf_scanned_stdlib,
        build_png_stdlib,
        build_pptx_stdlib,
        build_py_bytes,
        build_rs_bytes,
        build_rtf_stdlib,
        build_sqlite_stdlib,
        build_tar_bytes,
        build_tiff_stdlib,
        build_toml_bytes,
        build_xml_kv,
        build_xml_prose,
        build_xml_table,
        build_xlsx_real,
        build_xlsx_stdlib,
        build_yaml_kv,
        build_yaml_tables,
        build_zip_bytes,
        compress_zstd,
        encode_text_payload,
    )
    from ._synth_v2 import (
        ALL_DETECTORS,
        MORPHOLOGY_CASE_DETECTORS,
        RUSSIAN_CASES,
        SURFACE_STRATA,
        gen_value_with_meta_v2,
        split_password_combo,
    )
except ImportError:
    from _format_writers import (
        MissingToolError,
        build_7z_stdlib,
        build_bzip2_bytes,
        build_csv_bytes,
        build_docx_real,
        build_docx_stdlib,
        build_eml_stdlib,
        build_env_bytes,
        build_epub_stdlib,
        build_external_cli_bytes,
        build_gzip_bytes,
        build_html_configs,
        build_html_prose,
        build_html_table,
        build_image_real,
        build_ini_bytes,
        build_json_bytes,
        build_jsonl_bytes,
        build_log_bytes,
        build_mbox_stdlib,
        build_odp_real,
        build_odp_stdlib,
        build_ods_real,
        build_ods_stdlib,
        build_odt_real,
        build_odt_stdlib,
        build_ole2_escalation_marker,
        build_parquet_real,
        build_pdf_complex_real,
        build_pdf_complex_stdlib,
        build_pdf_fast_real,
        build_pdf_fast_stdlib,
        build_pdf_scanned_real,
        build_pdf_scanned_stdlib,
        build_png_stdlib,
        build_pptx_stdlib,
        build_py_bytes,
        build_rs_bytes,
        build_rtf_stdlib,
        build_sqlite_stdlib,
        build_tar_bytes,
        build_tiff_stdlib,
        build_toml_bytes,
        build_xml_kv,
        build_xml_prose,
        build_xml_table,
        build_xlsx_real,
        build_xlsx_stdlib,
        build_yaml_kv,
        build_yaml_tables,
        build_zip_bytes,
        compress_zstd,
        encode_text_payload,
    )
    from _synth_v2 import (
        ALL_DETECTORS,
        MORPHOLOGY_CASE_DETECTORS,
        RUSSIAN_CASES,
        SURFACE_STRATA,
        gen_value_with_meta_v2,
        split_password_combo,
    )

DEFAULT_SEED = 20250303
VALID_SUPPORT_TIERS: frozenset[str] = frozenset({"builtin", "official_plugins", "future_plugin_ocr"})
VALID_GENERATOR_MODES: frozenset[str] = frozenset({"stdlib_stress", "real_writer", "external_cli", "optional_fixture"})
VALID_BASELINE_KINDS: frozenset[str] = frozenset({"txt", "canonical_record", "txt_rendered", "inherited"})
PROTECTED_DIR_NAMES: frozenset[str] = frozenset(
    {"documents", "splits", "negative_noise", "generators", "datasets", "tools", "tests", "baselines"}
)


class DocumentsV2PathError(PermissionError):
    """Raised when `gen_documents_v2` is pointed at a tracked directory outside `.cache/`."""


@dataclass(frozen=True)
class FormatSpec:
    """Declarative specification of a format in `FORMAT_REGISTRY`."""

    id: str
    support_tier: str
    archetypes: tuple[str, ...]
    baseline_kind: str
    generator_mode: str
    extractor_id: str | None
    stdlib_fn: Callable[..., bytes] | None = None
    real_writer_fn: Callable[..., bytes] | None = None


def _render_txt_stdlib(text: str, *, encoding: str = "utf-8") -> bytes:
    return encode_text_payload(text, encoding)


def _render_csv_stdlib(rows: list[list[str]], *, encoding: str = "utf-8") -> bytes:
    return build_csv_bytes(rows, delimiter=",", encoding=encoding)


def _render_tsv_stdlib(rows: list[list[str]], *, encoding: str = "utf-8") -> bytes:
    return build_csv_bytes(rows, delimiter="\t", encoding=encoding)


def _render_zip_stdlib(entries: list[tuple[str, bytes]]) -> bytes:
    return build_zip_bytes([(name, data, zipfile.ZIP_DEFLATED) for name, data in entries])


def _render_tgz_stdlib(entries: list[tuple[str, bytes]]) -> bytes:
    return build_gzip_bytes(build_tar_bytes(entries))


def _render_tbz2_stdlib(entries: list[tuple[str, bytes]]) -> bytes:
    return build_bzip2_bytes(build_tar_bytes(entries))


def _render_zst_stdlib(data: bytes) -> bytes:
    return compress_zstd(data)


def _render_tzst_stdlib(entries: list[tuple[str, bytes]]) -> bytes:
    return compress_zstd(build_tar_bytes(entries))


def _render_png_real(lines: list[str], *, optional_importer: Callable[[str], Any] | None = None) -> bytes:
    return build_image_real(lines, "PNG", optional_importer=optional_importer)


def _render_tiff_real(lines: list[str], *, optional_importer: Callable[[str], Any] | None = None) -> bytes:
    return build_image_real(lines, "TIFF", optional_importer=optional_importer)


_FORMAT_SPECS: tuple[FormatSpec, ...] = (
    # --- Built-in plain text & 5 encodings (builtin.text) ---
    FormatSpec("txt", "builtin", ("prose", "configs_logs"), "txt", "stdlib_stress", "builtin.text", _render_txt_stdlib, None),
    FormatSpec("txt_utf8", "builtin", ("prose", "configs_logs"), "txt", "stdlib_stress", "builtin.text", _render_txt_stdlib, None),
    FormatSpec("txt_cp1251", "builtin", ("prose",), "txt", "stdlib_stress", "builtin.text", _render_txt_stdlib, None),
    FormatSpec("txt_koi8r", "builtin", ("prose",), "txt", "stdlib_stress", "builtin.text", _render_txt_stdlib, None),
    FormatSpec("txt_win1252", "builtin", ("prose",), "txt", "stdlib_stress", "builtin.text", _render_txt_stdlib, None),
    FormatSpec("txt_utf16", "builtin", ("prose",), "txt", "stdlib_stress", "builtin.text", _render_txt_stdlib, None),
    FormatSpec("log", "builtin", ("prose", "configs_logs"), "txt", "stdlib_stress", "builtin.text", build_log_bytes, None),
    FormatSpec("env", "builtin", ("configs_logs",), "txt", "stdlib_stress", "builtin.text", build_env_bytes, None),
    FormatSpec("ini", "builtin", ("configs_logs",), "txt", "stdlib_stress", "builtin.text", build_ini_bytes, None),
    FormatSpec("toml", "builtin", ("configs_logs",), "txt", "stdlib_stress", "builtin.text", build_toml_bytes, None),
    FormatSpec("py", "builtin", ("configs_logs",), "txt", "stdlib_stress", "builtin.text", build_py_bytes, None),
    FormatSpec("rs", "builtin", ("configs_logs",), "txt", "stdlib_stress", "builtin.text", build_rs_bytes, None),
    # --- Built-in structured & markup formats ---
    FormatSpec("csv", "builtin", ("tables_with_headers", "tables_headerless"), "canonical_record", "stdlib_stress", "builtin.csv", _render_csv_stdlib, None),
    FormatSpec("tsv", "builtin", ("tables_with_headers", "tables_headerless"), "canonical_record", "stdlib_stress", "builtin.csv", _render_tsv_stdlib, None),
    FormatSpec("json", "builtin", ("tables_with_headers", "tables_headerless", "configs_logs"), "canonical_record", "stdlib_stress", "builtin.json", build_json_bytes, None),
    FormatSpec("jsonl", "builtin", ("tables_with_headers", "tables_headerless", "configs_logs"), "canonical_record", "stdlib_stress", "builtin.json", build_jsonl_bytes, None),
    FormatSpec("yaml", "builtin", ("tables_with_headers", "tables_headerless", "configs_logs"), "canonical_record", "stdlib_stress", "builtin.yaml", build_yaml_tables, None),
    FormatSpec("xml", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "canonical_record", "stdlib_stress", "builtin.xml", build_xml_table, None),
    FormatSpec("html", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "canonical_record", "stdlib_stress", "builtin.html", build_html_table, None),
    # --- Built-in OOXML, ODF, PDF ---
    FormatSpec("docx", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "txt_rendered", "stdlib_stress", "builtin.docx", build_docx_stdlib, build_docx_real),
    FormatSpec("xlsx", "builtin", ("tables_with_headers", "tables_headerless"), "canonical_record", "stdlib_stress", "builtin.xlsx", build_xlsx_stdlib, build_xlsx_real),
    FormatSpec("pptx", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "txt_rendered", "stdlib_stress", "builtin.pptx", build_pptx_stdlib, None),
    FormatSpec("ods", "builtin", ("tables_with_headers", "tables_headerless"), "canonical_record", "stdlib_stress", "builtin.ods", build_ods_stdlib, build_ods_real),
    FormatSpec("odt", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "txt_rendered", "stdlib_stress", "builtin.odt", build_odt_stdlib, build_odt_real),
    FormatSpec("odp", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "txt_rendered", "stdlib_stress", "builtin.odp", build_odp_stdlib, build_odp_real),
    FormatSpec("pdf", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "txt_rendered", "stdlib_stress", "builtin.pdf.fast", build_pdf_fast_stdlib, build_pdf_fast_real),
    # --- Built-in containers & OLE2 marker ---
    FormatSpec("zip", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "inherited", "stdlib_stress", "builtin.zip", _render_zip_stdlib, None),
    FormatSpec("tar", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "inherited", "stdlib_stress", "builtin.tar", build_tar_bytes, None),
    FormatSpec("gz", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "inherited", "stdlib_stress", "builtin.gzip", build_gzip_bytes, None),
    FormatSpec("tgz", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "inherited", "stdlib_stress", "builtin.gzip", _render_tgz_stdlib, None),
    FormatSpec("zst", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "inherited", "stdlib_stress", "builtin.zstd", _render_zst_stdlib, None),
    FormatSpec("tzst", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "inherited", "stdlib_stress", "builtin.zstd", _render_tzst_stdlib, None),
    FormatSpec("bz2", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "inherited", "stdlib_stress", "builtin.bzip2", build_bzip2_bytes, None),
    FormatSpec("tbz2", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "inherited", "stdlib_stress", "builtin.bzip2", _render_tbz2_stdlib, None),
    FormatSpec("7z", "builtin", ("prose", "tables_with_headers", "tables_headerless", "configs_logs"), "inherited", "stdlib_stress", "builtin.sevenz", build_7z_stdlib, None),
    # --- Built-in email, rich text & ebook (M3a: 22 built-in extractors total) ---
    FormatSpec("eml", "builtin", ("prose", "tables_with_headers", "configs_logs"), "txt", "stdlib_stress", "builtin.eml", build_eml_stdlib, None),
    FormatSpec("mbox", "builtin", ("prose", "configs_logs"), "txt", "stdlib_stress", "builtin.mbox", build_mbox_stdlib, None),
    FormatSpec("rtf", "builtin", ("prose", "tables_with_headers", "configs_logs"), "txt_rendered", "stdlib_stress", "builtin.rtf", build_rtf_stdlib, None),
    FormatSpec("epub", "builtin", ("prose", "tables_with_headers", "configs_logs"), "txt_rendered", "stdlib_stress", "builtin.zip", build_epub_stdlib, None),
    # --- Official M3a plugins (PDFium, libarchive, SQLite, Parquet, legacy-office) ---
    FormatSpec("ole2", "official_plugins", ("prose",), "txt", "stdlib_stress", "builtin.ole2", build_ole2_escalation_marker, None),
    FormatSpec("pdf_complex", "official_plugins", ("prose", "tables_with_headers"), "txt_rendered", "stdlib_stress", None, build_pdf_complex_stdlib, build_pdf_complex_real),
    FormatSpec("sqlite", "official_plugins", ("tables_with_headers", "tables_headerless"), "canonical_record", "stdlib_stress", None, build_sqlite_stdlib, None),
    FormatSpec("parquet", "official_plugins", ("tables_with_headers", "tables_headerless"), "canonical_record", "real_writer", None, None, build_parquet_real),
    FormatSpec("rar", "official_plugins", ("prose", "tables_with_headers"), "inherited", "external_cli", None, None, None),
    FormatSpec("doc", "official_plugins", ("prose",), "txt", "external_cli", None, None, None),
    FormatSpec("xls", "official_plugins", ("tables_with_headers", "tables_headerless"), "canonical_record", "external_cli", None, None, None),
    FormatSpec("ppt", "official_plugins", ("prose",), "txt", "external_cli", None, None, None),
    FormatSpec("msg", "official_plugins", ("prose",), "txt", "optional_fixture", None, None, None),
    # --- Future OCR plugins (deferred beyond M3a) ---
    FormatSpec("pdf_scanned", "future_plugin_ocr", ("prose", "tables_with_headers"), "txt_rendered", "stdlib_stress", None, build_pdf_scanned_stdlib, build_pdf_scanned_real),
    FormatSpec("png", "future_plugin_ocr", ("prose", "tables_with_headers"), "txt_rendered", "stdlib_stress", None, build_png_stdlib, _render_png_real),
    FormatSpec("tiff", "future_plugin_ocr", ("prose", "tables_with_headers"), "txt_rendered", "stdlib_stress", None, build_tiff_stdlib, _render_tiff_real),
)

FORMAT_REGISTRY: dict[str, FormatSpec] = {spec.id: spec for spec in _FORMAT_SPECS}

BUILTIN_EXTRACTOR_IDS: frozenset[str] = frozenset(
    spec.extractor_id for spec in _FORMAT_SPECS if spec.support_tier == "builtin" and spec.extractor_id
)

# File extension on disk per format id
_FORMAT_EXT: dict[str, str] = {
    "txt_utf8": "txt",
    "txt_cp1251": "txt",
    "txt_koi8r": "txt",
    "txt_win1252": "txt",
    "txt_utf16": "txt",
    "pdf_complex": "pdf",
    "pdf_scanned": "pdf",
}


def format_extension(fmt_id: str) -> str:
    return _FORMAT_EXT.get(fmt_id, fmt_id)


def validate_v2_output_dir(out_dir: Path, repo_root: Path = REPO_ROOT) -> Path:
    """Reject writes to tracked repository directories outside `.cache/` or protected names."""
    resolved = out_dir.expanduser().resolve()
    resolved_root = repo_root.resolve()
    allowed_cache = (resolved_root / ".cache").resolve()

    if resolved == resolved_root or resolved.is_relative_to(resolved_root):
        if resolved != allowed_cache and not resolved.is_relative_to(allowed_cache):
            raise DocumentsV2PathError(
                f"Refusing to write documents_v2 inside tracked repository outside .cache/: {out_dir}"
            )
    if out_dir.name in PROTECTED_DIR_NAMES or resolved.name in PROTECTED_DIR_NAMES:
        raise DocumentsV2PathError(
            f"Refusing to write documents_v2 into protected directory {resolved.name!r}: {out_dir}"
        )
    return resolved


# ---------------------------------------------------------------------------
# Canonical Paired Ground Truth Builder (103 detectors + noise + chunk traps)
# ---------------------------------------------------------------------------

_PROSE_CUES: dict[str, str] = {
    "ru.full_name": "Сотрудник: {val}",
    "ru.inn.10": "ИНН организации: {val}",
    "ru.inn.12": "ИНН физлица: {val}",
    "ru.snils": "СНИЛС: {val}",
    "ru.ogrn": "ОГРН: {val}",
    "ru.ogrnip": "ОГРНИП: {val}",
    "ru.phone": "Контактный телефон: {val}",
    "ru.passport": "Паспорт РФ: {val}",
    "ru.oms": "Полис ОМС: {val}",
    "ru.address": "Адрес регистрации: {val}",
    "ru.legal_entity_name": "Контрагент: {val}",
    "ru.security_affiliation": "Ведомство: {val}",
    "ru.military_rank": "Звание: {val}",
    "ru.birth_date": "Дата рождения: {val}",
    "ru.death_date": "Дата смерти: {val}",
    "cn.rin": "居民身份证号码：{val}",
    "pii.email": "Contact email: {val}",
    "card.pan": "Payment card PAN: {val}",
    "finance.iban": "Wire IBAN: {val}",
    "us.ssn": "Social Security Number: {val}",
    "us.npi": "National Provider NPI: {val}",
    "secret.github_pat": "GITHUB_TOKEN={val}",
    "secret.aws_access_key": "AWS_ACCESS_KEY_ID={val}",
}

_CONFIG_DETECTORS: tuple[tuple[str, str], ...] = (
    ("secret.aws_access_key", "aws_access_key_id"),
    ("secret.aws_secret_key", "aws_secret_access_key"),
    ("secret.github_pat", "github_token"),
    ("secret.gitlab_pat", "gitlab_token"),
    ("secret.stripe_key", "stripe_secret"),
    ("secret.openai_key", "openai_api_key"),
    ("secret.slack_token", "slack_bot_token"),
    ("secret.telegram_bot_token", "tg_bot_token"),
    ("secret.dsn_uri", "database_url"),
    ("secret.jwt", "bearer_jwt"),
    ("secret.gcp_api_key", "google_api_key"),
    ("secret.generic_api_key", "service_api_key"),
    ("secret.npm_token", "npm_token"),
    ("secret.pypi_token", "pypi_token"),
    ("auth.login", "admin_login"),
    ("auth.password", "service_password"),
    ("auth.password_combo", "auth_combo"),
    ("net.ipv4", "primary_ipv4"),
    ("net.ipv6", "primary_ipv6"),
    ("it.hash.md5", "checksum_md5"),
    ("it.hash.sha1", "checksum_sha1"),
    ("it.hash.sha256", "checksum_sha256"),
    ("pii.email", "oncall_email"),
    ("pii.social_user_id", "oncall_handle"),
    ("pii.geo_coords", "dc_coords"),
    ("ru.inn.10", "vendor_inn"),
    ("ru.ogrn", "vendor_ogrn"),
    ("ru.phone", "oncall_phone_ru"),
    ("us.phone", "oncall_phone_us"),
    ("card.pan", "billing_card"),
    ("finance.iban", "settlement_iban"),
    ("crypto.wallet.eth", "treasury_eth"),
)


@dataclass(frozen=True)
class EntityItem:
    detector_key: str
    value: str
    surface: str
    case_name: str | None
    line_text: str


@dataclass(frozen=True)
class CanonicalCorpus:
    prose_items: tuple[EntityItem, ...]
    prose_paragraphs: tuple[str, ...]
    prose_text: str
    prose_chunk_text: str
    prose_chunk_items: tuple[EntityItem, ...]
    prose_chunk_traps: dict[str, Any]
    table_headers: tuple[str, ...]
    table_rows_with_headers: tuple[tuple[str, ...], ...]
    table_rows_headerless: tuple[tuple[str, ...], ...]
    table_items_with_headers: tuple[dict[str, Any], ...]
    table_items_headerless: tuple[dict[str, Any], ...]
    table_records_with_headers: tuple[dict[str, Any], ...]
    table_records_headerless: tuple[dict[str, Any], ...]
    table_kv_text: str
    table_tsv_text: str
    config_pairs: tuple[tuple[str, str], ...]
    config_lines: tuple[str, ...]
    config_text: str
    config_items: tuple[dict[str, Any], ...]
    config_records: tuple[dict[str, Any], ...]
    noise_prose_paragraphs: tuple[str, ...]
    noise_prose_text: str
    noise_table_headers: tuple[str, ...]
    noise_table_rows: tuple[tuple[str, ...], ...]
    noise_table_kv_text: str
    noise_table_records: tuple[dict[str, Any], ...]
    noise_config_pairs: tuple[tuple[str, str], ...]
    noise_config_lines: tuple[str, ...]
    noise_config_text: str
    noise_config_records: tuple[dict[str, Any], ...]


def _format_prose_cue(det: str, val: str) -> str:
    tpl = _PROSE_CUES.get(det)
    if tpl is not None:
        return tpl.format(val=val)
    if det.startswith("ru."):
        return f"Поле {det}: {val}"
    if det.startswith("cn."):
        return f"字段 {det}：{val}"
    return f"Field {det}: {val}"


def _build_chunk_trap_prose(rng: random.Random) -> tuple[str, tuple[EntityItem, ...], dict[str, Any]]:
    """Construct > 265 KiB RU/EN/CJK prose with entities straddling 64 KiB and 256 KiB."""
    e_open = gen_value_with_meta_v2(rng, "ru.full_name", surface="surface:real_formats")
    e_64k = gen_value_with_meta_v2(rng, "ru.snils", surface="surface:canonical")
    e_256k = gen_value_with_meta_v2(rng, "card.pan", surface="surface:canonical")
    e_tail = gen_value_with_meta_v2(rng, "pii.email", surface="surface:canonical")

    open_line = f"Вводный раздел отчёта инфраструктуры: ответственный {e_open.value}."
    filler_unit = (
        "Отдел мониторинга зафиксировал плановую телеметрию узлов обработки данных без персональных сведений. "
        "Infrastructure telemetry confirms nominal throughput across regional clusters. "
        "基础设施运行状态正常，不包含个人敏感记录。\n"
    )
    ascii_pad_unit = "telemetry_heartbeat_ok_nominal_pad "  # 35 ASCII bytes, no 10-digit IDs

    buf = [open_line, "\n\n", filler_unit]
    cur_bytes = len("".join(buf).encode("utf-8"))

    # Approach 64 KiB (65536) leaving ~6 bytes of e_64k before 65536
    target_64k = 65536 - 6
    while cur_bytes + len(filler_unit.encode("utf-8")) < target_64k - 128:
        buf.append(filler_unit)
        cur_bytes += len(filler_unit.encode("utf-8"))
    while cur_bytes < target_64k:
        rem = target_64k - cur_bytes
        if rem >= len(ascii_pad_unit):
            buf.append(ascii_pad_unit)
            cur_bytes += len(ascii_pad_unit)
        else:
            buf.append(("x" * (rem - 1)) + " ")
            cur_bytes += rem

    start_64k = cur_bytes
    buf.append(e_64k.value)
    end_64k = start_64k + len(e_64k.value.encode("utf-8"))
    assert start_64k < 65536 < end_64k, f"64KiB trap failed: {start_64k}..{end_64k}"
    buf.append(" — контрольная запись стыка 64 KiB.\n\n")
    cur_bytes = len("".join(buf).encode("utf-8"))

    # Approach 256 KiB (262144) leaving ~8 bytes of e_256k before 262144
    target_256k = 262144 - 8
    while cur_bytes + len(filler_unit.encode("utf-8")) < target_256k - 128:
        buf.append(filler_unit)
        cur_bytes += len(filler_unit.encode("utf-8"))
    while cur_bytes < target_256k:
        rem = target_256k - cur_bytes
        if rem >= len(ascii_pad_unit):
            buf.append(ascii_pad_unit)
            cur_bytes += len(ascii_pad_unit)
        else:
            buf.append(("y" * (rem - 1)) + " ")
            cur_bytes += rem

    start_256k = cur_bytes
    buf.append(e_256k.value)
    end_256k = start_256k + len(e_256k.value.encode("utf-8"))
    assert start_256k < 262144 < end_256k, f"256KiB trap failed: {start_256k}..{end_256k}"
    tail_line = f" — контрольная запись стыка 256 KiB.\nЗаключение: контакт {e_tail.value}.\n"
    buf.append(tail_line)

    full_text = "".join(buf)
    items = (
        EntityItem("ru.full_name", e_open.value, e_open.surface, e_open.case_name, open_line),
        EntityItem("ru.snils", e_64k.value, e_64k.surface, e_64k.case_name, e_64k.value),
        EntityItem("card.pan", e_256k.value, e_256k.surface, e_256k.case_name, e_256k.value),
        EntityItem("pii.email", e_tail.value, e_tail.surface, e_tail.case_name, tail_line.strip()),
    )
    traps = {
        "total_utf8_bytes": len(full_text.encode("utf-8")),
        "crosses_64kib": True,
        "crosses_256kib": True,
        "chunk_64kib_span": [start_64k, end_64k],
        "chunk_256kib_span": [start_256k, end_256k],
    }
    return full_text, items, traps


def _build_canonical_corpus(seed: int) -> CanonicalCorpus:
    rng = random.Random(seed)

    # 1. Prose main covering all 103 detectors across all 4 surfaces and 6 RU cases
    prose_items: list[EntityItem] = []
    morph_list = sorted(MORPHOLOGY_CASE_DETECTORS)
    for idx, det in enumerate(ALL_DETECTORS):
        if det in MORPHOLOGY_CASE_DETECTORS:
            surface = "surface:morphology_cases"
            case_name = RUSSIAN_CASES[morph_list.index(det) % len(RUSSIAN_CASES)]
        else:
            surface = SURFACE_STRATA[idx % 3]  # canonical / real_formats / nbsp_linebreak
            case_name = None
        gen = gen_value_with_meta_v2(rng, det, surface=surface, case_name=case_name)
        prose_items.append(
            EntityItem(det, gen.value, gen.surface, gen.case_name, _format_prose_cue(det, gen.value))
        )

    # Ensure every surface stratum AND all 6 Russian cases are explicitly represented
    for c_idx, rcase in enumerate(RUSSIAN_CASES):
        det = morph_list[c_idx % len(morph_list)]
        gen = gen_value_with_meta_v2(rng, det, surface="surface:morphology_cases", case_name=rcase)
        prose_items.append(
            EntityItem(det, gen.value, gen.surface, gen.case_name, f"Форма ({rcase}): {gen.value}")
        )

    # Ensure explicit NBSP/linebreak examples for key multi-token detectors
    for det in ("ru.phone", "card.pan", "ru.snils", "ru.birth_date"):
        gen = gen_value_with_meta_v2(rng, det, surface="surface:nbsp_linebreak")
        prose_items.append(
            EntityItem(det, gen.value, gen.surface, None, _format_prose_cue(det, gen.value))
        )

    prose_paragraphs: list[str] = [
        "Аналитический документ: сводный обзор клиентских и инфраструктурных записей (RU / EN / CJK).",
        "Summary: multi-paragraph paired parity document across UTF-8, OOXML, ODF, PDF, and archive containers.",
        "摘要：多段落平行基准文档，涵盖中文、俄文和英文实体的跨格式评估。",
    ]
    chunk_size = 4
    for start in range(0, len(prose_items), chunk_size):
        group = prose_items[start : start + chunk_size]
        prose_paragraphs.append(" ".join(item.line_text for item in group))
    prose_paragraphs.append(
        "Примечание телеметрии: сумма=14500.50 руб., версия=v2.4.18, артикул=SKU-904321, статус=проверено."
    )
    prose_text = "\n\n".join(prose_paragraphs) + "\n"

    # 2. Chunk boundary trap prose (> 265 KiB)
    prose_chunk_text, prose_chunk_items, prose_chunk_traps = _build_chunk_trap_prose(rng)

    # 3. Tables (with headers & headerless) covering all 103 detectors + comma cells for TSV
    table_headers = ("entity_a", "entity_b", "entity_c", "entity_d", "location_note", "amount")
    comma_notes = (
        "Warehouse A, Bay 12, Rack 3",
        "Zone B, Sector 7, Verified",
        "Batch 04, Priority Normal, Active",
        "Cluster East, Node 02, Sync",
    )
    rows_with_headers: list[tuple[str, ...]] = [table_headers]
    rows_headerless: list[tuple[str, ...]] = []
    table_items_wh: list[dict[str, Any]] = []
    table_items_hl: list[dict[str, Any]] = []
    records_wh: list[dict[str, Any]] = []
    records_hl: list[dict[str, Any]] = []

    # Generate 103 detectors into 26 data rows (4 PII columns per row)
    padded_dets = list(ALL_DETECTORS)
    while len(padded_dets) % 4 != 0:
        padded_dets.append(ALL_DETECTORS[len(padded_dets) % len(ALL_DETECTORS)])

    for row_idx in range(0, len(padded_dets) // 4):
        det_slice = padded_dets[row_idx * 4 : (row_idx + 1) * 4]
        row_vals: list[str] = []
        fields_wh: list[dict[str, str]] = []
        fields_hl: list[dict[str, str]] = []
        exp_wh: list[dict[str, Any]] = []
        exp_hl: list[dict[str, Any]] = []

        for col_idx, det in enumerate(det_slice):
            surf = "surface:canonical" if (row_idx + col_idx) % 2 == 0 else "surface:real_formats"
            val = gen_value_with_meta_v2(rng, det, surface=surf).value.replace("\n", " ")
            row_vals.append(val)
            col_name = table_headers[col_idx]
            fields_wh.append({"name": col_name, "value": val})
            fields_hl.append({"name": "", "value": val})
            vbytes = len(val.encode("utf-8"))
            if det == "auth.password_combo":
                email_part, pass_part = split_password_combo(val)
                eb_len = len(email_part.encode("utf-8"))
                pb_len = len(pass_part.encode("utf-8"))
                sep_len = vbytes - eb_len - pb_len
                pair_spans = [
                    {"detector_key": "pii.email", "value": email_part, "field_index": col_idx, "start": 0, "end": eb_len},
                    {"detector_key": "auth.password_combo", "value": pass_part, "field_index": col_idx, "start": eb_len + sep_len, "end": vbytes},
                ]
                exp_wh.extend(pair_spans)
                exp_hl.extend(dict(s) for s in pair_spans)
                table_items_wh.append({"detector_key": "pii.email", "value": email_part, "row_index": row_idx, "col_name": col_name})
                table_items_wh.append({"detector_key": "auth.password_combo", "value": pass_part, "row_index": row_idx, "col_name": col_name})
                table_items_hl.append({"detector_key": "pii.email", "value": email_part, "row_index": row_idx, "col_name": ""})
                table_items_hl.append({"detector_key": "auth.password_combo", "value": pass_part, "row_index": row_idx, "col_name": ""})
            else:
                exp_wh.append({"detector_key": det, "value": val, "field_index": col_idx, "start": 0, "end": vbytes})
                exp_hl.append({"detector_key": det, "value": val, "field_index": col_idx, "start": 0, "end": vbytes})
                table_items_wh.append({"detector_key": det, "value": val, "row_index": row_idx, "col_name": col_name})
                table_items_hl.append({"detector_key": det, "value": val, "row_index": row_idx, "col_name": ""})

        note_val = comma_notes[row_idx % len(comma_notes)]
        amt_val = f"{1200 + row_idx * 17}.50"
        row_vals.extend([note_val, amt_val])
        fields_wh.append({"name": table_headers[4], "value": note_val})
        fields_wh.append({"name": table_headers[5], "value": amt_val})
        fields_hl.append({"name": "", "value": note_val})
        fields_hl.append({"name": "", "value": amt_val})

        row_tuple = tuple(row_vals)
        rows_with_headers.append(row_tuple)
        rows_headerless.append(row_tuple)
        records_wh.append(
            {
                "id": f"tables_with_headers_row_{row_idx:03d}",
                "medium": "record",
                "fields": fields_wh,
                "expected": exp_wh,
            }
        )
        records_hl.append(
            {
                "id": f"tables_headerless_row_{row_idx:03d}",
                "medium": "record",
                "fields": fields_hl,
                "expected": exp_hl,
            }
        )

    kv_lines = [
        " | ".join(f"{h}: {v}" for h, v in zip(table_headers, row))
        for row in rows_with_headers[1:]
    ]
    table_kv_text = "\n".join(kv_lines) + "\n"
    table_tsv_text = "\n".join("\t".join(row) for row in rows_headerless) + "\n"

    # 4. Configs & Logs (single-line safe across env/ini/toml/py/rs/log/json/yaml/xml)
    config_pairs: list[tuple[str, str]] = []
    config_lines: list[str] = []
    config_items: list[dict[str, Any]] = []
    config_fields: list[dict[str, str]] = []
    config_exp: list[dict[str, Any]] = []

    for idx, (det, key_name) in enumerate(_CONFIG_DETECTORS):
        surf = "surface:canonical" if idx % 2 == 0 else "surface:real_formats"
        val = gen_value_with_meta_v2(rng, det, surface=surf).value.replace("\n", " ")
        config_pairs.append((key_name, val))
        config_lines.append(f"{key_name}={val}")
        config_fields.append({"name": key_name, "value": val})
        if det == "auth.password_combo":
            email_part, pass_part = split_password_combo(val)
            vbytes = len(val.encode("utf-8"))
            eb_len = len(email_part.encode("utf-8"))
            pb_len = len(pass_part.encode("utf-8"))
            sep_len = vbytes - eb_len - pb_len
            config_items.append({"detector_key": "pii.email", "value": email_part, "field_name": key_name})
            config_items.append({"detector_key": "auth.password_combo", "value": pass_part, "field_name": key_name})
            config_exp.append(
                {"detector_key": "pii.email", "value": email_part, "field_index": idx, "start": 0, "end": eb_len}
            )
            config_exp.append(
                {
                    "detector_key": "auth.password_combo",
                    "value": pass_part,
                    "field_index": idx,
                    "start": eb_len + sep_len,
                    "end": vbytes,
                }
            )
        else:
            config_items.append({"detector_key": det, "value": val, "field_name": key_name})
            config_exp.append(
                {
                    "detector_key": det,
                    "value": val,
                    "field_index": idx,
                    "start": 0,
                    "end": len(val.encode("utf-8")),
                }
            )

    # Benign config traps
    config_pairs.extend([("app_version", "v2.4.18"), ("default_password", "changeme"), ("port", "8443")])
    config_lines.extend(["app_version=v2.4.18", "default_password=changeme", "port=8443"])
    config_fields.extend([
        {"name": "app_version", "value": "v2.4.18"},
        {"name": "default_password", "value": "changeme"},
        {"name": "port", "value": "8443"},
    ])
    config_text = "\n".join(config_lines) + "\n"
    config_records = (
        {
            "id": "configs_logs_record_000",
            "medium": "record",
            "fields": config_fields,
            "expected": config_exp,
        },
    )

    # 5. Clean negative noise (0 PII / 0 secrets)
    noise_prose_paragraphs = (
        "Отчёт складского учёта: сверка товарных остатков и ценовых позиций без персональных данных.",
        "Quarterly warehouse inventory check: sku=SKU-402918, price=1499.50, ts=1735689600, version=v3.1.4.",
        "季度库存盘点报告：无个人身份信息，订单编号 ORD-2025-00412，状态正常。",
        "Service telemetry note: password=changeme, port=8443, build=rel-2025-01-01-rc2, latency_ms=12.4.",
    )
    noise_prose_text = "\n\n".join(noise_prose_paragraphs) + "\n"
    noise_table_headers = ("sku", "category", "location_note", "price", "ts")
    noise_table_rows = (
        noise_table_headers,
        ("SKU-402918", "hardware", "Warehouse A, Bay 12, Rack 3", "1499.50", "1735689600"),
        ("SKU-908123", "optics", "Warehouse B, Zone 4, Shelf 7", "2850.00", "1735693200"),
    )
    noise_table_kv_text = (
        "\n".join(
            " | ".join(f"{h}: {v}" for h, v in zip(noise_table_headers, row))
            for row in noise_table_rows[1:]
        )
        + "\n"
    )
    noise_table_records = tuple(
        {
            "id": f"noise_table_row_{i:03d}",
            "medium": "record",
            "fields": [{"name": h, "value": v} for h, v in zip(noise_table_headers, row)],
            "expected": [],
        }
        for i, row in enumerate(noise_table_rows[1:])
    )
    noise_config_pairs = (
        ("service_name", "telemetry-ingestor"),
        ("app_version", "v3.1.4"),
        ("default_password", "changeme"),
        ("listen_port", "8443"),
        ("build_tag", "rel-2025-01-01-rc2"),
    )
    noise_config_lines = tuple(f"{k}={v}" for k, v in noise_config_pairs)
    noise_config_text = "\n".join(noise_config_lines) + "\n"
    noise_config_records = (
        {
            "id": "noise_configs_logs_000",
            "medium": "record",
            "fields": [{"name": k, "value": v} for k, v in noise_config_pairs],
            "expected": [],
        },
    )

    return CanonicalCorpus(
        prose_items=tuple(prose_items),
        prose_paragraphs=tuple(prose_paragraphs),
        prose_text=prose_text,
        prose_chunk_text=prose_chunk_text,
        prose_chunk_items=prose_chunk_items,
        prose_chunk_traps=prose_chunk_traps,
        table_headers=table_headers,
        table_rows_with_headers=tuple(rows_with_headers),
        table_rows_headerless=tuple(rows_headerless),
        table_items_with_headers=tuple(table_items_wh),
        table_items_headerless=tuple(table_items_hl),
        table_records_with_headers=tuple(records_wh),
        table_records_headerless=tuple(records_hl),
        table_kv_text=table_kv_text,
        table_tsv_text=table_tsv_text,
        config_pairs=tuple(config_pairs),
        config_lines=tuple(config_lines),
        config_text=config_text,
        config_items=tuple(config_items),
        config_records=config_records,
        noise_prose_paragraphs=noise_prose_paragraphs,
        noise_prose_text=noise_prose_text,
        noise_table_headers=noise_table_headers,
        noise_table_rows=noise_table_rows,
        noise_table_kv_text=noise_table_kv_text,
        noise_table_records=noise_table_records,
        noise_config_pairs=noise_config_pairs,
        noise_config_lines=noise_config_lines,
        noise_config_text=noise_config_text,
        noise_config_records=noise_config_records,
    )


def _project_prose_for_encoding(
    corpus: CanonicalCorpus,
    encoding: str,
) -> tuple[str, list[dict[str, Any]]]:
    """Project `prose_items` to a legacy 8-bit encoding while keeping paired ground truth exact."""
    items: list[EntityItem] = []
    for item in corpus.prose_items:
        val = item.value
        line = item.line_text
        try:
            line.encode(encoding)
        except UnicodeEncodeError:
            # Preserve NBSP semantics when NNBSP (\u202F) is unavailable in legacy 8-bit codepages
            val_nbsp = val.replace("\u202F", "\u00A0")
            line_nbsp = line.replace("\u202F", "\u00A0")
            try:
                line_nbsp.encode(encoding)
                val, line = val_nbsp, line_nbsp
            except UnicodeEncodeError:
                continue
        items.append(EntityItem(item.detector_key, val, item.surface, item.case_name, line))

    if encoding in ("cp1251", "koi8-r"):
        header_lines = [
            "Сводный отчёт проверки документов в кириллической кодировке.",
            "Данные сформированы автоматически для проверки распознавания кодировки текста.",
            "Набор содержит идентификаторы физических и юридических лиц, платёжные реквизиты и контакты.",
        ]
    else:
        header_lines = [
            "Résumé de conformité: café, naïve, 100 € benchmark payload in Western European encoding.",
            "Summary report of corporate identifiers, payment numbers, network addresses, and tokens.",
        ]

    paras = list(header_lines)
    for start in range(0, len(items), 4):
        paras.append(" ".join(it.line_text for it in items[start : start + 4]))
    text = "\n\n".join(paras) + "\n"
    expected = _expected_from_items(tuple(items))
    return text, expected


def _project_noise_for_encoding(encoding: str) -> str:
    if encoding in ("cp1251", "koi8-r"):
        return (
            "Отчёт складского учёта: сверка товарных остатков без персональных данных.\n"
            "Склад N1, партия 402918, сумма 1499.50, версия v3.1.4, статус проверено.\n"
        )
    return (
        "Résumé warehouse inventory check: café, naïve, sku=SKU-402918, price=1499.50, version=v3.1.4.\n"
        "Service telemetry note: password=changeme, port=8443, build=rel-2025-01-01-rc2.\n"
    )


def _write_baselines(out_root: Path, corpus: CanonicalCorpus) -> dict[str, str]:
    """Write canonical baseline representations under `<out_root>/baselines/`."""
    bdir = out_root / "baselines"
    bdir.mkdir(parents=True, exist_ok=True)

    paths: dict[str, str] = {}

    def put_text(key: str, rel: str, text: str) -> None:
        (out_root / rel).write_text(text, encoding="utf-8")
        paths[key] = rel

    def put_jsonl(key: str, rel: str, rows: tuple[dict[str, Any], ...]) -> None:
        (out_root / rel).write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
            encoding="utf-8",
        )
        paths[key] = rel

    put_text("prose_main_txt", "baselines/prose_main.txt", corpus.prose_text)
    put_text("prose_chunk_txt", "baselines/prose_chunk_boundary.txt", corpus.prose_chunk_text)
    put_jsonl("tables_wh_records", "baselines/tables_with_headers.records.jsonl", corpus.table_records_with_headers)
    put_text("tables_wh_kv", "baselines/tables_with_headers.kv.txt", corpus.table_kv_text)
    put_jsonl("tables_hl_records", "baselines/tables_headerless.records.jsonl", corpus.table_records_headerless)
    put_text("tables_hl_tsv", "baselines/tables_headerless.tsv.txt", corpus.table_tsv_text)
    put_text("configs_txt", "baselines/configs_logs.txt", corpus.config_text)
    put_jsonl("configs_records", "baselines/configs_logs.records.jsonl", corpus.config_records)

    # Encoding-safe prose baselines
    for enc_key, enc_name in (("cp1251", "cp1251"), ("koi8r", "koi8-r"), ("win1252", "cp1252")):
        txt, _ = _project_prose_for_encoding(corpus, enc_name)
        put_text(f"prose_{enc_key}_txt", f"baselines/prose_main_{enc_key}.txt", txt)
        put_text(f"noise_prose_{enc_key}_txt", f"baselines/noise_prose_{enc_key}.txt", _project_noise_for_encoding(enc_name))

    # Clean noise baselines
    put_text("noise_prose_txt", "baselines/noise_prose.txt", corpus.noise_prose_text)
    put_jsonl("noise_tables_records", "baselines/noise_tables.records.jsonl", corpus.noise_table_records)
    put_text("noise_tables_kv", "baselines/noise_tables.kv.txt", corpus.noise_table_kv_text)
    put_text("noise_configs_txt", "baselines/noise_configs_logs.txt", corpus.noise_config_text)
    put_jsonl("noise_configs_records", "baselines/noise_configs_logs.records.jsonl", corpus.noise_config_records)

    return paths


def _expected_from_items(items: tuple[EntityItem, ...]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for it in items:
        if it.detector_key == "auth.password_combo":
            email_part, pass_part = split_password_combo(it.value)
            pairs = (("pii.email", email_part), ("auth.password_combo", pass_part))
        else:
            pairs = ((it.detector_key, it.value),)
        for det_key, span_val in pairs:
            rec: dict[str, Any] = {
                "detector_key": det_key,
                "value": span_val,
                "surface": it.surface,
            }
            if it.case_name is not None:
                rec["case_name"] = it.case_name
            out.append(rec)
    return out


def _make_manifest_entry(
    *,
    out_root: Path,
    fmt_id: str,
    mode_tag: str,
    archetype: str,
    variant: str,
    rel_path: str,
    encoding: str,
    generator_mode: str,
    baseline_kind: str,
    baseline_rel_path: str,
    expected_values: list[dict[str, Any]],
    canonical_utf8_bytes: int,
    status: str = "generated",
    payload: bytes | None = None,
    missing_tool: str | None = None,
    txt_rendered_rel_path: str | None = None,
    chunk_traps: dict[str, Any] | None = None,
) -> dict[str, Any]:
    spec = FORMAT_REGISTRY[fmt_id]
    raw_file_bytes = 0
    if status == "generated":
        assert payload is not None
        target = out_root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        raw_file_bytes = len(payload)

    counts = dict(sorted(Counter(v["detector_key"] for v in expected_values).items()))
    entry: dict[str, Any] = {
        "id": f"{fmt_id}__{mode_tag}__{archetype}__{variant}",
        "rel_path": rel_path,
        "format": fmt_id,
        "support_tier": spec.support_tier,
        "extractor_id": spec.extractor_id,
        "generator_mode": generator_mode,
        "archetype": archetype,
        "variant": variant,
        "is_clean_noise": len(expected_values) == 0,
        "encoding": encoding,
        "baseline_kind": baseline_kind,
        "baseline_rel_path": baseline_rel_path,
        "status": status,
        "raw_file_bytes": raw_file_bytes,
        "canonical_utf8_bytes": canonical_utf8_bytes,
        "expected_counts_by_detector": counts,
        "expected_values": expected_values,
    }
    if txt_rendered_rel_path is not None:
        entry["txt_rendered_rel_path"] = txt_rendered_rel_path
    if missing_tool is not None:
        entry["missing_tool"] = missing_tool
    if chunk_traps is not None:
        entry["chunk_traps"] = chunk_traps
    return entry


def _require_stdlib_fn(fmt_id: str) -> Callable[..., bytes]:
    fn = FORMAT_REGISTRY[fmt_id].stdlib_fn
    if fn is None:
        raise ValueError(f"Format {fmt_id!r} has no stdlib_fn in FORMAT_REGISTRY")
    return fn


def _require_real_fn(fmt_id: str) -> Callable[..., bytes]:
    fn = FORMAT_REGISTRY[fmt_id].real_writer_fn
    if fn is None:
        raise ValueError(f"Format {fmt_id!r} has no real_writer_fn in FORMAT_REGISTRY")
    return fn


@dataclass
class _EmissionContext:
    """Shared state and baseline helpers for emitting paired `documents_v2` entries."""

    out_root: Path
    corpus: CanonicalCorpus
    baselines: dict[str, str]
    manifest: list[dict[str, Any]]
    prose_exp: list[dict[str, Any]]
    chunk_exp: list[dict[str, Any]]
    wh_exp: list[dict[str, Any]]
    hl_exp: list[dict[str, Any]]
    cfg_exp: list[dict[str, Any]]
    prose_bytes_len: int
    chunk_bytes_len: int
    wh_bytes_len: int
    hl_bytes_len: int
    cfg_bytes_len: int
    noise_prose_len: int
    noise_tbl_len: int
    noise_cfg_len: int

    def emit(
        self,
        fmt_id: str,
        mode_tag: str,
        archetype: str,
        variant: str,
        encoding: str,
        generator_mode: str,
        baseline_kind: str,
        baseline_key: str,
        expected_values: list[dict[str, Any]],
        canonical_utf8_bytes: int,
        payload_fn: Callable[[], bytes],
        *,
        txt_rendered_key: str | None = None,
        chunk_traps: dict[str, Any] | None = None,
        suffix: str = "",
    ) -> None:
        ext = format_extension(fmt_id)
        rel_path = f"{fmt_id}/{mode_tag}_{archetype}_{variant}{suffix}.{ext}"
        try:
            payload = payload_fn()
            entry = _make_manifest_entry(
                out_root=self.out_root,
                fmt_id=fmt_id,
                mode_tag=mode_tag,
                archetype=archetype,
                variant=variant,
                rel_path=rel_path,
                encoding=encoding,
                generator_mode=generator_mode,
                baseline_kind=baseline_kind,
                baseline_rel_path=self.baselines[baseline_key],
                expected_values=expected_values,
                canonical_utf8_bytes=canonical_utf8_bytes,
                status="generated",
                payload=payload,
                txt_rendered_rel_path=self.baselines[txt_rendered_key] if txt_rendered_key else None,
                chunk_traps=chunk_traps,
            )
        except MissingToolError as exc:
            entry = _make_manifest_entry(
                out_root=self.out_root,
                fmt_id=fmt_id,
                mode_tag=mode_tag,
                archetype=archetype,
                variant=variant,
                rel_path=rel_path,
                encoding=encoding,
                generator_mode=generator_mode,
                baseline_kind=baseline_kind,
                baseline_rel_path=self.baselines[baseline_key],
                expected_values=expected_values,
                canonical_utf8_bytes=canonical_utf8_bytes,
                status="not_generated_missing_tool",
                missing_tool=exc.tool_name,
                txt_rendered_rel_path=self.baselines[txt_rendered_key] if txt_rendered_key else None,
                chunk_traps=chunk_traps,
            )
        self.manifest.append(entry)


def _emit_stdlib_text_and_encodings(ctx: _EmissionContext) -> None:
    mt, gm = "stdlib", "stdlib_stress"
    c = ctx.corpus

    for fmt_id in ("txt", "txt_utf8"):
        fn = _require_stdlib_fn(fmt_id)
        ctx.emit(fmt_id, mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
                 lambda f=fn: f(c.prose_text, encoding="utf-8"))
        ctx.emit(fmt_id, mt, "prose", "chunk_boundary", "utf-8", gm, "txt", "prose_chunk_txt", ctx.chunk_exp, ctx.chunk_bytes_len,
                 lambda f=fn: f(c.prose_chunk_text, encoding="utf-8"), chunk_traps=c.prose_chunk_traps)
        ctx.emit(fmt_id, mt, "configs_logs", "main", "utf-8", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
                 lambda f=fn: f(c.config_text, encoding="utf-8"))
        ctx.emit(fmt_id, mt, "prose", "clean_noise", "utf-8", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
                 lambda f=fn: f(c.noise_prose_text, encoding="utf-8"))

    for fmt_id, enc_key, enc_name in (
        ("txt_cp1251", "cp1251", "cp1251"),
        ("txt_koi8r", "koi8r", "koi8-r"),
        ("txt_win1252", "win1252", "cp1252"),
    ):
        fn = _require_stdlib_fn(fmt_id)
        enc_text, enc_exp = _project_prose_for_encoding(c, enc_name)
        enc_noise = _project_noise_for_encoding(enc_name)
        ctx.emit(fmt_id, mt, "prose", "main", enc_name, gm, "txt", f"prose_{enc_key}_txt", enc_exp,
                 len(enc_text.encode("utf-8")), lambda f=fn, t=enc_text, e=enc_name: f(t, encoding=e))
        ctx.emit(fmt_id, mt, "prose", "clean_noise", enc_name, gm, "txt", f"noise_prose_{enc_key}_txt", [],
                 len(enc_noise.encode("utf-8")), lambda f=fn, t=enc_noise, e=enc_name: f(t, encoding=e))

    utf16_fn = _require_stdlib_fn("txt_utf16")
    for endian_tag, enc_name in (("le", "utf-16-le"), ("be", "utf-16-be")):
        ctx.emit("txt_utf16", mt, "prose", f"main_{endian_tag}", enc_name, gm, "txt", "prose_main_txt", ctx.prose_exp,
                 ctx.prose_bytes_len, lambda e=enc_name: utf16_fn(c.prose_text, encoding=e))
    ctx.emit("txt_utf16", mt, "prose", "chunk_boundary", "utf-16-le", gm, "txt", "prose_chunk_txt", ctx.chunk_exp,
             ctx.chunk_bytes_len, lambda: utf16_fn(c.prose_chunk_text, encoding="utf-16-le"),
             chunk_traps=c.prose_chunk_traps)
    ctx.emit("txt_utf16", mt, "prose", "clean_noise", "utf-16-le", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
             lambda: utf16_fn(c.noise_prose_text, encoding="utf-16-le"))


def _emit_stdlib_configs_and_structured(ctx: _EmissionContext) -> None:
    mt, gm = "stdlib", "stdlib_stress"
    c = ctx.corpus

    log_fn = _require_stdlib_fn("log")
    ctx.emit("log", mt, "configs_logs", "main", "utf-8", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
             lambda: log_fn(list(c.config_lines)))
    ctx.emit("log", mt, "prose", "chunk_boundary", "utf-8", gm, "txt", "prose_chunk_txt", ctx.chunk_exp, ctx.chunk_bytes_len,
             lambda: log_fn(c.prose_chunk_text.splitlines()), chunk_traps=c.prose_chunk_traps)
    ctx.emit("log", mt, "configs_logs", "clean_noise", "utf-8", gm, "txt", "noise_configs_txt", [], ctx.noise_cfg_len,
             lambda: log_fn(list(c.noise_config_lines)))

    for fmt_id in ("env", "ini", "toml", "py", "rs"):
        fn = _require_stdlib_fn(fmt_id)
        ctx.emit(fmt_id, mt, "configs_logs", "main", "utf-8", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
                 lambda f=fn: f(list(c.config_pairs)))
        ctx.emit(fmt_id, mt, "configs_logs", "clean_noise", "utf-8", gm, "txt", "noise_configs_txt", [], ctx.noise_cfg_len,
                 lambda f=fn: f(list(c.noise_config_pairs)))

    wh_rows = list(map(list, c.table_rows_with_headers))
    hl_lists = [list(row) for row in c.table_rows_headerless]
    noise_rows = list(map(list, c.noise_table_rows))

    csv_fn = _require_stdlib_fn("csv")
    ctx.emit("csv", mt, "tables_with_headers", "main", "utf-8", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: csv_fn(wh_rows, encoding="utf-8"), txt_rendered_key="tables_wh_kv")
    ctx.emit("csv", mt, "tables_with_headers", "utf16le", "utf-16-le", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: csv_fn(wh_rows, encoding="utf-16-le"), txt_rendered_key="tables_wh_kv")
    ctx.emit("csv", mt, "tables_headerless", "main", "utf-8", gm, "canonical_record", "tables_hl_records",
             ctx.hl_exp, ctx.hl_bytes_len, lambda: csv_fn(hl_lists, encoding="utf-8"), txt_rendered_key="tables_hl_tsv")
    ctx.emit("csv", mt, "tables_with_headers", "clean_noise", "utf-8", gm, "canonical_record", "noise_tables_records",
             [], ctx.noise_tbl_len, lambda: csv_fn(noise_rows, encoding="utf-8"), txt_rendered_key="noise_tables_kv")

    tsv_fn = _require_stdlib_fn("tsv")
    ctx.emit("tsv", mt, "tables_with_headers", "main", "utf-8", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: tsv_fn(wh_rows, encoding="utf-8"), txt_rendered_key="tables_wh_kv")
    ctx.emit("tsv", mt, "tables_headerless", "main", "utf-8", gm, "canonical_record", "tables_hl_records",
             ctx.hl_exp, ctx.hl_bytes_len, lambda: tsv_fn(hl_lists, encoding="utf-8"), txt_rendered_key="tables_hl_tsv")
    ctx.emit("tsv", mt, "tables_with_headers", "clean_noise", "utf-8", gm, "canonical_record", "noise_tables_records",
             [], ctx.noise_tbl_len, lambda: tsv_fn(noise_rows, encoding="utf-8"), txt_rendered_key="noise_tables_kv")

    wh_objs = [dict(zip(c.table_headers, row)) for row in c.table_rows_with_headers[1:]]
    cfg_obj = dict(c.config_pairs)
    noise_objs = [dict(zip(c.noise_table_headers, row)) for row in c.noise_table_rows[1:]]

    json_fn = _require_stdlib_fn("json")
    ctx.emit("json", mt, "tables_with_headers", "main", "utf-8", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: json_fn(wh_objs, encoding="utf-8"), txt_rendered_key="tables_wh_kv")
    ctx.emit("json", mt, "tables_headerless", "main", "utf-8", gm, "canonical_record", "tables_hl_records",
             ctx.hl_exp, ctx.hl_bytes_len, lambda: json_fn(hl_lists, encoding="utf-8"), txt_rendered_key="tables_hl_tsv")
    ctx.emit("json", mt, "configs_logs", "main", "utf-8", gm, "canonical_record", "configs_records",
             ctx.cfg_exp, ctx.cfg_bytes_len, lambda: json_fn(cfg_obj, encoding="utf-8"), txt_rendered_key="configs_txt")
    ctx.emit("json", mt, "configs_logs", "utf16le", "utf-16-le", gm, "canonical_record", "configs_records",
             ctx.cfg_exp, ctx.cfg_bytes_len, lambda: json_fn(cfg_obj, encoding="utf-16-le"), txt_rendered_key="configs_txt")
    ctx.emit("json", mt, "tables_with_headers", "clean_noise", "utf-8", gm, "canonical_record", "noise_tables_records",
             [], ctx.noise_tbl_len, lambda: json_fn(noise_objs, encoding="utf-8"), txt_rendered_key="noise_tables_kv")

    jsonl_fn = _require_stdlib_fn("jsonl")
    ctx.emit("jsonl", mt, "tables_with_headers", "main", "utf-8", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: jsonl_fn(wh_objs), txt_rendered_key="tables_wh_kv")
    ctx.emit("jsonl", mt, "tables_headerless", "main", "utf-8", gm, "canonical_record", "tables_hl_records",
             ctx.hl_exp, ctx.hl_bytes_len, lambda: jsonl_fn(hl_lists), txt_rendered_key="tables_hl_tsv")
    ctx.emit("jsonl", mt, "configs_logs", "main", "utf-8", gm, "canonical_record", "configs_records",
             ctx.cfg_exp, ctx.cfg_bytes_len, lambda: jsonl_fn([{k: v} for k, v in c.config_pairs]),
             txt_rendered_key="configs_txt")
    ctx.emit("jsonl", mt, "tables_with_headers", "clean_noise", "utf-8", gm, "canonical_record", "noise_tables_records",
             [], ctx.noise_tbl_len, lambda: jsonl_fn(noise_objs), txt_rendered_key="noise_tables_kv")

    yaml_fn = _require_stdlib_fn("yaml")
    ctx.emit("yaml", mt, "tables_with_headers", "main", "utf-8", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: yaml_fn(list(c.table_headers), wh_rows[1:]),
             txt_rendered_key="tables_wh_kv")
    ctx.emit("yaml", mt, "tables_headerless", "main", "utf-8", gm, "canonical_record", "tables_hl_records",
             ctx.hl_exp, ctx.hl_bytes_len, lambda: yaml_fn(None, hl_lists), txt_rendered_key="tables_hl_tsv")
    ctx.emit("yaml", mt, "configs_logs", "main", "utf-8", gm, "canonical_record", "configs_records",
             ctx.cfg_exp, ctx.cfg_bytes_len, lambda: build_yaml_kv(list(c.config_pairs)), txt_rendered_key="configs_txt")
    ctx.emit("yaml", mt, "tables_with_headers", "clean_noise", "utf-8", gm, "canonical_record", "noise_tables_records",
             [], ctx.noise_tbl_len, lambda: yaml_fn(list(c.noise_table_headers), noise_rows[1:]),
             txt_rendered_key="noise_tables_kv")

    xml_fn = _require_stdlib_fn("xml")
    ctx.emit("xml", mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: build_xml_prose(list(c.prose_paragraphs)))
    ctx.emit("xml", mt, "prose", "chunk_boundary", "utf-8", gm, "txt", "prose_chunk_txt", ctx.chunk_exp, ctx.chunk_bytes_len,
             lambda: build_xml_prose(c.prose_chunk_text.splitlines()), chunk_traps=c.prose_chunk_traps)
    ctx.emit("xml", mt, "tables_with_headers", "main", "utf-8", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: xml_fn(list(c.table_headers), wh_rows[1:]),
             txt_rendered_key="tables_wh_kv")
    ctx.emit("xml", mt, "tables_headerless", "main", "utf-8", gm, "canonical_record", "tables_hl_records",
             ctx.hl_exp, ctx.hl_bytes_len, lambda: xml_fn(None, hl_lists), txt_rendered_key="tables_hl_tsv")
    ctx.emit("xml", mt, "configs_logs", "main", "utf-8", gm, "canonical_record", "configs_records",
             ctx.cfg_exp, ctx.cfg_bytes_len, lambda: build_xml_kv(list(c.config_pairs)), txt_rendered_key="configs_txt")
    ctx.emit("xml", mt, "tables_with_headers", "clean_noise", "utf-8", gm, "canonical_record", "noise_tables_records",
             [], ctx.noise_tbl_len, lambda: xml_fn(list(c.noise_table_headers), noise_rows[1:]),
             txt_rendered_key="noise_tables_kv")

    html_fn = _require_stdlib_fn("html")
    ctx.emit("html", mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: build_html_prose(list(c.prose_paragraphs)))
    ctx.emit("html", mt, "prose", "chunk_boundary", "utf-8", gm, "txt", "prose_chunk_txt", ctx.chunk_exp, ctx.chunk_bytes_len,
             lambda: build_html_prose(c.prose_chunk_text.splitlines()), chunk_traps=c.prose_chunk_traps)
    ctx.emit("html", mt, "tables_with_headers", "main", "utf-8", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: html_fn(list(c.table_headers), wh_rows[1:]),
             txt_rendered_key="tables_wh_kv")
    ctx.emit("html", mt, "tables_headerless", "main", "utf-8", gm, "canonical_record", "tables_hl_records",
             ctx.hl_exp, ctx.hl_bytes_len, lambda: html_fn(None, hl_lists), txt_rendered_key="tables_hl_tsv")
    ctx.emit("html", mt, "configs_logs", "main", "utf-8", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
             lambda: build_html_configs(list(c.config_lines)))
    ctx.emit("html", mt, "tables_with_headers", "clean_noise", "utf-8", gm, "canonical_record", "noise_tables_records",
             [], ctx.noise_tbl_len, lambda: html_fn(list(c.noise_table_headers), noise_rows[1:]),
             txt_rendered_key="noise_tables_kv")


def _emit_stdlib_ooxml_odf_pdf(ctx: _EmissionContext) -> None:
    mt, gm = "stdlib", "stdlib_stress"
    c = ctx.corpus
    wh_rows = list(map(list, c.table_rows_with_headers))
    hl_lists = [list(row) for row in c.table_rows_headerless]
    noise_rows = list(map(list, c.noise_table_rows))
    kv_paras = c.table_kv_text.splitlines()
    tsv_paras = c.table_tsv_text.splitlines()

    # Pass empty paragraphs for tabular docx/odt so entities appear 1x in <w:tbl>/<table:table> only.
    for fmt_id in ("docx", "odt"):
        fn = _require_stdlib_fn(fmt_id)
        ctx.emit(fmt_id, mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
                 lambda f=fn: f(list(c.prose_paragraphs)))
        ctx.emit(fmt_id, mt, "prose", "chunk_boundary", "utf-8", gm, "txt", "prose_chunk_txt", ctx.chunk_exp, ctx.chunk_bytes_len,
                 lambda f=fn: f(c.prose_chunk_text.splitlines()), chunk_traps=c.prose_chunk_traps)
        ctx.emit(fmt_id, mt, "tables_with_headers", "main", "utf-8", gm, "txt_rendered", "tables_wh_kv",
                 ctx.wh_exp, ctx.wh_bytes_len, lambda f=fn: f([], wh_rows))
        ctx.emit(fmt_id, mt, "tables_headerless", "main", "utf-8", gm, "txt_rendered", "tables_hl_tsv",
                 ctx.hl_exp, ctx.hl_bytes_len, lambda f=fn: f([], hl_lists))
        ctx.emit(fmt_id, mt, "configs_logs", "main", "utf-8", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
                 lambda f=fn: f(list(c.config_lines)))
        ctx.emit(fmt_id, mt, "prose", "clean_noise", "utf-8", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
                 lambda f=fn: f(list(c.noise_prose_paragraphs)))

    for fmt_id in ("xlsx", "ods"):
        fn = _require_stdlib_fn(fmt_id)
        ctx.emit(fmt_id, mt, "tables_with_headers", "main", "utf-8", gm, "canonical_record", "tables_wh_records",
                 ctx.wh_exp, ctx.wh_bytes_len, lambda f=fn: f(wh_rows, [["sheet", "meta"], ["2", "ok"]]),
                 txt_rendered_key="tables_wh_kv")
        ctx.emit(fmt_id, mt, "tables_headerless", "main", "utf-8", gm, "canonical_record", "tables_hl_records",
                 ctx.hl_exp, ctx.hl_bytes_len, lambda f=fn: f(hl_lists, [["ok"]]),
                 txt_rendered_key="tables_hl_tsv")
        ctx.emit(fmt_id, mt, "tables_with_headers", "clean_noise", "utf-8", gm, "canonical_record", "noise_tables_records",
                 [], ctx.noise_tbl_len, lambda f=fn: f(noise_rows, [["status", "ok"]]),
                 txt_rendered_key="noise_tables_kv")

    for fmt_id in ("pptx", "odp", "pdf"):
        fn = _require_stdlib_fn(fmt_id)

        def _render_linear(lines: list[str], *, f: Callable[..., bytes] = fn, fid: str = fmt_id) -> bytes:
            if fid == "pdf":
                return f(lines)
            return f([lines[i : i + 12] for i in range(0, max(1, len(lines)), 12)])

        ctx.emit(fmt_id, mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
                 lambda r=_render_linear: r(list(c.prose_paragraphs)))
        ctx.emit(fmt_id, mt, "prose", "chunk_boundary", "utf-8", gm, "txt", "prose_chunk_txt", ctx.chunk_exp, ctx.chunk_bytes_len,
                 lambda r=_render_linear: r(c.prose_chunk_text.splitlines()), chunk_traps=c.prose_chunk_traps)
        ctx.emit(fmt_id, mt, "tables_with_headers", "main", "utf-8", gm, "txt_rendered", "tables_wh_kv",
                 ctx.wh_exp, ctx.wh_bytes_len, lambda r=_render_linear: r(kv_paras))
        ctx.emit(fmt_id, mt, "tables_headerless", "main", "utf-8", gm, "txt_rendered", "tables_hl_tsv",
                 ctx.hl_exp, ctx.hl_bytes_len, lambda r=_render_linear: r(tsv_paras))
        ctx.emit(fmt_id, mt, "configs_logs", "main", "utf-8", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
                 lambda r=_render_linear: r(list(c.config_lines)))
        ctx.emit(fmt_id, mt, "prose", "clean_noise", "utf-8", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
                 lambda r=_render_linear: r(list(c.noise_prose_paragraphs)))


def _emit_stdlib_archives_and_ole2(ctx: _EmissionContext) -> None:
    mt, gm = "stdlib", "stdlib_stress"
    c = ctx.corpus
    csv_wh_bytes = _require_stdlib_fn("csv")(list(map(list, c.table_rows_with_headers)))
    csv_hl_bytes = _require_stdlib_fn("csv")([list(row) for row in c.table_rows_headerless])
    prose_b = c.prose_text.encode("utf-8")
    chunk_b = c.prose_chunk_text.encode("utf-8")
    cfg_b = c.config_text.encode("utf-8")
    noise_b = c.noise_prose_text.encode("utf-8")

    for fmt_id in ("zip", "tar", "tgz", "tzst", "tbz2", "7z"):
        fn = _require_stdlib_fn(fmt_id)
        ctx.emit(fmt_id, mt, "prose", "main", "binary", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
                 lambda f=fn: f([("doc.txt", prose_b)]))
        ctx.emit(fmt_id, mt, "prose", "chunk_boundary", "binary", gm, "txt", "prose_chunk_txt", ctx.chunk_exp, ctx.chunk_bytes_len,
                 lambda f=fn: f([("chunk.txt", chunk_b)]), chunk_traps=c.prose_chunk_traps)
        ctx.emit(fmt_id, mt, "tables_with_headers", "main", "binary", gm, "canonical_record", "tables_wh_records",
                 ctx.wh_exp, ctx.wh_bytes_len, lambda f=fn: f([("table.csv", csv_wh_bytes)]),
                 txt_rendered_key="tables_wh_kv")
        ctx.emit(fmt_id, mt, "tables_headerless", "main", "binary", gm, "canonical_record", "tables_hl_records",
                 ctx.hl_exp, ctx.hl_bytes_len, lambda f=fn: f([("headerless.csv", csv_hl_bytes)]),
                 txt_rendered_key="tables_hl_tsv")
        ctx.emit(fmt_id, mt, "configs_logs", "main", "binary", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
                 lambda f=fn: f([("app.log", cfg_b)]))
        ctx.emit(fmt_id, mt, "prose", "clean_noise", "binary", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
                 lambda f=fn: f([("noise.txt", noise_b)]))

    for fmt_id in ("gz", "zst", "bz2"):
        fn = _require_stdlib_fn(fmt_id)
        ctx.emit(fmt_id, mt, "prose", "main", "binary", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
                 lambda f=fn: f(prose_b))
        ctx.emit(fmt_id, mt, "prose", "chunk_boundary", "binary", gm, "txt", "prose_chunk_txt", ctx.chunk_exp, ctx.chunk_bytes_len,
                 lambda f=fn: f(chunk_b), chunk_traps=c.prose_chunk_traps)
        ctx.emit(fmt_id, mt, "tables_with_headers", "main", "binary", gm, "canonical_record", "tables_wh_records",
                 ctx.wh_exp, ctx.wh_bytes_len, lambda f=fn: f(csv_wh_bytes), txt_rendered_key="tables_wh_kv")
        ctx.emit(fmt_id, mt, "tables_headerless", "main", "binary", gm, "canonical_record", "tables_hl_records",
                 ctx.hl_exp, ctx.hl_bytes_len, lambda f=fn: f(csv_hl_bytes), txt_rendered_key="tables_hl_tsv")
        ctx.emit(fmt_id, mt, "configs_logs", "main", "binary", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
                 lambda f=fn: f(cfg_b))
        ctx.emit(fmt_id, mt, "prose", "clean_noise", "binary", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
                 lambda f=fn: f(noise_b))

    ole2_fn = _require_stdlib_fn("ole2")
    ctx.emit("ole2", mt, "prose", "main", "binary", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: ole2_fn(prose_b))
    ctx.emit("ole2", mt, "prose", "clean_noise", "binary", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
             lambda: ole2_fn(noise_b))


def _emit_stdlib_future_plugins(ctx: _EmissionContext) -> None:
    mt, gm = "stdlib", "stdlib_stress"
    c = ctx.corpus
    wh_rows = list(map(list, c.table_rows_with_headers))
    hl_lists = [list(row) for row in c.table_rows_headerless]
    noise_rows = list(map(list, c.noise_table_rows))
    kv_paras = c.table_kv_text.splitlines()
    csv_wh_bytes = _require_stdlib_fn("csv")(wh_rows)
    noise_b = c.noise_prose_text.encode("utf-8")

    for fmt_id in ("pdf_complex", "pdf_scanned"):
        fn = _require_stdlib_fn(fmt_id)
        ctx.emit(fmt_id, mt, "prose", "main", "binary", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
                 lambda f=fn: f(list(c.prose_paragraphs)))
        ctx.emit(fmt_id, mt, "tables_with_headers", "main", "binary", gm, "txt_rendered", "tables_wh_kv",
                 ctx.wh_exp, ctx.wh_bytes_len, lambda f=fn: f(kv_paras))
        ctx.emit(fmt_id, mt, "prose", "clean_noise", "binary", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
                 lambda f=fn: f(list(c.noise_prose_paragraphs)))

    # Keep payloads 1x in eml/mbox (never duplicate full payload in both body and attachment).
    eml_fn = _require_stdlib_fn("eml")
    ctx.emit("eml", mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: eml_fn("Paired Parity Prose", c.prose_text, build_html_prose(["Attachment summary"]), "notes.txt", b"Telemetry attachment\n"))
    ctx.emit("eml", mt, "tables_with_headers", "main", "utf-8", gm, "txt_rendered", "tables_wh_kv", ctx.wh_exp, ctx.wh_bytes_len,
             lambda: eml_fn("Paired Parity Table", "Attached CSV dataset for evaluation.\n", build_html_prose(["See attachment"]), "table.csv", csv_wh_bytes))
    ctx.emit("eml", mt, "configs_logs", "main", "utf-8", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
             lambda: eml_fn("Paired Parity Configs", c.config_text, build_html_prose(["Config summary"]), "meta.txt", b"status=ok\n"))
    ctx.emit("eml", mt, "prose", "clean_noise", "utf-8", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
             lambda: eml_fn("Clean Noise", c.noise_prose_text, build_html_prose(["Clean"]), "noise.txt", noise_b))

    mbox_fn = _require_stdlib_fn("mbox")
    ctx.emit("mbox", mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: mbox_fn([eml_fn("Mbox Entry", c.prose_text, build_html_prose(["Mbox"]), "a.txt", b"ok\n")]))
    ctx.emit("mbox", mt, "configs_logs", "main", "utf-8", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
             lambda: mbox_fn([eml_fn("Mbox Configs", c.config_text, build_html_prose(["Cfg"]), "meta.txt", b"status=ok\n")]))
    ctx.emit("mbox", mt, "prose", "clean_noise", "utf-8", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
             lambda: mbox_fn([eml_fn("Mbox Clean", c.noise_prose_text, build_html_prose(["Clean"]), "n.txt", noise_b)]))

    rtf_fn = _require_stdlib_fn("rtf")
    ctx.emit("rtf", mt, "prose", "main", "ascii", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: rtf_fn(list(c.prose_paragraphs)))
    ctx.emit("rtf", mt, "tables_with_headers", "main", "ascii", gm, "txt_rendered", "tables_wh_kv", ctx.wh_exp, ctx.wh_bytes_len,
             lambda: rtf_fn(kv_paras))
    ctx.emit("rtf", mt, "configs_logs", "main", "ascii", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
             lambda: rtf_fn(list(c.config_lines)))
    ctx.emit("rtf", mt, "prose", "clean_noise", "ascii", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
             lambda: rtf_fn(list(c.noise_prose_paragraphs)))

    # Pass empty paragraphs for tabular EPUB so entities appear 1x in <table> only.
    epub_fn = _require_stdlib_fn("epub")
    ctx.emit("epub", mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: epub_fn("Paired Parity EPUB", list(c.prose_paragraphs)))
    ctx.emit("epub", mt, "tables_with_headers", "main", "utf-8", gm, "txt_rendered", "tables_wh_kv", ctx.wh_exp, ctx.wh_bytes_len,
             lambda: epub_fn("Paired Parity EPUB Table", [], wh_rows))
    ctx.emit("epub", mt, "configs_logs", "main", "utf-8", gm, "txt", "configs_txt", ctx.cfg_exp, ctx.cfg_bytes_len,
             lambda: epub_fn("Paired Parity EPUB Config", list(c.config_lines)))
    ctx.emit("epub", mt, "prose", "clean_noise", "utf-8", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
             lambda: epub_fn("Clean Noise EPUB", list(c.noise_prose_paragraphs)))

    sqlite_fn = _require_stdlib_fn("sqlite")
    ctx.emit("sqlite", mt, "tables_with_headers", "main", "binary", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: sqlite_fn(list(c.table_headers), wh_rows[1:]),
             txt_rendered_key="tables_wh_kv")
    ctx.emit("sqlite", mt, "tables_headerless", "main", "binary", gm, "canonical_record", "tables_hl_records",
             ctx.hl_exp, ctx.hl_bytes_len, lambda: sqlite_fn(None, hl_lists, table_name="grid"),
             txt_rendered_key="tables_hl_tsv")
    ctx.emit("sqlite", mt, "tables_with_headers", "clean_noise", "binary", gm, "canonical_record", "noise_tables_records",
             [], ctx.noise_tbl_len, lambda: sqlite_fn(list(c.noise_table_headers), noise_rows[1:]),
             txt_rendered_key="noise_tables_kv")

    for fmt_id in ("png", "tiff"):
        fn = _require_stdlib_fn(fmt_id)
        ctx.emit(fmt_id, mt, "prose", "main", "binary", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
                 lambda f=fn: f(list(c.prose_paragraphs)))
        ctx.emit(fmt_id, mt, "tables_with_headers", "main", "binary", gm, "txt_rendered", "tables_wh_kv",
                 ctx.wh_exp, ctx.wh_bytes_len, lambda f=fn: f(kv_paras))
        ctx.emit(fmt_id, mt, "prose", "clean_noise", "binary", gm, "txt", "noise_prose_txt", [], ctx.noise_prose_len,
                 lambda f=fn: f(list(c.noise_prose_paragraphs)))


def _emit_real_writers(ctx: _EmissionContext, *, optional_importer: Callable[[str], Any] | None) -> None:
    mt, gm = "real", "real_writer"
    c = ctx.corpus
    wh_rows = list(map(list, c.table_rows_with_headers))
    hl_lists = [list(row) for row in c.table_rows_headerless]

    docx_fn = _require_real_fn("docx")
    ctx.emit("docx", mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: docx_fn(list(c.prose_paragraphs), optional_importer=optional_importer))
    ctx.emit("docx", mt, "tables_with_headers", "main", "utf-8", gm, "txt_rendered", "tables_wh_kv", ctx.wh_exp, ctx.wh_bytes_len,
             lambda: docx_fn([], wh_rows, optional_importer=optional_importer))
    ctx.emit("docx", mt, "tables_headerless", "main", "utf-8", gm, "txt_rendered", "tables_hl_tsv", ctx.hl_exp, ctx.hl_bytes_len,
             lambda: docx_fn([], hl_lists, optional_importer=optional_importer))

    for fmt_id in ("xlsx", "ods"):
        fn = _require_real_fn(fmt_id)
        ctx.emit(fmt_id, mt, "tables_with_headers", "main", "utf-8", gm, "canonical_record", "tables_wh_records",
                 ctx.wh_exp, ctx.wh_bytes_len, lambda f=fn: f(wh_rows, [["sheet", "2"]], optional_importer=optional_importer),
                 txt_rendered_key="tables_wh_kv")
        ctx.emit(fmt_id, mt, "tables_headerless", "main", "utf-8", gm, "canonical_record", "tables_hl_records",
                 ctx.hl_exp, ctx.hl_bytes_len, lambda f=fn: f(hl_lists, [["ok"]], optional_importer=optional_importer),
                 txt_rendered_key="tables_hl_tsv")

    ctx.emit("odt", mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: _require_real_fn("odt")(list(c.prose_paragraphs), optional_importer=optional_importer))
    ctx.emit("odp", mt, "prose", "main", "utf-8", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
             lambda: _require_real_fn("odp")([list(c.prose_paragraphs)], optional_importer=optional_importer))

    for fmt_id in ("pdf", "pdf_complex", "pdf_scanned", "png", "tiff"):
        fn = _require_real_fn(fmt_id)
        ctx.emit(fmt_id, mt, "prose", "main", "binary", gm, "txt", "prose_main_txt", ctx.prose_exp, ctx.prose_bytes_len,
                 lambda f=fn: f(list(c.prose_paragraphs), optional_importer=optional_importer))

    pq_fn = _require_real_fn("parquet")
    ctx.emit("parquet", mt, "tables_with_headers", "main", "binary", gm, "canonical_record", "tables_wh_records",
             ctx.wh_exp, ctx.wh_bytes_len, lambda: pq_fn(list(c.table_headers), wh_rows[1:], optional_importer=optional_importer),
             txt_rendered_key="tables_wh_kv")
    ctx.emit("parquet", mt, "tables_headerless", "main", "binary", gm, "canonical_record", "tables_hl_records",
             ctx.hl_exp, ctx.hl_bytes_len, lambda: pq_fn(None, hl_lists, optional_importer=optional_importer),
             txt_rendered_key="tables_hl_tsv")


def _emit_external_cli_and_fixtures(
    ctx: _EmissionContext,
    *,
    finder: Callable[[str], str | None],
    msg_fixture_path: Path | None,
) -> None:
    c = ctx.corpus
    prose_b = c.prose_text.encode("utf-8")
    csv_wh_bytes = _require_stdlib_fn("csv")(list(map(list, c.table_rows_with_headers)))
    hl_lists = [list(row) for row in c.table_rows_headerless]

    for fmt_id in ("rar",):
        ctx.emit(fmt_id, "cli", "prose", "main", "binary", "external_cli", "txt", "prose_main_txt", ctx.prose_exp,
                 ctx.prose_bytes_len, lambda f=fmt_id: build_external_cli_bytes(f, "doc.txt", prose_b, tool_finder=finder))
        ctx.emit(fmt_id, "cli", "tables_with_headers", "main", "binary", "external_cli", "canonical_record", "tables_wh_records",
                 ctx.wh_exp, ctx.wh_bytes_len, lambda f=fmt_id: build_external_cli_bytes(f, "table.csv", csv_wh_bytes, tool_finder=finder),
                 txt_rendered_key="tables_wh_kv")

    docx_fn = _require_stdlib_fn("docx")
    xlsx_fn = _require_stdlib_fn("xlsx")
    pptx_fn = _require_stdlib_fn("pptx")
    ctx.emit("doc", "cli", "prose", "main", "binary", "external_cli", "txt", "prose_main_txt", ctx.prose_exp,
         ctx.prose_bytes_len, lambda: build_external_cli_bytes("doc", "doc.docx", docx_fn(list(c.prose_paragraphs)), tool_finder=finder))
    ctx.emit("xls", "cli", "tables_with_headers", "main", "binary", "external_cli", "canonical_record", "tables_wh_records",
         ctx.wh_exp, ctx.wh_bytes_len, lambda: build_external_cli_bytes("xls", "table.xlsx", xlsx_fn(list(map(list, c.table_rows_with_headers)), [["ok"]]), tool_finder=finder),
         txt_rendered_key="tables_wh_kv")
    ctx.emit("xls", "cli", "tables_headerless", "main", "binary", "external_cli", "canonical_record", "tables_hl_records",
         ctx.hl_exp, ctx.hl_bytes_len, lambda: build_external_cli_bytes("xls", "headerless.xlsx", xlsx_fn(hl_lists, [["ok"]]), tool_finder=finder),
         txt_rendered_key="tables_hl_tsv")
    ctx.emit("ppt", "cli", "prose", "main", "binary", "external_cli", "txt", "prose_main_txt", ctx.prose_exp,
         ctx.prose_bytes_len, lambda: build_external_cli_bytes("ppt", "slides.pptx", pptx_fn([list(c.prose_paragraphs)]), tool_finder=finder))

    def _load_msg_fixture() -> bytes:
        if msg_fixture_path is not None and msg_fixture_path.is_file():
            return msg_fixture_path.read_bytes()
        raise MissingToolError("optional_msg_fixture", "Optional non-PII .msg fixture is not provided")

    ctx.emit("msg", "fixture", "prose", "clean_noise", "binary", "optional_fixture", "txt", "noise_prose_txt",
         [], ctx.noise_prose_len, _load_msg_fixture)


def write_documents_v2(
    out_root: Path,
    *,
    seed: int = DEFAULT_SEED,
    suite: str = "stdlib_stress",
    repo_root: Path = REPO_ROOT,
    tool_finder: Callable[[str], str | None] | None = None,
    optional_importer: Callable[[str], Any] | None = None,
    msg_fixture_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Generate paired Boundary 2 documents and `manifest.jsonl` under `out_root`."""
    if suite not in ("stdlib_stress", "real_writers", "all"):
        raise ValueError(f"Unsupported suite {suite!r}; expected 'stdlib_stress', 'real_writers', or 'all'")

    resolved_out = validate_v2_output_dir(out_root, repo_root=repo_root)
    resolved_out.mkdir(parents=True, exist_ok=True)

    corpus = _build_canonical_corpus(seed)
    baselines = _write_baselines(resolved_out, corpus)

    ctx = _EmissionContext(
        out_root=resolved_out,
        corpus=corpus,
        baselines=baselines,
        manifest=[],
        prose_exp=_expected_from_items(corpus.prose_items),
        chunk_exp=_expected_from_items(corpus.prose_chunk_items),
        wh_exp=list(corpus.table_items_with_headers),
        hl_exp=list(corpus.table_items_headerless),
        cfg_exp=list(corpus.config_items),
        prose_bytes_len=len(corpus.prose_text.encode("utf-8")),
        chunk_bytes_len=len(corpus.prose_chunk_text.encode("utf-8")),
        wh_bytes_len=len(corpus.table_kv_text.encode("utf-8")),
        hl_bytes_len=len(corpus.table_tsv_text.encode("utf-8")),
        cfg_bytes_len=len(corpus.config_text.encode("utf-8")),
        noise_prose_len=len(corpus.noise_prose_text.encode("utf-8")),
        noise_tbl_len=len(corpus.noise_table_kv_text.encode("utf-8")),
        noise_cfg_len=len(corpus.noise_config_text.encode("utf-8")),
    )

    if suite in ("stdlib_stress", "all"):
        _emit_stdlib_text_and_encodings(ctx)
        _emit_stdlib_configs_and_structured(ctx)
        _emit_stdlib_ooxml_odf_pdf(ctx)
        _emit_stdlib_archives_and_ole2(ctx)
        _emit_stdlib_future_plugins(ctx)

    if suite in ("real_writers", "all"):
        _emit_real_writers(ctx, optional_importer=optional_importer)

    _emit_external_cli_and_fixtures(
        ctx,
        finder=tool_finder or shutil.which,
        msg_fixture_path=msg_fixture_path,
    )

    manifest_text = "".join(json.dumps(entry, ensure_ascii=False) + "\n" for entry in ctx.manifest)
    (resolved_out / "manifest.jsonl").write_text(manifest_text, encoding="utf-8")
    return ctx.manifest


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate Boundary 2 paired format-parity documents and manifest.jsonl in .cache/documents_v2/."
    )
    parser.add_argument(
        "--suite",
        choices=("stdlib_stress", "real_writers", "all"),
        default="stdlib_stress",
        help="Generation suite: stdlib_stress (default, pure stdlib), real_writers (.venv), or all",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=REPO_ROOT / ".cache" / "documents_v2",
        help="Output directory (must be under .cache/ or outside tracked repo dirs; default .cache/documents_v2)",
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Deterministic PRNG seed")
    parser.add_argument(
        "--msg-fixture",
        type=Path,
        default=None,
        help="Optional path to a non-PII .msg fixture file",
    )
    args = parser.parse_args()

    manifest = write_documents_v2(
        args.out,
        seed=args.seed,
        suite=args.suite,
        msg_fixture_path=args.msg_fixture,
    )
    gen_count = sum(1 for m in manifest if m["status"] == "generated")
    miss_count = sum(1 for m in manifest if m["status"] == "not_generated_missing_tool")
    print(
        f"Generated {gen_count} documents ({miss_count} not_generated_missing_tool) "
        f"under {args.out} (suite={args.suite}, seed={args.seed})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
