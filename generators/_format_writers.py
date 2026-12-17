"""Pure Python 3 stdlib and optional real-writer format builders for Boundary 2 (`documents_v2`).

Provides deterministic writers for:
- Plain text & code (`txt`, `log`, `env`, `ini`, `toml`, `py`, `rs`) across encodings
  (`utf-8`, `cp1251`, `koi8-r`, `windows-1252`, `utf-16-le`, `utf-16-be`).
- Structured & tabular formats (`csv`, `tsv`, `json`, `jsonl`, `yaml`, `xml`, `html`, `sqlite`,
  and optional `pyarrow` `parquet`).
- OOXML & ODF (`docx`, `xlsx`, `pptx`, `ods`, `odt`, `odp`) via stdlib ZIP/XML plus optional
  permissive `.venv` real writers (`python-docx`, `openpyxl`, `odfpy`).
- PDF (`pdf` fast text, `pdf_complex` with rotated `Tm` + `ASCII85Decode` + `UnmappableFont`,
  `pdf_scanned` raster image PDF) via stdlib PDF 1.4 plus optional `reportlab`.
- Email, rich text, ebooks, images (`eml`, `mbox`, `rtf`, `epub`, `png`, `tiff`) via stdlib
  plus optional `Pillow`.
- Archives & escalation markers (`zip`, `tar`, `gz`, `tgz`, `bz2`, `tbz2`, `zst`, `tzst` with
  Python >= 3.14 `compression.zstd` and pure-stdlib RFC 8878 `Raw_Block` fallback, pure-stdlib
  `lzma` `7z`, plus valid CFBF v3 + Word97 `ole2`).
"""

from __future__ import annotations

import base64
import bz2
import csv
import gzip
import html
import importlib
import io
import json
import lzma
import shutil
import sqlite3
import struct
import subprocess
import tarfile
import tempfile
import zipfile
import zlib
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable
from xml.sax.saxutils import escape as xml_escape

FIXED_ZIP_TIME: tuple[int, int, int, int, int, int] = (2025, 1, 1, 0, 0, 0)
FIXED_UNIX_MTIME: int = 1735689600  # 2025-01-01T00:00:00Z
OLE2_MAGIC: bytes = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
ZSTD_MAGIC: bytes = b"\x28\xB5\x2F\xFD"
SEVENZ_MAGIC: bytes = b"\x37\x7A\xBC\xAF\x27\x1C"

_ZSTD_MAX_RAW_BLOCK_BYTES: int = 128 * 1024  # RFC 8878 §3.1.1.2
_SEVENZ_LZMA2_DICT_SIZE: int = 1 << 20  # 1 MiB
_SEVENZ_LZMA2_PROP_BYTE: int = 16  # (2 | (16 & 1)) << (16 // 2 + 11) == 2 << 19 == 1 MiB


class MissingToolError(RuntimeError):
    """Raised when an optional library, external CLI tool, or fixture is unavailable."""

    def __init__(self, tool_name: str, detail: str = "") -> None:
        self.tool_name = tool_name
        super().__init__(detail or f"Missing required tool or package: {tool_name}")


def _import_optional(
    module_name: str,
    package_label: str,
    optional_importer: Callable[[str], Any] | None = None,
) -> Any:
    importer = optional_importer or importlib.import_module
    try:
        return importer(module_name)
    except ImportError as exc:
        raise MissingToolError(package_label, f"Optional package {package_label!r} is not installed") from exc


# ---------------------------------------------------------------------------
# Zstandard (Python >= 3.14 compression.zstd + pure stdlib RFC 8878 fallback)
# ---------------------------------------------------------------------------


def zstd_compress_rfc8878_raw(data: bytes) -> bytes:
    """Encode `data` as a valid RFC 8878 Zstandard frame using uncompressed `Raw_Block`s."""
    n = len(data)
    if n <= 255:
        fhd = 0x20  # Single_Segment_flag=1, FCS_flag=0 (1-byte FCS)
        fcs = bytes([n])
    elif n <= 65791:
        fhd = 0x60  # Single_Segment_flag=1, FCS_flag=1 (2-byte LE FCS = n - 256)
        fcs = (n - 256).to_bytes(2, "little")
    else:
        fhd = 0xA0  # Single_Segment_flag=1, FCS_flag=2 (4-byte LE FCS)
        fcs = n.to_bytes(4, "little")

    out = bytearray(ZSTD_MAGIC)
    out.append(fhd)
    out.extend(fcs)

    if n == 0:
        # Single empty final Raw_Block: Last_Block=1, Block_Type=0 (Raw), Block_Size=0
        out.extend((1).to_bytes(3, "little"))
        return bytes(out)

    offset = 0
    while offset < n:
        end = min(offset + _ZSTD_MAX_RAW_BLOCK_BYTES, n)
        chunk = data[offset:end]
        is_last = 1 if end == n else 0
        block_header = (len(chunk) << 3) | (0 << 1) | is_last
        out.extend(block_header.to_bytes(3, "little"))
        out.extend(chunk)
        offset = end
    return bytes(out)


def compress_zstd(data: bytes, *, force_rfc8878_raw: bool = False) -> bytes:
    """Compress with Python >= 3.14 `compression.zstd` or pure-stdlib RFC 8878 `Raw_Block`."""
    if not force_rfc8878_raw:
        try:
            from compression import zstd  # type: ignore[attr-defined]

            return zstd.compress(data)
        except ImportError:
            pass
    return zstd_compress_rfc8878_raw(data)


# ---------------------------------------------------------------------------
# Generic container / encoding helpers
# ---------------------------------------------------------------------------


def build_zip_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
    """Build a deterministic ZIP archive with fixed timestamps and permissions."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data, method in entries:
            zi = zipfile.ZipInfo(filename=name, date_time=FIXED_ZIP_TIME)
            zi.compress_type = method
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data, compress_type=method)
    return buf.getvalue()


def build_tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    """Build a deterministic POSIX ustar TAR archive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in entries:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mtime = FIXED_UNIX_MTIME
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def build_gzip_bytes(data: bytes) -> bytes:
    """Compress deterministically with gzip (mtime=0)."""
    return gzip.compress(data, compresslevel=6, mtime=0)


def build_bzip2_bytes(data: bytes) -> bytes:
    """Compress deterministically with bzip2."""
    return bz2.compress(data, compresslevel=6)


# ---------------------------------------------------------------------------
# Pure-Python stdlib 7z (v0.4, LZMA2 via `lzma.FORMAT_RAW`)
# ---------------------------------------------------------------------------


def _encode_7z_uint64(n: int) -> bytes:
    """Encode a non-negative integer using the 7z variable-length UINT64 encoding."""
    if n < 0:
        raise ValueError(f"7z UINT64 must be non-negative, got {n}")
    if n < 0x80:
        return bytes([n])
    for num_extra in range(1, 8):
        if n < (1 << (7 * (num_extra + 1))):
            prefix = (0xFF << (8 - num_extra)) & 0xFF
            first = prefix | (n >> (8 * num_extra))
            rest = (n & ((1 << (8 * num_extra)) - 1)).to_bytes(num_extra, "little")
            return bytes([first]) + rest
    return b"\xFF" + n.to_bytes(8, "little")


def _pack_7z_bitset(bits: list[bool]) -> bytes:
    """Pack booleans into MSB-first bytes as required by 7z `kEmptyStream`/`kEmptyFile`."""
    out = bytearray((len(bits) + 7) // 8)
    for idx, flag in enumerate(bits):
        if flag:
            out[idx // 8] |= 1 << (7 - (idx % 8))
    return bytes(out)


def build_7z_stdlib(entries: list[tuple[str, bytes]]) -> bytes:
    """Build a valid deterministic `.7z` (v0.4) archive using Python stdlib `lzma` (LZMA2).

    Supports regular files, empty files, and directories (names ending with `/`).
    Zero external CLI tools and zero third-party packages.
    """
    norm_entries: list[tuple[str, bytes, bool]] = []
    for raw_name, data in entries:
        is_dir = raw_name.endswith("/")
        clean_name = raw_name.rstrip("/") if is_dir else raw_name
        norm_entries.append((clean_name, b"" if is_dir else data, is_dir))

    non_empty_files = [(name, data) for name, data, is_dir in norm_entries if not is_dir and len(data) > 0]
    empty_stream_flags = [is_dir or len(data) == 0 for _, data, is_dir in norm_entries]
    empty_file_flags = [not is_dir for _, data, is_dir in norm_entries if is_dir or len(data) == 0]

    packed_data = b""
    header = bytearray()
    header.append(0x01)  # kHeader

    if non_empty_files:
        solid_raw = b"".join(data for _, data in non_empty_files)
        packed_data = lzma.compress(
            solid_raw,
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA2, "dict_size": _SEVENZ_LZMA2_DICT_SIZE}],
        )

        # MainStreamsInfo (0x04)
        header.append(0x04)

        # PackInfo (0x06)
        header.append(0x06)
        header.extend(_encode_7z_uint64(0))  # PackPos = 0
        header.extend(_encode_7z_uint64(1))  # NumPackStreams = 1
        header.append(0x09)  # kSize
        header.extend(_encode_7z_uint64(len(packed_data)))
        header.append(0x00)  # kEnd (PackInfo)

        # UnPackInfo (0x07)
        header.append(0x07)
        header.append(0x0B)  # kFolder
        header.extend(_encode_7z_uint64(1))  # NumFolders = 1
        header.append(0x00)  # External = 0
        # Folder 0: 1 coder (LZMA2: codec_id=[0x21], 1-byte dict_size property)
        header.extend(_encode_7z_uint64(1))  # NumCoders = 1
        header.append(0x21)  # flags: id_size=1 | HasAttributes (0x20)
        header.append(0x21)  # CodecID = LZMA2
        header.extend(_encode_7z_uint64(1))  # PropertiesSize = 1
        header.append(_SEVENZ_LZMA2_PROP_BYTE)  # LZMA2 dict_size property byte
        header.append(0x0C)  # kCodersUnPackSize
        header.extend(_encode_7z_uint64(len(solid_raw)))
        header.append(0x00)  # kEnd (UnPackInfo)

        # SubStreamsInfo (0x08)
        header.append(0x08)
        if len(non_empty_files) > 1:
            header.append(0x0D)  # kNumUnPackStream
            header.extend(_encode_7z_uint64(len(non_empty_files)))
            header.append(0x09)  # kSize (N-1 sizes; last inferred)
            for _, data in non_empty_files[:-1]:
                header.extend(_encode_7z_uint64(len(data)))
        header.append(0x0A)  # kCRC
        header.append(0x01)  # AllAreDefined = 1
        for _, data in non_empty_files:
            header.extend(struct.pack("<I", zlib.crc32(data) & 0xFFFFFFFF))
        header.append(0x00)  # kEnd (SubStreamsInfo)

        header.append(0x00)  # kEnd (MainStreamsInfo)

    # FilesInfo (0x05)
    header.append(0x05)
    header.extend(_encode_7z_uint64(len(norm_entries)))

    if any(empty_stream_flags):
        empty_bits = _pack_7z_bitset(empty_stream_flags)
        header.append(0x0E)  # kEmptyStream
        header.extend(_encode_7z_uint64(len(empty_bits)))
        header.extend(empty_bits)
        if any(empty_file_flags):
            ef_bits = _pack_7z_bitset(empty_file_flags)
            header.append(0x0F)  # kEmptyFile
            header.extend(_encode_7z_uint64(len(ef_bits)))
            header.extend(ef_bits)

    if norm_entries:
        names_payload = bytearray(b"\x00")  # External = 0
        for name, _, _ in norm_entries:
            names_payload.extend((name + "\x00").encode("utf-16-le"))
        header.append(0x11)  # kName
        header.extend(_encode_7z_uint64(len(names_payload)))
        header.extend(names_payload)

    header.append(0x00)  # kEnd (FilesInfo)
    header.append(0x00)  # kEnd (Header)

    header_bytes = bytes(header)
    next_header_crc = zlib.crc32(header_bytes) & 0xFFFFFFFF
    start_header = struct.pack("<QQI", len(packed_data), len(header_bytes), next_header_crc)
    start_header_crc = zlib.crc32(start_header) & 0xFFFFFFFF
    sig_header = SEVENZ_MAGIC + b"\x00\x04" + struct.pack("<I", start_header_crc) + start_header
    return sig_header + packed_data + header_bytes


def encode_text_payload(text: str, encoding: str) -> bytes:
    """Encode text in the requested encoding, adding explicit BOM for UTF-16LE/BE."""
    norm = encoding.lower()
    if norm in ("utf-16-le", "utf-16le", "utf16le"):
        return b"\xFF\xFE" + text.encode("utf-16-le")
    if norm in ("utf-16-be", "utf-16be", "utf16be"):
        return b"\xFE\xFF" + text.encode("utf-16-be")
    if norm in ("cp1251", "windows-1251"):
        return text.encode("cp1251")
    if norm in ("koi8-r", "koi8r"):
        return text.encode("koi8-r")
    if norm in ("windows-1252", "cp1252"):
        return text.encode("cp1252")
    return text.encode("utf-8")


# ---------------------------------------------------------------------------
# Text / Config / Log / Code / Tabular writers
# ---------------------------------------------------------------------------


def build_csv_bytes(rows: list[list[str]], *, delimiter: str = ",", encoding: str = "utf-8") -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=delimiter, lineterminator="\n")
    for row in rows:
        writer.writerow(row)
    return encode_text_payload(buf.getvalue(), encoding)


def build_json_bytes(obj: Any, *, encoding: str = "utf-8") -> bytes:
    text = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    return encode_text_payload(text, encoding)


def build_jsonl_bytes(records: list[Any]) -> bytes:
    return "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records).encode("utf-8")


def _yaml_quote(val: str) -> str:
    escaped = (
        val.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def build_yaml_tables(headers: list[str] | None, rows: list[list[str]]) -> bytes:
    lines: list[str] = ["records:"]
    if headers is None:
        for row in rows:
            cells = ", ".join(_yaml_quote(c) for c in row)
            lines.append(f"  - [{cells}]")
    else:
        for row in rows:
            lines.append("  -")
            for k, v in zip(headers, row):
                lines.append(f"    {k}: {_yaml_quote(v)}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_yaml_kv(items: list[tuple[str, str]]) -> bytes:
    lines = ["config:"]
    for idx, (k, v) in enumerate(items):
        safe_k = k if k else f"item_{idx}"
        lines.append(f"  {safe_k}: {_yaml_quote(v)}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_xml_prose(paragraphs: list[str]) -> bytes:
    body = "".join(f"  <paragraph>{xml_escape(p)}</paragraph>\n" for p in paragraphs)
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<document>\n{body}</document>\n'.encode("utf-8")


def build_xml_table(headers: list[str] | None, rows: list[list[str]]) -> bytes:
    out = ['<?xml version="1.0" encoding="UTF-8"?>\n<dataset>\n']
    for row in rows:
        out.append("  <row>\n")
        if headers is None:
            for val in row:
                out.append(f"    <cell>{xml_escape(val)}</cell>\n")
        else:
            for col, val in zip(headers, row):
                tag = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in col) or "field"
                if tag[0].isdigit():
                    tag = f"f_{tag}"
                out.append(f"    <{tag}>{xml_escape(val)}</{tag}>\n")
        out.append("  </row>\n")
    out.append("</dataset>\n")
    return "".join(out).encode("utf-8")


def build_xml_kv(items: list[tuple[str, str]]) -> bytes:
    out = ['<?xml version="1.0" encoding="UTF-8"?>\n<configuration>\n']
    for col, val in items:
        tag = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in col) or "entry"
        if tag[0].isdigit():
            tag = f"f_{tag}"
        out.append(f"  <{tag}>{xml_escape(val)}</{tag}>\n")
    out.append("</configuration>\n")
    return "".join(out).encode("utf-8")


def build_html_prose(paragraphs: list[str]) -> bytes:
    p_html = "".join(f"<p>{html.escape(p)}</p>\n" for p in paragraphs)
    return (
        '<!DOCTYPE html>\n<html lang="ru"><head><meta charset="utf-8"><title>Document</title></head>\n'
        f"<body>\n{p_html}</body></html>\n"
    ).encode("utf-8")


def build_html_table(headers: list[str] | None, rows: list[list[str]]) -> bytes:
    parts = [
        '<!DOCTYPE html>\n<html><head><meta charset="utf-8"><title>Table</title></head><body>\n<table>\n'
    ]
    if headers is not None:
        ths = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
        parts.append(f"<thead><tr>{ths}</tr></thead>\n")
    parts.append("<tbody>\n")
    for row in rows:
        tds = "".join(f"<td>{html.escape(c)}</td>" for c in row)
        parts.append(f"<tr>{tds}</tr>\n")
    parts.append("</tbody>\n</table>\n</body></html>\n")
    return "".join(parts).encode("utf-8")


def build_html_configs(lines: list[str]) -> bytes:
    body = html.escape("\n".join(lines))
    return (
        '<!DOCTYPE html>\n<html><head><meta charset="utf-8"><title>Config</title></head>\n'
        f"<body><pre><code>{body}</code></pre></body></html>\n"
    ).encode("utf-8")


def build_env_bytes(items: list[tuple[str, str]]) -> bytes:
    lines = ["# Runtime service configuration"]
    for idx, (k, v) in enumerate(items):
        key = "".join(ch.upper() if (ch.isalnum() or ch == "_") else "_" for ch in k) or f"KEY_{idx}"
        safe_v = v.replace("\n", "\\n")
        if any(c in safe_v for c in (" ", "#", '"', "'")):
            escaped = safe_v.replace('"', '\\"')
            lines.append(f'{key}="{escaped}"')
        else:
            lines.append(f"{key}={safe_v}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_ini_bytes(items: list[tuple[str, str]]) -> bytes:
    lines = ["[service]"]
    for idx, (k, v) in enumerate(items):
        key = "".join(ch.lower() if (ch.isalnum() or ch == "_") else "_" for ch in k) or f"key_{idx}"
        safe_v = v.replace("\n", " ")
        lines.append(f"{key} = {safe_v}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_toml_bytes(items: list[tuple[str, str]]) -> bytes:
    lines = ["[service]"]
    for idx, (k, v) in enumerate(items):
        key = "".join(ch.lower() if (ch.isalnum() or ch == "_") else "_" for ch in k) or f"key_{idx}"
        escaped = v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
        lines.append(f'{key}_{idx} = "{escaped}"')
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_py_bytes(items: list[tuple[str, str]]) -> bytes:
    lines = ['"""Synthetic service configuration module."""', "", "SETTINGS = {"]
    for idx, (k, v) in enumerate(items):
        key = f"{k}_{idx}"
        lines.append(f"    {key!r}: {v!r},")
    lines.append("}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_rs_bytes(items: list[tuple[str, str]]) -> bytes:
    lines = ["//! Synthetic service configuration module.", ""]
    for idx, (k, v) in enumerate(items):
        const_name = ("".join(ch.upper() if (ch.isalnum() or ch == "_") else "_" for ch in k) or "ITEM") + f"_{idx}"
        if const_name[0].isdigit():
            const_name = f"K_{const_name}"
        escaped = v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
        lines.append(f'pub const {const_name}: &str = "{escaped}";')
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_log_bytes(lines: list[str]) -> bytes:
    out: list[str] = []
    for idx, line in enumerate(lines):
        sec = idx % 60
        minute = (idx // 60) % 60
        out.append(f"[2025-03-01T12:{minute:02d}:{sec:02d}Z] INFO worker_{idx % 4}: {line}")
    return ("\n".join(out) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# OOXML (DOCX, XLSX, PPTX) & ODF (ODS, ODT, ODP) — stdlib & optional real writers
# ---------------------------------------------------------------------------


def _col_letter(c_idx: int) -> str:
    n = c_idx + 1
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n - 1, 26)
        chars.append(chr(ord("A") + rem))
    return "".join(reversed(chars))


def _split_docx_runs(text: str) -> str:
    if len(text) <= 3:
        return f'<w:r><w:t xml:space="preserve">{xml_escape(text)}</w:t></w:r>'
    mid = len(text) // 2
    return (
        f'<w:r><w:t xml:space="preserve">{xml_escape(text[:mid])}</w:t></w:r>'
        f'<w:r><w:t xml:space="preserve">{xml_escape(text[mid:])}</w:t></w:r>'
    )


def build_docx_stdlib(
    paragraphs: list[str],
    table_rows: list[list[str]] | None = None,
    *,
    header: str = "Document Header",
    footer: str = "Document Footer",
) -> bytes:
    body_parts = [f"<w:p>{_split_docx_runs(p)}</w:p>" for p in paragraphs]
    if table_rows:
        tr_xml: list[str] = []
        for row in table_rows:
            tcs = "".join(f"<w:tc><w:p>{_split_docx_runs(cell)}</w:p></w:tc>" for cell in row)
            tr_xml.append(f"<w:tr>{tcs}</w:tr>")
        body_parts.append("<w:tbl>" + "".join(tr_xml) + "</w:tbl>")

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(body_parts)}</w:body></w:document>"
    ).encode("utf-8")
    hdr_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:p><w:r><w:t>{xml_escape(header)}</w:t></w:r></w:p></w:hdr>"
    ).encode("utf-8")
    ftr_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:p><w:r><w:t>{xml_escape(footer)}</w:t></w:r></w:p></w:ftr>"
    ).encode("utf-8")
    ct_xml = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        b'<Default Extension="xml" ContentType="application/xml"/>'
        b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        b'<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        b"</Types>"
    )
    rels_xml = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        b"</Relationships>"
    )
    return build_zip_bytes([
        ("[Content_Types].xml", ct_xml, zipfile.ZIP_DEFLATED),
        ("_rels/.rels", rels_xml, zipfile.ZIP_DEFLATED),
        ("word/document.xml", doc_xml, zipfile.ZIP_DEFLATED),
        ("word/header1.xml", hdr_xml, zipfile.ZIP_DEFLATED),
        ("word/footer1.xml", ftr_xml, zipfile.ZIP_DEFLATED),
    ])


def build_docx_real(
    paragraphs: list[str],
    table_rows: list[list[str]] | None = None,
    *,
    optional_importer: Callable[[str], Any] | None = None,
) -> bytes:
    docx_mod = _import_optional("docx", "python-docx", optional_importer)
    document = docx_mod.Document()
    for p in paragraphs:
        document.add_paragraph(p)
    if table_rows:
        cols = max((len(r) for r in table_rows), default=1)
        tbl = document.add_table(rows=len(table_rows), cols=cols)
        for r_idx, row in enumerate(table_rows):
            for c_idx, val in enumerate(row):
                tbl.cell(r_idx, c_idx).text = val
    buf = io.BytesIO()
    document.save(buf)
    return buf.getvalue()


def build_xlsx_stdlib(sheet1_rows: list[list[str]], sheet2_rows: list[list[str]]) -> bytes:
    shared: list[str] = []
    idx_map: dict[str, int] = {}

    def intern(s: str) -> int:
        if s not in idx_map:
            idx_map[s] = len(shared)
            shared.append(s)
        return idx_map[s]

    def build_sheet(rows: list[list[str]], use_shared: bool) -> bytes:
        row_xml: list[str] = []
        for r_idx, row in enumerate(rows, start=1):
            cells: list[str] = []
            for c_idx, val in enumerate(row):
                ref = f"{_col_letter(c_idx)}{r_idx}"
                if use_shared:
                    si = intern(val)
                    cells.append(f'<c r="{ref}" t="s"><v>{si}</v></c>')
                else:
                    cells.append(f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{xml_escape(val)}</t></is></c>')
            row_xml.append(f'<row r="{r_idx}">{"".join(cells)}</row>')
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData>{"".join(row_xml)}</sheetData></worksheet>'
        ).encode("utf-8")

    s1_bytes = build_sheet(sheet1_rows, use_shared=True)
    s2_bytes = build_sheet(sheet2_rows, use_shared=False)

    si_xml: list[str] = []
    for i, s in enumerate(shared):
        if i % 2 == 1 and len(s) > 4:
            mid = len(s) // 2
            si_xml.append(
                f'<si><r><t xml:space="preserve">{xml_escape(s[:mid])}</t></r>'
                f'<r><t xml:space="preserve">{xml_escape(s[mid:])}</t></r></si>'
            )
        else:
            si_xml.append(f'<si><t xml:space="preserve">{xml_escape(s)}</t></si>')
    sst_bytes = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(si_xml)
        + "</sst>"
    ).encode("utf-8")

    wb_bytes = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        b'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        b'<sheets><sheet name="Primary" sheetId="1" r:id="rId1"/>'
        b'<sheet name="Secondary" sheetId="2" r:id="rId2"/></sheets></workbook>'
    )
    rels_bytes = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        b'<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        b"</Relationships>"
    )
    return build_zip_bytes([
        ("[Content_Types].xml", b"<Types/>", zipfile.ZIP_DEFLATED),
        ("xl/workbook.xml", wb_bytes, zipfile.ZIP_DEFLATED),
        ("xl/_rels/workbook.xml.rels", rels_bytes, zipfile.ZIP_DEFLATED),
        ("xl/sharedStrings.xml", sst_bytes, zipfile.ZIP_DEFLATED),
        ("xl/worksheets/sheet1.xml", s1_bytes, zipfile.ZIP_DEFLATED),
        ("xl/worksheets/sheet2.xml", s2_bytes, zipfile.ZIP_DEFLATED),
    ])


def build_xlsx_real(
    sheet1_rows: list[list[str]],
    sheet2_rows: list[list[str]],
    *,
    optional_importer: Callable[[str], Any] | None = None,
) -> bytes:
    openpyxl = _import_optional("openpyxl", "openpyxl", optional_importer)
    wb = openpyxl.Workbook()
    ws1 = wb.active
    ws1.title = "Primary"
    for row in sheet1_rows:
        ws1.append(list(row))
    ws2 = wb.create_sheet(title="Secondary")
    for row in sheet2_rows:
        ws2.append(list(row))
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def build_pptx_stdlib(slides_lines: list[list[str]]) -> bytes:
    """Build a valid PPTX ZIP container compatible with `ads-extract`'s `PptxExtractor`."""
    entries: list[tuple[str, bytes, int]] = []
    slide_overrides: list[str] = []
    pres_rels: list[str] = []
    sld_id_list: list[str] = []

    for idx, lines in enumerate(slides_lines, start=1):
        p_xml = "".join(
            "<a:p><a:r><a:t>" + xml_escape(line) + "</a:t></a:r></a:p>"
            for line in lines
        )
        slide_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
            'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            "<p:cSld><p:spTree><p:sp><p:txBody>"
            f"{p_xml}"
            "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
        ).encode("utf-8")
        entries.append((f"ppt/slides/slide{idx}.xml", slide_xml, zipfile.ZIP_DEFLATED))
        slide_overrides.append(
            f'<Override PartName="/ppt/slides/slide{idx}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
        )
        pres_rels.append(
            f'<Relationship Id="rId{idx}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" '
            f'Target="slides/slide{idx}.xml"/>'
        )
        sld_id_list.append(f'<p:sldId id="{255 + idx}" r:id="rId{idx}"/>')

    ct_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/ppt/presentation.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
        + "".join(slide_overrides)
        + "</Types>"
    ).encode("utf-8")
    root_rels = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>'
        b"</Relationships>"
    )
    pres_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<p:sldIdLst>{"".join(sld_id_list)}</p:sldIdLst></p:presentation>'
    ).encode("utf-8")
    pres_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(pres_rels)
        + "</Relationships>"
    ).encode("utf-8")

    return build_zip_bytes(
        [
            ("[Content_Types].xml", ct_xml, zipfile.ZIP_DEFLATED),
            ("_rels/.rels", root_rels, zipfile.ZIP_DEFLATED),
            ("ppt/presentation.xml", pres_xml, zipfile.ZIP_DEFLATED),
            ("ppt/_rels/presentation.xml.rels", pres_rels_xml, zipfile.ZIP_DEFLATED),
        ]
        + entries
    )


def build_ods_stdlib(sheet1_rows: list[list[str]], sheet2_rows: list[list[str]]) -> bytes:
    mime = b"application/vnd.oasis.opendocument.spreadsheet"

    def table_xml(name: str, rows: list[list[str]]) -> str:
        r_xml: list[str] = []
        for row in rows:
            cells = "".join(f"<table:table-cell><text:p>{xml_escape(c)}</text:p></table:table-cell>" for c in row)
            r_xml.append(f"<table:table-row>{cells}</table:table-row>")
        return f'<table:table table:name="{xml_escape(name)}">{"".join(r_xml)}</table:table>'

    content = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        "<office:body><office:spreadsheet>"
        + table_xml("Sheet1", sheet1_rows)
        + table_xml("Sheet2", sheet2_rows)
        + "</office:spreadsheet></office:body></office:document-content>"
    ).encode("utf-8")
    manifest = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
        b'<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/>'
        b'<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
        b"</manifest:manifest>"
    )
    return build_zip_bytes([
        ("mimetype", mime, zipfile.ZIP_STORED),
        ("META-INF/manifest.xml", manifest, zipfile.ZIP_DEFLATED),
        ("content.xml", content, zipfile.ZIP_DEFLATED),
    ])


def build_ods_real(
    sheet1_rows: list[list[str]],
    sheet2_rows: list[list[str]],
    *,
    optional_importer: Callable[[str], Any] | None = None,
) -> bytes:
    _import_optional("odf.opendocument", "odfpy", optional_importer)
    from odf.opendocument import OpenDocumentSpreadsheet
    from odf.table import Table, TableCell, TableRow
    from odf.text import P

    doc = OpenDocumentSpreadsheet()
    for sname, rows in (("Sheet1", sheet1_rows), ("Sheet2", sheet2_rows)):
        tbl = Table(name=sname)
        for row in rows:
            tr = TableRow()
            for cell_val in row:
                tc = TableCell()
                tc.addElement(P(text=cell_val))
                tr.addElement(tc)
            tbl.addElement(tr)
        doc.spreadsheet.addElement(tbl)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def build_odt_stdlib(
    paragraphs: list[str],
    table_rows: list[list[str]] | None = None,
    *,
    header: str = "ODT Header",
) -> bytes:
    mime = b"application/vnd.oasis.opendocument.text"
    p_xml = "".join(f"<text:p>{xml_escape(p)}</text:p>" for p in paragraphs)
    tbl_xml = ""
    if table_rows:
        rows_xml = "".join(
            "<table:table-row>"
            + "".join(f"<table:table-cell><text:p>{xml_escape(c)}</text:p></table:table-cell>" for c in row)
            + "</table:table-row>"
            for row in table_rows
        )
        tbl_xml = f'<table:table table:name="Table1">{rows_xml}</table:table>'

    content = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        f"<office:body><office:text><text:h>Document</text:h>{p_xml}{tbl_xml}</office:text></office:body>"
        "</office:document-content>"
    ).encode("utf-8")
    styles = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        "<office:master-styles><style:master-page>"
        f"<style:header><text:p>{xml_escape(header)}</text:p></style:header>"
        "</style:master-page></office:master-styles></office:document-styles>"
    ).encode("utf-8")
    manifest = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
        b'<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>'
        b'<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
        b'<manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/>'
        b"</manifest:manifest>"
    )
    return build_zip_bytes([
        ("mimetype", mime, zipfile.ZIP_STORED),
        ("META-INF/manifest.xml", manifest, zipfile.ZIP_DEFLATED),
        ("content.xml", content, zipfile.ZIP_DEFLATED),
        ("styles.xml", styles, zipfile.ZIP_DEFLATED),
    ])


def build_odt_real(
    paragraphs: list[str],
    table_rows: list[list[str]] | None = None,
    *,
    optional_importer: Callable[[str], Any] | None = None,
) -> bytes:
    _import_optional("odf.opendocument", "odfpy", optional_importer)
    from odf.opendocument import OpenDocumentText
    from odf.table import Table, TableCell, TableRow
    from odf.text import P

    doc = OpenDocumentText()
    for p in paragraphs:
        doc.text.addElement(P(text=p))
    if table_rows:
        tbl = Table(name="Table1")
        for row in table_rows:
            tr = TableRow()
            for cell_val in row:
                tc = TableCell()
                tc.addElement(P(text=cell_val))
                tr.addElement(tc)
            tbl.addElement(tr)
        doc.text.addElement(tbl)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def build_odp_stdlib(slides_lines: list[list[str]]) -> bytes:
    mime = b"application/vnd.oasis.opendocument.presentation"
    pages: list[str] = []
    for idx, lines in enumerate(slides_lines, start=1):
        ps = "".join(f"<text:p>{xml_escape(line)}</text:p>" for line in lines)
        pages.append(f'<draw:page draw:name="page{idx}"><draw:frame><draw:text-box>{ps}</draw:text-box></draw:frame></draw:page>')

    content = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        f"<office:body><office:presentation>{''.join(pages)}</office:presentation></office:body>"
        "</office:document-content>"
    ).encode("utf-8")
    manifest = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
        b'<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.presentation"/>'
        b'<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
        b"</manifest:manifest>"
    )
    return build_zip_bytes([
        ("mimetype", mime, zipfile.ZIP_STORED),
        ("META-INF/manifest.xml", manifest, zipfile.ZIP_DEFLATED),
        ("content.xml", content, zipfile.ZIP_DEFLATED),
    ])


def build_odp_real(
    slides_lines: list[list[str]],
    *,
    optional_importer: Callable[[str], Any] | None = None,
) -> bytes:
    odf_opendocument = _import_optional("odf.opendocument", "odfpy", optional_importer)
    odf_draw = _import_optional("odf.draw", "odfpy", optional_importer)
    odf_style = _import_optional("odf.style", "odfpy", optional_importer)
    odf_text = _import_optional("odf.text", "odfpy", optional_importer)

    doc = odf_opendocument.OpenDocumentPresentation()
    doc.automaticstyles.addElement(odf_style.PageLayout(name="PM1"))
    doc.masterstyles.addElement(odf_style.MasterPage(name="Standard", pagelayoutname="PM1"))
    for idx, lines in enumerate(slides_lines, start=1):
        page = odf_draw.Page(name=f"page{idx}", masterpagename="Standard")
        frame = odf_draw.Frame()
        tb = odf_draw.TextBox()
        for line in lines:
            tb.addElement(odf_text.P(text=line))
        frame.addElement(tb)
        page.addElement(frame)
        doc.presentation.addElement(page)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# PDF builders: fast text, complex (rotated Tm + ASCII85Decode + UnmappableFont), scanned
# ---------------------------------------------------------------------------


def _pdf_flate_stream(raw: bytes, extra_dict: str = "") -> bytes:
    comp = zlib.compress(raw, level=6)
    prefix = f"<< {extra_dict} /Filter /FlateDecode /Length {len(comp)} >>\nstream\n".encode("ascii")
    return prefix + comp + b"\nendstream"


def _pdf_ascii85_stream(raw: bytes) -> bytes:
    # PDF ASCII85Decode stream omits leading "<~" and retains trailing "~>"
    encoded = base64.a85encode(raw, adobe=True)[2:]
    return f"<< /Filter /ASCII85Decode /Length {len(encoded)} >>\nstream\n".encode("ascii") + encoded + b"\nendstream"


def _assemble_pdf(objects: dict[int, bytes], root_id: int) -> bytes:
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for oid in sorted(objects):
        offsets[oid] = len(out)
        out.extend(f"{oid} 0 obj\n".encode("ascii"))
        out.extend(objects[oid])
        out.extend(b"\nendobj\n")

    xref_off = len(out)
    size = max(objects) + 1
    out.extend(f"xref\n0 {size}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for oid in range(1, size):
        out.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {size} /Root {root_id} 0 R >>\nstartxref\n{xref_off}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _build_tounicode_cmap(pages_lines: list[list[str]]) -> tuple[dict[str, int], bytes]:
    char_to_code: dict[str, int] = {}
    glyph_map: list[tuple[int, str]] = []
    for lines in pages_lines:
        for line in lines:
            for ch in line:
                if ch not in char_to_code:
                    code = len(glyph_map) + 1
                    char_to_code[ch] = code
                    glyph_map.append((code, ch))

    cmap_lines = [
        "/CIDInit /ProcSet findresource begin",
        "12 dict begin",
        "begincmap",
        "1 begincodespacerange",
        "<0000> <FFFF>",
        "endcodespacerange",
    ]
    for start in range(0, len(glyph_map), 100):
        chunk = glyph_map[start : start + 100]
        cmap_lines.append(f"{len(chunk)} beginbfchar")
        for code, ch in chunk:
            u16hex = ch.encode("utf-16-be").hex().upper()
            cmap_lines.append(f"<{code:04X}> <{u16hex}>")
        cmap_lines.append("endbfchar")
    cmap_lines.extend(["endcmap", "CMapName currentdict /CMap defineresource pop", "end", "end"])
    return char_to_code, ("\n".join(cmap_lines) + "\n").encode("ascii")


def _normalize_pdf_lines(lines: list[str], lines_per_page: int = 44) -> list[list[str]]:
    expanded: list[str] = []
    for raw in lines:
        for sub in raw.split("\n"):
            expanded.append(sub if sub else " ")
    if not expanded:
        expanded = [" "]
    return [expanded[i : i + lines_per_page] for i in range(0, len(expanded), lines_per_page)]


def build_pdf_fast_stdlib(lines: list[str]) -> bytes:
    """Build a valid PDF 1.4 with Type0 Identity-H + `/ToUnicode` CMap supporting UTF-8/RU/EN/CJK."""
    pages_lines = _normalize_pdf_lines(lines)
    char_to_code, cmap_bytes = _build_tounicode_cmap(pages_lines)

    objects: dict[int, bytes] = {}
    next_id = 1

    def add_obj(body: bytes) -> int:
        nonlocal next_id
        oid = next_id
        next_id += 1
        objects[oid] = body
        return oid

    root_id = add_obj(b"")
    pages_id = add_obj(b"")
    tounicode_id = add_obj(_pdf_flate_stream(cmap_bytes))
    cid_font_id = add_obj(b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /DejaVuSans >>")
    font_id = add_obj(
        f"<< /Type /Font /Subtype /Type0 /BaseFont /DejaVuSans /Encoding /Identity-H "
        f"/DescendantFonts [{cid_font_id} 0 R] /ToUnicode {tounicode_id} 0 R >>".encode("ascii")
    )

    page_ids: list[int] = []
    for page in pages_lines:
        ops = ["BT", "/F1 10 Tf", "40 760 Td"]
        for i, line in enumerate(page):
            if i > 0:
                ops.append("0 -15 Td")
            hex_codes = "".join(f"{char_to_code[ch]:04X}" for ch in line)
            ops.append(f"<{hex_codes}> Tj")
        ops.append("ET")
        content_id = add_obj(_pdf_flate_stream("\n".join(ops).encode("ascii")))
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    objects[root_id] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")
    return _assemble_pdf(objects, root_id)


def build_pdf_complex_stdlib(lines: list[str]) -> bytes:
    """Build a complex PDF stress fixture: rotated `Tm`, `ASCII85Decode`, and `UnmappableFont`."""
    pages_lines = _normalize_pdf_lines(lines, lines_per_page=30)
    char_to_code, cmap_bytes = _build_tounicode_cmap(pages_lines)

    objects: dict[int, bytes] = {}
    next_id = 1

    def add_obj(body: bytes) -> int:
        nonlocal next_id
        oid = next_id
        next_id += 1
        objects[oid] = body
        return oid

    root_id = add_obj(b"")
    pages_id = add_obj(b"")
    tounicode_id = add_obj(_pdf_flate_stream(cmap_bytes))
    cid_font_id = add_obj(b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /DejaVuSans >>")
    mapped_font_id = add_obj(
        f"<< /Type /Font /Subtype /Type0 /BaseFont /DejaVuSans /Encoding /Identity-H "
        f"/DescendantFonts [{cid_font_id} 0 R] /ToUnicode {tounicode_id} 0 R >>".encode("ascii")
    )
    # Unmappable Type0 Identity-H font intentionally lacking /ToUnicode CMap
    unmappable_cid_id = add_obj(b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /CustomOpaqueFont >>")
    unmappable_font_id = add_obj(
        f"<< /Type /Font /Subtype /Type0 /BaseFont /CustomOpaqueFont /Encoding /Identity-H "
        f"/DescendantFonts [{unmappable_cid_id} 0 R] >>".encode("ascii")
    )

    page_ids: list[int] = []
    for p_idx, page in enumerate(pages_lines):
        ops = ["BT"]
        if p_idx == 0:
            # Rotated 90-degree text matrix (Tm) + ASCII85Decode stream
            ops.append("/F1 10 Tf")
            for idx, line in enumerate(page):
                x_pos = 72 + idx * 14
                ops.append(f"0 1 -1 0 {x_pos} 100 Tm")
                hex_codes = "".join(f"{char_to_code[ch]:04X}" for ch in line)
                ops.append(f"<{hex_codes}> Tj")
            ops.append("ET")
            content_id = add_obj(_pdf_ascii85_stream("\n".join(ops).encode("ascii")))
            res_dict = f"<< /Font << /F1 {mapped_font_id} 0 R >> >>"
        else:
            # Page 2 mixes unmappable font glyphs with rotated Tm
            ops.append("/F2 10 Tf")
            ops.append("1 0 0 1 50 740 Tm")
            ops.append("<0001000200030004> Tj")
            ops.append("/F1 10 Tf")
            for idx, line in enumerate(page):
                y_pos = 710 - idx * 14
                ops.append(f"0.9659 0.2588 -0.2588 0.9659 50 {y_pos} Tm")
                hex_codes = "".join(f"{char_to_code[ch]:04X}" for ch in line)
                ops.append(f"<{hex_codes}> Tj")
            ops.append("ET")
            content_id = add_obj(_pdf_flate_stream("\n".join(ops).encode("ascii")))
            res_dict = f"<< /Font << /F1 {mapped_font_id} 0 R /F2 {unmappable_font_id} 0 R >> >>"

        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources {res_dict} /Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    objects[root_id] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")
    return _assemble_pdf(objects, root_id)


_UNICODE_TTF_CANDIDATES: tuple[Path, ...] = (
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    Path("/usr/share/fonts/TTF/DejaVuSans.ttf"),
    Path("/usr/share/fonts/dejavu/DejaVuSans.ttf"),
    Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
    Path("/usr/share/fonts/liberation/LiberationSans-Regular.ttf"),
    Path("/usr/share/fonts/noto/NotoSans-Regular.ttf"),
    Path("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"),
    Path("/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf"),
)


def _register_reportlab_unicode_font(
    optional_importer: Callable[[str], Any] | None = None,
    font_path: Path | None = None,
) -> str:
    pdfmetrics = _import_optional("reportlab.pdfbase.pdfmetrics", "reportlab", optional_importer)
    ttfonts = _import_optional("reportlab.pdfbase.ttfonts", "reportlab", optional_importer)
    candidates = ([font_path] if font_path is not None else []) + list(_UNICODE_TTF_CANDIDATES)
    chosen = next((p for p in candidates if p is not None and p.is_file()), None)
    if chosen is None:
        raise MissingToolError(
            "reportlab-unicode-ttf",
            "No Unicode TrueType font (DejaVuSans/LiberationSans/NotoSans) found for ReportLab",
        )
    font_name = "UnicodeSans"
    pdfmetrics.registerFont(ttfonts.TTFont(font_name, str(chosen)))
    return font_name


def build_pdf_fast_real(
    lines: list[str],
    *,
    optional_importer: Callable[[str], Any] | None = None,
    font_path: Path | None = None,
) -> bytes:
    rl_canvas = _import_optional("reportlab.pdfgen.canvas", "reportlab", optional_importer)
    font_name = _register_reportlab_unicode_font(optional_importer, font_path=font_path)
    buf = io.BytesIO()
    c = rl_canvas.Canvas(buf)
    c.setFont(font_name, 10)
    y = 780
    for raw in lines:
        for sub in raw.split("\n"):
            if y < 40:
                c.showPage()
                c.setFont(font_name, 10)
                y = 780
            c.drawString(40, y, sub)
            y -= 14
    c.save()
    return buf.getvalue()


def build_pdf_complex_real(
    lines: list[str],
    *,
    optional_importer: Callable[[str], Any] | None = None,
    font_path: Path | None = None,
) -> bytes:
    rl_canvas = _import_optional("reportlab.pdfgen.canvas", "reportlab", optional_importer)
    font_name = _register_reportlab_unicode_font(optional_importer, font_path=font_path)
    buf = io.BytesIO()
    c = rl_canvas.Canvas(buf)

    def _begin_rotated_page() -> None:
        c.saveState()
        c.setFont(font_name, 10)
        c.translate(100, 420)
        c.rotate(45)

    _begin_rotated_page()
    y = 0
    for raw in lines:
        for sub in raw.split("\n"):
            if y < -340:
                c.restoreState()
                c.showPage()
                _begin_rotated_page()
                y = 0
            c.drawString(0, y, sub)
            y -= 14
    c.restoreState()
    c.save()
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Minimal 5x7 raster bitmap renderer -> PNG, TIFF, and PDF Scanned Image XObject
# ---------------------------------------------------------------------------

_FONT_5X7: dict[str, tuple[int, ...]] = {
    " ": (0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
    "-": (0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00),
    ".": (0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C),
    ":": (0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00),
    "/": (0x01, 0x02, 0x04, 0x08, 0x10, 0x00, 0x00),
    "@": (0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E),
    "0": (0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E),
    "1": (0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "2": (0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F),
    "3": (0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E),
    "4": (0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02),
    "5": (0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E),
    "6": (0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E),
    "7": (0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08),
    "8": (0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E),
    "9": (0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C),
}


def _glyph_rows(ch: str) -> tuple[int, ...]:
    up = ch.upper()
    if up in _FONT_5X7:
        return _FONT_5X7[up]
    code = ord(ch) & 0x1F
    return (0x1F, 0x11, 0x10 | (code & 0x0E), 0x11, 0x10 | ((code >> 1) & 0x0E), 0x11, 0x1F)


def _render_rgb_bitmap(lines: list[str], *, max_lines: int = 16, max_cols: int = 48) -> tuple[int, int, bytes]:
    clipped = [line.replace("\n", " ")[:max_cols] for line in lines[:max_lines]] or ["EMPTY"]
    width = max(64, max(len(line) for line in clipped) * 6 + 8)
    height = max(32, len(clipped) * 10 + 8)
    row_stride = width * 3
    buf = bytearray([255] * (row_stride * height))

    for l_idx, line in enumerate(clipped):
        y0 = 4 + l_idx * 10
        for c_idx, ch in enumerate(line):
            x0 = 4 + c_idx * 6
            rows = _glyph_rows(ch)
            for ry, bits in enumerate(rows):
                py = y0 + ry
                if py >= height:
                    break
                row_base = py * row_stride
                for rx in range(5):
                    if bits & (1 << (4 - rx)):
                        px = x0 + rx
                        if px < width:
                            off = row_base + px * 3
                            buf[off] = 20
                            buf[off + 1] = 20
                            buf[off + 2] = 20
    return width, height, bytes(buf)


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def build_png_stdlib(lines: list[str]) -> bytes:
    width, height, rgb = _render_rgb_bitmap(lines)
    stride = width * 3
    raw_scanlines = bytearray()
    for y in range(height):
        raw_scanlines.append(0)  # Filter type 0 (None)
        raw_scanlines.extend(rgb[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_scanlines), level=6)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


def build_tiff_stdlib(lines: list[str]) -> bytes:
    width, height, rgb = _render_rgb_bitmap(lines)
    # Little-endian TIFF: 8-byte header, pixel strip, BitsPerSample (3x u16), IFD at end
    header = b"II" + struct.pack("<HI", 42, 0)
    pixel_offset = len(header)
    bps_offset = pixel_offset + len(rgb)
    bps_data = struct.pack("<HHH", 8, 8, 8)
    ifd_offset = bps_offset + len(bps_data)

    entries = [
        (256, 4, 1, width),          # ImageWidth
        (257, 4, 1, height),         # ImageLength
        (258, 3, 3, bps_offset),     # BitsPerSample
        (259, 3, 1, 1),              # Compression = None
        (262, 3, 1, 2),              # PhotometricInterpretation = RGB
        (273, 4, 1, pixel_offset),   # StripOffsets
        (277, 3, 1, 3),              # SamplesPerPixel = 3
        (278, 4, 1, height),         # RowsPerStrip
        (279, 4, 1, len(rgb)),       # StripByteCounts
    ]
    ifd = bytearray(struct.pack("<H", len(entries)))
    for tag, typ, count, val in entries:
        ifd.extend(struct.pack("<HHII", tag, typ, count, val))
    ifd.extend(struct.pack("<I", 0))  # Next IFD = 0

    out = bytearray(b"II" + struct.pack("<HI", 42, ifd_offset))
    out.extend(rgb)
    out.extend(bps_data)
    out.extend(ifd)
    return bytes(out)


def build_image_real(
    lines: list[str],
    fmt: str,
    *,
    optional_importer: Callable[[str], Any] | None = None,
) -> bytes:
    pil_img = _import_optional("PIL.Image", "Pillow", optional_importer)
    pil_draw = _import_optional("PIL.ImageDraw", "Pillow", optional_importer)
    img = pil_img.new("RGB", (800, 600), color=(255, 255, 255))
    draw = pil_draw.Draw(img)
    y = 20
    for line in lines[:30]:
        draw.text((20, y), line.replace("\n", " "), fill=(0, 0, 0))
        y += 18
    buf = io.BytesIO()
    img.save(buf, format=fmt.upper())
    return buf.getvalue()


def build_pdf_scanned_stdlib(lines: list[str]) -> bytes:
    """Build a raster-only scanned PDF with an RGB `/Image` XObject and no `/Font` text."""
    width, height, rgb = _render_rgb_bitmap(lines)
    objects: dict[int, bytes] = {}
    root_id = 1
    pages_id = 2
    img_id = 3
    content_id = 4
    page_id = 5

    objects[img_id] = _pdf_flate_stream(
        rgb,
        extra_dict=f"/Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceRGB /BitsPerComponent 8",
    )
    draw_ops = f"q\n{width * 2} 0 0 {height * 2} 40 200 cm\n/Im1 Do\nQ\n".encode("ascii")
    objects[content_id] = _pdf_flate_stream(draw_ops)
    objects[page_id] = (
        f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
        f"/Resources << /XObject << /Im1 {img_id} 0 R >> >> /Contents {content_id} 0 R >>"
    ).encode("ascii")
    objects[pages_id] = f"<< /Type /Pages /Kids [{page_id} 0 R] /Count 1 >>".encode("ascii")
    objects[root_id] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")
    return _assemble_pdf(objects, root_id)


def build_pdf_scanned_real(
    lines: list[str],
    *,
    optional_importer: Callable[[str], Any] | None = None,
) -> bytes:
    rl_canvas = _import_optional("reportlab.pdfgen.canvas", "reportlab", optional_importer)
    rl_utils = _import_optional("reportlab.lib.utils", "reportlab", optional_importer)
    png_bytes = build_image_real(lines, "PNG", optional_importer=optional_importer)
    buf = io.BytesIO()
    c = rl_canvas.Canvas(buf)
    c.drawImage(rl_utils.ImageReader(io.BytesIO(png_bytes)), 40, 180, width=500, height=375)
    c.save()
    return buf.getvalue()


# ---------------------------------------------------------------------------
# EML, MBOX, RTF, EPUB, SQLite, Parquet, OLE2, and External CLI builders
# ---------------------------------------------------------------------------


def build_eml_stdlib(
    subject: str,
    plain_text: str,
    html_bytes: bytes,
    attachment_name: str,
    attachment_bytes: bytes,
) -> bytes:
    """Build a deterministic MIME multipart `.eml` with QP, base64, and attachment."""
    msg = EmailMessage()
    msg["From"] = "sender@corp.example.org"
    msg["To"] = "archive@corp.example.org"
    msg["Subject"] = subject
    msg["Date"] = "Wed, 01 Jan 2025 00:00:00 +0000"
    msg["Message-ID"] = "<synth-v2-001@corp.example.org>"
    msg.set_content(plain_text, subtype="plain", charset="utf-8", cte="quoted-printable")
    msg.add_alternative(html_bytes.decode("utf-8"), subtype="html", charset="utf-8", cte="base64")
    msg.add_attachment(attachment_bytes, maintype="text", subtype="plain", filename=attachment_name)
    # Force deterministic boundaries
    for idx, part in enumerate(msg.walk()):
        if part.is_multipart():
            part.set_boundary(f"==angryscan_v2_mime_{idx:02d}==")
    return msg.as_bytes()


def build_mbox_stdlib(messages: list[bytes]) -> bytes:
    chunks: list[bytes] = []
    for idx, raw_eml in enumerate(messages):
        chunks.append(f"From sender{idx}@corp.example.org Wed Jan  1 00:00:0{idx % 10} 2025\n".encode("ascii"))
        escaped_lines: list[bytes] = []
        for line in raw_eml.splitlines(keepends=True):
            if line.startswith(b"From "):
                escaped_lines.append(b">" + line)
            else:
                escaped_lines.append(line)
        chunks.extend(escaped_lines)
        if not raw_eml.endswith(b"\n"):
            chunks.append(b"\n")
        chunks.append(b"\n")
    return b"".join(chunks)


def _encode_rtf_text(text: str) -> str:
    out: list[str] = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == "{":
            out.append("\\{")
        elif ch == "}":
            out.append("\\}")
        elif ch == "\n":
            out.append("\\par\n")
        elif ch == "\t":
            out.append("\\tab ")
        elif ord(ch) < 128:
            out.append(ch)
        else:
            try:
                cp_bytes = ch.encode("cp1251")
                for b in cp_bytes:
                    out.append(f"\\'{b:02x}")
            except UnicodeEncodeError:
                code = ord(ch)
                signed = code if code < 32768 else code - 65536
                out.append(f"\\u{signed}?")
    return "".join(out)


def build_rtf_stdlib(paragraphs: list[str]) -> bytes:
    """Build an RTF 1.5 document encoding Cyrillic as CP1251 `\\'xx` hex escapes."""
    body = "\\par\n".join(_encode_rtf_text(p) for p in paragraphs)
    rtf = (
        "{\\rtf1\\ansi\\ansicpg1251\\deff0"
        "{\\fonttbl{\\f0\\fnil\\fcharset204 Arial;}}\n"
        "\\fs22 "
        f"{body}\\par\n"
        "}"
    )
    return rtf.encode("ascii")


def build_epub_stdlib(title: str, paragraphs: list[str], table_rows: list[list[str]] | None = None) -> bytes:
    mime = b"application/epub+zip"
    container_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
        b'<rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>'
        b"</container>"
    )
    opf_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">'
        f'<metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>{xml_escape(title)}</dc:title></metadata>'
        '<manifest><item id="ch1" href="chapter1.xhtml" media-type="application/xhtml+xml"/></manifest>'
        '<spine><itemref idref="ch1"/></spine></package>'
    ).encode("utf-8")
    p_html = "".join(f"<p>{html.escape(p)}</p>\n" for p in paragraphs)
    tbl_html = ""
    if table_rows:
        trs = "".join(
            "<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in row) + "</tr>\n"
            for row in table_rows
        )
        tbl_html = f"<table>\n{trs}</table>\n"
    chapter = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<html xmlns="http://www.w3.org/1999/xhtml"><head><title>'
        f"{html.escape(title)}</title></head><body>\n{p_html}{tbl_html}</body></html>\n"
    ).encode("utf-8")
    return build_zip_bytes([
        ("mimetype", mime, zipfile.ZIP_STORED),
        ("META-INF/container.xml", container_xml, zipfile.ZIP_DEFLATED),
        ("OEBPS/content.opf", opf_xml, zipfile.ZIP_DEFLATED),
        ("OEBPS/chapter1.xhtml", chapter, zipfile.ZIP_DEFLATED),
    ])


def build_sqlite_stdlib(
    headers: list[str] | None,
    rows: list[list[str]],
    *,
    table_name: str = "records",
) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "data.sqlite"
        conn = sqlite3.connect(db_path)
        try:
            num_cols = max((len(r) for r in rows), default=1)
            if headers is not None and len(headers) >= num_cols:
                cols = [
                    "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in h) or f"c{idx}"
                    for idx, h in enumerate(headers[:num_cols])
                ]
            else:
                cols = [f"c{idx}" for idx in range(num_cols)]
            col_defs = ", ".join(f'"{c}" TEXT' for c in cols)
            conn.execute(f'CREATE TABLE "{table_name}" ({col_defs})')
            placeholders = ", ".join("?" for _ in cols)
            for row in rows:
                padded = list(row[:num_cols]) + [""] * max(0, num_cols - len(row))
                conn.execute(f'INSERT INTO "{table_name}" VALUES ({placeholders})', padded)
            conn.commit()
        finally:
            conn.close()
        return db_path.read_bytes()


def build_parquet_real(
    headers: list[str] | None,
    rows: list[list[str]],
    *,
    optional_importer: Callable[[str], Any] | None = None,
) -> bytes:
    pa = _import_optional("pyarrow", "pyarrow", optional_importer)
    pq = _import_optional("pyarrow.parquet", "pyarrow", optional_importer)
    num_cols = max((len(r) for r in rows), default=1)
    col_names = list(headers[:num_cols]) if (headers is not None and len(headers) >= num_cols) else [f"c{i}" for i in range(num_cols)]
    pydict: dict[str, list[str]] = {name: [] for name in col_names}
    for row in rows:
        for idx, name in enumerate(col_names):
            pydict[name].append(row[idx] if idx < len(row) else "")
    table = pa.Table.from_pydict(pydict)
    buf = pa.BufferOutputStream()
    pq.write_table(table, buf)
    return buf.getvalue().to_pybytes()


def build_ole2_escalation_marker(payload_bytes: bytes) -> bytes:
    """Build a valid unencrypted CFBF v3 + Word97 FIB (`0xA5EC`) + `1Table` `Clx`/`PlcPcd` file.

    - Valid CFBF v3 container (512B sectors, FAT sectors, streams padded >= 4096B to avoid MiniFAT,
      Root Entry + `/WordDocument` + `/1Table` in valid CFBF directory RB-tree order).
    - Minimal valid Word97 FIB (`wIdent = 0xA5EC`, `fWhichTblStm = 1` -> `1Table`, `fcClx`, `lcbClx`)
      and `1Table` with `Clx` (`0x02` + `PlcPcd`) encoding `payload_bytes` (UTF-8 -> UTF-16LE) so
      `ads-extractor-legacy-office` extracts the full document text while `builtin.ole2` still
      escalates unencrypted OLE2 containers.
    """
    sector_size = 512
    mini_cutoff = 4096
    end_of_chain = 0xFFFFFFFE
    free_sect = 0xFFFFFFFF
    fat_sect = 0xFFFFFFFD
    no_stream = 0xFFFFFFFF

    text = payload_bytes.decode("utf-8", errors="replace")
    text_utf16 = text.encode("utf-16-le")
    char_count = len(text_utf16) // 2
    text_offset = 512  # FIB occupies bytes 0..512

    # Build 1Table Clx (0x02 Pcdt + lcb + PlcPcd with 1 UTF-16LE piece)
    if char_count > 0:
        # PlcPcd: 2 CPs (8 bytes) + 1 Pcd (8 bytes) = 16 bytes
        plc_pcd = struct.pack("<IIHIH", 0, char_count, 0, text_offset, 0)
        clx_bytes = b"\x02" + struct.pack("<I", len(plc_pcd)) + plc_pcd
    else:
        clx_bytes = b""

    # Build WordDocument stream (FIB + UTF-16LE text, padded >= 4096 bytes)
    fib = bytearray(text_offset)
    struct.pack_into("<H", fib, 0, 0xA5EC)  # wIdent = Word97
    struct.pack_into("<H", fib, 2, 0x00C1)  # nFib = Word97
    struct.pack_into("<H", fib, 10, 0x0200)  # flags: fWhichTblStm=1 (1Table), fEncrypted=0
    struct.pack_into("<I", fib, 0x01A2, 0)  # fcClx = 0
    struct.pack_into("<I", fib, 0x01A6, len(clx_bytes))  # lcbClx

    word_raw = bytes(fib) + text_utf16
    word_stream_len = max(len(word_raw), mini_cutoff)
    word_padded_len = ((word_stream_len + sector_size - 1) // sector_size) * sector_size
    word_sectors_data = word_raw + (b"\x00" * (word_padded_len - len(word_raw)))
    word_sector_count = word_padded_len // sector_size

    table_stream_len = max(len(clx_bytes), mini_cutoff)
    table_padded_len = ((table_stream_len + sector_size - 1) // sector_size) * sector_size
    table_sectors_data = clx_bytes + (b"\x00" * (table_padded_len - len(clx_bytes)))
    table_sector_count = table_padded_len // sector_size

    # Sector allocation:
    # 0: Directory sector
    # 1 .. 1 + word_sector_count - 1: WordDocument
    # table_start .. table_start + table_sector_count - 1: 1Table
    # fat_start .. fat_start + num_fat_sectors - 1: FAT sectors
    dir_sector = 0
    word_start = 1
    table_start = word_start + word_sector_count
    fat_start = table_start + table_sector_count

    entries_per_fat = sector_size // 4  # 128
    num_fat_sectors = 1
    while num_fat_sectors * entries_per_fat < fat_start + num_fat_sectors:
        num_fat_sectors += 1
    if num_fat_sectors > 109:
        raise ValueError(f"OLE2 payload too large for 109 DIFAT header slots ({num_fat_sectors} FAT sectors)")

    # Build FAT table
    fat_entries = [free_sect] * (num_fat_sectors * entries_per_fat)
    fat_entries[dir_sector] = end_of_chain
    for i in range(word_sector_count):
        s = word_start + i
        fat_entries[s] = (s + 1) if (i + 1 < word_sector_count) else end_of_chain
    for i in range(table_sector_count):
        s = table_start + i
        fat_entries[s] = (s + 1) if (i + 1 < table_sector_count) else end_of_chain
    for i in range(num_fat_sectors):
        fat_entries[fat_start + i] = fat_sect
    fat_bytes = struct.pack(f"<{len(fat_entries)}I", *fat_entries)

    # 512-byte CFBF v3 Header
    hdr = bytearray(sector_size)
    hdr[0:8] = OLE2_MAGIC
    struct.pack_into("<HHHH", hdr, 24, 0x003E, 0x0003, 0xFFFE, 0x0009)  # minor, major=3, LE, sector_shift=9
    struct.pack_into("<H", hdr, 32, 0x0006)  # mini_sector_shift=6
    # 44..76: num_fat, first_dir, tx_sig, mini_cutoff, first_mini_fat, num_mini_fat, first_difat, num_difat
    struct.pack_into(
        "<IIIIIIII",
        hdr,
        44,
        num_fat_sectors,
        dir_sector,
        0,
        mini_cutoff,
        end_of_chain,
        0,
        end_of_chain,
        0,
    )
    difat = [fat_start + i for i in range(num_fat_sectors)] + [free_sect] * (109 - num_fat_sectors)
    struct.pack_into("<109I", hdr, 76, *difat)

    # Sector 0 (Directory sector):
    # Entry 0: Root Entry (child=1)
    # Entry 1: WordDocument (left=2 "1Table", right=NOSTREAM) -> CFBF order: len("1Table") < len("WordDocument")
    # Entry 2: 1Table (leaf)
    dir_sec = bytearray(sector_size)

    def _write_dir_entry(
        slot: int,
        name: str,
        obj_type: int,
        color: int,
        left: int,
        right: int,
        child: int,
        start_sec: int,
        size: int,
    ) -> None:
        base = slot * 128
        name_utf16 = (name + "\x00").encode("utf-16-le")
        dir_sec[base : base + len(name_utf16)] = name_utf16
        struct.pack_into("<H", dir_sec, base + 64, len(name_utf16))
        dir_sec[base + 66] = obj_type
        dir_sec[base + 67] = color
        struct.pack_into("<III", dir_sec, base + 68, left, right, child)
        struct.pack_into("<II", dir_sec, base + 116, start_sec, size)

    _write_dir_entry(0, "Root Entry", 5, 1, no_stream, no_stream, 1, end_of_chain, 0)
    _write_dir_entry(1, "WordDocument", 2, 1, 2, no_stream, no_stream, word_start, word_stream_len)
    _write_dir_entry(2, "1Table", 2, 0, no_stream, no_stream, no_stream, table_start, table_stream_len)

    return bytes(hdr) + bytes(dir_sec) + word_sectors_data + table_sectors_data + fat_bytes


def build_external_cli_bytes(
    fmt: str,
    inner_name: str,
    inner_bytes: bytes,
    *,
    tool_finder: Callable[[str], str | None] | None = None,
) -> bytes:
    """Generate `rar`, `doc`, `xls`, `ppt` via external CLI or raise `MissingToolError`."""
    finder = tool_finder or shutil.which
    cli_map = {"rar": "rar", "doc": "soffice", "xls": "soffice", "ppt": "soffice"}
    if fmt not in cli_map:
        raise ValueError(f"Unsupported external CLI format: {fmt}")
    cli_name = cli_map[fmt]
    cli_path = finder(cli_name)
    if not cli_path:
        raise MissingToolError(cli_name, f"External CLI {cli_name!r} not found in PATH")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        src_path = tmp_dir / inner_name
        src_path.write_bytes(inner_bytes)
        if fmt == "rar":
            out_path = tmp_dir / "out.rar"
            subprocess.run([cli_path, "a", "-ep", str(out_path), str(src_path)], check=True, capture_output=True)
            return out_path.read_bytes()
        # doc / xls / ppt via LibreOffice soffice
        subprocess.run(
            [cli_path, "--headless", "--convert-to", fmt, "--outdir", str(tmp_dir), str(src_path)],
            check=True,
            capture_output=True,
        )
        out_path = tmp_dir / f"{src_path.stem}.{fmt}"
        return out_path.read_bytes()
