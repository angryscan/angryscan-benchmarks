"""Deterministic multi-format synthetic document generator (14 formats, 84 files + manifest.jsonl)."""

from __future__ import annotations

import argparse
import csv
import html
import io
import json
import random
import zipfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

try:
    from ._synth import gen_value
except ImportError:
    from _synth import gen_value

FORMATS: tuple[str, ...] = (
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

FIXED_ZIP_TIME: tuple[int, int, int, int, int, int] = (2025, 1, 1, 0, 0, 0)

# Detector pairs with clear context / column semantics for document evaluation
_RU_ENTITIES: tuple[tuple[str, str, str], ...] = (
    ("ru.inn.10", "ИНН организации", "inn"),
    ("ru.inn.12", "ИНН физлица", "inn_fl"),
    ("ru.snils", "СНИЛС", "snils"),
    ("ru.ogrn", "ОГРН", "ogrn"),
    ("ru.ogrnip", "ОГРНИП", "ogrnip"),
    ("ru.phone", "Телефон", "phone"),
    ("ru.full_name", "ФИО клиента", "fio"),
    ("ru.address", "Адрес регистрации", "address"),
    ("ru.bank_account", "Лицевой счёт", "bank_account"),
    ("ru.passport", "Паспорт", "passport"),
    ("ru.oms", "Полис ОМС", "oms"),
    ("ru.cadastral", "Кадастровый номер", "cadastral"),
)

_EN_ENTITIES: tuple[tuple[str, str, str], ...] = (
    ("pii.email", "Contact email", "email"),
    ("card.pan", "Payment card", "pan"),
    ("finance.iban", "IBAN", "iban"),
    ("finance.lei", "LEI", "lei"),
    ("us.ssn", "SSN", "ssn"),
    ("us.npi", "National Provider NPI", "npi"),
    ("us.rtn", "ABA Routing", "routing_number"),
    ("us.phone", "Phone", "phone_number"),
    ("net.ipv4", "Server IP", "client_ip"),
    ("secret.github_pat", "GITHUB_TOKEN", "github_token"),
    ("secret.stripe_key", "STRIPE_SECRET", "stripe_key"),
    ("crypto.wallet.eth", "Ethereum wallet", "eth_address"),
)


def _zip_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
    """Build a deterministic ZIP archive with fixed timestamps and permissions."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data, method in entries:
            zi = zipfile.ZipInfo(filename=name, date_time=FIXED_ZIP_TIME)
            zi.compress_type = method
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data, compress_type=method)
    return buf.getvalue()


def _split_for_docx_runs(text: str) -> str:
    """Split text across multiple <w:r><w:t> runs to exercise run reassembly."""
    mid = max(1, len(text) // 2)
    p1 = xml_escape(text[:mid])
    p2 = xml_escape(text[mid:])
    return (
        f'<w:r><w:t xml:space="preserve">{p1}</w:t></w:r>'
        f'<w:r><w:t xml:space="preserve">{p2}</w:t></w:r>'
    )


def _build_docx(paragraphs: list[str], table_rows: list[tuple[str, str]], header: str, footer: str) -> bytes:
    body_parts = [f"<w:p>{_split_for_docx_runs(p)}</w:p>" for p in paragraphs]
    if table_rows:
        tr_xml = []
        for k, v in table_rows:
            tr_xml.append(
                "<w:tr>"
                f"<w:tc><w:p><w:r><w:t>{xml_escape(k)}</w:t></w:r></w:p></w:tc>"
                f"<w:tc><w:p>{_split_for_docx_runs(v)}</w:p></w:tc>"
                "</w:tr>"
            )
        body_parts.append("<w:tbl>" + "".join(tr_xml) + "</w:tbl>")

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(body_parts)}</w:body>"
        "</w:document>"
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
    return _zip_bytes([
        ("[Content_Types].xml", ct_xml, zipfile.ZIP_DEFLATED),
        ("_rels/.rels", rels_xml, zipfile.ZIP_DEFLATED),
        ("word/document.xml", doc_xml, zipfile.ZIP_DEFLATED),
        ("word/header1.xml", hdr_xml, zipfile.ZIP_DEFLATED),
        ("word/footer1.xml", ftr_xml, zipfile.ZIP_DEFLATED),
    ])


def _build_xlsx(sheet1_rows: list[list[str]], sheet2_rows: list[list[str]]) -> bytes:
    shared: list[str] = []
    idx_map: dict[str, int] = {}

    def intern(s: str) -> int:
        if s not in idx_map:
            idx_map[s] = len(shared)
            shared.append(s)
        return idx_map[s]

    def build_sheet(rows: list[list[str]], use_shared: bool) -> bytes:
        row_xml = []
        for r_idx, row in enumerate(rows, start=1):
            cells = []
            for c_idx, val in enumerate(row):
                col_letter = chr(ord("A") + c_idx)
                ref = f"{col_letter}{r_idx}"
                if use_shared:
                    si = intern(val)
                    cells.append(f'<c r="{ref}" t="s"><v>{si}</v></c>')
                else:
                    cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{xml_escape(val)}</t></is></c>')
            row_xml.append(f'<row r="{r_idx}">{"".join(cells)}</row>')
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData>{"".join(row_xml)}</sheetData></worksheet>'
        ).encode("utf-8")

    s1_bytes = build_sheet(sheet1_rows, use_shared=True)
    s2_bytes = build_sheet(sheet2_rows, use_shared=False)

    si_xml = []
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
    return _zip_bytes([
        ("[Content_Types].xml", b"<Types/>", zipfile.ZIP_DEFLATED),
        ("xl/workbook.xml", wb_bytes, zipfile.ZIP_DEFLATED),
        ("xl/_rels/workbook.xml.rels", rels_bytes, zipfile.ZIP_DEFLATED),
        ("xl/sharedStrings.xml", sst_bytes, zipfile.ZIP_DEFLATED),
        ("xl/worksheets/sheet1.xml", s1_bytes, zipfile.ZIP_DEFLATED),
        ("xl/worksheets/sheet2.xml", s2_bytes, zipfile.ZIP_DEFLATED),
    ])


def _build_ods(sheet1_rows: list[list[str]], sheet2_rows: list[list[str]]) -> bytes:
    mime = b"application/vnd.oasis.opendocument.spreadsheet"

    def table_xml(name: str, rows: list[list[str]]) -> str:
        r_xml = []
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
    return _zip_bytes([
        ("mimetype", mime, zipfile.ZIP_STORED),
        ("META-INF/manifest.xml", manifest, zipfile.ZIP_DEFLATED),
        ("content.xml", content, zipfile.ZIP_DEFLATED),
    ])


def _build_odt(paragraphs: list[str], table_rows: list[tuple[str, str]], header: str) -> bytes:
    mime = b"application/vnd.oasis.opendocument.text"
    p_xml = "".join(f"<text:p>{xml_escape(p)}</text:p>" for p in paragraphs)
    tbl_xml = ""
    if table_rows:
        rows_xml = "".join(
            "<table:table-row>"
            f"<table:table-cell><text:p>{xml_escape(k)}</text:p></table:table-cell>"
            f"<table:table-cell><text:p>{xml_escape(v)}</text:p></table:table-cell>"
            "</table:table-row>"
            for k, v in table_rows
        )
        tbl_xml = f'<table:table table:name="Details">{rows_xml}</table:table>'

    content = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        f"<office:body><office:text><text:h>Synthetic Document</text:h>{p_xml}{tbl_xml}</office:text></office:body>"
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
    return _zip_bytes([
        ("mimetype", mime, zipfile.ZIP_STORED),
        ("META-INF/manifest.xml", manifest, zipfile.ZIP_DEFLATED),
        ("content.xml", content, zipfile.ZIP_DEFLATED),
        ("styles.xml", styles, zipfile.ZIP_DEFLATED),
    ])


def _pdf_stream_obj(raw: bytes) -> bytes:
    comp = zlib.compress(raw, level=6)
    return f"<< /Filter /FlateDecode /Length {len(comp)} >>\nstream\n".encode("ascii") + comp + b"\nendstream"


def _build_pdf(pages_lines: list[list[str]]) -> bytes:
    """Build a valid PDF 1.4 with Type0 Identity-H + /ToUnicode CMap supporting UTF-8/Cyrillic."""
    # Map every character used across all pages into 16-bit glyph codes starting at 0x0001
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
    # Chunk into bfchar blocks of at most 100 entries
    for start in range(0, len(glyph_map), 100):
        chunk = glyph_map[start:start + 100]
        cmap_lines.append(f"{len(chunk)} beginbfchar")
        for code, ch in chunk:
            u16hex = ch.encode("utf-16-be").hex().upper()
            cmap_lines.append(f"<{code:04X}> <{u16hex}>")
        cmap_lines.append("endbfchar")
    cmap_lines.extend(["endcmap", "CMapName currentdict /CMap defineresource pop", "end", "end"])
    cmap_bytes = ("\n".join(cmap_lines) + "\n").encode("ascii")

    objects: dict[int, bytes] = {}
    next_id = 1

    def add_obj(body: bytes) -> int:
        nonlocal next_id
        oid = next_id
        next_id += 1
        objects[oid] = body
        return oid

    root_id = add_obj(b"")  # placeholder
    pages_id = add_obj(b"")  # placeholder
    tounicode_id = add_obj(_pdf_stream_obj(cmap_bytes))
    cid_font_id = add_obj(b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /DejaVuSans >>")
    font_id = add_obj(
        f"<< /Type /Font /Subtype /Type0 /BaseFont /DejaVuSans /Encoding /Identity-H "
        f"/DescendantFonts [{cid_font_id} 0 R] /ToUnicode {tounicode_id} 0 R >>".encode("ascii")
    )

    page_ids: list[int] = []
    for lines in pages_lines:
        ops = ["BT", "/F1 11 Tf", "50 760 Td"]
        for i, line in enumerate(lines):
            if i > 0:
                ops.append("0 -16 Td")
            hex_codes = "".join(f"{char_to_code[ch]:04X}" for ch in line)
            ops.append(f"<{hex_codes}> Tj")
        ops.append("ET")
        content_id = add_obj(_pdf_stream_obj("\n".join(ops).encode("ascii")))
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode("ascii")
    objects[root_id] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for oid in sorted(objects):
        offsets[oid] = len(out)
        out.extend(f"{oid} 0 obj\n".encode("ascii"))
        out.extend(objects[oid])
        out.extend(b"\nendobj\n")

    xref_off = len(out)
    size = next_id
    out.extend(f"xref\n0 {size}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for oid in range(1, size):
        out.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {size} /Root {root_id} 0 R >>\nstartxref\n{xref_off}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _sample_entities(rng: random.Random, doc_idx: int) -> tuple[list[tuple[str, str, str, str]], list[str]]:
    """Return list of (detector_key, ru_or_en_label, col_name, value) and negative traps."""
    if doc_idx == 5:
        # Clean / negative-trap document (0 expected entities)
        traps = [
            f"price={rng.randint(1200, 9900)}.50",
            f"ts={rng.randint(1700000000, 1769999999)}",
            f"version=v{rng.randint(1, 5)}.{rng.randint(0, 9)}.{rng.randint(10, 99)}",
            "password=changeme",
        ]
        return [], traps

    entities: list[tuple[str, str, str, str]] = []
    ru_pick = _RU_ENTITIES[doc_idx % len(_RU_ENTITIES)]
    en_pick = _EN_ENTITIES[doc_idx % len(_EN_ENTITIES)]
    ru_extra = _RU_ENTITIES[(doc_idx + 3) % len(_RU_ENTITIES)]
    en_extra = _EN_ENTITIES[(doc_idx + 4) % len(_EN_ENTITIES)]

    picks = [ru_pick, en_pick]
    if doc_idx in (2, 4):
        picks.extend([ru_extra, en_extra])
    for det, label, col in picks:
        entities.append((det, label, col, gen_value(rng, det)))

    traps = [
        f"amount={rng.randint(2500, 85000)}.00",
        f"sku=SKU-{rng.randint(100000, 999999)}",
        f"release=v{rng.randint(2, 7)}.{rng.randint(1, 9)}.{rng.randint(10, 99)}",
    ]
    return entities, traps


def _render_document(
    fmt: str,
    doc_idx: int,
    entities: list[tuple[str, str, str, str]],
    traps: list[str],
    rng: random.Random,
) -> bytes:
    lines = [f"{label}: {val}" for _, label, _, val in entities]
    trap_lines = [f"Telemetry note ({t})" for t in traps]
    if not lines:
        lines = ["Отчёт склада: плановая сверка остатков без персональных данных."]

    if fmt == "txt":
        return ("\n".join(lines + trap_lines) + "\n").encode("utf-8")

    if fmt in ("csv", "tsv"):
        delim = "," if fmt == "csv" else "\t"
        buf = io.StringIO()
        writer = csv.writer(buf, delimiter=delim, lineterminator="\n")
        headers = [col for _, _, col, _ in entities] + ["price", "ts", "sku"]
        row_vals = [val for _, _, _, val in entities] + [
            f"{rng.randint(1500, 9500)}.50",
            str(rng.randint(1700000000, 1769999999)),
            f"SKU-{rng.randint(100000, 999999)}",
        ]
        writer.writerow(headers)
        writer.writerow(row_vals)
        return buf.getvalue().encode("utf-8")

    if fmt == "json":
        obj: dict[str, Any] = {col: val for _, _, col, val in entities}
        obj["metadata"] = {"price": f"{rng.randint(1500, 9500)}.50", "ts": rng.randint(1700000000, 1769999999)}
        return (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    if fmt == "jsonl":
        records = [{col: val, "sku": f"SKU-{i + 1000}"} for i, (_, _, col, val) in enumerate(entities)]
        if not records:
            records = [{"sku": f"SKU-{rng.randint(100000, 999999)}", "price": f"{rng.randint(1200, 9900)}.50"}]
        return "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records).encode("utf-8")

    if fmt == "yaml":
        y_lines = ["record:"]
        for _, _, col, val in entities:
            safe_v = val.replace('"', '\\"')
            y_lines.append(f'  {col}: "{safe_v}"')
        y_lines.append(f'  price: "{rng.randint(1200, 9900)}.50"')
        y_lines.append(f'  version: "v{rng.randint(1, 5)}.{rng.randint(0, 9)}.12"')
        return ("\n".join(y_lines) + "\n").encode("utf-8")

    if fmt == "xml":
        items = "".join(f"  <{col}>{xml_escape(val)}</{col}>\n" for _, _, col, val in entities)
        meta = f"  <price>{rng.randint(1200, 9900)}.50</price>\n  <sku>SKU-{rng.randint(10000, 99999)}</sku>\n"
        return f'<?xml version="1.0" encoding="UTF-8"?>\n<document>\n{items}{meta}</document>\n'.encode("utf-8")

    if fmt == "html":
        rows = "".join(
            f"<tr><th>{html.escape(label)}</th><td>{html.escape(val)}</td></tr>"
            for _, label, _, val in entities
        )
        trap_p = "".join(f"<p>{html.escape(t)}</p>" for t in trap_lines)
        return (
            "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Synthetic Doc</title></head>"
            f"<body><h1>Report</h1><table>{rows}</table>{trap_p}</body></html>\n"
        ).encode("utf-8")

    if fmt == "docx":
        paras = [lines[0]] if lines else []
        tbl = [(label, val) for _, label, _, val in entities[1:]]
        hdr = f"Synthetic Header doc_{doc_idx:02d}"
        ftr = trap_lines[0] if trap_lines else "Footer"
        return _build_docx(paras + trap_lines, tbl, hdr, ftr)

    if fmt == "xlsx":
        s1 = [
            [col for _, _, col, _ in entities] + ["цена", "ts"],
            [val for _, _, _, val in entities] + [f"{rng.randint(1200, 9900)}.50", str(rng.randint(1700000000, 1769999999))],
        ]
        s2 = [["sku", "status"], [f"SKU-{rng.randint(10000, 99999)}", "ok"]]
        if not entities:
            s1 = [["цена", "ts", "sku"], ["4500.50", "1735689600", "SKU-100200"]]
        return _build_xlsx(s1, s2)

    if fmt == "ods":
        s1 = [
            [col for _, _, col, _ in entities] + ["сумма", "артикул"],
            [val for _, _, _, val in entities] + [f"{rng.randint(2500, 50000)}.00", f"ART-{rng.randint(1000, 9999)}"],
        ]
        s2 = [["updated", "qty"], ["1735689600", "42"]]
        if not entities:
            s1 = [["сумма", "артикул"], ["9900.00", "ART-4040"]]
        return _build_ods(s1, s2)

    if fmt == "odt":
        paras = [lines[0]] if lines else []
        tbl = [(label, val) for _, label, _, val in entities[1:]]
        return _build_odt(paras + trap_lines, tbl, f"Synthetic ODT #{doc_idx:02d}")

    if fmt == "pdf":
        p1 = lines[:2] + trap_lines[:1]
        p2 = lines[2:] + trap_lines[1:]
        pages = [p1] + ([p2] if p2 else [])
        return _build_pdf(pages)

    if fmt == "zip":
        # Nested archive: inner.zip (with .txt and .json) + outer summary.csv
        half = max(1, len(entities) // 2)
        inner_ent = entities[:half]
        outer_ent = entities[half:]
        inner_txt = ("\n".join(f"{label}: {val}" for _, label, _, val in inner_ent) + "\n").encode("utf-8")
        if not inner_ent:
            inner_txt = b"price=1200.50\nversion=v2.1.0\n"
        inner_json = (json.dumps({"traps": traps}, ensure_ascii=False) + "\n").encode("utf-8")
        inner_zip = _zip_bytes([
            ("nested/notes.txt", inner_txt, zipfile.ZIP_DEFLATED),
            ("nested/meta.json", inner_json, zipfile.ZIP_DEFLATED),
        ])
        csv_buf = io.StringIO()
        cw = csv.writer(csv_buf, lineterminator="\n")
        if outer_ent:
            cw.writerow([col for _, _, col, _ in outer_ent] + ["price"])
            cw.writerow([val for _, _, _, val in outer_ent] + ["2500.50"])
        else:
            cw.writerow(["price", "ts"])
            cw.writerow(["2500.50", "1735689600"])
        return _zip_bytes([
            ("outer_table.csv", csv_buf.getvalue().encode("utf-8"), zipfile.ZIP_DEFLATED),
            ("inner_bundle.zip", inner_zip, zipfile.ZIP_DEFLATED),
        ])

    raise ValueError(f"Unsupported format: {fmt}")


def write_documents(out_root: Path, seed: int = 20250303, docs_per_format: int = 6) -> list[dict[str, Any]]:
    """Generate 14-format synthetic documents and documents/manifest.jsonl."""
    rng = random.Random(seed)
    docs_root = out_root / "documents"
    docs_root.mkdir(parents=True, exist_ok=True)
    manifest: list[dict[str, Any]] = []

    for fmt in FORMATS:
        fmt_dir = docs_root / fmt
        fmt_dir.mkdir(parents=True, exist_ok=True)
        for idx in range(docs_per_format):
            entities, traps = _sample_entities(rng, idx)
            # One high_recall document per format (idx == 4) to exercise both profiles
            profile = "high_recall" if idx == 4 else "balanced"
            payload = _render_document(fmt, idx, entities, traps, rng)
            rel_path = f"{fmt}/doc_{idx + 1:02d}.{fmt}"
            (docs_root / rel_path).write_bytes(payload)

            counts = Counter(det for det, _, _, _ in entities)
            entry = {
                "rel_path": rel_path,
                "format": fmt,
                "profile": profile,
                "expected_counts_by_detector": dict(sorted(counts.items())),
                "expected_values": [
                    {"detector_key": det, "value": val} for det, _, _, val in entities
                ],
                "negative_traps": traps,
            }
            manifest.append(entry)

    manifest_text = "".join(json.dumps(m, ensure_ascii=False) + "\n" for m in manifest)
    (docs_root / "manifest.jsonl").write_text(manifest_text, encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate deterministic multi-format documents + manifest.jsonl.")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent.parent, help="Output root directory")
    parser.add_argument("--seed", type=int, default=20250303, help="PRNG seed")
    parser.add_argument("--per-format", type=int, default=6, help="Documents per format (default 6 => 84 total)")
    args = parser.parse_args()
    manifest = write_documents(args.out, seed=args.seed, docs_per_format=args.per_format)
    print(f"Generated {len(manifest)} documents across {len(FORMATS)} formats under {args.out / 'documents'}")


if __name__ == "__main__":
    main()
