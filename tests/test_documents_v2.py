"""Offline unit tests for FORMAT_REGISTRY and Boundary 2 paired generator (`generators/gen_documents_v2.py`)."""

from __future__ import annotations

import csv
import email
import io
import json
import lzma
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "generators") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "generators"))

from _format_writers import (  # noqa: E402
    OLE2_MAGIC,
    SEVENZ_MAGIC,
    ZSTD_MAGIC,
    MissingToolError,
    build_7z_stdlib,
    build_odp_real,
    build_ole2_escalation_marker,
    build_pdf_complex_real,
    build_pdf_fast_real,
    zstd_compress_rfc8878_raw,
)
from _synth import ALL_103_DETECTORS  # noqa: E402
from _synth_v2 import RUSSIAN_CASES, SURFACE_STRATA  # noqa: E402
from check_splits import (  # noqa: E402
    BUILTIN_V2_FORMATS,
    FUTURE_PLUGIN_OCR_V2_FORMATS,
    OFFICIAL_PLUGIN_V2_FORMATS,
    check_documents_v2,
    check_v2_format_registry,
)
from gen_documents_v2 import (  # noqa: E402
    BUILTIN_EXTRACTOR_IDS,
    FORMAT_REGISTRY,
    VALID_BASELINE_KINDS,
    VALID_GENERATOR_MODES,
    VALID_SUPPORT_TIERS,
    DocumentsV2PathError,
    FormatSpec,
    write_documents_v2,
)

EXPECTED_22_EXTRACTORS: frozenset[str] = frozenset({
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


def _decode_rfc8878_raw_frame(frame: bytes) -> bytes:
    """Pure-stdlib RFC 8878 Raw_Block frame decoder for Python-version-independent testing."""
    assert frame.startswith(ZSTD_MAGIC), "Invalid zstd magic"
    pos = 4
    fhd = frame[pos]
    pos += 1
    fcs_flag = (fhd >> 6) & 0x3
    single_segment = (fhd >> 5) & 0x1
    assert single_segment == 1, "Expected Single_Segment_flag=1"
    if fcs_flag == 0:
        fcs = frame[pos]
        pos += 1
    elif fcs_flag == 1:
        fcs = int.from_bytes(frame[pos : pos + 2], "little") + 256
        pos += 2
    elif fcs_flag == 2:
        fcs = int.from_bytes(frame[pos : pos + 4], "little")
        pos += 4
    else:
        fcs = int.from_bytes(frame[pos : pos + 8], "little")
        pos += 8

    out = bytearray()
    while True:
        hdr = int.from_bytes(frame[pos : pos + 3], "little")
        pos += 3
        last_block = hdr & 1
        block_type = (hdr >> 1) & 0x3
        block_size = hdr >> 3
        assert block_type == 0, f"Expected Raw_Block (0), got {block_type}"
        out.extend(frame[pos : pos + block_size])
        pos += block_size
        if last_block:
            break
    assert pos == len(frame), f"Trailing bytes in frame: {pos} != {len(frame)}"
    assert len(out) == fcs, f"Decoded size {len(out)} != FCS {fcs}"
    return bytes(out)


class FormatRegistryTests(unittest.TestCase):
    def test_registry_covers_22_builtin_extractors_5_encodings_and_3_m3a_tiers(self) -> None:
        self.assertEqual(VALID_SUPPORT_TIERS, frozenset({"builtin", "official_plugins", "future_plugin_ocr"}))
        self.assertEqual(BUILTIN_EXTRACTOR_IDS, EXPECTED_22_EXTRACTORS)
        self.assertEqual(len(BUILTIN_EXTRACTOR_IDS), 22)
        self.assertEqual(check_v2_format_registry(), [])

        self.assertEqual(FORMAT_REGISTRY["ole2"].support_tier, "official_plugins")
        self.assertEqual(FORMAT_REGISTRY["ole2"].extractor_id, "builtin.ole2")
        self.assertEqual(FORMAT_REGISTRY["7z"].support_tier, "builtin")
        self.assertEqual(FORMAT_REGISTRY["7z"].generator_mode, "stdlib_stress")
        self.assertEqual(FORMAT_REGISTRY["7z"].extractor_id, "builtin.sevenz")
        for fmt_id, exp_ext in (
            ("eml", "builtin.eml"),
            ("mbox", "builtin.mbox"),
            ("rtf", "builtin.rtf"),
            ("epub", "builtin.zip"),
        ):
            self.assertEqual(FORMAT_REGISTRY[fmt_id].support_tier, "builtin")
            self.assertEqual(FORMAT_REGISTRY[fmt_id].extractor_id, exp_ext)

        for enc_fmt in ("txt_utf8", "txt_cp1251", "txt_koi8r", "txt_win1252", "txt_utf16"):
            self.assertIn(enc_fmt, FORMAT_REGISTRY)
            self.assertEqual(FORMAT_REGISTRY[enc_fmt].support_tier, "builtin")
            self.assertEqual(FORMAT_REGISTRY[enc_fmt].extractor_id, "builtin.text")

        self.assertTrue(BUILTIN_V2_FORMATS.issubset(FORMAT_REGISTRY.keys()))
        self.assertTrue(OFFICIAL_PLUGIN_V2_FORMATS.issubset(FORMAT_REGISTRY.keys()))
        self.assertTrue(FUTURE_PLUGIN_OCR_V2_FORMATS.issubset(FORMAT_REGISTRY.keys()))
        self.assertIn("ole2", OFFICIAL_PLUGIN_V2_FORMATS)
        self.assertNotIn("ole2", BUILTIN_V2_FORMATS)
        self.assertIn("7z", BUILTIN_V2_FORMATS)

        for fmt_id, spec in FORMAT_REGISTRY.items():
            self.assertIsInstance(spec, FormatSpec)
            self.assertEqual(spec.id, fmt_id)
            self.assertIn(spec.support_tier, VALID_SUPPORT_TIERS)
            self.assertIn(spec.baseline_kind, VALID_BASELINE_KINDS)
            self.assertIn(spec.generator_mode, VALID_GENERATOR_MODES)
            self.assertTrue(len(spec.archetypes) >= 1, msg=fmt_id)
            if spec.support_tier == "builtin":
                self.assertIn(spec.extractor_id, EXPECTED_22_EXTRACTORS)
            if spec.generator_mode == "stdlib_stress":
                self.assertIsNotNone(spec.stdlib_fn, msg=f"{fmt_id} missing stdlib_fn")
            if spec.generator_mode == "real_writer":
                self.assertIsNotNone(spec.real_writer_fn, msg=f"{fmt_id} missing real_writer_fn")


class DocumentsV2GenerationTests(unittest.TestCase):
    def test_stdlib_stress_coverage_archetypes_traps_encodings_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            out1 = Path(tmp1) / "documents_v2"
            out2 = Path(tmp2) / "documents_v2"

            manifest1 = write_documents_v2(
                out1,
                seed=20250303,
                suite="stdlib_stress",
                tool_finder=lambda _name: None,
            )
            manifest2 = write_documents_v2(
                out2,
                seed=20250303,
                suite="stdlib_stress",
                tool_finder=lambda _name: None,
            )

            # 1. Manifest passes check_documents_v2 with 0 errors
            self.assertEqual(check_documents_v2(out1), [])

            # 2. Determinism: manifest.jsonl and all generated files match byte-for-byte
            self.assertEqual(
                (out1 / "manifest.jsonl").read_bytes(),
                (out2 / "manifest.jsonl").read_bytes(),
            )
            for row in manifest1:
                if row["status"] == "generated":
                    rel = row["rel_path"]
                    self.assertEqual(
                        (out1 / rel).read_bytes(),
                        (out2 / rel).read_bytes(),
                        msg=f"Non-deterministic output for {rel}",
                    )

            # 3. 103/103 detector coverage in prose AND in tables, plus 4 surfaces & 6 RU cases
            prose_row = next(
                r for r in manifest1 if r["format"] == "txt_utf8" and r["archetype"] == "prose" and r["variant"] == "main"
            )
            prose_dets = {ev["detector_key"] for ev in prose_row["expected_values"]}
            self.assertEqual(prose_dets, set(ALL_103_DETECTORS))

            prose_surfaces = {ev.get("surface") for ev in prose_row["expected_values"]}
            self.assertEqual(prose_surfaces, set(SURFACE_STRATA))
            prose_cases = {ev.get("case_name") for ev in prose_row["expected_values"] if ev.get("case_name")}
            self.assertEqual(prose_cases, set(RUSSIAN_CASES))

            tbl_wh_row = next(
                r for r in manifest1 if r["format"] == "csv" and r["archetype"] == "tables_with_headers" and r["variant"] == "main"
            )
            tbl_hl_row = next(
                r for r in manifest1 if r["format"] == "csv" and r["archetype"] == "tables_headerless" and r["variant"] == "main"
            )
            self.assertEqual({ev["detector_key"] for ev in tbl_wh_row["expected_values"]}, set(ALL_103_DETECTORS))
            self.assertEqual({ev["detector_key"] for ev in tbl_hl_row["expected_values"]}, set(ALL_103_DETECTORS))

            # auth.password_combo produces synchronous double span (pii.email + auth.password_combo [val_start, val_end))
            self.assertEqual(prose_row["expected_counts_by_detector"]["auth.password_combo"], 1)
            self.assertGreaterEqual(prose_row["expected_counts_by_detector"]["pii.email"], 2)
            prose_combo_ev = next(ev for ev in prose_row["expected_values"] if ev["detector_key"] == "auth.password_combo")
            self.assertNotIn("@synth.example.org", prose_combo_ev["value"])
            self.assertNotIn(":", prose_combo_ev["value"])
            self.assertNotIn(";", prose_combo_ev["value"])
            self.assertGreaterEqual(tbl_wh_row["expected_counts_by_detector"]["pii.email"], 2)
            self.assertGreaterEqual(tbl_hl_row["expected_counts_by_detector"]["pii.email"], 2)
            wh_records = [
                json.loads(line)
                for line in (out1 / tbl_wh_row["baseline_rel_path"]).read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            combo_rec = next(
                r for r in wh_records if any(e["detector_key"] == "auth.password_combo" for e in r["expected"])
            )
            combo_exps = [e for e in combo_rec["expected"] if e["detector_key"] in ("pii.email", "auth.password_combo")]
            # Must contain email + password sharing the same field_index with 1-byte separator between them
            combo_by_field = {}
            for e in combo_exps:
                combo_by_field.setdefault(e["field_index"], []).append(e)
            paired = [es for es in combo_by_field.values() if {x["detector_key"] for x in es} == {"pii.email", "auth.password_combo"}]
            self.assertEqual(len(paired), 1)
            pair_sorted = sorted(paired[0], key=lambda x: x["start"])
            self.assertEqual(pair_sorted[0]["detector_key"], "pii.email")
            self.assertEqual(pair_sorted[1]["detector_key"], "auth.password_combo")
            f_bytes = combo_rec["fields"][pair_sorted[0]["field_index"]]["value"].encode("utf-8")
            self.assertEqual(f_bytes[pair_sorted[0]["end"] : pair_sorted[1]["start"]], b":") if b":" in f_bytes else self.assertEqual(f_bytes[pair_sorted[0]["end"] : pair_sorted[1]["start"]], b";")

            # 4. All archetypes + clean noise present
            archetypes = {r["archetype"] for r in manifest1}
            self.assertEqual(archetypes, {"prose", "tables_with_headers", "tables_headerless", "configs_logs"})
            clean_rows = [r for r in manifest1 if r["is_clean_noise"]]
            self.assertGreater(len(clean_rows), 10)
            for cr in clean_rows:
                self.assertEqual(cr["expected_values"], [])
                self.assertEqual(cr["expected_counts_by_detector"], {})

            # 5. 64 KiB and 256 KiB chunk-boundary traps cross exact byte offsets
            chunk_row = next(
                r for r in manifest1
                if r["format"] == "txt_utf8" and r["archetype"] == "prose" and r["variant"] == "chunk_boundary"
            )
            traps = chunk_row["chunk_traps"]
            self.assertTrue(traps["crosses_64kib"])
            self.assertTrue(traps["crosses_256kib"])
            s64, e64 = traps["chunk_64kib_span"]
            s256, e256 = traps["chunk_256kib_span"]
            self.assertLess(s64, 65536)
            self.assertGreater(e64, 65536)
            self.assertLess(s256, 262144)
            self.assertGreater(e256, 262144)
            raw_chunk = (out1 / chunk_row["rel_path"]).read_bytes()
            self.assertGreater(len(raw_chunk), 262144)
            self.assertIn(chr(raw_chunk[s64 - 1]), (" ", "\n"))
            self.assertIn(chr(raw_chunk[s256 - 1]), (" ", "\n"))
            self.assertNotIn(b"0123456789", raw_chunk)
            self.assertEqual(
                raw_chunk[s64:e64].decode("utf-8"),
                next(ev["value"] for ev in chunk_row["expected_values"] if ev["detector_key"] == "ru.snils"),
            )
            self.assertEqual(
                raw_chunk[s256:e256].decode("utf-8"),
                next(ev["value"] for ev in chunk_row["expected_values"] if ev["detector_key"] == "card.pan"),
            )

            # 6. tables_headerless baseline has name == "" for ALL fields including row 1
            hl_baseline_lines = (out1 / tbl_hl_row["baseline_rel_path"]).read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(hl_baseline_lines), 26)
            first_hl_rec = json.loads(hl_baseline_lines[0])
            self.assertTrue(all(f["name"] == "" for f in first_hl_rec["fields"]))
            self.assertGreater(len(first_hl_rec["expected"]), 0)
            for line in hl_baseline_lines:
                rec = json.loads(line)
                self.assertTrue(all(f["name"] == "" for f in rec["fields"]))

            # 7. TSV has neutral commas inside cell values (no unannotated PII)
            tsv_row = next(
                r for r in manifest1 if r["format"] == "tsv" and r["archetype"] == "tables_headerless" and r["variant"] == "main"
            )
            tsv_text = (out1 / tsv_row["rel_path"]).read_text(encoding="utf-8")
            tsv_parsed = list(csv.reader(io.StringIO(tsv_text), delimiter="\t"))
            self.assertTrue(any("," in cell for r in tsv_parsed for cell in r))
            self.assertNotIn("Москва, ул. Тверская", tsv_text)
            self.assertNotIn("Smith, Jane", tsv_text)

            # 8. 5 encodings decode cleanly against their paired baselines
            for fmt_id, py_enc in (
                ("txt_utf8", "utf-8"),
                ("txt_cp1251", "cp1251"),
                ("txt_koi8r", "koi8-r"),
                ("txt_win1252", "cp1252"),
            ):
                erow = next(r for r in manifest1 if r["format"] == fmt_id and r["variant"] == "main")
                decoded = (out1 / erow["rel_path"]).read_bytes().decode(py_enc)
                baseline = (out1 / erow["baseline_rel_path"]).read_text(encoding="utf-8")
                self.assertEqual(decoded, baseline)

            utf16_le = next(r for r in manifest1 if r["format"] == "txt_utf16" and r["variant"] == "main_le")
            utf16_be = next(r for r in manifest1 if r["format"] == "txt_utf16" and r["variant"] == "main_be")
            self.assertTrue((out1 / utf16_le["rel_path"]).read_bytes().startswith(b"\xFF\xFE"))
            self.assertTrue((out1 / utf16_be["rel_path"]).read_bytes().startswith(b"\xFE\xFF"))
            self.assertEqual((out1 / utf16_le["rel_path"]).read_bytes().decode("utf-16"), prose_row_text := (out1 / prose_row["baseline_rel_path"]).read_text(encoding="utf-8"))
            self.assertEqual((out1 / utf16_be["rel_path"]).read_bytes().decode("utf-16"), prose_row_text)

            csv_utf16 = next(r for r in manifest1 if r["format"] == "csv" and r["variant"] == "utf16le")
            self.assertTrue((out1 / csv_utf16["rel_path"]).read_bytes().startswith(b"\xFF\xFE"))
            json_utf16 = next(r for r in manifest1 if r["format"] == "json" and r["variant"] == "utf16le")
            self.assertTrue((out1 / json_utf16["rel_path"]).read_bytes().startswith(b"\xFF\xFE"))

            # 9. zst / tzst / 7z magic bytes + valid CFBF+Word97 OLE2 + official/future binary structures
            zst_row = next(r for r in manifest1 if r["format"] == "zst" and r["variant"] == "main")
            tzst_row = next(r for r in manifest1 if r["format"] == "tzst" and r["variant"] == "main")
            self.assertTrue((out1 / zst_row["rel_path"]).read_bytes().startswith(ZSTD_MAGIC))
            self.assertTrue((out1 / tzst_row["rel_path"]).read_bytes().startswith(ZSTD_MAGIC))

            sevenz_row = next(r for r in manifest1 if r["format"] == "7z" and r["archetype"] == "prose" and r["variant"] == "main")
            self.assertEqual(sevenz_row["support_tier"], "builtin")
            self.assertEqual(sevenz_row["extractor_id"], "builtin.sevenz")
            self.assertEqual(sevenz_row["generator_mode"], "stdlib_stress")
            self.assertTrue((out1 / sevenz_row["rel_path"]).read_bytes().startswith(SEVENZ_MAGIC))

            ole2_row = next(r for r in manifest1 if r["format"] == "ole2" and r["variant"] == "main")
            self.assertEqual(ole2_row["support_tier"], "official_plugins")
            self.assertEqual(ole2_row["extractor_id"], "builtin.ole2")
            ole2_bytes = (out1 / ole2_row["rel_path"]).read_bytes()
            self.assertTrue(ole2_bytes.startswith(OLE2_MAGIC))
            num_fat = struct.unpack_from("<I", ole2_bytes, 44)[0]
            self.assertGreaterEqual(num_fat, 1)
            self.assertEqual(struct.unpack_from("<I", ole2_bytes, 60)[0], 0xFFFFFFFE)
            self.assertEqual(struct.unpack_from("<I", ole2_bytes, 68)[0], 0xFFFFFFFE)

            # Spot-check tar/tgz via tarfile
            tar_row = next(r for r in manifest1 if r["format"] == "tar" and r["archetype"] == "prose" and r["variant"] == "main")
            with tarfile.open(out1 / tar_row["rel_path"], "r:") as tf:
                self.assertEqual(tf.getnames(), ["doc.txt"])
            tgz_row = next(r for r in manifest1 if r["format"] == "tgz" and r["archetype"] == "tables_with_headers")
            with tarfile.open(out1 / tgz_row["rel_path"], "r:gz") as tf:
                self.assertEqual(tf.getnames(), ["table.csv"])

            # Spot-check no 2x entity duplication in tabular docx/odt/epub and eml/mbox
            sample_val = tbl_wh_row["expected_values"][0]["value"]
            docx_tbl = next(r for r in manifest1 if r["format"] == "docx" and r["archetype"] == "tables_with_headers")
            with zipfile.ZipFile(out1 / docx_tbl["rel_path"], "r") as zf:
                doc_root = ET.fromstring(zf.read("word/document.xml"))
                doc_joined = "".join(doc_root.itertext())
                self.assertEqual(doc_joined.count(sample_val), 1)
                body = doc_root.find("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}body")
                self.assertIsNotNone(body)
                self.assertEqual([child.tag.rsplit("}", 1)[-1] for child in body], ["tbl"])
            odt_tbl = next(r for r in manifest1 if r["format"] == "odt" and r["archetype"] == "tables_with_headers")
            with zipfile.ZipFile(out1 / odt_tbl["rel_path"], "r") as zf:
                odt_xml = zf.read("content.xml").decode("utf-8")
                self.assertEqual(odt_xml.count(sample_val), 1)
            epub_tbl = next(r for r in manifest1 if r["format"] == "epub" and r["archetype"] == "tables_with_headers")
            with zipfile.ZipFile(out1 / epub_tbl["rel_path"], "r") as zf:
                chap_xml = zf.read("OEBPS/chapter1.xhtml").decode("utf-8")
                self.assertEqual(chap_xml.count(sample_val), 1)

            eml_tbl = next(r for r in manifest1 if r["format"] == "eml" and r["archetype"] == "tables_with_headers")
            self.assertEqual(eml_tbl["baseline_kind"], "txt_rendered")
            eml_tbl_msg = email.message_from_bytes((out1 / eml_tbl["rel_path"]).read_bytes())
            eml_tbl_parts = [p.get_payload(decode=True).decode("utf-8") for p in eml_tbl_msg.walk() if not p.is_multipart()]
            self.assertEqual(sum(part.count(sample_val) for part in eml_tbl_parts), 1)

            cfg_sample_val = next(r for r in manifest1 if r["format"] == "txt_utf8" and r["archetype"] == "configs_logs")["expected_values"][0]["value"]
            eml_cfg = next(r for r in manifest1 if r["format"] == "eml" and r["archetype"] == "configs_logs")
            self.assertEqual(eml_cfg["baseline_kind"], "txt")
            eml_cfg_msg = email.message_from_bytes((out1 / eml_cfg["rel_path"]).read_bytes())
            eml_cfg_parts = [p.get_payload(decode=True).decode("utf-8") for p in eml_cfg_msg.walk() if not p.is_multipart()]
            self.assertEqual(sum(part.count(cfg_sample_val) for part in eml_cfg_parts), 1)

            # Spot-check baseline_kind alignment across future_plugin formats
            for fmt_id in ("pdf_complex", "pdf_scanned", "rtf", "epub", "png", "tiff", "doc", "ppt", "msg"):
                prow = next(r for r in manifest1 if r["format"] == fmt_id and r["archetype"] == "prose")
                self.assertEqual(prow["baseline_kind"], "txt", msg=fmt_id)
            msg_row = next(r for r in manifest1 if r["format"] == "msg")
            self.assertTrue(msg_row["is_clean_noise"])
            self.assertEqual(msg_row["expected_values"], [])

            # Spot-check PPTX, ODP, PDF complex, PDF scanned, RTF, EML, SQLite, PNG, TIFF
            pptx_row = next(r for r in manifest1 if r["format"] == "pptx" and r["variant"] == "main")
            with zipfile.ZipFile(out1 / pptx_row["rel_path"], "r") as zf:
                self.assertIn("ppt/presentation.xml", zf.namelist())
                self.assertIn("ppt/slides/slide1.xml", zf.namelist())

            odp_row = next(r for r in manifest1 if r["format"] == "odp" and r["variant"] == "main")
            with zipfile.ZipFile(out1 / odp_row["rel_path"], "r") as zf:
                self.assertEqual(zf.read("mimetype"), b"application/vnd.oasis.opendocument.presentation")

            pdf_c = next(r for r in manifest1 if r["format"] == "pdf_complex" and r["variant"] == "main")
            pdf_c_bytes = (out1 / pdf_c["rel_path"]).read_bytes()
            self.assertIn(b"/ASCII85Decode", pdf_c_bytes)
            self.assertIn(b"CustomOpaqueFont", pdf_c_bytes)

            pdf_s = next(r for r in manifest1 if r["format"] == "pdf_scanned" and r["variant"] == "main")
            self.assertIn(b"/Subtype /Image", (out1 / pdf_s["rel_path"]).read_bytes())

            rtf_row = next(r for r in manifest1 if r["format"] == "rtf" and r["variant"] == "main")
            rtf_bytes = (out1 / rtf_row["rel_path"]).read_bytes()
            self.assertIn(b"\\'", rtf_bytes)

            eml_row = next(r for r in manifest1 if r["format"] == "eml" and r["variant"] == "main")
            eml_msg = email.message_from_bytes((out1 / eml_row["rel_path"]).read_bytes())
            self.assertTrue(eml_msg.is_multipart())

            sqlite_row = next(r for r in manifest1 if r["format"] == "sqlite" and r["archetype"] == "tables_headerless")
            conn = sqlite3.connect(out1 / sqlite_row["rel_path"])
            try:
                rows_db = conn.execute("SELECT * FROM grid").fetchall()
                self.assertGreaterEqual(len(rows_db), 26)
            finally:
                conn.close()

            png_row = next(r for r in manifest1 if r["format"] == "png" and r["variant"] == "main")
            self.assertTrue((out1 / png_row["rel_path"]).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
            tiff_row = next(r for r in manifest1 if r["format"] == "tiff" and r["variant"] == "main")
            self.assertTrue((out1 / tiff_row["rel_path"]).read_bytes().startswith(b"II*\x00"))

            # 10. Missing external CLIs & fixture recorded gracefully as not_generated_missing_tool (7z is stdlib!)
            missing_rows = [r for r in manifest1 if r["status"] == "not_generated_missing_tool"]
            missing_fmts = {r["format"] for r in missing_rows}
            self.assertEqual(missing_fmts, {"rar", "doc", "xls", "ppt", "msg"})
            for mr in missing_rows:
                self.assertTrue(mr["missing_tool"])
                self.assertFalse((out1 / mr["rel_path"]).exists())

    def test_stdlib_7z_writer_magic_crc_and_lzma2_payload(self) -> None:
        payload_a = "Сотрудник: Иванов Иван. ИНН: 7707083893.\n".encode("utf-8")
        payload_b = b"col1,col2\n100,200\n"
        arc = build_7z_stdlib([
            ("doc.txt", payload_a),
            ("nested/", b""),
            ("empty.txt", b""),
            ("nested/table.csv", payload_b),
        ])
        self.assertTrue(arc.startswith(SEVENZ_MAGIC))
        self.assertEqual(arc[6:8], b"\x00\x04")
        start_crc = struct.unpack_from("<I", arc, 8)[0]
        self.assertEqual(start_crc, zlib.crc32(arc[12:32]) & 0xFFFFFFFF)
        nh_off, nh_sz, nh_crc = struct.unpack_from("<QQI", arc, 12)
        header_bytes = arc[32 + nh_off : 32 + nh_off + nh_sz]
        self.assertEqual(len(header_bytes), nh_sz)
        self.assertEqual(nh_crc, zlib.crc32(header_bytes) & 0xFFFFFFFF)
        self.assertEqual(header_bytes[0], 0x01)  # kHeader
        self.assertIn("doc.txt\x00".encode("utf-16-le"), header_bytes)
        self.assertIn("nested/table.csv\x00".encode("utf-16-le"), header_bytes)

        packed = arc[32 : 32 + nh_off]
        unpacked = lzma.decompress(
            packed,
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}],
        )
        self.assertEqual(unpacked, payload_a + payload_b)

    def test_ole2_cfbf_word97_structure_and_text_extraction(self) -> None:
        sample_text = "Сотрудник: Петров Пётр. ИНН: 7707083893. Email: test@example.org.\n中文测试记录。\n"
        ole2 = build_ole2_escalation_marker(sample_text.encode("utf-8"))
        self.assertTrue(ole2.startswith(OLE2_MAGIC))

        minor, major, byte_order, sec_shift = struct.unpack_from("<HHHH", ole2, 24)
        self.assertEqual((minor, major, byte_order, sec_shift), (0x003E, 0x0003, 0xFFFE, 9))
        num_fat, first_dir, _tx, mini_cutoff, first_mini, num_mini, first_difat, num_difat = struct.unpack_from(
            "<IIIIIIII", ole2, 44
        )
        self.assertGreaterEqual(num_fat, 1)
        self.assertEqual(first_dir, 0)
        self.assertEqual(mini_cutoff, 4096)
        self.assertEqual(first_mini, 0xFFFFFFFE)
        self.assertEqual(num_mini, 0)
        self.assertEqual(first_difat, 0xFFFFFFFE)
        self.assertEqual(num_difat, 0)

        def read_sector(sec_id: int) -> bytes:
            off = 512 + sec_id * 512
            return ole2[off : off + 512]

        # Reconstruct FAT from DIFAT
        difat = struct.unpack_from("<109I", ole2, 76)
        fat: list[int] = []
        for i in range(num_fat):
            fat.extend(struct.unpack("<128I", read_sector(difat[i])))

        def read_chain(start_sec: int, size: int) -> bytes:
            out = bytearray()
            cur = start_sec
            visited: set[int] = set()
            while cur != 0xFFFFFFFE:
                self.assertNotIn(cur, visited)
                visited.add(cur)
                out.extend(read_sector(cur))
                cur = fat[cur]
            return bytes(out[:size])

        # Parse Directory sector
        dir_sec = read_sector(first_dir)
        entries: dict[str, tuple[int, int, int]] = {}
        for slot in range(4):
            base = slot * 128
            obj_type = dir_sec[base + 66]
            if obj_type == 0:
                continue
            name_len = struct.unpack_from("<H", dir_sec, base + 64)[0]
            name = dir_sec[base : base + name_len].decode("utf-16-le").rstrip("\x00")
            start_s, stream_sz = struct.unpack_from("<II", dir_sec, base + 116)
            entries[name] = (obj_type, start_s, stream_sz)

        self.assertEqual(set(entries.keys()), {"Root Entry", "WordDocument", "1Table"})
        self.assertNotIn("EncryptedPackage", entries)
        _, wd_start, wd_len = entries["WordDocument"]
        _, tbl_start, tbl_len = entries["1Table"]
        self.assertGreaterEqual(wd_len, 4096)
        self.assertGreaterEqual(tbl_len, 4096)

        word_doc = read_chain(wd_start, wd_len)
        table_stm = read_chain(tbl_start, tbl_len)

        w_ident = struct.unpack_from("<H", word_doc, 0)[0]
        flags = struct.unpack_from("<H", word_doc, 10)[0]
        fc_clx = struct.unpack_from("<I", word_doc, 0x01A2)[0]
        lcb_clx = struct.unpack_from("<I", word_doc, 0x01A6)[0]
        self.assertEqual(w_ident, 0xA5EC)
        self.assertEqual(flags & 0x0100, 0)  # not encrypted
        self.assertNotEqual(flags & 0x0200, 0)  # fWhichTblStm = 1 -> 1Table
        self.assertGreater(lcb_clx, 0)

        clx = table_stm[fc_clx : fc_clx + lcb_clx]
        self.assertEqual(clx[0], 0x02)  # Pcdt
        lcb_plc = struct.unpack_from("<I", clx, 1)[0]
        plc = clx[5 : 5 + lcb_plc]
        cp0, cp1 = struct.unpack_from("<II", plc, 0)
        fc_raw = struct.unpack_from("<I", plc, 8 + 2)[0]
        self.assertEqual(fc_raw & 0x40000000, 0)  # UTF-16LE piece
        byte_off = fc_raw & 0x3FFFFFFF
        extracted = word_doc[byte_off : byte_off + (cp1 - cp0) * 2].decode("utf-16-le")
        self.assertEqual(extracted, sample_text)

    def test_zstd_rfc8878_raw_block_fallback_round_trip(self) -> None:
        # Test empty, small (1-byte FCS), medium (2-byte FCS), and multi-block (>128 KiB, 4-byte FCS)
        samples = [
            b"",
            b"hello zstd rfc8878",
            b"A" * 512,
            b"0123456789abcdef" * 10000,  # 160 KiB -> 2 Raw_Blocks
        ]
        for payload in samples:
            frame = zstd_compress_rfc8878_raw(payload)
            self.assertTrue(frame.startswith(ZSTD_MAGIC))
            self.assertEqual(_decode_rfc8878_raw_frame(frame), payload)
            try:
                from compression import zstd  # type: ignore[attr-defined]

                self.assertEqual(zstd.decompress(frame), payload)
            except ImportError:
                pass

    def test_reportlab_real_pdf_writers_preserve_unicode_and_all_lines(self) -> None:
        drawn_calls: list[str] = []
        registered_fonts: list[tuple[str, str]] = []
        page_breaks = 0

        class _FakeCanvas:
            def __init__(self, buf: io.BytesIO) -> None:
                self._buf = buf

            def setFont(self, name: str, size: int) -> None:
                pass

            def drawString(self, x: float, y: float, text: str) -> None:
                drawn_calls.append(text)

            def showPage(self) -> None:
                nonlocal page_breaks
                page_breaks += 1

            def saveState(self) -> None:
                pass

            def restoreState(self) -> None:
                pass

            def translate(self, dx: float, dy: float) -> None:
                pass

            def rotate(self, angle: float) -> None:
                pass

            def save(self) -> None:
                self._buf.write(b"%PDF-1.4\n%%EOF\n")

        fake_canvas_mod = types.SimpleNamespace(Canvas=_FakeCanvas)
        fake_pdfmetrics = types.SimpleNamespace(registerFont=lambda font: registered_fonts.append(font))
        fake_ttfonts = types.SimpleNamespace(TTFont=lambda name, path: (name, path))
        fake_modules = {
            "reportlab.pdfgen.canvas": fake_canvas_mod,
            "reportlab.pdfbase.pdfmetrics": fake_pdfmetrics,
            "reportlab.pdfbase.ttfonts": fake_ttfonts,
        }

        with tempfile.TemporaryDirectory() as tmp:
            fake_ttf = Path(tmp) / "FakeUnicode.ttf"
            fake_ttf.write_bytes(b"\x00\x01\x00\x00")
            lines = [f"Строка {i}: Иван Петров 居民身份证" for i in range(40)]

            pdf_fast = build_pdf_fast_real(
                lines,
                optional_importer=lambda m: fake_modules[m],
                font_path=fake_ttf,
            )
            self.assertTrue(pdf_fast.startswith(b"%PDF-1.4"))
            self.assertEqual(drawn_calls, lines)

            drawn_calls.clear()
            page_breaks = 0
            pdf_complex = build_pdf_complex_real(
                lines,
                optional_importer=lambda m: fake_modules[m],
                font_path=fake_ttf,
            )
            self.assertTrue(pdf_complex.startswith(b"%PDF-1.4"))
            self.assertEqual(drawn_calls, lines)
            self.assertGreaterEqual(page_breaks, 1)
            self.assertTrue(all(fn == "UnicodeSans" for fn, _ in registered_fonts))

            # Verify missing TTF fails explicitly rather than replacing Unicode with '?'
            missing_ttf = Path(tmp) / "missing.ttf"
            import _format_writers as fw

            orig_candidates = fw._UNICODE_TTF_CANDIDATES
            try:
                fw._UNICODE_TTF_CANDIDATES = ()
                with self.assertRaises(MissingToolError):
                    build_pdf_fast_real(lines, optional_importer=lambda m: fake_modules[m], font_path=missing_ttf)
            finally:
                fw._UNICODE_TTF_CANDIDATES = orig_candidates

    def test_build_odp_real_sets_master_page_and_masterpagename(self) -> None:
        page_calls: list[dict[str, Any]] = []
        master_pages: list[dict[str, Any]] = []
        page_layouts: list[dict[str, Any]] = []
        paragraphs: list[str] = []

        class _FakeElement:
            def __init__(self, kind: str, **kwargs: Any) -> None:
                self.kind = kind
                self.kwargs = kwargs
                self.children: list[Any] = []

            def addElement(self, child: Any) -> None:
                self.children.append(child)

        class _FakePresentationDoc:
            def __init__(self) -> None:
                self.automaticstyles = _FakeElement("automatic-styles")
                self.masterstyles = _FakeElement("master-styles")
                self.presentation = _FakeElement("presentation")

            def save(self, buf: io.BytesIO) -> None:
                buf.write(b"PK\x03\x04FAKE_ODP")

        doc_holder: list[_FakePresentationDoc] = []

        def _new_doc() -> _FakePresentationDoc:
            d = _FakePresentationDoc()
            doc_holder.append(d)
            return d

        def _make_page(**kwargs: Any) -> _FakeElement:
            page_calls.append(kwargs)
            return _FakeElement("draw:page", **kwargs)

        def _make_master_page(**kwargs: Any) -> _FakeElement:
            master_pages.append(kwargs)
            return _FakeElement("style:master-page", **kwargs)

        def _make_page_layout(**kwargs: Any) -> _FakeElement:
            page_layouts.append(kwargs)
            return _FakeElement("style:page-layout", **kwargs)

        def _make_p(*, text: str = "") -> _FakeElement:
            paragraphs.append(text)
            return _FakeElement("text:p", text=text)

        fake_modules = {
            "odf.opendocument": types.SimpleNamespace(OpenDocumentPresentation=_new_doc),
            "odf.draw": types.SimpleNamespace(
                Frame=lambda **kw: _FakeElement("draw:frame", **kw),
                Page=_make_page,
                TextBox=lambda **kw: _FakeElement("draw:text-box", **kw),
            ),
            "odf.style": types.SimpleNamespace(
                MasterPage=_make_master_page,
                PageLayout=_make_page_layout,
            ),
            "odf.text": types.SimpleNamespace(P=_make_p),
        }

        slides = [["Слайд 1: строка 1", "Слайд 1: строка 2"], ["Слайд 2: строка 1"]]
        out = build_odp_real(slides, optional_importer=lambda m: fake_modules[m])
        self.assertEqual(out, b"PK\x03\x04FAKE_ODP")
        self.assertEqual(len(doc_holder), 1)
        doc = doc_holder[0]
        self.assertEqual(page_layouts, [{"name": "PM1"}])
        self.assertEqual(master_pages, [{"name": "Standard", "pagelayoutname": "PM1"}])
        self.assertEqual(len(doc.automaticstyles.children), 1)
        self.assertEqual(len(doc.masterstyles.children), 1)
        self.assertEqual(
            page_calls,
            [
                {"name": "page1", "masterpagename": "Standard"},
                {"name": "page2", "masterpagename": "Standard"},
            ],
        )
        self.assertEqual(len(doc.presentation.children), 2)
        self.assertEqual(paragraphs, ["Слайд 1: строка 1", "Слайд 1: строка 2", "Слайд 2: строка 1"])

        try:
            import odf.opendocument  # type: ignore[import-not-found]  # noqa: F401
        except ImportError:
            pass
        else:
            real_odp = build_odp_real(slides)
            with zipfile.ZipFile(io.BytesIO(real_odp), "r") as zf:
                self.assertEqual(zf.read("mimetype"), b"application/vnd.oasis.opendocument.presentation")
                content_xml = zf.read("content.xml").decode("utf-8")
                styles_xml = zf.read("styles.xml").decode("utf-8")
                self.assertIn('draw:master-page-name="Standard"', content_xml)
                self.assertIn("Слайд 1: строка 1", content_xml)
                self.assertIn('style:name="Standard"', styles_xml)
                self.assertIn('style:page-layout-name="PM1"', styles_xml)

    def test_msg_fixture_when_present_uses_clean_noise_expectations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            msg_path = troot / "clean.msg"
            msg_path.write_bytes(OLE2_MAGIC + b"\x00" * 64)
            out = troot / "docs_v2"
            manifest = write_documents_v2(
                out,
                seed=99,
                suite="stdlib_stress",
                tool_finder=lambda _n: None,
                msg_fixture_path=msg_path,
            )
            self.assertEqual(check_documents_v2(out), [])
            msg_row = next(r for r in manifest if r["format"] == "msg")
            self.assertEqual(msg_row["status"], "generated")
            self.assertTrue(msg_row["is_clean_noise"])
            self.assertEqual(msg_row["expected_values"], [])
            self.assertEqual(msg_row["baseline_kind"], "txt")

    def test_real_writers_missing_optional_packages_recorded_without_crash(self) -> None:
        def _missing_importer(name: str) -> None:
            raise ImportError(f"Simulated missing {name}")

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "documents_v2"
            manifest = write_documents_v2(
                out,
                seed=11,
                suite="real_writers",
                tool_finder=lambda _name: None,
                optional_importer=_missing_importer,
            )
            self.assertEqual(check_documents_v2(out), [])
            missing_tools = {r["missing_tool"] for r in manifest if r["status"] == "not_generated_missing_tool"}
            self.assertTrue(
                {"python-docx", "openpyxl", "odfpy", "reportlab", "pyarrow", "Pillow", "rar", "soffice"}.issubset(
                    missing_tools
                )
            )

    def test_path_guard_rejects_tracked_repo_directories(self) -> None:
        with self.assertRaises(DocumentsV2PathError):
            write_documents_v2(REPO_ROOT / "documents")
        with self.assertRaises(DocumentsV2PathError):
            write_documents_v2(REPO_ROOT / "splits")
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            with self.assertRaises(DocumentsV2PathError):
                write_documents_v2(troot / "documents", repo_root=troot)
            with self.assertRaises(DocumentsV2PathError):
                write_documents_v2(troot / "splits", repo_root=troot)

    def test_cli_stdlib_stress_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "docs_v2_cli"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "generators" / "gen_documents_v2.py"),
                    "--suite",
                    "stdlib_stress",
                    "--out",
                    str(out_dir),
                    "--seed",
                    "42",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(check_documents_v2(out_dir), [])


if __name__ == "__main__":
    unittest.main()
