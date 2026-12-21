"""Offline unit tests for tools/eval_boundary2.py (pure Python 3 stdlib, no .venv, no angryscan binary)."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))
if str(REPO_ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tests"))

import build_baseline_report  # noqa: E402
import eval_boundary2  # noqa: E402
from _metrics import PrivacyPolicyError  # noqa: E402
from test_eval_boundary1 import FakeCapiLib  # noqa: E402


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
        encoding="utf-8",
    )


def _create_synthetic_fixture(root: Path) -> tuple[Path, Path, list[dict[str, Any]]]:
    """Create a compact synthetic documents_v2 fixture covering builtin, official_plugins, future_plugin_ocr, baselines, and missing tools."""
    docs_dir = root / "documents_v2"
    docs_dir.mkdir(parents=True, exist_ok=True)
    bdir = docs_dir / "baselines"
    bdir.mkdir(parents=True, exist_ok=True)

    # Canonical prose & clean noise & table baselines
    prose_txt = "Сотрудник: Иванов Иван Иванович. ИНН: 7707083893. Email: a@example.org.\n"
    noise_txt = "Складской учёт: SKU-1001, сумма 1250.00 руб.\n"
    kv_txt = "inn: 7707083893 | email: a@example.org\n"
    tsv_txt = "7707083893\ta@example.org\n"

    (bdir / "prose_main.txt").write_text(prose_txt, encoding="utf-8")
    (bdir / "noise_prose.txt").write_text(noise_txt, encoding="utf-8")
    (bdir / "tables_with_headers.kv.txt").write_text(kv_txt, encoding="utf-8")
    (bdir / "tables_headerless.tsv.txt").write_text(tsv_txt, encoding="utf-8")

    _write_jsonl(
        bdir / "tables_headerless.records.jsonl",
        [
            {
                "id": "tables_headerless_row_000",
                "medium": "record",
                "fields": [
                    {"name": "header_should_be_cleared_if_present", "value": "7707083893"},
                    {"name": "", "value": "a@example.org"},
                ],
                "expected": [
                    {
                        "detector_key": "ru.inn.10",
                        "value": "7707083893",
                        "field_index": 0,
                        "start": 0,
                        "end": 10,
                    },
                    {
                        "detector_key": "pii.email",
                        "value": "a@example.org",
                        "field_index": 1,
                        "start": 0,
                        "end": 13,
                    },
                ],
            }
        ],
    )
    _write_jsonl(
        bdir / "noise_tables.records.jsonl",
        [
            {
                "id": "noise_table_row_000",
                "medium": "record",
                "fields": [{"name": "sku", "value": "SKU-1001"}],
                "expected": [],
            }
        ],
    )

    exp_prose = [
        {"detector_key": "ru.inn.10", "value": "7707083893"},
        {"detector_key": "pii.email", "value": "a@example.org"},
    ]

    files_to_create: dict[str, bytes] = {
        "txt/stdlib_prose_main.txt": prose_txt.encode("utf-8"),
        "txt/stdlib_prose_clean_noise.txt": noise_txt.encode("utf-8"),
        "csv/stdlib_tables_headerless_main.csv": b"7707083893,a@example.org\n",
        "csv/stdlib_tables_with_headers_clean_noise.csv": b"sku\nSKU-1001\n",
        "docx/stdlib_tables_with_headers_main.docx": b"PK\x03\x04fake-docx-table-bytes",
        "zip/stdlib_tables_headerless_main.zip": b"PK\x03\x04fake-zip-headerless-csv",
        "ole2/stdlib_prose_main.ole2": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1marker",
        "pdf_complex/stdlib_prose_main.pdf": b"%PDF-1.4\nrotated-stream\n",
        "pdf_scanned/stdlib_prose_main.pdf": b"%PDF-1.4\nraster-image\n",
        "eml/stdlib_prose_main.eml": b"From: sender@corp.example.org\nTo: archive@corp.example.org\nSubject: Test\n\n" + prose_txt.encode("utf-8"),
        "sqlite/stdlib_tables_headerless_main.sqlite": b"SQLite format 3\x00fake",
    }
    for rel, data in files_to_create.items():
        fpath = docs_dir / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(data)

    manifest_rows: list[dict[str, Any]] = [
        {
            "id": "txt__stdlib__prose__main",
            "rel_path": "txt/stdlib_prose_main.txt",
            "format": "txt",
            "support_tier": "builtin",
            "extractor_id": "builtin.text",
            "encoding": "utf-8",
            "archetype": "prose",
            "baseline_kind": "txt",
            "baseline_rel_path": "baselines/prose_main.txt",
            "status": "generated",
            "is_clean_noise": False,
            "raw_file_bytes": len(files_to_create["txt/stdlib_prose_main.txt"]),
            "canonical_utf8_bytes": len(prose_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
        {
            "id": "txt__stdlib__prose__clean_noise",
            "rel_path": "txt/stdlib_prose_clean_noise.txt",
            "format": "txt",
            "support_tier": "builtin",
            "extractor_id": "builtin.text",
            "encoding": "utf-8",
            "archetype": "prose",
            "baseline_kind": "txt",
            "baseline_rel_path": "baselines/noise_prose.txt",
            "status": "generated",
            "is_clean_noise": True,
            "raw_file_bytes": len(files_to_create["txt/stdlib_prose_clean_noise.txt"]),
            "canonical_utf8_bytes": len(noise_txt.encode("utf-8")),
            "expected_values": [],
        },
        {
            "id": "csv__stdlib__tables_headerless__main",
            "rel_path": "csv/stdlib_tables_headerless_main.csv",
            "format": "csv",
            "support_tier": "builtin",
            "extractor_id": "builtin.csv",
            "encoding": "utf-8",
            "archetype": "tables_headerless",
            "baseline_kind": "canonical_record",
            "baseline_rel_path": "baselines/tables_headerless.records.jsonl",
            "status": "generated",
            "is_clean_noise": False,
            "raw_file_bytes": len(files_to_create["csv/stdlib_tables_headerless_main.csv"]),
            "canonical_utf8_bytes": len(tsv_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
        {
            "id": "csv__stdlib__tables_with_headers__clean_noise",
            "rel_path": "csv/stdlib_tables_with_headers_clean_noise.csv",
            "format": "csv",
            "support_tier": "builtin",
            "extractor_id": "builtin.csv",
            "encoding": "utf-8",
            "archetype": "tables_with_headers",
            "baseline_kind": "canonical_record",
            "baseline_rel_path": "baselines/noise_tables.records.jsonl",
            "status": "generated",
            "is_clean_noise": True,
            "raw_file_bytes": len(files_to_create["csv/stdlib_tables_with_headers_clean_noise.csv"]),
            "canonical_utf8_bytes": 16,
            "expected_values": [],
        },
        {
            "id": "docx__stdlib__tables_with_headers__main",
            "rel_path": "docx/stdlib_tables_with_headers_main.docx",
            "format": "docx",
            "support_tier": "builtin",
            "extractor_id": "builtin.docx",
            "encoding": "utf-8",
            "archetype": "tables_with_headers",
            "baseline_kind": "txt_rendered",
            "baseline_rel_path": "baselines/tables_with_headers.kv.txt",
            "status": "generated",
            "is_clean_noise": False,
            "raw_file_bytes": len(files_to_create["docx/stdlib_tables_with_headers_main.docx"]),
            "canonical_utf8_bytes": len(kv_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
        {
            "id": "zip__stdlib__tables_headerless__main",
            "rel_path": "zip/stdlib_tables_headerless_main.zip",
            "format": "zip",
            "support_tier": "builtin",
            "extractor_id": "builtin.zip",
            "encoding": "binary",
            "archetype": "tables_headerless",
            "inner_format": "csv",
            "baseline_kind": "inherited",
            "baseline_rel_path": "baselines/tables_headerless.records.jsonl",
            "status": "generated",
            "is_clean_noise": False,
            "raw_file_bytes": len(files_to_create["zip/stdlib_tables_headerless_main.zip"]),
            "canonical_utf8_bytes": len(tsv_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
        {
            "id": "ole2__stdlib__prose__main",
            "rel_path": "ole2/stdlib_prose_main.ole2",
            "format": "ole2",
            "support_tier": "official_plugins",
            "extractor_id": "builtin.ole2",
            "encoding": "binary",
            "archetype": "prose",
            "baseline_kind": "txt",
            "baseline_rel_path": "baselines/prose_main.txt",
            "status": "generated",
            "is_clean_noise": False,
            "raw_file_bytes": len(files_to_create["ole2/stdlib_prose_main.ole2"]),
            "canonical_utf8_bytes": len(prose_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
        {
            "id": "pdf_complex__stdlib__prose__main",
            "rel_path": "pdf_complex/stdlib_prose_main.pdf",
            "format": "pdf_complex",
            "support_tier": "official_plugins",
            "extractor_id": None,
            "encoding": "binary",
            "archetype": "prose",
            "baseline_kind": "txt",
            "baseline_rel_path": "baselines/prose_main.txt",
            "status": "generated",
            "is_clean_noise": False,
            "raw_file_bytes": len(files_to_create["pdf_complex/stdlib_prose_main.pdf"]),
            "canonical_utf8_bytes": len(prose_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
        {
            "id": "sqlite__stdlib__tables_headerless__main",
            "rel_path": "sqlite/stdlib_tables_headerless_main.sqlite",
            "format": "sqlite",
            "support_tier": "official_plugins",
            "extractor_id": None,
            "encoding": "binary",
            "archetype": "tables_headerless",
            "baseline_kind": "canonical_record",
            "baseline_rel_path": "baselines/tables_headerless.records.jsonl",
            "status": "generated",
            "is_clean_noise": False,
            "raw_file_bytes": len(files_to_create["sqlite/stdlib_tables_headerless_main.sqlite"]),
            "canonical_utf8_bytes": len(tsv_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
        {
            "id": "eml__stdlib__prose__main",
            "rel_path": "eml/stdlib_prose_main.eml",
            "format": "eml",
            "support_tier": "builtin",
            "extractor_id": "builtin.eml",
            "encoding": "utf-8",
            "archetype": "prose",
            "baseline_kind": "txt",
            "baseline_rel_path": "baselines/prose_main.txt",
            "status": "generated",
            "is_clean_noise": False,
            "raw_file_bytes": len(files_to_create["eml/stdlib_prose_main.eml"]),
            "canonical_utf8_bytes": len(prose_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
        {
            "id": "pdf_scanned__stdlib__prose__main",
            "rel_path": "pdf_scanned/stdlib_prose_main.pdf",
            "format": "pdf_scanned",
            "support_tier": "future_plugin_ocr",
            "extractor_id": None,
            "encoding": "binary",
            "archetype": "prose",
            "baseline_kind": "txt",
            "baseline_rel_path": "baselines/prose_main.txt",
            "status": "generated",
            "is_clean_noise": False,
            "raw_file_bytes": len(files_to_create["pdf_scanned/stdlib_prose_main.pdf"]),
            "canonical_utf8_bytes": len(prose_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
        {
            "id": "rar__cli__prose__main",
            "rel_path": "rar/cli_prose_main.rar",
            "format": "rar",
            "support_tier": "official_plugins",
            "extractor_id": None,
            "encoding": "binary",
            "archetype": "prose",
            "baseline_kind": "txt",
            "baseline_rel_path": "baselines/prose_main.txt",
            "status": "not_generated_missing_tool",
            "missing_tool": "rar",
            "is_clean_noise": False,
            "raw_file_bytes": 0,
            "canonical_utf8_bytes": len(prose_txt.encode("utf-8")),
            "expected_values": exp_prose,
        },
    ]

    manifest_path = docs_dir / "manifest.jsonl"
    _write_jsonl(manifest_path, manifest_rows)
    return docs_dir, manifest_path, manifest_rows


def _parse_cli_arg(cmd: list[str], flag: str) -> str | None:
    if flag in cmd:
        idx = cmd.index(flag)
        if idx + 1 < len(cmd):
            return cmd[idx + 1]
    return None


class EvalBoundary2Tests(unittest.TestCase):
    def test_cli_help_returns_zero(self) -> None:
        buf = __import__("io").StringIO()
        with __import__("contextlib").redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                eval_boundary2.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        help_text = buf.getvalue()
        for flag in (
            "--manifest",
            "--documents-dir",
            "--external-dir",
            "--tier",
            "--source-id",
            "--angryscan-bin",
            "--lib-path",
            "--packs",
            "--pubkey",
            "--out-report",
            "--check-reveal",
            "--include-raw-values",
            "--plugin-dir",
            "--plugin-pubkey",
            "--bootstrap-b",
            "--seed",
        ):
            self.assertIn(flag, help_text)

    def test_privacy_rejections_for_tier_a_and_tier_c(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ext_dir = Path(tmp) / "ext"
            ext_dir.mkdir()
            (ext_dir / "sample.pdf").write_bytes(b"%PDF-1.4\n")

            # CLI exit code != 0 for --include-raw-values, --check-reveal, and --tier synthetic with external paths
            bad_invocations = [
                ["--tier", "tier_a", "--external-dir", str(ext_dir), "--source-id", "doclaynet", "--include-raw-values"],
                ["--tier", "tier_c", "--local-corpus", str(ext_dir), "--include-raw-values"],
                ["--tier", "tier_a", "--external-dir", str(ext_dir), "--source-id", "doclaynet", "--check-reveal"],
                ["--tier", "tier_c", "--local-corpus", str(ext_dir), "--check-reveal"],
                ["--tier", "synthetic", "--local-corpus", str(ext_dir)],
                ["--tier", "synthetic", "--external-dir", str(ext_dir)],
            ]
            for argv in bad_invocations:
                rc = eval_boundary2.main(argv)
                self.assertNotEqual(rc, 0, msg=f"Expected non-zero exit for {argv}")

            # Direct API raises PrivacyPolicyError
            with self.assertRaises(PrivacyPolicyError):
                eval_boundary2.evaluate_boundary2(
                    tier="tier_a",
                    external_dir=ext_dir,
                    include_raw_values=True,
                )
            with self.assertRaises(PrivacyPolicyError):
                eval_boundary2.evaluate_boundary2(
                    tier="tier_c",
                    external_dir=ext_dir,
                    check_reveal=True,
                )

    def test_synthetic_end_to_end_vs_attempted_baselines_headerless_matrix_noise_and_reveal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            docs_dir, manifest_path, _ = _create_synthetic_fixture(tmp_path)
            dummy_pack = tmp_path / "dummy.adspack"
            dummy_pack.write_bytes(b"ADSP")

            observed_commands: list[list[str]] = []
            observed_profiles: dict[str, dict[str, Any]] = {}
            observed_dir_modes: list[int] = []
            observed_jsonl_modes: list[int] = []
            observed_record_calls: list[tuple[int, list[tuple[str, str]]]] = []
            seen_workspaces: list[Path] = []
            reveal_workspaces: list[Path] = []

            def fake_cli_runner(cmd: list[str]) -> eval_boundary2.CliResult:
                observed_commands.append(list(cmd))
                subcmd = "reveal" if "reveal" in cmd else "scan"
                ws_arg = _parse_cli_arg(cmd, "--workspace")
                if ws_arg:
                    ws_p = Path(ws_arg)
                    seen_workspaces.append(ws_p)
                    if ws_p.name == "reveal_ws":
                        reveal_workspaces.append(ws_p)

                if subcmd == "reveal":
                    scan_ulid = _parse_cli_arg(cmd, "--scan") or "01TESTSCAN"
                    obj_id = int(_parse_cli_arg(cmd, "--object") or "1")
                    payload = {
                        "scan_ulid": scan_ulid,
                        "object_id": obj_id,
                        "findings": [
                            {
                                "finding_index": 0,
                                "detector_id": 1,
                                "detector_key": "ru.inn.10",
                                "severity": "high",
                                "outcome": "revealed",
                                "verify_status": "verified",
                                "mode": "raw",
                                "matched_value": "7707083893",
                            },
                            {
                                "finding_index": 1,
                                "detector_id": 2,
                                "detector_key": "pii.email",
                                "severity": "medium",
                                "outcome": "revealed",
                                "verify_status": "verified",
                                "mode": "raw",
                                "matched_value": "a@example.org",
                            },
                        ],
                    }
                    return eval_boundary2.CliResult(0, stdout=json.dumps(payload))

                # Scan subcommand
                prof_arg = _parse_cli_arg(cmd, "--profile")
                assert prof_arg is not None
                prof_data = tomllib.loads(Path(prof_arg).read_text(encoding="utf-8"))
                observed_profiles[prof_data["id"]] = prof_data
                prof_id = prof_data["id"]

                out_arg = _parse_cli_arg(cmd, "-o")
                stream_fmt = _parse_cli_arg(cmd, "--stream-out")
                if stream_fmt == "jsonl":
                    assert out_arg is not None
                    out_p = Path(out_arg)
                    observed_dir_modes.append(stat.S_IMODE(out_p.parent.stat().st_mode))
                    observed_jsonl_modes.append(stat.S_IMODE(out_p.stat().st_mode))

                    # Distinguish batch scan vs baseline txt scan vs reveal save-store scan
                    is_save_store = "--save-store" in cmd
                    is_baseline_run = any("baselines" in arg for arg in cmd)

                    rows_out: list[dict[str, Any]] = []
                    if is_save_store:
                        # Single object_id=1 for the first subset file
                        first_target = next(a for a in cmd if str(docs_dir) in a and "baselines" not in a)
                        for idx, (dk, val, loc) in enumerate(
                            [
                                ("ru.inn.10", "7707083893", "bytes 40..50"),
                                ("pii.email", "a@example.org", "bytes 59..72"),
                            ]
                        ):
                            rows_out.append(
                                {
                                    "object_id": 1,
                                    "source_uri": Path(first_target).resolve().as_uri(),
                                    "format": "txt",
                                    "detector_key": dk,
                                    "detector_name": dk,
                                    "category": "pii",
                                    "severity": "high",
                                    "confidence_bp": 9500,
                                    "masked_preview": "***",
                                    "locator": loc,
                                    "raw_value": val,
                                }
                            )
                        out_p.write_text("".join(json.dumps(r) + "\n" for r in rows_out), encoding="utf-8")
                        return eval_boundary2.CliResult(
                            0,
                            stdout=json.dumps({"scan_ulid": "01JREVTEST0000000000000000", "skipped_objects": 0, "errored_objects": 0}),
                        )

                    if is_baseline_run:
                        # Baseline txt / txt_rendered findings
                        for arg in cmd:
                            if "prose_main.txt" in arg or "tables_with_headers.kv.txt" in arg:
                                rows_out.extend(
                                    [
                                        {
                                            "object_id": 1,
                                            "source_uri": Path(arg).resolve().as_uri(),
                                            "format": "txt",
                                            "detector_key": "ru.inn.10",
                                            "detector_name": "INN",
                                            "category": "ru",
                                            "severity": "high",
                                            "confidence_bp": 9500,
                                            "masked_preview": "7707***893",
                                            "locator": "bytes 0..10",
                                            "raw_value": "7707083893",
                                        },
                                        {
                                            "object_id": 1,
                                            "source_uri": Path(arg).resolve().as_uri(),
                                            "format": "txt",
                                            "detector_key": "pii.email",
                                            "detector_name": "Email",
                                            "category": "pii",
                                            "severity": "medium",
                                            "confidence_bp": 9400,
                                            "masked_preview": "a***@example.org",
                                            "locator": "bytes 12..25",
                                            "raw_value": "a@example.org",
                                        },
                                    ]
                                )
                        out_p.write_text("".join(json.dumps(r) + "\n" for r in rows_out), encoding="utf-8")
                        return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 0, "errored_objects": 0}))

                    # Main document batch scan
                    # - txt/stdlib_prose_main.txt: Balanced finds both; HighRecall finds both + 1 FP on noise
                    # - csv/stdlib_tables_headerless_main.csv: misses row 1 inn in Balanced (FN), finds both in HighRecall -> negative delta_recall in Balanced!
                    # - docx/stdlib_tables_with_headers_main.docx: finds both with Sheet/page/bytes locator
                    # - zip/stdlib_tables_headerless_main.zip: finds both with archive entry locator
                    # - eml/stdlib_prose_main.eml: future_plugin processed (finds email only -> 1 TP, 1 FN)
                    # - ole2/stdlib_prose_main.ole2 & pdf_complex/stdlib_prose_main.pdf: SKIPPED (0 findings, skipped_objects=1)
                    # - txt/stdlib_prose_clean_noise.txt: 1 FP in HighRecall (0 in Balanced)
                    # - csv/stdlib_tables_with_headers_clean_noise.csv: 0 FP
                    def emit_doc(rel: str, fmt: str, det: str, val: str, loc: str) -> None:
                        rows_out.append(
                            {
                                "object_id": len(rows_out) + 1,
                                "source_uri": (docs_dir / rel).resolve().as_uri(),
                                "format": fmt,
                                "detector_key": det,
                                "detector_name": det,
                                "category": "pii",
                                "severity": "high",
                                "confidence_bp": 9000,
                                "masked_preview": "***",
                                "locator": loc,
                                "raw_value": val,
                            }
                        )

                    emit_doc("txt/stdlib_prose_main.txt", "txt", "ru.inn.10", "7707083893", "bytes 39..49")
                    emit_doc("txt/stdlib_prose_main.txt", "txt", "pii.email", "a@example.org", "bytes 58..71")
                    if prof_id == "high_recall":
                        emit_doc("txt/stdlib_prose_clean_noise.txt", "txt", "ru.inn.10", "9999999999", "bytes 10..20")
                        emit_doc("csv/stdlib_tables_headerless_main.csv", "csv", "ru.inn.10", "7707083893", "Sheet1!R1C1")
                    emit_doc("csv/stdlib_tables_headerless_main.csv", "csv", "pii.email", "a@example.org", "Sheet1!R1C2")
                    emit_doc("docx/stdlib_tables_with_headers_main.docx", "docx", "ru.inn.10", "7707083893", "page:1 > bytes 5..15")
                    emit_doc("docx/stdlib_tables_with_headers_main.docx", "docx", "pii.email", "a@example.org", "page:1 > bytes 20..33")
                    emit_doc("zip/stdlib_tables_headerless_main.zip", "zip", "ru.inn.10", "7707083893", "entry:headerless.csv > bytes 0..10")
                    emit_doc("zip/stdlib_tables_headerless_main.zip", "zip", "pii.email", "a@example.org", "entry:headerless.csv > bytes 11..24")
                    emit_doc("eml/stdlib_prose_main.eml", "eml", "ru.inn.10", "7707083893", "entry:part-001.txt > bytes 0..10")
                    emit_doc("eml/stdlib_prose_main.eml", "eml", "pii.email", "a@example.org", "entry:part-001.txt > bytes 12..25")
                    emit_doc("sqlite/stdlib_tables_headerless_main.sqlite", "sqlite", "pii.email", "a@example.org", "main.grid#row=0")

                    out_p.write_text("".join(json.dumps(r) + "\n" for r in rows_out), encoding="utf-8")
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 3, "errored_objects": 0}))

                # Per-file --json scan <file> --no-store control call
                target_file = next((a for a in cmd if str(docs_dir) in a), "")
                if target_file.endswith(".ole2") or "pdf_complex" in target_file or "pdf_scanned" in target_file:
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 1, "errored_objects": 0}))
                return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 0, "errored_objects": 0}))

            def fake_scan_record(fields: list[tuple[bytes, bytes]], profile_code: int) -> list[dict[str, Any]]:
                decoded_fields = [(n.decode("utf-8"), v.decode("utf-8")) for n, v in fields]
                observed_record_calls.append((profile_code, decoded_fields))
                preds: list[dict[str, Any]] = []
                for idx, (_, val_s) in enumerate(decoded_fields):
                    if val_s == "7707083893":
                        preds.append(
                            {
                                "detector_key": "ru.inn.10",
                                "field_index": idx,
                                "start": 0,
                                "end": 10,
                                "confidence_bp": 9500,
                                "severity": 3,
                            }
                        )
                    elif val_s == "a@example.org":
                        preds.append(
                            {
                                "detector_key": "pii.email",
                                "field_index": idx,
                                "start": 0,
                                "end": 13,
                                "confidence_bp": 9400,
                                "severity": 2,
                            }
                        )
                return preds

            fake_capi = FakeCapiLib(scan_record_fn=fake_scan_record)

            report = eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                packs=[dummy_pack],
                pubkeys=[],
                check_reveal=True,
                cli_runner=fake_cli_runner,
                _capi_lib_override=fake_capi,
            )

            # 1. Profiles: Balanced & HighRecall generated with include_raw_values = true
            self.assertEqual(set(observed_profiles.keys()), {"balanced", "high_recall"})
            self.assertTrue(observed_profiles["balanced"]["include_raw_values"])
            self.assertTrue(observed_profiles["high_recall"]["include_raw_values"])
            self.assertEqual(observed_profiles["balanced"]["scan_profile"], "balanced")
            self.assertEqual(observed_profiles["high_recall"]["scan_profile"], "high_recall")

            # 2. Temp dir 0700, tmp jsonl 0600, and all temp workspaces cleaned up in try...finally
            self.assertTrue(all(m == 0o700 for m in observed_dir_modes))
            self.assertTrue(all(m == 0o600 for m in observed_jsonl_modes))
            for ws in seen_workspaces:
                self.assertFalse(ws.exists(), msg=f"Temp workspace leaked: {ws}")
            self.assertGreaterEqual(len(reveal_workspaces), 1)
            for rws in reveal_workspaces:
                self.assertFalse(rws.exists(), msg=f"Reveal temp store leaked: {rws}")

            # 3. C-ABI ads_scan_record_ex called with name == "" for tables_headerless (even though fixture had non-empty header)
            self.assertGreater(len(observed_record_calls), 0)
            headerless_calls = [flds for _, flds in observed_record_calls if any(v == "7707083893" for _, v in flds)]
            self.assertTrue(headerless_calls)
            for flds in headerless_calls:
                self.assertTrue(all(name == "" for name, _ in flds), msg=f"Expected empty field names for headerless: {flds}")

            # 4. Separate builtin vs official_plugins vs future_plugin_ocr, End-to-End vs Attempted-Only Recall, and missing_tool counter
            bal_builtin = report["headline"]["profiles"]["balanced"]["builtin"]
            bal_official = report["headline"]["profiles"]["balanced"]["official_plugins"]
            bal_ocr = report["headline"]["profiles"]["balanced"]["future_plugin_ocr"]
            # builtin expected = txt(2) + csv(2) + docx(2) + zip(2) + eml(2) = 10; TP = 2+1+2+2+2 = 9 (ole2 is official_plugins!)
            self.assertEqual(bal_builtin["micro"]["tp"], 9)
            self.assertEqual(bal_builtin["micro"]["fn"], 1)
            self.assertAlmostEqual(bal_builtin["micro"]["recall"], 0.9, places=5)
            self.assertEqual(bal_builtin["counts"]["skipped_objects"], 0)

            # Attempted-Only matches End-to-End for builtin here -> TP=9, FN=1 (csv missed inn), recall = 9/10 = 0.9
            bal_builtin_att = report["diagnostics"]["attempted_only"]["balanced"]["builtin"]
            self.assertEqual(bal_builtin_att["micro"]["tp"], 9)
            self.assertEqual(bal_builtin_att["micro"]["fn"], 1)
            self.assertAlmostEqual(bal_builtin_att["micro"]["recall"], 0.9, places=5)

            # official_plugins: ole2 (2 expected, skipped -> 0 TP) + pdf_complex (2 expected, skipped -> 0 TP) + sqlite (2 expected, 1 TP) = 1/6 End-to-End
            self.assertEqual(bal_official["micro"]["tp"], 1)
            self.assertEqual(bal_official["micro"]["fn"], 5)
            self.assertAlmostEqual(bal_official["micro"]["recall"], 1.0 / 6.0, places=5)
            self.assertEqual(bal_official["counts"]["skipped_objects"], 2)
            self.assertEqual(bal_official["counts"]["not_generated_missing_tool"], 1)

            # official_plugins Attempted-Only excludes skipped ole2 & pdf_complex -> sqlite only -> 1/2 = 0.5
            bal_official_att = report["diagnostics"]["attempted_only"]["balanced"]["official_plugins"]
            self.assertAlmostEqual(bal_official_att["micro"]["recall"], 0.5, places=5)

            # future_plugin_ocr: pdf_scanned (2 expected, skipped -> 0 TP)
            self.assertEqual(bal_ocr["micro"]["tp"], 0)
            self.assertEqual(bal_ocr["micro"]["fn"], 2)
            self.assertEqual(bal_ocr["counts"]["skipped_objects"], 1)

            # 5. Baseline & DeltaRecall / DeltaFP (csv Balanced recall=0.5 vs canonical_record baseline=1.0 -> -0.5)
            csv_bal = bal_builtin["per_format"]["csv"]
            self.assertEqual(csv_bal["baseline"]["kinds"], ["canonical_record"])
            self.assertAlmostEqual(csv_bal["baseline"]["recall"], 1.0, places=5)
            self.assertAlmostEqual(csv_bal["delta_recall"], -0.5, places=5)
            self.assertEqual(csv_bal["delta_fp"], 0)

            zip_bal = bal_builtin["per_format"]["zip"]
            self.assertEqual(zip_bal["baseline"]["kinds"], ["canonical_record"])
            self.assertAlmostEqual(zip_bal["delta_recall"], 0.0, places=5)

            docx_bal = bal_builtin["per_format"]["docx"]
            self.assertEqual(docx_bal["baseline"]["kinds"], ["txt_rendered"])
            self.assertAlmostEqual(docx_bal["delta_recall"], 0.0, places=5)

            # 6. Dual FP/MiB denominator + Clean-Doc FP Rate (HighRecall has 1 FP on txt clean noise)
            hr_builtin_noise = report["headline"]["profiles"]["high_recall"]["builtin"]["noise"]
            self.assertEqual(hr_builtin_noise["fp"], 1)
            self.assertGreater(hr_builtin_noise["fp_per_raw_file_mib"], 0.0)
            self.assertGreater(hr_builtin_noise["fp_per_canonical_utf8_mib"], 0.0)
            self.assertNotEqual(
                hr_builtin_noise["fp_per_raw_file_mib"],
                hr_builtin_noise["fp_per_canonical_utf8_mib"],
            )
            self.assertEqual(hr_builtin_noise["clean_docs_total"], 2)
            self.assertEqual(hr_builtin_noise["clean_docs_with_fp"], 1)
            self.assertAlmostEqual(hr_builtin_noise["clean_doc_fp_rate"], 0.5, places=5)

            # 7. 2D matrix detector_key x format (separated for builtin, official_plugins, future_plugin_ocr) & Locator structure
            mat_bal = report["diagnostics"]["detector_x_format"]["balanced"]
            self.assertIn("builtin", mat_bal)
            self.assertIn("official_plugins", mat_bal)
            self.assertIn("future_plugin_ocr", mat_bal)
            self.assertIn("ru.inn.10", mat_bal["builtin"])
            self.assertIn("csv", mat_bal["builtin"]["ru.inn.10"])
            self.assertEqual(mat_bal["official_plugins"]["ru.inn.10"]["ole2"]["skipped_fn"], 1)
            self.assertIn("pdf_complex", mat_bal["official_plugins"]["ru.inn.10"])
            self.assertEqual(mat_bal["future_plugin_ocr"]["ru.inn.10"]["pdf_scanned"]["skipped_fn"], 1)

            # 7b. Bootstrap CI (B >= 1000) for F1 & dual FP/MiB + Wilson CI on unclustered synthetic docs
            self.assertIn("micro_f1", bal_builtin["bootstrap_ci"])
            self.assertEqual(bal_builtin["bootstrap_ci"]["micro_f1"]["b"], 1000)
            self.assertIsNotNone(bal_builtin["wilson_ci"]["recall"])
            self.assertIn("fp_per_raw_file_mib", hr_builtin_noise["bootstrap_ci"])
            self.assertIn("fp_per_canonical_utf8_mib", hr_builtin_noise["bootstrap_ci"])
            self.assertIn("fp_per_1000_docs", hr_builtin_noise["bootstrap_ci"])
            self.assertIsNotNone(hr_builtin_noise["wilson_ci"]["clean_doc_fp_rate"])

            loc_bal = report["diagnostics"]["locator_summary"]["balanced"]
            self.assertEqual(loc_bal["missing_or_empty_count"], 0)
            self.assertEqual(loc_bal["unrecognized_count"], 0)
            self.assertIn("archive_entry", loc_bal["segment_kind_counts"])
            self.assertIn("spreadsheet_cell", loc_bal["segment_kind_counts"])
            self.assertIn("document_page", loc_bal["segment_kind_counts"])

            # 8. Reveal check + provenance metadata
            rev = report["diagnostics"]["reveal_check"]
            self.assertTrue(rev["enabled"])
            self.assertTrue(rev["consistent"])
            self.assertEqual(rev["verified_findings"], 2)

            self.assertEqual(report["provenance_tier"], "tier_s")
            self.assertTrue(report["eval_only"])
            self.assertEqual(report["python_env_lock_sha256"], "stdlib-only")
            self.assertIn("dummy.adspack", report["packs_sha256"])

    def test_protected_tier_a_and_tier_c_cleanup_redaction_and_spamassassin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secret_corpus = tmp_path / "private_byod_dir"
            secret_corpus.mkdir()
            secret_file = secret_corpus / "secret_payroll_2025.pdf"
            secret_file.write_bytes(b"%PDF-1.4\nconfidential\n")

            seen_tmp_paths: list[Path] = []
            seen_profiles: list[dict[str, Any]] = []
            seen_cmds: list[list[str]] = []

            def fake_protected_cli(cmd: list[str]) -> eval_boundary2.CliResult:
                seen_cmds.append(list(cmd))
                prof_p = Path(_parse_cli_arg(cmd, "--profile") or "")
                seen_profiles.append(tomllib.loads(prof_p.read_text(encoding="utf-8")))
                out_p = Path(_parse_cli_arg(cmd, "-o") or "")
                seen_tmp_paths.append(out_p)
                self.assertEqual(stat.S_IMODE(out_p.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(out_p.stat().st_mode), 0o600)
                out_p.write_text(
                    json.dumps(
                        {
                            "object_id": 1,
                            "source_uri": secret_file.resolve().as_uri(),
                            "format": "pdf",
                            "detector_key": "ru.snils",
                            "detector_name": "SNILS",
                            "category": "ru",
                            "severity": "high",
                            "confidence_bp": 9500,
                            "masked_preview": "112-***-95",
                            "locator": "page:1 > bytes 5..19",
                            "raw_value": None,
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                return eval_boundary2.CliResult(
                    0,
                    stdout=json.dumps(
                        {
                            "discovered_objects": 1,
                            "discovered_bytes": secret_file.stat().st_size,
                            "affected_objects": 1,
                            "clean_objects": 0,
                            "skipped_objects": 0,
                            "errored_objects": 0,
                            "total_occurrences": 1,
                            "duration_ms": 25,
                        }
                    ),
                )

            # 1) Tier C BYOD protected mode
            rep_c = eval_boundary2.evaluate_boundary2(
                tier="tier_c",
                external_dir=secret_corpus,
                source_id="local_byod",
                cli_runner=fake_protected_cli,
            )
            self.assertEqual(rep_c["provenance_tier"], "tier_c")
            self.assertTrue(rep_c["eval_only"])
            self.assertFalse(rep_c["fp_mib_excluded"])
            self.assertFalse(rep_c["include_raw_values"])
            self.assertTrue(rep_c["no_store"])
            for p in seen_profiles:
                self.assertFalse(p["include_raw_values"])
            for cmd in seen_cmds:
                self.assertIn("--no-store", cmd)
                self.assertNotIn("--save-store", cmd)
            for tp in seen_tmp_paths:
                self.assertFalse(tp.exists(), msg=f"Temp JSONL leaked: {tp}")
                self.assertFalse(tp.parent.exists(), msg=f"Temp dir leaked: {tp.parent}")

            serialized = json.dumps(rep_c, ensure_ascii=False)
            self.assertNotIn("secret_payroll_2025", serialized)
            self.assertNotIn("private_byod_dir", serialized)
            self.assertNotIn("112-***-95", serialized)
            self.assertNotIn("masked_preview", serialized)

            # 2) SpamAssassin Tier A: fp_mib_excluded = true, no FP/MiB calculated
            rep_spam = eval_boundary2.evaluate_boundary2(
                tier="tier_a",
                external_dir=secret_corpus,
                source_id="spamassassin",
                cli_runner=fake_protected_cli,
            )
            self.assertEqual(rep_spam["provenance_tier"], "tier_a")
            self.assertTrue(rep_spam["fp_mib_excluded"])
            self.assertEqual(rep_spam["metrics_scope"], ["parse", "speed", "skipped", "errored", "locator"])
            for prof_name in ("balanced", "high_recall"):
                nz = rep_spam["headline"]["profiles"][prof_name]["noise"]
                self.assertTrue(nz["fp_mib_excluded"])
                self.assertIsNone(nz["fp_per_raw_file_mib"])
                self.assertIsNone(nz["fp_per_canonical_utf8_mib"])
                self.assertIsNone(nz["fp_per_1000_docs"])
                self.assertIsNone(nz["clean_doc_fp_rate"])
            self.assertIn("spamassassin", rep_spam["dataset_pins"])

            # 3) Exception mid-run still deletes tmp_jsonl and 0700 temp directory in try...finally
            leaked_paths: list[Path] = []

            def failing_cli(cmd: list[str]) -> eval_boundary2.CliResult:
                out_p = Path(_parse_cli_arg(cmd, "-o") or "")
                leaked_paths.append(out_p)
                raise RuntimeError("simulated mid-scan crash")

            with self.assertRaises(RuntimeError):
                eval_boundary2.evaluate_boundary2(
                    tier="tier_c",
                    external_dir=secret_corpus,
                    cli_runner=failing_cli,
                )
            self.assertEqual(len(leaked_paths), 1)
            self.assertFalse(leaked_paths[0].exists())
            self.assertFalse(leaked_paths[0].parent.exists())

            text_spam = eval_boundary2.format_text_report(rep_spam)
            self.assertIn("fp_mib_excluded=True", text_spam)
            self.assertIn("FP/MiB EXCLUDED", text_spam)

    def test_documents_v2_stdlib_stress_integration_with_mock_runner(self) -> None:
        from generators.gen_documents_v2 import write_documents_v2

        with tempfile.TemporaryDirectory() as tmp:
            docs_dir = Path(tmp) / "docs_v2"
            manifest = write_documents_v2(
                docs_dir,
                seed=20250303,
                suite="stdlib_stress",
                tool_finder=lambda _name: None,
            )
            manifest_path = docs_dir / "manifest.jsonl"

            record_calls_by_header: list[tuple[bool, list[str]]] = []

            def fake_cli_runner(cmd: list[str]) -> eval_boundary2.CliResult:
                stream_fmt = _parse_cli_arg(cmd, "--stream-out")
                if stream_fmt == "jsonl":
                    out_p = Path(_parse_cli_arg(cmd, "-o") or "")
                    rows_out: list[dict[str, Any]] = []
                    if any("baselines" in a for a in cmd):
                        for arg in cmd:
                            if arg.endswith(".txt") and Path(arg).is_file():
                                p = Path(arg)
                                if "prose_main.txt" in arg:
                                    rows_out.append(
                                        {
                                            "object_id": 1,
                                            "source_uri": p.resolve().as_uri(),
                                            "format": "txt",
                                            "detector_key": "ru.inn.10",
                                            "severity": "high",
                                            "confidence_bp": 9500,
                                            "masked_preview": "***",
                                            "locator": "bytes 0..10",
                                            "raw_value": next(
                                                ev["value"]
                                                for m in manifest
                                                if m["format"] == "txt" and m["variant"] == "main"
                                                for ev in m["expected_values"]
                                                if ev["detector_key"] == "ru.inn.10"
                                            ),
                                        }
                                    )
                    else:
                        # Emit 1 TP for txt/main and 1 TP for csv/tables_headerless
                        for m in manifest:
                            if m["status"] != "generated":
                                continue
                            if m["format"] in ("txt", "csv") and m["variant"] == "main" and m["expected_values"]:
                                ev = m["expected_values"][0]
                                rows_out.append(
                                    {
                                        "object_id": len(rows_out) + 1,
                                        "source_uri": (docs_dir / m["rel_path"]).resolve().as_uri(),
                                        "format": m["format"],
                                        "detector_key": ev["detector_key"],
                                        "severity": "high",
                                        "confidence_bp": 9500,
                                        "masked_preview": "***",
                                        "locator": "bytes 0..10",
                                        "raw_value": ev["value"],
                                    }
                                )
                    out_p.write_text("".join(json.dumps(r) + "\n" for r in rows_out), encoding="utf-8")
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 0, "errored_objects": 0}))

                # Per-file control call
                target_arg = next((a for a in cmd if str(docs_dir) in a), "")
                is_skipped = 1 if ("ole2" in target_arg or "pdf_complex" in target_arg or "pdf_scanned" in target_arg) else 0
                return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": is_skipped, "errored_objects": 0}))

            def fake_record_scanner(fields: Any, profile_name: str) -> list[Any]:
                names = [n for n, _ in fields]
                record_calls_by_header.append((all(n == "" for n in names), names))
                return []

            report = eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                packs=[],
                pubkeys=[],
                cli_runner=fake_cli_runner,
                record_scanner=fake_record_scanner,
            )

            cov = report["diagnostics"]["coverage"]
            self.assertEqual(cov["builtin_extractors_expected"], 22)
            self.assertEqual(len(cov["builtin_extractors_seen"]), 22)
            self.assertGreaterEqual(len(cov["encodings_seen"]), 5)

            miss_tools = report["diagnostics"]["not_generated_missing_tool"]
            self.assertGreater(miss_tools["total"], 0)
            for fmt in ("rar", "doc", "xls", "ppt", "msg"):
                self.assertIn(fmt, miss_tools["by_format"])
            self.assertNotIn("7z", miss_tools["by_format"])

            # Both headerless (all name == "") and with-headers (non-empty names) exercised
            self.assertTrue(any(is_hl for is_hl, _ in record_calls_by_header))
            self.assertTrue(any(not is_hl for is_hl, _ in record_calls_by_header))

            text_report = eval_boundary2.format_text_report(report)
            self.assertTrue(text_report.startswith("Boundary 2 Headline Score: End-to-End Recall"))
            self.assertIn("Attempted-Only Recall=", text_report)
            self.assertIn("FP/raw_MiB=", text_report)
            self.assertIn("FP/canon_MiB=", text_report)

    def test_builtin_errored_and_fallback_per_file_skip_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs_dir, manifest_path, _ = _create_synthetic_fixture(Path(tmp))
            per_file_checked: list[str] = []

            def fake_cli_runner(cmd: list[str]) -> eval_boundary2.CliResult:
                if _parse_cli_arg(cmd, "--stream-out") == "jsonl":
                    out_p = Path(_parse_cli_arg(cmd, "-o") or "")
                    if any("baselines" in a for a in cmd):
                        out_p.write_text("", encoding="utf-8")
                        return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 0, "errored_objects": 0}))
                    # Emit no findings for docx (will be marked errored via fallback per-file check)
                    # and emit findings for txt/main
                    rows = [
                        {
                            "object_id": 1,
                            "source_uri": (docs_dir / "txt/stdlib_prose_main.txt").resolve().as_uri(),
                            "format": "txt",
                            "detector_key": "ru.inn.10",
                            "severity": "high",
                            "confidence_bp": 9500,
                            "masked_preview": "***",
                            "locator": "bytes 0..10",
                            "raw_value": "7707083893",
                        },
                        {
                            "object_id": 1,
                            "source_uri": (docs_dir / "txt/stdlib_prose_main.txt").resolve().as_uri(),
                            "format": "txt",
                            "detector_key": "pii.email",
                            "severity": "medium",
                            "confidence_bp": 9400,
                            "masked_preview": "***",
                            "locator": "bytes 12..25",
                            "raw_value": "a@example.org",
                        },
                    ]
                    out_p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 1, "errored_objects": 1}))

                target_arg = next((a for a in cmd if str(docs_dir) in a), "")
                per_file_checked.append(Path(target_arg).name)
                if target_arg.endswith(".docx"):
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 0, "errored_objects": 1}))
                if target_arg.endswith(".ole2") or "pdf_complex" in target_arg:
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 1, "errored_objects": 0}))
                return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 0, "errored_objects": 0}))

            report = eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                packs=[],
                pubkeys=[],
                cli_runner=fake_cli_runner,
                record_scanner=lambda _f, _p: [],
            )

            # Fallback checked docx even though it is a builtin non-ole2 format
            self.assertIn("stdlib_tables_with_headers_main.docx", per_file_checked)
            bal_builtin = report["headline"]["profiles"]["balanced"]["builtin"]
            self.assertEqual(bal_builtin["counts"]["errored_objects"], 1)
            self.assertEqual(bal_builtin["per_format"]["docx"]["errored_fn"], 2)
            self.assertEqual(bal_builtin["per_format"]["docx"]["tp"], 0)
            # Attempted-Only excludes both skipped ole2 and errored docx
            bal_att = report["diagnostics"]["attempted_only"]["balanced"]["builtin"]
            self.assertEqual(bal_att["counts"]["errored_objects"], 0)
            self.assertEqual(bal_att["counts"]["skipped_objects"], 0)

    def test_protected_zero_clean_objects_and_pubkey_dir_expansion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            eml_dir = tmp_path / "spam_sample"
            eml_dir.mkdir()
            (eml_dir / "msg1.eml").write_bytes(b"From: a@example.com\n\nHi")

            pub_dir = tmp_path / "keys"
            pub_dir.mkdir()
            (pub_dir / "a.pub").write_text("00" * 32 + "\n", encoding="utf-8")
            (pub_dir / "b.pub").write_text("11" * 32 + "\n", encoding="utf-8")

            observed_pubkeys: list[str] = []

            def fake_cli(cmd: list[str]) -> eval_boundary2.CliResult:
                for i, tok in enumerate(cmd):
                    if tok == "--pubkey" and i + 1 < len(cmd):
                        observed_pubkeys.append(cmd[i + 1])
                out_p = Path(_parse_cli_arg(cmd, "-o") or "")
                out_p.write_text("", encoding="utf-8")
                return eval_boundary2.CliResult(
                    0,
                    stdout=json.dumps(
                        {
                            "discovered_objects": 100,
                            "discovered_bytes": 50_000,
                            "affected_objects": 0,
                            "clean_objects": 0,
                            "skipped_objects": 100,
                            "errored_objects": 0,
                            "total_occurrences": 0,
                            "duration_ms": 10,
                        }
                    ),
                )

            rep = eval_boundary2.evaluate_boundary2(
                tier="tier_a",
                external_dir=eml_dir,
                source_id="spamassassin",
                pubkeys=[pub_dir],
                cli_runner=fake_cli,
            )
            # Directory expanded into individual .pub files (never passed as directory to angryscan)
            self.assertTrue(observed_pubkeys)
            self.assertTrue(all(p.endswith(".pub") for p in observed_pubkeys))
            self.assertIn(str(pub_dir / "a.pub"), observed_pubkeys)
            self.assertIn(str(pub_dir / "b.pub"), observed_pubkeys)

            # clean_objects=0 must NOT be overwritten by fallback when skipped_objects=100
            ss = rep["headline"]["profiles"]["balanced"]["scan_summary"]
            self.assertEqual(ss["discovered_objects"], 100)
            self.assertEqual(ss["affected_objects"], 0)
            self.assertEqual(ss["clean_objects"], 0)
            self.assertEqual(ss["skipped_objects"], 100)
            self.assertEqual(ss["parsed_objects"], 0)
            self.assertEqual(ss["parse_success_rate"], 0.0)
            self.assertEqual(ss["total_occurrences"], 0)

    def test_clustered_source_group_disables_wilson_and_runs_bootstrap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs_dir, manifest_path, rows = _create_synthetic_fixture(Path(tmp))
            # Assign repeated source_group_id so documents are clustered
            for r in rows:
                r["source_group_id"] = "shared_group_A" if r["support_tier"] == "builtin" else "shared_group_B"
            _write_jsonl(manifest_path, rows)

            def fake_cli(cmd: list[str]) -> eval_boundary2.CliResult:
                if _parse_cli_arg(cmd, "--stream-out") == "jsonl":
                    out_p = Path(_parse_cli_arg(cmd, "-o") or "")
                    out_p.write_text("", encoding="utf-8")
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 0, "errored_objects": 0}))
                return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 0, "errored_objects": 0}))

            rep = eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                packs=[],
                pubkeys=[],
                cli_runner=fake_cli,
                record_scanner=lambda _f, _p: [],
                bootstrap_b=1000,
                seed=12345,
            )
            bal_builtin = rep["headline"]["profiles"]["balanced"]["builtin"]
            self.assertTrue(bal_builtin["clustered"])
            self.assertIsNone(bal_builtin["wilson_ci"])
            self.assertIsNone(bal_builtin["noise"]["wilson_ci"])
            self.assertIsNotNone(bal_builtin["bootstrap_ci"])

    def test_synthetic_rejects_path_traversal_and_symlink_escape_to_tier_a(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            docs_dir, manifest_path, rows = _create_synthetic_fixture(tmp_path)
            tier_a_dir = tmp_path / "tier_a"
            tier_a_dir.mkdir()
            secret_target = tier_a_dir / "leak.txt"
            secret_target.write_text("7707083893\n", encoding="utf-8")

            # 1) Relative path traversal `../tier_a/leak.txt`
            bad_rows = [dict(rows[0], rel_path="../tier_a/leak.txt")]
            _write_jsonl(manifest_path, bad_rows)
            with self.assertRaises(PrivacyPolicyError):
                eval_boundary2.evaluate_boundary2(
                    tier="synthetic",
                    manifest_path=manifest_path,
                    documents_dir=docs_dir,
                    packs=[],
                    pubkeys=[],
                    cli_runner=lambda _cmd: eval_boundary2.CliResult(0, stdout="{}"),
                )

            # 2) Symlink inside documents_dir resolving to tier_a
            sym_path = docs_dir / "txt" / "sym_leak.txt"
            os.symlink(secret_target, sym_path)
            sym_rows = [dict(rows[0], rel_path="txt/sym_leak.txt")]
            _write_jsonl(manifest_path, sym_rows)
            with self.assertRaises(PrivacyPolicyError):
                eval_boundary2.evaluate_boundary2(
                    tier="synthetic",
                    manifest_path=manifest_path,
                    documents_dir=docs_dir,
                    packs=[],
                    pubkeys=[],
                    cli_runner=lambda _cmd: eval_boundary2.CliResult(0, stdout="{}"),
                )

    def test_no_unnecessary_fallback_per_file_calls_when_must_check_explains_skips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs_dir, manifest_path, _ = _create_synthetic_fixture(Path(tmp))
            per_file_checked: list[str] = []

            def fake_cli_runner(cmd: list[str]) -> eval_boundary2.CliResult:
                if _parse_cli_arg(cmd, "--stream-out") == "jsonl":
                    out_p = Path(_parse_cli_arg(cmd, "-o") or "")
                    out_p.write_text("", encoding="utf-8")
                    # Batch reports 2 skips (which matches ole2 + pdf_complex in must_check)
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 2, "errored_objects": 0}))
                target_arg = next((a for a in cmd if str(docs_dir) in a), "")
                per_file_checked.append(Path(target_arg).name)
                sk = 1 if (target_arg.endswith(".ole2") or "pdf_complex" in target_arg) else 0
                return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": sk, "errored_objects": 0}))

            eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                packs=[],
                pubkeys=[],
                cli_runner=fake_cli_runner,
                record_scanner=lambda _f, _p: [],
            )
            # Clean noise builtin files should NOT be probed per-file when ole2 + pdf_complex already explained 2 skips
            self.assertNotIn("stdlib_prose_clean_noise.txt", per_file_checked)
            self.assertNotIn("stdlib_tables_with_headers_clean_noise.csv", per_file_checked)

    def test_protected_skipped_by_reason_0700_telemetry_without_source_uri_and_value_hmac_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secret_corpus = tmp_path / "tier_c_docs"
            secret_corpus.mkdir()
            secret_file = secret_corpus / "secret_contract_999.pdf"
            secret_file.write_bytes(b"%PDF-1.4\nencrypted\n")

            seen_cmds: list[list[str]] = []
            seen_telemetry_paths: list[Path] = []
            seen_profiles: list[dict[str, Any]] = []

            def fake_cli(cmd: list[str]) -> eval_boundary2.CliResult:
                seen_cmds.append(list(cmd))
                prof_p = Path(_parse_cli_arg(cmd, "--profile") or "")
                seen_profiles.append(tomllib.loads(prof_p.read_text(encoding="utf-8")))
                out_p = Path(_parse_cli_arg(cmd, "-o") or "")
                tel_arg = _parse_cli_arg(cmd, "--object-telemetry")
                has_hmac = "--include-value-hmac" in cmd
                if tel_arg is not None:
                    tel_p = Path(tel_arg)
                    seen_telemetry_paths.append(tel_p)
                    self.assertEqual(stat.S_IMODE(tel_p.parent.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE(tel_p.stat().st_mode), 0o600)
                    tel_p.write_text(
                        json.dumps(
                            {
                                "object_id": 1,
                                "source_uri": secret_file.resolve().as_uri(),
                                "format": "pdf",
                                "status": "skipped",
                                "skip_reason": "encrypted",
                                "error_kind": None,
                                "total_bytes": 19,
                                "occurrence_count": 0,
                            }
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                row = {
                    "object_id": 2,
                    "source_uri": secret_file.resolve().as_uri(),
                    "format": "txt",
                    "detector_key": "ru.inn.10",
                    "severity": "high",
                    "confidence_bp": 9500,
                    "masked_preview": "77***93",
                    "locator": "bytes 0..10",
                    "raw_value": None,
                }
                if has_hmac:
                    row["value_hmac"] = "a" * 64
                out_p.write_text(json.dumps(row) + "\n", encoding="utf-8")
                return eval_boundary2.CliResult(
                    0,
                    stdout=json.dumps(
                        {
                            "discovered_objects": 2,
                            "discovered_bytes": 100,
                            "affected_objects": 1,
                            "clean_objects": 0,
                            "skipped_objects": 1,
                            "skipped_by_reason": {"encrypted": 1},
                            "errored_objects": 0,
                            "total_occurrences": 1,
                            "duration_ms": 10,
                        }
                    ),
                )

            # Default run: no --object-telemetry and no --include-value-hmac
            rep_default = eval_boundary2.evaluate_boundary2(
                tier="tier_c",
                external_dir=secret_corpus,
                cli_runner=fake_cli,
            )
            for cmd in seen_cmds:
                self.assertNotIn("--object-telemetry", cmd)
                self.assertNotIn("--include-value-hmac", cmd)
            self.assertFalse(rep_default["include_value_hmac"])
            self.assertEqual(
                rep_default["headline"]["profiles"]["balanced"]["scan_summary"]["skipped_by_reason"],
                {"encrypted": 1},
            )

            # Opt-in --object-telemetry + --include-value-hmac on Tier A/C
            seen_cmds.clear()
            seen_profiles.clear()
            rep_opt = eval_boundary2.evaluate_boundary2(
                tier="tier_a",
                external_dir=secret_corpus,
                source_id="doclaynet",
                object_telemetry=True,
                include_value_hmac=True,
                cli_runner=fake_cli,
            )
            self.assertEqual(len(seen_telemetry_paths), 2)
            for tp in seen_telemetry_paths:
                self.assertFalse(tp.exists(), msg=f"Telemetry temp file leaked: {tp}")
                self.assertFalse(tp.parent.exists(), msg=f"Telemetry 0700 dir leaked: {tp.parent}")
            for cmd in seen_cmds:
                self.assertIn("--object-telemetry", cmd)
                self.assertIn("--include-value-hmac", cmd)
            for prof_cfg in seen_profiles:
                self.assertFalse(prof_cfg["include_raw_values"])
            self.assertTrue(rep_opt["include_value_hmac"])
            self.assertFalse(rep_opt["include_raw_values"])
            bal = rep_opt["headline"]["profiles"]["balanced"]
            self.assertTrue(bal["include_value_hmac"])
            self.assertEqual(bal["value_hmac_rows_count"], 1)
            self.assertEqual(bal["distinct_value_hmac_count"], 1)
            self.assertEqual(bal["scan_summary"]["skipped_by_reason"], {"encrypted": 1})
            tel_diag = rep_opt["diagnostics"]["object_telemetry"]["balanced"]
            self.assertEqual(tel_diag["by_skip_reason"], {"encrypted": 1})
            self.assertEqual(tel_diag["by_status"], {"skipped": 1})

            serialized = json.dumps(rep_opt, ensure_ascii=False)
            self.assertNotIn("source_uri", serialized)
            self.assertNotIn("secret_contract_999", serialized)
            self.assertNotIn("tier_c_docs", serialized)
            self.assertNotIn("77***93", serialized)

            # Crash during telemetry run still cleans up 0700 directory in try...finally
            crash_tel_paths: list[Path] = []

            def crashing_cli(cmd: list[str]) -> eval_boundary2.CliResult:
                tel_arg = _parse_cli_arg(cmd, "--object-telemetry")
                if tel_arg:
                    crash_tel_paths.append(Path(tel_arg))
                raise RuntimeError("crash mid-telemetry")

            with self.assertRaises(RuntimeError):
                eval_boundary2.evaluate_boundary2(
                    tier="tier_c",
                    external_dir=secret_corpus,
                    object_telemetry=True,
                    cli_runner=crashing_cli,
                )
            self.assertEqual(len(crash_tel_paths), 1)
            self.assertFalse(crash_tel_paths[0].exists())
            self.assertFalse(crash_tel_paths[0].parent.exists())

    def test_build_baseline_report_preserves_diagnostics_and_compares_without_raw_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            b1_hosted = {
                "headline": {
                    "profiles": {
                        "balanced": {
                            "exact": {
                                "micro": {"tp": 500, "fp": 20, "fn": 100, "precision": 0.961538, "recall": 0.833333, "f1": 0.892857},
                                "macro_supported": {"detectors_count": 103, "n_min": 10, "precision": 0.95, "recall": 0.84, "f1": 0.88},
                            },
                            "overlap": {"micro": {"tp": 520, "fp": 10, "fn": 80, "precision": 0.981132, "recall": 0.866667, "f1": 0.920354}},
                        },
                        "high_recall": {
                            "exact": {
                                "micro": {"tp": 540, "fp": 40, "fn": 60, "precision": 0.931034, "recall": 0.9, "f1": 0.915254},
                                "macro_supported": {"detectors_count": 103, "n_min": 10, "precision": 0.92, "recall": 0.91, "f1": 0.91},
                            },
                            "overlap": {"micro": {"tp": 550, "fp": 25, "fn": 50, "precision": 0.956522, "recall": 0.916667, "f1": 0.93617}},
                        },
                    },
                    "by_detector_profile_medium": {
                        "ru.inn.10": {
                            "balanced": {
                                "text": {"exact": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}, "overlap": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                                "record": {"exact": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}, "overlap": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                            }
                        }
                    },
                    "per_detector": {},
                },
                "provenance_tier": "tier_a",
                "eval_only": False,
                "splits_evaluated": ["holdout"],
                "docs_evaluated": 5150,
                "source_groups_count": 100,
                "clustered": True,
                "bootstrap_b": 1000,
                "seed": 42,
                "plan_detector_count": 103,
                "packs_sha256": {"ads.pii.ru.adspack": "11" * 32},
                "dataset_pins": {"nerel": {"registry_id": "nerel", "pin": "1.1"}},
                "python_env_lock_sha256": "stdlib-only",
                "diagnostics": {"by_sub_stratum": {"pdf_hard_wrap": {}, "nbsp_separator": {}}},
                "text": "RAW_TEXT_SHOULD_BE_STRIPPED",
                "fields": [{"name": "col", "value": "RAW_FIELD_SHOULD_BE_STRIPPED"}],
                "misses": [{"raw_value": "SECRET_PII_MUST_BE_STRIPPED", "source_uri": "/home/secret/file.txt"}],
            }
            b2_stdlib = {
                "boundary": "boundary_2",
                "tier": "synthetic",
                "provenance_tier": "tier_s",
                "eval_only": True,
                "bootstrap_b": 1000,
                "seed": 42,
                "headline": {
                    "metric": "end_to_end_recall",
                    "profiles": {
                        "balanced": {
                            "builtin": {
                                "micro": {"tp": 700, "fp": 10, "fn": 50, "precision": 0.985915, "recall": 0.933333, "f1": 0.958904},
                                "noise": {"fp_per_raw_file_mib": 12.5, "fp_per_canonical_utf8_mib": 6.2},
                                "counts": {"documents": 140, "processed_objects": 140, "skipped_objects": 0, "errored_objects": 0},
                            },
                            "future_plugin": {
                                "micro": {"tp": 50, "fp": 5, "fn": 150, "precision": 0.909091, "recall": 0.25, "f1": 0.392157},
                                "noise": {"fp_per_raw_file_mib": 40.0, "fp_per_canonical_utf8_mib": 100.0},
                                "counts": {"documents": 39, "processed_objects": 15, "skipped_objects": 24, "errored_objects": 0},
                            },
                        },
                        "high_recall": {
                            "builtin": {
                                "micro": {"tp": 720, "fp": 15, "fn": 30, "precision": 0.979592, "recall": 0.96, "f1": 0.969697},
                                "noise": {"fp_per_raw_file_mib": 15.0, "fp_per_canonical_utf8_mib": 7.5},
                                "counts": {"documents": 140, "processed_objects": 140, "skipped_objects": 0, "errored_objects": 0},
                            },
                            "future_plugin": {
                                "micro": {"tp": 60, "fp": 8, "fn": 140, "precision": 0.882353, "recall": 0.3, "f1": 0.447761},
                                "noise": {"fp_per_raw_file_mib": 50.0, "fp_per_canonical_utf8_mib": 120.0},
                                "counts": {"documents": 39, "processed_objects": 15, "skipped_objects": 24, "errored_objects": 0},
                            },
                        },
                    },
                },
                "diagnostics": {
                    "attempted_only": {
                        "balanced": {
                            "builtin": {"micro": {"tp": 700, "fp": 10, "fn": 50, "precision": 0.985915, "recall": 0.933333, "f1": 0.958904}},
                            "future_plugin": {"micro": {"tp": 50, "fp": 5, "fn": 20, "precision": 0.909091, "recall": 0.714286, "f1": 0.8}},
                        },
                        "high_recall": {
                            "builtin": {"micro": {"tp": 720, "fp": 15, "fn": 30, "precision": 0.979592, "recall": 0.96, "f1": 0.969697}},
                            "future_plugin": {"micro": {"tp": 60, "fp": 8, "fn": 10, "precision": 0.882353, "recall": 0.857143, "f1": 0.869565}},
                        },
                    },
                    "reveal_check": {
                        "enabled": True,
                        "scan_ulid": "01TESTSCANULID",
                        "checked_objects": 5,
                        "verified_findings": 12,
                        "skipped_over_limit": 0,
                        "consistent": True,
                    },
                    "coverage": {"builtin_extractors_expected": 18, "builtin_extractors_seen": ["builtin.text"]},
                    "locator_summary": {"balanced": {"by_format": {"text": {"total": 5}}}},
                    "not_generated_missing_tool": {"total": 9},
                },
                "packs_sha256": {"ads.pii.ru.adspack": "11" * 32, "ads.finance.adspack": "22" * 32},
                "python_env_lock_sha256": "stdlib-only",
                "misses": [{"raw_value": "ANOTHER_SECRET_PII_DO_NOT_LEAK"}],
            }
            b2_real = json.loads(json.dumps(b2_stdlib))
            b2_real["python_env_lock_sha256"] = "venv_lock_sha_abc"

            b1_p = tmp_path / "b1_hosted.json"
            b2_p = tmp_path / "b2_stdlib.json"
            b2_real_p = tmp_path / "b2_real.json"
            out_json = tmp_path / "m2-5f-baseline.json"
            out_md = tmp_path / "m2-5f-baseline.md"
            b1_p.write_text(json.dumps(b1_hosted), encoding="utf-8")
            b2_p.write_text(json.dumps(b2_stdlib), encoding="utf-8")
            b2_real_p.write_text(json.dumps(b2_real), encoding="utf-8")

            prev_p = REPO_ROOT / "baselines" / "m2-5e-baseline.json"
            baseline = build_baseline_report.build_baseline_report(
                boundary1_paths={"hosted_splits_holdout": b1_p},
                boundary2_paths={"stdlib_stress": b2_p, "real_writers_venv": b2_real_p},
                prev_baseline_path=prev_p,
                schema_version="m2-5f-baseline-v1",
                title="M2.5f Test Baseline",
            )
            md_text = build_baseline_report.format_baseline_markdown(baseline)
            out_json.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
            out_md.write_text(md_text, encoding="utf-8")

            # F1: "text" / "record" metric dicts and "text" in by_format MUST be preserved; string "text" / list "fields" MUST be stripped
            dpm = baseline["boundary1"]["hosted_splits_holdout"]["headline"]["by_detector_profile_medium"]
            self.assertIn("text", dpm["ru.inn.10"]["balanced"])
            self.assertIn("record", dpm["ru.inn.10"]["balanced"])
            self.assertIn("text", baseline["boundary2"]["stdlib_stress"]["diagnostics"]["locator_summary"]["balanced"]["by_format"])
            self.assertNotIn("text", baseline["boundary1"]["hosted_splits_holdout"])
            self.assertNotIn("fields", baseline["boundary1"]["hosted_splits_holdout"])

            # F2: reproducibility merges packs_sha256, dataset_pins, venv_real_writers, and angryscan_detectors_git_sha
            repro = baseline["reproducibility"]
            self.assertEqual(repro["packs_sha256"], {"ads.finance.adspack": "22" * 32, "ads.pii.ru.adspack": "11" * 32})
            self.assertIn("nerel", repro["dataset_pins"])
            self.assertEqual(repro["python_env_lock_sha256"]["venv_real_writers"], "venv_lock_sha_abc")
            if (REPO_ROOT.parent / "angryscan-detectors" / ".git").exists():
                self.assertIsInstance(repro["angryscan_detectors_git_sha"], str)

            # Unfiltered diagnostics.attempted_only and diagnostics.reveal_check MUST be preserved!
            b2_saved = baseline["boundary2"]["stdlib_stress"]
            self.assertEqual(b2_saved["diagnostics"]["attempted_only"], b2_stdlib["diagnostics"]["attempted_only"])
            self.assertEqual(b2_saved["diagnostics"]["reveal_check"], b2_stdlib["diagnostics"]["reveal_check"])
            self.assertTrue(b2_saved["diagnostics"]["reveal_check"]["enabled"])
            self.assertTrue(b2_saved["diagnostics"]["reveal_check"]["consistent"])

            # Zero raw PII or misses leaked
            dumped = out_json.read_text(encoding="utf-8") + "\n" + md_text
            self.assertNotIn("SECRET_PII_MUST_BE_STRIPPED", dumped)
            self.assertNotIn("ANOTHER_SECRET_PII_DO_NOT_LEAK", dumped)
            self.assertNotIn("RAW_TEXT_SHOULD_BE_STRIPPED", dumped)
            self.assertNotIn("RAW_FIELD_SHOULD_BE_STRIPPED", dumped)
            self.assertNotIn("misses", baseline["boundary1"]["hosted_splits_holdout"])
            self.assertNotIn("misses", b2_saved)

            # Comparison table M2.5e -> M2.5f present
            self.assertIn("comparison", baseline)
            self.assertIn("M2.5e -> M2.5f", md_text)
            self.assertIn("hosted_splits_holdout", md_text)
            self.assertIn("stdlib_stress", md_text)

            # Rejects Boundary 2 report without enabled reveal_check unless allow_disabled_reveal=True
            b2_no_rev = json.loads(json.dumps(b2_stdlib))
            b2_no_rev["diagnostics"]["reveal_check"] = {"enabled": False}
            b2_no_rev_p = tmp_path / "b2_no_rev.json"
            b2_no_rev_p.write_text(json.dumps(b2_no_rev), encoding="utf-8")
            with self.assertRaises(ValueError):
                build_baseline_report.build_baseline_report(
                    boundary1_paths={"hosted_splits_holdout": b1_p},
                    boundary2_paths={"stdlib_stress": b2_no_rev_p},
                )

    def test_plugin_dir_install_and_stratified_reveal_on_new_builtin_and_official_plugins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            docs_dir, manifest_path, rows = _create_synthetic_fixture(tmp_path)
            # Add new builtin formats (mbox, rtf, 7z) so reveal stratification covers all new builtin + official_plugins
            prose_txt = (docs_dir / "baselines/prose_main.txt").read_text(encoding="utf-8")
            exp_prose = [
                {"detector_key": "ru.inn.10", "value": "7707083893"},
                {"detector_key": "pii.email", "value": "a@example.org"},
            ]
            extra_specs = [
                ("mbox", "mbox/stdlib_prose_main.mbox", "builtin", "builtin.mbox", b"From a@b Wed Jan 1 00:00:00 2025\n\n" + prose_txt.encode("utf-8")),
                ("rtf", "rtf/stdlib_prose_main.rtf", "builtin", "builtin.rtf", b"{\\rtf1 7707083893 a@example.org}"),
                ("7z", "7z/stdlib_prose_main.7z", "builtin", "builtin.sevenz", b"7z\xbc\xaf\x27\x1c\x00\x04dummy"),
            ]
            for fmt_id, rel, tier, ext_id, data in extra_specs:
                fp = docs_dir / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_bytes(data)
                rows.append(
                    {
                        "id": f"{fmt_id}__stdlib__prose__main",
                        "rel_path": rel,
                        "format": fmt_id,
                        "support_tier": tier,
                        "extractor_id": ext_id,
                        "encoding": "binary",
                        "archetype": "prose",
                        "baseline_kind": "txt",
                        "baseline_rel_path": "baselines/prose_main.txt",
                        "status": "generated",
                        "is_clean_noise": False,
                        "raw_file_bytes": len(data),
                        "canonical_utf8_bytes": len(prose_txt.encode("utf-8")),
                        "expected_values": exp_prose,
                    }
                )
            _write_jsonl(manifest_path, rows)

            # Create fake signed .adsbundle files in plugin_dir
            plugin_dir = tmp_path / "signed_bundles"
            plugin_dir.mkdir()
            bundle_a = plugin_dir / "ads-extractor-legacy-office.adsbundle"
            bundle_b = plugin_dir / "ads-extractor-pdfium.adsbundle"
            bundle_c = plugin_dir / "ads-extractor-sqlite.adsbundle"
            for b in (bundle_a, bundle_b, bundle_c):
                b.write_bytes(b"ADSBUNDLE")
            plugin_key = "ab" * 32

            plugin_install_cmds: list[list[str]] = []
            reveal_scan_targets: list[str] = []

            def fake_cli_runner(cmd: list[str]) -> eval_boundary2.CliResult:
                if "plugin" in cmd and "install" in cmd:
                    plugin_install_cmds.append(list(cmd))
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"installed": True}))

                if "reveal" in cmd:
                    scan_ulid = _parse_cli_arg(cmd, "--scan") or "01REV"
                    obj_id = int(_parse_cli_arg(cmd, "--object") or "1")
                    return eval_boundary2.CliResult(
                        0,
                        stdout=json.dumps(
                            {
                                "scan_ulid": scan_ulid,
                                "object_id": obj_id,
                                "findings": [
                                    {
                                        "finding_index": 0,
                                        "detector_id": 1,
                                        "detector_key": "ru.inn.10",
                                        "severity": "high",
                                        "outcome": "revealed",
                                        "verify_status": "verified",
                                        "mode": "raw",
                                        "matched_value": "7707083893",
                                    }
                                ],
                            }
                        ),
                    )

                stream_fmt = _parse_cli_arg(cmd, "--stream-out")
                if stream_fmt == "jsonl":
                    out_p = Path(_parse_cli_arg(cmd, "-o") or "")
                    if "--save-store" in cmd:
                        targets = [a for a in cmd if str(docs_dir) in a and "baselines" not in a]
                        reveal_scan_targets.extend(targets)
                        out_rows = []
                        for idx, t in enumerate(targets, start=1):
                            out_rows.append(
                                {
                                    "object_id": idx,
                                    "source_uri": Path(t).resolve().as_uri(),
                                    "format": Path(t).suffix.lstrip("."),
                                    "detector_key": "ru.inn.10",
                                    "severity": "high",
                                    "confidence_bp": 9500,
                                    "masked_preview": "***",
                                    "locator": "bytes 0..10",
                                    "raw_value": "7707083893",
                                }
                            )
                        out_p.write_text("".join(json.dumps(r) + "\n" for r in out_rows), encoding="utf-8")
                        return eval_boundary2.CliResult(
                            0,
                            stdout=json.dumps({"scan_ulid": "01JPLUGREV0000000000000000", "skipped_objects": 0, "errored_objects": 0}),
                        )

                    if any("baselines" in a for a in cmd):
                        out_p.write_text("", encoding="utf-8")
                        return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 0, "errored_objects": 0}))

                    # Emit findings for all generated non-clean, non-ocr files (including ole2, pdf_complex, sqlite, eml, mbox, rtf, 7z)
                    out_rows = []
                    for r in rows:
                        if r["status"] != "generated" or r.get("is_clean_noise") or r["support_tier"] == "future_plugin_ocr":
                            continue
                        out_rows.append(
                            {
                                "object_id": len(out_rows) + 1,
                                "source_uri": (docs_dir / r["rel_path"]).resolve().as_uri(),
                                "format": r["format"],
                                "detector_key": "ru.inn.10",
                                "severity": "high",
                                "confidence_bp": 9500,
                                "masked_preview": "***",
                                "locator": "bytes 0..10",
                                "raw_value": "7707083893",
                            }
                        )
                    out_p.write_text("".join(json.dumps(r) + "\n" for r in out_rows), encoding="utf-8")
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 1, "errored_objects": 0}))

                target_arg = next((a for a in cmd if str(docs_dir) in a), "")
                sk = 1 if "pdf_scanned" in target_arg else 0
                return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": sk, "errored_objects": 0}))

            report = eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                packs=[],
                pubkeys=[],
                check_reveal=True,
                plugin_dir=plugin_dir,
                plugin_pubkey=plugin_key,
                cli_runner=fake_cli_runner,
                record_scanner=lambda _f, _p: [],
            )

            # 3 bundles installed into main ws + 3 bundles installed into reveal_ws = 6 install calls
            self.assertEqual(len(plugin_install_cmds), 6)
            for cmd in plugin_install_cmds:
                self.assertIn("plugin", cmd)
                self.assertIn("install", cmd)
                self.assertIn("--pubkey", cmd)
                self.assertIn(plugin_key, cmd)
                self.assertIn("--trust", cmd)
                self.assertIn("--enable", cmd)

            # Sanitized plugin metadata (basenames only, zero local paths or raw keys)
            self.assertEqual(
                report["plugins"],
                {
                    "enabled": True,
                    "bundle_count": 3,
                    "bundles_installed": [
                        "ads-extractor-legacy-office.adsbundle",
                        "ads-extractor-pdfium.adsbundle",
                        "ads-extractor-sqlite.adsbundle",
                    ],
                    "pubkey_provided": True,
                    "no_engines": False,
                },
            )
            serialized = json.dumps(report, ensure_ascii=False)
            self.assertNotIn(str(plugin_dir), serialized)
            self.assertNotIn(plugin_key, serialized)

            # Stratified reveal check covered new builtin (eml, mbox, rtf, 7z) AND official_plugins (ole2, pdf_complex, sqlite)
            rev = report["diagnostics"]["reveal_check"]
            self.assertTrue(rev["enabled"])
            self.assertTrue(rev["consistent"])
            for fmt in ("eml", "mbox", "rtf", "7z"):
                self.assertIn(fmt, rev["selected_by_tier"]["builtin"])
            for fmt in ("ole2", "pdf_complex", "sqlite"):
                self.assertIn(fmt, rev["selected_by_tier"]["official_plugins"])

            # Single .adsbundle file also accepted for --plugin-dir
            plugin_install_cmds.clear()
            rep_single = eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                packs=[],
                pubkeys=[],
                check_reveal=False,
                plugin_dir=bundle_a,
                plugin_pubkey=plugin_key,
                cli_runner=fake_cli_runner,
                record_scanner=lambda _f, _p: [],
            )
            self.assertEqual(len(plugin_install_cmds), 1)
            self.assertEqual(rep_single["plugins"]["bundles_installed"], ["ads-extractor-legacy-office.adsbundle"])

    def test_build_baseline_report_m2_5f_to_m3a_three_tiers_and_separate_plugin_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            def _make_m3a_b2(*, plugins_enabled: bool, official_r: float) -> dict[str, Any]:
                return {
                    "boundary": "boundary_2",
                    "tier": "synthetic",
                    "provenance_tier": "tier_s",
                    "eval_only": True,
                    "plugins": {
                        "enabled": plugins_enabled,
                        "bundle_count": 5 if plugins_enabled else 0,
                        "bundles_installed": ["ads-extractor-pdfium.adsbundle"] if plugins_enabled else [],
                        "pubkey_provided": plugins_enabled,
                    },
                    "headline": {
                        "metric": "end_to_end_recall",
                        "profiles": {
                            "balanced": {
                                "builtin": {
                                    "micro": {"tp": 800, "fp": 10, "fn": 40, "precision": 0.987654, "recall": 0.952381, "f1": 0.969697},
                                    "noise": {"fp_per_raw_file_mib": 10.0, "fp_per_canonical_utf8_mib": 5.0},
                                    "counts": {"documents": 160, "processed_objects": 160, "skipped_objects": 0, "errored_objects": 0},
                                },
                                "official_plugins": {
                                    "micro": {"tp": int(100 * official_r), "fp": 2, "fn": int(100 * (1 - official_r)), "precision": 0.97, "recall": official_r, "f1": official_r},
                                    "noise": {"fp_per_raw_file_mib": 5.0, "fp_per_canonical_utf8_mib": 5.0},
                                    "counts": {"documents": 20, "processed_objects": 20 if plugins_enabled else 0, "skipped_objects": 0 if plugins_enabled else 20, "errored_objects": 0},
                                },
                                "future_plugin_ocr": {
                                    "micro": {"tp": 0, "fp": 0, "fn": 60, "precision": 0.0, "recall": 0.0, "f1": 0.0},
                                    "noise": {"fp_per_raw_file_mib": 0.0, "fp_per_canonical_utf8_mib": 0.0},
                                    "counts": {"documents": 9, "processed_objects": 0, "skipped_objects": 9, "errored_objects": 0},
                                },
                            },
                            "high_recall": {
                                "builtin": {
                                    "micro": {"tp": 820, "fp": 15, "fn": 20, "precision": 0.982036, "recall": 0.97619, "f1": 0.979104},
                                    "noise": {"fp_per_raw_file_mib": 12.0, "fp_per_canonical_utf8_mib": 6.0},
                                    "counts": {"documents": 160, "processed_objects": 160, "skipped_objects": 0, "errored_objects": 0},
                                },
                                "official_plugins": {
                                    "micro": {"tp": int(100 * official_r), "fp": 3, "fn": int(100 * (1 - official_r)), "precision": 0.96, "recall": official_r, "f1": official_r},
                                    "noise": {"fp_per_raw_file_mib": 6.0, "fp_per_canonical_utf8_mib": 6.0},
                                    "counts": {"documents": 20, "processed_objects": 20 if plugins_enabled else 0, "skipped_objects": 0 if plugins_enabled else 20, "errored_objects": 0},
                                },
                                "future_plugin_ocr": {
                                    "micro": {"tp": 0, "fp": 0, "fn": 60, "precision": 0.0, "recall": 0.0, "f1": 0.0},
                                    "noise": {"fp_per_raw_file_mib": 0.0, "fp_per_canonical_utf8_mib": 0.0},
                                    "counts": {"documents": 9, "processed_objects": 0, "skipped_objects": 9, "errored_objects": 0},
                                },
                            },
                        },
                    },
                    "diagnostics": {
                        "attempted_only": {
                            "balanced": {
                                "builtin": {"micro": {"tp": 800, "fp": 10, "fn": 40, "precision": 0.987654, "recall": 0.952381, "f1": 0.969697}},
                                "official_plugins": {"micro": {"tp": int(100 * official_r), "fp": 2, "fn": 0, "precision": 0.97, "recall": official_r, "f1": official_r}},
                                "future_plugin_ocr": {"micro": {"tp": 0, "fp": 0, "fn": 0, "precision": 0.0, "recall": 0.0, "f1": 0.0}},
                            },
                            "high_recall": {
                                "builtin": {"micro": {"tp": 820, "fp": 15, "fn": 20, "precision": 0.982036, "recall": 0.97619, "f1": 0.979104}},
                                "official_plugins": {"micro": {"tp": int(100 * official_r), "fp": 3, "fn": 0, "precision": 0.96, "recall": official_r, "f1": official_r}},
                                "future_plugin_ocr": {"micro": {"tp": 0, "fp": 0, "fn": 0, "precision": 0.0, "recall": 0.0, "f1": 0.0}},
                            },
                        },
                        "reveal_check": {
                            "enabled": True,
                            "scan_ulid": "01M3AREVEAL",
                            "checked_objects": 12 if plugins_enabled else 9,
                            "verified_findings": 40,
                            "selected_formats": ["7z", "eml", "mbox", "ole2", "pdf_complex", "rtf", "sqlite"] if plugins_enabled else ["7z", "eml", "mbox", "rtf"],
                            "consistent": True,
                        },
                    },
                    "packs_sha256": {"ads.pii.ru.adspack": "11" * 32},
                    "python_env_lock_sha256": "stdlib-only",
                }

            b2_no_plug = tmp_path / "b2_stdlib.json"
            b2_with_plug = tmp_path / "b2_stdlib_plugins.json"
            b2_no_plug.write_text(json.dumps(_make_m3a_b2(plugins_enabled=False, official_r=0.0)), encoding="utf-8")
            b2_with_plug.write_text(json.dumps(_make_m3a_b2(plugins_enabled=True, official_r=0.85)), encoding="utf-8")

            prev_m25f = REPO_ROOT / "baselines" / "m2-5f-baseline.json"
            baseline = build_baseline_report.build_baseline_report(
                boundary2_paths={
                    "stdlib_stress": b2_no_plug,
                    "stdlib_stress_with_plugins": b2_with_plug,
                },
                prev_baseline_path=prev_m25f,
                schema_version="m3a-baseline-v1",
                title="M3a Plugin Host & Official Format Plugins",
            )
            md_text = build_baseline_report.format_baseline_markdown(baseline)

            cmp_sec = baseline["comparison"]
            self.assertEqual(cmp_sec["label"], "M2.5f -> M3a")
            self.assertIn("tier_shift_notes", cmp_sec)
            self.assertIn("stdlib_stress", cmp_sec["boundary2"])
            self.assertIn("stdlib_stress_with_plugins", cmp_sec["boundary2"])
            self.assertEqual(
                cmp_sec["boundary2"]["stdlib_stress_with_plugins"]["balanced/official_plugins"]["prev_tier"],
                "future_plugin",
            )
            self.assertIn("M2.5f -> M3a", md_text)
            self.assertIn("official_plugins", md_text)
            self.assertIn("future_plugin_ocr", md_text)
            self.assertIn("Tier Denominator & Fixture Notes", md_text)
            self.assertIn("0xA5EC", md_text)
            self.assertTrue(baseline["boundary2"]["stdlib_stress_with_plugins"]["diagnostics"]["reveal_check"]["consistent"])
            self.assertIn("attempted_only", baseline["boundary2"]["stdlib_stress_with_plugins"]["diagnostics"])

    def test_no_engines_forwarding_engine_telemetry_and_require_engine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs_dir, manifest_path, _ = _create_synthetic_fixture(root)
            ext_dir = root / "ext_corpus"
            ext_dir.mkdir()
            (ext_dir / "doc.txt").write_text("hello world\n", encoding="utf-8")

            def _sample_engine_diag(
                *,
                include_backend: bool = True,
                fallback_rule_count: int = 0,
                compact_fallback_active: bool = False,
            ) -> dict[str, Any]:
                backends = (
                    [
                        {
                            "backend_id": "vectorscan",
                            "database_bytes": 1234567,
                            "scratch_bytes": 65536,
                            "claimed_rule_count": 63,
                            "som_rule_count": 39,
                            "end_only_rule_count": 24,
                            "fallback_rule_count": fallback_rule_count,
                            "compact_fallback_active": compact_fallback_active,
                        }
                    ]
                    if include_backend
                    else []
                )
                return {
                    "rust_tier": "Empty" if include_backend else "Hybrid",
                    "dense_dfa_status": "Empty",
                    "regex_lane_rule_count": 0,
                    "anchor_lane_rule_count": 12,
                    "token_lane_rule_count": 18,
                    "active_backends": backends,
                    "total_rules": 103,
                    "user_regex_diagnostics": [],
                    "estimated_rust_fallback_rules": fallback_rule_count,
                    "warnings": [],
                }

            seen_scan_cmds: list[list[str]] = []

            def _make_cli(engine_diag: dict[str, Any] | None, *, hgu: int = 0) -> eval_boundary2.CliRunner:
                def _runner(cmd: list[str]) -> eval_boundary2.CliResult:
                    if "scan" in cmd:
                        seen_scan_cmds.append(list(cmd))
                        out_arg = _parse_cli_arg(cmd, "-o")
                        if out_arg is not None:
                            row = {
                                "object_id": 1,
                                "source_uri": (docs_dir / "txt/stdlib_prose_main.txt").resolve().as_uri(),
                                "detector_key": "ru.inn.10",
                                "raw_value": "7707083893",
                                "locator": "bytes 0..10",
                                "format": "txt",
                            }
                            Path(out_arg).write_text(json.dumps(row) + "\n", encoding="utf-8")
                        summary_obj: dict[str, Any] = {
                            "scan_ulid": "01TESTENGINE00000000000000",
                            "discovered_objects": 1,
                            "skipped_objects": 0,
                            "errored_objects": 0,
                            "hybrid_gave_up_count": hgu,
                        }
                        if engine_diag is not None:
                            summary_obj["engine_diagnostics"] = engine_diag
                        return eval_boundary2.CliResult(0, stdout=json.dumps(summary_obj))
                    if "reveal" in cmd:
                        return eval_boundary2.CliResult(
                            0,
                            stdout=json.dumps(
                                {
                                    "scan_ulid": "01TESTENGINE00000000000000",
                                    "object_id": 1,
                                    "findings": [
                                        {
                                            "detector_key": "ru.inn.10",
                                            "outcome": "revealed",
                                            "verify_status": "verified",
                                            "matched_value": "7707083893",
                                        }
                                    ],
                                }
                            ),
                        )
                    return eval_boundary2.CliResult(0, stdout="{}")

                return _runner

            # 1) Synthetic mode with no_engines=True + check_reveal=True: every `angryscan scan` call gets --no-engines
            seen_scan_cmds.clear()
            rep_no_eng = eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                angryscan_bin=Path("/fake/angryscan"),
                packs=[root / "packs"],
                pubkeys=[root / "packs.pub"],
                check_reveal=True,
                no_engines=True,
                cli_runner=_make_cli(_sample_engine_diag(include_backend=False), hgu=2),
                record_scanner=lambda fields, prof: [],
                bootstrap_b=1000,
            )
            self.assertGreaterEqual(len(seen_scan_cmds), 5)
            for sc in seen_scan_cmds:
                self.assertIn("--no-engines", sc, msg=f"Missing --no-engines in scan cmd: {sc}")
            self.assertTrue(rep_no_eng["plugins"]["no_engines"])
            et_bal = rep_no_eng["diagnostics"]["engine_telemetry"]["balanced"]
            self.assertEqual(et_bal["hybrid_gave_up_count"], 2)
            self.assertEqual(et_bal["rust_tier"], "Hybrid")
            self.assertEqual(et_bal["active_backends"], [])

            # 2) Synthetic mode with require_engine="vectorscan": passes when active & clean
            rep_req_ok = eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                angryscan_bin=Path("/fake/angryscan"),
                packs=[root / "packs"],
                pubkeys=[root / "packs.pub"],
                require_engine="vectorscan",
                cli_runner=_make_cli(_sample_engine_diag(include_backend=True), hgu=0),
                record_scanner=lambda fields, prof: [],
                bootstrap_b=1000,
            )
            self.assertFalse(rep_req_ok["plugins"]["no_engines"])
            self.assertEqual(
                rep_req_ok["diagnostics"]["engine_telemetry"]["balanced"]["active_backends"][0]["backend_id"],
                "vectorscan",
            )
            self.assertEqual(
                rep_req_ok["diagnostics"]["engine_telemetry"]["high_recall"]["rust_tier"],
                "Empty",
            )

            # 3) Synthetic mode with require_engine="vectorscan": fails on missing backend / compact_fallback / fallback_rules
            with self.assertRaises(RuntimeError):
                eval_boundary2.evaluate_boundary2(
                    tier="synthetic",
                    manifest_path=manifest_path,
                    documents_dir=docs_dir,
                    angryscan_bin=Path("/fake/angryscan"),
                    packs=[root / "packs"],
                    pubkeys=[root / "packs.pub"],
                    require_engine="vectorscan",
                    cli_runner=_make_cli(_sample_engine_diag(include_backend=False)),
                    record_scanner=lambda fields, prof: [],
                    bootstrap_b=1000,
                )
            with self.assertRaises(RuntimeError):
                eval_boundary2.evaluate_boundary2(
                    tier="synthetic",
                    manifest_path=manifest_path,
                    documents_dir=docs_dir,
                    angryscan_bin=Path("/fake/angryscan"),
                    packs=[root / "packs"],
                    pubkeys=[root / "packs.pub"],
                    require_engine="vectorscan",
                    cli_runner=_make_cli(_sample_engine_diag(compact_fallback_active=True)),
                    record_scanner=lambda fields, prof: [],
                    bootstrap_b=1000,
                )
            with self.assertRaises(RuntimeError):
                eval_boundary2.evaluate_boundary2(
                    tier="synthetic",
                    manifest_path=manifest_path,
                    documents_dir=docs_dir,
                    angryscan_bin=Path("/fake/angryscan"),
                    packs=[root / "packs"],
                    pubkeys=[root / "packs.pub"],
                    require_engine="vectorscan",
                    cli_runner=_make_cli(_sample_engine_diag(fallback_rule_count=1)),
                    record_scanner=lambda fields, prof: [],
                    bootstrap_b=1000,
                )

            # 4) Protected mode forwards --no-engines, stores engine_telemetry, and enforces require_engine
            seen_scan_cmds.clear()
            rep_prot = eval_boundary2.evaluate_boundary2(
                tier="tier_c",
                external_dir=ext_dir,
                angryscan_bin=Path("/fake/angryscan"),
                packs=[root / "packs"],
                pubkeys=[root / "packs.pub"],
                no_engines=True,
                cli_runner=_make_cli(_sample_engine_diag(include_backend=False), hgu=1),
                bootstrap_b=1000,
            )
            self.assertEqual(len(seen_scan_cmds), 2)
            for sc in seen_scan_cmds:
                self.assertIn("--no-engines", sc)
            self.assertTrue(rep_prot["plugins"]["no_engines"])
            self.assertEqual(rep_prot["diagnostics"]["engine_telemetry"]["balanced"]["hybrid_gave_up_count"], 1)

            with self.assertRaises(RuntimeError):
                eval_boundary2.evaluate_boundary2(
                    tier="tier_c",
                    external_dir=ext_dir,
                    angryscan_bin=Path("/fake/angryscan"),
                    packs=[root / "packs"],
                    pubkeys=[root / "packs.pub"],
                    require_engine="vectorscan",
                    cli_runner=_make_cli(None),
                    bootstrap_b=1000,
                )

            # 5) CLI parser accepts --no-engines and --require-engine
            parsed = eval_boundary2.build_parser().parse_args(["--no-engines", "--require-engine", "vectorscan"])
            self.assertTrue(parsed.no_engines)
            self.assertEqual(parsed.require_engine, "vectorscan")

    def test_extract_engine_telemetry_fail_closed_sanitization_and_multi_backend_validation(self) -> None:
        # F1/F12: missing or invalid hybrid_gave_up_count / estimated_rust_fallback_rules -> None (not 0)
        tel_missing = eval_boundary2._extract_engine_telemetry(
            {
                "engine_diagnostics": {
                    "rust_tier": "Empty",
                    "active_backends": [
                        {
                            "backend_id": "vectorscan",
                            "database_bytes": 1000,
                            "scratch_bytes": 512,
                            "fallback_rule_count": 0,
                            "compact_fallback_active": False,
                        }
                    ],
                    "warnings": ["warn at /home/secretuser/plugin.so and /tmp/scratch.bin"],
                    "user_regex_diagnostics": [{"raw_value": "SECRET_PII", "msg": "/tmp/rule.txt"}],
                }
            }
        )
        self.assertIsNone(tel_missing["hybrid_gave_up_count"])
        self.assertIsNone(tel_missing["estimated_rust_fallback_rules"])
        ser = json.dumps(tel_missing)
        self.assertNotIn("/home/secretuser", ser)
        self.assertNotIn("/tmp/", ser)
        self.assertNotIn("SECRET_PII", ser)

        # Bool / string values also produce None
        tel_bad_types = eval_boundary2._extract_engine_telemetry(
            {
                "hybrid_gave_up_count": False,
                "engine_diagnostics": {
                    "estimated_rust_fallback_rules": True,
                    "active_backends": [],
                },
            }
        )
        self.assertIsNone(tel_bad_types["hybrid_gave_up_count"])
        self.assertIsNone(tel_bad_types["estimated_rust_fallback_rules"])

        # End-to-end: eval_boundary2._extract_engine_telemetry -> build_baseline_report._build_m3b_vectorscan_summary
        b2_rep = {
            "plugins": {"no_engines": False, "bundles_installed": ["ads-engine-vectorscan.adsbundle"]},
            "headline": {"profiles": {"balanced": {}}},
            "diagnostics": {
                "reveal_check": {"enabled": True, "consistent": True},
                "engine_telemetry": {"balanced": tel_missing},
            },
        }
        summary = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None,
            parity_gate=None,
            b1_out={},
            b2_out={"stdlib_stress_vectorscan": b2_rep},
        )
        self.assertFalse(summary["gates"]["vectorscan_active_no_fallback"])
        self.assertFalse(summary["gates"]["hybrid_gave_up_zero"])
        self.assertFalse(summary["gates"]["all_passed"])

        # F2/F17: _validate_required_engine fails on missing/nonzero estimated_rust_fallback_rules
        with self.assertRaises(RuntimeError):
            eval_boundary2._validate_required_engine(
                tel_missing, require_engine="vectorscan", prof_name="balanced"
            )

        # F2/F17: _validate_required_engine checks ALL matched backends, not only the first
        tel_multi = eval_boundary2._extract_engine_telemetry(
            {
                "hybrid_gave_up_count": 0,
                "engine_diagnostics": {
                    "estimated_rust_fallback_rules": 0,
                    "active_backends": [
                        {
                            "backend_id": "vectorscan",
                            "fallback_rule_count": 0,
                            "compact_fallback_active": False,
                        },
                        {
                            "backend_id": "vectorscan",
                            "fallback_rule_count": 1,
                            "compact_fallback_active": False,
                        },
                    ],
                },
            }
        )
        with self.assertRaises(RuntimeError):
            eval_boundary2._validate_required_engine(
                tel_multi, require_engine="vectorscan", prof_name="balanced"
            )


if __name__ == "__main__":
    unittest.main()
