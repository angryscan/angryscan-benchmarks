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
    """Create a compact synthetic documents_v2 fixture covering builtin, future_plugin, baselines, and missing tools."""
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
        "eml/stdlib_prose_main.eml": b"Subject: Test\n\n" + prose_txt.encode("utf-8"),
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
            "support_tier": "builtin",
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
            "support_tier": "future_plugin",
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
            "id": "eml__stdlib__prose__main",
            "rel_path": "eml/stdlib_prose_main.eml",
            "format": "eml",
            "support_tier": "future_plugin",
            "extractor_id": None,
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
            "id": "7z__cli__prose__main",
            "rel_path": "7z/cli_prose_main.7z",
            "format": "7z",
            "support_tier": "future_plugin",
            "extractor_id": None,
            "encoding": "binary",
            "archetype": "prose",
            "baseline_kind": "txt",
            "baseline_rel_path": "baselines/prose_main.txt",
            "status": "not_generated_missing_tool",
            "missing_tool": "7z",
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
                    emit_doc("eml/stdlib_prose_main.eml", "eml", "pii.email", "a@example.org", "bytes 30..43")

                    out_p.write_text("".join(json.dumps(r) + "\n" for r in rows_out), encoding="utf-8")
                    return eval_boundary2.CliResult(0, stdout=json.dumps({"skipped_objects": 2, "errored_objects": 0}))

                # Per-file --json scan <file> --no-store control call
                target_file = next((a for a in cmd if str(docs_dir) in a), "")
                if target_file.endswith(".ole2") or "pdf_complex" in target_file:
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

            # 4. Separate builtin vs future_plugin, End-to-End vs Attempted-Only Recall, and missing_tool counter
            bal_builtin = report["headline"]["profiles"]["balanced"]["builtin"]
            bal_future = report["headline"]["profiles"]["balanced"]["future_plugin"]
            # builtin expected = txt(2) + csv(2) + docx(2) + zip(2) + ole2(2, skipped!) = 10; TP = 2+1+2+2+0 = 7
            self.assertEqual(bal_builtin["micro"]["tp"], 7)
            self.assertEqual(bal_builtin["micro"]["fn"], 3)
            self.assertAlmostEqual(bal_builtin["micro"]["recall"], 0.7, places=5)
            self.assertEqual(bal_builtin["counts"]["skipped_objects"], 1)

            # Attempted-Only excludes skipped ole2 -> TP=7, FN=1 (csv missed inn), recall = 7/8 = 0.875
            bal_builtin_att = report["diagnostics"]["attempted_only"]["balanced"]["builtin"]
            self.assertEqual(bal_builtin_att["micro"]["tp"], 7)
            self.assertEqual(bal_builtin_att["micro"]["fn"], 1)
            self.assertAlmostEqual(bal_builtin_att["micro"]["recall"], 0.875, places=5)

            # future_plugin: pdf_complex (2 expected, skipped -> 0 TP) + eml (2 expected, 1 TP) = 1/4 = 0.25 End-to-End
            self.assertEqual(bal_future["micro"]["tp"], 1)
            self.assertEqual(bal_future["micro"]["fn"], 3)
            self.assertAlmostEqual(bal_future["micro"]["recall"], 0.25, places=5)
            self.assertEqual(bal_future["counts"]["not_generated_missing_tool"], 1)

            # future_plugin Attempted-Only excludes skipped pdf_complex -> eml only -> 1/2 = 0.5
            bal_future_att = report["diagnostics"]["attempted_only"]["balanced"]["future_plugin"]
            self.assertAlmostEqual(bal_future_att["micro"]["recall"], 0.5, places=5)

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

            # 7. 2D matrix detector_key x format (separated for builtin & future_plugin) & Locator structure
            mat_bal = report["diagnostics"]["detector_x_format"]["balanced"]
            self.assertIn("builtin", mat_bal)
            self.assertIn("future_plugin", mat_bal)
            self.assertIn("ru.inn.10", mat_bal["builtin"])
            self.assertIn("csv", mat_bal["builtin"]["ru.inn.10"])
            self.assertEqual(mat_bal["builtin"]["ru.inn.10"]["ole2"]["skipped_fn"], 1)
            self.assertIn("pdf_complex", mat_bal["future_plugin"]["ru.inn.10"])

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
            self.assertEqual(cov["builtin_extractors_expected"], 19)
            self.assertEqual(len(cov["builtin_extractors_seen"]), 19)
            self.assertGreaterEqual(len(cov["encodings_seen"]), 5)

            miss_tools = report["diagnostics"]["not_generated_missing_tool"]
            self.assertGreater(miss_tools["total"], 0)
            for fmt in ("7z", "rar", "doc", "xls", "ppt", "msg"):
                self.assertIn(fmt, miss_tools["by_format"])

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


if __name__ == "__main__":
    unittest.main()
