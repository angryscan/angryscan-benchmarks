"""Unit tests for tools/calibrate_llr.py and tools/eval_documents.py."""

from __future__ import annotations

import contextlib
import io
import json
import stat
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import calibrate_llr  # noqa: E402
import eval_documents  # noqa: E402


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
        encoding="utf-8",
    )


class CalibrateLlrTests(unittest.TestCase):
    def test_help_exits_zero(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                calibrate_llr.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("--scores", buf.getvalue())
        self.assertIn("--tier", buf.getvalue())
        self.assertIn("--packs-dir", buf.getvalue())

    def test_refuses_holdout_in_scores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scores_path = tmp_path / "scores.jsonl"
            _write_jsonl(
                scores_path,
                [
                    {
                        "case_id": "c1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "train",
                        "medium": "text",
                        "profile": "balanced",
                        "detector_key": "ru.inn.10",
                        "is_tp": True,
                        "confidence": 0.9,
                        "confidence_bp": 9000,
                        "start": 0,
                        "end": 10,
                        "field_index": None,
                    },
                    {
                        "case_id": "c_hold",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "holdout",
                        "medium": "text",
                        "profile": "balanced",
                        "detector_key": "ru.inn.10",
                        "is_tp": False,
                        "confidence": 0.8,
                        "confidence_bp": 8000,
                        "start": 0,
                        "end": 10,
                        "field_index": None,
                    },
                ],
            )
            with self.assertRaises(ValueError) as ctx:
                calibrate_llr.load_scores(scores_path)
            self.assertIn(calibrate_llr.HOLDOUT_REFUSAL_MSG, str(ctx.exception))

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = calibrate_llr.main(["--scores", str(scores_path)])
            self.assertNotEqual(rc, 0)
            self.assertIn(calibrate_llr.HOLDOUT_REFUSAL_MSG, err_buf.getvalue())

            err_buf_s = io.StringIO()
            with contextlib.redirect_stderr(err_buf_s):
                rc_s = calibrate_llr.main(["--tier", "s", "--scores", str(scores_path)])
            self.assertNotEqual(rc_s, 0)

    def test_refuses_holdout_in_splits_dir_and_jsonl_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scores_path = tmp_path / "scores.jsonl"
            _write_jsonl(
                scores_path,
                [
                    {
                        "case_id": "c1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "train",
                        "medium": "text",
                        "profile": "balanced",
                        "detector_key": "pii.email",
                        "is_tp": True,
                        "confidence": 0.95,
                        "confidence_bp": 9500,
                        "start": 0,
                        "end": 10,
                        "field_index": None,
                    }
                ],
            )

            holdout_dir = tmp_path / "splits" / "holdout"
            _write_jsonl(
                holdout_dir / "cases.jsonl",
                [
                    {
                        "id": "h1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "holdout",
                        "medium": "text",
                        "text": "abc",
                        "expected": [],
                    }
                ],
            )

            # 1) Passing splits/holdout to --splits-dir must refuse
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = calibrate_llr.main(
                    ["--scores", str(scores_path), "--splits-dir", str(holdout_dir)]
                )
            self.assertNotEqual(rc, 0)
            self.assertIn(calibrate_llr.HOLDOUT_REFUSAL_MSG, err_buf.getvalue())

            # 2) Passing a non-holdout-named JSONL containing split=="holdout" must refuse
            sneaky_jsonl = tmp_path / "custom_cases.jsonl"
            _write_jsonl(
                sneaky_jsonl,
                [
                    {
                        "id": "h2",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "holdout",
                        "medium": "text",
                        "text": "xyz",
                        "expected": [],
                    }
                ],
            )
            with self.assertRaises(ValueError) as ctx:
                calibrate_llr.load_splits(None, [sneaky_jsonl])
            self.assertIn(calibrate_llr.HOLDOUT_REFUSAL_MSG, str(ctx.exception))

            err_buf2 = io.StringIO()
            with contextlib.redirect_stderr(err_buf2):
                rc2 = calibrate_llr.main(
                    ["--scores", str(scores_path), "--splits", str(sneaky_jsonl)]
                )
            self.assertNotEqual(rc2, 0)
            self.assertIn(calibrate_llr.HOLDOUT_REFUSAL_MSG, err_buf2.getvalue())

            # 3) Passing parent splits/ containing train/ + dev/ + holdout/ loads ONLY train/ + dev/
            _write_jsonl(
                tmp_path / "splits" / "train" / "cases.jsonl",
                [
                    {
                        "id": "t1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "train",
                        "medium": "text",
                        "text": "a@b.io",
                        "expected": [{"detector_key": "pii.email", "value": "a@b.io", "start": 0, "end": 6}],
                    }
                ],
            )
            _write_jsonl(
                tmp_path / "splits" / "dev" / "cases.jsonl",
                [
                    {
                        "id": "d1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "dev",
                        "medium": "text",
                        "text": "c@d.io",
                        "expected": [{"detector_key": "pii.email", "value": "c@d.io", "start": 0, "end": 6}],
                    }
                ],
            )
            cases, loaded_splits = calibrate_llr.load_splits(tmp_path / "splits")
            self.assertEqual(loaded_splits, ["dev", "train"])
            self.assertEqual(len(cases), 2)

    def test_ece_brier_prf_and_recommendations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            splits_dir = tmp_path / "splits"
            _write_jsonl(
                splits_dir / "train" / "tables.jsonl",
                [
                    {
                        "id": "inn_1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "train",
                        "medium": "record",
                        "fields": [{"name": "inn", "value": "7712345671"}],
                        "expected": [{"detector_key": "ru.inn.10", "value": "7712345671", "field_index": 0, "start": 0, "end": 10}],
                    },
                    {
                        "id": "inn_2",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "train",
                        "medium": "text",
                        "text": "ИНН 5048218773",
                        "expected": [{"detector_key": "ru.inn.10", "value": "5048218773", "start": 7, "end": 17}],
                    },
                    {
                        "id": "inn_missed",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "train",
                        "medium": "text",
                        "text": "код 6342059505",
                        "expected": [{"detector_key": "ru.inn.10", "value": "6342059505", "start": 7, "end": 17}],
                    },
                    {
                        "id": "snils_1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "train",
                        "medium": "text",
                        "text": "СНИЛС 112-233-445 95",
                        "expected": [{"detector_key": "ru.snils", "value": "112-233-445 95", "start": 11, "end": 25}],
                    },
                    {
                        "id": "snils_2",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "train",
                        "medium": "text",
                        "text": "СНИЛС 112-233-445 96",
                        "expected": [{"detector_key": "ru.snils", "value": "112-233-445 96", "start": 11, "end": 25}],
                    },
                    {
                        "id": "email_1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "train",
                        "medium": "text",
                        "text": "user@bench.example.io",
                        "expected": [{"detector_key": "pii.email", "value": "user@bench.example.io", "start": 0, "end": 21}],
                    },
                ],
            )

            # ru.inn.10: 2 TP (conf 0.92), 4 record FP (conf 0.88), 1 FN -> heavy record FP + miscalibration
            # ru.snils: 1 TP (conf 0.95), 0 FP, 1 FN
            # pii.email: 1 TP (conf 0.95), 0 FP, 0 FN -> healthy
            scores_rows = [
                {"case_id": "inn_1", "provenance_tier": "tier_a", "eval_only": False, "split": "train", "medium": "record", "profile": "balanced", "detector_key": "ru.inn.10", "is_tp": True, "confidence": 0.92, "confidence_bp": 9200, "start": 0, "end": 10, "field_index": 0},
                {"case_id": "inn_2", "provenance_tier": "tier_a", "eval_only": False, "split": "train", "medium": "text", "profile": "balanced", "detector_key": "ru.inn.10", "is_tp": True, "confidence": 0.92, "confidence_bp": 9200, "start": 7, "end": 17, "field_index": None},
                {"case_id": "noise_r1", "provenance_tier": "tier_a", "eval_only": False, "split": "train", "medium": "record", "profile": "balanced", "detector_key": "ru.inn.10", "is_tp": False, "confidence": 0.88, "confidence_bp": 8800, "start": 0, "end": 10, "field_index": 0},
                {"case_id": "noise_r2", "provenance_tier": "tier_a", "eval_only": False, "split": "train", "medium": "record", "profile": "balanced", "detector_key": "ru.inn.10", "is_tp": False, "confidence": 0.88, "confidence_bp": 8800, "start": 0, "end": 10, "field_index": 0},
                {"case_id": "noise_r3", "provenance_tier": "tier_a", "eval_only": False, "split": "train", "medium": "record", "profile": "balanced", "detector_key": "ru.inn.10", "is_tp": False, "confidence": 0.88, "confidence_bp": 8800, "start": 0, "end": 10, "field_index": 0},
                {"case_id": "noise_r4", "provenance_tier": "tier_a", "eval_only": False, "split": "train", "medium": "record", "profile": "balanced", "detector_key": "ru.inn.10", "is_tp": False, "confidence": 0.88, "confidence_bp": 8800, "start": 0, "end": 10, "field_index": 0},
                {"case_id": "snils_1", "provenance_tier": "tier_a", "eval_only": False, "split": "train", "medium": "text", "profile": "balanced", "detector_key": "ru.snils", "is_tp": True, "confidence": 0.95, "confidence_bp": 9500, "start": 11, "end": 25, "field_index": None},
                {"case_id": "email_1", "provenance_tier": "tier_a", "eval_only": False, "split": "train", "medium": "text", "profile": "balanced", "detector_key": "pii.email", "is_tp": True, "confidence": 0.95, "confidence_bp": 9500, "start": 0, "end": 21, "field_index": None},
            ]
            scores_path = tmp_path / "scores.jsonl"
            _write_jsonl(scores_path, scores_rows)

            # Compute exact expected ECE and Brier for the 8 scores
            # Bin 8 ([0.8, 0.9)): 4 FPs at 0.88 -> acc=0.0, mean=0.88 -> contrib 4/8 * 0.88 = 0.44
            # Bin 9 ([0.9, 1.0]): 4 TPs (2*0.92 + 2*0.95) -> acc=1.0, mean=0.935 -> contrib 4/8 * 0.065 = 0.0325
            expected_ece = 0.44 + 0.0325
            expected_brier = (2 * (0.08 ** 2) + 4 * (0.88 ** 2) + 2 * (0.05 ** 2)) / 8.0

            report_obj = {
                "provenance_tier": "tier_a",
                "eval_only": False,
                "splits_evaluated": ["train"],
                "headline": {
                    "profiles": {
                        "balanced": {
                            "exact": {
                                "micro": {
                                    "tp": 4,
                                    "fp": 4,
                                    "fn": 2,
                                    "precision": 0.5,
                                    "recall": 4 / 6,
                                    "f1": (2 * 0.5 * (4 / 6)) / (0.5 + 4 / 6),
                                }
                            }
                        }
                    },
                    "by_detector_profile_medium": {
                        "ru.inn.10": {
                            "balanced": {
                                "record": {"exact": {"tp": 1, "fp": 4, "fn": 0}},
                                "text": {"exact": {"tp": 1, "fp": 0, "fn": 1}},
                            }
                        },
                        "ru.snils": {
                            "balanced": {
                                "text": {"exact": {"tp": 1, "fp": 0, "fn": 1}},
                            }
                        },
                        "pii.email": {
                            "balanced": {
                                "text": {"exact": {"tp": 1, "fp": 0, "fn": 0}},
                            }
                        },
                    },
                },
            }
            report_path = tmp_path / "report.json"
            report_path.write_text(json.dumps(report_obj), encoding="utf-8")
            out_path = tmp_path / "cal_out.json"

            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = calibrate_llr.main(
                    [
                        "--scores",
                        str(scores_path),
                        "--report",
                        str(report_path),
                        "--splits-dir",
                        str(splits_dir),
                        "--out",
                        str(out_path),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            res = json.loads(stdout_buf.getvalue())
            self.assertTrue(out_path.is_file())
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), res)

            summary = res["summary"]
            self.assertEqual(summary["tp"], 4)
            self.assertEqual(summary["fp"], 4)
            self.assertEqual(summary["fn"], 2)
            self.assertAlmostEqual(summary["precision"], 0.5, places=5)
            self.assertAlmostEqual(summary["recall"], 4 / 6, places=5)
            self.assertAlmostEqual(summary["ece"], expected_ece, places=6)
            self.assertAlmostEqual(summary["brier_score"], expected_brier, places=6)
            self.assertGreater(summary["global_temperature"], 1.0)
            self.assertLess(summary["global_nll_after"], summary["global_nll_before"])

            # Medium stats: record has 1 TP + 4 FP, text has 3 TP + 0 FP
            self.assertEqual(summary["by_medium"]["record"]["count"], 5)
            self.assertEqual(summary["by_medium"]["record"]["fp"], 4)
            self.assertEqual(summary["by_medium"]["text"]["count"], 3)
            self.assertEqual(summary["by_medium"]["text"]["fp"], 0)

            recs = res["recommendations"]
            self.assertEqual([r["detector_key"] for r in recs], ["ru.inn.10", "ru.snils"])
            inn_rec = recs[0]
            self.assertEqual(inn_rec["priority"], 1)
            self.assertLess(inn_rec["delta_prior"], 0.0)
            self.assertTrue(inn_rec["reduce_full_cell_llr"])
            self.assertIsNotNone(inn_rec["recommended_delta_full_cell_llr"])
            self.assertLess(inn_rec["recommended_delta_full_cell_llr"], 0.0)
            self.assertGreater(inn_rec["temperature"], 1.0)

            # Text mode also succeeds cleanly
            txt_buf = io.StringIO()
            with contextlib.redirect_stdout(txt_buf):
                rc_txt = calibrate_llr.main(
                    [
                        "--scores",
                        str(scores_path),
                        "--report",
                        str(report_path),
                        "--splits-dir",
                        str(splits_dir),
                    ]
                )
            self.assertEqual(rc_txt, 0)
            self.assertIn("ru.inn.10", txt_buf.getvalue())
            self.assertIn("REDUCE(", txt_buf.getvalue())

    def test_tier_s_flag_works_with_repo_splits_and_corpus_cli_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scores_path = tmp_path / "tier_s_scores.jsonl"
            _write_jsonl(
                scores_path,
                [
                    {
                        "case_id": "train_ru_inn_10_t0",
                        "split": "train",
                        "medium": "text",
                        "profile": "balanced",
                        "detector_key": "ru.inn.10",
                        "is_tp": True,
                        "confidence": 0.94,
                        "confidence_bp": 9400,
                        "start": 0,
                        "end": 10,
                        "field_index": None,
                    }
                ],
            )
            corpus_report = {
                "files_count": 10,
                "cases_count": 1,
                "summary": {"tp": 1, "fp": 0, "fn_count": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0},
                "per_detector": {
                    "ru.inn.10": {"tp": 1, "fp": 0, "fn_count": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}
                },
            }
            report_path = tmp_path / "corpus_report.json"
            report_path.write_text(json.dumps(corpus_report), encoding="utf-8")

            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = calibrate_llr.main(
                    [
                        "--tier",
                        "s",
                        "--scores",
                        str(scores_path),
                        "--report",
                        str(report_path),
                        "--splits-dir",
                        str(REPO_ROOT / "splits"),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            res = json.loads(stdout_buf.getvalue())
            self.assertEqual(res["tier_mode"], "tier_s")
            self.assertEqual(res["splits_loaded"], ["dev", "train"])
            self.assertGreater(res["cases_loaded"], 0)


class EvalDocumentsTests(unittest.TestCase):
    def test_help_exits_zero(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                eval_documents.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("--documents-dir", buf.getvalue())

    def test_create_temp_workspace_config_and_0600_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            config_path, key_path = eval_documents.create_temp_workspace(ws_dir)

            self.assertEqual(config_path.name, "config.toml")
            self.assertTrue(config_path.is_file())
            self.assertTrue(key_path.is_file())

            mode = stat.S_IMODE(key_path.stat().st_mode)
            self.assertEqual(mode, 0o600)

            key_hex = key_path.read_text(encoding="ascii").strip()
            self.assertEqual(len(key_hex), 64)
            bytes.fromhex(key_hex)

            parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["schema_version"], 1)
            self.assertEqual(parsed["key_provider"]["mode"], "key_file")
            self.assertEqual(Path(parsed["key_provider"]["path"]), key_path.resolve())

    def test_manifest_parsing_and_metric_aggregation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs_dir = Path(tmp) / "documents"
            docs_dir.mkdir(parents=True)
            manifest_path = docs_dir / "manifest.jsonl"

            manifest_rows = [
                {
                    "rel_path": "txt/doc_01.txt",
                    "format": "txt",
                    "profile": "balanced",
                    "expected_counts_by_detector": {"pii.email": 1, "ru.inn.10": 1},
                    "expected_values": [
                        {"detector_key": "ru.inn.10", "value": "5048218773"},
                        {"detector_key": "pii.email", "value": "user@bench.example.io"},
                    ],
                    "negative_traps": ["amount=52427.00", "ts=1704495366"],
                },
                {
                    "rel_path": "csv/doc_02.csv",
                    "format": "csv",
                    "profile": "balanced",
                    "expected_counts_by_detector": {"ru.snils": 1},
                    "expected_values": [
                        {"detector_key": "ru.snils", "value": "450-683-427 86"},
                    ],
                    "negative_traps": ["sku=SKU-530251"],
                },
                {
                    "rel_path": "pdf/doc_06.pdf",
                    "format": "pdf",
                    "profile": "balanced",
                    "expected_counts_by_detector": {},
                    "expected_values": [],
                    "negative_traps": ["ts=1758785024", "password=changeme"],
                },
            ]
            _write_jsonl(manifest_path, manifest_rows)

            export_path = Path(tmp) / "export.jsonl"
            docs_uri = f"file://{docs_dir.resolve().as_posix()}"
            exported_rows = [
                # txt/doc_01.txt: ru.inn.10 TP, pii.email FN (missing)
                {
                    "object_id": 1,
                    "source_uri": f"{docs_uri}/txt/doc_01.txt",
                    "format": "txt",
                    "detector_key": "ru.inn.10",
                    "detector_name": "INN 10",
                    "category": "pii",
                    "severity": "high",
                    "confidence_bp": 9500,
                    "masked_preview": "******8773",
                    "locator": "bytes 0..10",
                    "raw_value": "5048218773",
                },
                # csv/doc_02.csv: ru.snils TP
                {
                    "object_id": 2,
                    "source_uri": f"{docs_uri}/csv/doc_02.csv",
                    "format": "csv",
                    "detector_key": "ru.snils",
                    "detector_name": "SNILS",
                    "category": "pii",
                    "severity": "high",
                    "confidence_bp": 9900,
                    "masked_preview": "***-***-*** 86",
                    "locator": "row 2 col 1",
                    "raw_value": "450-683-427 86",
                },
                # pdf/doc_06.pdf: negative trap FP on ts=1758785024
                {
                    "object_id": 3,
                    "source_uri": f"{docs_uri}/pdf/doc_06.pdf",
                    "format": "pdf",
                    "detector_key": "us.npi",
                    "detector_name": "US NPI",
                    "category": "pii",
                    "severity": "medium",
                    "confidence_bp": 7400,
                    "masked_preview": "******5024",
                    "locator": "page 1",
                    "raw_value": "1758785024",
                },
                # Finding inside manifest.jsonl itself must be ignored!
                {
                    "object_id": 4,
                    "source_uri": f"{docs_uri}/manifest.jsonl",
                    "format": "jsonl",
                    "detector_key": "ru.inn.10",
                    "detector_name": "INN 10",
                    "category": "pii",
                    "severity": "high",
                    "confidence_bp": 9500,
                    "masked_preview": "******8773",
                    "locator": "line 1",
                    "raw_value": "5048218773",
                },
            ]
            _write_jsonl(export_path, exported_rows)

            loaded_manifest = eval_documents.load_manifest(manifest_path)
            loaded_findings = eval_documents.load_exported_findings(export_path)
            res = eval_documents.evaluate_documents(
                manifest_entries=loaded_manifest,
                exported_findings=loaded_findings,
                documents_dir=docs_dir,
                manifest_path=manifest_path,
            )

            s = res["summary"]
            self.assertEqual(s["documents_count"], 3)
            self.assertEqual(s["findings_count"], 3)  # manifest.jsonl finding excluded
            self.assertEqual(s["tp"], 2)
            self.assertEqual(s["fp"], 1)
            self.assertEqual(s["fn"], 1)
            self.assertAlmostEqual(s["precision"], 2 / 3, places=6)
            self.assertAlmostEqual(s["recall"], 2 / 3, places=6)
            self.assertAlmostEqual(s["f1"], 2 / 3, places=6)
            self.assertEqual(s["negative_trap_hits"], 1)

            self.assertEqual(res["per_format"]["txt"]["tp"], 1)
            self.assertEqual(res["per_format"]["txt"]["fn"], 1)
            self.assertEqual(res["per_format"]["csv"]["tp"], 1)
            self.assertEqual(res["per_format"]["pdf"]["fp"], 1)
            self.assertEqual(res["per_format"]["pdf"]["negative_trap_hits"], 1)

            self.assertEqual(res["per_detector"]["ru.inn.10"]["tp"], 1)
            self.assertEqual(res["per_detector"]["pii.email"]["fn"], 1)
            self.assertEqual(res["per_detector"]["ru.snils"]["tp"], 1)
            self.assertEqual(res["per_detector"]["us.npi"]["fp"], 1)

            self.assertEqual(len(res["negative_trap_hits"]), 1)
            self.assertEqual(res["negative_trap_hits"][0]["trap"], "ts=1758785024")

            text_out = eval_documents.format_text_report(res)
            self.assertIn(".txt", text_out)
            self.assertIn(".pdf", text_out)
            self.assertIn("Negative Trap Hits", text_out)

    def test_tier_s_documents_dir_and_manifest_pass_guards(self) -> None:
        docs_dir = REPO_ROOT / "documents"
        manifest_path = docs_dir / "manifest.jsonl"
        eval_documents.validate_documents_tree(docs_dir)
        entries = eval_documents.load_manifest(manifest_path, documents_dir=docs_dir)
        self.assertGreaterEqual(len(entries), 84)

    def test_blocks_cache_tier_abc_paths_provenance_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cache_dir = tmp_path / ".cache" / "documents_v2"
            cache_dir.mkdir(parents=True)
            (cache_dir / "secret.txt").write_text("real data", encoding="utf-8")
            _write_jsonl(
                cache_dir / "manifest.jsonl",
                [{"rel_path": "secret.txt", "format": "txt", "expected_values": []}],
            )

            # 1) Direct forbidden paths in CLI (--docs-dir / --documents-dir / --manifest)
            for forbidden_name in (
                ".cache/documents_v2",
                "tier_a",
                "tier_b",
                "tier_c",
                "hosted_splits",
                "documents_v2",
                "local_corpus",
                "byod",
            ):
                bad_dir = tmp_path / forbidden_name
                bad_dir.mkdir(parents=True, exist_ok=True)
                bad_manifest = bad_dir / "manifest.jsonl"
                _write_jsonl(bad_manifest, [{"rel_path": "doc.txt", "format": "txt", "expected_values": []}])
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    rc = eval_documents.main(
                        ["--docs-dir", str(bad_dir), "--manifest", str(bad_manifest)]
                    )
                self.assertNotEqual(rc, 0, msg=f"eval_documents failed to block {forbidden_name}")
                self.assertIn("Tier S", err_buf.getvalue())

            # 2) Symlink inside documents/ pointing into .cache/ must be rejected after Path.resolve()
            docs_dir = tmp_path / "documents"
            (docs_dir / "txt").mkdir(parents=True)
            (docs_dir / "txt" / "doc_01.txt").write_text("synth", encoding="utf-8")
            manifest_path = docs_dir / "manifest.jsonl"
            _write_jsonl(
                manifest_path,
                [{"rel_path": "txt/doc_01.txt", "format": "txt", "expected_values": []}],
            )
            symlink_file = docs_dir / "txt" / "leak.txt"
            symlink_file.symlink_to(cache_dir / "secret.txt")

            with self.assertRaises(eval_documents.TierPolicyError):
                eval_documents.validate_documents_tree(docs_dir)

            err_sym = io.StringIO()
            with contextlib.redirect_stderr(err_sym):
                rc_sym = eval_documents.main(
                    ["--documents-dir", str(docs_dir), "--manifest", str(manifest_path)]
                )
            self.assertNotEqual(rc_sym, 0)

            # 3) Symlinked manifest pointing into .cache/ must be rejected
            symlink_file.unlink()
            manifest_link = tmp_path / "manifest_link.jsonl"
            manifest_link.symlink_to(cache_dir / "manifest.jsonl")
            with self.assertRaises(eval_documents.TierPolicyError):
                eval_documents.load_manifest(manifest_link)

            # 4) Provenance Tier A/B/C or eval_only=true inside manifest must be rejected
            for bad_meta in (
                {"provenance_tier": "tier_a"},
                {"provenance_tier": "tier_b"},
                {"provenance_tier": "tier_c"},
                {"eval_only": True},
                {"origin": "real_hosted_injection"},
            ):
                bad_m = docs_dir / "bad_manifest.jsonl"
                _write_jsonl(
                    bad_m,
                    [{"rel_path": "txt/doc_01.txt", "format": "txt", "expected_values": [], **bad_meta}],
                )
                with self.assertRaises(eval_documents.TierPolicyError):
                    eval_documents.load_manifest(bad_m, documents_dir=docs_dir)


if __name__ == "__main__":
    unittest.main()
