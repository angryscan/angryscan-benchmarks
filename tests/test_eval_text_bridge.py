"""Offline unit tests for eval-text bridge, Utf8Span, --plugin-config, and calibrate_ner_llr.py (stdlib only)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))
if str(REPO_ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tests"))

import build_baseline_report  # noqa: E402
import calibrate_ner_llr  # noqa: E402
import eval_boundary1  # noqa: E402
import eval_boundary2  # noqa: E402
from test_eval_boundary2 import _create_synthetic_fixture  # noqa: E402


class _FakeEvalTextProcess:
    """In-memory subprocess mock implementing the `angryscan eval-text` JSONL protocol."""

    def __init__(self, handler: Any, *, summary_rss_kib: int = 163840, returncode: int = 0, stderr_text: str = "") -> None:
        self._handler = handler
        self._summary_rss_kib = summary_rss_kib
        self._returncode = returncode
        self._stderr_text = stderr_text
        self._docs = 0
        self._responses: list[str] = []
        self._closed_stdin = False
        self.received_payloads: list[dict[str, Any]] = []
        self.stdin = _FakeStdin(self)
        self.stdout = _FakeStdout(self)
        self.stderr = io.StringIO(stderr_text)

    def _on_line(self, line: str) -> None:
        payload = json.loads(line)
        self.received_payloads.append(payload)
        self._docs += 1
        resp = self._handler(payload)
        self._responses.append(json.dumps(resp, ensure_ascii=False) + "\n")

    def _on_stdin_close(self) -> None:
        if not self._closed_stdin:
            self._closed_stdin = True
            self._responses.append(
                json.dumps(
                    {
                        "type": "summary",
                        "ru_maxrss_kib": self._summary_rss_kib,
                        "docs": self._docs,
                    }
                )
                + "\n"
            )

    def wait(self, timeout: float | None = None) -> int:
        return self._returncode

    def terminate(self) -> None:
        self._closed_stdin = True

    def kill(self) -> None:
        self._closed_stdin = True


class _FakeStdin:
    def __init__(self, proc: _FakeEvalTextProcess) -> None:
        self._proc = proc
        self._buf = ""

    def write(self, data: str) -> int:
        self._buf += data
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            if line.strip():
                self._proc._on_line(line)
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self._proc._on_stdin_close()


class _FakeStdout:
    def __init__(self, proc: _FakeEvalTextProcess) -> None:
        self._proc = proc

    def readline(self) -> str:
        if self._proc._responses:
            return self._proc._responses.pop(0)
        return ""

    def __iter__(self) -> _FakeStdout:
        return self

    def __next__(self) -> str:
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    def close(self) -> None:
        pass


class EvalTextProtocolAndRssTests(unittest.TestCase):
    def test_cross_platform_rss_normalization_and_delta_and_throughput(self) -> None:
        # Linux getrusage / eval-text KiB -> MiB (/ 1024.0)
        self.assertAlmostEqual(
            eval_boundary1.normalize_ru_maxrss_to_mib(102400, unit="auto", platform_name="linux"),
            100.0,
            places=6,
        )
        # macOS raw getrusage bytes -> MiB (/ 1048576.0)
        self.assertAlmostEqual(
            eval_boundary1.normalize_ru_maxrss_to_mib(104857600, unit="auto", platform_name="darwin"),
            100.0,
            places=6,
        )
        # Explicit unit="kib" always divides by 1024 even on darwin (eval-text emits ru_maxrss_kib)
        self.assertAlmostEqual(
            eval_boundary1.normalize_ru_maxrss_to_mib(204800, unit="kib", platform_name="darwin"),
            200.0,
            places=6,
        )
        # Explicit unit="bytes"
        self.assertAlmostEqual(
            eval_boundary1.normalize_ru_maxrss_to_mib(52428800, unit="bytes", platform_name="linux"),
            50.0,
            places=6,
        )
        with self.assertRaises(ValueError):
            eval_boundary1.normalize_ru_maxrss_to_mib(-1, unit="kib")

        self.assertAlmostEqual(eval_boundary1.compute_delta_ml_rss_mib(285.5, 110.25), 175.25, places=4)
        self.assertIsNone(eval_boundary1.compute_delta_ml_rss_mib(285.5, None))

        # 2 MiB processed in 0.5 s across 10 docs -> 4.0 MiB/s and 20.0 docs/s
        tp = eval_boundary1.compute_throughput_metrics(2 * 1_048_576, 10, 500_000_000)
        self.assertAlmostEqual(tp["throughput_mib_per_s"], 4.0, places=4)
        self.assertAlmostEqual(tp["docs_per_s"], 20.0, places=4)

    def test_eval_text_client_text_and_record_jsonl_protocol_and_faults(self) -> None:
        def _handler(payload: dict[str, Any]) -> dict[str, Any]:
            if payload["mode"] == "text":
                return {
                    "doc_id": payload["doc_id"],
                    "scan_ns": 1_250_000,
                    "chunk_fallback": False,
                    "resource_limit": False,
                    "balanced": {
                        "findings": [
                            {
                                "detector_key": "ru.full_name",
                                "detector_id": 47,
                                "field_index": None,
                                "start": 0,
                                "end": 18,
                                "confidence_bp": 9500,
                                "severity": "high",
                                "flags": 2,
                                "validator_strength": "StructuralOrDictionary",
                            }
                        ],
                        "candidates": [
                            {
                                "detector_key": "ru.full_name",
                                "detector_id": 47,
                                "field_index": None,
                                "start": 0,
                                "end": 18,
                                "confidence_bp": 9500,
                                "severity": "high",
                                "flags": 2,
                                "validator_strength": "StructuralOrDictionary",
                                "raw_logit": 2.944,
                                "passed_threshold": True,
                                "survived_arbitration": True,
                            },
                            {
                                "detector_key": "ru.legal_entity_name",
                                "detector_id": 51,
                                "field_index": None,
                                "start": 20,
                                "end": 30,
                                "confidence_bp": 3000,
                                "severity": "low",
                                "flags": 2,
                                "validator_strength": "StructuralOrDictionary",
                                "raw_logit": -0.847,
                                "passed_threshold": False,
                                "survived_arbitration": False,
                            },
                        ],
                    },
                    "plugin_faults": [
                        {
                            "plugin_id": "ads-analyzer-onnx-ner",
                            "fault_count": 1,
                            "disabled_faulted": False,
                            "last_error": "transient timeout",
                        }
                    ],
                }
            return {
                "doc_id": payload["doc_id"],
                "scan_ns": 750_000,
                "chunk_fallback": True,
                "resource_limit": False,
                "balanced": {
                    "findings": [
                        {
                            "detector_key": "pii.email",
                            "detector_id": 31,
                            "field_index": 0,
                            "start": 0,
                            "end": 15,
                            "confidence_bp": 9700,
                            "severity": "medium",
                            "flags": 0,
                            "validator_strength": "StructuralOrDictionary",
                        }
                    ],
                    "candidates": None,
                },
                "plugin_faults": [],
            }

        fake_proc = _FakeEvalTextProcess(_handler, summary_rss_kib=204800)
        client = eval_boundary1.EvalTextClient(
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            pubkeys=["/fake/packs.pub"],
            profile="balanced",
            scores=True,
            plugin_dirs=[Path("/fake/plugin")],
            plugin_pubkeys=["/fake/plugin.pub"],
            plugin_configs=['ads-analyzer-onnx-ner={"org_mode":"boost"}'],
            _proc_override=fake_proc,
        )
        self.assertIn("--scores", client.cmd)
        self.assertIn("--plugin-dir", client.cmd)
        self.assertIn("--plugin-config", client.cmd)

        r1 = client.eval_doc("doc_text_1", mode="text", text="Иванов Иван")
        self.assertEqual(r1.doc_id, "doc_text_1")
        self.assertEqual(r1.scan_ns, 1_250_000)
        self.assertIsNotNone(r1.balanced)
        assert r1.balanced is not None
        self.assertEqual(len(r1.balanced.findings), 1)
        self.assertEqual(r1.balanced.findings[0].flags, 2)
        self.assertEqual(r1.balanced.findings[0].severity, 3)  # Severity::High == 3 (ADS_SEVERITY_HIGH)
        self.assertEqual(r1.balanced.findings[0].validator_strength, 1)  # StructuralOrDictionary == 1
        self.assertEqual(len(r1.balanced.candidates or []), 2)
        self.assertEqual(r1.balanced.candidates[1].severity, 1)  # Severity::Low == 1
        self.assertEqual(len(r1.plugin_faults), 1)

        r2 = client.eval_doc("doc_rec_1", mode="record", fields=[("email", "a@example.org")])
        self.assertTrue(r2.chunk_fallback)
        assert r2.balanced is not None
        self.assertEqual(r2.balanced.findings[0].field_index, 0)
        self.assertEqual(r2.balanced.findings[0].severity, 2)  # Severity::Medium == 2
        self.assertEqual(fake_proc.received_payloads[1]["mode"], "record")
        self.assertEqual(fake_proc.received_payloads[1]["fields"], [{"name": "email", "value": "a@example.org"}])

        # Verify mutually exclusive profile-process CLI flags (F7)
        parser = eval_boundary1.build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["--separate-profile-processes", "--single-profile-process"])

        summary = client.close()
        self.assertEqual(summary.ru_maxrss_kib, 204800)
        self.assertAlmostEqual(summary.peak_rss_mib, 200.0, places=4)
        self.assertEqual(summary.docs, 2)

    def test_separate_profile_processes_two_pass_b_hr_and_telemetry(self) -> None:
        records = [
            {
                "doc_id": "d1",
                "source_id": "nerel",
                "source_group_id": "g1",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "Иван Петров работает здесь.",
                "schema_scope": ["PERSON"],
                "schema_scope_mode": "whitelist",
                "spans": [
                    {
                        "start": 0,
                        "end": 21,
                        "label": "PERSON",
                        "detector_key": "ru.full_name",
                        "origin": "gold",
                        "artifact_valid": True,
                    }
                ],
            }
        ]
        spawned_profiles: list[str] = []

        def _client_factory(**kwargs: Any) -> eval_boundary1.EvalTextClient:
            prof = kwargs["profile"]
            spawned_profiles.append(prof)
            rss_kib = 180 * 1024 if prof == "balanced" else 192 * 1024

            def _handler(payload: dict[str, Any]) -> dict[str, Any]:
                # In Balanced: candidate fails threshold (sub-threshold).
                # In HighRecall: candidate passes threshold -> must be marked is_b_hr=True!
                is_hr = prof == "high_recall"
                cand = {
                    "detector_key": "ru.full_name",
                    "detector_id": 47,
                    "field_index": None,
                    "start": 0,
                    "end": 21,
                    "confidence_bp": 5200,
                    "severity": "high",
                    "flags": 2,
                    "validator_strength": "StructuralOrDictionary",
                    "raw_logit": 0.08,
                    "passed_threshold": is_hr,
                    "survived_arbitration": is_hr,
                }
                prof_body = {
                    "findings": [cand] if is_hr else [],
                    "candidates": [cand],
                }
                return {
                    "doc_id": payload["doc_id"],
                    "scan_ns": 2_000_000,
                    "chunk_fallback": False,
                    "resource_limit": False,
                    "balanced": prof_body if prof == "balanced" else None,
                    "high_recall": prof_body if prof == "high_recall" else None,
                    "plugin_faults": [],
                }

            fake_proc = _FakeEvalTextProcess(_handler, summary_rss_kib=rss_kib)
            return eval_boundary1.EvalTextClient(
                angryscan_bin=kwargs["angryscan_bin"],
                packs_dir=kwargs["packs_dir"],
                pubkeys=kwargs["pubkeys"],
                profile=prof,
                scores=kwargs["scores"],
                no_analyzers=kwargs["no_analyzers"],
                plugin_dirs=kwargs["plugin_dirs"],
                plugin_pubkeys=kwargs["plugin_pubkeys"],
                plugin_configs=kwargs["plugin_configs"],
                _proc_override=fake_proc,
            )

        with tempfile.TemporaryDirectory() as tmp:
            scores_path = Path(tmp) / "scores.jsonl"
            report = eval_boundary1.evaluate_boundary1_eval_text(
                records,
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                pubkeys=["/fake/packs.pub"],
                plugin_dirs=[Path("/fake/plugin")],
                plugin_pubkeys=["/fake/plugin.pub"],
                separate_profile_processes=True,
                baseline_rss_mib=100.0,
                scores_out_path=scores_path,
                _client_factory=_client_factory,
            )

            self.assertEqual(spawned_profiles, ["balanced", "high_recall"])
            self.assertEqual(report["headline"]["profiles"]["balanced"]["exact"]["micro"]["tp"], 0)
            self.assertEqual(report["headline"]["profiles"]["high_recall"]["exact"]["micro"]["tp"], 1)
            self.assertEqual(report["diagnostics"]["b_hr_summary"]["total_count"], 1)
            self.assertEqual(
                report["diagnostics"]["b_hr_summary"]["by_detector_medium"],
                {"ru.full_name|text": 1},
            )
            tel = report["telemetry"]
            self.assertEqual(tel["backend"], "eval_text")
            self.assertTrue(tel["separate_profile_processes"])
            self.assertAlmostEqual(tel["peak_rss_mib"], 192.0, places=4)
            self.assertAlmostEqual(tel["peak_rss_mib_by_profile"]["balanced"], 180.0, places=4)
            self.assertAlmostEqual(tel["peak_rss_mib_by_profile"]["high_recall"], 192.0, places=4)
            self.assertAlmostEqual(tel["delta_ml_rss_mib"], 92.0, places=4)
            self.assertGreater(tel["throughput_mib_per_s"], 0.0)
            self.assertGreater(tel["docs_per_s"], 0.0)

            score_rows = [
                json.loads(line)
                for line in scores_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            hr_rows = [r for r in score_rows if r["profile"] == "high_recall" and r["passed_threshold"]]
            self.assertEqual(len(hr_rows), 1)
            self.assertTrue(hr_rows[0]["is_b_hr"])

    def test_eval_text_client_close_cleans_up_on_invalid_summary_and_nonzero_exit(self) -> None:
        class _TrackingStream:
            def __init__(self, lines: list[str]) -> None:
                self._lines = list(lines)
                self.closed = False

            def __iter__(self) -> _TrackingStream:
                return self

            def __next__(self) -> str:
                if not self._lines:
                    raise StopIteration
                return self._lines.pop(0)

            def read(self) -> str:
                return "".join(self._lines)

            def close(self) -> None:
                self.closed = True

        class _InvalidSummaryProc:
            def __init__(self, stdout_lines: list[str], *, returncode: int = 0, stderr_text: str = "") -> None:
                self.stdin = _TrackingStream([])
                self.stdout = _TrackingStream(stdout_lines)
                self.stderr = _TrackingStream([stderr_text])
                self._returncode = returncode
                self.wait_called = False

            def wait(self, timeout: float | None = None) -> int:
                self.wait_called = True
                return self._returncode

            def terminate(self) -> None:
                pass

            def kill(self) -> None:
                pass

        # Case 1: rc == 0 with invalid summary JSON must still close descriptors and call wait()
        proc_bad_json = _InvalidSummaryProc(["not-json-at-all\n"], returncode=0)
        client_bad_json = eval_boundary1.EvalTextClient(
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            _proc_override=proc_bad_json,
        )
        with self.assertRaises(eval_boundary1.EvalTextError):
            client_bad_json.close()
        self.assertTrue(proc_bad_json.wait_called)
        self.assertTrue(proc_bad_json.stdin.closed)
        self.assertTrue(proc_bad_json.stdout.closed)
        self.assertTrue(proc_bad_json.stderr.closed)

        # Case 2: rc != 0 with invalid stdout line preserves exit code and stderr
        proc_crash = _InvalidSummaryProc(["partial garbage\n"], returncode=2, stderr_text="boom on stderr")
        client_crash = eval_boundary1.EvalTextClient(
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            _proc_override=proc_crash,
        )
        with self.assertRaises(eval_boundary1.EvalTextError) as ctx:
            client_crash.close()
        self.assertIn("exit=2", str(ctx.exception))
        self.assertIn("boom on stderr", str(ctx.exception))
        self.assertTrue(proc_crash.wait_called)
        self.assertTrue(proc_crash.stdout.closed)
        self.assertTrue(proc_crash.stderr.closed)

    def test_eval_boundary1_validates_plugin_config_before_spawn_and_dedups_resource_limit_docs(self) -> None:
        records = [
            {
                "doc_id": "d1",
                "source_id": "nerel",
                "source_group_id": "g1",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "Иван Петров",
                "schema_scope": ["PERSON"],
                "schema_scope_mode": "whitelist",
                "spans": [],
            }
        ]
        factory_called = False

        def _never_called_factory(**kwargs: Any) -> Any:
            nonlocal factory_called
            factory_called = True
            raise AssertionError("subprocess must not be spawned on invalid --plugin-config")

        with self.assertRaises(ValueError):
            eval_boundary1.evaluate_boundary1_eval_text(
                records,
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                plugin_configs=["missing_equals_sign"],
                _client_factory=_never_called_factory,
            )
        self.assertFalse(factory_called)

        with self.assertRaises(ValueError):
            eval_boundary1.EvalTextClient(
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                plugin_configs=["ads-analyzer-onnx-ner=[1,2,3]"],
            )

        # F6: resource_limit=True in both balanced and high_recall counts doc once
        def _rl_client_factory(**kwargs: Any) -> eval_boundary1.EvalTextClient:
            prof = kwargs["profile"]

            def _handler(payload: dict[str, Any]) -> dict[str, Any]:
                empty = {"findings": [], "candidates": None}
                return {
                    "doc_id": payload["doc_id"],
                    "scan_ns": 1_000_000,
                    "chunk_fallback": False,
                    "resource_limit": True,
                    "balanced": empty if prof == "balanced" else None,
                    "high_recall": empty if prof == "high_recall" else None,
                    "plugin_faults": [],
                }

            return eval_boundary1.EvalTextClient(
                angryscan_bin=kwargs["angryscan_bin"],
                packs_dir=kwargs["packs_dir"],
                profile=prof,
                _proc_override=_FakeEvalTextProcess(_handler),
            )

        report = eval_boundary1.evaluate_boundary1_eval_text(
            records,
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            separate_profile_processes=True,
            _client_factory=_rl_client_factory,
        )
        self.assertEqual(report["telemetry"]["resource_limit_docs"], 1)

        # F9: _parse_enum_int rejects bool
        self.assertEqual(eval_boundary1._parse_enum_int(True, {"high": 3}, default=0), 0)
        self.assertEqual(eval_boundary1._parse_enum_int(False, {"high": 3}, default=2), 2)
        self.assertEqual(eval_boundary1._parse_enum_int(3, {"high": 3}, default=0), 3)


class Boundary2Utf8SpanAndPluginConfigTests(unittest.TestCase):
    def test_classify_locator_segment_utf8_span_and_nested_chains(self) -> None:
        self.assertEqual(eval_boundary2.classify_locator_segment("utf8 0..18"), "utf8_span")
        self.assertEqual(eval_boundary2.classify_locator_segment("  utf8 12..345  "), "utf8_span")
        self.assertEqual(eval_boundary2.classify_locator_segment("utf8 bad..range"), "unrecognized")

        stats = eval_boundary2._LocatorStats()
        stats.record("csv", "csv!R2C3 > bytes 10..42 > utf8 0..18")
        stats.record("pdf", "page:1 > utf8 12..34")
        stats.record("docx", "entry:word/document.xml > utf8 100..124")
        summary = stats.to_dict()
        self.assertEqual(summary["total_findings"], 3)
        self.assertEqual(summary["valid_locator_count"], 3)
        self.assertEqual(summary["unrecognized_count"], 0)
        self.assertEqual(summary["segment_kind_counts"]["utf8_span"], 3)
        self.assertEqual(summary["segment_kind_counts"]["spreadsheet_cell"], 1)
        self.assertEqual(summary["segment_kind_counts"]["file_byte_range"], 1)
        self.assertEqual(summary["segment_kind_counts"]["document_page"], 1)
        self.assertEqual(summary["segment_kind_counts"]["archive_entry"], 1)

    def test_eval_boundary2_forwards_plugin_config_to_workspace_and_reveal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs_dir, manifest_path, _ = _create_synthetic_fixture(root)
            bundle_dir = root / "bundles"
            bundle_dir.mkdir(parents=True, exist_ok=True)
            (bundle_dir / "ads-analyzer-onnx-ner.adsbundle").write_bytes(b"fake-bundle")

            seen_cmds: list[list[str]] = []

            def _mock_cli(cmd: list[str]) -> eval_boundary2.CliResult:
                seen_cmds.append(list(cmd))
                if "plugin" in cmd and "install" in cmd:
                    return eval_boundary2.CliResult(returncode=0, stdout="installed")
                if "plugin" in cmd and "config" in cmd:
                    return eval_boundary2.CliResult(returncode=0, stdout="{}")
                if "scan" in cmd:
                    if "-o" in cmd:
                        out_p = Path(cmd[cmd.index("-o") + 1])
                        row = {
                            "object_id": 1,
                            "source_uri": f"file://{(docs_dir / 'txt/stdlib_prose_main.txt').resolve()}",
                            "detector_key": "ru.inn.10",
                            "raw_value": "7707083893",
                            "locator": "bytes 0..10 > utf8 0..10",
                            "format": "txt",
                        }
                        out_p.write_text(json.dumps(row) + "\n", encoding="utf-8")
                    return eval_boundary2.CliResult(
                        returncode=0,
                        stdout=json.dumps(
                            {
                                "scan_ulid": "01TESTSCANULID000000000000",
                                "discovered_objects": 1,
                                "skipped_objects": 0,
                                "errored_objects": 0,
                            }
                        ),
                    )
                if "reveal" in cmd:
                    return eval_boundary2.CliResult(
                        returncode=0,
                        stdout=json.dumps(
                            {
                                "scan_ulid": "01TESTSCANULID000000000000",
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
                return eval_boundary2.CliResult(returncode=0, stdout="{}")

            report = eval_boundary2.evaluate_boundary2(
                tier="synthetic",
                manifest_path=manifest_path,
                documents_dir=docs_dir,
                angryscan_bin=Path("/fake/angryscan"),
                packs=[root / "packs"],
                pubkeys=[root / "packs.pub"],
                plugin_dir=bundle_dir,
                plugin_pubkey="a" * 64,
                plugin_configs=['ads-analyzer-onnx-ner={"org_mode":"standalone","max_concurrent_inferences":2}'],
                check_reveal=True,
                cli_runner=_mock_cli,
                record_scanner=lambda fields, prof: [],
                bootstrap_b=1000,
            )

            cfg_cmds = [c for c in seen_cmds if "plugin" in c and "config" in c]
            # Applied in both main workspace and reveal workspace
            self.assertEqual(len(cfg_cmds), 2)
            for c in cfg_cmds:
                self.assertIn("ads-analyzer-onnx-ner", c)
                self.assertIn("org_mode=standalone", c)
                self.assertIn("max_concurrent_inferences=2", c)
            self.assertEqual(
                report["plugins"]["configs_applied"],
                {"ads-analyzer-onnx-ner": {"org_mode": "standalone", "max_concurrent_inferences": 2}},
            )
            self.assertEqual(
                report["diagnostics"]["locator_summary"]["balanced"]["unrecognized_count"],
                0,
            )
            self.assertGreaterEqual(
                report["diagnostics"]["locator_summary"]["balanced"]["segment_kind_counts"].get("utf8_span", 0),
                1,
            )

        with self.assertRaises(ValueError):
            eval_boundary2.parse_plugin_configs(["missing_equals_sign"])
        with self.assertRaises(ValueError):
            eval_boundary2.parse_plugin_configs(["ads-analyzer-onnx-ner=[1,2,3]"])

    def test_eval_boundary2_accepts_repeatable_plugin_dir_and_pubkey_from_build_plugin_cli_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            b1_dir = root / "b1"
            b2_dir = root / "b2"
            b1_dir.mkdir()
            b2_dir.mkdir()
            f1 = b1_dir / "a.adsbundle"
            f2 = b2_dir / "b.adsbundle"
            f1.write_bytes(b"a")
            f2.write_bytes(b"b")

            cli_args = build_baseline_report.build_plugin_cli_args(
                plugin_dirs=[b1_dir, b2_dir],
                plugin_pubkeys=["a" * 64, "b" * 64],
                plugin_configs=['ads-analyzer-onnx-ner={"org_mode":"boost"}'],
            )
            parsed = eval_boundary2.build_parser().parse_args(cli_args)
            self.assertEqual(parsed.plugin_dir, [b1_dir, b2_dir])
            self.assertEqual(parsed.plugin_pubkey, ["a" * 64, "b" * 64])
            self.assertEqual(parsed.plugin_config, ['ads-analyzer-onnx-ner={"org_mode":"boost"}'])

            bundles = eval_boundary2._resolve_plugin_bundles(parsed.plugin_dir)
            self.assertEqual(bundles, [f1, f2])

            seen_cmds: list[list[str]] = []

            def _mock_cli(cmd: list[str]) -> eval_boundary2.CliResult:
                seen_cmds.append(list(cmd))
                return eval_boundary2.CliResult(returncode=0, stdout="ok")

            eval_boundary2._install_plugins_in_workspace(
                angryscan_bin=Path("/fake/angryscan"),
                ws_dir=root / "ws",
                bundles=bundles,
                plugin_pubkey=parsed.plugin_pubkey,
                cli_runner=_mock_cli,
            )
            self.assertEqual(len(seen_cmds), 2)
            for c in seen_cmds:
                self.assertEqual(c.count("--pubkey"), 2)
                self.assertIn("a" * 64, c)
                self.assertIn("b" * 64, c)
                self.assertIn("--trust", c)


class CalibrateNerLlrFirewallAndMathTests(unittest.TestCase):
    def test_refuses_holdout_path_symlink_and_split_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) Direct holdout directory/filename
            holdout_file = root / "splits" / "holdout" / "prose_ru.jsonl"
            holdout_file.parent.mkdir(parents=True, exist_ok=True)
            holdout_file.write_text(
                json.dumps({"doc_id": "h1", "split": "holdout", "text": "x", "spans": []}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx1:
                calibrate_ner_llr.load_dev_records([holdout_file], allow_mixed_eval_file=False)
            self.assertIn(calibrate_ner_llr.HOLDOUT_REFUSAL_MSG, str(ctx1.exception))

            # 2) Symlink from dev/ pointing to holdout/
            dev_dir = root / "splits" / "dev"
            dev_dir.mkdir(parents=True, exist_ok=True)
            symlink_p = dev_dir / "sneaky.jsonl"
            symlink_p.symlink_to(holdout_file)
            with self.assertRaises(ValueError) as ctx2:
                calibrate_ner_llr.load_dev_records([symlink_p], allow_mixed_eval_file=False)
            self.assertIn(calibrate_ner_llr.HOLDOUT_REFUSAL_MSG, str(ctx2.exception))

            # 3) Disguised file with neutral name containing holdout split records
            disguised = root / "neutral_eval.jsonl"
            disguised.write_text(
                json.dumps({"doc_id": "h2", "split": "holdout", "text": "x", "spans": []}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx3:
                calibrate_ner_llr.load_dev_records([disguised], allow_mixed_eval_file=False)
            self.assertIn(calibrate_ner_llr.HOLDOUT_REFUSAL_MSG, str(ctx3.exception))
            with self.assertRaises(ValueError) as ctx4:
                calibrate_ner_llr.load_dev_records([disguised], allow_mixed_eval_file=True)
            self.assertIn(calibrate_ner_llr.HOLDOUT_REFUSAL_MSG, str(ctx4.exception))

            # 4) Mixed Tier A eval file keeps strictly split=='dev' and drops holdout
            mixed = root / "nerel_eval.jsonl"
            mixed.write_text(
                "\n".join(
                    [
                        json.dumps({"doc_id": "d1", "split": "dev", "text": "dev text", "spans": []}),
                        json.dumps({"doc_id": "h3", "split": "holdout", "text": "secret holdout", "spans": []}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            loaded = calibrate_ner_llr.load_dev_records([mixed], allow_mixed_eval_file=True)
            self.assertEqual([r["doc_id"] for r in loaded], ["d1"])

            # 5) eval_only: true is strictly rejected in both dev and negative_noise loaders (F6)
            eval_only_dev = root / "eval_only_dev.jsonl"
            eval_only_dev.write_text(
                json.dumps({"doc_id": "e1", "split": "dev", "eval_only": True, "text": "x", "spans": []}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                calibrate_ner_llr.load_dev_records([eval_only_dev], allow_mixed_eval_file=False)
            with self.assertRaises(ValueError):
                calibrate_ner_llr.load_negative_noise_records([eval_only_dev])

            # 6) tier_b / tier_c in load_negative_noise_records is strictly rejected (B1 F1)
            tier_b_noise = root / "noise_tier_b.jsonl"
            tier_b_noise.write_text(
                json.dumps({"doc_id": "n1", "provenance_tier": "tier_b", "text": "x", "spans": []}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                calibrate_ner_llr.load_negative_noise_records([tier_b_noise])

    def test_firewall_rejects_registry_eval_only_factrueval_before_eval_text(self) -> None:
        # source_id="factrueval_2016" has eval_only=true in datasets/registry.toml even without eval_only in JSONL
        factrueval_rec = {
            "doc_id": "fr_1",
            "source_id": "factrueval_2016",
            "provenance_tier": "tier_a",
            "split": "dev",
            "medium": "text",
            "text": "Иван Петров",
            "spans": [],
        }
        factory_called = False

        def _never_called(**kwargs: Any) -> Any:
            nonlocal factory_called
            factory_called = True
            raise AssertionError("eval-text must not be launched for registry eval_only source")

        with self.assertRaises(ValueError) as ctx:
            calibrate_ner_llr.run_ner_calibration(
                dev_records=[factrueval_rec],
                noise_records=[],
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                pubkeys=[],
                plugin_dirs=[Path("/fake/plugin")],
                plugin_pubkeys=["/fake/plugin.pub"],
                client_factory=_never_called,
            )
        self.assertIn("eval_only", str(ctx.exception))
        self.assertFalse(factory_called)

        registry_sources = calibrate_ner_llr.load_registry_sources_config(calibrate_ner_llr.DEFAULT_REGISTRY_PATH)
        with self.assertRaises(ValueError):
            calibrate_ner_llr._extract_samples_from_pass(
                [factrueval_rec],
                [[]],
                is_noise_corpus=False,
                registry_sources=registry_sources,
            )

    def test_gold_counts_by_det_splits_person_by_script(self) -> None:
        # Cyrillic PERSON must only count toward ru.full_name, Latin PERSON only toward us.full_name (B1 F4)
        records = [
            {
                "doc_id": "ru_1",
                "source_id": "nerel",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "Иван Петров",
                "schema_scope": ["PERSON"],
                "schema_scope_mode": "whitelist",
                "spans": [{"start": 0, "end": len("Иван Петров".encode("utf-8")), "label": "PERSON"}],
            },
            {
                "doc_id": "us_1",
                "source_id": "tab",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "John Smith",
                "schema_scope": ["PERSON"],
                "schema_scope_mode": "whitelist",
                "spans": [{"start": 0, "end": len("John Smith".encode("utf-8")), "label": "PERSON"}],
            },
        ]
        registry_sources = calibrate_ner_llr.load_registry_sources_config(calibrate_ner_llr.DEFAULT_REGISTRY_PATH)
        _, gold_counts = calibrate_ner_llr._extract_samples_from_pass(
            records,
            [[], []],
            is_noise_corpus=False,
            registry_sources=registry_sources,
        )
        self.assertEqual(gold_counts["ru.full_name"], 1)
        self.assertEqual(gold_counts["us.full_name"], 1)

    def test_main_dev_splits_and_tier_a_eval_defaults_are_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dev_file = root / "only_dev.jsonl"
            dev_file.write_text(
                json.dumps({"doc_id": "only_dev_1", "split": "dev", "text": "a", "spans": []}) + "\n",
                encoding="utf-8",
            )
            tier_a_file = root / "only_tier_a.jsonl"
            tier_a_file.write_text(
                json.dumps({"doc_id": "only_tier_a_1", "split": "dev", "text": "b", "spans": []}) + "\n",
                encoding="utf-8",
            )
            noise_file = root / "noise.jsonl"
            noise_file.write_text(
                json.dumps({"doc_id": "n1", "text": "clean", "spans": []}) + "\n",
                encoding="utf-8",
            )

            captured_dev_ids: list[list[str]] = []

            def _fake_run(**kwargs: Any) -> dict[str, Any]:
                captured_dev_ids.append([str(r["doc_id"]) for r in kwargs["dev_records"]])
                return {"negative_noise_gate_passed": True, "negative_noise_fp": 0}

            with mock.patch.object(calibrate_ner_llr, "run_ner_calibration", side_effect=_fake_run):
                with mock.patch("sys.stdout", new_callable=io.StringIO):
                    rc1 = calibrate_ner_llr.main(
                        [
                            "--dev-splits", str(dev_file),
                            "--negative-noise", str(noise_file),
                            "--plugin-dir", str(root),
                            "--plugin-pubkey", "a" * 64,
                        ]
                    )
                    rc2 = calibrate_ner_llr.main(
                        [
                            "--tier-a-eval", str(tier_a_file),
                            "--negative-noise", str(noise_file),
                            "--plugin-dir", str(root),
                            "--plugin-pubkey", "a" * 64,
                        ]
                    )

            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            self.assertEqual(captured_dev_ids[0], ["only_dev_1"])
            self.assertEqual(captured_dev_ids[1], ["only_tier_a_1"])

    def test_calibrate_detector_enforces_zero_noise_fp_and_valid_ranges(self) -> None:
        dev_samples = [
            calibrate_ner_llr.CandidateSample(
                detector_key="ru.full_name",
                doc_idx=i,
                field_index=None,
                start=0,
                end=12,
                raw_logit=3.5,
                is_standalone=True,
                is_tp_exact=True,
                is_tp_overlap=True,
                is_noise=False,
                in_scope=True,
            )
            for i in range(10)
        ] + [
            calibrate_ner_llr.CandidateSample(
                detector_key="ru.full_name",
                doc_idx=100 + i,
                field_index=None,
                start=0,
                end=12,
                raw_logit=0.5,
                is_standalone=True,
                is_tp_exact=False,
                is_tp_overlap=False,
                is_noise=False,
                in_scope=True,
            )
            for i in range(5)
        ]
        # Noise candidate with moderate logit (would FP if threshold/prior too loose)
        noise_samples = [
            calibrate_ner_llr.CandidateSample(
                detector_key="ru.full_name",
                doc_idx=0,
                field_index=None,
                start=0,
                end=10,
                raw_logit=1.2,
                is_standalone=True,
                is_tp_exact=False,
                is_tp_overlap=False,
                is_noise=True,
                in_scope=True,
            )
        ]

        res = calibrate_ner_llr.calibrate_detector(
            "ru.full_name",
            dev_samples=dev_samples,
            noise_samples=noise_samples,
            gold_total=10,
            enforce_noise_zero_standalone=True,
        )
        self.assertEqual(res["noise_fp_balanced_boost"], 0)
        self.assertGreaterEqual(res["standalone_llr_weight"], 0.0)
        self.assertGreaterEqual(res["external_llr_weight"], 0.0)
        self.assertGreaterEqual(res["standalone_threshold_override"], 0.0)
        self.assertLessEqual(res["standalone_threshold_override"], 1.0)
        self.assertGreaterEqual(res["standalone_high_recall_threshold_override"], 0.0)
        self.assertLessEqual(res["standalone_high_recall_threshold_override"], 1.0)
        self.assertEqual(res["dev_metrics_standalone"]["exact"]["tp"], 10)

    def test_calibrate_detector_fallback_zeroes_weight_for_extreme_noise_logit(self) -> None:
        # Extreme noise logit that exceeds even (-5.0, w=0.5, thr=0.99): fallback must drop w=0.0 -> noise_fp == 0 (F3)
        noise_extreme = [
            calibrate_ner_llr.CandidateSample(
                detector_key="ru.full_name",
                doc_idx=0,
                field_index=None,
                start=0,
                end=10,
                raw_logit=25.0,
                is_standalone=True,
                is_tp_exact=False,
                is_tp_overlap=False,
                is_noise=True,
                in_scope=True,
            )
        ]
        res = calibrate_ner_llr.calibrate_detector(
            "ru.full_name",
            dev_samples=[],
            noise_samples=noise_extreme,
            gold_total=1,
            enforce_noise_zero_standalone=True,
        )
        self.assertEqual(res["noise_fp_balanced_boost"], 0)
        self.assertEqual(res["standalone_llr_weight"], 0.0)

    def test_run_ner_calibration_shares_pi_cal_per_before_detector_optimization(self) -> None:
        # ru.full_name has high positive rate (5/5), us.full_name has low positive rate (1/6).
        # Both must be calibrated under the SAME shared pi_cal_per reported in plugin_recommended_config (F2).
        dev_records = [
            {
                "doc_id": f"ru_{i}",
                "source_id": "nerel",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "Иван Петров",
                "schema_scope": ["PERSON"],
                "schema_scope_mode": "whitelist",
                "spans": [{"start": 0, "end": 21, "label": "PERSON", "detector_key": "ru.full_name"}],
            }
            for i in range(5)
        ] + [
            {
                "doc_id": f"us_{i}",
                "source_id": "tab",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "John Smith",
                "schema_scope": ["PERSON"],
                "schema_scope_mode": "whitelist",
                "spans": (
                    [{"start": 0, "end": 10, "label": "PERSON", "detector_key": "us.full_name"}]
                    if i == 0
                    else []
                ),
            }
            for i in range(6)
        ]
        noise_records = [
            {"id": "noise_0", "tags": ["negative_noise"], "medium": "text", "text": "clean prose", "expected": []}
        ]

        seen_plugin_configs: list[list[str]] = []

        def _client_factory(**kwargs: Any) -> eval_boundary1.EvalTextClient:
            no_analyzers = kwargs["no_analyzers"]
            if not no_analyzers:
                seen_plugin_configs.append(list(kwargs["plugin_configs"]))

            def _handler(payload: dict[str, Any]) -> dict[str, Any]:
                doc_id = payload["doc_id"]
                cands: list[dict[str, Any]] = []
                if not no_analyzers:
                    if doc_id.startswith("ru_"):
                        cands.append(
                            {
                                "detector_key": "ru.full_name",
                                "detector_id": 47,
                                "field_index": None,
                                "start": 0,
                                "end": 21,
                                "confidence_bp": 9500,
                                "severity": "high",
                                "flags": 2,
                                "validator_strength": "StructuralOrDictionary",
                                "raw_logit": 3.0,
                                "passed_threshold": True,
                                "survived_arbitration": True,
                            }
                        )
                    elif doc_id.startswith("us_"):
                        cands.append(
                            {
                                "detector_key": "us.full_name",
                                "detector_id": 90,
                                "field_index": None,
                                "start": 0,
                                "end": 10,
                                "confidence_bp": 9000,
                                "severity": "high",
                                "flags": 2,
                                "validator_strength": "StructuralOrDictionary",
                                "raw_logit": 2.5 if doc_id == "us_0" else 0.2,
                                "passed_threshold": True,
                                "survived_arbitration": True,
                            }
                        )
                    elif doc_id == "noise_0":
                        cands.append(
                            {
                                "detector_key": "us.full_name",
                                "detector_id": 90,
                                "field_index": None,
                                "start": 0,
                                "end": 5,
                                "confidence_bp": 6000,
                                "severity": "high",
                                "flags": 2,
                                "validator_strength": "StructuralOrDictionary",
                                "raw_logit": 1.0,
                                "passed_threshold": False,
                                "survived_arbitration": False,
                            }
                        )
                return {
                    "doc_id": doc_id,
                    "scan_ns": 1000,
                    "chunk_fallback": False,
                    "resource_limit": False,
                    "balanced": {"findings": cands, "candidates": cands},
                    "plugin_faults": [],
                }

            fake_proc = _FakeEvalTextProcess(_handler, summary_rss_kib=150 * 1024)
            return eval_boundary1.EvalTextClient(
                angryscan_bin=kwargs["angryscan_bin"],
                packs_dir=kwargs["packs_dir"],
                pubkeys=kwargs["pubkeys"],
                profile=kwargs["profile"],
                scores=kwargs["scores"],
                no_analyzers=no_analyzers,
                plugin_dirs=kwargs["plugin_dirs"],
                plugin_pubkeys=kwargs["plugin_pubkeys"],
                plugin_configs=kwargs["plugin_configs"],
                _proc_override=fake_proc,
            )

        out = calibrate_ner_llr.run_ner_calibration(
            dev_records=dev_records,
            noise_records=noise_records,
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            pubkeys=["/fake/packs.pub"],
            plugin_dirs=[Path("/fake/plugin")],
            plugin_pubkeys=["/fake/plugin.pub"],
            client_factory=_client_factory,
        )
        shared_pi = out["plugin_recommended_config"]["pi_cal_per"]
        self.assertEqual(out["detectors"]["ru.full_name"]["pi_cal"], shared_pi)
        self.assertEqual(out["detectors"]["us.full_name"]["pi_cal"], shared_pi)
        self.assertTrue(out["negative_noise_gate_passed"])
        self.assertEqual(out["negative_noise_fp"], 0)
        # B1 F7: Pass 2 (boost) and Pass 3 (standalone) explicitly pin pi_cal_{per,org,loc} = DEFAULT_PLUGIN_PI_CAL
        self.assertGreaterEqual(len(seen_plugin_configs), 2)
        for cfg_list in seen_plugin_configs:
            self.assertEqual(len(cfg_list), 1)
            _, parsed_cfg = build_baseline_report.parse_plugin_config_entry(cfg_list[0])
            self.assertEqual(parsed_cfg["pi_cal_per"], calibrate_ner_llr.DEFAULT_PLUGIN_PI_CAL)
            self.assertEqual(parsed_cfg["pi_cal_org"], calibrate_ner_llr.DEFAULT_PLUGIN_PI_CAL)
            self.assertEqual(parsed_cfg["pi_cal_loc"], calibrate_ner_llr.DEFAULT_PLUGIN_PI_CAL)


class BuildBaselineReportM3bTests(unittest.TestCase):
    def test_plugin_cli_args_forwarding_and_validation(self) -> None:
        args = build_baseline_report.build_plugin_cli_args(
            plugin_dirs=["/home/user/.cache/bundles/ads-analyzer-onnx-ner.adsbundle"],
            plugin_pubkeys=["/home/user/.cache/keys/verifying.pub.hex"],
            plugin_configs=[
                'ads-analyzer-onnx-ner={"org_mode":"boost","max_concurrent_inferences":1}',
                'ads-analyzer-onnx-ner={"loc_mode":"boost"}',
            ],
        )
        self.assertEqual(
            args,
            [
                "--plugin-dir",
                "/home/user/.cache/bundles/ads-analyzer-onnx-ner.adsbundle",
                "--plugin-pubkey",
                "/home/user/.cache/keys/verifying.pub.hex",
                "--plugin-config",
                'ads-analyzer-onnx-ner={"org_mode":"boost","max_concurrent_inferences":1}',
                "--plugin-config",
                'ads-analyzer-onnx-ner={"loc_mode":"boost"}',
            ],
        )
        with self.assertRaises(ValueError):
            build_baseline_report.build_plugin_cli_args(plugin_configs=["missing_equals"])
        with self.assertRaises(ValueError):
            build_baseline_report.build_plugin_cli_args(plugin_configs=["ads-analyzer-onnx-ner=[1,2]"])

    def test_m3b_baseline_report_rendering_gates_and_zero_host_path_or_pii_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            def _make_b1(
                *,
                f1: float,
                ov_f1: float,
                fp: int,
                plugins_enabled: bool,
                org_mode: str | None = None,
                conc: int | None = None,
                peak_rss: float = 108.0,
                delta_rss: float | None = None,
                mib_s: float = 1.5,
                docs_s: float = 100.0,
            ) -> dict[str, Any]:
                cfgs: list[str] = []
                if org_mode is not None:
                    cfg_obj: dict[str, Any] = {"org_mode": org_mode}
                    if conc is not None:
                        cfg_obj["max_concurrent_inferences"] = conc
                    cfgs.append(f"ads-analyzer-onnx-ner={json.dumps(cfg_obj)}")
                return {
                    "boundary": "boundary_1",
                    "headline": {
                        "profiles": {
                            "balanced": {
                                "exact": {"micro": {"tp": 100, "fp": fp, "fn": 10, "precision": f1, "recall": f1, "f1": f1}, "macro_supported": {"recall": f1}},
                                "overlap": {"micro": {"tp": 105, "fp": fp, "fn": 5, "precision": ov_f1, "recall": ov_f1, "f1": ov_f1}},
                            },
                            "high_recall": {
                                "exact": {"micro": {"tp": 102, "fp": fp + 2, "fn": 8, "precision": f1, "recall": f1, "f1": f1}, "macro_supported": {"recall": f1}},
                                "overlap": {"micro": {"tp": 106, "fp": fp + 2, "fn": 4, "precision": ov_f1, "recall": ov_f1, "f1": ov_f1}},
                            },
                        }
                    },
                    "telemetry": {
                        "backend": "eval_text",
                        "no_analyzers": not plugins_enabled,
                        "plugins_enabled": plugins_enabled,
                        "plugin_configs": cfgs,
                        "peak_rss_mib": peak_rss,
                        "baseline_rss_mib": 108.0 if plugins_enabled else None,
                        "delta_ml_rss_mib": delta_rss,
                        "throughput_mib_per_s": mib_s,
                        "docs_per_s": docs_s,
                        "plugin_faults": [],
                    },
                    "raw_value": "SECRET_RAW_PII_DO_NOT_LEAK",
                    "text": "Иван Иванович Петров, ИНН 7707083893",
                    "packs_sha256": {"ads.pii.ru.adspack": "aa" * 32},
                    "python_env_lock_sha256": "stdlib-only",
                }

            b1_pure_nerel = tmp_path / "b1_pure_nerel.json"
            b1_boost_nerel = tmp_path / "b1_boost_nerel.json"
            b1_boost_c2_tab = tmp_path / "b1_boost_c2_tab.json"
            b1_stand_nerel = tmp_path / "b1_stand_nerel.json"
            b1_boost_noise = tmp_path / "b1_boost_noise.json"
            b1_pure_nerel.write_text(json.dumps(_make_b1(f1=0.2375, ov_f1=0.24, fp=26, plugins_enabled=False)), encoding="utf-8")
            b1_boost_nerel.write_text(json.dumps(_make_b1(f1=0.6578, ov_f1=0.6813, fp=139, plugins_enabled=True, org_mode="boost", conc=1, peak_rss=196.1, delta_rss=88.1, mib_s=0.15, docs_s=50.5)), encoding="utf-8")
            b1_boost_c2_tab.write_text(json.dumps(_make_b1(f1=0.7264, ov_f1=0.8393, fp=172, plugins_enabled=True, org_mode="boost", conc=2, peak_rss=227.3, delta_rss=119.3, mib_s=0.07, docs_s=13.8)), encoding="utf-8")
            b1_stand_nerel.write_text(json.dumps(_make_b1(f1=0.7750, ov_f1=0.8222, fp=365, plugins_enabled=True, org_mode="standalone", conc=1, peak_rss=192.3, delta_rss=84.3, mib_s=0.14, docs_s=50.3)), encoding="utf-8")
            b1_boost_noise.write_text(json.dumps(_make_b1(f1=1.0, ov_f1=1.0, fp=0, plugins_enabled=True, org_mode="boost", conc=1, peak_rss=202.8, delta_rss=94.8, mib_s=0.06, docs_s=63.4)), encoding="utf-8")

            b2_ner = tmp_path / "b2_ner.json"
            b2_ner.write_text(
                json.dumps(
                    {
                        "boundary": "boundary_2",
                        "headline": {
                            "profiles": {
                                "balanced": {
                                    "builtin": {"micro": {"precision": 0.935, "recall": 0.661, "f1": 0.775}, "noise": {"fp_per_raw_file_mib": 175.0}},
                                },
                                "high_recall": {
                                    "builtin": {"micro": {"precision": 0.924, "recall": 0.749, "f1": 0.827}, "noise": {"fp_per_raw_file_mib": 236.0}},
                                },
                            }
                        },
                        "diagnostics": {
                            "attempted_only": {
                                "balanced": {"builtin": {"micro": {"precision": 0.935, "recall": 0.661, "f1": 0.775}}},
                                "high_recall": {"builtin": {"micro": {"precision": 0.924, "recall": 0.749, "f1": 0.827}}},
                            },
                            "reveal_check": {
                                "enabled": True,
                                "consistent": True,
                                "checked_objects": 9,
                                "verified_findings": 518,
                            },
                            "locator_summary": {
                                "balanced": {
                                    "total_findings": 6658,
                                    "valid_locator_count": 6658,
                                    "missing_or_empty_count": 0,
                                    "unrecognized_count": 0,
                                    "segment_kind_counts": {"utf8_span": 51, "file_byte_range": 5477},
                                },
                                "high_recall": {
                                    "total_findings": 7632,
                                    "valid_locator_count": 7632,
                                    "missing_or_empty_count": 0,
                                    "unrecognized_count": 0,
                                    "segment_kind_counts": {"utf8_span": 51, "file_byte_range": 6100},
                                },
                            },
                        },
                        "source_uri": "file:///home/secretuser/private.docx",
                        "packs_sha256": {"ads.pii.ru.adspack": "aa" * 32},
                    }
                ),
                encoding="utf-8",
            )

            ts_docs = tmp_path / "ts_docs.json"
            ts_docs.write_text(
                json.dumps(
                    {
                        "scan": {
                            "bin": "/home/secretuser/work/angryscan",
                            "packs": ["/home/secretuser/.cache/packs-2b"],
                        },
                        "summary": {"documents_count": 84, "tp": 196, "fp": 0, "fn": 0, "f1": 1.0},
                    }
                ),
                encoding="utf-8",
            )

            prev_m3a = tmp_path / "prev_m3a.json"
            prev_m3a.write_text(
                json.dumps(
                    {
                        "schema_version": "m3a-baseline-v1",
                        "boundary1": {"nerel_v1_1_holdout": _make_b1(f1=0.2375, ov_f1=0.24, fp=26, plugins_enabled=False)},
                        "boundary2": {
                            "stdlib_stress": {
                                "headline": {
                                    "profiles": {
                                        "balanced": {"builtin": {"micro": {"precision": 0.956, "recall": 0.667, "f1": 0.786}, "noise": {"fp_per_raw_file_mib": 115.0}}},
                                        "high_recall": {"builtin": {"micro": {"precision": 0.943, "recall": 0.755, "f1": 0.838}, "noise": {"fp_per_raw_file_mib": 174.0}}},
                                    }
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Inject distinct per-profile telemetry on b1_boost_nerel to verify F2
            b1_boost_nerel_obj = json.loads(b1_boost_nerel.read_text(encoding="utf-8"))
            b1_boost_nerel_obj["telemetry"]["peak_rss_mib_by_profile"] = {"balanced": 190.5, "high_recall": 196.1}
            b1_boost_nerel_obj["telemetry"]["throughput_by_profile"] = {
                "balanced": {"throughput_mib_per_s": 0.15, "docs_per_s": 50.5},
                "high_recall": {"throughput_mib_per_s": 0.11, "docs_per_s": 37.2},
            }
            b1_boost_nerel.write_text(json.dumps(b1_boost_nerel_obj), encoding="utf-8")

            out_json = tmp_path / "m3b-out.json"
            out_md = tmp_path / "m3b-out.md"
            rc = build_baseline_report.main(
                [
                    "--b1", f"nerel_v1_1_holdout={b1_pure_nerel}",
                    "--b1", f"nerel_v1_1_holdout__ner_boost_c1={b1_boost_nerel}",
                    "--b1", f"tab_holdout__ner_boost_c2={b1_boost_c2_tab}",
                    "--b1", f"nerel_v1_1_holdout__ner_standalone_c1={b1_stand_nerel}",
                    "--b1", f"negative_noise__ner_boost_c1={b1_boost_noise}",
                    "--b2", f"stdlib_stress_ner_boost={b2_ner}",
                    "--tier-s", f"documents={ts_docs}",
                    "--prev-baseline", str(prev_m3a),
                    "--schema-version", "m3b-ner-baseline-v1",
                    "--title", "M3b ML NER & Plugin Evaluation",
                    "--plugin-dir", "/home/secretuser/.cache/bundles/ads-analyzer-onnx-ner.adsbundle",
                    "--plugin-pubkey", "/home/secretuser/.cache/keys/verifying.pub.hex",
                    "--plugin-config", 'ads-analyzer-onnx-ner={"org_mode":"boost","max_concurrent_inferences":1}',
                    "--plugin-config", 'ads-analyzer-onnx-ner={"loc_mode":"boost"}',
                    "--model-info", '{"model_id":"rubert-tiny2-ner-int8-v1","size_mb":27.9,"license":"MIT","holdout_overlap":0}',
                    "--out-json", str(out_json),
                    "--out-md", str(out_md),
                ]
            )
            self.assertEqual(rc, 0)
            raw_json_text = out_json.read_text(encoding="utf-8")
            raw_md_text = out_md.read_text(encoding="utf-8")
            data = json.loads(raw_json_text)

            # Privacy & zero host path checks
            for forbidden in ("SECRET_RAW_PII_DO_NOT_LEAK", "Иван Иванович", "/home/secretuser"):
                self.assertNotIn(forbidden, raw_json_text)
                self.assertNotIn(forbidden, raw_md_text)

            self.assertEqual(data["comparison"]["label"], "M3a -> M3b")
            # F4: Boundary 2 _ner_boost resolves against stdlib_stress in comparison
            self.assertIn("stdlib_stress_ner_boost", data["comparison"]["boundary2"])
            self.assertEqual(
                data["comparison"]["boundary2"]["stdlib_stress_ner_boost"]["balanced/builtin"]["prev_suite"],
                "stdlib_stress",
            )
            # F1: Repeated --plugin-config for same plugin_id merges keys instead of overwriting
            merged_cfg = data["reproducibility"]["plugin_options"]["plugin_configs"]["ads-analyzer-onnx-ner"]
            self.assertEqual(merged_cfg, {"org_mode": "boost", "max_concurrent_inferences": 1, "loc_mode": "boost"})
            self.assertEqual(data["reproducibility"]["plugin_options"]["plugin_names"], ["ads-analyzer-onnx-ner.adsbundle"])
            self.assertTrue(data["reproducibility"]["plugin_options"]["pubkey_provided"])
            gates = data["m3b_ner_summary"]["gates"]
            self.assertTrue(gates["pure_rust_zero_regression"])
            self.assertEqual(gates["negative_noise_boost_balanced_fp"], 0)
            self.assertTrue(gates["negative_noise_boost_fp_zero"])
            self.assertAlmostEqual(gates["max_delta_ml_rss_mib"], 119.3, places=2)
            self.assertTrue(gates["delta_ml_rss_within_budget"])
            self.assertTrue(gates["boundary2_reveal_consistent"])
            self.assertTrue(gates["boundary2_utf8_span_unrecognized_zero"])
            self.assertEqual(gates["boundary2_utf8_span_total"], 102)

            # F5: Boundary 1 heading includes angryscan eval-text for M3b
            self.assertIn("## 1. Boundary 1 (`libangryscan.so` C-ABI / `angryscan eval-text`)", raw_md_text)
            # F2: Distinct per-profile RSS and throughput in Markdown rows
            self.assertIn("| `nerel_v1_1_holdout__ner_boost_c1` | `ml_ner` | `boost` | `1` | `balanced` | 0.6578 / 0.6578 / 0.6578 | 0.6813 / 0.6813 / 0.6813 | 190.5000 | 82.5000 | 0.1500 | 50.5000 |", raw_md_text)
            self.assertIn("| `nerel_v1_1_holdout__ner_boost_c1` | `ml_ner` | `boost` | `1` | `high_recall` | 0.6578 / 0.6578 / 0.6578 | 0.6813 / 0.6813 / 0.6813 | 196.1000 | 88.1000 | 0.1100 | 37.2000 |", raw_md_text)
            self.assertIn("B2 `stdlib_stress_ner_boost`", raw_md_text)
            self.assertIn("M3a -> M3b", raw_md_text)
            self.assertIn("rubert-tiny2-ner-int8-v1", raw_md_text)
            self.assertIn("Utf8Span", raw_md_text)
            self.assertIn("0.8393", raw_md_text)

    def test_m3b_gates_fail_closed_on_regression_missing_delta_and_multi_noise_runs(self) -> None:
        # F3: Multiple boost noise runs (fp=3 then fp=0) must NOT overwrite fp=3 with 0.
        def _noise_rep(fp: int) -> dict[str, Any]:
            return {
                "headline": {
                    "profiles": {
                        "balanced": {
                            "exact": {"micro": {"tp": 0, "fp": fp, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                            "overlap": {"micro": {"tp": 0, "fp": fp, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                        }
                    }
                },
                "telemetry": {
                    "plugins_enabled": True,
                    "plugin_configs": ['ads-analyzer-onnx-ner={"org_mode":"boost","max_concurrent_inferences":1}'],
                    "delta_ml_rss_mib": 90.0,
                },
            }

        pure_rep = {
            "headline": {
                "profiles": {
                    "balanced": {
                        "exact": {"micro": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                        "overlap": {"micro": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                    }
                }
            },
            "telemetry": {"plugins_enabled": False},
        }

        # Case 1: non-zero delta + two noise runs (fp=3, fp=0)
        summary_reg = build_baseline_report._build_m3b_ner_summary(
            b1_out={
                "nerel": pure_rep,
                "negative_noise__ner_boost_c1": _noise_rep(3),
                "negative_noise__ner_boost_c2": _noise_rep(0),
            },
            b2_out={},
            comparison={
                "boundary1": {
                    "nerel": {
                        "balanced": {"delta": {"precision": 0.0, "recall": -0.01, "f1": -0.005, "overlap_recall": 0.0}}
                    }
                }
            },
            model_info=None,
        )
        self.assertFalse(summary_reg["gates"]["pure_rust_zero_regression"])
        self.assertEqual(summary_reg["gates"]["negative_noise_boost_balanced_fp"], 3)
        self.assertFalse(summary_reg["gates"]["negative_noise_boost_fp_zero"])

        # Case 2: missing / None delta must NOT pass as zero regression
        summary_missing = build_baseline_report._build_m3b_ner_summary(
            b1_out={"nerel": pure_rep},
            b2_out={},
            comparison={"boundary1": {"nerel": {"balanced": {"delta": {"precision": None, "recall": 0.0, "f1": 0.0}}}}},
            model_info=None,
        )
        self.assertFalse(summary_missing["gates"]["pure_rust_zero_regression"])

        # Case 3: non-zero overlap_recall delta must NOT pass as zero regression
        summary_ov = build_baseline_report._build_m3b_ner_summary(
            b1_out={"nerel": pure_rep},
            b2_out={},
            comparison={
                "boundary1": {
                    "nerel": {"balanced": {"delta": {"precision": 0.0, "recall": 0.0, "f1": 0.0, "overlap_recall": -0.02}}}
                }
            },
            model_info=None,
        )
        self.assertFalse(summary_ov["gates"]["pure_rust_zero_regression"])

        # B1 F9: bool max_concurrent_inferences must NOT be treated as int
        tel_bool = build_baseline_report._extract_b1_telemetry(
            {
                "telemetry": {
                    "plugins_enabled": True,
                    "plugin_configs": ['ads-analyzer-onnx-ner={"org_mode":"boost","max_concurrent_inferences":true}'],
                }
            }
        )
        self.assertIsNone(tel_bool["max_concurrent_inferences"])


class EnginePluginsAndParityGateTests(unittest.TestCase):
    @staticmethod
    def _sample_engine_diagnostics(
        *,
        backend_id: str = "vectorscan",
        fallback_rule_count: int = 0,
        compact_fallback_active: bool = False,
        include_backend: bool = True,
    ) -> dict[str, Any]:
        backends: list[dict[str, Any]] = []
        if include_backend:
            backends.append(
                {
                    "backend_id": backend_id,
                    "database_bytes": 1234567,
                    "scratch_bytes": 65536,
                    "claimed_rule_count": 63,
                    "som_rule_count": 39,
                    "end_only_rule_count": 24,
                    "fallback_rule_count": fallback_rule_count,
                    "compact_fallback_active": compact_fallback_active,
                }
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

    def test_eval_text_client_no_engines_and_engine_only_mode(self) -> None:
        # 1) Engine-only mode: --no-analyzers WITH --plugin-dir/--plugin-pubkey (no_engines=False)
        client_engine_only = eval_boundary1.EvalTextClient(
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            no_analyzers=True,
            no_engines=False,
            plugin_dirs=[Path("/fake/vectorscan")],
            plugin_pubkeys=["/fake/vectorscan.pub"],
            _proc_override=_FakeEvalTextProcess(lambda p: {}),
        )
        self.assertIn("--no-analyzers", client_engine_only.cmd)
        self.assertNotIn("--no-engines", client_engine_only.cmd)
        self.assertIn("--plugin-dir", client_engine_only.cmd)
        self.assertIn("/fake/vectorscan", client_engine_only.cmd)
        self.assertIn("--plugin-pubkey", client_engine_only.cmd)

        # 2) Pure-Rust with analyzers: --no-engines WITH --plugin-dir (no_analyzers=False)
        client_no_engines = eval_boundary1.EvalTextClient(
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            no_analyzers=False,
            no_engines=True,
            plugin_dirs=[Path("/fake/ner")],
            plugin_pubkeys=["/fake/ner.pub"],
            _proc_override=_FakeEvalTextProcess(lambda p: {}),
        )
        self.assertNotIn("--no-analyzers", client_no_engines.cmd)
        self.assertIn("--no-engines", client_no_engines.cmd)
        self.assertIn("--plugin-dir", client_no_engines.cmd)

        # 3) Both disabled: --no-analyzers AND --no-engines suppresses all plugin flags
        client_both_off = eval_boundary1.EvalTextClient(
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            no_analyzers=True,
            no_engines=True,
            plugin_dirs=[Path("/fake/vectorscan")],
            plugin_pubkeys=["/fake/vectorscan.pub"],
            plugin_configs=['ads-engine-vectorscan={"mode":"fast"}'],
            _proc_override=_FakeEvalTextProcess(lambda p: {}),
        )
        self.assertIn("--no-analyzers", client_both_off.cmd)
        self.assertIn("--no-engines", client_both_off.cmd)
        self.assertNotIn("--plugin-dir", client_both_off.cmd)
        self.assertNotIn("--plugin-pubkey", client_both_off.cmd)
        self.assertNotIn("--plugin-config", client_both_off.cmd)

        # 4) Backwards compatibility: no_analyzers=True without plugin_dirs
        client_legacy = eval_boundary1.EvalTextClient(
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            no_analyzers=True,
            _proc_override=_FakeEvalTextProcess(lambda p: {}),
        )
        self.assertIn("--no-analyzers", client_legacy.cmd)
        self.assertNotIn("--no-engines", client_legacy.cmd)
        self.assertNotIn("--plugin-dir", client_legacy.cmd)

    def test_parse_eval_text_summary_engine_diagnostics_and_backwards_compat(self) -> None:
        # Legacy summary without engine fields
        s_legacy = eval_boundary1.parse_eval_text_summary_line(
            json.dumps({"type": "summary", "ru_maxrss_kib": 102400, "docs": 12})
        )
        self.assertEqual(s_legacy.hybrid_gave_up_count, 0)
        self.assertIsNone(s_legacy.engine_diagnostics)

        # New summary with hybrid_gave_up_count and engine_diagnostics
        diag = self._sample_engine_diagnostics()
        s_new = eval_boundary1.parse_eval_text_summary_line(
            json.dumps(
                {
                    "type": "summary",
                    "ru_maxrss_kib": 123456,
                    "docs": 500,
                    "hybrid_gave_up_count": 3,
                    "engine_diagnostics": diag,
                }
            )
        )
        self.assertEqual(s_new.hybrid_gave_up_count, 3)
        self.assertEqual(s_new.engine_diagnostics, diag)

    def test_require_engine_passes_and_fails_on_violations(self) -> None:
        records = [
            {
                "doc_id": "d1",
                "source_id": "nerel",
                "source_group_id": "g1",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "ИНН 7707083893",
                "schema_scope": [],
                "schema_scope_mode": "open",
                "spans": [],
            }
        ]

        def _make_factory(
            *,
            engine_diag: dict[str, Any] | None,
            bal_hgu: int = 0,
            hr_hgu: int = 0,
        ) -> Any:
            def _factory(**kwargs: Any) -> eval_boundary1.EvalTextClient:
                prof = kwargs["profile"]

                class _EngineFakeProc(_FakeEvalTextProcess):
                    def _on_stdin_close(self) -> None:
                        if not self._closed_stdin:
                            self._closed_stdin = True
                            payload: dict[str, Any] = {
                                "type": "summary",
                                "ru_maxrss_kib": 102400,
                                "docs": self._docs,
                                "hybrid_gave_up_count": bal_hgu if prof == "balanced" else hr_hgu,
                            }
                            if engine_diag is not None:
                                payload["engine_diagnostics"] = engine_diag
                            self._responses.append(json.dumps(payload) + "\n")

                def _handler(payload: dict[str, Any]) -> dict[str, Any]:
                    empty = {"findings": [], "candidates": None}
                    return {
                        "doc_id": payload["doc_id"],
                        "scan_ns": 1_000_000,
                        "chunk_fallback": False,
                        "resource_limit": False,
                        "balanced": empty if prof in ("balanced", "both") else None,
                        "high_recall": empty if prof in ("high_recall", "both") else None,
                        "plugin_faults": [],
                    }

                return eval_boundary1.EvalTextClient(
                    angryscan_bin=kwargs["angryscan_bin"],
                    packs_dir=kwargs["packs_dir"],
                    profile=prof,
                    no_analyzers=kwargs["no_analyzers"],
                    no_engines=kwargs["no_engines"],
                    plugin_dirs=kwargs["plugin_dirs"],
                    plugin_pubkeys=kwargs["plugin_pubkeys"],
                    _proc_override=_EngineFakeProc(_handler),
                )

            return _factory

        # 1) Passes when vectorscan is active with 0 fallbacks, compact_fallback_active=False, balanced hgu=0
        rep = eval_boundary1.evaluate_boundary1_eval_text(
            records,
            angryscan_bin=Path("/fake/angryscan"),
            packs_dir=Path("/fake/packs"),
            plugin_dirs=[Path("/fake/vectorscan")],
            no_analyzers=True,
            no_engines=False,
            require_engine="vectorscan",
            _client_factory=_make_factory(engine_diag=self._sample_engine_diagnostics(), bal_hgu=0, hr_hgu=0),
        )
        tel = rep["telemetry"]
        self.assertFalse(tel["no_engines"])
        self.assertTrue(tel["engines_enabled"])
        self.assertFalse(tel["plugins_enabled"])
        self.assertEqual(tel["hybrid_gave_up_count"], 0)
        self.assertEqual(tel["hybrid_gave_up_count_by_profile"], {"balanced": 0, "high_recall": 0})
        self.assertEqual(tel["active_engine_backends"], ["vectorscan"])
        self.assertIsNotNone(tel["engine_diagnostics"])
        text_out = eval_boundary1.format_text_report(rep)
        self.assertIn("hybrid_gave_up_count=0", text_out)
        self.assertIn("active_engine_backends=['vectorscan']", text_out)

        # 2) Fails when backend is missing
        with self.assertRaises(eval_boundary1.EvalTextError):
            eval_boundary1.evaluate_boundary1_eval_text(
                records,
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                require_engine="vectorscan",
                _client_factory=_make_factory(engine_diag=self._sample_engine_diagnostics(include_backend=False)),
            )

        # 3) Fails when fallback_rule_count > 0
        with self.assertRaises(eval_boundary1.EvalTextError):
            eval_boundary1.evaluate_boundary1_eval_text(
                records,
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                require_engine="vectorscan",
                _client_factory=_make_factory(engine_diag=self._sample_engine_diagnostics(fallback_rule_count=2)),
            )

        # 4) Fails when compact_fallback_active is True
        with self.assertRaises(eval_boundary1.EvalTextError):
            eval_boundary1.evaluate_boundary1_eval_text(
                records,
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                require_engine="vectorscan",
                _client_factory=_make_factory(engine_diag=self._sample_engine_diagnostics(compact_fallback_active=True)),
            )

        # 5) Fails when balanced hybrid_gave_up_count > 0
        with self.assertRaises(eval_boundary1.EvalTextError):
            eval_boundary1.evaluate_boundary1_eval_text(
                records,
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                require_engine="vectorscan",
                _client_factory=_make_factory(engine_diag=self._sample_engine_diagnostics(), bal_hgu=1),
            )

        # 6) F2/F17: Fails when second matched vectorscan backend has fallback_rule_count > 0
        diag_multi = self._sample_engine_diagnostics()
        diag_multi["active_backends"].append(
            {
                "backend_id": "vectorscan",
                "database_bytes": 100,
                "scratch_bytes": 100,
                "claimed_rule_count": 1,
                "som_rule_count": 1,
                "end_only_rule_count": 0,
                "fallback_rule_count": 1,
                "compact_fallback_active": False,
            }
        )
        with self.assertRaises(eval_boundary1.EvalTextError):
            eval_boundary1.evaluate_boundary1_eval_text(
                records,
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                require_engine="vectorscan",
                _client_factory=_make_factory(engine_diag=diag_multi, bal_hgu=0),
            )

        # 7) F2/F17: Fails when estimated_rust_fallback_rules != 0 or missing
        diag_erf = self._sample_engine_diagnostics()
        diag_erf["estimated_rust_fallback_rules"] = 2
        with self.assertRaises(eval_boundary1.EvalTextError):
            eval_boundary1.evaluate_boundary1_eval_text(
                records,
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                require_engine="vectorscan",
                _client_factory=_make_factory(engine_diag=diag_erf, bal_hgu=0),
            )
        diag_erf_missing = self._sample_engine_diagnostics()
        diag_erf_missing.pop("estimated_rust_fallback_rules", None)
        with self.assertRaises(eval_boundary1.EvalTextError):
            eval_boundary1.evaluate_boundary1_eval_text(
                records,
                angryscan_bin=Path("/fake/angryscan"),
                packs_dir=Path("/fake/packs"),
                require_engine="vectorscan",
                _client_factory=_make_factory(engine_diag=diag_erf_missing, bal_hgu=0),
            )

        # 8) F2/F17: Fails when hybrid_gave_up_count is missing/invalid with engine_diagnostics present
        s_missing_hgu = eval_boundary1.parse_eval_text_summary_line(
            json.dumps(
                {
                    "type": "summary",
                    "ru_maxrss_kib": 102400,
                    "docs": 1,
                    "engine_diagnostics": {
                        **self._sample_engine_diagnostics(),
                        "warnings": ["loaded /home/secretuser/lib.so and /tmp/x.bin"],
                    },
                }
            )
        )
        self.assertFalse(s_missing_hgu.hybrid_gave_up_count_present)
        self.assertNotIn("/home/secretuser", json.dumps(s_missing_hgu.engine_diagnostics))
        self.assertNotIn("/tmp/x.bin", json.dumps(s_missing_hgu.engine_diagnostics))
        with self.assertRaises(eval_boundary1.EvalTextError):
            eval_boundary1._validate_required_engine_eval_text(
                {"balanced": s_missing_hgu.engine_diagnostics, "high_recall": s_missing_hgu.engine_diagnostics},
                {"balanced": None, "high_recall": None},
                require_engine="vectorscan",
            )

    def test_compare_boundary1_parity_and_finding_tuples_and_cli_gate(self) -> None:
        def _make_report(
            *,
            bal_tp: int = 10,
            bal_fp: int = 1,
            extra_det: bool = False,
        ) -> dict[str, Any]:
            per_det: dict[str, Any] = {
                "ru.inn.10": {
                    "balanced": {"exact": {"tp": bal_tp, "fp": bal_fp, "fn": 0}},
                    "high_recall": {"exact": {"tp": 10, "fp": 2, "fn": 0}},
                }
            }
            if extra_det:
                per_det["pii.email"] = {
                    "balanced": {"exact": {"tp": 1, "fp": 0, "fn": 0}},
                    "high_recall": {"exact": {"tp": 1, "fp": 0, "fn": 0}},
                }
            return {
                "headline": {
                    "profiles": {
                        "balanced": {
                            "exact": {
                                "micro": {"tp": bal_tp, "fp": bal_fp, "fn": 0, "precision": 0.9091, "recall": 1.0, "f1": 0.9524},
                                "macro_all": {"f1": 0.9524},
                                "macro_supported": {"f1": 0.9524},
                            },
                            "overlap": {
                                "micro": {"tp": bal_tp, "fp": bal_fp, "fn": 0, "precision": 0.9091, "recall": 1.0, "f1": 0.9524},
                            },
                            "noise": {"fp_per_mib": 1.5, "fp_per_1000_docs": 10.0, "clean_doc_fp_rate": 0.05},
                        },
                        "high_recall": {
                            "exact": {
                                "micro": {"tp": 10, "fp": 2, "fn": 0, "precision": 0.8333, "recall": 1.0, "f1": 0.9091},
                                "macro_all": {"f1": 0.9091},
                                "macro_supported": {"f1": 0.9091},
                            },
                            "overlap": {
                                "micro": {"tp": 10, "fp": 2, "fn": 0, "precision": 0.8333, "recall": 1.0, "f1": 0.9091},
                            },
                            "noise": {"fp_per_mib": 3.0, "fp_per_1000_docs": 20.0, "clean_doc_fp_rate": 0.1},
                        },
                    },
                    "per_detector": per_det,
                },
                "diagnostics": {},
            }

        ref = _make_report()
        same = _make_report()
        res_ok = eval_boundary1.compare_boundary1_parity(ref, same)
        self.assertTrue(res_ok["passed"])
        self.assertEqual(res_ok["diff_count"], 0)
        self.assertEqual(res_ok["diffs"], [])

        diff_rep = _make_report(bal_tp=9, extra_det=True)
        res_bad = eval_boundary1.compare_boundary1_parity(ref, diff_rep)
        self.assertFalse(res_bad["passed"])
        self.assertGreater(res_bad["diff_count"], 0)
        metrics_changed = {d["metric"] for d in res_bad["diffs"]}
        self.assertIn("exact.micro.tp", metrics_changed)
        self.assertIn("exact.per_detector.ru.inn.10.tp", metrics_changed)
        self.assertIn("exact.per_detector.pii.email.tp", metrics_changed)

        # Finding tuple parity (sorted, sanitized, handles field_index=None vs int)
        f1 = eval_boundary1.ScanFinding("ru.inn.10", 1, None, 0, 10, 9500, 3, 0, 2)
        f2 = eval_boundary1.ScanFinding("pii.email", 2, 0, 12, 25, 9200, 2, 1, 1)
        f2_diff_span = eval_boundary1.ScanFinding("pii.email", 2, 0, 12, 26, 9200, 2, 1, 1)
        self.assertEqual(eval_boundary1.compare_finding_tuples([f1, f2], [f2, f1]), [])
        t_diffs = eval_boundary1.compare_finding_tuples([f1, f2], [f1, f2_diff_span])
        self.assertEqual(len(t_diffs), 2)
        self.assertEqual({d["kind"] for d in t_diffs}, {"only_in_reference", "only_in_candidate"})

        # CLI --check-parity-against: success (rc=0) and mismatch (rc=1 + diagnostics.parity_check)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            inp = tmp_p / "input.jsonl"
            inp.write_text(
                json.dumps(
                    {
                        "doc_id": "d1",
                        "source_id": "nerel",
                        "source_group_id": "g1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "dev",
                        "medium": "text",
                        "text": "hello",
                        "schema_scope": [],
                        "schema_scope_mode": "open",
                        "spans": [],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            ref_path = tmp_p / "ref.json"
            ref_path.write_text(json.dumps(ref), encoding="utf-8")
            out_ok = tmp_p / "out_ok.json"
            out_bad = tmp_p / "out_bad.json"

            with mock.patch.object(eval_boundary1, "evaluate_boundary1_eval_text", return_value=_make_report()):
                with mock.patch.object(eval_boundary1, "resolve_pack_files", return_value=[]):
                    rc_ok = eval_boundary1.main(
                        [
                            "--input",
                            str(inp),
                            "--no-engines",
                            "--check-parity-against",
                            str(ref_path),
                            "--report",
                            str(out_ok),
                            "--format",
                            "json",
                        ]
                    )
            self.assertEqual(rc_ok, 0)
            saved_ok = json.loads(out_ok.read_text(encoding="utf-8"))
            self.assertTrue(saved_ok["diagnostics"]["parity_check"]["passed"])

            stderr_buf = io.StringIO()
            with mock.patch.object(eval_boundary1, "evaluate_boundary1_eval_text", return_value=_make_report(bal_tp=8)):
                with mock.patch.object(eval_boundary1, "resolve_pack_files", return_value=[]):
                    with mock.patch.object(sys, "stderr", stderr_buf):
                        rc_bad = eval_boundary1.main(
                            [
                                "--input",
                                str(inp),
                                "--no-engines",
                                "--check-parity-against",
                                str(ref_path),
                                "--report",
                                str(out_bad),
                                "--format",
                                "json",
                            ]
                        )
            self.assertEqual(rc_bad, 1)
            self.assertIn("parity check failed", stderr_buf.getvalue())
            saved_bad = json.loads(out_bad.read_text(encoding="utf-8"))
            self.assertFalse(saved_bad["diagnostics"]["parity_check"]["passed"])
            self.assertGreater(saved_bad["diagnostics"]["parity_check"]["diff_count"], 0)


if __name__ == "__main__":
    unittest.main()
