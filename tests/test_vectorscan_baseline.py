#!/usr/bin/env python3
"""Unit tests for `tools/bench_vectorscan.py` and `m3b-vectorscan-baseline` in `tools/build_baseline_report.py`."""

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
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import bench_vectorscan  # noqa: E402
import build_baseline_report  # noqa: E402


def _make_pack_bench_json(
    *,
    threads: int = 1,
    stripe_bytes: int = 262_144,
    iterations: int = 5,
    findings: int = 0,
    throughput_mib_s: float = 20.0,
    peak_rss_bytes: int = 131_072_000,
    hybrid_gave_up_count: int = 0,
    vectorscan_active: bool = True,
    fallback_rule_count: int = 0,
    estimated_rust_fallback_rules: int = 0,
    compact_fallback_active: bool = False,
    plugin_warnings: list[str] | None = None,
) -> dict[str, Any]:
    backends: list[dict[str, Any]] = []
    if vectorscan_active:
        backends.append(
            {
                "backend_id": "vectorscan",
                "database_bytes": 2_159_872,
                "scratch_bytes": 27_973,
                "claimed_rule_count": 63,
                "som_rule_count": 39,
                "end_only_rule_count": 24,
                "fallback_rule_count": fallback_rule_count,
                "compact_fallback_active": compact_fallback_active,
            }
        )
    return {
        "packs": 8,
        "detectors": 103,
        "input_bytes": 1_218_960,
        "threads": threads,
        "stripe_bytes": stripe_bytes,
        "aggregate_bytes": 1_218_960,
        "iterations": iterations,
        "warmup": 1,
        "findings": findings,
        "compile_ms": 1074.43,
        "median_ms": 88.27,
        "mean_ms": 89.10,
        "throughput_mb_s": round(throughput_mib_s * 1.048576, 4),
        "throughput_mib_s": throughput_mib_s,
        "peak_rss": f"{peak_rss_bytes // 1024} kB",
        "peak_rss_bytes": peak_rss_bytes,
        "hybrid_gave_up_count": hybrid_gave_up_count,
        "engine_diagnostics": {
            "rust_tier": "Empty" if vectorscan_active else "Hybrid",
            "dense_dfa_status": "Empty",
            "regex_lane_rule_count": 0 if vectorscan_active else 63,
            "anchor_lane_rule_count": 37,
            "token_lane_rule_count": 3,
            "active_backends": backends,
            "total_rules": 103,
            "user_regex_diagnostics": [],
            "estimated_rust_fallback_rules": estimated_rust_fallback_rules,
            "warnings": [],
        },
        "plugin_warnings": list(plugin_warnings or []),
    }


class BenchVectorscanTests(unittest.TestCase):
    def test_generate_clean_32mib_payload_exact_size_deterministic_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "clean1.txt"
            p2 = Path(tmp) / "clean2.txt"
            size1 = bench_vectorscan.generate_clean_32mib_payload(p1, target_bytes=16 * 1024)
            size2 = bench_vectorscan.generate_clean_32mib_payload(p2, target_bytes=16 * 1024)
            self.assertEqual(size1, 16 * 1024)
            self.assertEqual(size2, 16 * 1024)
            b1 = p1.read_bytes()
            b2 = p2.read_bytes()
            self.assertEqual(len(b1), 16 * 1024)
            self.assertEqual(b1, b2)
            text = b1.decode("utf-8")
            self.assertNotIn("@", text)

            # Verify default branch actually tiles repo negative_noise/ rather than falling back
            first_noise_file = bench_vectorscan.REPO_ROOT / "negative_noise" / "01_prose_ru.jsonl"
            with first_noise_file.open("r", encoding="utf-8") as fh:
                first_noise_text = json.loads(fh.readline())["text"]
            self.assertTrue(text.startswith(first_noise_text[:64]))

            p0 = Path(tmp) / "zero.txt"
            self.assertEqual(bench_vectorscan.generate_clean_32mib_payload(p0, target_bytes=0), 0)
            self.assertEqual(p0.read_bytes(), b"")

            # Fallback generator when REPO_ROOT has no negative_noise/
            empty_root = Path(tmp) / "isolated_repo"
            empty_root.mkdir()
            pf1 = Path(tmp) / "fallback1.txt"
            pf2 = Path(tmp) / "fallback2.txt"
            with mock.patch.object(bench_vectorscan, "REPO_ROOT", empty_root):
                sf1 = bench_vectorscan.generate_clean_32mib_payload(pf1, target_bytes=16 * 1024)
                sf2 = bench_vectorscan.generate_clean_32mib_payload(pf2, target_bytes=16 * 1024)
            self.assertEqual(sf1, 16 * 1024)
            self.assertEqual(sf2, 16 * 1024)
            fb1 = pf1.read_bytes()
            self.assertEqual(fb1, pf2.read_bytes())
            self.assertNotEqual(b1, fb1)
            ftext = fb1.decode("utf-8")
            self.assertNotIn("@", ftext)
            self.assertIn("status=", ftext)
            self.assertIn("SELECT ", ftext)

    def test_generate_clean_32mib_payload_source_dir_utf8_boundaries_and_tiling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "multibyte_corpus"
            src_dir.mkdir()
            ru_text = "Привет мир — проверка UTF-8 границы"
            cjk_text = "日本語テストデータ🚀表形式"
            (src_dir / "01_ru.jsonl").write_text(
                json.dumps({"id": "ru1", "text": ru_text}, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            (src_dir / "02_cjk.jsonl").write_text(
                json.dumps({"id": "cjk1", "text": cjk_text}, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            combined_bytes = f"{ru_text}\n{cjk_text}\n".encode("utf-8")
            rocket_pos = combined_bytes.index("🚀".encode("utf-8"))

            # Sweep sizes that cut mid-character for 2-byte, 3-byte, and 4-byte UTF-8 as well as multi-cycle tiling
            sweep_sizes = (
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10,
                11,
                13,
                17,
                63,
                64,
                65,
                rocket_pos,
                rocket_pos + 1,
                rocket_pos + 2,
                rocket_pos + 3,
                rocket_pos + 4,
                257,
                4096,
            )
            for target_bytes in sweep_sizes:
                out1 = root / f"tiled_{target_bytes}_a.txt"
                out2 = root / f"tiled_{target_bytes}_b.txt"
                n1 = bench_vectorscan.generate_clean_32mib_payload(
                    out1, target_bytes=target_bytes, source_dir=src_dir
                )
                n2 = bench_vectorscan.generate_clean_32mib_payload(
                    out2, target_bytes=target_bytes, source_dir=src_dir
                )
                self.assertEqual(n1, target_bytes)
                self.assertEqual(n2, target_bytes)
                b1 = out1.read_bytes()
                b2 = out2.read_bytes()
                self.assertEqual(len(b1), target_bytes)
                self.assertEqual(b1, b2)
                decoded = b1.decode("utf-8")
                if target_bytes >= 257:
                    self.assertIn("Привет", decoded)
                    self.assertIn("日本語", decoded)

            # Single raw text file with CJK (no trailing newline) tiled across multiple cycles
            raw_cjk = root / "cjk_only.txt"
            raw_cjk.write_text("漢字仮名交じり文", encoding="utf-8")
            for target_bytes in (1, 2, 3, 4, 5, 26, 27, 28, 100):
                out_raw = root / f"raw_{target_bytes}.txt"
                n = bench_vectorscan.generate_clean_32mib_payload(
                    out_raw, target_bytes=target_bytes, source_dir=raw_cjk
                )
                self.assertEqual(n, target_bytes)
                raw_bytes = out_raw.read_bytes()
                self.assertEqual(len(raw_bytes), target_bytes)
                raw_bytes.decode("utf-8")

    def test_clean_source_path_never_leaks_into_report_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_dir = root / "secret_clean_source_host_dir"
            secret_dir.mkdir()
            (secret_dir / "clean.jsonl").write_text(
                json.dumps({"id": "c1", "text": "чистый текст без ПДн 日本語 200 OK"}, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

            seen_payload_snippets: list[str] = []

            def _mock_runner(cmd: list[str]) -> dict[str, Any]:
                input_file = Path(cmd[cmd.index("--input") + 1])
                if input_file.exists():
                    seen_payload_snippets.append(input_file.read_text(encoding="utf-8")[:64])
                is_rust = "--no-engines" in cmd
                return _make_pack_bench_json(
                    threads=int(cmd[cmd.index("--threads") + 1]),
                    throughput_mib_s=10.0 if is_rust else 35.0,
                    vectorscan_active=not is_rust,
                )

            report = bench_vectorscan.run_vectorscan_benchmarks(
                angryscan_bin=Path("/home/secretuser/bin/angryscan"),
                packs=[Path("/home/secretuser/packs/ads.pii.ru.adspack")],
                include_clean_32mib=True,
                clean_bytes=512,
                clean_source=secret_dir,
                threads_list=(1,),
                iterations=5,
                _cli_runner=_mock_runner,
            )
            self.assertTrue(any("чистый текст" in s for s in seen_payload_snippets))

            serialized = json.dumps(report, ensure_ascii=False)
            self.assertNotIn("secret_clean_source_host_dir", serialized)
            self.assertNotIn(str(secret_dir), serialized)
            self.assertNotIn("clean_source", serialized)
            self.assertNotIn(
                "clean_source",
                bench_vectorscan.sanitize_vectorscan_payload({"clean_source": str(secret_dir)}),
            )

            # Also verify CLI `--clean-source` passes through to generator without leaking into stdout JSON
            seen_payload_snippets.clear()
            stdout_buf = io.StringIO()
            with mock.patch.object(bench_vectorscan, "_default_cli_runner", side_effect=_mock_runner):
                with mock.patch.object(
                    bench_vectorscan, "_resolve_pack_args", return_value=[Path("/fake/p.adspack")]
                ):
                    with mock.patch("sys.stdout", stdout_buf):
                        rc = bench_vectorscan.main(
                            [
                                "--packs",
                                "/fake/p.adspack",
                                "--include-clean-32mib",
                                "--clean-bytes",
                                "512",
                                "--clean-source",
                                str(secret_dir),
                                "--threads",
                                "1",
                                "--iterations",
                                "5",
                                "--format",
                                "json",
                            ]
                        )
            self.assertEqual(rc, 0)
            self.assertTrue(any("чистый текст" in s for s in seen_payload_snippets))
            cli_out = stdout_buf.getvalue()
            self.assertNotIn("secret_clean_source_host_dir", cli_out)
            self.assertNotIn(str(secret_dir), cli_out)
            self.assertNotIn("clean_source", cli_out)

    def test_materialize_corpus_payload_jsonl_fields_dir_and_raw_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) Single JSONL file with both `text` and `fields` records
            single_jsonl = root / "single.jsonl"
            single_jsonl.write_text(
                "\n".join(
                    [
                        json.dumps({"doc_id": "d1", "text": "alpha line"}),
                        json.dumps(
                            {
                                "doc_id": "d2",
                                "fields": [
                                    {"name": "city", "value": "Novosibirsk"},
                                    {"name": "role", "value": "engineer"},
                                ],
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            out_single = root / "out_single.txt"
            nbytes = bench_vectorscan.materialize_corpus_payload(single_jsonl, out_single)
            content = out_single.read_text(encoding="utf-8")
            self.assertEqual(nbytes, len(content.encode("utf-8")))
            self.assertEqual(content, "alpha line\ncity: Novosibirsk\nrole: engineer\n")

            # 2) Directory of JSONL files read in sorted filename order
            jsonl_dir = root / "dir_corpus"
            jsonl_dir.mkdir()
            (jsonl_dir / "b_second.jsonl").write_text(
                json.dumps({"doc_id": "b1", "text": "second_doc"}) + "\n", encoding="utf-8"
            )
            (jsonl_dir / "a_first.jsonl").write_text(
                json.dumps({"doc_id": "a1", "text": "first_doc"}) + "\n", encoding="utf-8"
            )
            out_dir = root / "out_dir.txt"
            bench_vectorscan.materialize_corpus_payload(jsonl_dir, out_dir)
            self.assertEqual(out_dir.read_text(encoding="utf-8"), "first_doc\nsecond_doc\n")

            # 3) Plain non-JSONL file copied verbatim
            raw_file = root / "plain.txt"
            raw_file.write_text("plain text payload\n", encoding="utf-8")
            out_raw = root / "out_raw.txt"
            n_raw = bench_vectorscan.materialize_corpus_payload(raw_file, out_raw)
            self.assertEqual(n_raw, len("plain text payload\n".encode("utf-8")))
            self.assertEqual(out_raw.read_text(encoding="utf-8"), "plain text payload\n")

    def test_run_vectorscan_benchmarks_cli_args_speedup_gates_and_zero_host_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            neg_file = root / "negative_noise.jsonl"
            neg_file.write_text(json.dumps({"doc_id": "n1", "text": "clean prose"}) + "\n", encoding="utf-8")
            hosted_file = root / "hosted.jsonl"
            hosted_file.write_text(json.dumps({"doc_id": "h1", "text": "hosted prose"}) + "\n", encoding="utf-8")
            nerel_file = root / "nerel.jsonl"
            nerel_file.write_text(json.dumps({"doc_id": "r1", "text": "nerel prose"}) + "\n", encoding="utf-8")

            captured_cmds: list[list[str]] = []

            def _mock_runner(cmd: list[str]) -> dict[str, Any]:
                captured_cmds.append(list(cmd))
                threads = int(cmd[cmd.index("--threads") + 1])
                is_rust = "--no-engines" in cmd
                rust_tp = 10.0 * threads
                vs_tp = 22.0 * threads
                return _make_pack_bench_json(
                    threads=threads,
                    stripe_bytes=int(cmd[cmd.index("--stripe-bytes") + 1]),
                    iterations=int(cmd[cmd.index("--iterations") + 1]),
                    findings=42,
                    throughput_mib_s=rust_tp if is_rust else vs_tp,
                    peak_rss_bytes=128 * 1024 * 1024 if is_rust else 140 * 1024 * 1024,
                    vectorscan_active=not is_rust,
                )

            report = bench_vectorscan.run_vectorscan_benchmarks(
                angryscan_bin=Path("/home/secretuser/bin/angryscan"),
                packs=[Path("/home/secretuser/packs/ads.pii.ru.adspack")],
                pubkeys=["/home/secretuser/keys/packs.pub"],
                plugin_dirs=["/home/secretuser/plugins/ads-engine-vectorscan.adsbundle"],
                plugin_pubkeys=["/home/secretuser/keys/plugin.pub"],
                corpora={
                    "negative_noise": neg_file,
                    "hosted_splits_holdout": hosted_file,
                    "nerel_v1_1_holdout": nerel_file,
                },
                include_clean_32mib=True,
                clean_bytes=4096,
                threads_list=(1, 4),
                iterations=5,
                stripe_bytes=262_144,
                _cli_runner=_mock_runner,
            )

            # 4 corpora * 2 thread counts * 2 modes (pure_rust + vectorscan) = 16 invocations
            self.assertEqual(len(captured_cmds), 16)
            self.assertEqual(len(report["runs"]), 8)
            self.assertEqual(report["schema_version"], "m3b-vectorscan-bench-v1")
            self.assertEqual(
                report["config"]["corpora"],
                ["clean_32mib", "hosted_splits_holdout", "negative_noise", "nerel_v1_1_holdout"],
            )

            # Verify CLI flags on pure_rust vs vectorscan pairs
            rust_cmds = [c for c in captured_cmds if "--no-engines" in c]
            vs_cmds = [c for c in captured_cmds if "--no-engines" not in c]
            self.assertEqual(len(rust_cmds), 8)
            self.assertEqual(len(vs_cmds), 8)
            for cmd in rust_cmds:
                self.assertIn("--iterations", cmd)
                self.assertEqual(cmd[cmd.index("--iterations") + 1], "5")
                self.assertEqual(cmd[cmd.index("--stripe-bytes") + 1], "262144")
                self.assertEqual(cmd[cmd.index("--format") + 1], "json")
                self.assertNotIn("--plugin-dir", cmd)
                self.assertNotIn("--plugin-pubkey", cmd)
            for cmd in vs_cmds:
                self.assertIn("--plugin-dir", cmd)
                self.assertIn("--plugin-pubkey", cmd)
                self.assertEqual(cmd[cmd.index("--stripe-bytes") + 1], "262144")
                self.assertEqual(cmd[cmd.index("--format") + 1], "json")

            # Verify speedup and gates
            for run in report["runs"]:
                self.assertAlmostEqual(run["speedup_ratio"], 2.2, places=4)
                self.assertEqual(run["findings_diff"], 0)
                self.assertAlmostEqual(run["pure_rust"]["peak_rss_mib"], 128.0, places=4)
                self.assertAlmostEqual(run["vectorscan"]["peak_rss_mib"], 140.0, places=4)

            gates = report["gates"]
            self.assertTrue(gates["findings_parity_zero_diff"])
            self.assertTrue(gates["vectorscan_active_no_fallback"])
            self.assertTrue(gates["hybrid_gave_up_zero"])
            self.assertTrue(gates["speedup_clean_and_hosted_ge_1_5x"])
            self.assertTrue(gates["speedup_nerel_ge_1_25x"])
            self.assertTrue(gates["all_passed"])

            # Zero host paths in serialized JSON
            serialized = json.dumps(report)
            self.assertNotIn("/home/secretuser", serialized)
            self.assertNotIn("/tmp/", serialized)
            self.assertNotIn(str(root), serialized)

    def test_iterations_below_5_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            bench_vectorscan.run_vectorscan_benchmarks(
                angryscan_bin=Path("/fake/angryscan"),
                packs=[Path("/fake/p.adspack")],
                iterations=4,
                clean_bytes=1024,
                _cli_runner=lambda cmd: _make_pack_bench_json(),
            )

    def test_gate_failures_speedup_fallback_hgu_findings_and_warnings(self) -> None:
        def _run_pair(
            *,
            corpus: str,
            threads: int = 1,
            rust_tp: float = 10.0,
            vs_tp: float = 20.0,
            rust_findings: int = 10,
            vs_findings: int = 10,
            fallback_rule_count: int = 0,
            estimated_rust_fallback_rules: int = 0,
            compact_fallback_active: bool = False,
            hybrid_gave_up_count: int = 0,
            plugin_warnings: list[str] | None = None,
        ) -> dict[str, Any]:
            rust = bench_vectorscan.sanitize_bench_run(
                _make_pack_bench_json(
                    threads=threads,
                    findings=rust_findings,
                    throughput_mib_s=rust_tp,
                    vectorscan_active=False,
                )
            )
            vs = bench_vectorscan.sanitize_bench_run(
                _make_pack_bench_json(
                    threads=threads,
                    findings=vs_findings,
                    throughput_mib_s=vs_tp,
                    vectorscan_active=True,
                    fallback_rule_count=fallback_rule_count,
                    estimated_rust_fallback_rules=estimated_rust_fallback_rules,
                    compact_fallback_active=compact_fallback_active,
                    hybrid_gave_up_count=hybrid_gave_up_count,
                    plugin_warnings=plugin_warnings,
                )
            )
            return {
                "corpus": corpus,
                "threads": threads,
                "pure_rust": rust,
                "vectorscan": vs,
                "speedup_ratio": round(vs_tp / rust_tp, 4),
                "findings_diff": vs_findings - rust_findings,
            }

        # 1) clean_32mib speedup < 1.5x on 4T fails
        g_clean = bench_vectorscan.evaluate_bench_gates(
            [
                _run_pair(corpus="clean_32mib", threads=1, rust_tp=10.0, vs_tp=20.0),
                _run_pair(corpus="clean_32mib", threads=4, rust_tp=10.0, vs_tp=14.9),
            ]
        )
        self.assertFalse(g_clean["speedup_clean_and_hosted_ge_1_5x"])
        self.assertFalse(g_clean["all_passed"])

        # 2) negative_noise / hosted_splits_holdout speedup < 1.5x fails
        for cname in ("negative_noise", "hosted_splits_holdout"):
            g_c = bench_vectorscan.evaluate_bench_gates(
                [_run_pair(corpus=cname, threads=1, rust_tp=10.0, vs_tp=14.0)]
            )
            self.assertFalse(g_c["speedup_clean_and_hosted_ge_1_5x"])
            self.assertFalse(g_c["all_passed"])

        # 3) nerel_v1_1_holdout speedup < 1.25x fails
        g_nerel = bench_vectorscan.evaluate_bench_gates(
            [_run_pair(corpus="nerel_v1_1_holdout", threads=1, rust_tp=10.0, vs_tp=12.4)]
        )
        self.assertFalse(g_nerel["speedup_nerel_ge_1_25x"])
        self.assertFalse(g_nerel["all_passed"])

        # 4) fallback_rule_count > 0 fails
        g_fb = bench_vectorscan.evaluate_bench_gates(
            [_run_pair(corpus="clean_32mib", fallback_rule_count=1)]
        )
        self.assertFalse(g_fb["vectorscan_active_no_fallback"])
        self.assertFalse(g_fb["all_passed"])

        # 5) compact_fallback_active == True fails
        g_cfb = bench_vectorscan.evaluate_bench_gates(
            [_run_pair(corpus="clean_32mib", compact_fallback_active=True)]
        )
        self.assertFalse(g_cfb["vectorscan_active_no_fallback"])
        self.assertFalse(g_cfb["all_passed"])

        # 6) hybrid_gave_up_count > 0 fails
        g_hgu = bench_vectorscan.evaluate_bench_gates(
            [_run_pair(corpus="clean_32mib", hybrid_gave_up_count=2)]
        )
        self.assertFalse(g_hgu["hybrid_gave_up_zero"])
        self.assertFalse(g_hgu["all_passed"])

        # 7) findings mismatch fails
        g_diff = bench_vectorscan.evaluate_bench_gates(
            [_run_pair(corpus="clean_32mib", rust_findings=10, vs_findings=9)]
        )
        self.assertFalse(g_diff["findings_parity_zero_diff"])
        self.assertFalse(g_diff["all_passed"])

        # 8) non-empty plugin_warnings fails and redacts host paths
        pair_warn = _run_pair(
            corpus="clean_32mib",
            plugin_warnings=["failed loading /home/secretuser/plugins/bad.so"],
        )
        self.assertNotIn("/home/secretuser", json.dumps(pair_warn))
        g_warn = bench_vectorscan.evaluate_bench_gates([pair_warn])
        self.assertFalse(g_warn["vectorscan_active_no_fallback"])
        self.assertFalse(g_warn["all_passed"])

        # 9) estimated_rust_fallback_rules > 0 fails
        g_erf = bench_vectorscan.evaluate_bench_gates(
            [_run_pair(corpus="clean_32mib", estimated_rust_fallback_rules=3)]
        )
        self.assertFalse(g_erf["vectorscan_active_no_fallback"])
        self.assertFalse(g_erf["all_passed"])

        # 10) vectorscan_active=False fails
        pair_no_vs = _run_pair(corpus="clean_32mib")
        pair_no_vs["vectorscan"]["engine_diagnostics"]["active_backends"] = []
        g_no_vs = bench_vectorscan.evaluate_bench_gates([pair_no_vs])
        self.assertFalse(g_no_vs["vectorscan_active_no_fallback"])
        self.assertFalse(g_no_vs["all_passed"])

        # 11) Exact boundary thresholds pass (1.5x for clean_32mib, 1.25x for nerel)
        g_exact = bench_vectorscan.evaluate_bench_gates(
            [
                _run_pair(corpus="clean_32mib", threads=1, rust_tp=10.0, vs_tp=15.0),
                _run_pair(corpus="nerel_v1_1_holdout", threads=1, rust_tp=10.0, vs_tp=12.5),
            ]
        )
        self.assertTrue(g_exact["speedup_clean_and_hosted_ge_1_5x"])
        self.assertTrue(g_exact["speedup_nerel_ge_1_25x"])
        self.assertTrue(g_exact["all_passed"])

        # 12) Non-finite speedup (inf) fails (F9)
        pair_inf = _run_pair(corpus="clean_32mib")
        pair_inf["speedup_ratio"] = float("inf")
        g_inf = bench_vectorscan.evaluate_bench_gates([pair_inf])
        self.assertFalse(g_inf["speedup_clean_and_hosted_ge_1_5x"])
        self.assertFalse(g_inf["all_passed"])

    def test_f1_fail_closed_sanitization_invalid_fields_multi_backend_and_text_report(self) -> None:
        # Incomplete JSON must NOT default critical gate fields to passing values
        broken = bench_vectorscan.sanitize_bench_run(
            {"engine_diagnostics": {"active_backends": [{"backend_id": "vectorscan"}]}}
        )
        self.assertIsNone(broken["findings"])
        self.assertIsNone(broken["hybrid_gave_up_count"])
        self.assertIsNone(broken["engine_diagnostics"]["estimated_rust_fallback_rules"])
        self.assertIsNone(broken["engine_diagnostics"]["active_backends"][0]["fallback_rule_count"])
        self.assertIsNone(broken["engine_diagnostics"]["active_backends"][0]["compact_fallback_active"])
        self.assertTrue(broken["plugin_warnings"])  # marked invalid

        g_broken = bench_vectorscan.evaluate_bench_gates(
            [
                {
                    "corpus": "clean_32mib",
                    "threads": 1,
                    "pure_rust": broken,
                    "vectorscan": broken,
                    "speedup_ratio": 2.0,
                    "findings_diff": None,
                }
            ]
        )
        self.assertFalse(g_broken["findings_parity_zero_diff"])
        self.assertFalse(g_broken["vectorscan_active_no_fallback"])
        self.assertFalse(g_broken["hybrid_gave_up_zero"])
        self.assertFalse(g_broken["all_passed"])

        # Non-list plugin_warnings (string and dict with PII/host path) fails and leaks neither PII nor path (N1)
        bad_pw = bench_vectorscan.sanitize_bench_run(
            {
                **_make_pack_bench_json(),
                "plugin_warnings": "err /home/secretuser/lib.so",
            }
        )
        self.assertNotIn("/home/secretuser", json.dumps(bad_pw))
        self.assertFalse(bench_vectorscan._check_vectorscan_active_no_fallback(bad_pw))

        bad_pw_dict = bench_vectorscan.sanitize_bench_run(
            {
                **_make_pack_bench_json(),
                "plugin_warnings": {"raw_value": "SECRET_PII_WARN", "input_path": "/home/secretuser/x"},
            }
        )
        ser_bad_pw_dict = json.dumps(bad_pw_dict)
        self.assertNotIn("SECRET_PII_WARN", ser_bad_pw_dict)
        self.assertNotIn("/home/secretuser", ser_bad_pw_dict)
        self.assertEqual(bad_pw_dict["plugin_warnings"], ["<invalid_plugin_warnings:dict>"])
        self.assertFalse(bench_vectorscan._check_vectorscan_active_no_fallback(bad_pw_dict))

        # String "1" and bool in numeric fields must fail closed in evaluate_bench_gates (N2)
        for bad_val in ("0", "1", True, False):
            base_ok = bench_vectorscan.sanitize_bench_run(_make_pack_bench_json(findings=10))
            bad_find = dict(base_ok, findings=bad_val)
            g_bf = bench_vectorscan.evaluate_bench_gates(
                [{"corpus": "clean_32mib", "threads": 1, "pure_rust": bad_find, "vectorscan": bad_find, "speedup_ratio": 2.0}]
            )
            self.assertFalse(g_bf["findings_parity_zero_diff"])
            self.assertFalse(g_bf["all_passed"])

            bad_hgu = dict(base_ok, hybrid_gave_up_count=bad_val)
            g_bh = bench_vectorscan.evaluate_bench_gates(
                [{"corpus": "clean_32mib", "threads": 1, "pure_rust": base_ok, "vectorscan": bad_hgu, "speedup_ratio": 2.0}]
            )
            self.assertFalse(g_bh["hybrid_gave_up_zero"])
            self.assertFalse(g_bh["all_passed"])

            bad_ed_frc = json.loads(json.dumps(base_ok))
            bad_ed_frc["engine_diagnostics"]["active_backends"][0]["fallback_rule_count"] = bad_val
            g_bfrc = bench_vectorscan.evaluate_bench_gates(
                [{"corpus": "clean_32mib", "threads": 1, "pure_rust": base_ok, "vectorscan": bad_ed_frc, "speedup_ratio": 2.0}]
            )
            self.assertFalse(g_bfrc["vectorscan_active_no_fallback"])

            bad_ed_erf = json.loads(json.dumps(base_ok))
            bad_ed_erf["engine_diagnostics"]["estimated_rust_fallback_rules"] = bad_val
            g_berf = bench_vectorscan.evaluate_bench_gates(
                [{"corpus": "clean_32mib", "threads": 1, "pure_rust": base_ok, "vectorscan": bad_ed_erf, "speedup_ratio": 2.0}]
            )
            self.assertFalse(g_berf["vectorscan_active_no_fallback"])

            g_bsp = bench_vectorscan.evaluate_bench_gates(
                [{"corpus": "clean_32mib", "threads": 1, "pure_rust": base_ok, "vectorscan": base_ok, "speedup_ratio": bad_val}]
            )
            self.assertFalse(g_bsp["speedup_clean_and_hosted_ge_1_5x"])

        # Direct call with unexpected plugin_warnings type fails closed
        direct_bad = bench_vectorscan.sanitize_bench_run(_make_pack_bench_json())
        direct_bad["plugin_warnings"] = "unexpected_str"
        self.assertFalse(bench_vectorscan._check_vectorscan_active_no_fallback(direct_bad))
        direct_bad["plugin_warnings"] = None
        self.assertFalse(bench_vectorscan._check_vectorscan_active_no_fallback(direct_bad))

        # Second vectorscan backend with fallback_rule_count=1 must fail
        multi_vs = bench_vectorscan.sanitize_bench_run(_make_pack_bench_json())
        multi_vs["engine_diagnostics"]["active_backends"].append(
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
        self.assertFalse(bench_vectorscan._check_vectorscan_active_no_fallback(multi_vs))

        # user_regex_diagnostics strips forbidden PII/path keys and host paths in keys/values (F6)
        raw_urd = _make_pack_bench_json()
        raw_urd["engine_diagnostics"]["user_regex_diagnostics"] = [
            {
                "raw_value": "SECRET_PII",
                "input_path": "/home/secretuser/file.txt",
                "/home/secretuser/rule": "failed at /tmp/foo.txt",
            }
        ]
        san_urd = bench_vectorscan.sanitize_bench_run(raw_urd)
        ser_urd = json.dumps(san_urd)
        self.assertNotIn("SECRET_PII", ser_urd)
        self.assertNotIn("/home/secretuser", ser_urd)
        self.assertNotIn("/tmp/foo.txt", ser_urd)

        # format_text_report renders n/a for None findings and hybrid_gave_up_count
        txt = bench_vectorscan.format_text_report(
            {
                "schema_version": "m3b-vectorscan-bench-v1",
                "runs": [
                    {
                        "corpus": "clean_32mib",
                        "threads": 1,
                        "pure_rust": broken,
                        "vectorscan": broken,
                        "speedup_ratio": 0.0,
                    }
                ],
                "gates": g_broken,
            }
        )
        self.assertIn("n/a / n/a", txt)

    def test_zero_rust_throughput_and_clean_32mib_name_collision(self) -> None:
        # rust_tp == 0.0 -> speedup_ratio == 0.0
        def _zero_rust_runner(cmd: list[str]) -> dict[str, Any]:
            is_rust = "--no-engines" in cmd
            return _make_pack_bench_json(
                throughput_mib_s=0.0 if is_rust else 25.0,
                vectorscan_active=not is_rust,
            )

        rep = bench_vectorscan.run_vectorscan_benchmarks(
            angryscan_bin=Path("/fake/angryscan"),
            packs=[Path("/fake/p.adspack")],
            clean_bytes=512,
            threads_list=(1,),
            iterations=5,
            _cli_runner=_zero_rust_runner,
        )
        self.assertEqual(rep["runs"][0]["speedup_ratio"], 0.0)
        self.assertFalse(rep["gates"]["speedup_clean_and_hosted_ge_1_5x"])
        self.assertFalse(rep["gates"]["all_passed"])

        # F7: clean_32mib in corpora with include_clean_32mib=True raises ValueError
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "custom.txt"
            f.write_text("hello\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                bench_vectorscan.run_vectorscan_benchmarks(
                    angryscan_bin=Path("/fake/angryscan"),
                    packs=[Path("/fake/p.adspack")],
                    corpora={"clean_32mib": f},
                    include_clean_32mib=True,
                    clean_bytes=512,
                    _cli_runner=_zero_rust_runner,
                )

    def test_cli_enforce_gates_exit_code(self) -> None:
        fake_fail_report = {
            "schema_version": "m3b-vectorscan-bench-v1",
            "config": {"threads": [1], "iterations": 5, "stripe_bytes": 262144, "corpora": ["clean_32mib"]},
            "runs": [],
            "gates": {"all_passed": False},
        }
        with mock.patch.object(bench_vectorscan, "run_vectorscan_benchmarks", return_value=fake_fail_report):
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                rc = bench_vectorscan.main(
                    ["--packs", "/fake/p.adspack", "--no-clean-32mib", "--enforce-gates", "--format", "json"]
                )
        self.assertEqual(rc, 1)


class BuildBaselineReportVectorscanTests(unittest.TestCase):
    def test_m3b_vectorscan_baseline_report_and_markdown_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Sanitized bench_vectorscan report with injected host path & forbidden key to verify sanitization
            bench_report = {
                "schema_version": "m3b-vectorscan-bench-v1",
                "config": {
                    "threads": [1, 4],
                    "iterations": 5,
                    "stripe_bytes": 262144,
                    "corpora": ["clean_32mib", "nerel_v1_1_holdout"],
                },
                "input_path": "/home/secretuser/should_be_stripped.txt",
                "runs": [
                    {
                        "corpus": "clean_32mib",
                        "threads": 1,
                        "pure_rust": bench_vectorscan.sanitize_bench_run(
                            _make_pack_bench_json(threads=1, throughput_mib_s=12.0, peak_rss_bytes=120 * 1024 * 1024, vectorscan_active=False)
                        ),
                        "vectorscan": bench_vectorscan.sanitize_bench_run(
                            _make_pack_bench_json(threads=1, throughput_mib_s=30.0, peak_rss_bytes=132 * 1024 * 1024, vectorscan_active=True)
                        ),
                        "speedup_ratio": 2.5,
                        "findings_diff": 0,
                    },
                    {
                        "corpus": "clean_32mib",
                        "threads": 4,
                        "pure_rust": bench_vectorscan.sanitize_bench_run(
                            _make_pack_bench_json(threads=4, throughput_mib_s=40.0, peak_rss_bytes=125 * 1024 * 1024, vectorscan_active=False)
                        ),
                        "vectorscan": bench_vectorscan.sanitize_bench_run(
                            _make_pack_bench_json(threads=4, throughput_mib_s=96.0, peak_rss_bytes=140 * 1024 * 1024, vectorscan_active=True)
                        ),
                        "speedup_ratio": 2.4,
                        "findings_diff": 0,
                    },
                    {
                        "corpus": "nerel_v1_1_holdout",
                        "threads": 1,
                        "pure_rust": bench_vectorscan.sanitize_bench_run(
                            _make_pack_bench_json(threads=1, findings=500, throughput_mib_s=10.0, peak_rss_bytes=122 * 1024 * 1024, vectorscan_active=False)
                        ),
                        "vectorscan": bench_vectorscan.sanitize_bench_run(
                            _make_pack_bench_json(threads=1, findings=500, throughput_mib_s=15.0, peak_rss_bytes=135 * 1024 * 1024, vectorscan_active=True)
                        ),
                        "speedup_ratio": 1.5,
                        "findings_diff": 0,
                    },
                    {
                        "corpus": "nerel_v1_1_holdout",
                        "threads": 4,
                        "pure_rust": bench_vectorscan.sanitize_bench_run(
                            _make_pack_bench_json(threads=4, findings=500, throughput_mib_s=32.0, peak_rss_bytes=126 * 1024 * 1024, vectorscan_active=False)
                        ),
                        "vectorscan": bench_vectorscan.sanitize_bench_run(
                            _make_pack_bench_json(threads=4, findings=500, throughput_mib_s=48.0, peak_rss_bytes=142 * 1024 * 1024, vectorscan_active=True)
                        ),
                        "speedup_ratio": 1.5,
                        "findings_diff": 0,
                    },
                ],
                "gates": {
                    "findings_parity_zero_diff": True,
                    "vectorscan_active_no_fallback": True,
                    "hybrid_gave_up_zero": True,
                    "speedup_clean_and_hosted_ge_1_5x": True,
                    "speedup_nerel_ge_1_25x": True,
                    "all_passed": True,
                },
            }
            bench_path = root / "bench.json"
            bench_path.write_text(json.dumps(bench_report), encoding="utf-8")

            parity_gate = {
                "checks": [
                    {
                        "contour": "B1 hosted_splits_holdout",
                        "profile": "balanced+high_recall",
                        "passed": True,
                        "diff_count": 0,
                        "raw_value": "SECRET_PII_DO_NOT_LEAK",
                        "reference_path": "/home/secretuser/ref.json",
                    },
                    {
                        "contour": "B2 stdlib_stress",
                        "profile": "balanced+high_recall",
                        "passed": True,
                        "diff_count": 0,
                    },
                ],
                "all_passed": True,
            }
            parity_path = root / "parity.json"
            parity_path.write_text(json.dumps(parity_gate), encoding="utf-8")

            b2_vs = {
                "boundary": "boundary_2",
                "headline": {
                    "profiles": {
                        "balanced": {
                            "builtin": {
                                "micro": {"precision": 0.95, "recall": 0.70, "f1": 0.806},
                                "noise": {"fp_per_raw_file_mib": 100.0},
                            }
                        },
                        "high_recall": {
                            "builtin": {
                                "micro": {"precision": 0.94, "recall": 0.78, "f1": 0.852},
                                "noise": {"fp_per_raw_file_mib": 150.0},
                            }
                        },
                    }
                },
                "diagnostics": {
                    "attempted_only": {
                        "balanced": {"builtin": {"micro": {"precision": 0.95, "recall": 0.70, "f1": 0.806}}},
                        "high_recall": {"builtin": {"micro": {"precision": 0.94, "recall": 0.78, "f1": 0.852}}},
                    },
                    "reveal_check": {
                        "enabled": True,
                        "consistent": True,
                        "checked_objects": 9,
                        "verified_findings": 518,
                    },
                    "locator_summary": {
                        "balanced": {
                            "total_findings": 500,
                            "valid_locator_count": 500,
                            "missing_or_empty_count": 0,
                            "unrecognized_count": 0,
                            "segment_kind_counts": {"utf8_span": 51},
                        },
                        "high_recall": {
                            "total_findings": 600,
                            "valid_locator_count": 600,
                            "missing_or_empty_count": 0,
                            "unrecognized_count": 0,
                            "segment_kind_counts": {"utf8_span": 51},
                        },
                    },
                    "engine_telemetry": {
                        "balanced": {
                            "hybrid_gave_up_count": 0,
                            "rust_tier": "Empty",
                            "estimated_rust_fallback_rules": 0,
                            "active_backends": [
                                {
                                    "backend_id": "vectorscan",
                                    "database_bytes": 2_159_872,
                                    "scratch_bytes": 27_973,
                                    "fallback_rule_count": 0,
                                    "compact_fallback_active": False,
                                }
                            ],
                        },
                        "high_recall": {
                            "hybrid_gave_up_count": 0,
                            "rust_tier": "Empty",
                            "estimated_rust_fallback_rules": 0,
                            "active_backends": [
                                {
                                    "backend_id": "vectorscan",
                                    "database_bytes": 2_159_872,
                                    "scratch_bytes": 27_973,
                                    "fallback_rule_count": 0,
                                    "compact_fallback_active": False,
                                }
                            ],
                        },
                    },
                },
                "packs_sha256": {"ads.pii.ru.adspack": "bb" * 32},
            }
            b2_path = root / "b2_vs.json"
            b2_path.write_text(json.dumps(b2_vs), encoding="utf-8")

            baseline = build_baseline_report.build_baseline_report(
                boundary2_paths={"stdlib_stress_vectorscan": b2_path},
                vectorscan_bench_path=bench_path,
                parity_gate_path=parity_path,
                schema_version="m3b-vectorscan-baseline-v1",
                title="M3b Vectorscan Engine Baseline",
            )
            md_text = build_baseline_report.format_baseline_markdown(baseline)
            raw_json = json.dumps(baseline)

            # Privacy & zero host path checks
            for forbidden in ("SECRET_PII_DO_NOT_LEAK", "/home/secretuser", "/tmp/"):
                self.assertNotIn(forbidden, raw_json)
                self.assertNotIn(forbidden, md_text)

            # Standalone Vectorscan report must NOT fabricate empty m3b_ner_summary
            self.assertNotIn("m3b_ner_summary", baseline)
            self.assertIn("m3b_vectorscan_summary", baseline)

            vs_sum = baseline["m3b_vectorscan_summary"]
            self.assertEqual(len(vs_sum["parity_checks"]), 2)
            self.assertEqual(len(vs_sum["bench_runs"]), 4)
            b2_tel = vs_sum["combined_b2_engine_telemetry"]["stdlib_stress_vectorscan"]
            self.assertEqual(b2_tel["balanced"]["rust_tier"], "Empty")
            self.assertEqual(b2_tel["balanced"]["hybrid_gave_up_count"], 0)
            self.assertEqual(b2_tel["balanced"]["utf8_span_count"], 51)
            self.assertEqual(b2_tel["balanced"]["unrecognized_count"], 0)
            self.assertTrue(b2_tel["balanced"]["reveal_consistent"])

            gates = vs_sum["gates"]
            self.assertTrue(gates["parity_zero_diff"])
            self.assertTrue(gates["vectorscan_active_no_fallback"])
            self.assertTrue(gates["hybrid_gave_up_zero"])
            self.assertTrue(gates["speedup_clean_and_hosted_ge_1_5x"])
            self.assertTrue(gates["speedup_nerel_ge_1_25x"])
            self.assertTrue(gates["boundary2_reveal_consistent"])
            self.assertTrue(gates["boundary2_utf8_span_unrecognized_zero"])
            self.assertTrue(gates["all_passed"])

            # Verify Markdown headings, parity table, throughput/RSS/DB/scratch table, and gates
            self.assertIn("## 4. M3b Vectorscan Engine Parity, Throughput & Memory", md_text)
            self.assertIn("| Contour / Corpus | Profile / Mode | Parity Passed | Diff Count |", md_text)
            self.assertIn("| Corpus | Threads | Pure-Rust MiB/s | Vectorscan MiB/s | Speedup | Rust RSS (MiB) | VS RSS (MiB) | DB / Scratch | Rust Tier (VS) | Fallback Rules | Hybrid Gave Up |", md_text)
            self.assertIn("`clean_32mib` | `1T` | 12.0000 | 30.0000 | 2.50x", md_text)
            self.assertIn("`clean_32mib` | `4T` | 40.0000 | 96.0000 | 2.40x", md_text)
            self.assertIn("2.06 MiB / 27.3 KiB", md_text)
            self.assertIn("### M3b Vectorscan Verification Gates", md_text)
            self.assertIn("- `all_passed`: `True`", md_text)

    def test_combined_m3b_ner_and_vectorscan_preserves_ner_summary_and_numbers_section_5(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            b1_ner = {
                "boundary": "boundary_1",
                "headline": {
                    "profiles": {
                        "balanced": {
                            "exact": {"micro": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                            "overlap": {"micro": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                        }
                    }
                },
                "telemetry": {"backend": "eval_text", "plugins_enabled": True, "delta_ml_rss_mib": 80.0},
            }
            b1_path = root / "b1_ner.json"
            b1_path.write_text(json.dumps(b1_ner), encoding="utf-8")

            parity_path = root / "parity.json"
            parity_path.write_text(json.dumps({"passed": True, "diff_count": 0}), encoding="utf-8")

            out_json = root / "out.json"
            out_md = root / "out.md"
            rc = build_baseline_report.main(
                [
                    "--b1", f"nerel__ner_boost={b1_path}",
                    "--parity-gate", str(parity_path),
                    "--schema-version", "m3b-vectorscan-baseline-v1",
                    "--title", "Combined M3b NER + Vectorscan",
                    "--out-json", str(out_json),
                    "--out-md", str(out_md),
                ]
            )
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            md_text = out_md.read_text(encoding="utf-8")

            self.assertIn("m3b_ner_summary", data)
            self.assertIn("m3b_vectorscan_summary", data)
            self.assertIn("## 4. M3b ML NER Modes, Telemetry & Gates", md_text)
            self.assertIn("## 5. M3b Vectorscan Engine Parity, Throughput & Memory", md_text)

    def test_f2_f3_f4_f8_negative_gates_recomputation_b2_fallback_and_engine_only_b1(self) -> None:
        # F2: duplicate (contour, profile) failure is preserved, invalid diff_count fails, top-level all_passed=False fails
        parity_dup = {
            "checks": [
                {"contour": "c1", "profile": "balanced", "passed": True, "diff_count": 0},
                {"contour": "c1", "profile": "balanced", "passed": False, "diff_count": 5},
                {"contour": "c2", "profile": "balanced", "passed": True, "diff_count": "3"},
            ],
            "all_passed": True,
        }
        s_dup = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None, parity_gate=parity_dup, b1_out={}, b2_out={}
        )
        by_c = {c["contour"]: c for c in s_dup["parity_checks"]}
        self.assertFalse(by_c["c1"]["passed"])
        self.assertEqual(by_c["c1"]["diff_count"], 5)
        self.assertFalse(by_c["c2"]["passed"])
        self.assertIsNone(by_c["c2"]["diff_count"])
        self.assertFalse(s_dup["gates"]["parity_zero_diff"])
        self.assertFalse(s_dup["gates"]["all_passed"])

        # Top-level all_passed=False with empty checks list must fail
        s_top_false = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None, parity_gate={"checks": [], "all_passed": False}, b1_out={}, b2_out={}
        )
        self.assertFalse(s_top_false["gates"]["parity_zero_diff"])
        self.assertFalse(s_top_false["gates"]["all_passed"])

        # F3: stale bench_gates=True cannot mask failing bench_runs
        stale_bench = {
            "config": {"threads": [1], "iterations": 5, "stripe_bytes": 262144, "corpora": ["clean_32mib"]},
            "runs": [
                {
                    "corpus": "clean_32mib",
                    "threads": 1,
                    "pure_rust": bench_vectorscan.sanitize_bench_run(
                        _make_pack_bench_json(findings=10, throughput_mib_s=10.0, vectorscan_active=False)
                    ),
                    "vectorscan": bench_vectorscan.sanitize_bench_run(
                        _make_pack_bench_json(findings=9, throughput_mib_s=11.0, fallback_rule_count=1, hybrid_gave_up_count=1)
                    ),
                    "speedup_ratio": 1.1,
                    "findings_diff": -1,
                }
            ],
            "gates": {
                "findings_parity_zero_diff": True,
                "vectorscan_active_no_fallback": True,
                "hybrid_gave_up_zero": True,
                "speedup_clean_and_hosted_ge_1_5x": True,
                "all_passed": True,
            },
        }
        s_stale = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=stale_bench, parity_gate=None, b1_out={}, b2_out={}
        )
        self.assertFalse(s_stale["gates"]["parity_zero_diff"])
        self.assertFalse(s_stale["gates"]["vectorscan_active_no_fallback"])
        self.assertFalse(s_stale["gates"]["hybrid_gave_up_zero"])
        self.assertFalse(s_stale["gates"]["speedup_clean_and_hosted_ge_1_5x"])
        self.assertFalse(s_stale["gates"]["all_passed"])

        # F3: B2 Vectorscan suite with empty active_backends, estimated_rust_fallback_rules > 0, reveal=False, unrec>0, hgu>0
        b2_bad = {
            "plugins": {"no_engines": False, "bundles_installed": ["ads-engine-vectorscan.adsbundle"]},
            "diagnostics": {
                "attempted_only": {"balanced": {"builtin": {"micro": {"precision": 1.0, "recall": 1.0, "f1": 1.0}}}},
                "reveal_check": {"enabled": True, "consistent": False, "checked_objects": 1},
                "locator_summary": {
                    "balanced": {"total_findings": 10, "unrecognized_count": 2, "segment_kind_counts": {"utf8_span": 1}}
                },
                "engine_telemetry": {
                    "balanced": {
                        "hybrid_gave_up_count": 1,
                        "rust_tier": "Hybrid",
                        "active_backends": [],
                        "estimated_rust_fallback_rules": 5,
                    }
                },
            },
        }
        s_b2_bad = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None, parity_gate=None, b1_out={}, b2_out={"stdlib_stress": b2_bad}
        )
        self.assertFalse(s_b2_bad["gates"]["vectorscan_active_no_fallback"])
        self.assertFalse(s_b2_bad["gates"]["hybrid_gave_up_zero"])
        self.assertFalse(s_b2_bad["gates"]["boundary2_reveal_consistent"])
        self.assertFalse(s_b2_bad["gates"]["boundary2_utf8_span_unrecognized_zero"])
        self.assertFalse(s_b2_bad["gates"]["all_passed"])

        # F4: B1 with plugins_enabled=True and engines_enabled=True (no analyzer signals) must NOT emit m3b_ner_summary
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            b1_vs_only = {
                "boundary": "boundary_1",
                "headline": {
                    "profiles": {
                        "balanced": {
                            "exact": {"micro": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                            "overlap": {"micro": {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                        }
                    }
                },
                "telemetry": {
                    "backend": "eval_text",
                    "plugins_enabled": True,
                    "engines_enabled": True,
                    "plugin_configs": [],
                },
            }
            b1_p = root / "b1_vs.json"
            b1_p.write_text(json.dumps(b1_vs_only), encoding="utf-8")

            baseline = build_baseline_report.build_baseline_report(
                boundary1_paths={"nerel_vs": b1_p},
                schema_version="m3b-vectorscan-baseline-v1",
                title="Standalone Vectorscan",
            )
            self.assertNotIn("m3b_ner_summary", baseline)
            self.assertIn("m3b_vectorscan_summary", baseline)
            md = build_baseline_report.format_baseline_markdown(baseline)
            self.assertIn("## 4. M3b Vectorscan Engine Parity, Throughput & Memory", md)

        # F8: bool speedup and None fields render as n/a in Markdown (not 1.00x / None)
        md_f8 = build_baseline_report.format_baseline_markdown(
            {
                "title": "F8 Check",
                "boundary1": {},
                "boundary2": {},
                "m3b_vectorscan_summary": {
                    "parity_checks": [{"contour": "c1", "profile": "p1", "passed": False, "diff_count": None}],
                    "bench_runs": [
                        {
                            "corpus": "clean_32mib",
                            "threads": 1,
                            "pure_rust": {"throughput_mib_s": 10.0, "peak_rss_mib": None},
                            "vectorscan": {
                                "throughput_mib_s": 20.0,
                                "peak_rss_mib": None,
                                "hybrid_gave_up_count": None,
                                "engine_diagnostics": {"rust_tier": None, "active_backends": []},
                            },
                            "speedup_ratio": True,
                        }
                    ],
                    "combined_b2_engine_telemetry": {
                        "suite1": {
                            "balanced": {
                                "rust_tier": None,
                                "active_backends": [],
                                "hybrid_gave_up_count": None,
                                "utf8_span_count": None,
                                "unrecognized_count": None,
                                "reveal_consistent": None,
                            }
                        }
                    },
                    "gates": {"all_passed": False},
                },
            }
        )
        self.assertNotIn("1.00x", md_f8)
        self.assertNotIn("| None |", md_f8)
        self.assertNotIn("| `None` |", md_f8)
        self.assertIn("| `c1` | `p1` | `False` | n/a |", md_f8)
        self.assertIn("| `suite1` | `balanced` | `n/a` | `none` | n/a | n/a | n/a | n/a |", md_f8)

    def test_f3_n2_isolated_b2_fallback_missing_telemetry_and_disabled_reveal_e2e(self) -> None:
        valid_vs_backend = {
            "backend_id": "vectorscan",
            "database_bytes": 2_159_872,
            "scratch_bytes": 27_973,
            "fallback_rule_count": 0,
            "compact_fallback_active": False,
        }

        # 1) Valid vectorscan in active_backends, but estimated_rust_fallback_rules > 0 -> fails
        b2_erf_nonzero = {
            "plugins": {"no_engines": False, "bundles_installed": ["ads-engine-vectorscan.adsbundle"]},
            "diagnostics": {
                "reveal_check": {"enabled": True, "consistent": True},
                "engine_telemetry": {
                    "balanced": {
                        "hybrid_gave_up_count": 0,
                        "rust_tier": "Empty",
                        "active_backends": [valid_vs_backend],
                        "estimated_rust_fallback_rules": 2,
                    }
                },
            },
        }
        s_erf_nz = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None, parity_gate=None, b1_out={}, b2_out={"stdlib_stress": b2_erf_nonzero}
        )
        self.assertFalse(s_erf_nz["gates"]["vectorscan_active_no_fallback"])
        self.assertTrue(s_erf_nz["gates"]["hybrid_gave_up_zero"])
        self.assertFalse(s_erf_nz["gates"]["all_passed"])

        # 2) Valid vectorscan in active_backends, but estimated_rust_fallback_rules omitted -> fails closed
        b2_erf_missing = {
            "plugins": {"no_engines": False, "bundles_installed": ["ads-engine-vectorscan.adsbundle"]},
            "diagnostics": {
                "reveal_check": {"enabled": True, "consistent": True},
                "engine_telemetry": {
                    "balanced": {
                        "hybrid_gave_up_count": 0,
                        "rust_tier": "Empty",
                        "active_backends": [valid_vs_backend],
                    }
                },
            },
        }
        s_erf_miss = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None, parity_gate=None, b1_out={}, b2_out={"stdlib_stress": b2_erf_missing}
        )
        self.assertFalse(s_erf_miss["gates"]["vectorscan_active_no_fallback"])
        self.assertFalse(s_erf_miss["gates"]["all_passed"])

        # 3) Vectorscan B2 suite without engine_telemetry (locator_summary present) -> both VS and HGU fail
        b2_no_et_with_loc = {
            "plugins": {"no_engines": False, "bundles_installed": ["ads-engine-vectorscan.adsbundle"]},
            "diagnostics": {
                "reveal_check": {"enabled": True, "consistent": True},
                "locator_summary": {"balanced": {"total_findings": 5, "unrecognized_count": 0, "segment_kind_counts": {"utf8_span": 1}}},
            },
        }
        s_no_et1 = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None, parity_gate=None, b1_out={}, b2_out={"stdlib_stress": b2_no_et_with_loc}
        )
        self.assertFalse(s_no_et1["gates"]["vectorscan_active_no_fallback"])
        self.assertFalse(s_no_et1["gates"]["hybrid_gave_up_zero"])
        self.assertFalse(s_no_et1["gates"]["all_passed"])

        # 4) Vectorscan B2 suite with neither engine_telemetry nor locator_summary -> both VS and HGU fail
        b2_no_et_no_loc = {
            "plugins": {"no_engines": False, "bundles_installed": ["ads-engine-vectorscan.adsbundle"]},
            "diagnostics": {"reveal_check": {"enabled": True, "consistent": True}},
        }
        s_no_et2 = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None, parity_gate=None, b1_out={}, b2_out={"stdlib_stress": b2_no_et_no_loc}
        )
        self.assertFalse(s_no_et2["gates"]["vectorscan_active_no_fallback"])
        self.assertFalse(s_no_et2["gates"]["hybrid_gave_up_zero"])
        self.assertFalse(s_no_et2["gates"]["all_passed"])

        # 5) End-to-end build_baseline_report(..., allow_disabled_reveal=True) with reveal_check.consistent=False
        with tempfile.TemporaryDirectory() as tmp:
            b2_rev_fail_path = Path(tmp) / "b2_rev_fail.json"
            b2_rev_fail_path.write_text(
                json.dumps(
                    {
                        "boundary": "boundary_2",
                        "plugins": {"no_engines": False, "bundles_installed": ["ads-engine-vectorscan.adsbundle"]},
                        "headline": {
                            "profiles": {
                                "balanced": {"builtin": {"micro": {"precision": 1.0, "recall": 1.0, "f1": 1.0}}},
                            }
                        },
                        "diagnostics": {
                            "attempted_only": {
                                "balanced": {"builtin": {"micro": {"precision": 1.0, "recall": 1.0, "f1": 1.0}}}
                            },
                            "reveal_check": {"enabled": True, "consistent": False, "checked_objects": 1},
                            "locator_summary": {
                                "balanced": {"total_findings": 1, "unrecognized_count": 0, "segment_kind_counts": {"utf8_span": 1}}
                            },
                            "engine_telemetry": {
                                "balanced": {
                                    "hybrid_gave_up_count": 0,
                                    "rust_tier": "Empty",
                                    "estimated_rust_fallback_rules": 0,
                                    "active_backends": [valid_vs_backend],
                                }
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            rep = build_baseline_report.build_baseline_report(
                boundary2_paths={"stdlib_stress_vectorscan": b2_rev_fail_path},
                schema_version="m3b-vectorscan-baseline-v1",
                title="Reveal Fail E2E",
                allow_disabled_reveal=True,
            )
            gates = rep["m3b_vectorscan_summary"]["gates"]
            self.assertTrue(gates["vectorscan_active_no_fallback"])
            self.assertTrue(gates["hybrid_gave_up_zero"])
            self.assertTrue(gates["boundary2_utf8_span_unrecognized_zero"])
            self.assertFalse(gates["boundary2_reveal_consistent"])
            self.assertFalse(gates["all_passed"])

    def test_gate_b1_fixes_sanitization_hgu_scope_profiles_speedup_and_markdown(self) -> None:
        # F11: non-string dict warning in engine_diagnostics.warnings strips PII and host paths
        raw_warn_bench = _make_pack_bench_json()
        raw_warn_bench["engine_diagnostics"]["warnings"] = [
            "path /home/secretuser/a.so",
            {"raw_value": "SECRET_PII_IN_WARN", "input_path": "/tmp/secret.txt", "note": "/home/secretuser/b"},
        ]
        san_warn_bench = bench_vectorscan.sanitize_bench_run(raw_warn_bench)
        ser_warn_bench = json.dumps(san_warn_bench)
        self.assertNotIn("SECRET_PII_IN_WARN", ser_warn_bench)
        self.assertNotIn("/home/secretuser", ser_warn_bench)
        self.assertNotIn("/tmp/secret.txt", ser_warn_bench)

        # F4/F16: non-dict entry in evaluate_bench_gates fails closed without AttributeError
        g_nondict = bench_vectorscan.evaluate_bench_gates(["not-a-dict"])  # type: ignore[list-item]
        self.assertFalse(g_nondict["findings_parity_zero_diff"])
        self.assertFalse(g_nondict["vectorscan_active_no_fallback"])
        self.assertFalse(g_nondict["hybrid_gave_up_zero"])
        self.assertFalse(g_nondict["all_passed"])

        # F6: evaluate_bench_gates recomputes vs_tp / rust_tp and rejects spoofed speedup or <=0 throughput
        rust_ok = bench_vectorscan.sanitize_bench_run(
            _make_pack_bench_json(findings=5, throughput_mib_s=10.0, vectorscan_active=False)
        )
        vs_slow = bench_vectorscan.sanitize_bench_run(
            _make_pack_bench_json(findings=5, throughput_mib_s=12.0, vectorscan_active=True)
        )
        g_spoof = bench_vectorscan.evaluate_bench_gates(
            [{"corpus": "clean_32mib", "threads": 1, "pure_rust": rust_ok, "vectorscan": vs_slow, "speedup_ratio": 2.5}]
        )
        self.assertFalse(g_spoof["speedup_clean_and_hosted_ge_1_5x"])
        self.assertFalse(g_spoof["all_passed"])

        rust_zero = dict(rust_ok, throughput_mib_s=0.0)
        g_zero = bench_vectorscan.evaluate_bench_gates(
            [{"corpus": "clean_32mib", "threads": 1, "pure_rust": rust_zero, "vectorscan": vs_slow, "speedup_ratio": 2.5}]
        )
        self.assertFalse(g_zero["speedup_clean_and_hosted_ge_1_5x"])
        self.assertFalse(g_zero["all_passed"])

        # F4/F16: empty bench_runs or reported_bench_gates.all_passed=False fails closed; non-dict parity check fails closed
        s_empty_bench = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench={"runs": [], "gates": {"all_passed": True}},
            parity_gate={"checks": [{"contour": "c1", "profile": "balanced", "passed": True, "diff_count": 0}], "all_passed": True},
            b1_out={},
            b2_out={},
        )
        self.assertFalse(s_empty_bench["gates"]["all_passed"])

        s_rep_false = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench={
                "runs": [
                    {
                        "corpus": "clean_32mib",
                        "threads": 1,
                        "pure_rust": rust_ok,
                        "vectorscan": bench_vectorscan.sanitize_bench_run(
                            _make_pack_bench_json(findings=5, throughput_mib_s=20.0, vectorscan_active=True)
                        ),
                        "speedup_ratio": 2.0,
                    }
                ],
                "gates": {"all_passed": False},
            },
            parity_gate=None,
            b1_out={},
            b2_out={},
        )
        self.assertFalse(s_rep_false["gates"]["all_passed"])

        s_bad_parity_item = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None,
            parity_gate={"checks": [{"contour": "c1", "profile": "balanced", "passed": True, "diff_count": 0}, "bad_item"]},
            b1_out={},
            b2_out={},
        )
        self.assertEqual(len(s_bad_parity_item["parity_checks"]), 2)
        self.assertFalse(s_bad_parity_item["parity_checks"][1]["passed"])
        self.assertIsNone(s_bad_parity_item["parity_checks"][1]["diff_count"])
        self.assertFalse(s_bad_parity_item["gates"]["parity_zero_diff"])
        self.assertFalse(s_bad_parity_item["gates"]["all_passed"])

        # F14: pure-Rust B2 suite (no_engines=True, hgu=3) paired with clean Vectorscan B2 suite (hgu=0) -> hybrid_gave_up_zero stays True
        valid_vs_backend = {
            "backend_id": "vectorscan",
            "database_bytes": 2_159_872,
            "scratch_bytes": 27_973,
            "fallback_rule_count": 0,
            "compact_fallback_active": False,
        }
        b2_pure_rust = {
            "plugins": {"no_engines": True, "bundles_installed": []},
            "headline": {"profiles": {"balanced": {}, "high_recall": {}}},
            "diagnostics": {
                "reveal_check": {"enabled": True, "consistent": True},
                "engine_telemetry": {
                    "balanced": {"hybrid_gave_up_count": 3, "rust_tier": "Hybrid", "active_backends": []},
                    "high_recall": {"hybrid_gave_up_count": 2, "rust_tier": "Hybrid", "active_backends": []},
                },
            },
        }
        b2_clean_vs = {
            "plugins": {"no_engines": False, "bundles_installed": ["ads-engine-vectorscan.adsbundle"]},
            "headline": {"profiles": {"balanced": {}, "high_recall": {}}},
            "diagnostics": {
                "reveal_check": {"enabled": True, "consistent": True},
                "engine_telemetry": {
                    "balanced": {
                        "hybrid_gave_up_count": 0,
                        "rust_tier": "Empty",
                        "estimated_rust_fallback_rules": 0,
                        "active_backends": [valid_vs_backend],
                    },
                    "high_recall": {
                        "hybrid_gave_up_count": 0,
                        "rust_tier": "Empty",
                        "estimated_rust_fallback_rules": 0,
                        "active_backends": [valid_vs_backend],
                    },
                },
            },
        }
        s_paired = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None,
            parity_gate=None,
            b1_out={},
            b2_out={"stdlib_stress": b2_pure_rust, "stdlib_stress_vectorscan": b2_clean_vs},
        )
        self.assertTrue(s_paired["gates"]["hybrid_gave_up_zero"])
        self.assertTrue(s_paired["gates"]["vectorscan_active_no_fallback"])
        self.assertTrue(s_paired["gates"]["all_passed"])
        # F7: lt is None -> utf8_span_count and unrecognized_count remain None
        self.assertIsNone(
            s_paired["combined_b2_engine_telemetry"]["stdlib_stress_vectorscan"]["balanced"]["utf8_span_count"]
        )
        self.assertIsNone(
            s_paired["combined_b2_engine_telemetry"]["stdlib_stress_vectorscan"]["balanced"]["unrecognized_count"]
        )

        # F5: expects_vs=True with high_recall in headline.profiles but missing in engine_telemetry -> fails closed
        b2_missing_hr = {
            "plugins": {"no_engines": False, "bundles_installed": ["ads-engine-vectorscan.adsbundle"]},
            "headline": {"profiles": {"balanced": {}, "high_recall": {}}},
            "diagnostics": {
                "reveal_check": {"enabled": True, "consistent": True},
                "engine_telemetry": {
                    "balanced": {
                        "hybrid_gave_up_count": 0,
                        "rust_tier": "Empty",
                        "estimated_rust_fallback_rules": 0,
                        "active_backends": [valid_vs_backend],
                    }
                },
            },
        }
        s_miss_hr = build_baseline_report._build_m3b_vectorscan_summary(
            vectorscan_bench=None,
            parity_gate=None,
            b1_out={},
            b2_out={"stdlib_stress_vectorscan": b2_missing_hr},
        )
        self.assertFalse(s_miss_hr["gates"]["vectorscan_active_no_fallback"])
        self.assertFalse(s_miss_hr["gates"]["hybrid_gave_up_zero"])
        self.assertFalse(s_miss_hr["gates"]["all_passed"])

        # F10/F18: _vectorscan in _PLUGIN_RUN_SUFFIXES
        self.assertIn("_vectorscan", build_baseline_report._PLUGIN_RUN_SUFFIXES)

        # F3/F13 & F15 & F8/F19: B1/B2 engine_diagnostics.warnings host paths stripped, B1 parity_check renders without double backticks,
        # and Throughput & Memory aggregates fallback_rule_count / estimated_rust_fallback_rules
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            b1_raw = {
                "boundary": "boundary_1",
                "headline": {
                    "profiles": {
                        "balanced": {
                            "exact": {"micro": {"tp": 1, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                            "overlap": {"micro": {"tp": 1, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
                        }
                    }
                },
                "diagnostics": {"parity_check": {"passed": True, "diff_count": 0}},
                "telemetry": {
                    "backend": "eval_text",
                    "plugins_enabled": False,
                    "engines_enabled": True,
                    "engine_diagnostics": {
                        "warnings": ["failed /home/secretuser/b1.so", "tmp /tmp/b1.bin"],
                    },
                    "engine_diagnostics_by_profile": {
                        "balanced": {"warnings": ["prof /home/secretuser/prof.so"]},
                    },
                },
            }
            b2_raw = {
                "boundary": "boundary_2",
                "headline": {
                    "profiles": {
                        "balanced": {"builtin": {"micro": {"precision": 1.0, "recall": 1.0, "f1": 1.0}}},
                    }
                },
                "diagnostics": {
                    "attempted_only": {
                        "balanced": {"builtin": {"micro": {"precision": 1.0, "recall": 1.0, "f1": 1.0}}}
                    },
                    "reveal_check": {"enabled": True, "consistent": True, "checked_objects": 1},
                    "engine_telemetry": {
                        "balanced": {
                            "hybrid_gave_up_count": 0,
                            "rust_tier": "Empty",
                            "estimated_rust_fallback_rules": 0,
                            "active_backends": [valid_vs_backend],
                            "engine_diagnostics": {"warnings": ["b2 /home/secretuser/b2.so", "b2 /tmp/b2.bin"]},
                        }
                    },
                    "scan_summaries": {
                        "balanced": {
                            "engine_diagnostics": {"warnings": ["ss /home/secretuser/ss.so", "ss /tmp/ss.bin"]}
                        }
                    },
                },
            }
            b1_p = root / "b1.json"
            b2_p = root / "b2.json"
            b1_p.write_text(json.dumps(b1_raw), encoding="utf-8")
            b2_p.write_text(json.dumps(b2_raw), encoding="utf-8")

            rep = build_baseline_report.build_baseline_report(
                boundary1_paths={"nerel_vs": b1_p},
                boundary2_paths={"stdlib_stress_vectorscan": b2_p},
                schema_version="m3b-vectorscan-baseline-v1",
                title="Sanitization & Parity Render Check",
            )
            ser_rep = json.dumps(rep)
            self.assertNotIn("/home/secretuser", ser_rep)
            self.assertNotIn("/tmp/", ser_rep)
            md_rep = build_baseline_report.format_baseline_markdown(rep)
            self.assertIn("| `B1 nerel_vs` | `balanced+high_recall` | `True` | 0 |", md_rep)
            self.assertNotIn("``", md_rep)

        # F8/F19: Throughput & Memory table does not hide estimated_rust_fallback_rules > fallback_rule_count
        md_fb = build_baseline_report.format_baseline_markdown(
            {
                "title": "Fallback Render",
                "boundary1": {},
                "boundary2": {},
                "m3b_vectorscan_summary": {
                    "bench_runs": [
                        {
                            "corpus": "clean_32mib",
                            "threads": 1,
                            "pure_rust": {"throughput_mib_s": 10.0, "peak_rss_mib": 100.0},
                            "vectorscan": {
                                "throughput_mib_s": 20.0,
                                "peak_rss_mib": 110.0,
                                "hybrid_gave_up_count": 0,
                                "engine_diagnostics": {
                                    "rust_tier": "Empty",
                                    "estimated_rust_fallback_rules": 5,
                                    "active_backends": [
                                        {
                                            "backend_id": "vectorscan",
                                            "database_bytes": 1024,
                                            "scratch_bytes": 512,
                                            "fallback_rule_count": 0,
                                        },
                                        {
                                            "backend_id": "vectorscan",
                                            "database_bytes": 1024,
                                            "scratch_bytes": 512,
                                            "fallback_rule_count": 2,
                                        },
                                    ],
                                },
                            },
                            "speedup_ratio": 2.0,
                        }
                    ],
                    "gates": {"all_passed": False},
                },
            }
        )
        self.assertIn("| `Empty` | 5 | 0 |", md_fb)


if __name__ == "__main__":
    unittest.main()
