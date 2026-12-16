"""Comprehensive unit tests for tools/calibrate_llr.py firewall, thresholds, and delta_prior math."""

from __future__ import annotations

import contextlib
import io
import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import calibrate_llr  # noqa: E402


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
        encoding="utf-8",
    )


def _make_score(
    *,
    detector_key: str = "ru.inn.10",
    profile: str = "balanced",
    medium: str = "text",
    is_tp: bool = True,
    confidence: float = 0.90,
    split: str | None = "dev",
    provenance_tier: str | None = "tier_a",
    eval_only: bool | None = False,
) -> dict:
    rec: dict = {
        "case_id": "c1",
        "split": split,
        "medium": medium,
        "profile": profile,
        "detector_key": detector_key,
        "is_tp": is_tp,
        "confidence": confidence,
        "confidence_bp": int(round(confidence * 10000)),
        "start": 0,
        "end": 10,
        "field_index": 0 if medium == "record" else None,
    }
    if provenance_tier is not None:
        rec["provenance_tier"] = provenance_tier
    if eval_only is not None:
        rec["eval_only"] = eval_only
    return rec


def _make_b1_report(
    *,
    provenance_tier: str | None = "tier_a",
    eval_only: bool | None = False,
    splits_evaluated: list[str] | None = None,
    by_dpm: dict | None = None,
    bal_micro: dict | None = None,
) -> dict:
    rep: dict = {
        "headline": {
            "profiles": {
                "balanced": {
                    "exact": {
                        "micro": bal_micro
                        or {
                            "tp": 1,
                            "fp": 0,
                            "fn": 0,
                            "precision": 1.0,
                            "recall": 1.0,
                            "f1": 1.0,
                        }
                    }
                }
            },
            "by_detector_profile_medium": by_dpm
            or {
                "ru.inn.10": {
                    "balanced": {
                        "text": {"exact": {"tp": 1, "fp": 0, "fn": 0}},
                    }
                }
            },
        }
    }
    if provenance_tier is not None:
        rep["provenance_tier"] = provenance_tier
    if eval_only is not None:
        rep["eval_only"] = eval_only
    if splits_evaluated is not None:
        rep["splits_evaluated"] = splits_evaluated
    return rep


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = calibrate_llr.main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class CalibrateLlrFirewallTests(unittest.TestCase):
    def test_refuses_symlink_from_dev_into_holdout_or_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            valid_scores = tmp_path / "valid_scores.jsonl"
            _write_jsonl(valid_scores, [_make_score()])

            # 1) dev/link.jsonl -> ../holdout/x.jsonl via --splits-dir and --splits and --scores
            holdout_x = tmp_path / "splits" / "holdout" / "x.jsonl"
            _write_jsonl(
                holdout_x,
                [{"id": "x1", "provenance_tier": "tier_a", "eval_only": False, "split": "dev", "medium": "text", "text": "x", "expected": []}],
            )
            dev_dir = tmp_path / "splits" / "dev"
            dev_dir.mkdir(parents=True, exist_ok=True)
            dev_link = dev_dir / "link.jsonl"
            dev_link.symlink_to(Path("..") / "holdout" / "x.jsonl")

            rc_dir, _, err_dir = _run_cli(
                ["--scores", str(valid_scores), "--splits-dir", str(tmp_path / "splits")]
            )
            self.assertNotEqual(rc_dir, 0)
            self.assertIn("holdout", err_dir.lower())

            rc_sp, _, err_sp = _run_cli(
                ["--scores", str(valid_scores), "--splits", str(dev_link)]
            )
            self.assertNotEqual(rc_sp, 0)
            self.assertIn("holdout", err_sp.lower())

            # Symlinked scores pointing to holdout
            scores_hold_link = tmp_path / "dev_scores_link.jsonl"
            holdout_scores = tmp_path / "holdout" / "scores.jsonl"
            _write_jsonl(holdout_scores, [_make_score(split="dev")])
            scores_hold_link.symlink_to(holdout_scores)
            rc_sc, _, _ = _run_cli(["--scores", str(scores_hold_link)])
            self.assertNotEqual(rc_sc, 0)

            # 2) dev/link.jsonl -> ../../.cache/secret.jsonl
            cache_file = tmp_path / ".cache" / "secret.jsonl"
            _write_jsonl(
                cache_file,
                [_make_score(split="dev")],
            )
            dev_cache_link = tmp_path / "dev" / "cache_link.jsonl"
            dev_cache_link.parent.mkdir(parents=True, exist_ok=True)
            dev_cache_link.symlink_to(Path("..") / ".cache" / "secret.jsonl")

            rc_cache, _, err_cache = _run_cli(["--scores", str(dev_cache_link)])
            self.assertNotEqual(rc_cache, 0)
            self.assertIn(".cache", err_cache)

    def test_refuses_null_empty_unsplit_and_holdout_splits_in_tier_a_and_tier_s(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for bad_split in (None, "", "unsplit", "holdout", "holdout_v2", "test"):
                # Tier A scores
                sc_a = tmp_path / f"sc_a_{bad_split}.jsonl"
                _write_jsonl(sc_a, [_make_score(split=bad_split, provenance_tier="tier_a", eval_only=False)])
                rc_a, _, _ = _run_cli(["--scores", str(sc_a)])
                self.assertNotEqual(rc_a, 0, msg=f"Tier A failed to refuse split={bad_split!r}")

                # Tier S scores (--tier s)
                sc_s = tmp_path / f"sc_s_{bad_split}.jsonl"
                _write_jsonl(sc_s, [_make_score(split=bad_split, provenance_tier=None, eval_only=None)])
                rc_s, _, _ = _run_cli(["--tier", "s", "--scores", str(sc_s)])
                self.assertNotEqual(rc_s, 0, msg=f"Tier S failed to refuse split={bad_split!r}")

                # Split cases file with bad split
                sp_a = tmp_path / f"sp_a_{bad_split}.jsonl"
                _write_jsonl(
                    sp_a,
                    [
                        {
                            "id": "s1",
                            "provenance_tier": "tier_a",
                            "eval_only": False,
                            "split": bad_split,
                            "medium": "text",
                            "text": "x",
                            "expected": [],
                        }
                    ],
                )
                valid_sc = tmp_path / "valid_sc.jsonl"
                _write_jsonl(valid_sc, [_make_score()])
                rc_sp, _, _ = _run_cli(["--scores", str(valid_sc), "--splits", str(sp_a)])
                self.assertNotEqual(rc_sp, 0, msg=f"load_splits failed to refuse split={bad_split!r}")

    def test_refuses_eval_only_true_tier_b_tier_c_and_missing_tier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # eval_only=true (e.g. hivetrace, FactRuEval, RF open data)
            for tag in ("hivetrace", "factrueval"):
                sc = tmp_path / f"{tag}.jsonl"
                _write_jsonl(sc, [_make_score(provenance_tier="tier_a", eval_only=True, split="dev")])
                rc, _, err = _run_cli(["--scores", str(sc)])
                self.assertNotEqual(rc, 0)
                self.assertIn("eval_only", err)

            # Tier B (bigcode-pii, SecretBench) & Tier C & unknown & missing tier
            for bad_tier in ("tier_b", "tier_c", "unknown_tier", None):
                sc = tmp_path / f"tier_{bad_tier}.jsonl"
                _write_jsonl(sc, [_make_score(provenance_tier=bad_tier, eval_only=False, split="dev")])
                rc, _, _ = _run_cli(["--scores", str(sc)])
                self.assertNotEqual(rc, 0, msg=f"failed to refuse provenance_tier={bad_tier!r}")

            # Forbidden path names (bigcode-pii under tier_b/, SecretBench under tier_b/, local_corpus/)
            for bad_dir in ("tier_b/bigcode-pii", "tier_b/SecretBench", "tier_c/byod"):
                p = tmp_path / bad_dir / "scores.jsonl"
                _write_jsonl(p, [_make_score(provenance_tier="tier_a", eval_only=False, split="dev")])
                rc, _, _ = _run_cli(["--scores", str(p)])
                self.assertNotEqual(rc, 0, msg=f"failed to refuse path {bad_dir}")

    def test_refuses_invalid_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            valid_sc = tmp_path / "scores.jsonl"
            _write_jsonl(valid_sc, [_make_score()])

            # 1) Report without provenance block (CorpusCliReport) without --tier s
            corpus_rep = tmp_path / "corpus_rep.json"
            corpus_rep.write_text(
                json.dumps({"summary": {"tp": 1, "fp": 0, "fn_count": 0}, "per_detector": {}}),
                encoding="utf-8",
            )
            rc1, _, _ = _run_cli(["--scores", str(valid_sc), "--report", str(corpus_rep)])
            self.assertNotEqual(rc1, 0)

            # 2) Report with splits_evaluated = []
            empty_sp_rep = tmp_path / "empty_splits_rep.json"
            empty_sp_rep.write_text(
                json.dumps(_make_b1_report(splits_evaluated=[])),
                encoding="utf-8",
            )
            rc2, _, _ = _run_cli(["--scores", str(valid_sc), "--report", str(empty_sp_rep)])
            self.assertNotEqual(rc2, 0)

            # 3) Report with holdout or unsplit in splits_evaluated
            for bad_splits in (["train", "holdout"], ["unsplit"], ["holdout"]):
                bad_rep = tmp_path / f"bad_{bad_splits[0]}.json"
                bad_rep.write_text(
                    json.dumps(_make_b1_report(splits_evaluated=bad_splits)),
                    encoding="utf-8",
                )
                rc3, _, _ = _run_cli(["--scores", str(valid_sc), "--report", str(bad_rep)])
                self.assertNotEqual(rc3, 0, msg=f"failed to refuse splits_evaluated={bad_splits}")

            # 4) Report with eval_only=True or provenance_tier="tier_b"
            eval_only_rep = tmp_path / "eval_only_rep.json"
            eval_only_rep.write_text(
                json.dumps(_make_b1_report(eval_only=True, splits_evaluated=["dev"])),
                encoding="utf-8",
            )
            rc4, _, _ = _run_cli(["--scores", str(valid_sc), "--report", str(eval_only_rep)])
            self.assertNotEqual(rc4, 0)

            tier_b_rep = tmp_path / "tier_b_rep.json"
            tier_b_rep.write_text(
                json.dumps(_make_b1_report(provenance_tier="tier_b", splits_evaluated=["dev"])),
                encoding="utf-8",
            )
            rc5, _, _ = _run_cli(["--scores", str(valid_sc), "--report", str(tier_b_rep)])
            self.assertNotEqual(rc5, 0)

    def test_tier_s_vs_tier_a_separation_and_repo_splits_containment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Valid --tier s using repo splits/train and splits/dev
            sc_s = tmp_path / "tier_s_scores.jsonl"
            _write_jsonl(
                sc_s,
                [_make_score(provenance_tier=None, eval_only=None, split="dev")],
            )
            rc_ok, out_ok, err_ok = _run_cli(
                [
                    "--tier",
                    "s",
                    "--scores",
                    str(sc_s),
                    "--splits-dir",
                    str(REPO_ROOT / "splits"),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_ok, 0, msg=err_ok)
            res_s = json.loads(out_ok)
            self.assertEqual(res_s["tier_mode"], "tier_s")
            self.assertEqual(res_s["splits_loaded"], ["dev", "train"])

            # --tier s MUST refuse external --splits-dir outside <repo>/splits/{train,dev}
            ext_splits = tmp_path / "splits"
            _write_jsonl(
                ext_splits / "dev" / "a.jsonl",
                [{"id": "a1", "split": "dev", "medium": "text", "text": "x", "expected": []}],
            )
            rc_ext, _, _ = _run_cli(
                ["--tier", "s", "--scores", str(sc_s), "--splits-dir", str(ext_splits)]
            )
            self.assertNotEqual(rc_ext, 0)

            # --tier s MUST refuse Tier A scores (separation of tiers)
            sc_a = tmp_path / "tier_a_scores.jsonl"
            _write_jsonl(sc_a, [_make_score(provenance_tier="tier_a", eval_only=False, split="dev")])
            rc_mix, _, _ = _run_cli(["--tier", "s", "--scores", str(sc_a)])
            self.assertNotEqual(rc_mix, 0)

            # Valid Tier A with eval_boundary1 report + scores
            rep_a = tmp_path / "tier_a_report.json"
            rep_a.write_text(
                json.dumps(_make_b1_report(provenance_tier="tier_a", eval_only=False, splits_evaluated=["dev"])),
                encoding="utf-8",
            )
            rc_a, out_a, err_a = _run_cli(
                ["--scores", str(sc_a), "--report", str(rep_a), "--format", "json"]
            )
            self.assertEqual(rc_a, 0, msg=err_a)
            res_a = json.loads(out_a)
            self.assertEqual(res_a["tier_mode"], "tier_a")
            self.assertEqual(res_a["splits_loaded"], ["dev"])

            # API refuses mixing tier_s and tier_a in one call
            with self.assertRaises(ValueError):
                calibrate_llr.analyze_calibration(
                    [
                        _make_score(provenance_tier="tier_s", eval_only=False, split="train"),
                        _make_score(provenance_tier="tier_a", eval_only=False, split="dev"),
                    ]
                )


class CalibrateLlrYamlAndDeltaPriorTests(unittest.TestCase):
    def test_loads_per_detector_thresholds_from_yaml_and_stratifies_by_profile_medium(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            packs_dir = tmp_path / "packs"
            ru_det_dir = packs_dir / "pii-ru" / "detectors"
            fin_det_dir = packs_dir / "finance" / "detectors"
            ru_det_dir.mkdir(parents=True)
            fin_det_dir.mkdir(parents=True)

            (ru_det_dir / "ru_inn_10.yaml").write_text(
                'key: "ru.inn.10"\n'
                'scoring:\n'
                '  prior: -2.0\n'
                '  report_threshold: 0.72\n'
                '  high_recall_threshold: 0.38\n'
                '  field_weights:\n'
                '    inn: 4.5\n',
                encoding="utf-8",
            )
            # Detector without high_recall_threshold -> hr_thr_d defaults to bal_thr_d (0.65)
            (fin_det_dir / "card_pan.yaml").write_text(
                'key: "card.pan"\n'
                'scoring:\n'
                '  prior: -0.5\n'
                '  report_threshold: 0.65 # comment\n',
                encoding="utf-8",
            )

            loaded = calibrate_llr.load_pack_thresholds(packs_dir)
            self.assertEqual(loaded["ru.inn.10"], (0.72, 0.38))
            self.assertEqual(loaded["card.pan"], (0.65, 0.65))

            # Build Tier A scores + report across (balanced/high_recall) x (text/record)
            scores_path = tmp_path / "scores.jsonl"
            _write_jsonl(
                scores_path,
                [
                    # ru.inn.10 balanced text: 1 TP at 0.85, plus 1 B_hr in high_recall text at 0.50
                    _make_score(detector_key="ru.inn.10", profile="balanced", medium="text", is_tp=True, confidence=0.85),
                    _make_score(detector_key="ru.inn.10", profile="high_recall", medium="text", is_tp=True, confidence=0.85),
                    _make_score(detector_key="ru.inn.10", profile="high_recall", medium="text", is_tp=True, confidence=0.50),
                    # ru.inn.10 balanced record: 1 TP at 0.80, 2 FP at 0.82
                    _make_score(detector_key="ru.inn.10", profile="balanced", medium="record", is_tp=True, confidence=0.80),
                    _make_score(detector_key="ru.inn.10", profile="balanced", medium="record", is_tp=False, confidence=0.82),
                    _make_score(detector_key="ru.inn.10", profile="balanced", medium="record", is_tp=False, confidence=0.82),
                    # custom.fallback (absent from YAML)
                    _make_score(detector_key="custom.fallback", profile="balanced", medium="text", is_tp=True, confidence=0.90),
                ],
            )
            rep_path = tmp_path / "rep.json"
            rep_path.write_text(
                json.dumps(
                    _make_b1_report(
                        splits_evaluated=["dev"],
                        by_dpm={
                            "ru.inn.10": {
                                "balanced": {
                                    "text": {"exact": {"tp": 1, "fp": 0, "fn": 1}},
                                    "record": {"exact": {"tp": 1, "fp": 2, "fn": 0}},
                                },
                                "high_recall": {
                                    "text": {"exact": {"tp": 2, "fp": 0, "fn": 0}},
                                },
                            },
                            "custom.fallback": {
                                "balanced": {"text": {"exact": {"tp": 1, "fp": 0, "fn": 0}}},
                            },
                        },
                    )
                ),
                encoding="utf-8",
            )

            rc, out, err = _run_cli(
                [
                    "--scores",
                    str(scores_path),
                    "--report",
                    str(rep_path),
                    "--packs-dir",
                    str(packs_dir),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 0, msg=err)
            res = json.loads(out)

            inn_meta = res["per_detector"]["ru.inn.10"]
            self.assertEqual(inn_meta["bal_threshold"], 0.72)
            self.assertEqual(inn_meta["hr_threshold"], 0.38)
            self.assertEqual(inn_meta["threshold_source"], "yaml")

            fb_meta = res["per_detector"]["custom.fallback"]
            self.assertEqual(fb_meta["bal_threshold"], calibrate_llr.DEFAULT_TARGET_THRESHOLD)
            self.assertEqual(fb_meta["hr_threshold"], calibrate_llr.DEFAULT_HIGH_RECALL_THRESHOLD)
            self.assertEqual(fb_meta["threshold_source"], "fallback")

            # Verify stratified delta_prior for (ru.inn.10, balanced, text) vs (ru.inn.10, balanced, record)
            st_bal_txt = inn_meta["by_profile_medium"]["balanced"]["text"]
            expected_txt_dp = min(
                max(math.log(0.72 / 0.28) - math.log(0.50 / 0.50) + 0.15, 0.0),
                calibrate_llr.DELTA_PRIOR_MAX,
            )
            self.assertAlmostEqual(st_bal_txt["delta_prior"], expected_txt_dp, places=5)
            self.assertFalse(st_bal_txt["non_score_fn"])  # FN=1 <= len(B_hr)=1

            st_bal_rec = inn_meta["by_profile_medium"]["balanced"]["record"]
            self.assertLess(st_bal_rec["delta_prior"], 0.0)
            self.assertTrue(st_bal_rec["reduce_full_cell_llr"])

    def test_exact_delta_prior_formula_all_branches(self) -> None:
        bal_thr = 0.72
        hr_thr = 0.38
        thresholds = {"test.det": (bal_thr, hr_thr)}

        # 1) FP == 0, FN == 50, |B_hr| == 0 -> delta_prior == 0.0, non_score_fn == True
        rep_empty_bhr = _make_b1_report(
            splits_evaluated=["dev"],
            by_dpm={
                "test.det": {
                    "balanced": {"text": {"exact": {"tp": 5, "fp": 0, "fn": 50}}},
                    "high_recall": {"text": {"exact": {"tp": 5, "fp": 0, "fn": 50}}},
                }
            },
        )
        res_empty = calibrate_llr.analyze_calibration(
            scores=[
                _make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.85),
                # FP inside [hr_thr, bal_thr) in high_recall MUST NOT enter B_hr!
                _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=False, confidence=0.50),
            ],
            report=rep_empty_bhr,
            detector_thresholds=thresholds,
        )
        st_empty_bal = res_empty["per_detector"]["test.det"]["by_profile_medium"]["balanced"]["text"]
        self.assertEqual(st_empty_bal["b_hr_count"], 0)
        self.assertEqual(st_empty_bal["delta_prior"], 0.0)
        self.assertTrue(st_empty_bal["non_score_fn"])

        # 2) FP == 0, FN == 50, |B_hr| > 0 (is_tp == True) in Balanced ->
        #    delta_prior == clamp(logit(bal_thr_d) - logit(median(B_hr)) + 0.15, 0.0, DELTA_PRIOR_MAX)
        #    AND is_tp == False rows in HighRecall MUST be ignored in B_hr!
        #    AND in HighRecall with FP == 0, FN == 50, |B_hr| > 0 -> delta_prior == 0.0, non_score_fn == True
        scores_bhr = [
            _make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.88),
            # Valid B_hr TPs in [0.38, 0.72): [0.42, 0.50, 0.60] -> median = 0.50
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.42),
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.50),
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.60),
            # HighRecall FPs in [0.38, 0.72) MUST be ignored in B_hr
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=False, confidence=0.39),
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=False, confidence=0.40),
            # Out-of-range HighRecall TPs MUST be ignored in B_hr (< hr_thr or >= bal_thr)
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.37),
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.72),
        ]
        res_bhr = calibrate_llr.analyze_calibration(
            scores=scores_bhr,
            report=rep_empty_bhr,
            detector_thresholds=thresholds,
        )
        st_bal = res_bhr["per_detector"]["test.det"]["by_profile_medium"]["balanced"]["text"]
        expected_dp = min(
            max(math.log(bal_thr / (1.0 - bal_thr)) - math.log(0.50 / 0.50) + 0.15, 0.0),
            calibrate_llr.DELTA_PRIOR_MAX,
        )
        self.assertEqual(st_bal["b_hr_count"], 3)
        self.assertAlmostEqual(st_bal["b_hr_median"], 0.50, places=6)
        self.assertAlmostEqual(st_bal["delta_prior"], expected_dp, places=5)
        self.assertTrue(st_bal["non_score_fn"])  # FN=50 > len(B_hr)=3

        st_hr = res_bhr["per_detector"]["test.det"]["by_profile_medium"]["high_recall"]["text"]
        self.assertEqual(st_hr["delta_prior"], 0.0)
        self.assertTrue(st_hr["non_score_fn"])

        # When FN=2 <= len(B_hr)=3 in Balanced, non_score_fn == False
        rep_small_fn = _make_b1_report(
            splits_evaluated=["dev"],
            by_dpm={
                "test.det": {
                    "balanced": {"text": {"exact": {"tp": 5, "fp": 0, "fn": 2}}},
                }
            },
        )
        res_small_fn = calibrate_llr.analyze_calibration(
            scores=scores_bhr,
            report=rep_small_fn,
            detector_thresholds=thresholds,
        )
        self.assertFalse(
            res_small_fn["per_detector"]["test.det"]["by_profile_medium"]["balanced"]["text"]["non_score_fn"]
        )

        # 3) FP > 0 -> obs_prec = (TP + 0.5) / (TP + FP + 1.0),
        #    non_score_fn = (FN > 0) for HighRecall and (FN > len(B_hr)) for Balanced
        rep_fp = _make_b1_report(
            splits_evaluated=["dev"],
            by_dpm={
                "test.det": {
                    "balanced": {"text": {"exact": {"tp": 2, "fp": 3, "fn": 2}}},
                    "high_recall": {"text": {"exact": {"tp": 3, "fp": 3, "fn": 1}}},
                }
            },
        )
        scores_fp = [
            _make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.90),
            _make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.90),
            _make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=False, confidence=0.80),
            _make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=False, confidence=0.80),
            _make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=False, confidence=0.80),
            # HighRecall: 3 TP (one in B_hr at 0.55) + 3 FP
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.90),
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.90),
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.55),
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=False, confidence=0.60),
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=False, confidence=0.60),
            _make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=False, confidence=0.60),
        ]
        res_fp = calibrate_llr.analyze_calibration(
            scores=scores_fp,
            report=rep_fp,
            detector_thresholds=thresholds,
        )
        st_fp_bal = res_fp["per_detector"]["test.det"]["by_profile_medium"]["balanced"]["text"]
        obs_prec_bal = (2 + 0.5) / (2 + 3 + 1.0)
        mean_conf_bal = (2 * 0.90 + 3 * 0.80) / 5.0
        exp_dp_bal = min(
            max(
                math.log(obs_prec_bal / (1.0 - obs_prec_bal))
                - math.log(mean_conf_bal / (1.0 - mean_conf_bal)),
                calibrate_llr.DELTA_PRIOR_MIN,
            ),
            calibrate_llr.DELTA_PRIOR_MAX,
        )
        self.assertAlmostEqual(st_fp_bal["observed_precision_smoothed"], obs_prec_bal, places=6)
        self.assertAlmostEqual(st_fp_bal["delta_prior"], exp_dp_bal, places=5)
        self.assertTrue(st_fp_bal["non_score_fn"])  # Balanced: FN=2 > len(B_hr)=1

        st_fp_hr = res_fp["per_detector"]["test.det"]["by_profile_medium"]["high_recall"]["text"]
        obs_prec_hr = (3 + 0.5) / (3 + 3 + 1.0)
        mean_conf_hr = (0.90 + 0.90 + 0.55 + 3 * 0.60) / 6.0
        exp_dp_hr = min(
            max(
                math.log(obs_prec_hr / (1.0 - obs_prec_hr))
                - math.log(mean_conf_hr / (1.0 - mean_conf_hr)),
                calibrate_llr.DELTA_PRIOR_MIN,
            ),
            calibrate_llr.DELTA_PRIOR_MAX,
        )
        self.assertAlmostEqual(st_fp_hr["observed_precision_smoothed"], obs_prec_hr, places=6)
        self.assertAlmostEqual(st_fp_hr["delta_prior"], exp_dp_hr, places=5)
        self.assertTrue(st_fp_hr["non_score_fn"])  # HighRecall: FN=1 > 0

    def test_subthreshold_filtering_and_sub_fn_logits_delta_prior_with_fallbacks(self) -> None:
        bal_thr = 0.72
        hr_thr = 0.38
        thresholds = {"test.det": (bal_thr, hr_thr)}

        rep = _make_b1_report(
            splits_evaluated=["dev"],
            by_dpm={
                "test.det": {
                    "balanced": {"text": {"exact": {"tp": 2, "fp": 0, "fn": 4}}},
                    "high_recall": {"text": {"exact": {"tp": 2, "fp": 0, "fn": 3}}},
                }
            },
        )
        scores = [
            # Active detections (passed_threshold=True, survived_arbitration=True)
            {**_make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.85), "raw_logit": 1.73, "passed_threshold": True, "survived_arbitration": True},
            {**_make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.90), "raw_logit": 2.20, "passed_threshold": True, "survived_arbitration": True},
            {**_make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.85), "raw_logit": 1.73, "passed_threshold": True, "survived_arbitration": True},
            {**_make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.90), "raw_logit": 2.20, "passed_threshold": True, "survived_arbitration": True},
            # Arbitration-suppressed candidate (passed_threshold=True, survived_arbitration=False) MUST be excluded from TP/FP/ECE/Brier and sub_fn_logits!
            {**_make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=False, confidence=0.88), "raw_logit": 2.0, "passed_threshold": True, "survived_arbitration": False},
            # Sub-threshold non-gold (passed_threshold=False, is_tp=False) MUST be excluded from TP/FP/ECE/Brier and sub_fn_logits!
            {**_make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=False, confidence=0.20), "raw_logit": -1.39, "passed_threshold": False, "survived_arbitration": False},
            # Sub-threshold valid TPs in Balanced (logits: -0.60, -0.30, -0.10 -> median = -0.30, len=3)
            {**_make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.35), "raw_logit": -0.60, "passed_threshold": False, "survived_arbitration": False},
            {**_make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.43), "raw_logit": -0.30, "passed_threshold": False, "survived_arbitration": False},
            {**_make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.48), "raw_logit": -0.10, "passed_threshold": False, "survived_arbitration": False},
            # Sub-threshold row with non-finite/None raw_logit MUST be ignored in sub_fn_logits
            {**_make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, confidence=0.40), "raw_logit": None, "passed_threshold": False, "survived_arbitration": False},
            # Sub-threshold valid TPs in HighRecall (logits: -1.40, -1.00, -0.80 -> median = -1.00, len=3)
            {**_make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.20), "raw_logit": -1.40, "passed_threshold": False, "survived_arbitration": False},
            {**_make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.27), "raw_logit": -1.00, "passed_threshold": False, "survived_arbitration": False},
            {**_make_score(detector_key="test.det", profile="high_recall", medium="text", is_tp=True, confidence=0.31), "raw_logit": -0.80, "passed_threshold": False, "survived_arbitration": False},
        ]
        res = calibrate_llr.analyze_calibration(
            scores=scores,
            report=rep,
            detector_thresholds=thresholds,
        )
        # Only the 4 active detections enter ECE/Brier/scores_count (never sub-threshold or arbitration-suppressed)
        self.assertEqual(res["scores_count"], 4)
        self.assertEqual(res["raw_scores_count"], len(scores))
        st_bal = res["per_detector"]["test.det"]["by_profile_medium"]["balanced"]["text"]
        st_hr = res["per_detector"]["test.det"]["by_profile_medium"]["high_recall"]["text"]

        self.assertEqual(st_bal["scores_count"], 2)
        self.assertEqual(st_bal["sub_fn_count"], 3)
        exp_dp_bal = round(min(max(math.log(bal_thr / (1.0 - bal_thr)) - (-0.30) + 0.15, 0.0), calibrate_llr.DELTA_PRIOR_MAX), 6)
        self.assertAlmostEqual(st_bal["delta_prior"], exp_dp_bal, places=5)
        self.assertTrue(st_bal["non_score_fn"])  # FN=4 > len(sub_fn_logits)=3

        self.assertEqual(st_hr["scores_count"], 2)
        self.assertEqual(st_hr["sub_fn_count"], 3)
        exp_dp_hr = round(min(max(math.log(hr_thr / (1.0 - hr_thr)) - (-1.00) + 0.15, 0.0), calibrate_llr.DELTA_PRIOR_MAX), 6)
        self.assertAlmostEqual(st_hr["delta_prior"], exp_dp_hr, places=5)
        self.assertFalse(st_hr["non_score_fn"])  # FN=3 <= len(sub_fn_logits)=3

        # Firewall still rejects eval_only=True on sub-threshold rows
        bad_scores = list(scores) + [
            {**_make_score(detector_key="test.det", profile="balanced", medium="text", is_tp=True, eval_only=True), "raw_logit": -0.5, "passed_threshold": False, "survived_arbitration": False}
        ]
        with self.assertRaises(ValueError):
            calibrate_llr.analyze_calibration(scores=bad_scores, report=rep, detector_thresholds=thresholds)


if __name__ == "__main__":
    unittest.main()
