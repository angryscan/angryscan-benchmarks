"""Offline unit tests for Real-Hosted Valid Injection, check_splits v2 checks, and generate_all modes."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "generators") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "generators"))

from _synth import ALL_103_DETECTORS, utf8_span  # noqa: E402
from _synth_v2 import SURFACE_STRATA  # noqa: E402
from check_splits import (  # noqa: E402
    _extract_host_skeleton,
    check_documents_v2,
    check_hosted_splits,
    check_splits,
    run_checks,
)
from datasets import adapters  # noqa: E402
from gen_hosted_splits import (  # noqa: E402
    CONTEXT_LEVELS,
    HostPolicyError,
    generate_hosted_splits,
    load_host_segments,
    write_hosted_splits,
)
from generate_all import generate_all  # noqa: E402


def _make_synthetic_hosts(hosts_dir: Path) -> None:
    """Create small offline NEREL, TAB (with NO_MASK), and CredData F host fixtures."""
    nerel_dir = hosts_dir / "nerel"
    nerel_dir.mkdir(parents=True, exist_ok=True)
    nerel_docs = [
        (
            "article_01",
            "Иван Петров представил доклад в компании Вектор 12 марта 2024 года.",
            [("PERSON", "Иван Петров"), ("ORGANIZATION", "Вектор"), ("DATE", "12 марта 2024 года")],
        ),
        (
            "article_02",
            "Мария Сидорова выступила на форуме в Казани при поддержке Сбербанка.",
            [("PERSON", "Мария Сидорова"), ("CITY", "Казани"), ("ORGANIZATION", "Сбербанка")],
        ),
        (
            "article_03",
            "Алексей Смирнов подписал соглашение о сотрудничестве в Новосибирске.",
            [("PERSON", "Алексей Смирнов"), ("CITY", "Новосибирске")],
        ),
        (
            "article_04",
            "Елена Кузнецова открыла лабораторию анализа данных в Екатеринбурге.",
            [("PERSON", "Елена Кузнецова"), ("CITY", "Екатеринбурге")],
        ),
    ]
    for stem, text, ents in nerel_docs:
        (nerel_dir / f"{stem}.txt").write_text(text, encoding="utf-8")
        ann_lines = []
        for idx, (label, val) in enumerate(ents, start=1):
            cs = text.index(val)
            ce = cs + len(val)
            ann_lines.append(f"T{idx}\t{label} {cs} {ce}\t{val}")
        (nerel_dir / f"{stem}.ann").write_text("\n".join(ann_lines) + "\n", encoding="utf-8")

    tab_dir = hosts_dir / "tab"
    tab_dir.mkdir(parents=True, exist_ok=True)
    tab_docs = []
    tab_raw = [
        (
            "echr_101",
            "case_tab_1",
            "Applicant John Miller submitted evidence to the Chamber in Vienna. Judge NoMaskPerson presided.",
            [
                ("John Miller", "PERSON", "DIRECT"),
                ("Vienna", "LOC", "QUASI"),
                ("NoMaskPerson", "PERSON", "NO_MASK"),
            ],
        ),
        (
            "echr_102",
            "case_tab_2",
            "Witness Sarah Connor appeared before the regional tribunal in Berlin. Clerk NoMaskClerk attended.",
            [
                ("Sarah Connor", "PERSON", "DIRECT"),
                ("Berlin", "LOC", "QUASI"),
                ("NoMaskClerk", "PERSON", "NO_MASK"),
            ],
        ),
        (
            "echr_103",
            "case_tab_3",
            "The representative David Clark filed a petition on behalf of the union in Prague.",
            [("David Clark", "PERSON", "DIRECT"), ("Prague", "LOC", "QUASI")],
        ),
    ]
    for doc_id, case_id, text, mentions in tab_raw:
        ent_list = []
        for val, etype, idtype in mentions:
            cs = text.index(val)
            ent_list.append(
                {
                    "start_offset": cs,
                    "end_offset": cs + len(val),
                    "entity_type": etype,
                    "identifier_type": idtype,
                }
            )
        tab_docs.append({"doc_id": doc_id, "case_id": case_id, "text": text, "entity_mentions": ent_list})
    (tab_dir / "echr_sample.json").write_text(
        json.dumps(tab_docs, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    cred_dir = hosts_dir / "creddata"
    cred_dir.mkdir(parents=True, exist_ok=True)
    cred_rows = [
        {
            "id": "cf_1",
            "repo_id": "acme/mit_service",
            "repo_license": "MIT",
            "ground_truth": "F",
            "text": 'config_label = "example_placeholder_value_alpha"',
        },
        {
            "id": "cf_2",
            "repo_id": "acme/apache_worker",
            "repo_license": "Apache-2.0",
            "ground_truth": "F",
            "text": 'header_name = "x-correlation-trace-identifier"',
        },
        {
            "id": "cf_3",
            "repo_id": "acme/bsd_cli",
            "repo_license": "BSD-3-Clause",
            "ground_truth": "F",
            "text": 'env_var_key = "BUILD_PIPELINE_STAGE_PROD"',
        },
        {
            # T-row must be ignored by creddata_f host loader
            "id": "ct_skip",
            "repo_id": "acme/mit_secret_t",
            "repo_license": "MIT",
            "ground_truth": "T",
            "text": 'api_key = "EXCLUDED_TRUE_ROW_TOKEN_12345"',
        },
        {
            # Non-permissive GPL repo must be ignored
            "id": "cf_gpl_skip",
            "repo_id": "acme/gpl_repo",
            "repo_license": "GPL-3.0",
            "ground_truth": "F",
            "text": 'gpl_only_text = "EXCLUDED_NON_PERMISSIVE_HOST"',
        },
    ]
    (cred_dir / "creddata.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in cred_rows),
        encoding="utf-8",
    )


def _make_minimal_tier_s(root: Path) -> None:
    """Create a minimal valid Tier S tree under `root` for check_splits tests."""
    det_list = sorted(ALL_103_DETECTORS)
    for split in ("train", "dev", "holdout"):
        sdir = root / "splits" / split
        sdir.mkdir(parents=True, exist_ok=True)
        rows = []
        for idx, det in enumerate(det_list):
            val = f"SYN-{split}-{idx:03d}"
            text = f"Синтетический {split} текст: {val} ok"
            s, e = utf8_span(text, val)
            rows.append(
                {
                    "id": f"{split}_s_{idx:03d}",
                    "split": split,
                    "tags": ["tier1"] if idx == 0 else [],
                    "medium": "text",
                    "profile": "balanced",
                    "text": text,
                    "expected": [{"detector_key": det, "value": val, "start": s, "end": e}],
                    "forbidden_detectors": [],
                }
            )
        (sdir / "cases.jsonl").write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
            encoding="utf-8",
        )

    ndir = root / "negative_noise"
    ndir.mkdir(parents=True, exist_ok=True)
    chunk = "B" * 4096
    noise_rows = [
        {
            "id": f"n_{i:04d}",
            "tags": ["negative_noise"],
            "medium": "text",
            "profile": "balanced",
            "text": chunk,
            "expected": [],
        }
        for i in range(1300)
    ]
    (ndir / "noise.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in noise_rows),
        encoding="utf-8",
    )


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


class HostedInjectionGeneratorTests(unittest.TestCase):
    def test_generates_103_detectors_strata_determinism_and_host_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            t1, t2 = Path(tmp1), Path(tmp2)
            hosts_dir = t1 / "hosts"
            _make_synthetic_hosts(hosts_dir)

            out1 = t1 / ".cache" / "hosted_splits"
            out2 = t2 / ".cache" / "hosted_splits"
            summary1 = write_hosted_splits(hosts_dir, out1, seed=4242, holdout_per_detector=30, repo_root=t1)
            summary2 = write_hosted_splits(hosts_dir, out2, seed=4242, holdout_per_detector=30, repo_root=t2)

            self.assertEqual(summary1, summary2)
            self.assertEqual(_snapshot_tree(out1), _snapshot_tree(out2))
            self.assertEqual(summary1["detectors_covered"], 103)
            self.assertEqual(summary1["counts_by_split"]["holdout"], 30 * 103)
            self.assertEqual(summary1["counts_by_split"]["train"], 30 * 103)
            self.assertEqual(summary1["counts_by_split"]["dev"], 15 * 103)
            self.assertEqual(set(summary1["sources_used"]), {"nerel", "tab", "creddata_f"})

            # Check check_hosted_splits passes cleanly
            errors = check_hosted_splits(out1, set(ALL_103_DETECTORS))
            self.assertEqual(errors, [], msg=f"Unexpected hosted errors: {errors}")

            # Inspect generated records across splits
            holdout_rows = [
                json.loads(line)
                for p in sorted((out1 / "holdout").glob("*.jsonl"))
                for line in p.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            contexts_seen = {r["context_level"] for r in holdout_rows}
            surfaces_seen = {r["surface"] for r in holdout_rows}
            mediums_seen = {r["medium"] for r in holdout_rows}
            self.assertEqual(contexts_seen, set(CONTEXT_LEVELS))
            self.assertEqual(surfaces_seen, set(SURFACE_STRATA))
            self.assertEqual(mediums_seen, {"text", "record"})

            # Verify ctx:* tags, UTF-8 byte offsets, NEREL schema_scope, NO_MASK & GPL/T exclusions
            saw_host_gold = False
            saw_nerel_all_scope = False
            for r in holdout_rows:
                self.assertIn(f"ctx:{r['context_level']}", r["tags"])
                self.assertIn(r["surface"], r["tags"])
                self.assertEqual(r["provenance_tier"], "tier_a")
                self.assertFalse(r["eval_only"])

                # Excluded TAB NO_MASK, CredData T-rows, and CredData GPL rows must never appear
                payload_str = r["text"] if r["medium"] == "text" else " ".join(f["value"] for f in r["fields"])
                self.assertNotIn("NoMaskPerson", payload_str)
                self.assertNotIn("NoMaskClerk", payload_str)
                self.assertNotIn("EXCLUDED_TRUE_ROW_TOKEN_12345", payload_str)
                self.assertNotIn("EXCLUDED_NON_PERMISSIVE_HOST", payload_str)

                if r["source_id"] == "nerel":
                    self.assertEqual(set(r["schema_scope"]), set(ALL_103_DETECTORS))
                    self.assertEqual(r["schema_scope_mode"], "all")
                    saw_nerel_all_scope = True

                inj_spans = [sp for sp in r["expected"] if sp["origin"] == "injected"]
                for sp in r["expected"]:
                    self.assertIn(sp["origin"], ("injected", "host_gold"))
                    if sp["origin"] != "injected":
                        saw_host_gold = True
                        self.assertNotEqual(sp["label"].upper(), "NO_MASK")
                if r["injected_detector"] == "auth.password_combo":
                    self.assertEqual(len(inj_spans), 2)
                    self.assertEqual([sp["detector_key"] for sp in inj_spans], ["pii.email", "auth.password_combo"])
                    email_sp, pass_sp = inj_spans
                    if r["medium"] == "text":
                        raw_b = r["text"].encode("utf-8")
                    else:
                        f_idx = email_sp["field_index"]
                        self.assertEqual(pass_sp["field_index"], f_idx)
                        raw_b = r["fields"][f_idx]["value"].encode("utf-8")
                    self.assertEqual(raw_b[email_sp["start"] : email_sp["end"]].decode("utf-8"), email_sp["value"])
                    self.assertEqual(raw_b[pass_sp["start"] : pass_sp["end"]].decode("utf-8"), pass_sp["value"])
                    sep_ch = raw_b[email_sp["end"] : pass_sp["start"]].decode("utf-8")
                    if r["surface"] == "surface:real_formats":
                        self.assertEqual(sep_ch, ";")
                        self.assertTrue(email_sp["value"].endswith("@synth.example.org"))
                    else:
                        self.assertEqual(sep_ch, ":")
                    if r["surface"] == "surface:nbsp_linebreak":
                        self.assertEqual(r.get("sub_stratum"), "nbsp_separator")
                else:
                    self.assertEqual(len(inj_spans), 1)
                if r["surface"] == "surface:nbsp_linebreak":
                    self.assertIn(r.get("sub_stratum"), ("pdf_hard_wrap", "nbsp_separator"))
                    if r["injected_detector"] in ("ru.inn.10", "us.npi", "secret.github_pat"):
                        self.assertEqual(r.get("sub_stratum"), "pdf_hard_wrap")

            self.assertTrue(saw_host_gold)
            self.assertTrue(saw_nerel_all_scope)

    def test_rejects_holdout_per_detector_below_30(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hosts_dir = Path(tmp) / "hosts"
            _make_synthetic_hosts(hosts_dir)
            with self.assertRaises(ValueError):
                generate_hosted_splits(hosts_dir, holdout_per_detector=29)

    def test_rejects_tier_b_without_flag_and_tags_tier_b_eval_only_with_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosts_dir = root / "hosts"
            cluener_dir = hosts_dir / "cluener2020"
            cluener_dir.mkdir(parents=True)
            cluener_samples = [
                ("cl_0", "张明在北京清华大学参加了人工智能前沿技术研讨会。", {"name": {"张明": [[0, 1]]}, "organization": {"清华大学": [[4, 7]]}}),
                ("cl_1", "李华昨天前往上海交通大学访问软件工程实验室并作报告。", {"name": {"李华": [[0, 1]]}, "organization": {"上海交通大学": [[6, 11]]}}),
                ("cl_2", "王伟在深圳南山区腾讯总部大厦主持了开源社区年度交流活动。", {"name": {"王伟": [[0, 1]]}, "organization": {"腾讯": [[8, 9]]}}),
            ]
            for idx, (cid, ctext, clabel) in enumerate(cluener_samples):
                (cluener_dir / f"c_{idx}.jsonl").write_text(
                    json.dumps(
                        {
                            "id": cid,
                            "text": ctext,
                            "label": clabel,
                        },
                        ensure_ascii=False,
                    )
                    + "\n",
                    encoding="utf-8",
                )
            loghub_dir = hosts_dir / "loghub"
            loghub_dir.mkdir(parents=True)
            loghub_samples = [
                "2025-01-01 08:12:04 INFO dfs.DataNode: Received block blk_1001 from /storage/node-alpha size 67108864\n",
                "2025-02-14 14:33:51 WARN hdfs.LeaseManager: Recovery triggered for file /warehouse/events/part-0007.parquet\n",
                "2025-03-22 19:45:10 ERROR yarn.NodeManager: Container memory threshold exceeded during shuffle phase\n",
            ]
            for idx, log_line in enumerate(loghub_samples):
                (loghub_dir / f"sys_{idx}.log").write_text(log_line, encoding="utf-8")

            out_dir = root / ".cache" / "hosted_splits"
            # Python API rejects without allow_restricted
            with self.assertRaises(HostPolicyError):
                write_hosted_splits(hosts_dir, out_dir, holdout_per_detector=30, allow_restricted=False, repo_root=root)

            # CLI rejects without --allow-restricted
            proc_fail = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "generators" / "gen_hosted_splits.py"),
                    "--hosts-dir",
                    str(hosts_dir),
                    "--out",
                    str(out_dir),
                    "--holdout-per-detector",
                    "30",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc_fail.returncode, 0)

            # CLI succeeds with --allow-restricted and marks provenance_tier="tier_b", eval_only=True
            proc_ok = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "generators" / "gen_hosted_splits.py"),
                    "--hosts-dir",
                    str(hosts_dir),
                    "--out",
                    str(out_dir),
                    "--holdout-per-detector",
                    "30",
                    "--allow-restricted",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stderr)

            for split in ("train", "dev", "holdout"):
                for jpath in (out_dir / split).glob("*.jsonl"):
                    for line in jpath.read_text(encoding="utf-8").splitlines():
                        if not line.strip():
                            continue
                        rec = json.loads(line)
                        self.assertEqual(rec["provenance_tier"], "tier_b")
                        self.assertIs(rec["eval_only"], True)

            self.assertEqual(check_hosted_splits(out_dir, set(ALL_103_DETECTORS)), [])

    def test_rejects_unlabeled_oss_hosts_and_tracked_splits_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for forbidden_name in ("code_search_net_mit", "oss_tarballs"):
                hosts_dir = root / f"hosts_{forbidden_name}"
                _make_synthetic_hosts(hosts_dir)
                bad_dir = hosts_dir / forbidden_name
                bad_dir.mkdir(parents=True, exist_ok=True)
                (bad_dir / "code.py").write_text("def foo(): return 1\n", encoding="utf-8")

                with self.assertRaises(HostPolicyError):
                    generate_hosted_splits(hosts_dir, holdout_per_detector=30, allow_restricted=True)

                proc = subprocess.run(
                    [
                        sys.executable,
                        str(REPO_ROOT / "generators" / "gen_hosted_splits.py"),
                        "--hosts-dir",
                        str(hosts_dir),
                        "--out",
                        str(root / ".cache" / "hosted_splits"),
                        "--holdout-per-detector",
                        "30",
                        "--allow-restricted",
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(proc.returncode, 0)

            # Reject writing real hosts into tracked splits/ or any directory named splits/
            valid_hosts = root / "valid_hosts"
            _make_synthetic_hosts(valid_hosts)
            with self.assertRaises(HostPolicyError):
                write_hosted_splits(
                    valid_hosts,
                    root / "splits",
                    holdout_per_detector=30,
                    repo_root=root,
                )
            with self.assertRaises(HostPolicyError):
                write_hosted_splits(
                    valid_hosts,
                    REPO_ROOT / "splits",
                    holdout_per_detector=30,
                    repo_root=REPO_ROOT,
                )


class CheckSplitsV2Tests(unittest.TestCase):
    def test_detects_artificial_source_group_leakage_and_minhash_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_minimal_tier_s(root)
            hosts_dir = root / "hosts"
            _make_synthetic_hosts(hosts_dir)
            hosted_dir = root / ".cache" / "hosted_splits"
            write_hosted_splits(hosts_dir, hosted_dir, seed=99, holdout_per_detector=30, repo_root=root)

            # Sanity: clean run_checks passes via Python API and CLI
            ok, errs, stats = run_checks(root, packs_dir=None, packs_explicit=False)
            self.assertTrue(ok, msg=f"Unexpected errors: {errs}")
            self.assertTrue(stats["hosted_splits_checked"])

            # 1) Inject artificial source_group_id leakage from train into holdout
            train_text_path = hosted_dir / "train" / "text.jsonl"
            holdout_text_path = hosted_dir / "holdout" / "text.jsonl"
            train_rows = [json.loads(l) for l in train_text_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            holdout_rows = [json.loads(l) for l in holdout_text_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            orig_holdout_sgid = holdout_rows[0]["source_group_id"]
            holdout_rows[0]["source_group_id"] = train_rows[0]["source_group_id"]
            holdout_text_path.write_text(
                "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in holdout_rows),
                encoding="utf-8",
            )
            leak_errors = check_hosted_splits(hosted_dir, set(ALL_103_DETECTORS))
            self.assertTrue(
                any("source_group_id" in e for e in leak_errors),
                msg=f"Expected source_group_id leakage error, got: {leak_errors}",
            )

            # Restore source_group_id, then inject artificial MinHash 5-gram duplicate (> 0.80 Jaccard)
            # with DIFFERENT source_group_id, DIFFERENT host_doc_id, DIFFERENT strong cues, and no hash
            holdout_rows[0]["source_group_id"] = orig_holdout_sgid
            src_row = next(
                r
                for r in train_rows
                if r["context_level"] == "strong"
                and len(r["text"]) >= 40
                and any(sp["origin"] == "injected" for sp in r["expected"])
            )
            # Rebuild the exact same host skeleton in holdout with a DIFFERENT strong cue
            raw_b = src_row["text"].encode("utf-8")
            bs, be = src_row["injected_block_span"]
            clean_host_text = (raw_b[:bs] + raw_b[be:]).decode("utf-8")
            diff_cue = " реестровый номер госконтракта 242770708389377070100100010012345678"
            diff_val = "242770708389377070100100010012345678"
            mutated_text = clean_host_text + diff_cue
            mutated_bytes = mutated_text.encode("utf-8")
            cue_start_b = len(clean_host_text.encode("utf-8"))
            val_start_b = len(mutated_bytes) - len(diff_val.encode("utf-8"))
            new_spans = [
                {
                    "detector_key": "ru.state_reg_contract",
                    "label": "ru.state_reg_contract",
                    "value": diff_val,
                    "start": val_start_b,
                    "end": len(mutated_bytes),
                    "origin": "injected",
                    "artifact_valid": True,
                }
            ]

            holdout_rows[0]["host_doc_id"] = "unique_holdout_doc_for_minhash_test"
            holdout_rows[0]["source_group_id"] = "unique_holdout_group_for_minhash_test"
            holdout_rows[0]["host_skeleton_hash"] = "different_hash_for_minhash_only_test"
            holdout_rows[0]["injected_block_span"] = [cue_start_b, len(mutated_bytes)]
            holdout_rows[0]["text"] = mutated_text
            holdout_rows[0]["expected"] = new_spans
            holdout_rows[0]["spans"] = new_spans
            holdout_text_path.write_text(
                "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in holdout_rows),
                encoding="utf-8",
            )

            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "generators" / "check_splits.py"), "--root", str(root)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("MinHash 5-gram", proc.stderr)
            self.assertIn("> 0.80, minhash=", proc.stderr)

            # Verify weak record skeleton strips injected field ('данные: ...') completely
            holdout_rec_path = hosted_dir / "holdout" / "record.jsonl"
            holdout_recs = [json.loads(l) for l in holdout_rec_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            weak_rec = next(r for r in holdout_recs if r["context_level"] == "weak")
            skel = _extract_host_skeleton(weak_rec)
            self.assertNotIn("данные:", skel)
            self.assertNotIn("значение=", skel)

            # Verify host_skeleton_hash cross-split overlap detection
            holdout_rows[0]["host_skeleton_hash"] = train_rows[0]["host_skeleton_hash"]
            holdout_text_path.write_text(
                "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in holdout_rows),
                encoding="utf-8",
            )
            hash_errors = check_hosted_splits(hosted_dir, set(ALL_103_DETECTORS))
            self.assertTrue(any("host_skeleton_hash overlap" in e for e in hash_errors))

            # Verify Tier B source_id with provenance_tier='tier_a' is rejected
            holdout_rows[0]["source_id"] = "cluener2020"
            holdout_rows[0]["host_source"] = "cluener2020"
            holdout_rows[0]["provenance_tier"] = "tier_a"
            holdout_rows[0]["eval_only"] = True
            holdout_text_path.write_text(
                "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in holdout_rows),
                encoding="utf-8",
            )
            tier_b_errors = check_hosted_splits(hosted_dir, set(ALL_103_DETECTORS))
            self.assertTrue(any("must set provenance_tier='tier_b'" in e for e in tier_b_errors))

    def test_detects_real_host_leaked_into_git_splits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_minimal_tier_s(root)
            train_path = root / "splits" / "train" / "cases.jsonl"
            rows = [json.loads(l) for l in train_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            rows[0]["provenance_tier"] = "tier_a"
            rows[0]["host_source"] = "nerel"
            train_path.write_text(
                "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                encoding="utf-8",
            )
            errors = check_splits(root, set(ALL_103_DETECTORS))
            self.assertTrue(
                any("forbidden in Git splits/" in e for e in errors),
                msg=f"Expected real host leak error in splits/, got: {errors}",
            )

    def test_documents_v2_handles_missing_tool_and_extensible_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_minimal_tier_s(root)
            v2_dir = root / ".cache" / "documents_v2"
            (v2_dir / "txt").mkdir(parents=True, exist_ok=True)
            (v2_dir / "txt" / "doc_01.txt").write_text("Sample payload 12345\n", encoding="utf-8")

            manifest_entries = [
                {
                    "rel_path": "txt/doc_01.txt",
                    "format": "txt",
                    "support_tier": "builtin",
                    "status": "generated",
                    "expected_counts_by_detector": {"pii.email": 1},
                    "expected_values": [{"detector_key": "pii.email", "value": "a@example.com"}],
                },
                {
                    "rel_path": "rar/doc_01.rar",
                    "format": "rar",
                    "support_tier": "official_plugins",
                    "status": "not_generated_missing_tool",
                    "expected_counts_by_detector": {"pii.email": 1},
                    "expected_values": [{"detector_key": "pii.email", "value": "a@example.com"}],
                },
                {
                    "rel_path": "doc/doc_01.doc",
                    "format": "doc",
                    "support_tier": "official_plugins",
                    "status": "not_generated_missing_tool",
                },
            ]
            (v2_dir / "manifest.jsonl").write_text(
                "".join(json.dumps(e) + "\n" for e in manifest_entries),
                encoding="utf-8",
            )

            self.assertEqual(check_documents_v2(v2_dir), [])
            ok, errs, stats = run_checks(root, packs_dir=None, packs_explicit=False)
            self.assertTrue(ok, msg=f"Unexpected errors: {errs}")
            self.assertTrue(stats["documents_v2_checked"])

            # Extensible custom FORMAT_REGISTRY accepts new official_plugins format
            custom_entries = manifest_entries + [
                {
                    "rel_path": "avro/doc_01.avro",
                    "format": "avro",
                    "support_tier": "official_plugins",
                    "status": "not_generated_missing_tool",
                }
            ]
            (v2_dir / "manifest.jsonl").write_text(
                "".join(json.dumps(e) + "\n" for e in custom_entries),
                encoding="utf-8",
            )
            self.assertNotEqual(check_documents_v2(v2_dir), [])
            self.assertEqual(
                check_documents_v2(v2_dir, format_registry={"avro": {"support_tier": "official_plugins"}}),
                [],
            )

            # Truly unknown format MUST fail even when custom format_registry is passed
            unknown_entries = manifest_entries + [
                {
                    "rel_path": "bogus/doc_01.bogus",
                    "format": "totally_unknown_fmt",
                    "support_tier": "future_plugin_ocr",
                    "status": "not_generated_missing_tool",
                }
            ]
            (v2_dir / "manifest.jsonl").write_text(
                "".join(json.dumps(e) + "\n" for e in unknown_entries),
                encoding="utf-8",
            )
            self.assertTrue(
                any(
                    "unknown format 'totally_unknown_fmt'" in e
                    for e in check_documents_v2(v2_dir, format_registry={"avro": {"support_tier": "official_plugins"}})
                )
            )

            # Missing file whose status is 'generated' MUST fail
            broken_entries = [
                {
                    "rel_path": "csv/missing.csv",
                    "format": "csv",
                    "support_tier": "builtin",
                    "status": "generated",
                }
            ]
            (v2_dir / "manifest.jsonl").write_text(
                "".join(json.dumps(e) + "\n" for e in broken_entries),
                encoding="utf-8",
            )
            self.assertTrue(any("missing or empty" in e for e in check_documents_v2(v2_dir)))


class GenerateAllModesTests(unittest.TestCase):
    def test_generate_all_tier_s_and_v2_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s, tempfile.TemporaryDirectory() as tmp_v2:
            root_s = Path(tmp_s)
            res_s = generate_all(root_s, mode="tier_s", per_file_noise_bytes=4096, docs_per_format=5)
            self.assertEqual(res_s["mode"], "tier_s")
            self.assertTrue((root_s / "splits" / "train" / "prose_ru.jsonl").is_file())
            self.assertTrue((root_s / "negative_noise" / "01_prose_ru.jsonl").is_file())
            self.assertTrue((root_s / "documents" / "manifest.jsonl").is_file())

            # Default CLI --mode tier_s works and preserves Tier S contract
            proc_help = subprocess.run(
                [sys.executable, str(REPO_ROOT / "generators" / "generate_all.py"), "--help"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_help.returncode, 0)
            self.assertIn("--mode", proc_help.stdout)

            # --mode v2 generates .cache/hosted_splits/ when .cache/tier_a/ hosts exist
            # even when sibling fetch.py datasets (code_search_net_mit, oss_tarballs, gleif) are present
            root_v2 = Path(tmp_v2)
            tier_a_dir = root_v2 / ".cache" / "tier_a"
            _make_synthetic_hosts(tier_a_dir)
            (tier_a_dir / "code_search_net_mit").mkdir(parents=True)
            (tier_a_dir / "oss_tarballs").mkdir(parents=True)
            (tier_a_dir / "gleif").mkdir(parents=True)

            proc_v2 = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "generators" / "generate_all.py"),
                    "--out",
                    str(root_v2),
                    "--mode",
                    "v2",
                    "--hosts-dir",
                    str(tier_a_dir),
                    "--holdout-per-detector",
                    "30",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_v2.returncode, 0, msg=proc_v2.stderr)
            hosted_out = root_v2 / ".cache" / "hosted_splits"
            self.assertTrue((hosted_out / "holdout" / "text.jsonl").is_file())
            self.assertTrue((hosted_out / "holdout" / "record.jsonl").is_file())
            self.assertEqual(check_hosted_splits(hosted_out, set(ALL_103_DETECTORS)), [])
            # Ensure --mode v2 did NOT touch Tier S tracked directories
            self.assertFalse((root_v2 / "splits").exists())

            # Explicit --host-sources requesting forbidden OSS code MUST fail
            proc_bad_src = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "generators" / "gen_hosted_splits.py"),
                    "--hosts-dir",
                    str(tier_a_dir),
                    "--out",
                    str(root_v2 / ".cache" / "hosted_bad"),
                    "--host-sources",
                    "nerel",
                    "code_search_net_mit",
                    "--holdout-per-detector",
                    "30",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc_bad_src.returncode, 0)


class HostAdapterAlignmentAndBoundaryTests(unittest.TestCase):
    def test_single_sentence_tab_with_no_mask_is_strictly_dropped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hosts_dir = Path(tmp) / "hosts"
            tab_dir = hosts_dir / "tab"
            tab_dir.mkdir(parents=True)
            doc = {
                "doc_id": "tab_only_nomask",
                "case_id": "c_nm",
                "text": "Judge Alice presided in court.",
                "entity_mentions": [
                    {"start_offset": 6, "end_offset": 11, "entity_type": "PERSON", "identifier_type": "NO_MASK"}
                ],
            }
            (tab_dir / "tab.json").write_text(json.dumps([doc]), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_host_segments(hosts_dir)

    def test_loads_adapters_normalized_nerel_and_creddata_and_preserves_dot_spans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hosts_dir = Path(tmp) / "hosts"
            nerel_dir = hosts_dir / "nerel"
            nerel_dir.mkdir(parents=True)

            # NEREL document normalized via adapters.normalize_nerel_document (UTF-8 byte offsets + entity with '. ')
            nerel_text = "Иван Петров живёт в г. Москва. Сегодня был подписан договор."
            ann_lines = [
                f"T1\tPERSON {nerel_text.index('Иван Петров')} {nerel_text.index('Иван Петров') + len('Иван Петров')}\tИван Петров",
                f"T2\tCITY {nerel_text.index('г. Москва')} {nerel_text.index('г. Москва') + len('г. Москва')}\tг. Москва",
            ]
            norm_nerel = adapters.normalize_nerel_document(
                doc_id="n_utf8",
                text=nerel_text,
                ann_text="\n".join(ann_lines),
                source_group_id="nerel:n_utf8",
            )
            (nerel_dir / "nerel_norm.jsonl").write_text(json.dumps(norm_nerel, ensure_ascii=False) + "\n", encoding="utf-8")

            # CredData normalized via adapters.normalize_creddata_records (metadata.ground_truth == "F")
            cred_dir = hosts_dir / "creddata"
            cred_dir.mkdir(parents=True)
            norm_cred = adapters.normalize_creddata_records(
                [
                    {
                        "id": "cred_norm_1",
                        "repo_id": "org/mit_app",
                        "repo_license": "MIT",
                        "ground_truth": "F",
                        "text": 'sample_const = "not_a_real_secret"',
                    }
                ]
            )
            (cred_dir / "cred_norm.jsonl").write_text(
                "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in norm_cred),
                encoding="utf-8",
            )

            # CLUENER2020 with leading whitespace to verify offset alignment
            cluener_dir = hosts_dir / "cluener2020"
            cluener_dir.mkdir(parents=True)
            cl_raw = "  张明在北京清华大学参加会议。"
            zm_s = cl_raw.index("张明")
            qh_s = cl_raw.index("清华大学")
            (cluener_dir / "cl.jsonl").write_text(
                json.dumps(
                    {
                        "id": "cl_ws",
                        "text": cl_raw,
                        "label": {
                            "name": {"张明": [[zm_s, zm_s + 1]]},
                            "organization": {"清华大学": [[qh_s, qh_s + 3]]},
                        },
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )

            segs = load_host_segments(hosts_dir, allow_restricted=True)
            nerel_segs = [s for s in segs if s.source_id == "nerel"]
            self.assertEqual(len(nerel_segs), 2)
            # First segment kept "г. Москва" intact despite '. ' inside entity!
            self.assertEqual([sp.value for sp in nerel_segs[0].gold_spans], ["Иван Петров", "г. Москва"])

            cred_segs = [s for s in segs if s.source_id == "creddata_f"]
            self.assertEqual(len(cred_segs), 1)
            self.assertEqual(cred_segs[0].text, 'sample_const = "not_a_real_secret"')

            cl_segs = [s for s in segs if s.source_id == "cluener2020"]
            self.assertEqual(len(cl_segs), 1)
            self.assertEqual([sp.value for sp in cl_segs[0].gold_spans], ["张明", "清华大学"])

    def test_cache_tier_a_and_tier_b_discovery_and_requested_source_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tier_a = root / ".cache" / "tier_a"
            _make_synthetic_hosts(tier_a)
            (tier_a / "code_search_net_mit").mkdir(parents=True)
            (tier_a / "oss_tarballs").mkdir(parents=True)
            (tier_a / "gleif").mkdir(parents=True)

            tier_b = root / ".cache" / "tier_b"
            cluener_dir = tier_b / "cluener2020"
            cluener_dir.mkdir(parents=True)
            (cluener_dir / "train.jsonl").write_text(
                json.dumps(
                    {
                        "id": "cl_0",
                        "text": "张明在北京清华大学参加了人工智能前沿技术研讨会。",
                        "label": {"name": {"张明": [[0, 1]]}},
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            loghub_dir = tier_b / "loghub"
            loghub_dir.mkdir(parents=True)
            (loghub_dir / "sys.log").write_text(
                "2025-01-01 08:12:04 INFO dfs.DataNode: Received block blk_1001 from /storage/node-alpha\n",
                encoding="utf-8",
            )
            (tier_b / "the_stack_smol").mkdir(parents=True)

            # generate_all with hosts_dir=None uses .cache/, skips tier_b when allow_restricted=False
            res_a = generate_all(root, mode="v2", holdout_per_detector=30, allow_restricted=False)
            self.assertEqual(set(res_a["hosted_splits"]["sources_used"]), {"creddata_f", "nerel", "tab"})
            self.assertEqual(check_hosted_splits(root / ".cache" / "hosted_splits", set(ALL_103_DETECTORS)), [])

            # generate_all with hosts_dir=None and allow_restricted=True discovers both tier_a and tier_b
            hosted_ab = root / ".cache" / "hosted_ab"
            res_ab = generate_all(
                root,
                mode="v2",
                hosted_out=hosted_ab,
                holdout_per_detector=30,
                allow_restricted=True,
            )
            self.assertEqual(
                set(res_ab["hosted_splits"]["sources_used"]),
                {"cluener2020", "creddata_f", "loghub", "nerel", "tab"},
            )
            self.assertEqual(check_hosted_splits(hosted_ab, set(ALL_103_DETECTORS)), [])

            # write_hosted_splits directly on .cache with allow_restricted=True also succeeds
            hosted_direct = root / ".cache" / "hosted_direct"
            write_hosted_splits(
                root / ".cache",
                hosted_direct,
                holdout_per_detector=30,
                allow_restricted=True,
                repo_root=root,
            )
            self.assertEqual(check_hosted_splits(hosted_direct, set(ALL_103_DETECTORS)), [])

            # Explicit forbidden/non-host sources must raise HostPolicyError even with hosts_dir=None
            for bad_src in ("code_search_net_mit", "the_stack_smol", "factrueval_2016", "hivetrace_pii_bench"):
                with self.assertRaises(HostPolicyError, msg=f"Should reject non-host {bad_src}"):
                    generate_all(
                        root,
                        mode="v2",
                        hosted_out=root / ".cache" / f"bad_{bad_src}",
                        holdout_per_detector=30,
                        allow_restricted=True,
                        host_sources=[bad_src],
                    )
            with self.assertRaises(HostPolicyError):
                generate_all(
                    root,
                    mode="v2",
                    hosted_out=root / ".cache" / "bad_tier_b",
                    holdout_per_detector=30,
                    allow_restricted=False,
                    host_sources=["cluener2020"],
                )
            with self.assertRaises(ValueError):
                generate_all(
                    root,
                    mode="v2",
                    hosted_out=root / ".cache" / "bad_unknown",
                    holdout_per_detector=30,
                    host_sources=["unknown_typo_source"],
                )
            with self.assertRaises(ValueError):
                write_hosted_splits(
                    tier_a / "nerel",
                    root / ".cache" / "bad_mismatch",
                    holdout_per_detector=30,
                    host_sources=["tab"],
                    repo_root=root,
                )

    def test_deduplicates_boilerplate_and_cross_split_minhash_before_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosts_dir = root / "hosts"
            tab_dir = hosts_dir / "tab"
            tab_dir.mkdir(parents=True)
            shared_exact = "The Government contested that argument before the Chamber."
            docs = [
                {
                    "doc_id": "echr_dup_1",
                    "case_id": "case_dup_1",
                    "text": (
                        "THE FACTS\n"
                        f"{shared_exact}\n"
                        "The Court reiterates that the complaint must be declared admissible in part.\n"
                        "First applicant Arthur Pendelton submitted bank records from Zurich."
                    ),
                    "entity_mentions": [],
                },
                {
                    "doc_id": "echr_dup_2",
                    "case_id": "case_dup_2",
                    "text": (
                        "THE FACTS\n"
                        f"{shared_exact}\n"
                        "The Court reiterates that the complaint must be declared admissible in full.\n"
                        "Second applicant Beatrice Vance submitted medical invoices from Geneva."
                    ),
                    "entity_mentions": [],
                },
                {
                    "doc_id": "echr_dup_3",
                    "case_id": "case_dup_3",
                    "text": (
                        "THE FACTS\n"
                        f"{shared_exact}\n"
                        "Third applicant Charles Lindqvist filed an appeal before the Strasbourg registry."
                    ),
                    "entity_mentions": [],
                },
            ]
            (tab_dir / "boilerplate.json").write_text(json.dumps(docs, ensure_ascii=False), encoding="utf-8")

            out_dir = root / ".cache" / "hosted_splits"
            write_hosted_splits(hosts_dir, out_dir, seed=77, holdout_per_detector=30, repo_root=root)
            errors = check_hosted_splits(out_dir, set(ALL_103_DETECTORS))
            self.assertEqual(errors, [], msg=f"Unexpected errors after boilerplate dedup: {errors}")

            for split in ("train", "dev", "holdout"):
                for jpath in (out_dir / split).glob("*.jsonl"):
                    for line in jpath.read_text(encoding="utf-8").splitlines():
                        if not line.strip():
                            continue
                        rec = json.loads(line)
                        self.assertNotEqual(_extract_host_skeleton(rec), "the facts")

    def test_ignores_unlabeled_nerel_and_cluener_and_supports_normalized_tab(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosts_dir = root / "hosts"

            # NEREL: README.txt without .ann, JSONL without ann_text/spans, and char-indexed Cyrillic JSONL without value
            nerel_dir = hosts_dir / "nerel"
            nerel_dir.mkdir(parents=True)
            (nerel_dir / "README.txt").write_text(
                "Unannotated repository documentation file that must be ignored.",
                encoding="utf-8",
            )
            (nerel_dir / "annotated.txt").write_text(
                "Иван Петров представил отчёт в Москве 10 мая 2024 года.",
                encoding="utf-8",
            )
            (nerel_dir / "annotated.ann").write_text(
                "T1\tPERSON 0 11\tИван Петров\n",
                encoding="utf-8",
            )
            char_text = "Мария Сидорова выступила на конференции в Казани."
            (nerel_dir / "extra.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps({"id": "no_ann", "text": "Неразмеченный текст без аннотаций и спанов."}, ensure_ascii=False),
                        json.dumps(
                            {
                                "id": "char_no_val",
                                "text": char_text,
                                "spans": [{"start": 0, "end": len("Мария Сидорова"), "label": "PERSON"}],
                            },
                            ensure_ascii=False,
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # CLUENER2020: labeled train entry + unlabeled test.json entry without 'label'
            cluener_dir = hosts_dir / "cluener2020"
            cluener_dir.mkdir(parents=True)
            (cluener_dir / "train.json").write_text(
                json.dumps(
                    {
                        "id": "cl_ok",
                        "text": "张明在北京清华大学参加了人工智能前沿技术研讨会。",
                        "label": {"name": {"张明": [[0, 1]]}},
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            (cluener_dir / "test.json").write_text(
                json.dumps({"id": "cl_unlabeled", "text": "这是没有标注的测试集句子，不应被加载为干净宿主。"}, ensure_ascii=False),
                encoding="utf-8",
            )

            # TAB: already-normalized Boundary 1 record + unlabeled metadata JSON without entity_mentions/annotations/spans
            tab_dir = hosts_dir / "tab"
            tab_dir.mkdir(parents=True)
            tab_norm = adapters.normalize_tab_document(
                {
                    "doc_id": "tab_b1",
                    "case_id": "case_b1",
                    "text": "Applicant Elena Rostova submitted a memorandum №5 in Vienna.",
                    "entity_mentions": [
                        {"start_offset": 10, "end_offset": 23, "entity_type": "PERSON", "identifier_type": "DIRECT"}
                    ],
                }
            )
            (tab_dir / "tab_norm.jsonl").write_text(json.dumps(tab_norm, ensure_ascii=False) + "\n", encoding="utf-8")
            (tab_dir / "meta.json").write_text(
                json.dumps({"id": "tab_meta_skip", "text": "Unlabeled TAB metadata text without mentions or spans."}),
                encoding="utf-8",
            )

            segs = load_host_segments(hosts_dir, allow_restricted=True)
            doc_ids = {s.host_doc_id for s in segs}
            self.assertNotIn("nerel:README:seg0", doc_ids)
            self.assertNotIn("nerel:no_ann:seg0", doc_ids)
            self.assertNotIn("cluener2020:cl_unlabeled", doc_ids)
            self.assertNotIn("tab:tab_meta_skip:seg0", doc_ids)

            char_seg = next(s for s in segs if s.host_doc_id == "nerel:char_no_val:seg0")
            self.assertEqual([sp.value for sp in char_seg.gold_spans], ["Мария Сидорова"])

            tab_seg = next(s for s in segs if s.host_doc_id == "tab:tab_b1:seg0")
            self.assertEqual([sp.value for sp in tab_seg.gold_spans], ["Elena Rostova"])

    def test_path_boundaries_host_source_mismatch_and_documents_v2_strictness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid_hosts = root / "valid_hosts"
            _make_synthetic_hosts(valid_hosts)

            # validate_output_dir rejects writing inside repo_root outside .cache/
            for bad_out in (root / "documents", root / "datasets", root / "negative_noise"):
                with self.assertRaises(HostPolicyError):
                    write_hosted_splits(valid_hosts, bad_out, holdout_per_detector=30, repo_root=root)

            # check_documents_v2 rejects path traversal, bad status, and non-dict expected_values
            v2_dir = root / ".cache" / "documents_v2"
            (v2_dir / "txt").mkdir(parents=True, exist_ok=True)
            (v2_dir / "txt" / "ok.txt").write_text("Payload ok", encoding="utf-8")
            (root / ".cache" / "outside.txt").write_text("outside", encoding="utf-8")
            for bad_entry, needle in (
                ({"rel_path": "../outside.txt", "format": "txt", "support_tier": "builtin", "status": "generated"}, "escapes"),
                ({"rel_path": "txt/ok.txt", "format": "txt", "support_tier": "builtin", "status": "bogus_status"}, "invalid status"),
                (
                    {
                        "rel_path": "txt/ok.txt",
                        "format": "txt",
                        "support_tier": "builtin",
                        "status": "generated",
                        "expected_counts_by_detector": {"pii.email": 1},
                        "expected_values": ["not_a_dict"],
                    },
                    "must be an object",
                ),
            ):
                (v2_dir / "manifest.jsonl").write_text(json.dumps(bad_entry) + "\n", encoding="utf-8")
                errs = check_documents_v2(v2_dir)
                self.assertTrue(any(needle in e for e in errs), msg=f"Expected {needle!r}, got {errs}")

            # check_hosted_splits checks both source_id and host_source and rejects the_stack_smol
            hosted_dir = root / ".cache" / "hosted_splits"
            write_hosted_splits(valid_hosts, hosted_dir, holdout_per_detector=30, repo_root=root)
            h_path = hosted_dir / "holdout" / "text.jsonl"
            h_rows = [json.loads(l) for l in h_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            h_rows[0]["source_id"] = "nerel"
            h_rows[0]["host_source"] = "the_stack_smol"
            h_path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in h_rows), encoding="utf-8")
            errs_host = check_hosted_splits(hosted_dir, set(ALL_103_DETECTORS))
            self.assertTrue(any("mismatched source_id" in e for e in errs_host), msg=errs_host)
            self.assertTrue(any("the_stack_smol" in e for e in errs_host), msg=errs_host)


if __name__ == "__main__":
    unittest.main()
