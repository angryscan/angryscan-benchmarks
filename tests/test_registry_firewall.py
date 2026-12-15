"""Offline unit tests for datasets/registry.toml, datasets/fetch.py, and datasets/adapters.py."""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from datasets import adapters, fetch  # noqa: E402

REAL_REGISTRY = REPO_ROOT / "datasets" / "registry.toml"


def _make_jwt(header: dict, payload: dict, sig: str = "sig123") -> str:
    def _enc(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_enc(header)}.{_enc(payload)}.{sig}"


class RegistryValidationTests(unittest.TestCase):
    def test_real_registry_is_valid_and_complete(self) -> None:
        res = fetch.validate_registry(REAL_REGISTRY)
        self.assertTrue(res.ok, msg=f"Registry errors: {res.errors}")
        self.assertEqual(res.tier_counts["tier_a"], len(fetch.REQUIRED_TIER_A_IDS))
        self.assertEqual(res.tier_counts["tier_b"], len(fetch.REQUIRED_TIER_B_IDS))
        self.assertEqual(res.tier_counts["tier_c"], len(fetch.REQUIRED_TIER_C_IDS))

        data = fetch.load_registry(REAL_REGISTRY)
        by_id = fetch.index_sources(data)
        self.assertEqual(set(by_id) & fetch.REQUIRED_TIER_A_IDS, fetch.REQUIRED_TIER_A_IDS)
        self.assertEqual(set(by_id) & fetch.REQUIRED_TIER_B_IDS, fetch.REQUIRED_TIER_B_IDS)
        self.assertEqual(set(by_id) & fetch.REQUIRED_TIER_C_IDS, fetch.REQUIRED_TIER_C_IDS)

        for sid, src in by_id.items():
            self.assertIs(src["trust_remote_code"], False, msg=f"{sid} must keep trust_remote_code=false")

        self.assertFalse(by_id["tab"]["eval_only"])
        self.assertFalse(by_id["nerel"]["eval_only"])
        self.assertTrue(by_id["factrueval_2016"]["eval_only"])
        self.assertFalse(by_id["creddata"]["eval_only"])
        self.assertTrue(by_id["hivetrace_pii_bench"]["eval_only"])
        self.assertEqual(by_id["hivetrace_pii_bench"]["origin"], "valid_synthetic")
        self.assertEqual(by_id["doclaynet"]["pin"], "DocLayNet_extra.zip")
        self.assertTrue(by_id["spamassassin"]["fp_mib_excluded"])
        self.assertFalse(by_id["code_search_net_mit"]["allow_as_injection_host"])
        self.assertFalse(by_id["oss_tarballs"]["allow_as_injection_host"])
        self.assertNotIn("pii.full_name", by_id["bigcode_pii"]["schema_scope"])
        self.assertIn("us.full_name", by_id["bigcode_pii"]["schema_scope"])
        self.assertIn("ru.full_name", by_id["bigcode_pii"]["schema_scope"])
        self.assertIn("PERSON", by_id["nerel"]["schema_scope"])
        self.assertIn("ORGANIZATION", by_id["nerel"]["schema_scope"])

    def test_rejects_trust_remote_code_true_in_registry(self) -> None:
        data = copy.deepcopy(fetch.load_registry(REAL_REGISTRY))
        data["sources"][0]["trust_remote_code"] = True
        res = fetch.validate_registry_data(data)
        self.assertFalse(res.ok)
        self.assertTrue(any("trust_remote_code" in err for err in res.errors))

    def test_rejects_banned_llm_and_spanless_sources(self) -> None:
        base_data = fetch.load_registry(REAL_REGISTRY)
        banned_cases = [
            ("ai4privacy", "https://huggingface.co/datasets/ai4privacy/pii-masking-200k"),
            ("gretel_pii", "https://huggingface.co/datasets/gretelai/gretel-pii-masking-en-v1"),
            ("nemotron", "https://huggingface.co/datasets/nvidia/Nemotron-PII"),
            ("redmadrobot", "https://huggingface.co/datasets/redmadrobot-rnd/pii_benchmark"),
            ("wolframko", "https://huggingface.co/datasets/wolframko/russian-pii-66k"),
            ("redacbench", "https://github.com/example/RedacBench"),
            ("enron_raw", "https://www.cs.cmu.edu/~enron/"),
            ("kaggle_essays", "https://www.kaggle.com/competitions/pii-detection-removal-from-educational-data"),
        ]
        for bad_id, bad_url in banned_cases:
            data = copy.deepcopy(base_data)
            data["sources"].append(
                {
                    "id": bad_id,
                    "name": bad_id,
                    "tier": "tier_a",
                    "provenance_tier": "tier_a",
                    "license": "MIT",
                    "eval_only": True,
                    "origin": "llm_synthetic",
                    "url": bad_url,
                    "pin": "main",
                    "commit": "main",
                    "sha256": "",
                    "snapshot_date": "2025-01-01",
                    "trust_remote_code": False,
                    "schema_scope": ["pii.email"],
                }
            )
            res = fetch.validate_registry_data(data)
            self.assertFalse(res.ok, msg=f"Banned source {bad_id} was not rejected!")
            self.assertTrue(
                any("rejected_sources" in err for err in res.errors),
                msg=f"Expected rejected_sources error for {bad_id}, got: {res.errors}",
            )


class FirewallAndCliTests(unittest.TestCase):
    def test_cli_help_and_validate_registry_exit_zero(self) -> None:
        for flag in ("--help", "--validate-registry", "--list"):
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "datasets" / "fetch.py"), flag],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"{flag} stderr: {proc.stderr}")

    def test_tier_b_blocked_without_allow_restricted_and_allowed_with_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            for tier_b_id in ("secretbench", "bigcode_pii", "the_stack_smol", "loghub", "cluener2020", "rurebus", "wikipedia"):
                with self.assertRaises(fetch.RestrictedTierError):
                    fetch.fetch_source(tier_b_id, cache_dir=cache_dir, allow_restricted=False, dry_run=True)

            # CLI without --allow-restricted must fail != 0
            proc_deny = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "datasets" / "fetch.py"),
                    "--source",
                    "bigcode_pii",
                    "--cache-dir",
                    str(cache_dir),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_deny.returncode, 0)
            self.assertIn("allow-restricted", proc_deny.stderr)

            proc_deny_tier = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "datasets" / "fetch.py"),
                    "--tier",
                    "b",
                    "--cache-dir",
                    str(cache_dir),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_deny_tier.returncode, 0)

            # API & CLI with --allow-restricted succeed in dry_run and target .cache/tier_b/
            res = fetch.fetch_source("bigcode_pii", cache_dir=cache_dir, allow_restricted=True, dry_run=True)
            self.assertEqual(res["status"], "dry_run_ok")
            self.assertTrue(res["restricted_acknowledged"])
            self.assertEqual(Path(res["cache_target"]), (cache_dir / "tier_b" / "bigcode_pii").resolve())

            proc_allow = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "datasets" / "fetch.py"),
                    "--source",
                    "bigcode_pii",
                    "--allow-restricted",
                    "--cache-dir",
                    str(cache_dir),
                    "--dry-run",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_allow.returncode, 0, msg=proc_allow.stderr)
            parsed = json.loads(proc_allow.stdout)
            self.assertEqual(parsed[0]["provenance_tier"], "tier_b")
            self.assertTrue(parsed[0]["restricted_acknowledged"])

    def test_trust_remote_code_true_is_hard_banned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            with self.assertRaises(fetch.SecurityPolicyError):
                fetch.fetch_source("tab", cache_dir=cache_dir, trust_remote_code=True, dry_run=True)
            with self.assertRaises(fetch.SecurityPolicyError):
                fetch.load_hf_dataset_safe("hivetrace/pii-bench", trust_remote_code=True)

            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "datasets" / "fetch.py"),
                    "--source",
                    "tab",
                    "--trust-remote-code",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("trust_remote_code", proc.stderr)

    def test_cache_target_blocks_repo_root_and_untracked_subdirs(self) -> None:
        sources = fetch.index_sources(fetch.load_registry(REAL_REGISTRY))
        for forbidden in (
            REPO_ROOT,
            REPO_ROOT / ".git",
            REPO_ROOT / "untracked_downloads",
            REPO_ROOT / "splits",
            REPO_ROOT / "documents",
            REPO_ROOT / "generators",
            REPO_ROOT / "tools",
            REPO_ROOT / "datasets",
            REPO_ROOT / "tests",
        ):
            with self.assertRaises(fetch.SecurityPolicyError, msg=f"Should reject {forbidden}"):
                fetch.resolve_cache_target(sources["tab"], forbidden)

        # Allowed: REPO_ROOT/.cache and subdirs inside it, or external tmp paths
        self.assertEqual(
            fetch.resolve_cache_target(sources["tab"], REPO_ROOT / ".cache"),
            (REPO_ROOT / ".cache" / "tier_a" / "tab").resolve(),
        )
        self.assertEqual(
            fetch.resolve_cache_target(sources["tab"], REPO_ROOT / ".cache" / "custom"),
            (REPO_ROOT / ".cache" / "custom" / "tier_a" / "tab").resolve(),
        )

    def test_load_hf_dataset_safe_avoids_local_datasets_shadowing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_site = Path(tmp) / "site_packages"
            fake_pkg = fake_site / "datasets"
            fake_pkg.mkdir(parents=True)
            (fake_pkg / "__init__.py").write_text(
                "CALLS = []\n"
                "def load_dataset(name, **kwargs):\n"
                "    CALLS.append((name, kwargs))\n"
                "    return {'train': [{'id': '1'}]}\n",
                encoding="utf-8",
            )
            orig_local_datasets = sys.modules["datasets"]
            with mock.patch.object(sys, "path", [str(REPO_ROOT), *sys.path, str(fake_site)]):
                res = fetch.load_hf_dataset_safe(
                    "hivetrace/pii-bench",
                    trust_remote_code=False,
                    revision="main",
                    cache_dir=Path(tmp) / "hf_cache",
                )
            self.assertEqual(res, {"train": [{"id": "1"}]})
            self.assertIs(sys.modules["datasets"], orig_local_datasets)

    def test_streaming_download_and_pin_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            payload_bytes = b"chunk1-" * 100 + b"chunk2-" * 100
            expected_digest = hashlib.sha256(payload_bytes).hexdigest()

            class _ChunkedResp(io.BytesIO):
                def __init__(self, data: bytes) -> None:
                    super().__init__(data)
                    self.read_calls: list[int | None] = []

                def read(self, size: int | None = -1) -> bytes:  # type: ignore[override]
                    self.read_calls.append(size)
                    return super().read(size)

                def __enter__(self) -> "_ChunkedResp":
                    return self

                def __exit__(self, *args: object) -> None:
                    self.close()

            resp1 = _ChunkedResp(payload_bytes)
            dest = tmp_path / "out.bin"
            with mock.patch("urllib.request.urlopen", return_value=resp1):
                digest = fetch._download_with_urllib(
                    "https://example.org/data.bin",
                    dest,
                    expected_sha256=expected_digest,
                )
            self.assertEqual(digest, expected_digest)
            self.assertEqual(dest.read_bytes(), payload_bytes)
            self.assertTrue(all(c == fetch._DOWNLOAD_CHUNK_BYTES for c in resp1.read_calls))

            # Mismatch removes temp file and never creates dest_bad
            dest_bad = tmp_path / "bad.bin"
            resp2 = _ChunkedResp(payload_bytes)
            with mock.patch("urllib.request.urlopen", return_value=resp2):
                with self.assertRaises(fetch.SecurityPolicyError):
                    fetch._download_with_urllib(
                        "https://example.org/data.bin",
                        dest_bad,
                        expected_sha256="0" * 64,
                    )
            self.assertFalse(dest_bad.exists())

            # Verify github_tarball uses /archive/{ref}.tar.gz (supports SHA/tag), and sec_edgar fetches secondary_urls
            seen_urls: list[str] = []

            def _fake_download(url: str, dest_p: Path, **kwargs: object) -> str:
                seen_urls.append(url)
                dest_p.parent.mkdir(parents=True, exist_ok=True)
                dest_p.write_bytes(b"ok")
                return hashlib.sha256(b"ok").hexdigest()

            with mock.patch.object(fetch, "_download_with_urllib", side_effect=_fake_download):
                fetch.fetch_source("tab", cache_dir=tmp_path / "c1")
                sec_res = fetch.fetch_source(
                    "sec_edgar",
                    cache_dir=tmp_path / "c2",
                    sec_user_agent="angryscan-benchmarks/0.2 contact@example.org",
                )
            self.assertIn("https://github.com/NorskRegnesentral/text-anonymization-benchmark/archive/master.tar.gz", seen_urls)
            self.assertTrue(any("submissions.zip" in u for u in seen_urls))
            self.assertTrue(any("companyfacts.zip" in u for u in seen_urls))
            self.assertEqual(len(sec_res["files"]), 2)

    def test_cli_preflight_and_runtime_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            # Multi-source with a Tier B source must reject BEFORE fetching Tier A source
            with mock.patch.object(fetch, "fetch_source") as mock_fetch:
                err_buf = io.StringIO()
                with mock.patch.object(sys, "stderr", err_buf):
                    rc = fetch.main(
                        [
                            "--source",
                            "tab",
                            "--source",
                            "bigcode_pii",
                            "--cache-dir",
                            str(cache_dir),
                        ]
                    )
                self.assertNotEqual(rc, 0)
                mock_fetch.assert_not_called()

            # Missing optional venv package (RuntimeError) returns exit code != 0 without traceback
            err_buf2 = io.StringIO()
            with mock.patch.object(fetch, "fetch_source", side_effect=RuntimeError("Optional package 'datasets' missing")):
                with mock.patch.object(sys, "stderr", err_buf2):
                    rc2 = fetch.main(["--source", "hivetrace_pii_bench", "--cache-dir", str(cache_dir)])
            self.assertNotEqual(rc2, 0)
            self.assertIn("Optional package", err_buf2.getvalue())

    def test_sec_edgar_requires_user_agent_and_rate_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            with mock.patch.dict("os.environ", {}, clear=True):
                with self.assertRaises(fetch.SecurityPolicyError):
                    fetch.fetch_source("sec_edgar", cache_dir=cache_dir, sec_user_agent="   ", dry_run=True)

            res = fetch.fetch_source(
                "sec_edgar",
                cache_dir=cache_dir,
                sec_user_agent="angryscan-benchmarks/0.2 contact@example.org",
                dry_run=True,
            )
            self.assertEqual(res["sec_rate_limit_rps"], 10.0)

        # Rate limiter enforces >= 0.1s spacing for 10 req/s
        fake_now = [100.0]
        sleeps: list[float] = []

        def _clock() -> float:
            return fake_now[0]

        def _sleep(dt: float) -> None:
            sleeps.append(dt)
            fake_now[0] += dt

        limiter = fetch.SecRateLimiter(max_rps=10.0, clock=_clock, sleeper=_sleep)
        self.assertEqual(limiter.acquire(), 0.0)
        fake_now[0] += 0.02  # only 20ms elapsed
        slept = limiter.acquire()
        self.assertAlmostEqual(slept, 0.08, places=6)
        self.assertEqual(len(sleeps), 1)
        with self.assertRaises(ValueError):
            fetch.SecRateLimiter(max_rps=11.0)

    def test_tier_c_local_corpus_offline_zero_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corpus_dir = Path(tmp) / "byod"
            corpus_dir.mkdir()
            (corpus_dir / "sample.txt").write_text("synthetic sample", encoding="utf-8")

            with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network must not be called")):
                res = fetch.fetch_source("local_corpus", local_corpus=corpus_dir)

            self.assertEqual(res["status"], "ready_offline")
            self.assertEqual(res["provenance_tier"], "tier_c")
            self.assertTrue(res["eval_only"])
            self.assertEqual(res["network_calls"], 0)
            self.assertEqual(res["file_count"], 1)


class OffsetAndAdapterTests(unittest.TestCase):
    def test_char_span_to_utf8_bytes_cyrillic_cjk_emoji_and_bounds(self) -> None:
        # Cyrillic (2 bytes/char), CJK (3 bytes/char), emoji (4 bytes/char), ASCII (1 byte/char)
        text = "АБ😀中Z"
        # Offsets: 'А'=[0,2), 'Б'=[2,4), '😀'=[4,8), '中'=[8,11), 'Z'=[11,12)
        self.assertEqual(adapters.char_span_to_utf8_bytes(text, 0, 1), (0, 2))
        self.assertEqual(adapters.char_span_to_utf8_bytes(text, 2, 3), (4, 8))
        self.assertEqual(adapters.char_span_to_utf8_bytes(text, 1, 4), (2, 11))
        self.assertEqual(adapters.char_span_to_utf8_bytes(text, 0, 5), (0, 12))

        raw = text.encode("utf-8")
        for s in range(len(text)):
            for e in range(s + 1, len(text) + 1):
                bs, be = adapters.char_span_to_utf8_bytes(text, s, e)
                self.assertEqual(raw[bs:be].decode("utf-8"), text[s:e])

        # Boundary / invalid cases
        with self.assertRaises(ValueError):
            adapters.char_span_to_utf8_bytes(text, -1, 2)
        with self.assertRaises(ValueError):
            adapters.char_span_to_utf8_bytes(text, 2, 2)
        with self.assertRaises(ValueError):
            adapters.char_span_to_utf8_bytes(text, 3, 2)
        with self.assertRaises(ValueError):
            adapters.char_span_to_utf8_bytes(text, 0, len(text) + 1)
        with self.assertRaises(ValueError):
            adapters.char_span_to_utf8_bytes("", 0, 0)
        with self.assertRaises(TypeError):
            adapters.char_span_to_utf8_bytes(text, True, 2)  # type: ignore[arg-type]

    def test_tab_excludes_no_mask_and_converts_offsets(self) -> None:
        text = "Case №1: John Doe met Alice at Strasbourg."
        c_john_s = text.index("John Doe")
        c_john_e = c_john_s + len("John Doe")
        c_alice_s = text.index("Alice")
        c_alice_e = c_alice_s + len("Alice")
        c_stras_s = text.index("Strasbourg")
        c_stras_e = c_stras_s + len("Strasbourg")

        tab_doc = {
            "doc_id": "echr_001",
            "case_id": "case_42",
            "text": text,
            "annotations": {
                "ann1": {
                    "entity_mentions": [
                        {
                            "start_offset": c_john_s,
                            "end_offset": c_john_e,
                            "entity_type": "PERSON",
                            "identifier_type": "DIRECT",
                        },
                        {
                            "start_offset": c_alice_s,
                            "end_offset": c_alice_e,
                            "entity_type": "PERSON",
                            "identifier_type": "NO_MASK",
                        },
                        {
                            "start_offset": c_stras_s,
                            "end_offset": c_stras_e,
                            "entity_type": "ORG",
                            "identifier_type": "QUASI",
                        },
                    ]
                },
                "ann2": {
                    "entity_mentions": [
                        {
                            # Same span marked QUASI by second annotator -> must deduplicate cleanly
                            "start": c_john_s,
                            "end": c_john_e,
                            "entity_type": "PERSON",
                            "identifier_type": "QUASI",
                        }
                    ]
                },
            },
        }
        rec = adapters.normalize_tab_document(tab_doc, split="dev")
        self.assertEqual(rec["provenance_tier"], "tier_a")
        self.assertFalse(rec["eval_only"])
        self.assertEqual(rec["source_group_id"], "case_42")
        self.assertEqual(len(rec["spans"]), 2)
        values = [sp["value"] for sp in rec["spans"]]
        self.assertEqual(values, ["John Doe", "Strasbourg"])
        self.assertEqual(rec["spans"][0]["detector_key"], "us.full_name")
        self.assertIsNone(rec["spans"][1]["detector_key"])
        # Note '№' is 3 bytes in UTF-8, so byte offset > char offset
        raw = text.encode("utf-8")
        for sp in rec["spans"]:
            self.assertEqual(raw[sp["start"]:sp["end"]].decode("utf-8"), sp["value"])

    def test_nerel_factrueval_and_hivetrace_adapters(self) -> None:
        text = "Привет 😀 Иван Петров работает в Яндекс."
        raw = text.encode("utf-8")
        s_per = text.index("Иван Петров")
        e_per = s_per + len("Иван Петров")
        s_org = text.index("Яндекс")
        e_org = s_org + len("Яндекс")
        s_city = text.index("Привет")
        e_city = s_city + len("Привет")
        ann = (
            f"T1\tPERSON {s_per} {e_per}\tИван Петров\n"
            f"T2\tORGANIZATION {s_org} {e_org}\tЯндекс\n"
            f"T3\tDATE {s_city} {e_city}\tПривет\n"
            f"R1\tWORKS_AS Arg1:T1 Arg2:T2\n"
        )

        nerel_rec = adapters.normalize_nerel_document(doc_id="nerel_1", text=text, ann_text=ann, split="train")
        self.assertEqual(nerel_rec["provenance_tier"], "tier_a")
        self.assertFalse(nerel_rec["eval_only"])
        self.assertEqual(len(nerel_rec["spans"]), 3)
        self.assertEqual(nerel_rec["spans"][0]["detector_key"], "ru.full_name")
        self.assertEqual(nerel_rec["spans"][1]["detector_key"], "ru.legal_entity_name")
        self.assertIsNone(nerel_rec["spans"][2]["detector_key"])
        for sp in nerel_rec["spans"]:
            self.assertEqual(raw[sp["start"]:sp["end"]].decode("utf-8"), sp["value"])

        spans_txt = f"1 Person {s_per} {len('Иван Петров')} # Иван Петров\n"
        fr_rec = adapters.normalize_factrueval_document(doc_id="fr_1", text=text, spans_data=spans_txt, split="holdout")
        self.assertTrue(fr_rec["eval_only"])
        self.assertEqual(raw[fr_rec["spans"][0]["start"]:fr_rec["spans"][0]["end"]].decode("utf-8"), "Иван Петров")

        ht_rec = adapters.normalize_hivetrace_record(
            {
                "id": "ht_1",
                "text": text,
                "spans": [{"start": s_per, "end": e_per, "label": "ru.full_name", "detector_key": "ru.full_name"}],
            }
        )
        self.assertTrue(ht_rec["eval_only"])
        self.assertEqual(ht_rec["origin"], "valid_synthetic")
        self.assertEqual(raw[ht_rec["spans"][0]["start"]:ht_rec["spans"][0]["end"]].decode("utf-8"), "Иван Петров")

    def test_creddata_filters_permissive_licenses_and_tags_artifact_valid(self) -> None:
        valid_jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "42"})
        broken_jwt = "not.valid_base64!.sig"
        # Valid synthetic Luhn PAN (all digits synthetic) vs broken Luhn digit
        valid_pan = "4242424242424242"
        broken_pan = "4242424242424243"

        raw_records = [
            {
                "id": "c1",
                "repo_id": "org/mit_repo",
                "repo_license": "MIT",
                "text": f"token = '{valid_jwt}'",
                "char_start": 9,
                "char_end": 9 + len(valid_jwt),
                "category": "secret.jwt",
                "detector_key": "secret.jwt",
            },
            {
                "id": "c2",
                "repo_id": "org/apache_repo",
                "repo_license": "Apache-2.0",
                "text": f"token = '{broken_jwt}'",
                "char_start": 9,
                "char_end": 9 + len(broken_jwt),
                "category": "secret.jwt",
                "detector_key": "secret.jwt",
            },
            {
                "id": "c3",
                "repo_id": "org/bsd_repo",
                "repo_license": "BSD-3-Clause",
                "text": f"pan={valid_pan} bad={broken_pan}",
                "spans": [
                    {"start": 4, "end": 4 + len(valid_pan), "label": "card.pan", "detector_key": "card.pan"},
                    {
                        "start": 4 + len(valid_pan) + 5,
                        "end": 4 + len(valid_pan) + 5 + len(broken_pan),
                        "label": "card.pan",
                        "detector_key": "card.pan",
                    },
                ],
            },
            {
                "id": "c4",
                "repo_id": "org/gpl_repo",
                "repo_license": "GPL-3.0",
                "text": f"token = '{valid_jwt}'",
                "char_start": 9,
                "char_end": 9 + len(valid_jwt),
                "category": "secret.jwt",
            },
            {
                "id": "c5",
                "repo_id": "org/lgpl_repo",
                "repo_license": "LGPL-2.1",
                "text": f"token = '{valid_jwt}'",
                "char_start": 9,
                "char_end": 9 + len(valid_jwt),
                "category": "secret.jwt",
            },
            {
                "id": "c6",
                "repo_id": "org/unknown_repo",
                "repo_license": "unknown",
                "text": f"token = '{valid_jwt}'",
                "char_start": 9,
                "char_end": 9 + len(valid_jwt),
                "category": "secret.jwt",
            },
        ]

        normalized = adapters.normalize_creddata_records(raw_records)
        kept_ids = [r["doc_id"] for r in normalized]
        self.assertEqual(kept_ids, ["c1", "c2", "c3"])
        self.assertTrue(normalized[0]["spans"][0]["artifact_valid"])
        self.assertFalse(normalized[1]["spans"][0]["artifact_valid"])
        self.assertTrue(normalized[2]["spans"][0]["artifact_valid"])
        self.assertFalse(normalized[2]["spans"][1]["artifact_valid"])
        self.assertEqual(normalized[0]["origin"], "real_code_regex_obfuscated")
        self.assertFalse(normalized[0]["eval_only"])

    def test_check_artifact_valid_lei_and_iban(self) -> None:
        # Compute valid ISO 17442 LEI check digits synthetically
        body18 = "5493001KJTIIGC8Y1R"
        num_str = "".join(str(ord(c) - 55) if c.isalpha() else c for c in (body18 + "00"))
        chk = 98 - (int(num_str) % 97)
        valid_lei = f"{body18}{chk:02d}"
        broken_lei = f"{body18}{(chk + 1) % 97:02d}"
        self.assertTrue(adapters.check_artifact_valid("finance.lei", valid_lei))
        self.assertFalse(adapters.check_artifact_valid("finance.lei", broken_lei))

        valid_iban = "DE89370400440532013000"
        broken_iban = "DE88370400440532013000"
        self.assertTrue(adapters.check_artifact_valid("finance.iban", valid_iban))
        self.assertFalse(adapters.check_artifact_valid("finance.iban", broken_iban))

    def test_ru_ul_only_filter_drops_ip_fl_and_12digit_inn(self) -> None:
        records = [
            {"inn": "7707083893", "ogrn": "1027700132195", "entity_type": "ЮЛ", "name": "ПАО СБЕРБАНК"},
            {"inn": "7736207543", "ogrn": "1027700229193", "name": "ООО РОМАШКА"},
            {"inn": "770708389312", "ogrnip": "304770000000001", "entity_type": "ИП", "name": "ИП Иванов И.И."},
            {"inn": "770708389312", "name": "Иванов Иван"},
            {"inn": "7707083893", "entity_type": "ФЛ", "name": "Физлицо"},
            {"inn": "7707083893", "name": "Индивидуальный предприниматель Петров П.П."},
            {"ogrn": "304770000000001", "name": "ОГРНИП в поле ogrn"},
        ]
        filtered = adapters.filter_ru_ul_records(records)
        self.assertEqual(len(filtered), 2)
        self.assertEqual([r["inn"] for r in filtered], ["7707083893", "7736207543"])

    def test_ru_opendata_xml_passport_and_tls_strictness(self) -> None:
        xml_sample = """<?xml version="1.0" encoding="UTF-8"?>
        <meta>
          <identifier>7701537808-FBDRL</identifier>
          <title>Реестр лицензий на осуществление образовательной деятельности</title>
          <creator>Рособрнадзор</creator>
          <modified>2025-02-10</modified>
          <data>
            <dataversion>
              <source>https://obrnadzor.gov.ru/opendata/7701537808-FBDRL/data-20250101.csv</source>
              <created>20250101</created>
            </dataversion>
            <dataversion>
              <source>https://obrnadzor.gov.ru/opendata/7701537808-FBDRL/data-20250210.csv</source>
              <created>20250210</created>
            </dataversion>
          </data>
        </meta>
        """
        info = adapters.parse_ru_opendata_passport(xml_sample)
        self.assertEqual(info.identifier, "7701537808-FBDRL")
        self.assertEqual(info.creator, "Рособрнадзор")
        self.assertEqual(
            info.data_url,
            "https://obrnadzor.gov.ru/opendata/7701537808-FBDRL/data-20250210.csv",
        )

        # UTF-8 BOM (str & bytes) and windows-1251 XML passport support
        bom_str = "\ufeff" + xml_sample
        self.assertEqual(adapters.parse_ru_opendata_passport(bom_str).identifier, "7701537808-FBDRL")
        bom_bytes = b"\xef\xbb\xbf" + xml_sample.encode("utf-8")
        self.assertEqual(adapters.parse_ru_opendata_passport(bom_bytes).identifier, "7701537808-FBDRL")
        cp1251_xml = xml_sample.replace('encoding="UTF-8"', 'encoding="windows-1251"').encode("cp1251")
        cp1251_info = adapters.parse_ru_opendata_passport(cp1251_xml)
        self.assertEqual(cp1251_info.creator, "Рособрнадзор")

        # Path validation for --ru-ca-bundle
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            missing = tmp_path / "missing_ca.pem"
            with self.assertRaises(FileNotFoundError):
                fetch.build_ru_ssl_context(missing)
            with self.assertRaises(ValueError):
                fetch.build_ru_ssl_context(tmp_path)

            bundle = tmp_path / "ru_ca.pem"
            bundle.write_text("dummy-pem", encoding="utf-8")
            fake_ctx = mock.MagicMock(spec=ssl.SSLContext)
            fake_ctx.verify_mode = ssl.CERT_REQUIRED
            fake_ctx.check_hostname = True
            with mock.patch("ssl.create_default_context", return_value=fake_ctx) as mock_ctx:
                ctx = fetch.build_ru_ssl_context(bundle)
                mock_ctx.assert_called_once_with(cafile=str(bundle.resolve()))
                self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
                self.assertTrue(ctx.check_hostname)

            # Real default context never uses CERT_NONE
            real_ctx = fetch.build_ru_ssl_context(None)
            self.assertEqual(real_ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(real_ctx.check_hostname)

            # Verify SSLCertVerificationError yields managed skip (never verify=False retry)
            with mock.patch("urllib.request.urlopen", side_effect=ssl.SSLCertVerificationError("missing RU CA")):
                skip_res = fetch.fetch_source("fns_opendata_ul", cache_dir=tmp_path / "cache")
            self.assertEqual(skip_res["status"], "skipped_missing_ru_ca")
            self.assertEqual(skip_res["source_id"], "fns_opendata_ul")

            # Verify fetch_ru_opendata_with_tls checks expected sha256 on data payload
            class _Resp(io.BytesIO):
                def __enter__(self) -> "_Resp":
                    return self

                def __exit__(self, *args: object) -> None:
                    self.close()

            ru_source = {
                "id": "fns_opendata_ul",
                "provenance_tier": "tier_a",
                "eval_only": True,
                "url": "https://www.nalog.gov.ru/opendata/passport.xml",
                "sha256": "f" * 64,
            }
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=[_Resp(cp1251_xml), _Resp(b"actual-data")],
            ):
                with self.assertRaises(fetch.SecurityPolicyError):
                    fetch.fetch_ru_opendata_with_tls(ru_source, cache_dir=tmp_path / "cache_sha")
            self.assertFalse((tmp_path / "cache_sha" / "tier_a" / "fns_opendata_ul" / "data_payload").exists())


if __name__ == "__main__":
    unittest.main()
