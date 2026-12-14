"""Unit tests for deterministic benchmark generators and check_splits validation."""

from __future__ import annotations

import base64
import hashlib
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "generators") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "generators"))

from _synth import (  # noqa: E402
    ALL_103_DETECTORS,
    BIP39_WORDS,
    CARD_BINS,
    RU_FIRST_NAMES_M,
    _B58_BTC,
    _B58_XRP,
    _BECH32_CHARSET,
    _bech32_polymod,
    _cashaddr_polymod,
    _crc16_xmodem,
    _is_inn10_valid,
    _is_npi_valid,
    _is_okpo_valid,
    gen_card_pan,
    gen_cn_rin,
    gen_crypto_bip39,
    gen_crypto_wallet,
    gen_finance_iban,
    gen_finance_lei,
    gen_pii_vin,
    gen_ru_inn_10,
    gen_ru_inn_12,
    gen_ru_ogrn,
    gen_ru_ogrnip,
    gen_ru_okpo_8,
    gen_ru_okpo_10,
    gen_ru_oms,
    gen_ru_snils,
    gen_us_dod_id,
    gen_us_npi,
    gen_us_rtn,
    gen_value,
    utf8_span,
)
from check_splits import check_documents, check_negative_noise, check_splits, run_checks  # noqa: E402
from gen_documents import FORMATS, write_documents  # noqa: E402
from gen_negative_noise import write_negative_noise  # noqa: E402
from gen_splits import write_splits  # noqa: E402


def _make_valid_splits(root: Path, detectors: set[str]) -> None:
    """Create a minimal valid 3-way split covering all detectors."""
    det_list = sorted(detectors)
    for split in ("train", "dev", "holdout"):
        sdir = root / "splits" / split
        sdir.mkdir(parents=True, exist_ok=True)
        rows = []
        for idx, det in enumerate(det_list):
            val = f"VAL-{split}-{idx:03d}"
            text = f"Префикс {split}: {val} конец"
            start, end = utf8_span(text, val)
            rows.append(
                {
                    "id": f"{split}_case_{idx:03d}",
                    "split": split,
                    "tags": ["tier1"] if idx == 0 else [],
                    "medium": "text",
                    "profile": "balanced",
                    "text": text,
                    "expected": [
                        {"detector_key": det, "value": val, "start": start, "end": end}
                    ],
                    "forbidden_detectors": [],
                }
            )
        # Also include a record case in each split
        rows.append(
            {
                "id": f"{split}_rec_001",
                "split": split,
                "tags": [],
                "medium": "record",
                "profile": "balanced",
                "fields": [{"name": "col_a", "value": f"REC-{split}-001"}],
                "expected": [
                    {
                        "detector_key": det_list[0],
                        "value": f"REC-{split}-001",
                        "field_index": 0,
                        "start": 0,
                        "end": len(f"REC-{split}-001".encode("utf-8")),
                    }
                ],
                "forbidden_detectors": [],
            }
        )
        (sdir / "cases.jsonl").write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
            encoding="utf-8",
        )


def _make_noise(root: Path, total_bytes: int) -> None:
    ndir = root / "negative_noise"
    ndir.mkdir(parents=True, exist_ok=True)
    chunk = "A" * 1024
    rows = []
    acc = 0
    idx = 0
    while acc < total_bytes:
        take = min(len(chunk), total_bytes - acc)
        txt = chunk[:take] if take >= 16 else "A" * 16
        rows.append(
            {
                "id": f"noise_{idx:05d}",
                "tags": ["negative_noise"],
                "medium": "text",
                "profile": "balanced",
                "text": txt,
                "expected": [],
            }
        )
        acc += len(txt.encode("utf-8"))
        idx += 1
    (ndir / "noise.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8"
    )


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


class CheckSplitsTests(unittest.TestCase):
    def test_valid_corpus_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            detectors = set(ALL_103_DETECTORS)
            _make_valid_splits(root, detectors)
            _make_noise(root, 5 * 1024 * 1024)
            ok, errors, stats = run_checks(root, packs_dir=None, packs_explicit=False)
            self.assertTrue(ok, f"Unexpected errors: {errors}")
            self.assertEqual(stats["detectors_expected"], 103)
            self.assertGreaterEqual(stats["negative_noise_bytes"], 5 * 1024 * 1024)

    def test_detects_id_text_and_fields_overlap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            detectors = set(ALL_103_DETECTORS)
            _make_valid_splits(root, detectors)
            _make_noise(root, 5 * 1024 * 1024)

            # Inject id, text, and normalized fields collisions between train and dev
            dev_path = root / "splits" / "dev" / "cases.jsonl"
            dev_rows = [json.loads(line) for line in dev_path.read_text(encoding="utf-8").splitlines() if line]

            # 1) ID collision
            dev_rows[0]["id"] = "train_case_000"
            # 2) Text collision with train_case_001
            train_rows = [
                json.loads(line)
                for line in (root / "splits" / "train" / "cases.jsonl").read_text(encoding="utf-8").splitlines()
                if line
            ]
            dev_rows[1]["text"] = train_rows[1]["text"]
            dev_rows[1]["expected"] = train_rows[1]["expected"]
            # 3) Normalized record fields collision (case/whitespace variation)
            dev_rows[-1]["fields"] = [{"name": " COL_A ", "value": " REC-train-001 "}]
            dev_rows[-1]["expected"] = [
                {
                    "detector_key": sorted(detectors)[0],
                    "value": " REC-train-001 ",
                    "field_index": 0,
                    "start": 0,
                    "end": len(" REC-train-001 ".encode("utf-8")),
                }
            ]

            dev_path.write_text(
                "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in dev_rows),
                encoding="utf-8",
            )
            errors = check_splits(root, detectors)
            joined = "\n".join(errors)
            self.assertIn("duplicate case id", joined)
            self.assertIn("text overlap", joined)
            self.assertIn("record fields overlap", joined)

    def test_detects_negative_noise_below_5_mib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_noise(root, 1024 * 1024)  # 1 MiB < 5 MiB
            errors, total_bytes = check_negative_noise(root)
            self.assertEqual(total_bytes, 1024 * 1024)
            self.assertTrue(any("5 MiB" in e for e in errors), f"Expected <5 MiB error, got {errors}")

    def test_detects_broken_byte_spans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            detectors = set(ALL_103_DETECTORS)
            _make_valid_splits(root, detectors)
            train_path = root / "splits" / "train" / "cases.jsonl"
            rows = [json.loads(line) for line in train_path.read_text(encoding="utf-8").splitlines() if line]
            # Break byte offset on multi-byte Cyrillic prefix
            rows[0]["expected"][0]["start"] += 1
            # Half-specified span on second row
            del rows[1]["expected"][0]["end"]
            # Boolean start/end and field_index must be rejected
            rows[2]["expected"][0]["start"] = False
            rows[2]["expected"][0]["end"] = True
            rows[-1]["expected"][0]["field_index"] = False
            train_path.write_text(
                "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                encoding="utf-8",
            )
            errors = check_splits(root, detectors)
            joined = "\n".join(errors)
            self.assertIn("span mismatch", joined)
            self.assertIn("must specify both integer 'start' and 'end'", joined)
            self.assertIn("invalid span start=False, end=True", joined)
            self.assertIn("invalid field_index=False", joined)

    def test_detects_non_empty_expected_in_negative_noise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_noise(root, 5 * 1024 * 1024)
            npath = root / "negative_noise" / "noise.jsonl"
            rows = [json.loads(line) for line in npath.read_text(encoding="utf-8").splitlines() if line]
            rows[0]["expected"] = [{"detector_key": "net.ipv4", "value": "10.0.0.1"}]
            npath.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            errors, _ = check_negative_noise(root)
            self.assertTrue(any("expected == []" in e for e in errors), f"Got errors: {errors}")

    def test_detects_documents_manifest_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_documents(root, docs_per_format=5)  # 70 files, valid initially
            mpath = root / "documents" / "manifest.jsonl"
            rows = [json.loads(line) for line in mpath.read_text(encoding="utf-8").splitlines() if line]

            # 1) Count mismatch on expected_counts_by_detector + missing format when dropping zip rows
            bad_rows = [r for r in rows if r["format"] != "zip"]  # 65 files, missing zip
            bad_rows[0]["expected_counts_by_detector"] = {"ru.inn.10": 99}
            mpath.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in bad_rows), encoding="utf-8")
            errors = check_documents(root)
            joined = "\n".join(errors)
            self.assertIn("missing formats: ['zip']", joined)
            self.assertIn("expected_counts_by_detector", joined)

            # 2) Count outside [60, 100]
            mpath.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows[:10]), encoding="utf-8")
            errors2 = check_documents(root)
            self.assertTrue(any("not in [60, 100]" in e for e in errors2), f"Got errors2: {errors2}")


class ChecksumGeneratorsTests(unittest.TestCase):
    def test_us_rtn_and_npi_and_dod_id(self) -> None:
        rng = random.Random(42)
        weights = (7, 3, 9, 7, 3, 9, 7, 3)
        for _ in range(100):
            rtn = gen_us_rtn(rng)
            self.assertEqual(len(rtn), 9)
            self.assertTrue(rtn.isdigit())
            self.assertEqual(sum(int(rtn[i]) * weights[i] for i in range(8)) % 10, int(rtn[8]))

            npi = gen_us_npi(rng)
            self.assertTrue(_is_npi_valid(npi))
            self.assertFalse(_is_inn10_valid(npi))
            self.assertFalse(_is_okpo_valid(npi))

            dod = gen_us_dod_id(rng)
            self.assertEqual(len(dod), 10)
            self.assertFalse(_is_inn10_valid(dod))
            self.assertFalse(_is_npi_valid(dod))
            self.assertFalse(_is_okpo_valid(dod))

    def test_ru_identifiers_and_security_affiliation(self) -> None:
        rng = random.Random(99)
        for _ in range(50):
            inn10 = gen_ru_inn_10(rng)
            self.assertTrue(_is_inn10_valid(inn10))
            self.assertFalse(_is_okpo_valid(inn10))
            self.assertFalse(_is_npi_valid(inn10))

            inn12 = gen_ru_inn_12(rng)
            self.assertEqual(len(inn12), 12)
            w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
            w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
            self.assertEqual(sum(int(inn12[i]) * w1[i] for i in range(10)) % 11 % 10, int(inn12[10]))
            self.assertEqual(sum(int(inn12[i]) * w2[i] for i in range(11)) % 11 % 10, int(inn12[11]))

            snils = gen_ru_snils(rng).replace("-", "").replace(" ", "")
            self.assertEqual(len(snils), 11)
            self.assertEqual(sum(int(snils[i]) * (9 - i) for i in range(9)) % 101 % 100, int(snils[9:11]))

            ogrn = gen_ru_ogrn(rng)
            self.assertEqual(int(ogrn[:12]) % 11 % 10, int(ogrn[12]))

            ogrnip = gen_ru_ogrnip(rng)
            self.assertEqual(int(ogrnip[:14]) % 13 % 10, int(ogrnip[14]))

            self.assertTrue(_is_okpo_valid(gen_ru_okpo_8(rng)))
            okpo10 = gen_ru_okpo_10(rng)
            self.assertTrue(_is_okpo_valid(okpo10))
            self.assertFalse(_is_inn10_valid(okpo10))

            oms = gen_ru_oms(rng)
            self.assertNotIn(oms[:4], CARD_BINS)
            self.assertEqual(sum((int(d) * 2 - 9 if int(d) * 2 > 9 else int(d) * 2) if i % 2 == 1 else int(d) for i, d in enumerate(reversed(oms))) % 10, 0)

            sec = gen_value(rng, "ru.security_affiliation")
            self.assertNotEqual(sec, "ФСБ России")
        self.assertNotIn("Геннадий", RU_FIRST_NAMES_M)

    def test_finance_global_cn_and_crypto_checksums(self) -> None:
        rng = random.Random(123)
        for _ in range(30):
            pan = gen_card_pan(rng, sep="")
            self.assertIn(pan[:4], CARD_BINS)
            self.assertEqual(sum((int(d) * 2 - 9 if int(d) * 2 > 9 else int(d) * 2) if i % 2 == 1 else int(d) for i, d in enumerate(reversed(pan))) % 10, 0)

            iban = gen_finance_iban(rng, spaced=False)
            rearr = iban[4:] + iban[:4]
            self.assertEqual(int("".join(str(ord(c) - 55) if c.isalpha() else c for c in rearr)) % 97, 1)

            lei = gen_finance_lei(rng)
            self.assertEqual(int("".join(str(ord(c) - 55) if c.isalpha() else c for c in lei)) % 97, 1)

            rin = gen_cn_rin(rng)
            w_rin = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
            self.assertEqual("10X98765432"[sum(int(rin[i]) * w_rin[i] for i in range(17)) % 11], rin[17])

            vin = gen_pii_vin(rng)
            trans = {"A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "H": 8, "J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9, "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9}
            w_vin = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)
            rem = sum((int(c) if c.isdigit() else trans[c]) * w_vin[i] for i, c in enumerate(vin)) % 11
            self.assertEqual(vin[8], "X" if rem == 10 else str(rem))

        # Crypto checksums
        words = gen_crypto_bip39(rng, 12).split()
        self.assertEqual(len(words), 12)
        bits = "".join(f"{BIP39_WORDS.index(w):011b}" for w in words)
        ent = int(bits[:128], 2).to_bytes(16, "big")
        self.assertEqual(hashlib.sha256(ent).digest()[0] >> 4, int(bits[128:], 2))

        for k, alpha in (("crypto.wallet.btc_base58", _B58_BTC), ("crypto.wallet.xrp", _B58_XRP)):
            addr = gen_crypto_wallet(rng, k)
            num = 0
            for ch in addr:
                num = num * 58 + alpha.index(ch)
            raw = num.to_bytes(25, "big")
            self.assertEqual(hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4], raw[-4:])

        for k in ("crypto.wallet.btc_bech32", "crypto.wallet.ltc_bech32", "crypto.wallet.terra"):
            b32 = gen_crypto_wallet(rng, k)
            hrp, data_s = b32.split("1", 1)
            hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
            data5 = [_BECH32_CHARSET.index(c) for c in data_s]
            self.assertEqual(_bech32_polymod(hrp_exp + data5), 1)

        bch = gen_crypto_wallet(rng, "crypto.wallet.bch")
        pfx_s, pay_s = bch.split(":", 1)
        pfx = [ord(c) & 0x1F for c in pfx_s] + [0]
        self.assertEqual(_cashaddr_polymod(pfx + [_BECH32_CHARSET.index(c) for c in pay_s]), 1)

        ton = gen_crypto_wallet(rng, "crypto.wallet.ton")
        ton_raw = base64.urlsafe_b64decode(ton)
        self.assertEqual(_crc16_xmodem(ton_raw[:34]), int.from_bytes(ton_raw[34:], "big"))


class GeneratorDeterminismTests(unittest.TestCase):
    def test_splits_generation_is_deterministic_and_passes_checks(self) -> None:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            r1, r2 = Path(d1), Path(d2)
            c1 = write_splits(r1)
            c2 = write_splits(r2)
            self.assertEqual(c1, c2)
            self.assertEqual(_snapshot_tree(r1), _snapshot_tree(r2))
            # Ratio roughly 50 / 25 / 25
            total = sum(c1.values())
            self.assertGreater(c1["train"] / total, 0.40)
            self.assertLess(c1["train"] / total, 0.60)

            errors = check_splits(r1, set(ALL_103_DETECTORS))
            self.assertEqual(errors, [], f"Generated splits failed check_splits: {errors}")

    def test_negative_noise_sample_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            r1, r2 = Path(d1), Path(d2)
            s1 = write_negative_noise(r1, per_file_bytes=4096)
            s2 = write_negative_noise(r2, per_file_bytes=4096)
            self.assertEqual(s1, s2)
            self.assertEqual(_snapshot_tree(r1), _snapshot_tree(r2))
            errors, total = check_negative_noise(r1, min_bytes=5 * 4096)
            self.assertEqual(errors, [])
            self.assertGreaterEqual(total, 5 * 4096)

    def test_documents_generation_is_byte_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            r1, r2 = Path(d1), Path(d2)
            m1 = write_documents(r1, docs_per_format=5)
            m2 = write_documents(r2, docs_per_format=5)
            self.assertEqual(len(m1), 5 * len(FORMATS))
            self.assertEqual(m1, m2)
            self.assertEqual(_snapshot_tree(r1), _snapshot_tree(r2))
            doc_errors = check_documents(r1)
            self.assertEqual(doc_errors, [], f"Generated documents failed checks: {doc_errors}")


if __name__ == "__main__":
    unittest.main()
