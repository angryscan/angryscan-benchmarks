"""Unit tests for Benchmark-First v2 synthetic generators (`generators/_synth_v2.py`)."""

from __future__ import annotations

import base64
import hashlib
import random
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "generators") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "generators"))

import _synth  # noqa: E402
from _synth import (  # noqa: E402
    ALL_103_DETECTORS,
    BIP39_WORDS,
    CARD_BINS,
    OMS_PREFIXES,
    _B58_BTC,
    _B58_XRP,
    _BECH32_CHARSET,
    _bech32_polymod,
    _cashaddr_polymod,
    _crc16_xmodem,
    _is_inn10_valid,
    _is_npi_valid,
    _is_okpo_valid,
)
from _synth_v2 import (  # noqa: E402
    ALL_DETECTORS,
    MORPHOLOGY_CASE_DETECTORS,
    RU_FIRST_NAMES_M,
    RU_HYPHENATED_LAST_NAMES_F,
    RU_HYPHENATED_LAST_NAMES_M,
    RU_LAST_NAMES_F,
    RU_LAST_NAMES_M,
    RU_SECURITY_AFFILIATIONS,
    RUSSIAN_CASES,
    SURFACE_STRATA,
    GeneratedValueV2,
    gen_card_pan_v2,
    gen_ru_inn_10_v2,
    gen_ru_okpo_10_v2,
    gen_ru_oms_v2,
    gen_us_dod_id_v2,
    gen_us_npi_v2,
    gen_value_v2,
    gen_value_with_meta_v2,
    split_password_combo,
    inflect_ru_first_name,
    inflect_ru_full_name,
    inflect_ru_last_name,
    inflect_ru_phrase,
    is_luhn_valid,
)


class SynthV2CoverageAndDeterminismTests(unittest.TestCase):
    def test_covers_all_103_detectors_and_all_4_surfaces(self) -> None:
        self.assertEqual(len(ALL_DETECTORS), 103)
        self.assertEqual(ALL_DETECTORS, ALL_103_DETECTORS)
        self.assertEqual(
            SURFACE_STRATA,
            (
                "surface:canonical",
                "surface:real_formats",
                "surface:nbsp_linebreak",
                "surface:morphology_cases",
            ),
        )

        for surface in SURFACE_STRATA:
            rng1 = random.Random(2026)
            rng2 = random.Random(2026)
            for det in ALL_103_DETECTORS:
                v1 = gen_value_v2(rng1, det, surface=surface)
                v2 = gen_value_v2(rng2, det, surface=surface)
                self.assertIsInstance(v1, str)
                self.assertTrue(len(v1) > 0, f"Empty output for {det} on {surface}")
                self.assertEqual(v1, v2, f"Non-deterministic output for {det} on {surface}")

    def test_metadata_api_and_validation_errors(self) -> None:
        rng = random.Random(77)
        meta = gen_value_with_meta_v2(rng, "ru.full_name", surface="surface:morphology_cases", case_name="ins")
        self.assertIsInstance(meta, GeneratedValueV2)
        self.assertEqual(meta.detector_key, "ru.full_name")
        self.assertEqual(meta.surface, "surface:morphology_cases")
        self.assertEqual(meta.case_name, "ins")
        self.assertTrue(meta.value)

        non_morph = gen_value_with_meta_v2(rng, "ru.inn.10", surface="surface:morphology_cases")
        self.assertIsNone(non_morph.case_name)
        self.assertTrue(_is_inn10_valid(non_morph.value))

        with self.assertRaises(ValueError):
            gen_value_v2(rng, "ru.inn.10", surface="surface:unknown")
        with self.assertRaises(KeyError):
            gen_value_v2(rng, "unknown.detector", surface="surface:canonical")
        with self.assertRaises(ValueError):
            gen_value_with_meta_v2(rng, "ru.full_name", surface="surface:morphology_cases", case_name="loc")
        with self.assertRaises(ValueError):
            gen_value_with_meta_v2(rng, "ru.full_name", surface="surface:canonical", case_name="gen")
        with self.assertRaises(ValueError):
            gen_value_with_meta_v2(rng, "ru.full_name", surface="surface:canonical", case_name="loc")


class SynthV2NoAntiCollisionsTests(unittest.TestCase):
    def test_us_npi_v2_preserves_natural_inn10_and_okpo10_collisions(self) -> None:
        rng = random.Random(101)
        samples = [gen_us_npi_v2(rng) for _ in range(500)]
        self.assertTrue(all(_is_npi_valid(s) for s in samples))
        self.assertTrue(
            any(_is_inn10_valid(s) for s in samples),
            "Expected natural us.npi ∩ ru.inn.10 collisions without anti-collision filtering",
        )
        self.assertTrue(
            any(_is_okpo_valid(s) for s in samples),
            "Expected natural us.npi ∩ ru.okpo.10 collisions without anti-collision filtering",
        )

    def test_ru_inn_10_v2_preserves_natural_npi_and_okpo10_collisions(self) -> None:
        rng = random.Random(202)
        samples = [gen_ru_inn_10_v2(rng) for _ in range(1000)]
        self.assertTrue(all(_is_inn10_valid(s) for s in samples))
        self.assertTrue(
            any(_is_okpo_valid(s) for s in samples),
            "Expected natural ru.inn.10 ∩ ru.okpo.10 collisions",
        )
        self.assertTrue(
            any(_is_npi_valid(s) for s in samples),
            "Expected natural ru.inn.10 ∩ us.npi collisions",
        )

    def test_ru_okpo_10_v2_preserves_natural_inn10_and_npi_collisions(self) -> None:
        rng = random.Random(303)
        samples = [gen_ru_okpo_10_v2(rng) for _ in range(1000)]
        self.assertTrue(all(_is_okpo_valid(s) for s in samples))
        self.assertTrue(any(_is_inn10_valid(s) for s in samples))
        self.assertTrue(any(_is_npi_valid(s) for s in samples))

    def test_us_dod_id_v2_preserves_natural_checksum_collisions(self) -> None:
        rng = random.Random(404)
        samples = [gen_us_dod_id_v2(rng) for _ in range(1000)]
        self.assertTrue(all(len(s) == 10 and s.isdigit() for s in samples))
        self.assertTrue(any(_is_inn10_valid(s) for s in samples))
        self.assertTrue(any(_is_okpo_valid(s) for s in samples))
        self.assertTrue(any(_is_npi_valid(s) for s in samples))

    def test_ru_oms_v2_and_card_pan_v2_preserve_luhn_and_bin_overlap(self) -> None:
        rng = random.Random(505)
        oms_samples = [gen_ru_oms_v2(rng, spaced=False) for _ in range(300)]
        self.assertTrue(all(len(s) == 16 and is_luhn_valid(s) for s in oms_samples))
        self.assertTrue(
            any(s[:4] in CARD_BINS for s in oms_samples),
            "Expected ru.oms v2 prefixes to naturally overlap CARD_BINS / card.pan",
        )

        pan_samples = [gen_card_pan_v2(rng, sep="") for _ in range(300)]
        self.assertTrue(all(len(s) == 16 and is_luhn_valid(s) for s in pan_samples))
        self.assertTrue(
            any(s[:4] in OMS_PREFIXES for s in pan_samples),
            "Expected card.pan v2 to allow BINs overlapping OMS_PREFIXES (e.g. 5029)",
        )

        rtn_samples = [gen_value_v2(rng, "us.rtn") for _ in range(200)]
        self.assertTrue(
            any(r[3:5] != "00" for r in rtn_samples),
            "Expected us.rtn v2 without forced '00' middle group",
        )


class SynthV2ChecksumsTests(unittest.TestCase):
    def test_all_checksummed_v2_generators_are_mathematically_valid(self) -> None:
        rng = random.Random(606)
        weights_rtn = (7, 3, 9, 7, 3, 9, 7, 3)
        for _ in range(50):
            inn10 = gen_value_v2(rng, "ru.inn.10")
            self.assertTrue(_is_inn10_valid(inn10))

            inn12 = gen_value_v2(rng, "ru.inn.12")
            w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
            w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
            self.assertEqual(sum(int(inn12[i]) * w1[i] for i in range(10)) % 11 % 10, int(inn12[10]))
            self.assertEqual(sum(int(inn12[i]) * w2[i] for i in range(11)) % 11 % 10, int(inn12[11]))

            snils = gen_value_v2(rng, "ru.snils").replace("-", "").replace(" ", "")
            self.assertEqual(sum(int(snils[i]) * (9 - i) for i in range(9)) % 101 % 100, int(snils[9:11]))

            ogrn = gen_value_v2(rng, "ru.ogrn")
            self.assertEqual(int(ogrn[:12]) % 11 % 10, int(ogrn[12]))

            ogrnip = gen_value_v2(rng, "ru.ogrnip")
            self.assertEqual(int(ogrnip[:14]) % 13 % 10, int(ogrnip[14]))

            self.assertTrue(_is_okpo_valid(gen_value_v2(rng, "ru.okpo.8")))
            self.assertTrue(_is_okpo_valid(gen_value_v2(rng, "ru.okpo.10")))
            self.assertTrue(is_luhn_valid(gen_value_v2(rng, "ru.oms")))
            self.assertTrue(is_luhn_valid(gen_value_v2(rng, "card.pan").replace(" ", "")))
            self.assertTrue(_is_npi_valid(gen_value_v2(rng, "us.npi")))

            rtn = gen_value_v2(rng, "us.rtn")
            self.assertEqual(len(rtn), 9)
            self.assertEqual(sum(int(rtn[i]) * weights_rtn[i] for i in range(8)) % 10, int(rtn[8]))

            iban = gen_value_v2(rng, "finance.iban").replace(" ", "")
            rearr = iban[4:] + iban[:4]
            self.assertEqual(int("".join(str(ord(c) - 55) if c.isalpha() else c for c in rearr)) % 97, 1)

            lei = gen_value_v2(rng, "finance.lei")
            self.assertEqual(int("".join(str(ord(c) - 55) if c.isalpha() else c for c in lei)) % 97, 1)

            rin = gen_value_v2(rng, "cn.rin")
            w_rin = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
            self.assertEqual("10X98765432"[sum(int(rin[i]) * w_rin[i] for i in range(17)) % 11], rin[17])

            vin = gen_value_v2(rng, "pii.vin")
            trans = {
                "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "H": 8,
                "J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9,
                "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9,
            }
            w_vin = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)
            rem = sum((int(c) if c.isdigit() else trans[c]) * w_vin[i] for i, c in enumerate(vin)) % 11
            self.assertEqual(vin[8], "X" if rem == 10 else str(rem))

            # surface:real_formats preserves mathematical checksums across alternate separators
            pan_rf = gen_value_v2(rng, "card.pan", surface="surface:real_formats").replace(" ", "").replace("-", "")
            self.assertEqual(len(pan_rf), 16)
            self.assertTrue(is_luhn_valid(pan_rf))

            iban_rf = gen_value_v2(rng, "finance.iban", surface="surface:real_formats").replace(" ", "").replace("-", "").upper()
            rearr_rf = iban_rf[4:] + iban_rf[:4]
            self.assertEqual(int("".join(str(ord(c) - 55) if c.isalpha() else c for c in rearr_rf)) % 97, 1)

            snils_rf = gen_value_v2(rng, "ru.snils", surface="surface:real_formats").replace("-", "").replace(" ", "")
            self.assertEqual(sum(int(snils_rf[i]) * (9 - i) for i in range(9)) % 101 % 100, int(snils_rf[9:11]))

            oms_rf = gen_value_v2(rng, "ru.oms", surface="surface:real_formats").replace("-", "").replace(" ", "")
            self.assertEqual(len(oms_rf), 16)
            self.assertTrue(is_luhn_valid(oms_rf))

        words24 = gen_value_v2(rng, "crypto.bip39_seed", surface="surface:real_formats").split()
        self.assertEqual(len(words24), 24)
        bits24 = "".join(f"{BIP39_WORDS.index(w):011b}" for w in words24)
        ent24 = int(bits24[:256], 2).to_bytes(32, "big")
        self.assertEqual(hashlib.sha256(ent24).digest()[0], int(bits24[256:], 2))

        # Crypto checksums via gen_value_v2
        words = gen_value_v2(rng, "crypto.bip39_seed").split()
        self.assertEqual(len(words), 12)
        bits = "".join(f"{BIP39_WORDS.index(w):011b}" for w in words)
        ent = int(bits[:128], 2).to_bytes(16, "big")
        self.assertEqual(hashlib.sha256(ent).digest()[0] >> 4, int(bits[128:], 2))

        for k, alpha in (("crypto.wallet.btc_base58", _B58_BTC), ("crypto.wallet.xrp", _B58_XRP)):
            addr = gen_value_v2(rng, k)
            num = 0
            for ch in addr:
                num = num * 58 + alpha.index(ch)
            raw = num.to_bytes(25, "big")
            self.assertEqual(hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4], raw[-4:])

        for k in ("crypto.wallet.btc_bech32", "crypto.wallet.ltc_bech32", "crypto.wallet.terra"):
            b32 = gen_value_v2(rng, k)
            hrp, data_s = b32.split("1", 1)
            hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
            data5 = [_BECH32_CHARSET.index(c) for c in data_s]
            self.assertEqual(_bech32_polymod(hrp_exp + data5), 1)

        bch = gen_value_v2(rng, "crypto.wallet.bch")
        pfx_s, pay_s = bch.split(":", 1)
        pfx = [ord(c) & 0x1F for c in pfx_s] + [0]
        self.assertEqual(_cashaddr_polymod(pfx + [_BECH32_CHARSET.index(c) for c in pay_s]), 1)

        ton = gen_value_v2(rng, "crypto.wallet.ton")
        ton_raw = base64.urlsafe_b64decode(ton)
        self.assertEqual(_crc16_xmodem(ton_raw[:34]), int.from_bytes(ton_raw[34:], "big"))


class SynthV2RestoredPoolsAndSurfacesTests(unittest.TestCase):
    def test_restored_pools_and_tier_s_untouched(self) -> None:
        self.assertIn("Геннадий", RU_FIRST_NAMES_M)
        self.assertIn("ФСБ России", RU_SECURITY_AFFILIATIONS)
        self.assertIn("Салтыков-Щедрин", RU_LAST_NAMES_M)
        self.assertIn("Мамин-Сибиряк", RU_LAST_NAMES_M)
        self.assertIn("Петров-Водкин", RU_LAST_NAMES_M)
        self.assertIn("Соколова-Михайлова", RU_LAST_NAMES_F)

        # Tier S (_synth.py) remains strictly untouched
        self.assertNotIn("Геннадий", _synth.RU_FIRST_NAMES_M)
        self.assertNotIn("Салтыков-Щедрин", _synth.RU_LAST_NAMES_M)

        rng = random.Random(707)
        names = [gen_value_v2(rng, "ru.full_name") for _ in range(800)]
        agencies = [gen_value_v2(rng, "ru.security_affiliation") for _ in range(100)]
        self.assertTrue(any("Геннадий" in n for n in names))
        self.assertTrue(any("-" in n for n in names))
        self.assertIn("ФСБ России", agencies)

    def test_surface_nbsp_linebreak_across_all_detectors(self) -> None:
        rng = random.Random(808)
        for det in ALL_103_DETECTORS:
            val = gen_value_v2(rng, det, surface="surface:nbsp_linebreak")
            self.assertTrue(
                any(ch in val for ch in ("\u00A0", "\u202F", "\n")),
                f"Expected NBSP/NNBSP/newline in {det} for surface:nbsp_linebreak, got {val!r}",
            )

        # Single-token secrets, hashes, wallets, and contiguous numeric IDs must only wrap with '\n'
        token_only_detectors = (
            "secret.aws_access_key",
            "secret.aws_secret_key",
            "secret.github_pat",
            "secret.gitlab_pat",
            "secret.openai_key",
            "secret.pypi_token",
            "secret.slack_token",
            "secret.stripe_key",
            "it.hash.sha256",
            "crypto.wallet.btc_base58",
            "crypto.wallet.eth",
            "ru.inn.10",
            "us.npi",
        )
        for det in token_only_detectors:
            for _ in range(25):
                val = gen_value_v2(rng, det, surface="surface:nbsp_linebreak")
                self.assertIn("\n", val, f"Expected newline wrap for {det}, got {val!r}")
                self.assertNotIn("\u00A0", val, f"Unexpected NBSP inside token {det}: {val!r}")
                self.assertNotIn("\u202F", val, f"Unexpected NNBSP inside token {det}: {val!r}")

    def test_surface_real_formats(self) -> None:
        rng = random.Random(909)
        phones = [gen_value_v2(rng, "ru.phone", surface="surface:real_formats") for _ in range(80)]
        self.assertTrue(any(p.startswith("+7") and "(" not in p and " " not in p for p in phones))
        self.assertTrue(any(p.startswith("8 (") for p in phones))
        self.assertTrue(any(p.startswith("+7 ") and "(" not in p for p in phones))

        passports = [gen_value_v2(rng, "ru.passport", surface="surface:real_formats") for _ in range(60)]
        self.assertTrue(any("№" in p and p[4] == " " for p in passports))
        self.assertTrue(any("№" not in p and p[2] == " " and p[5] == " " for p in passports))

        dates = [gen_value_v2(rng, "ru.birth_date", surface="surface:real_formats") for _ in range(80)]
        self.assertTrue(any("г.р." in d for d in dates))
        self.assertTrue(any("года" in d for d in dates))

        names = [gen_value_v2(rng, "ru.full_name", surface="surface:real_formats") for _ in range(80)]
        self.assertTrue(any(len(n.split()) == 2 and "." not in n for n in names))

        pans = [gen_value_v2(rng, "card.pan", surface="surface:real_formats") for _ in range(60)]
        self.assertTrue(any("-" in p for p in pans))
        self.assertTrue(any(" " not in p and "-" not in p for p in pans))

        ibans = [gen_value_v2(rng, "finance.iban", surface="surface:real_formats") for _ in range(60)]
        self.assertTrue(any("-" in i for i in ibans))
        self.assertTrue(any(" " not in i and "-" not in i for i in ibans))

        snils_list = [gen_value_v2(rng, "ru.snils", surface="surface:real_formats") for _ in range(60)]
        self.assertTrue(any(" " not in s and "-" not in s for s in snils_list))

    def test_surface_morphology_all_6_cases_and_hyphenated_surnames(self) -> None:
        self.assertEqual(len(RUSSIAN_CASES), 6)
        self.assertEqual(
            [inflect_ru_first_name("Геннадий", c, "m") for c in RUSSIAN_CASES],
            ["Геннадий", "Геннадия", "Геннадию", "Геннадия", "Геннадием", "Геннадии"],
        )
        self.assertEqual(
            [inflect_ru_last_name("Салтыков-Щедрин", c, "m") for c in RUSSIAN_CASES],
            [
                "Салтыков-Щедрин",
                "Салтыкова-Щедрина",
                "Салтыкову-Щедрину",
                "Салтыкова-Щедрина",
                "Салтыковым-Щедриным",
                "Салтыкове-Щедрине",
            ],
        )
        self.assertEqual(
            [inflect_ru_last_name("Соколова-Михайлова", c, "f") for c in RUSSIAN_CASES],
            [
                "Соколова-Михайлова",
                "Соколовой-Михайловой",
                "Соколовой-Михайловой",
                "Соколову-Михайлову",
                "Соколовой-Михайловой",
                "Соколовой-Михайловой",
            ],
        )
        self.assertEqual(
            [inflect_ru_last_name("Достоевский", c, "m") for c in RUSSIAN_CASES],
            [
                "Достоевский",
                "Достоевского",
                "Достоевскому",
                "Достоевского",
                "Достоевским",
                "Достоевском",
            ],
        )
        self.assertEqual(
            [inflect_ru_last_name("Толстой", c, "m") for c in RUSSIAN_CASES],
            ["Толстой", "Толстого", "Толстому", "Толстого", "Толстым", "Толстом"],
        )
        self.assertEqual(
            inflect_ru_full_name("Петров-Водкин", "Геннадий", "Сергеевич", "ins", gender="m"),
            "Петровым-Водкиным Геннадием Сергеевичем",
        )
        self.assertEqual(
            inflect_ru_phrase("Федеральная служба безопасности России", "dat"),
            "Федеральной службе безопасности России",
        )
        self.assertEqual(
            inflect_ru_phrase("Общество с ограниченной ответственностью «Вектор-Сервис»", "gen"),
            "Общества с ограниченной ответственностью «Вектор-Сервис»",
        )
        self.assertEqual(
            inflect_ru_phrase("старший лейтенант", "pre"),
            "старшем лейтенанте",
        )

        # Every morphological detector produces distinct forms across the 6 cases via gen_value_with_meta_v2
        for det in sorted(MORPHOLOGY_CASE_DETECTORS):
            seen_cases = set()
            outputs = set()
            for c in RUSSIAN_CASES:
                rng = random.Random(1234)
                meta = gen_value_with_meta_v2(rng, det, surface="surface:morphology_cases", case_name=c)
                self.assertEqual(meta.case_name, c)
                seen_cases.add(meta.case_name)
                outputs.add(meta.value)
                self.assertTrue(meta.value)
            self.assertEqual(seen_cases, set(RUSSIAN_CASES))
            self.assertGreaterEqual(len(outputs), 3, f"Expected inflected case variation for {det}")

        # Random selection covers all 6 cases and hyphenated surnames
        rng = random.Random(4242)
        cases_seen = set()
        hyphenated_seen = False
        for _ in range(150):
            meta = gen_value_with_meta_v2(rng, "ru.full_name", surface="surface:morphology_cases")
            cases_seen.add(meta.case_name)
            if "-" in meta.value:
                hyphenated_seen = True
        self.assertEqual(cases_seen, set(RUSSIAN_CASES))
        self.assertTrue(hyphenated_seen)
        self.assertTrue(all("-" in s for s in RU_HYPHENATED_LAST_NAMES_M + RU_HYPHENATED_LAST_NAMES_F))

    def test_auth_password_combo_semicolon_real_format_and_sub_stratum_classification(self) -> None:
        rng = random.Random(1030)
        combos = [gen_value_with_meta_v2(rng, "auth.password_combo", surface="surface:real_formats") for _ in range(20)]
        for c in combos:
            self.assertIn("@synth.example.org;", c.value)
            self.assertNotIn("|", c.value)
            self.assertIsNone(c.sub_stratum)
            email_part, pass_part = split_password_combo(c.value)
            self.assertTrue(email_part.endswith("@synth.example.org"))
            self.assertTrue(len(pass_part) >= 10)

        # Branch 4 (mid-token '\n') MUST be preserved and tagged "pdf_hard_wrap"
        for det in ("ru.inn.10", "secret.github_pat", "us.npi"):
            meta4 = gen_value_with_meta_v2(rng, det, surface="surface:nbsp_linebreak")
            self.assertIn("\n", meta4.value)
            self.assertEqual(meta4.sub_stratum, "pdf_hard_wrap")

        # Branch 1/2/3 (incl. auth.password_combo Branch 3 on '.') MUST be tagged "nbsp_separator"
        for det in ("ru.phone", "card.pan", "ru.birth_date", "auth.password_combo"):
            meta_sep = gen_value_with_meta_v2(rng, det, surface="surface:nbsp_linebreak")
            self.assertEqual(meta_sep.sub_stratum, "nbsp_separator", msg=f"det={det} val={meta_sep.value!r}")
            if det == "auth.password_combo":
                self.assertIn(".\n", meta_sep.value)
                email_part, pass_part = split_password_combo(meta_sep.value)
                self.assertIn("\n", email_part)
                self.assertNotIn("\n", pass_part)

        # Canonical / real_formats / morphology_cases have sub_stratum=None
        self.assertIsNone(gen_value_with_meta_v2(rng, "ru.inn.10", surface="surface:canonical").sub_stratum)
        self.assertIsNone(gen_value_with_meta_v2(rng, "ru.full_name", surface="surface:morphology_cases").sub_stratum)


if __name__ == "__main__":
    unittest.main()
