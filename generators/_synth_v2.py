"""Benchmark-First synthetic value generators (v2) across 4 surface strata.

Unlike frozen Tier S (`generators/_synth.py`), this module:
- Removes all checksum anti-collision filters so natural collisions
  (e.g. `us.npi` ∩ `ru.inn.10`, `ru.okpo.10` ∩ `ru.inn.10`, `ru.oms` ∩ `card.pan`)
  appear naturally.
- Restores real-world entity values avoided in Tier S (`"Геннадий"`, hyphenated
  Russian surnames, `"ФСБ России"`).
- Generates values across four surface strata (`SURFACE_STRATA`):
  `surface:canonical`, `surface:real_formats`, `surface:nbsp_linebreak`,
  and `surface:morphology_cases` (all 6 Russian grammatical cases).

Pure Python 3 standard library only, 100% synthetic and deterministic.
"""

from __future__ import annotations

import calendar
import random
from dataclasses import dataclass

try:
    from ._synth import (
        ALL_103_DETECTORS,
        OMS_PREFIXES,
        RU_FIRST_NAMES_F,
        RU_PATRONYMICS_F,
        RU_PATRONYMICS_M,
        TIER1_DETECTORS,
        US_FIRST_NAMES,
        US_LAST_NAMES,
        _high_entropy_token,
        _luhn_check_digit,
        _rand_chars,
        _rand_digits,
        gen_crypto_bip39,
        gen_crypto_wallet,
        gen_finance_iban,
        gen_ru_snils,
        utf8_span,
    )
    from ._synth import (
        RU_FIRST_NAMES_M as _TIER_S_RU_FIRST_NAMES_M,
        RU_LAST_NAMES_F as _TIER_S_RU_LAST_NAMES_F,
        RU_LAST_NAMES_M as _TIER_S_RU_LAST_NAMES_M,
        gen_value as _gen_tier_s_value,
    )
except ImportError:
    from _synth import (
        ALL_103_DETECTORS,
        OMS_PREFIXES,
        RU_FIRST_NAMES_F,
        RU_PATRONYMICS_F,
        RU_PATRONYMICS_M,
        TIER1_DETECTORS,
        US_FIRST_NAMES,
        US_LAST_NAMES,
        _high_entropy_token,
        _luhn_check_digit,
        _rand_chars,
        _rand_digits,
        gen_crypto_bip39,
        gen_crypto_wallet,
        gen_finance_iban,
        gen_ru_snils,
        utf8_span,
    )
    from _synth import (
        RU_FIRST_NAMES_M as _TIER_S_RU_FIRST_NAMES_M,
        RU_LAST_NAMES_F as _TIER_S_RU_LAST_NAMES_F,
        RU_LAST_NAMES_M as _TIER_S_RU_LAST_NAMES_M,
        gen_value as _gen_tier_s_value,
    )

ALL_DETECTORS: tuple[str, ...] = ALL_103_DETECTORS
_ALL_DETECTORS_SET: frozenset[str] = frozenset(ALL_103_DETECTORS)

__all__ = [
    "ALL_103_DETECTORS",
    "ALL_DETECTORS",
    "CARD_BINS_V2",
    "MORPHOLOGY_CASE_DETECTORS",
    "OMS_PREFIXES_V2",
    "RUSSIAN_CASES",
    "RUSSIAN_CASE_LABELS",
    "RU_FIRST_NAMES_F",
    "RU_FIRST_NAMES_M",
    "RU_HYPHENATED_LAST_NAMES_F",
    "RU_HYPHENATED_LAST_NAMES_M",
    "RU_LAST_NAMES_F",
    "RU_LAST_NAMES_M",
    "RU_PATRONYMICS_F",
    "RU_PATRONYMICS_M",
    "RU_SECURITY_AFFILIATIONS",
    "SURFACE_STRATA",
    "TIER1_DETECTORS",
    "GeneratedValueV2",
    "gen_card_pan_v2",
    "gen_ru_inn_10_v2",
    "gen_ru_okpo_10_v2",
    "gen_ru_oms_v2",
    "gen_us_dod_id_v2",
    "gen_us_npi_v2",
    "gen_us_rtn_v2",
    "gen_value_v2",
    "gen_value_with_meta_v2",
    "split_password_combo",
    "inflect_ru_first_name",
    "inflect_ru_full_name",
    "inflect_ru_last_name",
    "inflect_ru_patronymic",
    "inflect_ru_phrase",
    "is_luhn_valid",
    "utf8_span",
]

SURFACE_STRATA: tuple[str, ...] = (
    "surface:canonical",
    "surface:real_formats",
    "surface:nbsp_linebreak",
    "surface:morphology_cases",
)

RUSSIAN_CASES: tuple[str, ...] = ("nom", "gen", "dat", "acc", "ins", "pre")

RUSSIAN_CASE_LABELS: dict[str, str] = {
    "nom": "именительный",
    "gen": "родительный",
    "dat": "дательный",
    "acc": "винительный",
    "ins": "творительный",
    "pre": "предложный",
}

MORPHOLOGY_CASE_DETECTORS: frozenset[str] = frozenset(
    {
        "ru.full_name",
        "ru.military_rank",
        "ru.security_affiliation",
        "ru.legal_entity_name",
        "ru.education_level",
        "ru.identity_doc_type",
    }
)

# Restored names (including "Геннадий" and hyphenated Russian surnames).
RU_FIRST_NAMES_M: tuple[str, ...] = _TIER_S_RU_FIRST_NAMES_M + ("Геннадий",)

RU_HYPHENATED_LAST_NAMES_M: tuple[str, ...] = (
    "Салтыков-Щедрин",
    "Мамин-Сибиряк",
    "Петров-Водкин",
    "Соколов-Михайлов",
    "Орлов-Денисов",
    "Кузнецов-Смирнов",
    "Волков-Лебедев",
    "Новиков-Павлов",
)

RU_HYPHENATED_LAST_NAMES_F: tuple[str, ...] = (
    "Салтыкова-Щедрина",
    "Мамина-Сибиряк",
    "Петрова-Водкина",
    "Соколова-Михайлова",
    "Орлова-Денисова",
    "Кузнецова-Смирнова",
    "Волкова-Лебедева",
    "Новикова-Павлова",
)

RU_LAST_NAMES_M: tuple[str, ...] = _TIER_S_RU_LAST_NAMES_M + RU_HYPHENATED_LAST_NAMES_M
RU_LAST_NAMES_F: tuple[str, ...] = _TIER_S_RU_LAST_NAMES_F + RU_HYPHENATED_LAST_NAMES_F

# Restored security agencies / government bodies (including "ФСБ России").
RU_SECURITY_AFFILIATIONS: tuple[str, ...] = (
    "ФСБ России",
    "ФСБ РФ",
    "МВД России",
    "МВД РФ",
    "Министерство обороны России",
    "ФСО России",
    "ФСО РФ",
    "Росгвардия",
    "Следственный комитет России",
    "Федеральная служба безопасности России",
)

# Standard 16-digit Visa/MC/Mir/Maestro/Discover BINs without excluding OMS prefixes.
CARD_BINS_V2: tuple[str, ...] = (
    "2200", "2201", "2202", "2204", "2221",
    "4000", "4111", "4276", "4377", "4385", "4509", "4916",
    "5018", "5029", "5100", "5213", "5300", "5400", "5500",
    "6011", "6221", "6586",
)

# Natural 16-digit OMS prefixes including regional prefixes overlapping payment BINs.
OMS_PREFIXES_V2: tuple[str, ...] = OMS_PREFIXES + (
    "2200", "2202", "4000", "4111", "4276", "4509", "5100", "5213", "5300", "5400", "5500", "6586",
)

_RU_MONTHS_GEN: tuple[str, ...] = (
    "",
    "января", "февраля", "марта", "апреля", "мая", "июня",
    "июля", "августа", "сентября", "октября", "ноября", "декабря",
)

_RU_INN_REGIONS: tuple[str, ...] = (
    "10", "11", "16", "22", "23", "24", "50", "54", "63", "66", "77", "78",
)


@dataclass(frozen=True)
class GeneratedValueV2:
    """Synthetic value together with its surface stratum metadata."""

    value: str
    detector_key: str
    surface: str
    case_name: str | None = None
    sub_stratum: str | None = None


def split_password_combo(val: str) -> tuple[str, str]:
    """Split an `email[:;]password` combo into `(email_part, pass_part)`."""
    for sep in (":", ";"):
        if sep in val:
            email_part, pass_part = val.split(sep, 1)
            return email_part, pass_part
    raise ValueError(f"Expected ':' or ';' delimiter in auth.password_combo value: {val!r}")


def is_luhn_valid(digits: str) -> bool:
    """Return True if digits pass the Luhn mod-10 checksum."""
    if len(digits) < 2 or not digits.isascii() or not digits.isdigit():
        return False
    return _luhn_check_digit(digits[:-1]) == digits[-1]


# ---------------------------------------------------------------------------
# Anti-collision-free identifier generators (v2)
# ---------------------------------------------------------------------------


def gen_ru_inn_10_v2(rng: random.Random) -> str:
    """Generate a valid 10-digit RU INN without filtering OKPO-10 or US NPI collisions."""
    weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    region = rng.choice(_RU_INN_REGIONS)
    body = region + _rand_digits(rng, 7)
    chk = sum(int(body[i]) * weights[i] for i in range(9)) % 11 % 10
    return body + str(chk)


def gen_ru_okpo_10_v2(rng: random.Random) -> str:
    """Generate a valid 10-digit RU OKPO without filtering INN-10 or US NPI collisions."""
    while True:
        body = _rand_digits(rng, 9, first_nonzero=True)
        s = sum(int(body[i]) * (i + 1) for i in range(9)) % 11
        if s == 10:
            s = sum(int(body[i]) * (i + 3) for i in range(9)) % 11 % 10
        cand = body + str(s)
        if len(set(cand)) >= 4:
            return cand


def gen_us_npi_v2(rng: random.Random) -> str:
    """Generate a valid 10-digit US NPI without filtering INN-10 or OKPO-10 collisions."""
    body9 = rng.choice(["1", "2"]) + _rand_digits(rng, 8)
    return body9 + _luhn_check_digit("80840" + body9)


def gen_us_dod_id_v2(rng: random.Random) -> str:
    """Generate a 10-digit US DoD ID without filtering INN-10/NPI/OKPO-10 collisions."""
    return f"{rng.randint(10, 89)}{_rand_digits(rng, 8)}"


def gen_ru_oms_v2(rng: random.Random, spaced: bool = False) -> str:
    """Generate a valid 16-digit Luhn OMS policy without avoiding CARD_BINS."""
    prefix = rng.choice(OMS_PREFIXES_V2)
    body = prefix + _rand_digits(rng, 11)
    full = body + _luhn_check_digit(body)
    if spaced:
        return f"{full[0:4]} {full[4:8]} {full[8:12]} {full[12:16]}"
    return full


def gen_card_pan_v2(rng: random.Random, sep: str = " ") -> str:
    """Generate a standard 16-digit Luhn PAN (Visa/MC/Mir/Maestro/Discover)."""
    b = rng.choice(CARD_BINS_V2)
    body = b + _rand_digits(rng, 11)
    full = body + _luhn_check_digit(body)
    if sep:
        return sep.join((full[0:4], full[4:8], full[8:12], full[12:16]))
    return full


def gen_us_rtn_v2(rng: random.Random) -> str:
    """Generate a valid 9-digit US ABA RTN without forcing digits [3:5] == '00'."""
    pfx = rng.choice(
        ["01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "21", "26", "32", "61", "71", "80"]
    )
    body8 = pfx + _rand_digits(rng, 6)
    weights = (7, 3, 9, 7, 3, 9, 7, 3)
    chk = sum(int(body8[i]) * weights[i] for i in range(8)) % 10
    return body8 + str(chk)


# ---------------------------------------------------------------------------
# Russian 6-case declension helpers
# ---------------------------------------------------------------------------


def _validate_case(case: str) -> str:
    if case not in RUSSIAN_CASES:
        raise ValueError(f"Unsupported Russian grammatical case {case!r}; expected one of {RUSSIAN_CASES}")
    return case


def inflect_ru_first_name(name: str, case: str, gender: str = "m") -> str:
    """Decline a Russian given name into one of the 6 cases."""
    _validate_case(case)
    if case == "nom":
        return name

    if gender == "m":
        if name == "Павел":
            return {"gen": "Павла", "dat": "Павлу", "acc": "Павла", "ins": "Павлом", "pre": "Павле"}[case]
        if name == "Пётр":
            return {"gen": "Петра", "dat": "Петру", "acc": "Петра", "ins": "Петром", "pre": "Петре"}[case]
        if name == "Илья":
            return {"gen": "Ильи", "dat": "Илье", "acc": "Илью", "ins": "Ильёй", "pre": "Илье"}[case]
        if name == "Никита":
            return {"gen": "Никиты", "dat": "Никите", "acc": "Никиту", "ins": "Никитой", "pre": "Никите"}[case]
        if name.endswith("ий"):
            stem = name[:-2]
            return {
                "gen": f"{stem}ия",
                "dat": f"{stem}ию",
                "acc": f"{stem}ия",
                "ins": f"{stem}ием",
                "pre": f"{stem}ии",
            }[case]
        if name.endswith("й"):
            stem = name[:-1]
            return {
                "gen": f"{stem}я",
                "dat": f"{stem}ю",
                "acc": f"{stem}я",
                "ins": f"{stem}ем",
                "pre": f"{stem}е",
            }[case]
        if name.endswith("ь"):
            stem = name[:-1]
            return {
                "gen": f"{stem}я",
                "dat": f"{stem}ю",
                "acc": f"{stem}я",
                "ins": f"{stem}ем",
                "pre": f"{stem}е",
            }[case]
        return {
            "gen": f"{name}а",
            "dat": f"{name}у",
            "acc": f"{name}а",
            "ins": f"{name}ом",
            "pre": f"{name}е",
        }[case]

    # Feminine given names
    if name.endswith("ия"):
        stem = name[:-2]
        return {
            "gen": f"{stem}ии",
            "dat": f"{stem}ии",
            "acc": f"{stem}ию",
            "ins": f"{stem}ией",
            "pre": f"{stem}ии",
        }[case]
    if name.endswith("ья"):
        stem = name[:-2]
        return {
            "gen": f"{stem}ьи",
            "dat": f"{stem}ье",
            "acc": f"{stem}ью",
            "ins": f"{stem}ьей",
            "pre": f"{stem}ье",
        }[case]
    if name.endswith("а"):
        stem = name[:-1]
        gen_end = "и" if stem.endswith(("г", "к", "х", "ж", "ш", "ч", "щ")) else "ы"
        ins_end = "ей" if stem.endswith(("ж", "ш", "ч", "щ", "ц")) else "ой"
        return {
            "gen": f"{stem}{gen_end}",
            "dat": f"{stem}е",
            "acc": f"{stem}у",
            "ins": f"{stem}{ins_end}",
            "pre": f"{stem}е",
        }[case]
    return name


def inflect_ru_patronymic(patronymic: str, case: str, gender: str = "m") -> str:
    """Decline a Russian patronymic into one of the 6 cases."""
    _validate_case(case)
    if case == "nom":
        return patronymic
    if gender == "m":
        return {
            "gen": f"{patronymic}а",
            "dat": f"{patronymic}у",
            "acc": f"{patronymic}а",
            "ins": f"{patronymic}ем",
            "pre": f"{patronymic}е",
        }[case]
    if patronymic.endswith("а"):
        stem = patronymic[:-1]
        return {
            "gen": f"{stem}ы",
            "dat": f"{stem}е",
            "acc": f"{stem}у",
            "ins": f"{stem}ой",
            "pre": f"{stem}е",
        }[case]
    return patronymic


def _inflect_single_ru_last_name(part: str, case: str, gender: str) -> str:
    if case == "nom":
        return part
    if gender == "m":
        if part.endswith(("ов", "ёв", "ев", "ин", "ын")):
            return {
                "gen": f"{part}а",
                "dat": f"{part}у",
                "acc": f"{part}а",
                "ins": f"{part}ым",
                "pre": f"{part}е",
            }[case]
        if part.endswith(("ий", "ый", "ой")):
            stem = part[:-2]
            ins_end = "им" if stem.endswith(("г", "к", "х", "ж", "ш", "ч", "щ")) else "ым"
            return {
                "gen": f"{stem}ого",
                "dat": f"{stem}ому",
                "acc": f"{stem}ого",
                "ins": f"{stem}{ins_end}",
                "pre": f"{stem}ом",
            }[case]
        if part.endswith(("б", "в", "г", "д", "ж", "з", "к", "л", "м", "н", "п", "р", "с", "т", "ф", "х")):
            return {
                "gen": f"{part}а",
                "dat": f"{part}у",
                "acc": f"{part}а",
                "ins": f"{part}ом",
                "pre": f"{part}е",
            }[case]
        return part

    # Feminine single surname component
    if part.endswith(("ова", "ёва", "ева", "ина", "ына")):
        stem = part[:-1]
        return {
            "gen": f"{stem}ой",
            "dat": f"{stem}ой",
            "acc": f"{stem}у",
            "ins": f"{stem}ой",
            "pre": f"{stem}ой",
        }[case]
    if part.endswith(("ая", "яя")):
        stem = part[:-2]
        end = "ей" if part.endswith("яя") else "ой"
        acc_end = "юю" if part.endswith("яя") else "ую"
        return {
            "gen": f"{stem}{end}",
            "dat": f"{stem}{end}",
            "acc": f"{stem}{acc_end}",
            "ins": f"{stem}{end}",
            "pre": f"{stem}{end}",
        }[case]
    # Consonant-ending feminine surnames (e.g. Сибиряк in Мамина-Сибиряк) do not decline.
    return part


def inflect_ru_last_name(last_name: str, case: str, gender: str = "m") -> str:
    """Decline a Russian surname (regular or hyphenated) into one of the 6 cases."""
    _validate_case(case)
    if "-" in last_name:
        return "-".join(_inflect_single_ru_last_name(p, case, gender) for p in last_name.split("-"))
    return _inflect_single_ru_last_name(last_name, case, gender)


def inflect_ru_full_name(
    last: str,
    first: str,
    patronymic: str | None,
    case: str,
    gender: str = "m",
    two_words: bool = False,
) -> str:
    """Format and decline a Russian full name (3-word FIO or 2-word Name Surname)."""
    _validate_case(case)
    last_c = inflect_ru_last_name(last, case, gender)
    first_c = inflect_ru_first_name(first, case, gender)
    if two_words or patronymic is None:
        return f"{first_c} {last_c}"
    pat_c = inflect_ru_patronymic(patronymic, case, gender)
    return f"{last_c} {first_c} {pat_c}"


_RU_RANK_FORMS: dict[str, dict[str, str]] = {
    "подполковник": {
        "nom": "подполковник",
        "gen": "подполковника",
        "dat": "подполковнику",
        "acc": "подполковника",
        "ins": "подполковником",
        "pre": "подполковнике",
    },
    "майор": {
        "nom": "майор",
        "gen": "майора",
        "dat": "майору",
        "acc": "майора",
        "ins": "майором",
        "pre": "майоре",
    },
    "капитан 1-го ранга": {
        "nom": "капитан 1-го ранга",
        "gen": "капитана 1-го ранга",
        "dat": "капитану 1-го ранга",
        "acc": "капитана 1-го ранга",
        "ins": "капитаном 1-го ранга",
        "pre": "капитане 1-го ранга",
    },
    "генерал-майор": {
        "nom": "генерал-майор",
        "gen": "генерал-майора",
        "dat": "генерал-майору",
        "acc": "генерал-майора",
        "ins": "генерал-майором",
        "pre": "генерал-майоре",
    },
    "старший лейтенант": {
        "nom": "старший лейтенант",
        "gen": "старшего лейтенанта",
        "dat": "старшему лейтенанту",
        "acc": "старшего лейтенанта",
        "ins": "старшим лейтенантом",
        "pre": "старшем лейтенанте",
    },
    "полковник полиции": {
        "nom": "полковник полиции",
        "gen": "полковника полиции",
        "dat": "полковнику полиции",
        "acc": "полковника полиции",
        "ins": "полковником полиции",
        "pre": "полковнике полиции",
    },
}

_RU_AGENCY_FORMS: dict[str, dict[str, str]] = {
    "Федеральная служба безопасности России": {
        "nom": "Федеральная служба безопасности России",
        "gen": "Федеральной службы безопасности России",
        "dat": "Федеральной службе безопасности России",
        "acc": "Федеральную службу безопасности России",
        "ins": "Федеральной службой безопасности России",
        "pre": "Федеральной службе безопасности России",
    },
    "Управление ФСБ России": {
        "nom": "Управление ФСБ России",
        "gen": "Управления ФСБ России",
        "dat": "Управлению ФСБ России",
        "acc": "Управление ФСБ России",
        "ins": "Управлением ФСБ России",
        "pre": "Управлении ФСБ России",
    },
    "Министерство обороны России": {
        "nom": "Министерство обороны России",
        "gen": "Министерства обороны России",
        "dat": "Министерству обороны России",
        "acc": "Министерство обороны России",
        "ins": "Министерством обороны России",
        "pre": "Министерстве обороны России",
    },
    "Министерство внутренних дел России": {
        "nom": "Министерство внутренних дел России",
        "gen": "Министерства внутренних дел России",
        "dat": "Министерству внутренних дел России",
        "acc": "Министерство внутренних дел России",
        "ins": "Министерством внутренних дел России",
        "pre": "Министерстве внутренних дел России",
    },
    "Следственный комитет России": {
        "nom": "Следственный комитет России",
        "gen": "Следственного комитета России",
        "dat": "Следственному комитету России",
        "acc": "Следственный комитет России",
        "ins": "Следственным комитетом России",
        "pre": "Следственном комитете России",
    },
    "Росгвардия": {
        "nom": "Росгвардия",
        "gen": "Росгвардии",
        "dat": "Росгвардии",
        "acc": "Росгвардию",
        "ins": "Росгвардией",
        "pre": "Росгвардии",
    },
}

_RU_ORG_PREFIX_FORMS: tuple[dict[str, str], ...] = (
    {
        "nom": "Общество с ограниченной ответственностью",
        "gen": "Общества с ограниченной ответственностью",
        "dat": "Обществу с ограниченной ответственностью",
        "acc": "Общество с ограниченной ответственностью",
        "ins": "Обществом с ограниченной ответственностью",
        "pre": "Обществе с ограниченной ответственностью",
    },
    {
        "nom": "Акционерное общество",
        "gen": "Акционерного общества",
        "dat": "Акционерному обществу",
        "acc": "Акционерное общество",
        "ins": "Акционерным обществом",
        "pre": "Акционерном обществе",
    },
    {
        "nom": "Публичное акционерное общество",
        "gen": "Публичного акционерного общества",
        "dat": "Публичному акционерному обществу",
        "acc": "Публичное акционерное общество",
        "ins": "Публичным акционерным обществом",
        "pre": "Публичном акционерном обществе",
    },
    {
        "nom": "Федеральное государственное унитарное предприятие",
        "gen": "Федерального государственного унитарного предприятия",
        "dat": "Федеральному государственному унитарному предприятию",
        "acc": "Федеральное государственное унитарное предприятие",
        "ins": "Федеральным государственным унитарным предприятием",
        "pre": "Федеральном государственном унитарном предприятии",
    },
)

_RU_EDU_LEVEL_FORMS: dict[str, dict[str, str]] = {
    "высшее образование": {
        "nom": "высшее образование",
        "gen": "высшего образования",
        "dat": "высшему образованию",
        "acc": "высшее образование",
        "ins": "высшим образованием",
        "pre": "высшем образовании",
    },
    "магистратура": {
        "nom": "магистратура",
        "gen": "магистратуры",
        "dat": "магистратуре",
        "acc": "магистратуру",
        "ins": "магистратурой",
        "pre": "магистратуре",
    },
    "бакалавриат": {
        "nom": "бакалавриат",
        "gen": "бакалавриата",
        "dat": "бакалавриату",
        "acc": "бакалавриат",
        "ins": "бакалавриатом",
        "pre": "бакалавриате",
    },
    "специалитет": {
        "nom": "специалитет",
        "gen": "специалитета",
        "dat": "специалитету",
        "acc": "специалитет",
        "ins": "специалитетом",
        "pre": "специалитете",
    },
    "среднее профессиональное образование": {
        "nom": "среднее профессиональное образование",
        "gen": "среднего профессионального образования",
        "dat": "среднему профессиональному образованию",
        "acc": "среднее профессиональное образование",
        "ins": "средним профессиональным образованием",
        "pre": "среднем профессиональном образовании",
    },
}

_RU_DOC_TYPE_FORMS: dict[str, dict[str, str]] = {
    "паспорт гражданина РФ": {
        "nom": "паспорт гражданина РФ",
        "gen": "паспорта гражданина РФ",
        "dat": "паспорту гражданина РФ",
        "acc": "паспорт гражданина РФ",
        "ins": "паспортом гражданина РФ",
        "pre": "паспорте гражданина РФ",
    },
    "загранпаспорт": {
        "nom": "загранпаспорт",
        "gen": "загранпаспорта",
        "dat": "загранпаспорту",
        "acc": "загранпаспорт",
        "ins": "загранпаспортом",
        "pre": "загранпаспорте",
    },
    "свидетельство о рождении": {
        "nom": "свидетельство о рождении",
        "gen": "свидетельства о рождении",
        "dat": "свидетельству о рождении",
        "acc": "свидетельство о рождении",
        "ins": "свидетельством о рождении",
        "pre": "свидетельстве о рождении",
    },
    "вид на жительство": {
        "nom": "вид на жительство",
        "gen": "вида на жительство",
        "dat": "виду на жительство",
        "acc": "вид на жительство",
        "ins": "видом на жительство",
        "pre": "виде на жительство",
    },
    "военный билет": {
        "nom": "военный билет",
        "gen": "военного билета",
        "dat": "военному билету",
        "acc": "военный билет",
        "ins": "военным билетом",
        "pre": "военном билете",
    },
}

_ALL_PHRASE_FORMS: dict[str, dict[str, str]] = {
    **_RU_RANK_FORMS,
    **_RU_AGENCY_FORMS,
    **_RU_EDU_LEVEL_FORMS,
    **_RU_DOC_TYPE_FORMS,
}


def inflect_ru_phrase(phrase: str, case: str) -> str:
    """Decline a known Russian rank, agency, legal entity prefix, or doc/education phrase."""
    _validate_case(case)
    if phrase in _ALL_PHRASE_FORMS:
        return _ALL_PHRASE_FORMS[phrase][case]
    for forms in _RU_ORG_PREFIX_FORMS:
        nom = forms["nom"]
        if phrase == nom:
            return forms[case]
        if phrase.startswith(nom + " "):
            return forms[case] + phrase[len(nom):]
    return phrase


# ---------------------------------------------------------------------------
# Internal per-detector formatting across strata
# ---------------------------------------------------------------------------


def _gen_ru_date_parts(rng: random.Random, min_year: int, max_year: int) -> tuple[int, int, int]:
    y = rng.randint(min_year, max_year)
    m = rng.randint(1, 12)
    d = rng.randint(1, calendar.monthrange(y, m)[1])
    return d, m, y


def _gen_ru_legal_core(rng: random.Random) -> tuple[str, str]:
    name = rng.choice(["Вектор", "Север", "Волга", "Байкал", "Импульс", "Альянс", "Гранит", "Орбита"])
    suf = rng.choice(["Сервис", "Тех", "Логистик", "Энерго", "Строй", "Системы", "Групп"])
    return name, suf


_HYPHEN_NBSP_DETECTORS: frozenset[str] = frozenset(
    {"us.ssn", "us.ein", "us.itin", "us.nsn", "us.medicare_mbi"}
)


def _apply_nbsp_linebreak_with_sub_stratum(
    rng: random.Random, text: str, detector_key: str
) -> tuple[str, str]:
    """Insert realistic NBSP/NNBSP/newline breaks and classify sub_stratum (Branch 1/2/3 vs Branch 4)."""
    if "\n" in text and (" " in text or "\u00A0" in text):
        return text.replace(" ", rng.choice(["\u00A0", "\u202F"])), "nbsp_separator"
    if " " in text:
        parts = text.split(" ")
        if len(parts) >= 3:
            break_idx = rng.randint(1, len(parts) - 1)
            out: list[str] = []
            for idx, part in enumerate(parts):
                if idx > 0:
                    sep = "\n" if idx == break_idx else rng.choice(["\u00A0", "\u202F"])
                    out.append(sep)
                out.append(part)
            return "".join(out), "nbsp_separator"
        sep = rng.choice(["\u00A0", "\u202F", "\n"])
        return sep.join(parts), "nbsp_separator"
    for delim in (".", "-", ":", "/", "@"):
        if delim in text and len(text) >= 6:
            idx = text.find(delim, 1, len(text) - 1)
            if idx > 0:
                if delim == "-" and detector_key in _HYPHEN_NBSP_DETECTORS and rng.random() < 0.4:
                    return text[:idx] + "\u202F-\u202F" + text[idx + 1:], "nbsp_separator"
                return text[: idx + 1] + "\n" + text[idx + 1:], "nbsp_separator"
    # Branch 4: mid-token hard line wrap (preserved deliberately for pdf_hard_wrap diagnostics)
    if len(text) >= 2:
        cut = len(text) // 2
        return text[:cut] + "\n" + text[cut:], "pdf_hard_wrap"
    return text + "\n", "pdf_hard_wrap"


def _apply_nbsp_linebreak(rng: random.Random, text: str, detector_key: str) -> str:
    """Insert realistic NBSP/NNBSP/newline breaks without corrupting contiguous tokens."""
    wrapped, _ = _apply_nbsp_linebreak_with_sub_stratum(rng, text, detector_key)
    return wrapped


def _gen_canonical(rng: random.Random, detector_key: str) -> str:
    if detector_key == "card.pan":
        return gen_card_pan_v2(rng, sep=" ")
    if detector_key == "finance.iban":
        return gen_finance_iban(rng, spaced=True)
    if detector_key == "ru.full_name":
        if rng.random() < 0.5:
            return f"{rng.choice(RU_LAST_NAMES_M)} {rng.choice(RU_FIRST_NAMES_M)} {rng.choice(RU_PATRONYMICS_M)}"
        return f"{rng.choice(RU_LAST_NAMES_F)} {rng.choice(RU_FIRST_NAMES_F)} {rng.choice(RU_PATRONYMICS_F)}"
    if detector_key == "ru.inn.10":
        return gen_ru_inn_10_v2(rng)
    if detector_key == "ru.military_rank":
        return rng.choice(tuple(_RU_RANK_FORMS.keys()))
    if detector_key == "ru.okpo.10":
        return gen_ru_okpo_10_v2(rng)
    if detector_key == "ru.oms":
        return gen_ru_oms_v2(rng, spaced=False)
    if detector_key == "ru.security_affiliation":
        return rng.choice(RU_SECURITY_AFFILIATIONS)
    if detector_key == "ru.state_reg_contract":
        return f"242{gen_ru_inn_10_v2(rng)}770701001000100{rng.randint(10000000, 99999999)}"
    if detector_key == "us.dod_id":
        return gen_us_dod_id_v2(rng)
    if detector_key == "us.npi":
        return gen_us_npi_v2(rng)
    if detector_key == "us.rtn":
        return gen_us_rtn_v2(rng)

    return _gen_tier_s_value(rng, detector_key)


def _gen_real_format(rng: random.Random, detector_key: str) -> str:
    if detector_key == "ru.phone":
        code = rng.choice(["999", "916", "926", "903", "985", "495", "812", "343"])
        p1, p2, p3 = rng.randint(200, 999), rng.randint(10, 99), rng.randint(10, 99)
        return rng.choice([
            f"+7{code}{p1}{p2}{p3}",
            f"8 ({code}) {p1}-{p2}-{p3}",
            f"+7 {code} {p1} {p2} {p3}",
            f"8{code}{p1}{p2}{p3}",
            f"8-{code}-{p1}-{p2}-{p3}",
        ])
    if detector_key == "us.phone":
        area = rng.choice(["212", "312", "415", "512", "650", "713", "818"])
        ex, line = rng.randint(200, 999), rng.randint(1000, 9999)
        return rng.choice([
            f"({area}) {ex}-{line}",
            f"{area}-{ex}-{line}",
            f"{area}.{ex}.{line}",
            f"+1{area}{ex}{line}",
        ])
    if detector_key == "ru.passport":
        s1 = f"{rng.randint(10, 92):02d}"
        s2 = f"{rng.randint(10, 25):02d}"
        num = f"{rng.randint(100000, 999999)}"
        return rng.choice([
            f"{s1}{s2} № {num}",
            f"{s1} {s2} {num}",
            f"{s1} {s2} № {num}",
            f"{s1}{s2} {num}",
        ])
    if detector_key == "ru.birth_date":
        d, m, y = _gen_ru_date_parts(rng, 1955, 2003)
        return rng.choice([
            f"{d:02d}.{m:02d}.{y:04d} г.р.",
            f"{d} {_RU_MONTHS_GEN[m]} {y:04d} года",
            f"{d} {_RU_MONTHS_GEN[m]} {y:04d} г.",
            f"{y:04d}-{m:02d}-{d:02d}",
            f"{d:02d}/{m:02d}/{y:04d}",
        ])
    if detector_key == "ru.death_date":
        d, m, y = _gen_ru_date_parts(rng, 2005, 2024)
        return rng.choice([
            f"{d:02d}.{m:02d}.{y:04d} г.",
            f"{d} {_RU_MONTHS_GEN[m]} {y:04d} года",
            f"{d} {_RU_MONTHS_GEN[m]} {y:04d} г.",
            f"{y:04d}-{m:02d}-{d:02d}",
        ])
    if detector_key == "ru.full_name":
        male = rng.random() < 0.5
        if male:
            last = rng.choice(RU_LAST_NAMES_M)
            first = rng.choice(RU_FIRST_NAMES_M)
            pat = rng.choice(RU_PATRONYMICS_M)
        else:
            last = rng.choice(RU_LAST_NAMES_F)
            first = rng.choice(RU_FIRST_NAMES_F)
            pat = rng.choice(RU_PATRONYMICS_F)
        return rng.choice([
            f"{first} {last}",
            f"{first} {last}",
            f"{last} {first[0]}.{pat[0]}.",
            f"{first[0]}.{pat[0]}. {last}",
            f"{first} {pat} {last}",
        ])
    if detector_key == "us.full_name":
        first, last = rng.choice(US_FIRST_NAMES), rng.choice(US_LAST_NAMES)
        mid = rng.choice("ABCDEFGHJKLMNPRSTW")
        return rng.choice([f"{last}, {first}", f"{first} {mid}. {last}", f"{first} {last}"])
    if detector_key == "card.pan":
        return gen_card_pan_v2(rng, sep=rng.choice(["-", "", " "]))
    if detector_key == "finance.iban":
        raw = gen_finance_iban(rng, spaced=False)
        mode = rng.choice(["spaced", "compact", "dashed", "lower"])
        if mode == "spaced":
            return " ".join(raw[i:i + 4] for i in range(0, len(raw), 4))
        if mode == "dashed":
            return "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))
        if mode == "lower":
            return raw.lower()
        return raw
    if detector_key == "ru.snils":
        raw = gen_ru_snils(rng, formatted=False)
        return rng.choice([
            f"{raw[0:3]}-{raw[3:6]}-{raw[6:9]} {raw[9:11]}",
            f"{raw[0:3]}-{raw[3:6]}-{raw[6:9]}-{raw[9:11]}",
            f"{raw[0:3]} {raw[3:6]} {raw[6:9]} {raw[9:11]}",
            raw,
        ])
    if detector_key == "ru.oms":
        raw = gen_ru_oms_v2(rng, spaced=False)
        return rng.choice([
            raw,
            f"{raw[0:4]} {raw[4:8]} {raw[8:12]} {raw[12:16]}",
            f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}",
        ])
    if detector_key == "ru.driver_license":
        reg = rng.choice(["77", "78", "50", "66", "54"])
        ser = rng.choice(["АА", "ВВ", "ЕЕ", "12", "45"])
        num = rng.randint(100000, 999999)
        return rng.choice([f"{reg}{ser}{num}", f"{reg} {ser} {num}", f"{reg} {ser} № {num}"])
    if detector_key == "ru.vehicle_reg":
        lets = "АВЕКМНОРСТУХ"
        c1, c2, c3 = rng.choice(lets), rng.choice(lets), rng.choice(lets)
        num = rng.randint(101, 998)
        reg = rng.choice(["77", "97", "177", "777", "78", "50"])
        return rng.choice([f"{c1} {num} {c2}{c3} {reg}", f"{c1}{num}{c2}{c3}{reg}".lower()])
    if detector_key == "ru.osago":
        ser = rng.choice(["ХХХ", "ЕЕЕ", "ККК", "МММ"])
        num = rng.randint(1000000000, 9999999999)
        return rng.choice([f"{ser}{num}", f"{ser}-{num}", f"{ser} № {num}"])
    if detector_key == "ru.military_id":
        ser = rng.choice(["АБ", "ВГ", "КМ", "НП"])
        num = rng.randint(1000000, 9999999)
        return rng.choice([f"{ser} {num}", f"{ser} №{num}"])
    if detector_key == "ru.certificate_zags":
        rom = rng.choice(["II", "III", "IV", "V"])
        let = rng.choice(["АБ", "ВГ", "МЮ", "ИК"])
        num = rng.randint(100000, 999999)
        return rng.choice([f"{rom}-{let} №{num}", f"{rom}-{let} {num}", f"{rom} {let} № {num}"])
    if detector_key == "ru.residence_permit":
        ser = rng.choice(["82", "83", "84", "85"])
        num = rng.randint(1000000, 9999999)
        return rng.choice([f"{ser} {num}", f"{ser} №{num}"])
    if detector_key == "ru.bank_account":
        cur = rng.choice(["810", "643", "840"])
        tail = _rand_digits(rng, 12)
        return rng.choice([f"40817 {cur} {tail[0]} {tail[1:5]} {tail[5:]}", f"40817{cur}{tail}"])
    if detector_key == "ru.bank_account_le":
        cur = rng.choice(["810", "643", "840"])
        tail = _rand_digits(rng, 12)
        return rng.choice([f"40702 {cur} {tail[0]} {tail[1:5]} {tail[5:]}", f"40702{cur}{tail}"])
    if detector_key == "ru.sberbook":
        d1, d2 = rng.randint(0, 9), rng.randint(1000000, 9999999)
        return f"42301810{d1}0000{d2}"
    if detector_key == "ru.address":
        city = rng.choice(["Москва", "Санкт-Петербург", "Казань", "Екатеринбург"])
        street = rng.choice(["Тверская", "Ленина", "Пушкина", "Мира"])
        house, flat = rng.randint(1, 140), rng.randint(1, 250)
        return rng.choice([
            f"{city}, ул. {street}, {house}, кв. {flat}",
            f"Россия, г. {city}, {street} ул., д. {house}-{flat}",
        ])
    if detector_key == "ru.legal_entity_name":
        name, suf = _gen_ru_legal_core(rng)
        return rng.choice([
            f'ООО "{name}-{suf}"',
            f"Общество с ограниченной ответственностью «{name}-{suf}»",
            f'АО "{name}-{suf}"',
        ])
    if detector_key == "ru.security_affiliation":
        return rng.choice([
            "ФСБ России",
            "Федеральная служба безопасности Российской Федерации",
            "МВД России",
            "Минобороны России",
            "ФСО России",
            "Росгвардия",
        ])
    if detector_key == "ru.military_rank":
        return rng.choice(["ст. лейтенант", "капитан 1 ранга", "гвардии майор", "подполковник полиции"])
    if detector_key == "ru.marital_status":
        return rng.choice(["не женат", "не замужем", "в браке не состоит", "разведён", "разведена"])
    if detector_key == "us.ssn":
        area = rng.choice([rng.randint(101, 665), rng.randint(667, 899)])
        g2, g3 = rng.randint(10, 99), rng.randint(1000, 9999)
        return rng.choice([f"{area:03d} {g2:02d} {g3:04d}", f"{area:03d}{g2:02d}{g3:04d}"])
    if detector_key == "us.ein":
        pfx = rng.choice(["12", "24", "36", "47", "58", "62", "74"])
        return f"{pfx}{rng.randint(1000000, 9999999)}"
    if detector_key == "us.itin":
        mid = rng.choice(["52", "63", "74", "83", "91"])
        return f"9{rng.randint(10, 98)} {mid} {rng.randint(1000, 9999)}"
    if detector_key == "us.medicare_mbi":
        return _gen_canonical(rng, detector_key).replace("-", "")
    if detector_key == "us.nsn":
        return _gen_canonical(rng, detector_key).replace("-", rng.choice(["", " "]))
    if detector_key == "us.address":
        st = rng.choice(["Main Street", "Oak Avenue", "Maple Boulevard", "Cedar Road"])
        city, state, z = rng.choice([("Austin", "TX", "78701"), ("Seattle", "WA", "98101"), ("Denver", "CO", "80202")])
        return f"{rng.randint(101, 9899)} {st}, Apt {rng.randint(1, 99)}, {city}, {state} {z}-{rng.randint(1000, 9999)}"
    if detector_key == "pii.geo_coords":
        lat = round(rng.uniform(-65.0, 68.0), 4)
        lon = round(rng.uniform(-140.0, 150.0), 4)
        ns = "N" if lat >= 0 else "S"
        ew = "E" if lon >= 0 else "W"
        return rng.choice([f"{lat:.4f},{lon:.4f}", f"{abs(lat):.4f}° {ns}, {abs(lon):.4f}° {ew}"])
    if detector_key == "pii.social_user_id":
        handle = f"synth_{_rand_chars(rng, 'abcdefghjkmnpqrstuvwxyz', 5)}_{rng.randint(10, 99)}"
        return rng.choice([f"https://t.me/{handle}", f"https://vk.com/id{rng.randint(100000, 9999999)}", f"@{handle}"])
    if detector_key == "pii.email":
        first = rng.choice(["Ivan", "Elena", "Dmitry", "Olga", "Alex"])
        last = rng.choice(["Petrov", "Ivanova", "Smirnov", "Clark"])
        return f"{first}.{last}+work{rng.randint(1, 99)}@Corp-Mail.Example.Org"
    if detector_key.startswith("it.hash."):
        return _gen_canonical(rng, detector_key).upper()
    if detector_key == "crypto.wallet.bch":
        addr = gen_crypto_wallet(rng, detector_key)
        return addr.split(":", 1)[1] if rng.random() < 0.5 else addr
    if detector_key == "crypto.wallet.eth":
        return gen_crypto_wallet(rng, detector_key).lower()
    if detector_key == "crypto.bip39_seed":
        return gen_crypto_bip39(rng, 24)
    if detector_key == "auth.password_combo":
        return f"acct{rng.randint(100, 999)}@synth.example.org;{_high_entropy_token(rng, 10)}!{rng.randint(1, 9)}"
    if detector_key == "secret.dsn_uri":
        pw = _high_entropy_token(rng, 14)
        return f"postgresql://svc_app:{pw}@db.internal:5432/core?sslmode=require"
    if detector_key == "secret.stripe_key":
        return f"{rng.choice(['sk_live_', 'rk_live_'])}{_high_entropy_token(rng, 28)}"
    if detector_key == "secret.slack_token":
        return f"{rng.choice(['xoxb', 'xoxp'])}-{rng.randint(100000000000, 999999999999)}-{rng.randint(100000000000, 999999999999)}-{_high_entropy_token(rng, 24)}"

    return _gen_canonical(rng, detector_key)


def _gen_morphology_case(
    rng: random.Random,
    detector_key: str,
    case_name: str,
) -> tuple[str, str | None]:
    _validate_case(case_name)

    if detector_key == "ru.full_name":
        male = rng.random() < 0.5
        if male:
            last = rng.choice(RU_LAST_NAMES_M)
            first = rng.choice(RU_FIRST_NAMES_M)
            pat = rng.choice(RU_PATRONYMICS_M)
            gender = "m"
        else:
            last = rng.choice(RU_LAST_NAMES_F)
            first = rng.choice(RU_FIRST_NAMES_F)
            pat = rng.choice(RU_PATRONYMICS_F)
            gender = "f"
        two_words = rng.random() < 0.35
        return inflect_ru_full_name(last, first, pat, case_name, gender=gender, two_words=two_words), case_name

    if detector_key == "ru.military_rank":
        base = rng.choice(tuple(_RU_RANK_FORMS.keys()))
        return inflect_ru_phrase(base, case_name), case_name

    if detector_key == "ru.security_affiliation":
        base = rng.choice(tuple(_RU_AGENCY_FORMS.keys()))
        return inflect_ru_phrase(base, case_name), case_name

    if detector_key == "ru.legal_entity_name":
        prefix_forms = rng.choice(_RU_ORG_PREFIX_FORMS)
        name, suf = _gen_ru_legal_core(rng)
        return f"{prefix_forms[case_name]} «{name}-{suf}»", case_name

    if detector_key == "ru.education_level":
        base = rng.choice(tuple(_RU_EDU_LEVEL_FORMS.keys()))
        return inflect_ru_phrase(base, case_name), case_name

    if detector_key == "ru.identity_doc_type":
        base = rng.choice(tuple(_RU_DOC_TYPE_FORMS.keys()))
        return inflect_ru_phrase(base, case_name), case_name

    return _gen_canonical(rng, detector_key), None


def gen_value_with_meta_v2(
    rng: random.Random,
    detector_key: str,
    surface: str = "surface:canonical",
    case_name: str | None = None,
) -> GeneratedValueV2:
    """Generate a synthetic value for any of the 103 detectors with surface metadata."""
    if surface not in SURFACE_STRATA:
        raise ValueError(f"Unknown surface stratum {surface!r}; expected one of {SURFACE_STRATA}")
    if detector_key not in _ALL_DETECTORS_SET:
        raise KeyError(f"Unknown detector key: {detector_key}")
    if case_name is not None:
        _validate_case(case_name)
        if surface != "surface:morphology_cases":
            raise ValueError("case_name is only supported for surface='surface:morphology_cases'")

    if surface == "surface:canonical":
        return GeneratedValueV2(
            value=_gen_canonical(rng, detector_key),
            detector_key=detector_key,
            surface=surface,
            case_name=None,
        )

    if surface == "surface:real_formats":
        return GeneratedValueV2(
            value=_gen_real_format(rng, detector_key),
            detector_key=detector_key,
            surface=surface,
            case_name=None,
        )

    if surface == "surface:nbsp_linebreak":
        # Pick either canonical or real-format compound representation, then inject NBSP/linebreaks.
        if detector_key in ("ru.birth_date", "ru.death_date"):
            d, m, y = _gen_ru_date_parts(rng, 1955 if detector_key == "ru.birth_date" else 2005, 2003 if detector_key == "ru.birth_date" else 2024)
            base = rng.choice([f"{d} {_RU_MONTHS_GEN[m]} {y:04d} г.", f"{d:02d}.{m:02d}.{y:04d} г.р." if detector_key == "ru.birth_date" else f"{d:02d}.{m:02d}.{y:04d} г."])
        elif detector_key == "ru.marital_status":
            base = rng.choice(["состоит в браке", "в разводе", "в браке не состоит", "не замужем"])
        elif detector_key == "ru.security_affiliation":
            base = rng.choice(["ФСБ России", "Министерство обороны России", "МВД России", "ФСО России"])
        elif detector_key == "ru.oms":
            base = gen_ru_oms_v2(rng, spaced=True)
        elif detector_key == "card.pan":
            base = gen_card_pan_v2(rng, sep=" ")
        elif detector_key == "finance.iban":
            base = gen_finance_iban(rng, spaced=True)
        elif detector_key == "ru.passport":
            base = rng.choice([_gen_canonical(rng, detector_key), _gen_real_format(rng, detector_key)])
        elif detector_key == "ru.phone":
            code = rng.choice(["999", "916", "926", "495"])
            base = rng.choice([
                f"+7 ({code}) {rng.randint(200, 999)}-{rng.randint(10, 99)}-{rng.randint(10, 99)}",
                f"+7 {code} {rng.randint(200, 999)} {rng.randint(10, 99)} {rng.randint(10, 99)}",
            ])
        else:
            base = _gen_canonical(rng, detector_key)
        wrapped, sub_stratum = _apply_nbsp_linebreak_with_sub_stratum(rng, base, detector_key)
        return GeneratedValueV2(
            value=wrapped,
            detector_key=detector_key,
            surface=surface,
            case_name=None,
            sub_stratum=sub_stratum,
        )

    # surface == "surface:morphology_cases"
    chosen_case = _validate_case(case_name if case_name is not None else rng.choice(RUSSIAN_CASES))
    val, used_case = _gen_morphology_case(rng, detector_key, chosen_case)
    return GeneratedValueV2(
        value=val,
        detector_key=detector_key,
        surface=surface,
        case_name=used_case,
    )


def gen_value_v2(
    rng: random.Random,
    detector_key: str,
    surface: str = "surface:canonical",
) -> str:
    """Generate a single 100% synthetic value for any of the 103 detectors and 4 surfaces."""
    return gen_value_with_meta_v2(rng, detector_key, surface=surface).value
