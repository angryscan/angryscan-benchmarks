"""Deterministic synthetic value generators and checksum calculators for all 103 detectors."""

from __future__ import annotations

import base64
import calendar
import hashlib
import json
import random
import zlib

ALL_103_DETECTORS: tuple[str, ...] = (
    "auth.login",
    "auth.password",
    "auth.password_combo",
    "card.cvv",
    "card.pan",
    "cn.rin",
    "crypto.bip39_seed",
    "crypto.wallet.bch",
    "crypto.wallet.btc_base58",
    "crypto.wallet.btc_bech32",
    "crypto.wallet.dash",
    "crypto.wallet.doge",
    "crypto.wallet.eth",
    "crypto.wallet.ltc_bech32",
    "crypto.wallet.ltc_legacy",
    "crypto.wallet.terra",
    "crypto.wallet.tezos",
    "crypto.wallet.ton",
    "crypto.wallet.trx",
    "crypto.wallet.xrp",
    "crypto.wallet.zcash",
    "finance.iban",
    "finance.lei",
    "it.hash.md5",
    "it.hash.sha1",
    "it.hash.sha256",
    "it.hash.sha384",
    "it.hash.sha512",
    "it.pem_certificate",
    "net.ipv4",
    "net.ipv6",
    "pii.email",
    "pii.geo_coords",
    "pii.social_user_id",
    "pii.vin",
    "ru.address",
    "ru.bank_account",
    "ru.bank_account_le",
    "ru.birth_date",
    "ru.cadastral",
    "ru.certificate_zags",
    "ru.death_date",
    "ru.driver_license",
    "ru.education_doc",
    "ru.education_level",
    "ru.education_license",
    "ru.exec_doc",
    "ru.full_name",
    "ru.identity_doc_type",
    "ru.inn.10",
    "ru.inn.12",
    "ru.legal_entity_name",
    "ru.marital_status",
    "ru.military_id",
    "ru.military_rank",
    "ru.ogrn",
    "ru.ogrnip",
    "ru.okpo.10",
    "ru.okpo.8",
    "ru.oms",
    "ru.osago",
    "ru.passport",
    "ru.phone",
    "ru.residence_permit",
    "ru.sberbook",
    "ru.security_affiliation",
    "ru.snils",
    "ru.state_reg_contract",
    "ru.vehicle_reg",
    "secret.aws_access_key",
    "secret.aws_secret_key",
    "secret.dsn_uri",
    "secret.gcp_api_key",
    "secret.generic_api_key",
    "secret.github_pat",
    "secret.gitlab_pat",
    "secret.jwt",
    "secret.npm_token",
    "secret.openai_key",
    "secret.pem_private_key",
    "secret.pypi_token",
    "secret.slack_token",
    "secret.stripe_key",
    "secret.telegram_bot_token",
    "us.address",
    "us.alien_reg",
    "us.apo_fpo_dpo",
    "us.dod_id",
    "us.driver_license",
    "us.ein",
    "us.full_name",
    "us.itin",
    "us.medicare_mbi",
    "us.npi",
    "us.nsn",
    "us.passport",
    "us.phone",
    "us.rtn",
    "us.sevis",
    "us.ssn",
    "us.tcn",
    "us.uscis",
    "us.visa",
)

TIER1_DETECTORS: frozenset[str] = frozenset(
    {
        "card.pan",
        "finance.iban",
        "finance.lei",
        "ru.inn.10",
        "ru.inn.12",
        "ru.snils",
        "ru.ogrn",
        "ru.ogrnip",
        "ru.okpo.8",
        "ru.okpo.10",
        "ru.oms",
        "pii.vin",
        "pii.email",
        "us.npi",
        "us.rtn",
        "us.ssn",
        "cn.rin",
        "net.ipv4",
        "net.ipv6",
        "it.hash.md5",
        "it.hash.sha1",
        "it.hash.sha256",
        "it.hash.sha384",
        "it.hash.sha512",
        "it.pem_certificate",
        "secret.aws_access_key",
        "secret.dsn_uri",
        "secret.gcp_api_key",
        "secret.github_pat",
        "secret.gitlab_pat",
        "secret.jwt",
        "secret.npm_token",
        "secret.openai_key",
        "secret.pem_private_key",
        "secret.pypi_token",
        "secret.slack_token",
        "secret.stripe_key",
        "secret.telegram_bot_token",
        "crypto.bip39_seed",
        "crypto.wallet.bch",
        "crypto.wallet.btc_base58",
        "crypto.wallet.btc_bech32",
        "crypto.wallet.dash",
        "crypto.wallet.doge",
        "crypto.wallet.eth",
        "crypto.wallet.ltc_bech32",
        "crypto.wallet.ltc_legacy",
        "crypto.wallet.terra",
        "crypto.wallet.tezos",
        "crypto.wallet.ton",
        "crypto.wallet.trx",
        "crypto.wallet.xrp",
        "crypto.wallet.zcash",
    }
)

_BIP39_B64 = (
    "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"
    "XN9jufXPnxyM7Un9BUiQs+eXU2l/O/wP0dH8+"
)

BIP39_WORDS: tuple[str, ...] = tuple(
    zlib.decompress(base64.b64decode(_BIP39_B64)).decode("ascii").splitlines()
)

CARD_BINS: tuple[str, ...] = (
    "2200", "2202", "2221", "3782", "4000", "4111", "4276", "4377",
    "4385", "4509", "4916", "5100", "5213", "5300", "5400", "5500", "6586",
)

OMS_PREFIXES: tuple[str, ...] = (
    "1101", "1201", "1600", "2901", "5029", "6601", "7712", "7715", "7810", "7811", "8801", "9101",
)

RU_LAST_NAMES_M: tuple[str, ...] = (
    "Смирнов", "Кузнецов", "Соколов", "Попов", "Лебедев", "Козлов", "Новиков", "Морозов",
    "Петров", "Волков", "Соловьёв", "Васильев", "Зайцев", "Павлов", "Семёнов", "Голубев",
    "Виноградов", "Богданов", "Воробьёв", "Фёдоров", "Михайлов", "Беляев", "Тарасов", "Белов",
)
RU_LAST_NAMES_F: tuple[str, ...] = tuple(f"{n}а" for n in RU_LAST_NAMES_M)
RU_FIRST_NAMES_M: tuple[str, ...] = (
    "Александр", "Алексей", "Анатолий", "Андрей", "Антон", "Аркадий", "Арсений", "Артём",
    "Богдан", "Борис", "Вадим", "Валентин", "Валерий", "Василий", "Виктор", "Виталий",
    "Владимир", "Владислав", "Вячеслав", "Георгий", "Григорий", "Даниил", "Денис",
    "Дмитрий", "Евгений", "Егор", "Иван", "Игорь", "Илья", "Кирилл", "Константин",
    "Леонид", "Максим", "Михаил", "Никита", "Николай", "Олег", "Павел", "Пётр",
    "Роман", "Руслан", "Сергей", "Станислав", "Степан", "Тимур", "Фёдор", "Юрий",
)
RU_FIRST_NAMES_F: tuple[str, ...] = (
    "Александра", "Алина", "Алиса", "Алла", "Анастасия", "Ангелина", "Анна", "Валентина",
    "Валерия", "Варвара", "Вера", "Вероника", "Виктория", "Галина", "Дарья", "Ева",
    "Евгения", "Екатерина", "Елена", "Елизавета", "Ирина", "Кристина", "Ксения", "Лариса",
    "Людмила", "Маргарита", "Марина", "Мария", "Надежда", "Наталья", "Нина", "Оксана",
    "Ольга", "Полина", "Светлана", "София", "Тамара", "Татьяна", "Ульяна", "Юлия",
)
RU_PATRONYMICS_M: tuple[str, ...] = (
    "Александрович", "Алексеевич", "Андреевич", "Викторович", "Владимирович", "Дмитриевич",
    "Евгеньевич", "Иванович", "Игоревич", "Михайлович", "Николаевич", "Олегович",
    "Павлович", "Петрович", "Сергеевич", "Юрьевич",
)
RU_PATRONYMICS_F: tuple[str, ...] = (
    "Александровна", "Алексеевна", "Андреевна", "Викторовна", "Владимировна", "Дмитриевна",
    "Евгеньевна", "Ивановна", "Игоревна", "Михайловна", "Николаевна", "Олеговна",
    "Павловна", "Петровна", "Сергеевна", "Юрьевна",
)

US_FIRST_NAMES: tuple[str, ...] = (
    "Aaron", "Abigail", "Adam", "Adrian", "Alan", "Albert", "Alice", "Amanda",
    "Amber", "Amelia", "Andrew", "Angela", "Anna", "Anthony", "Arthur", "Ashley",
    "Austin", "Barbara", "Benjamin", "Brandon", "Brenda", "Brian", "Brittany", "Bruce",
    "Bryan", "Caleb", "Cameron", "Carl", "Caroline", "Charles", "Charlotte", "Daniel",
    "David", "Deborah", "Dennis", "Diana", "Donald", "Donna", "Edward", "Elizabeth",
    "Emily", "Emma", "Eric", "Ethan", "Evelyn", "Frank", "Gabriel", "George",
    "Grace", "Gregory", "Hannah", "Heather", "Henry", "Jacob", "James", "Jason",
)
US_LAST_NAMES: tuple[str, ...] = (
    "Abbott", "Adams", "Alexander", "Allen", "Alvarez", "Anderson", "Andrews", "Armstrong",
    "Arnold", "Austin", "Bailey", "Baker", "Baldwin", "Barnes", "Barnett", "Barrett",
    "Barton", "Bates", "Baxter", "Beck", "Becker", "Bell", "Bennett", "Benson",
    "Berry", "Bishop", "Black", "Blair", "Blake", "Bowman", "Boyd", "Bradley",
    "Brooks", "Brown", "Bryant", "Burke", "Burns", "Burton", "Butler", "Byrd",
    "Caldwell", "Campbell", "Carlson", "Carpenter", "Carr", "Carroll", "Carter", "castro".title(),
)

_B58_BTC = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_XRP = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_CASHADDR_GEN = (0x98F2BC8E61, 0x79B76D99E2, 0xF33E5FB3C4, 0xAE2EABE2A8, 0x1E4F43E470)

_SECRET_ALNUM = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz"
_SECRET_URLSAFE = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz_-"
_HEX_LOWER = "0123456789abcdef"


def utf8_span(haystack: str, needle: str, occurrence: int = 0) -> tuple[int, int]:
    """Return exact UTF-8 byte offsets [start, end) of needle inside haystack."""
    pos = -1
    start_from = 0
    for _ in range(occurrence + 1):
        pos = haystack.find(needle, start_from)
        if pos < 0:
            raise ValueError(f"Needle {needle!r} (occ={occurrence}) not found in {haystack!r}")
        start_from = pos + len(needle)
    start_b = len(haystack[:pos].encode("utf-8"))
    end_b = start_b + len(needle.encode("utf-8"))
    return start_b, end_b


def _rand_chars(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _rand_digits(rng: random.Random, length: int, first_nonzero: bool = False) -> str:
    if length <= 0:
        return ""
    first = str(rng.randint(1, 9)) if first_nonzero else str(rng.randint(0, 9))
    rest = "".join(str(rng.randint(0, 9)) for _ in range(length - 1))
    return first + rest


def _luhn_check_digit(body: str) -> str:
    total = 0
    for idx, ch in enumerate(reversed(body)):
        d = int(ch)
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - (total % 10)) % 10)


def _base58_encode(raw: bytes, alphabet: str = _B58_BTC) -> str:
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(alphabet[rem])
    leading = 0
    for b in raw:
        if b == 0:
            leading += 1
        else:
            break
    return (alphabet[0] * leading) + "".join(reversed(chars))


def _base58check(payload: bytes, alphabet: str = _B58_BTC) -> str:
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _base58_encode(payload + chk, alphabet)


def _convert_bits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits > 0:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_encode(hrp: str, data5: list[int], spec: str = "bech32") -> str:
    const = 0x2BC830A3 if spec == "bech32m" else 1
    hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    polymod = _bech32_polymod(hrp_exp + data5 + [0, 0, 0, 0, 0, 0]) ^ const
    chk = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return f"{hrp}1" + "".join(_BECH32_CHARSET[d] for d in (data5 + chk))


def _cashaddr_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 35
        chk = ((chk & 0x07FFFFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _CASHADDR_GEN[i]
    return chk


def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def _high_entropy_token(rng: random.Random, length: int, alphabet: str = _SECRET_ALNUM) -> str:
    while True:
        tok = "".join(rng.choice(alphabet) for _ in range(length))
        has_l = any(c.islower() for c in tok)
        has_u = any(c.isupper() for c in tok)
        has_d = any(c.isdigit() for c in tok)
        if has_l and has_u and has_d:
            low = tok.lower()
            if not any(bad in low for bad in ("example", "changeme", "secret", "password", "passwd", "placeholder")):
                return tok


def _is_inn10_valid(digits: str) -> bool:
    if len(digits) != 10 or not digits.isdigit():
        return False
    weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    chk = sum(int(digits[i]) * weights[i] for i in range(9)) % 11 % 10
    return chk == int(digits[9])


def _is_npi_valid(digits: str) -> bool:
    if len(digits) != 10 or not digits.isdigit() or digits[0] not in ("1", "2"):
        return False
    return _luhn_check_digit("80840" + digits[:9]) == digits[9]


def _gen_ru_inn_10_digits(rng: random.Random) -> str:
    weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    while True:
        region = rng.choice(["77", "78", "50", "66", "54", "23", "16", "63"])
        body = region + _rand_digits(rng, 7)
        chk = sum(int(body[i]) * weights[i] for i in range(9)) % 11 % 10
        cand = body + str(chk)
        # Ensure it does not accidentally pass okpo10 or us.npi checksums
        if not _is_okpo_valid(cand) and not _is_npi_valid(cand):
            return cand


def _is_okpo_valid(digits: str) -> bool:
    n = len(digits)
    w1 = list(range(1, n))
    s1 = sum(int(digits[i]) * w1[i] for i in range(n - 1)) % 11
    if s1 == 10:
        w2 = list(range(3, 3 + n - 1))
        s1 = sum(int(digits[i]) * w2[i] for i in range(n - 1)) % 11 % 10
    return s1 == int(digits[-1])


def gen_ru_inn_10(rng: random.Random) -> str:
    return _gen_ru_inn_10_digits(rng)


def gen_ru_inn_12(rng: random.Random) -> str:
    w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    region = rng.choice(["50", "77", "78", "66", "54", "23", "16", "34"])
    body = region + _rand_digits(rng, 8)
    d11 = sum(int(body[i]) * w1[i] for i in range(10)) % 11 % 10
    b11 = body + str(d11)
    d12 = sum(int(b11[i]) * w2[i] for i in range(11)) % 11 % 10
    return b11 + str(d12)


def gen_ru_snils(rng: random.Random, formatted: bool = True) -> str:
    while True:
        digits = f"{rng.randint(102, 899):03d}{rng.randint(101, 899):03d}{rng.randint(101, 899):03d}"
        if int(digits) > 1001998 and len(set(digits)) >= 4:
            s = sum(int(digits[i]) * (9 - i) for i in range(9))
            chk = s % 101 % 100
            full = f"{digits}{chk:02d}"
            if formatted:
                return f"{full[0:3]}-{full[3:6]}-{full[6:9]} {full[9:11]}"
            return full


def gen_ru_ogrn(rng: random.Random) -> str:
    first = rng.choice(["1", "5"])
    yy = f"{rng.randint(2, 24):02d}"
    reg = rng.choice(["77", "78", "50", "66", "54", "23", "16"])
    body12 = first + yy + reg + _rand_digits(rng, 7)
    chk = int(body12) % 11 % 10
    return body12 + str(chk)


def gen_ru_ogrnip(rng: random.Random) -> str:
    first = rng.choice(["3", "4"])
    yy = f"{rng.randint(4, 24):02d}"
    reg = rng.choice(["77", "78", "50", "66", "54", "23", "16"])
    body14 = first + yy + reg + _rand_digits(rng, 9)
    chk = int(body14) % 13 % 10
    return body14 + str(chk)


def gen_ru_okpo_8(rng: random.Random) -> str:
    while True:
        body = _rand_digits(rng, 7, first_nonzero=True)
        s = sum(int(body[i]) * (i + 1) for i in range(7)) % 11
        if s == 10:
            s = sum(int(body[i]) * (i + 3) for i in range(7)) % 11 % 10
        cand = body + str(s)
        if len(set(cand)) >= 4:
            return cand


def gen_ru_okpo_10(rng: random.Random) -> str:
    while True:
        body = _rand_digits(rng, 9, first_nonzero=True)
        s = sum(int(body[i]) * (i + 1) for i in range(9)) % 11
        if s == 10:
            s = sum(int(body[i]) * (i + 3) for i in range(9)) % 11 % 10
        cand = body + str(s)
        if len(set(cand)) >= 4 and not _is_inn10_valid(cand) and not _is_npi_valid(cand):
            return cand


def gen_ru_oms(rng: random.Random, spaced: bool = False) -> str:
    prefix = rng.choice(OMS_PREFIXES)
    body = prefix + _rand_digits(rng, 11)
    full = body + _luhn_check_digit(body)
    if spaced:
        return f"{full[0:4]} {full[4:8]} {full[8:12]} {full[12:16]}"
    return full


def gen_card_pan(rng: random.Random, sep: str = " ") -> str:
    b = rng.choice(CARD_BINS)
    body = b + _rand_digits(rng, 11)
    full = body + _luhn_check_digit(body)
    if sep:
        return sep.join((full[0:4], full[4:8], full[8:12], full[12:16]))
    return full


def gen_finance_iban(rng: random.Random, spaced: bool = True) -> str:
    specs = (("DE", 18), ("FR", 23), ("NL", 14), ("GB", 18), ("PL", 24), ("CH", 17))
    cc, bban_len = rng.choice(specs)
    if cc in ("DE", "PL"):
        bban = _rand_digits(rng, bban_len, first_nonzero=True)
    elif cc == "GB":
        bban = _rand_chars(rng, "ABCDEFGHJKLMNPQRSTUVWXYZ", 4) + _rand_digits(rng, bban_len - 4)
    else:
        bban = _rand_digits(rng, 5, first_nonzero=True) + _rand_chars(rng, "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ", bban_len - 5)
    rearr = bban + cc + "00"
    num_str = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearr)
    chk = 98 - (int(num_str) % 97)
    raw = f"{cc}{chk:02d}{bban}"
    if spaced:
        return " ".join(raw[i:i + 4] for i in range(0, len(raw), 4))
    return raw


def gen_finance_lei(rng: random.Random) -> str:
    alpha = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    while True:
        body18 = _rand_digits(rng, 4, first_nonzero=True) + "00" + _rand_chars(rng, alpha, 12)
        if len(set(body18)) >= 5 and sum(c.isdigit() for c in body18) >= 4:
            rearr = body18 + "00"
            num_str = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearr)
            chk = 98 - (int(num_str) % 97)
            return f"{body18}{chk:02d}"


def gen_us_npi(rng: random.Random) -> str:
    while True:
        body9 = rng.choice(["1", "2"]) + _rand_digits(rng, 8)
        chk = _luhn_check_digit("80840" + body9)
        cand = body9 + chk
        if not _is_inn10_valid(cand) and not _is_okpo_valid(cand):
            return cand


def gen_us_dod_id(rng: random.Random) -> str:
    while True:
        cand = f"{rng.randint(10, 89)}{_rand_digits(rng, 8)}"
        if not _is_inn10_valid(cand) and not _is_npi_valid(cand) and not _is_okpo_valid(cand):
            return cand


def gen_us_rtn(rng: random.Random) -> str:
    pfx = rng.choice(["01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "21", "26", "32", "61", "71", "80"])
    # Digits [3:5] == "00" fails US SSN middle-group (>= 01) check so RTN never collides with SSN
    body8 = pfx + str(rng.randint(0, 9)) + "00" + _rand_digits(rng, 3)
    weights = (7, 3, 9, 7, 3, 9, 7, 3)
    s = sum(int(body8[i]) * weights[i] for i in range(8))
    chk = s % 10
    return body8 + str(chk)


def gen_cn_rin(rng: random.Random) -> str:
    area = rng.choice(["110105", "310104", "440106", "510107", "330106", "420102", "610113"])
    year = rng.randint(1960, 2004)
    month = rng.randint(1, 12)
    day = rng.randint(1, calendar.monthrange(year, month)[1])
    seq = f"{rng.randint(1, 999):03d}"
    body17 = f"{area}{year:04d}{month:02d}{day:02d}{seq}"
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    table = "10X98765432"
    chk = table[sum(int(body17[i]) * weights[i] for i in range(17)) % 11]
    return body17 + chk


def gen_pii_vin(rng: random.Random) -> str:
    allowed = "0123456789ABCDEFGHJKLMNPRSTUVWXYZ"
    trans = {
        "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "H": 8,
        "J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9,
        "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9,
    }
    weights = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)
    while True:
        chars = [rng.choice("12345JKLW") for _ in range(3)] + [rng.choice(allowed) for _ in range(5)] + ["0"] + [
            rng.choice("ABCDEFGHJKLMNPRSTVWXY123456789")
        ] + [rng.choice(allowed) for _ in range(2)] + [str(rng.randint(0, 9)) for _ in range(5)]
        digits = sum(c.isdigit() for c in chars)
        letters = sum(c.isalpha() for c in chars)
        if len(set(chars)) >= 6 and digits >= 4 and letters >= 4:
            total = sum((int(c) if c.isdigit() else trans[c]) * weights[i] for i, c in enumerate(chars))
            rem = total % 11
            chars[8] = "X" if rem == 10 else str(rem)
            return "".join(chars)


def gen_crypto_bip39(rng: random.Random, word_count: int = 12) -> str:
    ent_bytes = 16 if word_count == 12 else 32
    cs_bits = ent_bytes // 4
    ent = bytes(rng.getrandbits(8) for _ in range(ent_bytes))
    h0 = hashlib.sha256(ent).digest()[0]
    bits = "".join(f"{b:08b}" for b in ent) + f"{h0:08b}"[:cs_bits]
    words = [BIP39_WORDS[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11)]
    return " ".join(words)


def gen_crypto_wallet(rng: random.Random, key: str) -> str:
    payload20 = bytes(rng.getrandbits(8) for _ in range(20))
    if key == "crypto.wallet.btc_base58":
        ver = rng.choice([b"\x00", b"\x05"])
        return _base58check(ver + payload20)
    if key == "crypto.wallet.btc_bech32":
        hrp = rng.choice(["bc", "tb"])
        return _bech32_encode(hrp, [0] + _convert_bits(payload20, 8, 5), "bech32")
    if key == "crypto.wallet.ltc_bech32":
        return _bech32_encode("ltc", [0] + _convert_bits(payload20, 8, 5), "bech32")
    if key == "crypto.wallet.terra":
        return _bech32_encode("terra", _convert_bits(payload20, 8, 5), "bech32")
    if key == "crypto.wallet.bch":
        data5 = _convert_bits(b"\x00" + payload20, 8, 5)
        pfx = [ord(c) & 0x1F for c in "bitcoincash"] + [0]
        poly = _cashaddr_polymod(pfx + data5 + [0] * 8) ^ 1
        chk = [(poly >> 5 * (7 - i)) & 31 for i in range(8)]
        return "bitcoincash:" + "".join(_BECH32_CHARSET[d] for d in (data5 + chk))
    if key == "crypto.wallet.dash":
        return _base58check(rng.choice([b"\x4c", b"\x10"]) + payload20)
    if key == "crypto.wallet.doge":
        return _base58check(rng.choice([b"\x1e", b"\x16"]) + payload20)
    if key == "crypto.wallet.ltc_legacy":
        return _base58check(rng.choice([b"\x30", b"\x32"]) + payload20)
    if key == "crypto.wallet.tezos":
        pfx = rng.choice([b"\x06\xa1\x9f", b"\x06\xa1\xa1", b"\x06\xa1\xa4", b"\x02\x5a\x79"])
        return _base58check(pfx + payload20)
    if key == "crypto.wallet.trx":
        return _base58check(b"\x41" + payload20)
    if key == "crypto.wallet.xrp":
        return _base58check(b"\x00" + payload20, alphabet=_B58_XRP)
    if key == "crypto.wallet.zcash":
        return _base58check(rng.choice([b"\x1c\xb8", b"\x1c\xbd"]) + payload20)
    if key == "crypto.wallet.ton":
        tag = rng.choice([b"\x11", b"\x51"])
        body34 = tag + b"\x00" + bytes(rng.getrandbits(8) for _ in range(32))
        crc = _crc16_xmodem(body34).to_bytes(2, "big")
        return base64.urlsafe_b64encode(body34 + crc).decode("ascii")
    if key == "crypto.wallet.eth":
        while True:
            hx = _rand_chars(rng, _HEX_LOWER, 40)
            if len(set(hx)) >= 8 and any(c.isdigit() for c in hx) and any(c.isalpha() for c in hx):
                # Mixed EIP-55 style case or lower
                out = "".join(c.upper() if (c.isalpha() and rng.random() < 0.4) else c for c in hx)
                return "0x" + out
    raise KeyError(key)


def gen_pem_block(rng: random.Random, label: str) -> str:
    raw = bytes(rng.getrandbits(8) for _ in range(144))
    b64 = base64.b64encode(raw).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----"


def gen_jwt(rng: random.Random) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    uid = rng.randint(100000, 999999)
    role = rng.choice(["operator", "analyst", "auditor", "viewer"])
    pay_bytes = json.dumps({"sub": str(uid), "role": role, "iat": 1735689600}, separators=(",", ":")).encode("utf-8")
    pay = base64.urlsafe_b64encode(pay_bytes).decode("ascii").rstrip("=")
    sig = _rand_chars(rng, _SECRET_URLSAFE, 43)
    return f"{hdr}.{pay}.{sig}"


def gen_value(rng: random.Random, detector_key: str) -> str:
    """Generate a single 100% synthetic valid value for any of the 103 detectors."""
    if detector_key.startswith("crypto.wallet."):
        return gen_crypto_wallet(rng, detector_key)
    if detector_key == "crypto.bip39_seed":
        return gen_crypto_bip39(rng, 12)

    if detector_key == "card.pan":
        return gen_card_pan(rng, rng.choice([" ", "-", ""]))
    if detector_key == "card.cvv":
        return str(rng.randint(102, 989))
    if detector_key == "finance.iban":
        return gen_finance_iban(rng, spaced=rng.choice([True, False]))
    if detector_key == "finance.lei":
        return gen_finance_lei(rng)

    if detector_key == "auth.login":
        return f"{rng.choice(['svc', 'ops', 'dev', 'adm'])}_{_rand_chars(rng, 'abcdefghjkmnpqrstuvwxyz', 4)}{rng.randint(10, 99)}"
    if detector_key == "auth.password":
        return _high_entropy_token(rng, 10) + rng.choice(["!", "@", "#"]) + str(rng.randint(10, 99))
    if detector_key == "auth.password_combo":
        return f"acct{rng.randint(100, 999)}@synth.example.org:{_high_entropy_token(rng, 10)}!{rng.randint(1, 9)}"

    if detector_key == "it.hash.md5":
        return hashlib.md5(f"synth-{rng.getrandbits(64)}".encode()).hexdigest()
    if detector_key == "it.hash.sha1":
        return hashlib.sha1(f"synth-{rng.getrandbits(64)}".encode()).hexdigest()
    if detector_key == "it.hash.sha256":
        return hashlib.sha256(f"synth-{rng.getrandbits(64)}".encode()).hexdigest()
    if detector_key == "it.hash.sha384":
        return hashlib.sha384(f"synth-{rng.getrandbits(64)}".encode()).hexdigest()
    if detector_key == "it.hash.sha512":
        return hashlib.sha512(f"synth-{rng.getrandbits(64)}".encode()).hexdigest()
    if detector_key == "it.pem_certificate":
        return gen_pem_block(rng, rng.choice(["CERTIFICATE", "X509 CERTIFICATE"]))
    if detector_key == "net.ipv4":
        return f"{rng.choice([10, 172, 192, 198, 203])}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
    if detector_key == "net.ipv6":
        return f"2001:0db8:{rng.randint(0x1000, 0xFFFF):04x}:{rng.randint(0x1000, 0xFFFF):04x}::{rng.randint(1, 9999):x}"

    if detector_key == "cn.rin":
        return gen_cn_rin(rng)

    if detector_key == "pii.email":
        first = rng.choice(["ivan", "elena", "dmitry", "olga", "alex", "maria", "sergey", "anna"])
        last = rng.choice(["petrov", "ivanova", "smirnov", "volkova", "miller", "clark", "davis"])
        dom = rng.choice(["corp-mail.example.org", "portal.example.net", "mail.example.com", "bench.example.io"])
        return f"{first}.{last}{rng.randint(10, 999)}@{dom}"
    if detector_key == "pii.geo_coords":
        lat = round(rng.uniform(-65.0, 68.0), 6)
        lon = round(rng.uniform(-140.0, 150.0), 6)
        return f"{lat:.6f}, {lon:.6f}"
    if detector_key == "pii.social_user_id":
        handle = f"synth_{_rand_chars(rng, 'abcdefghjkmnpqrstuvwxyz', 5)}_{rng.randint(10, 99)}"
        return rng.choice([f"t.me/{handle}", f"vk.com/id{rng.randint(100000, 9999999)}", f"github.com/{handle}"])
    if detector_key == "pii.vin":
        return gen_pii_vin(rng)

    if detector_key == "ru.address":
        city = rng.choice(["Москва", "Санкт-Петербург", "Новосибирск", "Екатеринбург", "Казань", "Самара"])
        street = rng.choice(["Тверская", "Ленина", "Гагарина", "Пушкина", "Советская", "Мира", "Садовая"])
        idx = rng.randint(101000, 699999)
        return f"{idx}, г. {city}, ул. {street}, д. {rng.randint(1, 140)}, кв. {rng.randint(1, 250)}"
    if detector_key == "ru.bank_account":
        cur = rng.choice(["810", "643", "840", "978"])
        return f"40817{cur}{_rand_digits(rng, 12)}"
    if detector_key == "ru.bank_account_le":
        cur = rng.choice(["810", "643", "840", "978"])
        return f"40702{cur}{_rand_digits(rng, 12)}"
    if detector_key == "ru.birth_date":
        y = rng.randint(1955, 2003)
        m = rng.randint(1, 12)
        d = rng.randint(1, calendar.monthrange(y, m)[1])
        return f"{d:02d}.{m:02d}.{y:04d}"
    if detector_key == "ru.death_date":
        y = rng.randint(2005, 2024)
        m = rng.randint(1, 12)
        d = rng.randint(1, calendar.monthrange(y, m)[1])
        return f"{d:02d}.{m:02d}.{y:04d}"
    if detector_key == "ru.cadastral":
        return f"{rng.randint(10, 89):02d}:{rng.randint(1, 45):02d}:{rng.randint(100000, 9999999)}:{rng.randint(10, 9999)}"
    if detector_key == "ru.certificate_zags":
        rom = rng.choice(["II", "III", "IV", "V", "VI"])
        let = rng.choice(["АБ", "ВГ", "МЮ", "ИК", "СР", "ЕТ"])
        return f"{rom}-{let} № {rng.randint(100000, 999999)}"
    if detector_key == "ru.driver_license":
        reg = rng.choice(["77", "78", "50", "66", "54", "23", "16"])
        ser = rng.choice(["АА", "ВВ", "ЕЕ", "КК", "ММ", "СС"])
        return f"{reg} {ser} {rng.randint(100000, 999999)}"
    if detector_key == "ru.education_doc":
        reg = rng.choice(["77", "78", "50", "66", "54"])
        ser = rng.choice(["АБ", "ВГ", "КМ", "ВС"])
        return f"{reg} {ser} {rng.randint(1000000, 9999999)}"
    if detector_key == "ru.education_level":
        return rng.choice([
            "высшее образование", "магистратура", "бакалавриат", "специалитет", "среднее профессиональное образование",
        ])
    if detector_key == "ru.education_license":
        reg = rng.choice(["77", "78", "50", "66", "54"])
        return f"Л035-{rng.randint(10000, 99999)}-{reg}/{rng.randint(10000000, 99999999)}"
    if detector_key == "ru.exec_doc":
        reg = rng.choice(["77", "78", "50", "66", "54"])
        return f"{rng.randint(10000, 99999)}/{rng.randint(20, 25)}/{reg}00{rng.randint(1, 9)}-ИП"
    if detector_key == "ru.full_name":
        if rng.random() < 0.5:
            return f"{rng.choice(RU_LAST_NAMES_M)} {rng.choice(RU_FIRST_NAMES_M)} {rng.choice(RU_PATRONYMICS_M)}"
        return f"{rng.choice(RU_LAST_NAMES_F)} {rng.choice(RU_FIRST_NAMES_F)} {rng.choice(RU_PATRONYMICS_F)}"
    if detector_key == "ru.identity_doc_type":
        return rng.choice([
            "паспорт гражданина РФ", "загранпаспорт", "свидетельство о рождении", "вид на жительство", "военный билет",
        ])
    if detector_key == "ru.inn.10":
        return gen_ru_inn_10(rng)
    if detector_key == "ru.inn.12":
        return gen_ru_inn_12(rng)
    if detector_key == "ru.legal_entity_name":
        org = rng.choice(["ООО", "ПАО", "АО", "ЗАО"])
        name = rng.choice(["Вектор", "Север", "Волга", "Байкал", "Импульс", "Альянс", "Гранит", "Орбита"])
        suf = rng.choice(["Сервис", "Тех", "Логистик", "Энерго", "Строй", "Системы", "Групп"])
        return f"{org} «{name}-{suf}»"
    if detector_key == "ru.marital_status":
        return rng.choice(["холост", "женат", "замужем", "состоит в браке", "в разводе"])
    if detector_key == "ru.military_id":
        ser = rng.choice(["АБ", "ВГ", "КМ", "НП", "РТ"])
        return f"{ser} № {rng.randint(1000000, 9999999)}"
    if detector_key == "ru.military_rank":
        return rng.choice(["подполковник", "майор", "капитан 1-го ранга", "генерал-майор", "старший лейтенант"])
    if detector_key == "ru.ogrn":
        return gen_ru_ogrn(rng)
    if detector_key == "ru.ogrnip":
        return gen_ru_ogrnip(rng)
    if detector_key == "ru.okpo.8":
        return gen_ru_okpo_8(rng)
    if detector_key == "ru.okpo.10":
        return gen_ru_okpo_10(rng)
    if detector_key == "ru.oms":
        return gen_ru_oms(rng, spaced=False)
    if detector_key == "ru.osago":
        ser = rng.choice(["ХХХ", "ЕЕЕ", "ККК", "МММ", "ТТТ", "ААА"])
        return f"{ser} {rng.randint(1000000000, 9999999999)}"
    if detector_key == "ru.passport":
        ser1 = rng.randint(10, 92)
        ser2 = rng.randint(10, 25)
        return f"{ser1:02d} {ser2:02d} {rng.randint(100000, 999999)}"
    if detector_key == "ru.phone":
        code = rng.choice(["916", "926", "903", "985", "495", "812", "343", "383"])
        return f"+7 ({code}) {rng.randint(200, 999)}-{rng.randint(10, 99)}-{rng.randint(10, 99)}"
    if detector_key == "ru.residence_permit":
        return f"{rng.choice(['82', '83', '84', '85'])} № {rng.randint(1000000, 9999999)}"
    if detector_key == "ru.sberbook":
        return f"42301 810 {rng.randint(0, 9)} 0000 {rng.randint(1000000, 9999999)}"
    if detector_key == "ru.security_affiliation":
        return rng.choice(["ФСБ РФ", "МВД РФ", "Министерство обороны", "ФСО РФ", "Росгвардия"])
    if detector_key == "ru.snils":
        return gen_ru_snils(rng, formatted=True)
    if detector_key == "ru.state_reg_contract":
        return f"242{gen_ru_inn_10(rng)}770701001000100{rng.randint(10000000, 99999999)}"
    if detector_key == "ru.vehicle_reg":
        lets = "АВЕКМНОРСТУХ"
        return f"{rng.choice(lets)}{rng.randint(101, 998)}{rng.choice(lets)}{rng.choice(lets)}{rng.choice(['77', '97', '177', '197', '777', '78', '50'])}"

    if detector_key == "us.address":
        st = rng.choice(["Main St", "Oak Ave", "Maple Blvd", "Cedar Rd", "Pine Ln", "Elm Dr"])
        city, state, z = rng.choice([
            ("Springfield", "IL", "62701"), ("Austin", "TX", "78701"),
            ("Denver", "CO", "80202"), ("Seattle", "WA", "98101"), ("Boston", "MA", "02108"),
        ])
        return f"{rng.randint(101, 9899)} {st}, {city}, {state} {z}"
    if detector_key == "us.alien_reg":
        return f"A-{rng.randint(10000000, 99999999)}"
    if detector_key == "us.apo_fpo_dpo":
        kind = rng.choice(["APO", "FPO", "DPO"])
        st = rng.choice(["AE", "AP", "AA"])
        return f"{kind} {st} {rng.randint(10000, 99999)}"
    if detector_key == "us.dod_id":
        return gen_us_dod_id(rng)
    if detector_key == "us.driver_license":
        return f"{rng.choice('ABCDEFGHJKLMNPQRSTVWXYZ')}{rng.randint(1000000, 9999999)}"
    if detector_key == "us.ein":
        pfx = rng.choice(["12", "24", "36", "47", "58", "62", "74", "82", "91"])
        return f"{pfx}-{rng.randint(1000000, 9999999)}"
    if detector_key == "us.full_name":
        return f"{rng.choice(US_FIRST_NAMES)} {rng.choice(US_LAST_NAMES)}"
    if detector_key == "us.itin":
        mid = rng.choice(["52", "63", "74", "83", "91"])
        return f"9{rng.randint(10, 98)}-{mid}-{rng.randint(1000, 9999)}"
    if detector_key == "us.medicare_mbi":
        c_no = "ACDEFGHJKMNPQRTUVWXY"
        c_num = "0123456789" + c_no
        return (
            f"{rng.randint(1, 9)}{rng.choice(c_no)}{rng.choice(c_num)}{rng.randint(0, 9)}-"
            f"{rng.choice(c_no)}{rng.choice(c_num)}{rng.randint(0, 9)}-"
            f"{rng.choice(c_no)}{rng.choice(c_no)}{rng.randint(0, 9)}{rng.randint(0, 9)}"
        )
    if detector_key == "us.npi":
        return gen_us_npi(rng)
    if detector_key == "us.nsn":
        return f"{rng.randint(1000, 9999)}-{rng.randint(10, 99)}-{rng.randint(100, 999)}-{rng.randint(1000, 9999)}"
    if detector_key == "us.passport":
        return f"{rng.choice('CDEFGHJKLMNPRTVWXYZ')}{rng.randint(10000000, 99999999)}"
    if detector_key == "us.phone":
        area = rng.choice(["212", "312", "415", "512", "650", "713", "818"])
        return f"+1 ({area}) {rng.randint(200, 999)}-{rng.randint(1000, 9999)}"
    if detector_key == "us.rtn":
        return gen_us_rtn(rng)
    if detector_key == "us.sevis":
        return f"N00{rng.randint(10000000, 99999999)}"
    if detector_key == "us.ssn":
        area = rng.choice([rng.randint(101, 665), rng.randint(667, 899)])
        return f"{area:03d}-{rng.randint(10, 99):02d}-{rng.randint(1000, 9999):04d}"
    if detector_key == "us.tcn":
        return f"{_rand_chars(rng, 'ABCDEFGHJKLMNPQRSTUVWXYZ', 3)}{_rand_digits(rng, 7)}X00{rng.randint(1, 9)}XXX"
    if detector_key == "us.uscis":
        return f"{rng.choice(['EAC', 'WAC', 'LIN', 'SRC', 'IOE'])}{rng.randint(1000000000, 9999999999)}"
    if detector_key == "us.visa":
        return f"{rng.choice('KLMNPQRST')}{rng.randint(1000000, 9999999)}"

    if detector_key == "secret.aws_access_key":
        return f"{rng.choice(['AKIA', 'ASIA', 'AIDA'])}{_rand_chars(rng, '23456789ABCDEFGHJKLMNPQRSTUVWXYZ', 16)}"
    if detector_key == "secret.aws_secret_key":
        return _high_entropy_token(rng, 40)
    if detector_key == "secret.dsn_uri":
        scheme = rng.choice(["postgres://", "postgresql://", "redis://", "mysql://"])
        pw = _high_entropy_token(rng, 14)
        return f"{scheme}svc_app:{pw}@db.internal:5432/core"
    if detector_key == "secret.gcp_api_key":
        return f"AIzaSy{_high_entropy_token(rng, 33)}"
    if detector_key == "secret.generic_api_key":
        return _high_entropy_token(rng, 24)
    if detector_key == "secret.github_pat":
        return f"ghp_{_high_entropy_token(rng, 36)}"
    if detector_key == "secret.gitlab_pat":
        return f"glpat-{_high_entropy_token(rng, 22)}"
    if detector_key == "secret.jwt":
        return gen_jwt(rng)
    if detector_key == "secret.npm_token":
        return f"npm_{_high_entropy_token(rng, 36)}"
    if detector_key == "secret.openai_key":
        return f"sk-proj-{_high_entropy_token(rng, 32)}"
    if detector_key == "secret.pem_private_key":
        return gen_pem_block(rng, rng.choice(["PRIVATE KEY", "RSA PRIVATE KEY"]))
    if detector_key == "secret.pypi_token":
        return f"pypi-AgEIcHlwaS5vcmcCJ{_high_entropy_token(rng, 28)}"
    if detector_key == "secret.slack_token":
        return f"xoxb-{rng.randint(100000000000, 999999999999)}-{rng.randint(100000000000, 999999999999)}-{_high_entropy_token(rng, 24)}"
    if detector_key == "secret.stripe_key":
        return f"sk_live_{_high_entropy_token(rng, 28)}"
    if detector_key == "secret.telegram_bot_token":
        return f"{rng.randint(1000000000, 8999999999)}:AAH{_high_entropy_token(rng, 32)}"

    raise KeyError(f"Unknown detector key: {detector_key}")
