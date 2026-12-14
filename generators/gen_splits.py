"""Deterministic 3-way split generator (train/dev/holdout) covering all 103 detectors."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

try:
    from ._synth import (
        ALL_103_DETECTORS,
        TIER1_DETECTORS,
        gen_ru_inn_10,
        gen_ru_oms,
        gen_us_npi,
        gen_value,
        utf8_span,
    )
except ImportError:
    from _synth import (
        ALL_103_DETECTORS,
        TIER1_DETECTORS,
        gen_ru_inn_10,
        gen_ru_oms,
        gen_us_npi,
        gen_value,
        utf8_span,
    )

SPLITS: tuple[str, ...] = ("train", "dev", "holdout")
SLICE_FILES: tuple[str, ...] = (
    "prose_ru.jsonl",
    "prose_en.jsonl",
    "prose_cjk.jsonl",
    "tables.jsonl",
    "configs_logs.jsonl",
)

SPLIT_SEEDS: dict[str, int] = {
    "train": 104729,
    "dev": 224737,
    "holdout": 350377,
}

# Primary slice routing so all 5 JSONL files are well-populated in every split.
_CONFIG_LOG_KEYS = frozenset({
    "auth.login",
    "auth.password",
    "auth.password_combo",
    "it.hash.md5",
    "it.hash.sha1",
    "it.hash.sha256",
    "it.hash.sha384",
    "it.hash.sha512",
    "it.pem_certificate",
    "net.ipv4",
    "net.ipv6",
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
})

_CJK_PRIMARY_KEYS = frozenset({"cn.rin"})

_EN_PRIMARY_KEYS = frozenset({
    "card.cvv",
    "card.pan",
    "finance.iban",
    "finance.lei",
    "pii.email",
    "pii.geo_coords",
    "pii.social_user_id",
    "pii.vin",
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
})

# Competing detectors to forbid where format overlaps without context.
_FORBIDDEN_COMPETITORS: dict[str, list[str]] = {
    "ru.inn.10": ["ru.okpo.10", "us.dod_id", "us.npi", "ru.passport"],
    "ru.okpo.10": ["ru.inn.10", "us.dod_id", "us.npi"],
    "us.dod_id": ["ru.inn.10", "us.npi", "ru.okpo.10", "us.phone"],
    "us.npi": ["ru.inn.10", "us.dod_id", "ru.okpo.10", "us.phone"],
    "ru.passport": ["ru.driver_license", "ru.inn.10"],
    "ru.driver_license": ["ru.passport"],
    "ru.birth_date": ["ru.death_date"],
    "ru.death_date": ["ru.birth_date"],
    "ru.oms": ["card.pan"],
    "card.pan": ["ru.oms"],
    "ru.phone": ["us.phone", "ru.snils"],
    "us.phone": ["ru.phone", "us.dod_id"],
    "us.ssn": ["us.rtn", "us.passport", "us.itin"],
    "us.rtn": ["us.ssn", "us.passport"],
    "us.passport": ["us.ssn", "us.rtn"],
    "pii.vin": ["us.tcn"],
    "us.tcn": ["pii.vin"],
    "it.pem_certificate": ["secret.pem_private_key"],
    "secret.pem_private_key": ["it.pem_certificate"],
    "net.ipv6": ["net.ipv4"],
    "secret.aws_access_key": ["secret.generic_api_key"],
    "secret.aws_secret_key": ["secret.generic_api_key"],
    "secret.openai_key": ["secret.generic_api_key"],
    "secret.github_pat": ["secret.generic_api_key"],
    "secret.gitlab_pat": ["secret.generic_api_key"],
    "secret.stripe_key": ["secret.generic_api_key"],
    "secret.slack_token": ["secret.generic_api_key"],
    "secret.gcp_api_key": ["secret.generic_api_key"],
    "secret.npm_token": ["secret.generic_api_key"],
    "secret.pypi_token": ["secret.generic_api_key"],
    "secret.telegram_bot_token": ["secret.generic_api_key"],
    "secret.dsn_uri": ["pii.email"],
}

# Context templates keyed by detector_key -> list of (template, split_group)
# Every template contains "{val}" as placeholder for the synthesized value.
_TEXT_TEMPLATES: dict[str, dict[str, tuple[str, ...]]] = {
    "auth.login": {
        "train": ('login: "{val}" authenticated session', 'учётная запись логин = {val} активна'),
        "dev": ('service user: {val} connected',),
        "holdout": ('operator account логин: {val} logged in',),
    },
    "auth.password": {
        "train": ('{{"password": "{val}"}}', 'конфиг пароль={val} задан временно'),
        "dev": ('pass={val} configured for worker',),
        "holdout": ('service passwd: "{val}" in local override',),
    },
    "auth.password_combo": {
        "train": ('{val}', 'credential dump line {val} found'),
        "dev": ('combo entry: {val}',),
        "holdout": ('leaked pair {val} quarantined',),
    },
    "card.cvv": {
        "train": ('Код безопасности CVV: {val} для проверки.', 'Payment security code CVC: {val} entered.'),
        "dev": ('Код проверки цвс {val} подтверждён.',),
        "holdout": ('Card verification CVV2: {val} validated.',),
    },
    "card.pan": {
        "train": ('Оплата по карте {val} проведена успешно.', 'Payment card {val} authorized for settlement.'),
        "dev": ('Номер банковской карты {val} привязан.',),
        "holdout": ('Card PAN {val} charged in batch.',),
    },
    "cn.rin": {
        "train": ('居民身份证号码 {val} 已通过系统校验。', 'Chinese ID: {val} verified in archive.'),
        "dev": ('身份证 {val} 已登记备案。',),
        "holdout": ('Resident ID {val} checked in registry.',),
    },
    "crypto.bip39_seed": {
        "train": ('seed: {val}', 'mnemonic recovery phrase: {val}'),
        "dev": ('bip39 seed: {val}',),
        "holdout": ('сид-фраза: {val}',),
    },
    "crypto.wallet.bch": {
        "train": ('BCH wallet: {val} confirmed', 'Bitcoin Cash transfer to {val}'),
        "dev": ('BCH: {val} received',),
        "holdout": ('Send BCH payout to {val} address',),
    },
    "crypto.wallet.btc_base58": {
        "train": ('BTC wallet: {val} credited', 'Bitcoin deposit address {val} active'),
        "dev": ('BTC address {val} recorded',),
        "holdout": ('Bitcoin payout destination {val} verified',),
    },
    "crypto.wallet.btc_bech32": {
        "train": ('Send BTC to {val} immediately', 'Bech32 Bitcoin wallet {val} registered'),
        "dev": ('BTC bech32 address {val} saved',),
        "holdout": ('Bitcoin settlement wallet {val} active',),
    },
    "crypto.wallet.dash": {
        "train": ('DASH: {val} queued for payout', 'Dash wallet {val} updated'),
        "dev": ('DASH address {val} verified',),
        "holdout": ('Dash transfer destination {val}',),
    },
    "crypto.wallet.doge": {
        "train": ('DOGE: {val} configured', 'Dogecoin wallet {val} active'),
        "dev": ('DOGE wallet {val} added',),
        "holdout": ('Dogecoin deposit address {val}',),
    },
    "crypto.wallet.eth": {
        "train": ('Ethereum wallet: {val} deployed', 'ERC20 wallet {val} verified'),
        "dev": ('ETH address {val} recorded',),
        "holdout": ('Ethereum payout wallet {val}',),
    },
    "crypto.wallet.ltc_bech32": {
        "train": ('Litecoin wallet: {val} active', 'LTC bech32 address {val} confirmed'),
        "dev": ('LTC destination {val} saved',),
        "holdout": ('Litecoin payout to {val}',),
    },
    "crypto.wallet.ltc_legacy": {
        "train": ('LTC: {val} registered', 'Litecoin address {val} confirmed'),
        "dev": ('LTC wallet {val} active',),
        "holdout": ('Litecoin settlement {val} verified',),
    },
    "crypto.wallet.terra": {
        "train": ('Terra wallet: {val} linked', 'Luna address {val} active'),
        "dev": ('Terra address {val} saved',),
        "holdout": ('Terra payout destination {val}',),
    },
    "crypto.wallet.tezos": {
        "train": ('Tezos wallet: {val} active', 'XTZ address {val} verified'),
        "dev": ('Tezos destination {val} stored',),
        "holdout": ('XTZ payout wallet {val}',),
    },
    "crypto.wallet.ton": {
        "train": ('TON wallet: {val} active', 'Toncoin address {val} confirmed'),
        "dev": ('TON: {val} linked',),
        "holdout": ('Toncoin destination {val} verified',),
    },
    "crypto.wallet.trx": {
        "train": ('TRC20 wallet: {val} active', 'Tron address {val} verified'),
        "dev": ('TRX: {val} recorded',),
        "holdout": ('Tron payout wallet {val}',),
    },
    "crypto.wallet.xrp": {
        "train": ('XRP wallet: {val} active', 'Ripple address {val} verified'),
        "dev": ('XRP: {val} saved',),
        "holdout": ('Ripple payout address {val}',),
    },
    "crypto.wallet.zcash": {
        "train": ('ZEC wallet: {val} active', 'Zcash address {val} confirmed'),
        "dev": ('ZEC: {val} recorded',),
        "holdout": ('Zcash settlement address {val}',),
    },
    "finance.iban": {
        "train": ('IBAN: {val} for wire transfer', 'Реквизиты счёта IBAN: {val} указаны.'),
        "dev": ('Bank account IBAN {val} verified',),
        "holdout": ('SWIFT transfer IBAN: {val} approved',),
    },
    "finance.lei": {
        "train": ('LEI: {val} registered for issuer', 'Код LEI {val} эмитента подтверждён.'),
        "dev": ('Legal Entity Identifier LEI: {val}',),
        "holdout": ('Issuer LEI {val} validated in filings',),
    },
    "it.hash.md5": {
        "train": ('checksum md5: {val} verified', 'контрольная сумма md5 {val} совпала'),
        "dev": ('md5 digest {val} logged',),
        "holdout": ('artifact md5: {val} recorded',),
    },
    "it.hash.sha1": {
        "train": ('sha1: {val} computed', 'дайджест sha-1: {val} проверен'),
        "dev": ('sha1 fingerprint {val} stored',),
        "holdout": ('package sha1: {val} verified',),
    },
    "it.hash.sha256": {
        "train": ('sha256: {val} matched', 'контрольная сумма sha256 {val} верна'),
        "dev": ('sha-256 digest {val} archived',),
        "holdout": ('manifest sha256: {val} signed',),
    },
    "it.hash.sha384": {
        "train": ('sha384: {val} verified', 'хэш sha384 {val} записан'),
        "dev": ('sha-384 checksum {val} logged',),
        "holdout": ('digest sha384: {val} published',),
    },
    "it.hash.sha512": {
        "train": ('sha512: {val} confirmed', 'хэш sha512 {val} проверен'),
        "dev": ('sha-512 digest {val} stored',),
        "holdout": ('checksum sha512: {val} validated',),
    },
    "it.pem_certificate": {
        "train": ('TLS certificate:\n{val}\n', 'X509 сертификат:\n{val}\n'),
        "dev": ('Loaded certificate:\n{val}\n',),
        "holdout": ('Pinned x509 certificate:\n{val}\n',),
    },
    "net.ipv4": {
        "train": ('Server IP: {val} accepted connection.', 'Сервер {val} обработал запрос.'),
        "dev": ('Remote host ipv4 {val} responded.',),
        "holdout": ('Endpoint IP {val} logged in audit.',),
    },
    "net.ipv6": {
        "train": ('Host ipv6 {val} listening on port 443.', 'Сервер IPv6 {val} активен.'),
        "dev": ('Listener ip {val} bound.',),
        "holdout": ('Upstream ipv6 endpoint {val} reachable.',),
    },
    "pii.email": {
        "train": ('Contact: {val} for support.', 'Почта сотрудника: {val} указана в профиле.'),
        "dev": ('Reply e-mail: {val} saved.',),
        "holdout": ('Notification email {val} queued.',),
    },
    "pii.geo_coords": {
        "train": ('GPS coordinates: {val} recorded.', 'Координаты объекта: {val} переданы.'),
        "dev": ('Geolocation lat/lon {val} logged.',),
        "holdout": ('Location coords {val} captured.',),
    },
    "pii.social_user_id": {
        "train": ('Профиль в соцсетях: {val} открыт.', 'Social handle: {val} linked.'),
        "dev": ('Telegram contact {val} verified.',),
        "holdout": ('Public profile {val} attached.',),
    },
    "pii.vin": {
        "train": ('VIN: {val} checked in registry.', 'Идентификатор кузова ВИН {val} сверен.'),
        "dev": ('Vehicle VIN {val} inspected.',),
        "holdout": ('Chassis VIN: {val} recorded.',),
    },
    "ru.address": {
        "train": ('Адрес регистрации: {val} подтверждён.', 'Проживает по адресу: {val} постоянно.'),
        "dev": ('Адрес доставки: {val} указан в анкете.',),
        "holdout": ('Зарегистрирован: {val} с прошлого года.',),
    },
    "ru.bank_account": {
        "train": ('Лицевой счёт: {val} открыт в отделении.', 'Банковский счёт {val} активен.'),
        "dev": ('Номер лицевого счёта {val} проверен.',),
        "holdout": ('Зачисление на лицевой счет {val} выполнено.',),
    },
    "ru.bank_account_le": {
        "train": ('Р/с: {val} указан в реквизитах.', 'Расчётный счёт {val} контрагента.'),
        "dev": ('Расчетный счет {val} организации.',),
        "holdout": ('Платёж на р/с {val} отправлен.',),
    },
    "ru.birth_date": {
        "train": ('Дата рождения: {val} указана в анкете.', 'Заявитель родился {val} в городе.'),
        "dev": ('Д.р.: {val} подтверждена справкой.',),
        "holdout": ('Анкетная дата рождения {val} сверена.',),
    },
    "ru.cadastral": {
        "train": ('Кадастровый номер: {val} внесён в ЕГРН.', 'Участок с КН {val} зарегистрирован.'),
        "dev": ('Кадастр недвижимости: {val} проверен.',),
        "holdout": ('Объект Росреестра, кадастровый номер {val} учтён.',),
    },
    "ru.certificate_zags": {
        "train": ('Свидетельство о браке: {val} предъявлено.', 'Актовая запись ЗАГС {val} оформлена.'),
        "dev": ('Свидетельство о браке {val} выдано.',),
        "holdout": ('Бланк ЗАГС: {val} зарегистрирован.',),
    },
    "ru.death_date": {
        "train": ('Дата смерти: {val} внесена в запись.', 'Гражданин скончался {val} по справке.'),
        "dev": ('Дата кончины: {val} подтверждена.',),
        "holdout": ('В архиве зафиксирована дата смерти {val} без расхождений.',),
    },
    "ru.driver_license": {
        "train": ('Водительское удостоверение: {val} проверено.', 'ВУ {val} действительно.'),
        "dev": ('Предъявлено водительское удостоверение {val} в отделении.',),
        "holdout": ('Документ ГИБДД ВУ: {val} внесён.',),
    },
    "ru.education_doc": {
        "train": ('Диплом: {val} зарегистрирован.', 'Номер аттестата {val} подтверждён.'),
        "dev": ('Документ об образовании {val} проверен.',),
        "holdout": ('Номер диплома: {val} внесён в реестр.',),
    },
    "ru.education_level": {
        "train": ('Уровень образования: {val} подтверждён дипломом.', 'Сведения об образовании: {val} в анкете.'),
        "dev": ('Уровень образования кандидата — {val} (по диплому).',),
        "holdout": ('Квалификация и уровень образования: {val} указаны.',),
    },
    "ru.education_license": {
        "train": ('Лицензия Рособрнадзора {val} действует.', 'Образовательная лицензия {val} выдана.'),
        "dev": ('Реестр Рособрнадзора: лицензия {val} активна.',),
        "holdout": ('Действующая образовательная лицензия {val} проверена.',),
    },
    "ru.exec_doc": {
        "train": ('Исполнительное производство № {val} открыто.', 'Постановление ФССП: производство {val} передано.'),
        "dev": ('Исполнительный лист пристав {val} направил.',),
        "holdout": ('Дело ФССП {val} закрыто.',),
    },
    "ru.full_name": {
        "train": ('Клиент: {val} подписал заявление.', 'Получатель: {val} уведомлён.'),
        "dev": ('Заявитель {val} предоставил анкету.',),
        "holdout": ('Плательщик {val} подтвердил перевод.',),
    },
    "ru.identity_doc_type": {
        "train": ('Вид документа, удостоверяющего личность: {val} предъявлен.', 'Тип документа: {val} указан.'),
        "dev": ('Предъявлен вид документа: {val} при проверке.',),
        "holdout": ('Документ, удостоверяющий личность — {val} отсканирован.',),
    },
    "ru.inn.10": {
        "train": ('Реквизиты организации ИНН: {val} по договору.', 'Налогоплательщик юрлицо ИНН {val} зарегистрирован.'),
        "dev": ('Карточка юрлица: ИНН {val} сверен.',),
        "holdout": ('Контрагент указал ИНН: {val} в счёте.',),
    },
    "ru.inn.12": {
        "train": ('Физлицо ИНН: {val} указан в заявлении.', 'Предприниматель ИНН {val} зарегистрирован.'),
        "dev": ('Индивидуальный ИНН {val} подтверждён.',),
        "holdout": ('Реквизиты физлица: ИНН {val} приняты.',),
    },
    "ru.legal_entity_name": {
        "train": ('Контрагент {val} подписал акт сверки.', 'Организация {val} направила оферту.'),
        "dev": ('Юрлицо {val} прошло проверку.',),
        "holdout": ('Наименование организации: {val} в договоре.',),
    },
    "ru.marital_status": {
        "train": ('Семейное положение: {val} указано в анкете.', 'Анкета, семейный статус: {val} отмечен.'),
        "dev": ('Сведения о браке, семейное положение — {val}.',),
        "holdout": ('Семейное положение заявителя: {val} записано.',),
    },
    "ru.military_id": {
        "train": ('УЛВ: {val} предъявлен в военкомат.', 'Военкомат оформил УЛВ {val} при призыве.'),
        "dev": ('Военкомат зарегистрировал документ УЛВ {val} сотруднику.',),
        "holdout": ('Предъявлен УЛВ: {val} в военкомате при приёме.',),
    },
    "ru.military_rank": {
        "train": ('Воинское звание: {val} присвоено приказом.', 'Военнослужащий имеет воинское звание {val} в запасе.'),
        "dev": ('Указано воинское звание: {val} в карточке.',),
        "holdout": ('Звание военнослужащего — {val} подтверждено.',),
    },
    "ru.ogrn": {
        "train": ('ОГРН: {val} внесён в ЕГРЮЛ.', 'Юрлицо с ОГРН {val} действует.'),
        "dev": ('Реквизиты организации ОГРН {val} проверены.',),
        "holdout": ('Поставщик указал ОГРН: {val} в карточке.',),
    },
    "ru.ogrnip": {
        "train": ('ОГРНИП: {val} выдан при регистрации.', 'Запись ИП ОГРНИП {val} актуальна.'),
        "dev": ('Реквизиты индивидуального предпринимателя ОГРНИП {val} сверены.',),
        "holdout": ('Свидетельство ИП, ОГРНИП: {val} подтверждён.',),
    },
    "ru.okpo.10": {
        "train": ('Код ОКПО: {val} присвоен предпринимателю.', 'Статистическая форма ОКПО {val} заполнена.'),
        "dev": ('Указан код ОКПО {val} в анкете.',),
        "holdout": ('Реестр статистики ОКПО: {val} проверен.',),
    },
    "ru.okpo.8": {
        "train": ('Код ОКПО: {val} указан в карточке.', 'Классификатор предприятий ОКПО {val} внесён.'),
        "dev": ('Организация имеет ОКПО {val} по данным Росстата.',),
        "holdout": ('Код ОКПО: {val} сверен с реестром.',),
    },
    "ru.oms": {
        "train": ('Полис ОМС: {val} прикреплён к поликлинике.', 'Медицинский полис ОМС {val} действителен.'),
        "dev": ('Страховой полис ОМС {val} зарегистрирован.',),
        "holdout": ('Предъявлен полис ОМС: {val} на приёме.',),
    },
    "ru.osago": {
        "train": ('Полис ОСАГО: {val} оформлен на год.', 'Страховой полис ОСАГО {val} в базе РСА.'),
        "dev": ('Оформлен полис ОСАГО {val} без ограничений.',),
        "holdout": ('Номер полиса ОСАГО: {val} проверен.',),
    },
    "ru.passport": {
        "train": ('Паспорт: {val} выдан отделом полиции.', 'Предъявлен паспорт {val} при регистрации.'),
        "dev": ('Паспортные данные серия {val} сверены.',),
        "holdout": ('Гражданский паспорт: {val} указан в анкете.',),
    },
    "ru.phone": {
        "train": ('Контактный телефон: {val} доступен днём.', 'Мобильный тел: {val} для связи.'),
        "dev": ('Контактный телефон {val} подтверждён.',),
        "holdout": ('Звонить по номеру телефон: {val} в будни.',),
    },
    "ru.residence_permit": {
        "train": ('ВНЖ: {val} выдан миграционным отделом.', 'Разрешение ВНЖ {val} действительно.'),
        "dev": ('Оформлен ВНЖ {val} на пять лет.',),
        "holdout": ('Предъявлен ВНЖ: {val} при проверке.',),
    },
    "ru.sberbook": {
        "train": ('Номер сберкнижки: {val} указан в заявлении.', 'Сберегательная книжка {val} открыта.'),
        "dev": ('Реквизиты сберкнижки {val} сверены.',),
        "holdout": ('Вклад оформлен на сберкнижки {val} номер.',),
    },
    "ru.security_affiliation": {
        "train": ('Сотрудник ведомства: {val} направлен в командировку.', 'Место службы и ведомство: {val} указаны.'),
        "dev": ('Служащий ведомства {val} прошёл инструктаж.',),
        "holdout": ('Принадлежность к ведомству: {val} подтверждена.',),
    },
    "ru.snils": {
        "train": ('СНИЛС: {val} оформлен в системе.', 'Страховой номер СНИЛС {val} проверен.'),
        "dev": ('Данные СФР, СНИЛС: {val} указан.',),
        "holdout": ('Карточка ПФР: СНИЛС {val} подтверждён.',),
    },
    "ru.state_reg_contract": {
        "train": ('ИКЗ по 44-ФЗ: {val} размещён в ЕИС.', 'Госконтракт № {val} зарегистрирован.'),
        "dev": ('Реестровый номер по 44-ФЗ ИКЗ {val} утверждён.',),
        "holdout": ('ИКЗ госконтракта: {val} проверен.',),
    },
    "ru.vehicle_reg": {
        "train": ('Автомобиль с госномером {val} въехал на парковку.', 'ГРЗ {val} зафиксирован камерой.'),
        "dev": ('Госномер ТС {val} внесён в пропуск.',),
        "holdout": ('Транспортное средство ГРЗ: {val} допущено.',),
    },
    "secret.aws_access_key": {
        "train": ('aws_access_key_id = {val}', 'AWS_ACCESS_KEY_ID={val} exported'),
        "dev": ('access_key: {val} rotated',),
        "holdout": ('aws_access_key={val} active',),
    },
    "secret.aws_secret_key": {
        "train": ('aws_secret_access_key = "{val}"', 'aws_secret_key={val}'),
        "dev": ('secret_access_key: "{val}"',),
        "holdout": ('aws_secret_access_key={val}',),
    },
    "secret.dsn_uri": {
        "train": ('DATABASE_URL={val}', 'connection string {val} loaded'),
        "dev": ('dsn: {val}',),
        "holdout": ('db connection {val} configured',),
    },
    "secret.gcp_api_key": {
        "train": ('FIREBASE_KEY={val}', 'gcp google api key: {val}'),
        "dev": ('GOOGLE_API_KEY={val}',),
        "holdout": ('firebase key {val} provisioned',),
    },
    "secret.generic_api_key": {
        "train": ('api_key: "{val}"', 'x-api-key: {val}'),
        "dev": ('auth_token: "{val}"',),
        "holdout": ('client_secret={val}',),
    },
    "secret.github_pat": {
        "train": ('GITHUB_TOKEN={val}', 'github auth token {val}'),
        "dev": ('gh token {val} configured',),
        "holdout": ('GITHUB_PAT={val}',),
    },
    "secret.gitlab_pat": {
        "train": ('GITLAB_TOKEN={val}', 'gitlab runner token {val}'),
        "dev": ('GITLAB_PAT={val}',),
        "holdout": ('gitlab_token={val}',),
    },
    "secret.jwt": {
        "train": ('Authorization: Bearer {val}', 'jwt token: {val}'),
        "dev": ('Bearer {val} passed',),
        "holdout": ('id_token={val}',),
    },
    "secret.npm_token": {
        "train": ('//registry.npmjs.org/:_authToken={val}', 'NPM_TOKEN={val}'),
        "dev": ('npm registry token {val}',),
        "holdout": ('npm_token={val}',),
    },
    "secret.openai_key": {
        "train": ('OPENAI_API_KEY={val}', 'openai key {val} loaded'),
        "dev": ('OPENAI_KEY={val}',),
        "holdout": ('api_key: {val} for inference',),
    },
    "secret.pem_private_key": {
        "train": ('SSH private key:\n{val}\n', 'TLS key material:\n{val}\n'),
        "dev": ('Loaded private key:\n{val}\n',),
        "holdout": ('Signing private key:\n{val}\n',),
    },
    "secret.pypi_token": {
        "train": ('PYPI_TOKEN={val}', 'twine upload token {val}'),
        "dev": ('pypi token {val}',),
        "holdout": ('TWINE_PASSWORD={val}',),
    },
    "secret.slack_token": {
        "train": ('SLACK_BOT_TOKEN={val}', 'slack webhook token {val}'),
        "dev": ('slack_token={val}',),
        "holdout": ('SLACK_APP_TOKEN={val}',),
    },
    "secret.stripe_key": {
        "train": ('STRIPE_SECRET={val}', 'stripe api key {val}'),
        "dev": ('STRIPE_KEY={val}',),
        "holdout": ('stripe_secret={val}',),
    },
    "secret.telegram_bot_token": {
        "train": ('BOT_TOKEN={val}', 'telegram bot token {val}'),
        "dev": ('TG_TOKEN={val}',),
        "holdout": ('TELEGRAM_BOT_TOKEN={val}',),
    },
    "us.address": {
        "train": ('Mailing address: {val} confirmed.', 'Ship to: {val} on Friday.'),
        "dev": ('Billing address: {val} on file.',),
        "holdout": ('Street address {val} verified.',),
    },
    "us.alien_reg": {
        "train": ('Alien Registration Number: {val} verified.', 'USCIS A-Number {val} filed.'),
        "dev": ('I-551 Alien Number: {val} recorded.',),
        "holdout": ('DHS A-Number {val} active.',),
    },
    "us.apo_fpo_dpo": {
        "train": ('Unit 2050 Box 4190, {val} assigned.', 'Military mailing address {val} active.'),
        "dev": ('PSC 802 Box 12, {val} confirmed.',),
        "holdout": ('Mail routed to {val} depot.',),
    },
    "us.dod_id": {
        "train": ('DoD ID: {val} verified at gate.', 'Department of Defense EDIPI {val} active.'),
        "dev": ('DEERS DoD ID {val} matched.',),
        "holdout": ('CAC EDIPI: {val} authenticated.',),
    },
    "us.driver_license": {
        "train": ('Driver License: {val} scanned at desk.', 'DMV DL {val} verified.'),
        "dev": ('Drivers license {val} entered.',),
        "holdout": ('State driver_license: {val} valid.',),
    },
    "us.ein": {
        "train": ('EIN: {val} filed with IRS.', 'Federal Tax ID {val} verified.'),
        "dev": ('Employer Identification FEIN {val} registered.',),
        "holdout": ('Company EIN {val} on W-9.',),
    },
    "us.full_name": {
        "train": ('Customer: {val} approved the order.', 'Applicant {val} submitted the form.'),
        "dev": ('Employee {val} completed onboarding.',),
        "holdout": ('Contact person {val} signed the notice.',),
    },
    "us.itin": {
        "train": ('ITIN: {val} submitted to IRS.', 'Individual Taxpayer ID {val} active.'),
        "dev": ('Taxpayer ITIN {val} verified.',),
        "holdout": ('IRS ITIN: {val} recorded.',),
    },
    "us.medicare_mbi": {
        "train": ('Medicare MBI: {val} verified for claim.', 'Beneficiary CMS MBI {val} active.'),
        "dev": ('Health insurance MBI {val} confirmed.',),
        "holdout": ('Medicare beneficiary MBI: {val} billed.',),
    },
    "us.npi": {
        "train": ('National Provider NPI: {val} registered.', 'Physician CMS NPI {val} active.'),
        "dev": ('Healthcare provider NPI: {val} verified.',),
        "holdout": ('Medicare provider NPI {val} listed.',),
    },
    "us.nsn": {
        "train": ('NSN: {val} stocked in depot.', 'NATO Stock Number {val} ordered.'),
        "dev": ('National Stock Number {val} shipped.',),
        "holdout": ('Catalog NSN: {val} audited.',),
    },
    "us.passport": {
        "train": ('US Passport: {val} verified at check-in.', 'Passport No: {val} recorded.'),
        "dev": ('Traveler US passport {val} scanned.',),
        "holdout": ('Passport number {val} validated.',),
    },
    "us.phone": {
        "train": ('Phone: {val} available during business hours.', 'Contact telephone {val} on file.'),
        "dev": ('Mobile tel {val} verified.',),
        "holdout": ('Call {val} for support.',),
    },
    "us.rtn": {
        "train": ('ABA Routing: {val} for ACH transfer.', 'Bank routing number {val} verified.'),
        "dev": ('Wire transit ABA {val} confirmed.',),
        "holdout": ('ACH RTN: {val} selected.',),
    },
    "us.sevis": {
        "train": ('SEVIS ID: {val} active on I-20.', 'Student F-1 SEVIS {val} verified.'),
        "dev": ('DS-2019 SEVIS ID {val} registered.',),
        "holdout": ('Exchange visitor SEVIS: {val} valid.',),
    },
    "us.ssn": {
        "train": ('SSN: {val} verified for payroll.', 'Social Security {val} on W-4.'),
        "dev": ('Taxpayer SS# {val} recorded.',),
        "holdout": ('Employee SSN {val} encrypted.',),
    },
    "us.tcn": {
        "train": ('TCN: {val} assigned to freight.', 'Transportation Control {val} tracked.'),
        "dev": ('Shipment TCN {val} dispatched.',),
        "holdout": ('Freight TCN: {val} cleared.',),
    },
    "us.uscis": {
        "train": ('USCIS Case Receipt: {val} updated.', 'Immigration I-797 {val} approved.'),
        "dev": ('USCIS receipt {val} pending.',),
        "holdout": ('Case receipt USCIS: {val} filed.',),
    },
    "us.visa": {
        "train": ('US Visa: {val} stamped at embassy.', 'Nonimmigrant visa number {val} valid.'),
        "dev": ('Visa foil {val} inspected.',),
        "holdout": ('Immigrant US visa {val} recorded.',),
    },
}

# Field column headers for table (record) cases covering all detectors.
_RECORD_FIELDS: dict[str, tuple[str, str]] = {
    "auth.login": ("логин", "username"),
    "auth.password": ("пароль", "password"),
    "auth.password_combo": ("учётные_данные", "логин_пароль"),
    "card.cvv": ("cvv", "код_безопасности"),
    "card.pan": ("номер_карты", "pan"),
    "cn.rin": ("cn_rin", "resident_id"),
    "crypto.bip39_seed": ("сид_фраза", "mnemonic"),
    "crypto.wallet.bch": ("bch_address", "адрес_bch"),
    "crypto.wallet.btc_base58": ("btc_address", "биткоин_адрес"),
    "crypto.wallet.btc_bech32": ("btc_address", "адрес_btc"),
    "crypto.wallet.dash": ("dash_address", "адрес_dash"),
    "crypto.wallet.doge": ("doge_address", "адрес_doge"),
    "crypto.wallet.eth": ("eth_address", "эфир_адрес"),
    "crypto.wallet.ltc_bech32": ("ltc_address", "адрес_ltc"),
    "crypto.wallet.ltc_legacy": ("litecoin_address", "лайткоин_адрес"),
    "crypto.wallet.terra": ("terra_address", "адрес_terra"),
    "crypto.wallet.tezos": ("tezos_address", "адрес_tezos"),
    "crypto.wallet.ton": ("ton_address", "тон_кошелёк"),
    "crypto.wallet.trx": ("trx_address", "адрес_trx"),
    "crypto.wallet.xrp": ("xrp_address", "адрес_xrp"),
    "crypto.wallet.zcash": ("zcash_address", "адрес_zcash"),
    "finance.iban": ("iban", "счет_iban"),
    "finance.lei": ("lei", "код_lei"),
    "it.hash.md5": ("md5", "md5_хэш"),
    "it.hash.sha1": ("sha1", "sha1_хэш"),
    "it.hash.sha256": ("sha256", "sha256_хэш"),
    "it.hash.sha384": ("sha384", "sha384_хэш"),
    "it.hash.sha512": ("sha512", "sha512_хэш"),
    "it.pem_certificate": ("tls_cert", "сертификат_tls"),
    "net.ipv4": ("ip_адрес", "client_ip"),
    "net.ipv6": ("ipv6_адрес", "ipv6"),
    "pii.email": ("почта", "email"),
    "pii.geo_coords": ("координаты", "geolocation"),
    "pii.social_user_id": ("telegram", "social_profile"),
    "pii.vin": ("вин", "vin"),
    "ru.address": ("адрес_регистрации", "адрес"),
    "ru.bank_account": ("лицевой_счет", "bank_account"),
    "ru.bank_account_le": ("расчетный_счет", "settlement_account"),
    "ru.birth_date": ("дата_рождения", "birth_date"),
    "ru.cadastral": ("кадастровый_номер", "cadastral_number"),
    "ru.certificate_zags": ("свидетельство_загс", "zags_certificate"),
    "ru.death_date": ("дата_смерти", "death_date"),
    "ru.driver_license": ("водительское_удостоверение", "driver_license"),
    "ru.education_doc": ("номер_диплома", "education_doc"),
    "ru.education_level": ("уровень_образования", "education_level"),
    "ru.education_license": ("education_license", "лицензия"),
    "ru.exec_doc": ("исполнительное_производство", "exec_doc"),
    "ru.full_name": ("фио", "fio"),
    "ru.identity_doc_type": ("вид_документа", "identity_doc_type"),
    "ru.inn.10": ("инн_контрагента", "inn"),
    "ru.inn.12": ("inn_fl", "инн"),
    "ru.legal_entity_name": ("контрагент", "наименование_юл"),
    "ru.marital_status": ("семейное_положение", "marital_status"),
    "ru.military_id": ("военный_билет", "military_id"),
    "ru.military_rank": ("воинское_звание", "military_rank"),
    "ru.ogrn": ("огрн", "ogrn"),
    "ru.ogrnip": ("огрнип", "ogrnip"),
    "ru.okpo.10": ("код_окпо", "okpo"),
    "ru.okpo.8": ("окпо", "okpo_code"),
    "ru.oms": ("полис_омс", "oms"),
    "ru.osago": ("полис_осаго", "osago"),
    "ru.passport": ("паспортные_данные", "паспорт"),
    "ru.phone": ("телефон", "ru_phone"),
    "ru.residence_permit": ("вид_на_жительство", "внж"),
    "ru.sberbook": ("номер_сберкнижки", "sberbook"),
    "ru.security_affiliation": ("ведомство", "security_affiliation"),
    "ru.snils": ("снилс", "snils"),
    "ru.state_reg_contract": ("икз", "state_reg_contract"),
    "ru.vehicle_reg": ("госномер", "vehicle_reg"),
    "secret.aws_access_key": ("aws_access_key_id", "ключ_aws"),
    "secret.aws_secret_key": ("aws_secret_access_key", "секретный_ключ_aws"),
    "secret.dsn_uri": ("database_url", "строка_подключения"),
    "secret.gcp_api_key": ("gcp_api_key", "ключ_gcp"),
    "secret.generic_api_key": ("api_key", "апи_ключ"),
    "secret.github_pat": ("github_token", "токен_github"),
    "secret.gitlab_pat": ("gitlab_token", "токен_gitlab"),
    "secret.jwt": ("jwt", "jwt_токен"),
    "secret.npm_token": ("npm_token", "токен_npm"),
    "secret.openai_key": ("openai_api_key", "ключ_openai"),
    "secret.pem_private_key": ("private_key", "приватный_ключ"),
    "secret.pypi_token": ("pypi_token", "токен_pypi"),
    "secret.slack_token": ("slack_token", "токен_slack"),
    "secret.stripe_key": ("stripe_key", "ключ_stripe"),
    "secret.telegram_bot_token": ("telegram_token", "телеграм_токен"),
    "us.address": ("street_address", "us_address"),
    "us.alien_reg": ("alien_reg", "a_number"),
    "us.apo_fpo_dpo": ("military_address", "apo_fpo_dpo"),
    "us.dod_id": ("edipi", "dod_id"),
    "us.driver_license": ("dl_number", "drivers_license"),
    "us.ein": ("ein", "fein"),
    "us.full_name": ("full_name", "customer_name"),
    "us.itin": ("itin", "irs_itin"),
    "us.medicare_mbi": ("medicare_mbi", "mbi"),
    "us.npi": ("npi", "npi_number"),
    "us.nsn": ("nsn", "stock_number"),
    "us.passport": ("us_passport", "passport_number"),
    "us.phone": ("us_phone", "phone_number"),
    "us.rtn": ("routing_number", "rtn"),
    "us.sevis": ("sevis_id", "sevis_number"),
    "us.ssn": ("social_security", "ssn"),
    "us.tcn": ("tcn", "transportation_control"),
    "us.uscis": ("uscis_number", "receipt_number"),
    "us.visa": ("us_visa", "visa_number"),
}

_HIGH_RECALL_TEXT_DETECTORS: tuple[str, ...] = (
    "ru.inn.10",
    "ru.inn.12",
    "ru.ogrn",
    "ru.ogrnip",
    "ru.snils",
    "card.pan",
    "finance.iban",
    "finance.lei",
    "pii.vin",
    "us.npi",
    "us.rtn",
    "us.ssn",
    "us.medicare_mbi",
    "ru.bank_account",
    "ru.bank_account_le",
    "crypto.wallet.eth",
)

_HEADERLESS_CELL_DETECTORS: tuple[str, ...] = (
    "card.pan",
    "finance.iban",
    "finance.lei",
    "ru.inn.12",
    "ru.snils",
    "ru.ogrn",
    "ru.ogrnip",
    "ru.cadastral",
    "ru.legal_entity_name",
    "pii.email",
    "pii.geo_coords",
    "crypto.wallet.eth",
    "crypto.wallet.btc_bech32",
    "us.address",
    "ru.address",
    "cn.rin",
)


def _primary_slice(detector_key: str) -> str:
    if detector_key in _CONFIG_LOG_KEYS:
        return "configs_logs.jsonl"
    if detector_key in _CJK_PRIMARY_KEYS:
        return "prose_cjk.jsonl"
    if detector_key in _EN_PRIMARY_KEYS or detector_key.startswith("us."):
        return "prose_en.jsonl"
    return "prose_ru.jsonl"


def _tags_for(detector_key: str, extra: list[str] | None = None) -> list[str]:
    tags: list[str] = []
    if detector_key in TIER1_DETECTORS:
        tags.append("tier1")
    if extra:
        for t in extra:
            if t not in tags:
                tags.append(t)
    return tags


def _expected_for_text(text: str, detector_key: str, val: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if detector_key == "auth.password_combo":
        email_part, pass_part = val.split(":", 1)
        s1, e1 = utf8_span(text, email_part)
        s2, e2 = utf8_span(text, pass_part)
        items.append({"detector_key": "pii.email", "value": email_part, "start": s1, "end": e1})
        items.append({"detector_key": "auth.password_combo", "value": pass_part, "start": s2, "end": e2})
        return items
    s, e = utf8_span(text, val)
    items.append({"detector_key": detector_key, "value": val, "start": s, "end": e})
    return items


def _expected_for_record(fields: list[dict[str, str]], col_idx: int, detector_key: str, val: str) -> list[dict[str, Any]]:
    cell_val = fields[col_idx]["value"]
    if detector_key == "auth.password_combo":
        email_part, pass_part = val.split(":", 1)
        s1, e1 = utf8_span(cell_val, email_part)
        s2, e2 = utf8_span(cell_val, pass_part)
        return [
            {"detector_key": "pii.email", "value": email_part, "field_index": col_idx, "start": s1, "end": e1},
            {"detector_key": "auth.password_combo", "value": pass_part, "field_index": col_idx, "start": s2, "end": e2},
        ]
    s, e = utf8_span(cell_val, val)
    return [{"detector_key": detector_key, "value": val, "field_index": col_idx, "start": s, "end": e}]


def _record_signature(fields: list[dict[str, str]]) -> tuple[tuple[str, str], ...]:
    return tuple((f["name"].strip().lower(), f["value"].strip()) for f in fields)


class _Deduplicator:
    """Ensures zero cross-split overlaps on id, text, and normalized record fields."""

    def __init__(self) -> None:
        self.ids: set[str] = set()
        self.texts: set[str] = set()
        self.records: set[tuple[tuple[str, str], ...]] = set()

    def register(self, case: dict[str, Any]) -> bool:
        cid = case["id"]
        if cid in self.ids:
            return False
        if case["medium"] == "text":
            txt = case["text"]
            if txt in self.texts:
                return False
            self.texts.add(txt)
        else:
            sig = _record_signature(case["fields"])
            if sig in self.records:
                return False
            self.records.add(sig)
        self.ids.add(cid)
        return True


def _build_text_case(
    rng: random.Random,
    dedup: _Deduplicator,
    split: str,
    case_id: str,
    detector_key: str,
    profile: str = "balanced",
    tags: list[str] | None = None,
    template_override: str | None = None,
) -> dict[str, Any]:
    templates = _TEXT_TEMPLATES[detector_key][split]
    for _ in range(32):
        val = gen_value(rng, detector_key)
        tmpl = template_override if template_override is not None else rng.choice(templates)
        text = tmpl.format(val=val)
        case = {
            "id": case_id,
            "split": split,
            "tags": _tags_for(detector_key, tags),
            "medium": "text",
            "profile": profile,
            "text": text,
            "expected": _expected_for_text(text, detector_key, val),
            "forbidden_detectors": list(_FORBIDDEN_COMPETITORS.get(detector_key, ())),
        }
        if dedup.register(case):
            return case
    raise RuntimeError(f"Failed to produce unique text case {case_id} for {detector_key}")


def _build_record_case(
    rng: random.Random,
    dedup: _Deduplicator,
    split: str,
    case_id: str,
    detector_key: str,
    col_name: str,
    profile: str = "balanced",
    tags: list[str] | None = None,
    extra_cols: list[tuple[str, str]] | None = None,
    forbidden_extra: list[str] | None = None,
) -> dict[str, Any]:
    for _ in range(32):
        val = gen_value(rng, detector_key)
        fields: list[dict[str, str]] = []
        if extra_cols:
            for k, v in extra_cols:
                fields.append({"name": k, "value": v})
        target_idx = len(fields)
        fields.append({"name": col_name, "value": val})
        forb = list(_FORBIDDEN_COMPETITORS.get(detector_key, ()))
        if forbidden_extra:
            for f in forbidden_extra:
                if f not in forb:
                    forb.append(f)
        case = {
            "id": case_id,
            "split": split,
            "tags": _tags_for(detector_key, tags),
            "medium": "record",
            "profile": profile,
            "fields": fields,
            "expected": _expected_for_record(fields, target_idx, detector_key, val),
            "forbidden_detectors": forb,
        }
        if dedup.register(case):
            return case
    raise RuntimeError(f"Failed to produce unique record case {case_id} for {detector_key}")


def _build_negative_cases_for_split(
    rng: random.Random,
    dedup: _Deduplicator,
    split: str,
) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {f: [] for f in SLICE_FILES}
    split_salt = {"train": "отдел-А", "dev": "отдел-Б", "holdout": "отдел-В"}[split]
    split_tag_en = {"train": "alpha", "dev": "beta", "holdout": "gamma"}[split]

    # Negative Russian prose
    ru_traps = [
        (
            f"Рядовая задача для сотрудников {split_salt} № {rng.randint(100, 999)} отчётного периода.",
            ["ru.full_name", "ru.military_rank"],
        ),
        (
            f"Заказ {split_salt}: цена {rng.randint(1200, 9900)} руб., сумма {rng.randint(10000, 95000)} руб., остаток 14 шт.",
            ["ru.inn.10", "ru.phone", "card.pan"],
        ),
        (
            f"ИНН 8{rng.randint(900, 999)}{rng.randint(1000000, 9999999)} — неверный контрольный разряд и ложный телефон ({split_salt}).",
            ["ru.phone", "us.phone"],
        ),
        (
            f"Артикул товара {rng.randint(1000, 9999)}-{rng.randint(1000, 9999)}-{rng.randint(1000, 9999)} обновлён в каталоге {split_salt}.",
            ["card.pan", "ru.snils"],
        ),
    ]
    for i, (txt, forb) in enumerate(ru_traps):
        c = {
            "id": f"{split}_prose_ru_neg_{i:02d}",
            "split": split,
            "tags": ["negative_trap"],
            "medium": "text",
            "profile": "balanced",
            "text": txt,
            "expected": [],
            "forbidden_detectors": forb,
        }
        if dedup.register(c):
            out["prose_ru.jsonl"].append(c)

    # Negative English prose
    en_traps = [
        (
            f"Build artifact {split_tag_en} v{rng.randint(2, 9)}.{rng.randint(10, 49)}.{rng.randint(100, 999)} published on mirror.",
            ["net.ipv4", "pii.geo_coords"],
        ),
        (
            f"Assets sprite-{split_tag_en}@2x.png and badge-{split_tag_en}@3x.svg bundled.",
            ["pii.email"],
        ),
        (
            f"Pointer 0x{rng.getrandbits(160):040x} in crash dump {split_tag_en} frame.",
            ["crypto.wallet.eth"],
        ),
        (
            f"CSS @media rule and @admin reference in {split_tag_en} styleguide.",
            ["pii.social_user_id"],
        ),
    ]
    for i, (txt, forb) in enumerate(en_traps):
        c = {
            "id": f"{split}_prose_en_neg_{i:02d}",
            "split": split,
            "tags": ["negative_trap"],
            "medium": "text",
            "profile": "balanced",
            "text": txt,
            "expected": [],
            "forbidden_detectors": forb,
        }
        if dedup.register(c):
            out["prose_en.jsonl"].append(c)

    # CJK prose cases (including non-PII CJK and CJK + Tier1 identifiers)
    cjk_traps = [
        (
            f"系统构建版本 {split_tag_en} v{rng.randint(1, 5)}.{rng.randint(0, 9)}.{rng.randint(10, 99)} 已完成校验，不含个人敏感信息。",
            ["cn.rin", "net.ipv4"],
        ),
        (
            f"仓库货号 SKU-{rng.randint(100000, 999999)} 数量 {rng.randint(10, 99)} 单价 {rng.randint(100, 999)}.50 元（{split_tag_en}）。",
            ["cn.rin", "ru.inn.10"],
        ),
    ]
    for i, (txt, forb) in enumerate(cjk_traps):
        c = {
            "id": f"{split}_prose_cjk_neg_{i:02d}",
            "split": split,
            "tags": ["negative_trap", "cjk"],
            "medium": "text",
            "profile": "balanced",
            "text": txt,
            "expected": [],
            "forbidden_detectors": forb,
        }
        if dedup.register(c):
            out["prose_cjk.jsonl"].append(c)

    # Extra CJK positive cases with Tier-1 entities
    cjk_pos = [
        ("pii.email", f"联系人邮箱 {{val}} 已添加到通知列表（{split_tag_en}）。"),
        ("net.ipv4", f"节点服务器地址 {{val}} 运行正常（{split_tag_en}）。"),
        ("finance.iban", f"国际汇款账号 IBAN {{val}} 审核通过（{split_tag_en}）。"),
    ]
    for i, (key, tmpl) in enumerate(cjk_pos):
        out["prose_cjk.jsonl"].append(
            _build_text_case(rng, dedup, split, f"{split}_prose_cjk_pos_{i:02d}", key, tags=["cjk"], template_override=tmpl)
        )

    # Negative configs/logs
    cfg_traps = [
        (
            f'password = os.environ.get("APP_PASS_{split_tag_en.upper()}")\napi_key = config.get("svc_key_{split_tag_en}")',
            ["auth.password", "secret.generic_api_key"],
        ),
        (
            f'{{"password": "changeme", "api_key": "your_api_key_here", "env": "{split_tag_en}"}}',
            ["auth.password", "secret.generic_api_key"],
        ),
        (
            f"STRIPE_PUBLISHABLE_KEY=pk_live_{rng.randint(100000, 999999)}AbCdEfGhIjKlMnOpQrSt ({split_tag_en})",
            ["secret.stripe_key"],
        ),
        (
            f"upstream_invalid: 999.1.{rng.randint(10, 99)}.3 and time 12:34:56 ({split_tag_en})",
            ["net.ipv4", "net.ipv6"],
        ),
    ]
    for i, (txt, forb) in enumerate(cfg_traps):
        c = {
            "id": f"{split}_configs_neg_{i:02d}",
            "split": split,
            "tags": ["negative_trap"],
            "medium": "text",
            "profile": "balanced",
            "text": txt,
            "expected": [],
            "forbidden_detectors": forb,
        }
        if dedup.register(c):
            out["configs_logs.jsonl"].append(c)

    # Negative damping tables (RU + EN business columns with numeric traps)
    neg_tables = [
        (
            [
                {"name": "цена", "value": gen_ru_inn_10(rng)},
                {"name": "сумма", "value": gen_us_npi(rng)},
                {"name": "артикул", "value": f"{rng.randint(10000000, 99999999)}"},
                {"name": "заказ", "value": f"{rng.randint(1000000000, 9999999999)}"},
            ],
            ["ru.inn.10", "us.npi", "us.dod_id", "ru.okpo.8", "ru.phone"],
        ),
        (
            [
                {"name": "price", "value": f"{rng.randint(100, 999)}"},
                {"name": "ts", "value": f"{rng.randint(1700000000, 1769999999)}"},
                {"name": "sku", "value": f"SKU-{split_tag_en.upper()}-{rng.randint(1000, 9999)}"},
                {"name": "updated", "value": f"{rng.randint(1700000000, 1769999999)}"},
            ],
            ["card.cvv", "ru.inn.10", "us.npi", "us.dod_id"],
        ),
        (
            [
                {"name": "количество", "value": f"{rng.randint(10, 999)}"},
                {"name": "order_id", "value": gen_ru_oms(rng, spaced=False)},
                {"name": "дата", "value": f"{rng.randint(10, 28)}.0{rng.randint(1, 9)}.202{rng.randint(0, 5)}"},
            ],
            ["card.cvv", "card.pan", "ru.oms", "ru.birth_date", "ru.death_date"],
        ),
    ]
    for i, (flds, forb) in enumerate(neg_tables):
        c = {
            "id": f"{split}_tables_neg_{i:02d}",
            "split": split,
            "tags": ["negative_trap", "table_damping"],
            "medium": "record",
            "profile": "balanced",
            "fields": flds,
            "expected": [],
            "forbidden_detectors": forb,
        }
        if dedup.register(c):
            out["tables.jsonl"].append(c)

    return out


def generate_all_splits(base_seed: int = 20250101) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Generate train (~50%), dev (~25%), and holdout (~25%) with 0 overlaps and 100% coverage."""
    dedup = _Deduplicator()
    result: dict[str, dict[str, list[dict[str, Any]]]] = {
        s: {f: [] for f in SLICE_FILES} for s in SPLITS
    }

    for split in SPLITS:
        rng = random.Random(base_seed + SPLIT_SEEDS[split])
        out = result[split]

        # 1. Cover ALL 103 detectors in text medium in every split.
        #    For train, add 2 distinct text cases per detector (where multiple templates exist)
        #    so train holds ~50% of total cases.
        for det in ALL_103_DETECTORS:
            slice_name = _primary_slice(det)
            out[slice_name].append(
                _build_text_case(
                    rng, dedup, split, f"{split}_{det.replace('.', '_')}_t0", det
                )
            )
            if split == "train":
                # Second text variation or table record in train for ~50/25/25 sizing
                out["tables.jsonl"].append(
                    _build_record_case(
                        rng,
                        dedup,
                        split,
                        f"{split}_{det.replace('.', '_')}_r0",
                        det,
                        col_name=_RECORD_FIELDS[det][0],
                        extra_cols=[("цена", f"{rng.randint(150, 9900)}.50"), ("артикул", f"A-{rng.randint(1000, 9999)}")],
                    )
                )

        # 2. Add structured table cases in dev and holdout too (covering Russian, English,
        #    and unknown headers "" / "col_1" / "data").
        if split in ("dev", "holdout"):
            # Pick half from ALL_103_DETECTORS (first/second Russian/English headers) + headerless cells
            for idx, det in enumerate(ALL_103_DETECTORS):
                if (idx % 2 == 0 and split == "dev") or (idx % 2 == 1 and split == "holdout"):
                    col = _RECORD_FIELDS[det][0] if idx % 3 != 0 else _RECORD_FIELDS[det][1]
                    out["tables.jsonl"].append(
                        _build_record_case(
                            rng,
                            dedup,
                            split,
                            f"{split}_{det.replace('.', '_')}_r0",
                            det,
                            col_name=col,
                            extra_cols=[("сумма", f"{rng.randint(500, 45000)}.00"), ("заказ", f"ORD-{rng.randint(100, 999)}")],
                        )
                    )
            for idx, det in enumerate(_HEADERLESS_CELL_DETECTORS):
                col = rng.choice(["", "col_1", "data"])
                out["tables.jsonl"].append(
                    _build_record_case(
                        rng,
                        dedup,
                        split,
                        f"{split}_hdrless_{det.replace('.', '_')}_{idx:02d}",
                        det,
                        col_name=col,
                        tags=["headerless"],
                    )
                )
        else:
            # Train also gets headerless table cases and a second prose variant for balanced sizing
            for idx, det in enumerate(_HEADERLESS_CELL_DETECTORS):
                col = rng.choice(["", "col_1", "data"])
                out["tables.jsonl"].append(
                    _build_record_case(
                        rng,
                        dedup,
                        split,
                        f"{split}_hdrless_{det.replace('.', '_')}_{idx:02d}",
                        det,
                        col_name=col,
                        tags=["headerless"],
                    )
                )
            for det in ALL_103_DETECTORS:
                slice_name = _primary_slice(det)
                out[slice_name].append(
                    _build_text_case(
                        rng, dedup, split, f"{split}_{det.replace('.', '_')}_t1", det
                    )
                )

        # 3. High-recall cases in every split (bare values without explicit keywords).
        hr_count = len(_HIGH_RECALL_TEXT_DETECTORS) if split == "train" else len(_HIGH_RECALL_TEXT_DETECTORS) // 2
        offset = 0 if split != "holdout" else len(_HIGH_RECALL_TEXT_DETECTORS) // 2
        for i in range(hr_count):
            det = _HIGH_RECALL_TEXT_DETECTORS[(offset + i) % len(_HIGH_RECALL_TEXT_DETECTORS)]
            slice_name = "prose_ru.jsonl" if det.startswith("ru.") else "prose_en.jsonl"
            tmpl = (
                f"Запись реестра № {rng.randint(100, 999)}: {{val}} подтверждена."
                if slice_name == "prose_ru.jsonl"
                else f"Registry entry #{rng.randint(100, 999)}: {{val}} confirmed."
            )
            out[slice_name].append(
                _build_text_case(
                    rng,
                    dedup,
                    split,
                    f"{split}_hr_{det.replace('.', '_')}_{i:02d}",
                    det,
                    profile="high_recall",
                    tags=["high_recall"],
                    template_override=tmpl,
                )
            )

        # 4. Negative traps & cross-pack disambiguation per split
        neg_map = _build_negative_cases_for_split(rng, dedup, split)
        for slice_name, items in neg_map.items():
            out[slice_name].extend(items)

        # 5. Add extra configs_logs multi-secret & log cases in train to balance ~50/25/25
        if split == "train":
            for i in range(12):
                k1 = rng.choice(["secret.github_pat", "secret.stripe_key", "secret.openai_key", "secret.gitlab_pat"])
                k2 = rng.choice(["net.ipv4", "it.hash.sha256", "pii.email"])
                v1 = gen_value(rng, k1)
                v2 = gen_value(rng, k2)
                txt = f"timestamp=2025-01-15T10:{i:02d}:00Z host={v2} token={v1}"
                s1, e1 = utf8_span(txt, v1)
                s2, e2 = utf8_span(txt, v2)
                c = {
                    "id": f"train_cfg_multi_{i:02d}",
                    "split": "train",
                    "tags": ["tier1", "multi_entity"],
                    "medium": "text",
                    "profile": "balanced",
                    "text": txt,
                    "expected": [
                        {"detector_key": k2, "value": v2, "start": s2, "end": e2},
                        {"detector_key": k1, "value": v1, "start": s1, "end": e1},
                    ],
                    "forbidden_detectors": ["secret.generic_api_key"],
                }
                if dedup.register(c):
                    out["configs_logs.jsonl"].append(c)

    return result


def write_splits(out_root: Path, base_seed: int = 20250101) -> dict[str, int]:
    """Generate and write all splits under out_root/splits/{train,dev,holdout}."""
    data = generate_all_splits(base_seed=base_seed)
    counts: dict[str, int] = {}
    for split in SPLITS:
        split_dir = out_root / "splits" / split
        split_dir.mkdir(parents=True, exist_ok=True)
        total_split = 0
        for fname in SLICE_FILES:
            rows = data[split][fname]
            total_split += len(rows)
            content = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
            (split_dir / fname).write_text(content, encoding="utf-8")
        counts[split] = total_split
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate deterministic train/dev/holdout JSONL splits.")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent.parent, help="Output root directory")
    parser.add_argument("--seed", type=int, default=20250101, help="Base PRNG seed")
    args = parser.parse_args()
    counts = write_splits(args.out, base_seed=args.seed)
    total = sum(counts.values())
    print(f"Generated splits under {args.out / 'splits'}: {counts} (total={total})")


if __name__ == "__main__":
    main()
