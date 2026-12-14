# Angry Data Scanner Benchmarks (`angryscan-benchmarks`)

Benchmark corpus, negative-noise dataset, and multi-format synthetic documents for evaluating and calibrating [Angry Data Scanner](https://github.com/angryscan/angryscan) (`angryscan`) and detector packs (`angryscan-detectors`).

## Zero Real PII Policy

All data in this repository is **100% synthetic** and generated deterministically by Python 3 standard-library scripts using fixed PRNG seeds (`random.Random(seed)`):

- **Zero real personal data (PII)** of living or deceased individuals.
- **Zero real credentials, API tokens, private keys, or third-party leaks.**
- Identifiers with algorithmic checksums (Luhn PANs, INN-10/12, SNILS, OGRN/OGRNIP, OKPO-8/10, IBAN Mod97, LEI ISO 7064 Mod97, OMS, VIN ISO 3779, US NPI/RTN, CN RIN GB 11643, crypto Base58Check/Bech32/CashAddr/TON CRC16/BIP-39) are synthesized directly from seeded PRNG payloads with computed check digits/checksums.

## Repository Structure

- `splits/` — 3-way labeled JSONL splits compatible with `angryscan pack test` (`CorpusCase` schema with exact UTF-8 byte `[start, end)` spans, `split`, `tags`, `profile`, `forbidden_detectors`, and 100% coverage of all 103 detectors in every split):
  - `splits/train/` (~50%): `prose_ru.jsonl`, `prose_en.jsonl`, `prose_cjk.jsonl`, `tables.jsonl`, `configs_logs.jsonl`
  - `splits/dev/` (~25%): threshold tuning, LLR calibration, and overfitting diagnostics
  - `splits/holdout/` (~25%): frozen blind evaluation split
- `negative_noise/` — `>= 5 MiB` of pure synthetic negative noise (`expected: []`, `tags: ["negative_noise"]`): multi-paragraph RU/EN prose, Rust/Python/TypeScript code, HTTP/system logs, financial/warehouse tables, and CJK technical text.
- `documents/` — 60–100 synthetic files covering all 14 `ads-extract` formats (`.txt`, `.csv`, `.tsv`, `.json`, `.jsonl`, `.yaml`, `.xml`, `.html`, `.docx`, `.xlsx`, `.ods`, `.odt`, `.pdf`, `.zip`) plus `documents/manifest.jsonl`.
- `generators/` — Pure Python 3 stdlib deterministic generators and corpus integrity checks:
  - `generators/gen_splits.py`
  - `generators/gen_negative_noise.py`
  - `generators/gen_documents.py`
  - `generators/generate_all.py`
  - `generators/check_splits.py`
- `tests/` — Unit tests (`unittest`) for generators and validation checks.

## Frozen `holdout` Rule

`splits/holdout/` is a **strictly frozen blind evaluation split**:

- **Do not** inspect `holdout` samples to hand-craft detector rules, regexes, dictionaries, or negative lists.
- **Do not** pass `holdout` to `tools/calibrate_llr.py` or any threshold/weight tuning pipeline (only `splits/train/` and `splits/dev/` may be used for calibration and development).
- Run `splits/holdout/` only for final blind evaluation.

## Regeneration and Verification

Requires Python 3 (standard library only, zero third-party packages):

```bash
# Regenerate splits/, negative_noise/, and documents/ deterministically
python3 generators/generate_all.py

# Verify schema, UTF-8 byte spans, 0 cross-split leakage, 103-detector coverage,
# negative_noise >= 5 MiB, and documents/manifest.jsonl
python3 generators/check_splits.py

# Run generator unit tests
python3 -m unittest discover -s tests -v
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
