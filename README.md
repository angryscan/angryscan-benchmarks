# Angry Data Scanner Benchmarks (`angryscan-benchmarks`)

Benchmark corpus, negative-noise dataset, format parity suite, and evaluation/calibration harness for [Angry Data Scanner](https://github.com/angryscan/angryscan) (`angryscan`) and detector packs (`angryscan-detectors`).

## Two-Tier Privacy Policy & Contour Separation (`Tier S` vs `v2`)

This repository separates the **frozen 100% synthetic `Tier S` regression contour** stored in Git from the **real-data and extended `v2` contour** stored strictly locally under `.cache/`:

- **Zero Real PII in Git (`Tier S`):** Everything tracked in `splits/`, `negative_noise/`, `documents/`, and `generators/_synth.py` is **100% synthetic** and generated deterministically with fixed PRNG seeds (`random.Random(seed)`):
  - Zero real personal data (PII) of living or deceased individuals.
  - Zero real credentials, API tokens, private keys, or third-party leaks.
  - Checksummed identifiers (Luhn PANs, INN-10/12, SNILS, OGRN/OGRNIP, OKPO-8/10, IBAN Mod97, LEI ISO 7064 Mod97, OMS, VIN ISO 3779, US NPI/RTN, CN RIN GB 11643, crypto Base58Check/Bech32/CashAddr/TON CRC16/BIP-39) are synthesized from seeded PRNG payloads.
  - `baselines/` stores only sanitized JSON/Markdown summary reports (zero raw PII, secrets, or local `Tier C` paths).
- **Local-Only `v2` & Real Corpora (`.cache/`):** All real external datasets, hosted injections, and `v2` multi-format artifacts live strictly outside Git in `.gitignore`d paths:
  - `.cache/tier_a/`, `.cache/tier_b/`, `.cache/hosted_splits/`, `.cache/documents_v2/`, `.venv/`, `reports/`, `*.enc`, `tmp_eval*/`, `local_corpus/`, `byod/`, `*.byod.*`.
- **Hard Privacy Guards for `Tier A`, `Tier B`, and `Tier C` (BYOD):**
  - **No `--include-raw-values` / legacy runners:** Calling `angryscan pack test` or `tools/eval_documents.py` on `Tier A/B/C` or `.cache/hosted_splits/` is strictly prohibited (`eval_documents.py` rejects `.cache/` and real-tier paths), and `--include-raw-values` is disallowed on real data.
  - **Ephemeral Salted `HMAC-SHA256` for `misses`:** Reports on real datasets never emit raw matched/missed substrings or unsalted `SHA-256` hashes (which are brute-force reversible on bounded identifiers like INN/PAN/CVV/SSN). Deduplication uses `HMAC-SHA256` with a fresh 256-bit random salt generated in RAM per run and never persisted to disk.
  - **`Tier C` (BYOD) & `tmp` Hygiene:** Evaluation of external/private `Tier A/C` binary files runs strictly with `--no-store` and `include_raw_values = false`, writes temporary JSONL outputs only inside a `TemporaryDirectory` (`tmp_eval*/` with `0700`/`0600` permissions) cleaned up in `try...finally`, redacts `source_uri` to an anonymous hash ID, and strips `masked_preview`.

## Migration & File Isolation (`Tier S` vs `v2`)

| Module / Directory | Git / `.gitignore` Status | Role in Benchmark Suite |
|---|---|---|
| `angryscan-detectors/corpus/` | Separate repository | Fast 100% synthetic PR gate (unchanged). |
| `splits/`, `negative_noise/`, `documents/` (`84` files), `generators/{_synth.py, gen_splits.py, gen_documents.py}` | Tracked in Git (`Tier S`, 100% synthetic, 0 PII) | **Frozen regression minimum** for `angryscan pack test --check-parity`. Do not alter `Tier S` behavior. |
| `tools/eval_documents.py` | Tracked in Git (`Tier S` legacy) | Restricted strictly to `documents/` (`Tier S`), rejecting `.cache/` and `Tier A/B/C` paths. |
| `generators/generate_all.py`, `generators/check_splits.py`, `tests/test_{generators,tools}.py`, `README.md` | Tracked in Git | `generate_all.py --mode tier_s` reproduces `Tier S`; `--mode v2` builds `.cache/documents_v2/` and `.cache/hosted_splits/`; `check_splits.py` validates `Tier S` and optional `.cache/` artifacts. |
| `datasets/registry.toml`, `datasets/fetch.py`, `generators/{_synth_v2.py, gen_hosted_splits.py, gen_documents_v2.py}`, `tools/{eval_boundary1.py, eval_boundary2.py, check_venv_licenses.py}` | Tracked in Git (0 real PII) | `Benchmark-First` `v2` evaluation infrastructure and offline license auditor. |
| `.cache/{tier_a, tier_b, hosted_splits, documents_v2}/`, `.venv/`, `reports/`, `*.enc`, `tmp_eval*/`, `local_corpus/`, `byod/`, `*.byod.*` | Strictly in `.gitignore` | Local external corpora, real-hosted injections, `v2` documents, ad-hoc reports, and BYOD inputs. |
| `baselines/` | Tracked in Git (sanitized summaries only) | Frozen JSON/Markdown baseline summaries with SHA-256 provenance pins and zero raw PII. |

## Repository Structure (`Tier S` Core)

- `splits/` — 3-way labeled JSONL splits compatible with `angryscan pack test` (`CorpusCase` schema with exact UTF-8 byte `[start, end)` spans, `split`, `tags`, `profile`, `forbidden_detectors`, and 100% coverage of all 103 detectors in every split):
  - `splits/train/` (~50%): `prose_ru.jsonl`, `prose_en.jsonl`, `prose_cjk.jsonl`, `tables.jsonl`, `configs_logs.jsonl`
  - `splits/dev/` (~25%): threshold tuning, LLR calibration, and overfitting diagnostics
  - `splits/holdout/` (~25%): frozen blind evaluation split
- `negative_noise/` — `>= 5 MiB` of pure synthetic negative noise (`expected: []`, `tags: ["negative_noise"]`): multi-paragraph RU/EN prose, Rust/Python/TypeScript code, HTTP/system logs, financial/warehouse tables, and CJK technical text.
- `documents/` — 84 synthetic files covering `ads-extract` formats (`.txt`, `.csv`, `.tsv`, `.json`, `.jsonl`, `.yaml`, `.xml`, `.html`, `.docx`, `.xlsx`, `.ods`, `.odt`, `.pdf`, `.zip`) plus `documents/manifest.jsonl`.
- `generators/` — Pure Python 3 stdlib deterministic generators and corpus integrity checks (`gen_splits.py`, `gen_negative_noise.py`, `gen_documents.py`, `generate_all.py`, `check_splits.py`).
- `tools/` — Evaluation, calibration, and environment audit scripts (`eval_documents.py`, `calibrate_llr.py`, `check_venv_licenses.py`).
- `tests/` — Unit tests (`unittest`, pure Python 3 stdlib).

## Frozen `holdout` Rule

`splits/holdout/` (and any `holdout` split in `.cache/hosted_splits/`) is a **strictly frozen blind evaluation split**:

- **Do not** inspect `holdout` samples to hand-craft detector rules, regexes, dictionaries, or negative lists.
- **Do not** pass `holdout` (or `Tier B`/`Tier C`/`eval_only = true` datasets) to `tools/calibrate_llr.py` or any threshold/weight tuning pipeline (only `train` and `dev` from allowed `Tier S`/`Tier A` sources may be used for calibration).
- Run `holdout` only for final blind evaluation.

## Regeneration and Verification (Zero Third-Party Dependencies)

The base offline contour (`Tier S`, `stdlib_stress`, `check_splits.py`, `calibrate_llr.py`, `check_venv_licenses.py`, and `unittest`) requires **Python >= 3.11 standard library only** (`dependencies = []` in `pyproject.toml`):

```bash
# Regenerate Tier S splits/, negative_noise/, and documents/ deterministically
python3 generators/generate_all.py

# Verify schema, UTF-8 byte spans, 0 cross-split leakage, 103-detector coverage,
# negative_noise >= 5 MiB, and documents/manifest.jsonl
python3 generators/check_splits.py

# Verify pyproject.toml and requirements-venv.lock license policy offline (no .venv needed)
python3 tools/check_venv_licenses.py

# Run all unit tests (stdlib only)
python3 -m unittest discover -s tests -v
```

## Optional `.venv` Setup & License Policy

For `v2` real-writer document generation (`real_writers`) and `Tier A` Hugging Face / Parquet dataset adapters, an optional **permissive local `.venv`** is defined in `pyproject.toml` and pinned in `requirements-venv.lock`:

```bash
# Create local .venv (never committed; listed in .gitignore)
python3 -m venv .venv

# Install exact audited pins from requirements-venv.lock
.venv/bin/pip install -r requirements-venv.lock

# Or install editable with the optional group:
# .venv/bin/pip install -e ".[venv]"

# Audit both manifest files and installed .venv packages
.venv/bin/python tools/check_venv_licenses.py --check-installed
```

### Strict `.venv` License Rules

- **Permissive direct dependencies only:**
  - `openpyxl` (`MIT`)
  - `python-docx` (`MIT`)
  - `reportlab` (`BSD-3-Clause`; strictly **without** optional `rl-renderPM` / `libart_lgpl`)
  - `odfpy` (**explicit `Apache-2.0` selection** from its dual `Apache-2.0 / GPL-2.0+` license)
  - `pyarrow` (`Apache-2.0`)
  - `Pillow` (`MIT-CMU` / `HPND`; includes **FreeType attribution** per Pillow distribution, and verify system `libfribidi` if text shaping is used)
  - `datasets` (`Apache-2.0`; always invoke with `trust_remote_code=False`)
  - `huggingface_hub` (`Apache-2.0`)
- **`MPL-2.0` allowlist:** `MPL-2.0` is permitted **strictly** for `certifi` and `tqdm` inside the local `.venv` only (never linked into Rust binaries).
- **Hard prohibitions:**
  - `rl-renderPM` (`libart_lgpl`) — forbidden.
  - `py7zr` (`LGPL-2.1+`) — forbidden.
  - `chardet < 7.0` (`LGPL-2.1`) — forbidden (`charset-normalizer` under `MIT` or `chardet >= 7.0` under `0BSD` are permitted).
  - All other `GPL` / `LGPL` / `AGPL` direct or transitive packages — forbidden.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
