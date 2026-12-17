# Baseline Report: M3a Plugin Host & Official Format Plugins

Sanitized deterministic baseline report (zero raw PII, zero secrets, zero local host paths).

## Reproducibility Metadata

- `angryscan_git_sha`: `bb1b0c2bcd4bf4dd82e77483f868ef3c5f90f126320d852d1c1c7e955453feb1`
- `angryscan_detectors_git_sha`: `284805447fb6deba1b93324a4e12452dfef06ab7a2dd192ccbaca1616166a3c3`
- `angryscan_plugins_git_sha`: `033fb85cf617aa453c64b4b98811c5c37001e1ff43095f82bfcf2eb293c89847`
- `benchmark_git_sha`: `45256bf601c56fcb0e85f9f64bdda60d4ec61ca40b0f343747d90a254847648f`
- `python_env_lock_sha256` (`stdlib` / CI): `stdlib-only`
- `python_env_lock_sha256` (`.venv` `real_writers`): `a0078bfb539b40f7de235dd03dcd29feaa9dd6c85588329d9a56f56bd8a5ad4f`
- Signed `.adspack` count: `8` (`min_engine_abi = 1`; SHA-256 pins recorded in `m3a-baseline.json`)
- Official plugins bundle (`*_with_plugins` runs): `6` signed release modules (`ads-extractor-pdfium`, `ads-extractor-libarchive`, `ads-extractor-sqlite`, `ads-extractor-parquet`, `ads-exporter-parquet`, `ads-extractor-legacy-office`)
- Evaluated `Tier A` dataset pins: `nerel, tab` (recorded in `m3a-baseline.json`)

## 0. Frozen `Tier S` Regression Gate

- **`splits/` (`--require-full-coverage --check-parity`):** `TP=734, FP=0, FN=3 | P=1.0000, R=0.9959, F1=0.9980`, `ECE=0.052534434241939265` (M2.5f: `0.052534434241939265`), `Brier=0.01744902066391774` (M2.5f: `0.01744902066391774`), `parity_mismatches=[]`
- **`negative_noise/` (`5770566 bytes`, `5937 cases`):** `FP=0`, `negative_fp_per_mib=0.0`, `passed=True`
- **`documents/` (`84 docs`, 14 formats):** `TP=196, FP=0, FN=0 | P=1.0000, R=1.0000, F1=1.0000`, `negative_trap_hits=0`

## 1. Boundary 1 (`libangryscan.so` C-ABI)

| Corpus | Profile | Exact Micro (P / R / F1) | Overlap (IoU>=0.5) R | Macro_sup R |
|---|---|---|---|---|
| `hosted_splits_holdout` | `balanced` | 0.9553 / 0.4330 / 0.5959 | 0.4433 | 0.5507 |
| `hosted_splits_holdout` | `high_recall` | 0.9241 / 0.4983 / 0.6475 | 0.5088 | 0.6447 |
| `nerel_v1_1_holdout` | `balanced` | 0.8960 / 0.1369 / 0.2375 | 0.1381 | 0.1164 |
| `nerel_v1_1_holdout` | `high_recall` | 0.8175 / 0.1369 / 0.2346 | 0.1381 | 0.1164 |
| `tab_holdout` | `balanced` | 0.0392 / 0.0035 / 0.0065 | 0.0836 | 0.0035 |
| `tab_holdout` | `high_recall` | 0.0392 / 0.0035 / 0.0065 | 0.0836 | 0.0035 |

### `hosted_splits_holdout` `sub_stratum` Diagnostics (`Branch 4` preserved)

| `sub_stratum` | Profile | Support | Exact Micro (P / R / F1) | Overlap (IoU>=0.5) R |
|---|---|---|---|---|
| `nbsp_separator` | `balanced` | 948 | 0.8201 / 0.2838 / 0.4216 | 0.3397 |
| `nbsp_separator` | `high_recall` | 948 | 0.8081 / 0.3376 / 0.4762 | 0.3935 |
| `pdf_hard_wrap` | `balanced` | 884 | 0.3750 / 0.0271 / 0.0506 | 0.0283 |
| `pdf_hard_wrap` | `high_recall` | 884 | 0.1805 / 0.0271 / 0.0472 | 0.0283 |

## 2. Boundary 2 (`documents_v2`: Paired Format Parity & Reveal Check)

| Suite | Profile | Tier | End-to-End (P / R / F1) | Attempted-Only R | FP/raw_MiB | Reveal Check |
|---|---|---|---|---|---|---|
| `real_writers_venv` | `balanced` | `builtin` | 0.9461 / 0.6308 / 0.7569 | 0.6308 | 210.2749 | enabled=True consistent=True objs=5 |
| `real_writers_venv` | `balanced` | `official_plugins` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=5 |
| `real_writers_venv` | `balanced` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=5 |
| `real_writers_venv` | `high_recall` | `builtin` | 0.9348 / 0.7265 / 0.8176 | 0.7265 | 296.5415 | enabled=True consistent=True objs=5 |
| `real_writers_venv` | `high_recall` | `official_plugins` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=5 |
| `real_writers_venv` | `high_recall` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=5 |
| `real_writers_venv_with_plugins` | `balanced` | `builtin` | 0.9461 / 0.6308 / 0.7569 | 0.6308 | 210.2749 | enabled=True consistent=True objs=7 |
| `real_writers_venv_with_plugins` | `balanced` | `official_plugins` | 0.9204 / 0.6420 / 0.7564 | 0.6420 | 393.0850 | enabled=True consistent=True objs=7 |
| `real_writers_venv_with_plugins` | `balanced` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=7 |
| `real_writers_venv_with_plugins` | `high_recall` | `builtin` | 0.9348 / 0.7265 / 0.8176 | 0.7265 | 296.5415 | enabled=True consistent=True objs=7 |
| `real_writers_venv_with_plugins` | `high_recall` | `official_plugins` | 0.9084 / 0.7037 / 0.7930 | 0.7037 | 502.2752 | enabled=True consistent=True objs=7 |
| `real_writers_venv_with_plugins` | `high_recall` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=7 |
| `stdlib_stress` | `balanced` | `builtin` | 0.9566 / 0.6670 / 0.7860 | 0.6670 | 115.6700 | enabled=True consistent=True objs=9 |
| `stdlib_stress` | `balanced` | `official_plugins` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=9 |
| `stdlib_stress` | `balanced` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=9 |
| `stdlib_stress` | `high_recall` | `builtin` | 0.9429 / 0.7547 / 0.8384 | 0.7547 | 174.5197 | enabled=True consistent=True objs=9 |
| `stdlib_stress` | `high_recall` | `official_plugins` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=9 |
| `stdlib_stress` | `high_recall` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=9 |
| `stdlib_stress_with_plugins` | `balanced` | `builtin` | 0.9566 / 0.6670 / 0.7860 | 0.6670 | 115.6700 | enabled=True consistent=True objs=12 |
| `stdlib_stress_with_plugins` | `balanced` | `official_plugins` | 0.9468 / 0.6225 / 0.7511 | 0.6225 | 154.8797 | enabled=True consistent=True objs=12 |
| `stdlib_stress_with_plugins` | `balanced` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=12 |
| `stdlib_stress_with_plugins` | `high_recall` | `builtin` | 0.9429 / 0.7547 / 0.8384 | 0.7547 | 174.5197 | enabled=True consistent=True objs=12 |
| `stdlib_stress_with_plugins` | `high_recall` | `official_plugins` | 0.9308 / 0.7182 / 0.8108 | 0.7182 | 236.3953 | enabled=True consistent=True objs=12 |
| `stdlib_stress_with_plugins` | `high_recall` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=12 |

## 3. Comparison Table (`M2.5f -> M3a`)

| Contour | Slice | Prev F1 | Curr F1 | Delta F1 | Prev R | Curr R | Delta R |
|---|---|---|---|---|---|---|---|
| Tier S `splits/` | `balanced` | 0.9980 | 0.9980 | +0.0000 | 0.9959 | 0.9959 | +0.0000 |
| Tier S `negative_noise/` | `FP/MiB` | 0.0000 | 0.0000 | +0.0000 | n/a | n/a | n/a |
| Tier S `documents/` | `14 formats (84 docs)` | 1.0000 | 1.0000 | +0.0000 | 1.0000 | 1.0000 | +0.0000 |
| B1 `hosted_splits_holdout` | `balanced` | 0.5959 | 0.5959 | +0.0000 | 0.4330 | 0.4330 | +0.0000 |
| B1 `hosted_splits_holdout` | `high_recall` | 0.6475 | 0.6475 | +0.0000 | 0.4983 | 0.4983 | +0.0000 |
| B1 `nerel_v1_1_holdout` | `balanced` | 0.2375 | 0.2375 | +0.0000 | 0.1369 | 0.1369 | +0.0000 |
| B1 `nerel_v1_1_holdout` | `high_recall` | 0.2346 | 0.2346 | +0.0000 | 0.1369 | 0.1369 | +0.0000 |
| B1 `tab_holdout` | `balanced` | 0.0065 | 0.0065 | +0.0000 | 0.0035 | 0.0035 | +0.0000 |
| B1 `tab_holdout` | `high_recall` | 0.0065 | 0.0065 | +0.0000 | 0.0035 | 0.0035 | +0.0000 |
| B2 `real_writers_venv` | `balanced/builtin` | 0.7569 | 0.7569 | +0.0000 | 0.6308 | 0.6308 | +0.0000 |
| B2 `real_writers_venv` | `balanced/official_plugins` (vs `future_plugin`) | 0.1825 | 0.0000 | -0.1825 | 0.1021 | 0.0000 | -0.1021 |
| B2 `real_writers_venv` | `balanced/future_plugin_ocr` (vs `future_plugin`) | 0.1825 | 0.0000 | -0.1825 | 0.1021 | 0.0000 | -0.1021 |
| B2 `real_writers_venv` | `high_recall/builtin` | 0.8176 | 0.8176 | +0.0000 | 0.7265 | 0.7265 | +0.0000 |
| B2 `real_writers_venv` | `high_recall/official_plugins` (vs `future_plugin`) | 0.2063 | 0.0000 | -0.2063 | 0.1171 | 0.0000 | -0.1171 |
| B2 `real_writers_venv` | `high_recall/future_plugin_ocr` (vs `future_plugin`) | 0.2063 | 0.0000 | -0.2063 | 0.1171 | 0.0000 | -0.1171 |
| B2 `real_writers_venv_with_plugins` | `balanced/builtin` | 0.7569 | 0.7569 | +0.0000 | 0.6308 | 0.6308 | +0.0000 |
| B2 `real_writers_venv_with_plugins` | `balanced/official_plugins` (vs `future_plugin`) | 0.1825 | 0.7564 | +0.5738 | 0.1021 | 0.6420 | +0.5399 |
| B2 `real_writers_venv_with_plugins` | `balanced/future_plugin_ocr` (vs `future_plugin`) | 0.1825 | 0.0000 | -0.1825 | 0.1021 | 0.0000 | -0.1021 |
| B2 `real_writers_venv_with_plugins` | `high_recall/builtin` | 0.8176 | 0.8176 | +0.0000 | 0.7265 | 0.7265 | +0.0000 |
| B2 `real_writers_venv_with_plugins` | `high_recall/official_plugins` (vs `future_plugin`) | 0.2063 | 0.7930 | +0.5867 | 0.1171 | 0.7037 | +0.5866 |
| B2 `real_writers_venv_with_plugins` | `high_recall/future_plugin_ocr` (vs `future_plugin`) | 0.2063 | 0.0000 | -0.2063 | 0.1171 | 0.0000 | -0.1171 |
| B2 `stdlib_stress` | `balanced/builtin` | 0.7861 | 0.7860 | -0.0001 | 0.6661 | 0.6670 | +0.0010 |
| B2 `stdlib_stress` | `balanced/official_plugins` (vs `future_plugin`) | 0.2859 | 0.0000 | -0.2859 | 0.1707 | 0.0000 | -0.1707 |
| B2 `stdlib_stress` | `balanced/future_plugin_ocr` (vs `future_plugin`) | 0.2859 | 0.0000 | -0.2859 | 0.1707 | 0.0000 | -0.1707 |
| B2 `stdlib_stress` | `high_recall/builtin` | 0.8385 | 0.8384 | -0.0002 | 0.7534 | 0.7547 | +0.0012 |
| B2 `stdlib_stress` | `high_recall/official_plugins` (vs `future_plugin`) | 0.3219 | 0.0000 | -0.3219 | 0.1978 | 0.0000 | -0.1978 |
| B2 `stdlib_stress` | `high_recall/future_plugin_ocr` (vs `future_plugin`) | 0.3219 | 0.0000 | -0.3219 | 0.1978 | 0.0000 | -0.1978 |
| B2 `stdlib_stress_with_plugins` | `balanced/builtin` | 0.7861 | 0.7860 | -0.0001 | 0.6661 | 0.6670 | +0.0010 |
| B2 `stdlib_stress_with_plugins` | `balanced/official_plugins` (vs `future_plugin`) | 0.2859 | 0.7511 | +0.4652 | 0.1707 | 0.6225 | +0.4518 |
| B2 `stdlib_stress_with_plugins` | `balanced/future_plugin_ocr` (vs `future_plugin`) | 0.2859 | 0.0000 | -0.2859 | 0.1707 | 0.0000 | -0.1707 |
| B2 `stdlib_stress_with_plugins` | `high_recall/builtin` | 0.8385 | 0.8384 | -0.0002 | 0.7534 | 0.7547 | +0.0012 |
| B2 `stdlib_stress_with_plugins` | `high_recall/official_plugins` (vs `future_plugin`) | 0.3219 | 0.8108 | +0.4890 | 0.1978 | 0.7182 | +0.5204 |
| B2 `stdlib_stress_with_plugins` | `high_recall/future_plugin_ocr` (vs `future_plugin`) | 0.3219 | 0.0000 | -0.3219 | 0.1978 | 0.0000 | -0.1978 |

### Tier Denominator & Fixture Notes

- Built-in tier expanded from 18 to 22 extractors (`eml`, `mbox`, `rtf`, `epub`, and pure-stdlib `lzma` `7z` moved from `future_plugin` to `builtin`), shifting the `builtin` denominator.
- Previous `future_plugin` tier split into `official_plugins` (`pdf_complex`, `sqlite`, `parquet`, `ole2`, `doc`, `xls`, `ppt`, `msg`, `rar`) and `future_plugin_ocr` (`pdf_scanned`, `png`, `tiff`).
- `ole2` fixture upgraded from minimal escalation marker to valid CFBF v3 + Word97 FIB `0xA5EC` + `1Table` `Clx`/`PlcPcd` with synthetic PII for paired extraction parity.

## Notes

- DocLayNet (~7.5 GiB) and SpamAssassin external binary runs are covered by protected Tier A/C mode.
- All 4 Boundary 2 runs (`stdlib_stress`, `stdlib_stress_with_plugins`, `real_writers_venv`, `real_writers_venv_with_plugins`) were executed with `--check-reveal` (`enabled=True`, `consistent=True`, `verified_findings`: `518`, `747`, `334`, `484` respectively; covering `7z`, `eml`, `mbox`, `rtf`, `ole2`, `pdf_complex`, `sqlite`, `parquet`) and `--object-telemetry`.
- `official_plugins` End-to-End F1 jumps from `0.0000` (without plugins) to `0.7511`/`0.8108` (`stdlib_stress_with_plugins`, `balanced`/`high_recall`) and `0.7564`/`0.7930` (`real_writers_venv_with_plugins`, `balanced`/`high_recall`), and `future_plugin_ocr` cleanly escalates/skips all image-only `pdf_scanned` alongside `png`/`tiff` (`Attempted-Only R = 1.0000`).
