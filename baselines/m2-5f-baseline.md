# Baseline Report: M2.5f Real Benchmarks & Format Parity

Sanitized deterministic baseline report (zero raw PII, zero secrets, zero local host paths).

## Reproducibility Metadata

- `angryscan_git_sha`: `1fc81660631d6e5d742c9da422d90a88a5b1e9adf807356af092f85a38f33c51`
- `angryscan_detectors_git_sha`: `73b3b68cd57480a29d34b739ae6a48c3262e407d60c10404fba3fcb7f9fc6b0d`
- `benchmark_git_sha`: `5cbc4b8cf10f931eebe8c2d9600c22a16b2401daec60d9bf37c7c60a04e3ffe6`
- `python_env_lock_sha256` (`stdlib` / CI): `stdlib-only`
- `python_env_lock_sha256` (`.venv` `real_writers`): `a0078bfb539b40f7de235dd03dcd29feaa9dd6c85588329d9a56f56bd8a5ad4f`
- Signed `.adspack` count: `8` (`min_engine_abi = 1`; SHA-256 pins recorded in `m2-5f-baseline.json`)
- Evaluated `Tier A` dataset pins: `nerel, tab` (recorded in `m2-5f-baseline.json`)

## 0. Frozen `Tier S` Regression Gate

- **`splits/` (`--require-full-coverage --check-parity`):** `TP=734, FP=0, FN=3 | P=1.0000, R=0.9959, F1=0.9980`, `ECE=0.052534434241939265` (M2.5e: `0.053167613451722676`), `Brier=0.01744902066391774` (M2.5e: `0.017544761465387835`), `parity_mismatches=[]`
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
| `real_writers_venv` | `balanced` | `builtin` | 0.9461 / 0.6308 / 0.7569 | 0.6308 | 210.2727 | enabled=True consistent=True objs=5 |
| `real_writers_venv` | `balanced` | `future_plugin` | 0.8608 / 0.1021 / 0.1825 | 0.5965 | 6.7518 | enabled=True consistent=True objs=5 |
| `real_writers_venv` | `high_recall` | `builtin` | 0.9348 / 0.7265 / 0.8176 | 0.7265 | 296.5384 | enabled=True consistent=True objs=5 |
| `real_writers_venv` | `high_recall` | `future_plugin` | 0.8667 / 0.1171 / 0.2063 | 0.6842 | 7.3656 | enabled=True consistent=True objs=5 |
| `stdlib_stress` | `balanced` | `builtin` | 0.9590 / 0.6661 / 0.7861 | 0.6661 | 97.4367 | enabled=True consistent=True objs=5 |
| `stdlib_stress` | `balanced` | `future_plugin` | 0.8799 / 0.1707 / 0.2859 | 0.3976 | 93.9266 | enabled=True consistent=True objs=5 |
| `stdlib_stress` | `high_recall` | `builtin` | 0.9453 / 0.7534 / 0.8385 | 0.7534 | 149.0949 | enabled=True consistent=True objs=5 |
| `stdlib_stress` | `high_recall` | `future_plugin` | 0.8631 / 0.1978 / 0.3219 | 0.4607 | 126.5134 | enabled=True consistent=True objs=5 |

## 3. Comparison Table (`M2.5e -> M2.5f`)

| Contour | Slice | Prev F1 | Curr F1 | Delta F1 | Prev R | Curr R | Delta R |
|---|---|---|---|---|---|---|---|
| Tier S `splits/` | `balanced` | 0.9980 | 0.9980 | +0.0000 | 0.9959 | 0.9959 | +0.0000 |
| Tier S `negative_noise/` | `FP/MiB` | 0.0000 | 0.0000 | +0.0000 | n/a | n/a | n/a |
| Tier S `documents/` | `14 formats (84 docs)` | 1.0000 | 1.0000 | +0.0000 | 1.0000 | 1.0000 | +0.0000 |
| B1 `hosted_splits_holdout` | `balanced` | 0.4965 | 0.5959 | +0.0994 | 0.3418 | 0.4330 | +0.0911 |
| B1 `hosted_splits_holdout` | `high_recall` | 0.5422 | 0.6475 | +0.1053 | 0.3959 | 0.4983 | +0.1024 |
| B1 `nerel_v1_1_holdout` | `balanced` | 0.0060 | 0.2375 | +0.2315 | 0.0031 | 0.1369 | +0.1339 |
| B1 `nerel_v1_1_holdout` | `high_recall` | 0.0060 | 0.2346 | +0.2286 | 0.0031 | 0.1369 | +0.1339 |
| B1 `tab_holdout` | `balanced` | 0.0065 | 0.0065 | +0.0000 | 0.0035 | 0.0035 | +0.0000 |
| B1 `tab_holdout` | `high_recall` | 0.0065 | 0.0065 | +0.0000 | 0.0035 | 0.0035 | +0.0000 |
| B2 `real_writers_venv` | `balanced/builtin` | 0.6358 | 0.7569 | +0.1211 | 0.4851 | 0.6308 | +0.1456 |
| B2 `real_writers_venv` | `balanced/future_plugin` | 0.0000 | 0.1825 | +0.1825 | 0.0000 | 0.1021 | +0.1021 |
| B2 `real_writers_venv` | `high_recall/builtin` | 0.6893 | 0.8176 | +0.1284 | 0.5576 | 0.7265 | +0.1689 |
| B2 `real_writers_venv` | `high_recall/future_plugin` | 0.0000 | 0.2063 | +0.2063 | 0.0000 | 0.1171 | +0.1171 |
| B2 `stdlib_stress` | `balanced/builtin` | 0.6916 | 0.7861 | +0.0945 | 0.5572 | 0.6661 | +0.1088 |
| B2 `stdlib_stress` | `balanced/future_plugin` | 0.2726 | 0.2859 | +0.0134 | 0.1626 | 0.1707 | +0.0081 |
| B2 `stdlib_stress` | `high_recall/builtin` | 0.7465 | 0.8385 | +0.0921 | 0.6398 | 0.7534 | +0.1137 |
| B2 `stdlib_stress` | `high_recall/future_plugin` | 0.3091 | 0.3219 | +0.0128 | 0.1900 | 0.1978 | +0.0078 |

## Notes

- DocLayNet (~7.5 GiB) and SpamAssassin external binary runs are covered by protected Tier A/C mode.
- Both Boundary 2 runs (`stdlib_stress` and `real_writers_venv`) were executed with `--check-reveal` (`consistent=True`, `verified_findings=192` and `334` respectively) and `--object-telemetry`.
- `ole2` was moved to `future_plugin` (`18` builtin extractors) in M2.5f.
