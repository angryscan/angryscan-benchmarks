# Baseline Report: M2.5e Real Benchmarks & Format Parity (`Benchmark-First`)

Sanitized deterministic baseline report (zero raw PII, zero secrets, zero local host paths).

## Reproducibility Metadata

- `angryscan_git_sha`: `2d73bd8e1c7e8469446cd68878092732ecbe6793d8a63b9c48a762357ce8c80e`
- `angryscan_detectors_git_sha`: `0b0ef9e103bd891f2bcc83dfee71c58d5647c69fda7364ebbd6f1e3ada0b031f`
- `benchmark_git_sha`: `4f41bb621754908bfd5140318315dd74c51e9ec85ffc4fcd11eb0e80165b6633`
- `python_env_lock_sha256` (`stdlib` / CI): `stdlib-only`
- `python_env_lock_sha256` (`.venv` `real_writers`): `a0078bfb539b40f7de235dd03dcd29feaa9dd6c85588329d9a56f56bd8a5ad4f`
- Signed `.adspack` count: `8` (SHA-256 pins recorded in `m2-5e-baseline.json`)
- Fetched `Tier A` dataset pins: `creddata, factrueval_2016, nerel, tab` (SHA-256 pins recorded in `m2-5e-baseline.json`)

## 1. Frozen `Tier S` Regression Gate (M2.5c)

- **`splits/` (`--require-full-coverage --check-parity`):** `TP=734, FP=0, FN=3 | P=1.0000, R=0.9959, F1=0.9980`, `ECE=0.053167613451722676`, `parity_mismatches=[]`
- **`negative_noise/` (`5770566 bytes`):** `FP=0`, `negative_fp_per_mib=0.0`
- **`documents/` (`84 docs`, 14 formats):** `TP=196, FP=0, FN=0 | P=1.0000, R=1.0000, F1=1.0000`, `negative_trap_hits=0`

## 2. Boundary 1 (`libangryscan.so` C-ABI, Full 103-Detector Plan)

| Corpus | Profile | Exact Micro | Overlap (IoU>=0.5) Micro | Macro_supported (N_min=10) Exact |
|---|---|---|---|---|
| TAB holdout (Tier A) | `balanced` | P=0.0385 R=0.0035 F1=0.0065 | P=0.9327 R=0.0854 F1=0.1565 | n=1 P=0.0385 R=0.0035 F1=0.0065 |
| TAB holdout (Tier A) | `high_recall` | P=0.0385 R=0.0035 F1=0.0065 | P=0.9327 R=0.0854 F1=0.1565 | n=1 P=0.0385 R=0.0035 F1=0.0065 |
| NEREL v1.1 holdout (Tier A) | `balanced` | P=0.2500 R=0.0031 F1=0.0060 | P=0.6000 R=0.0073 F1=0.0145 | n=2 P=0.3864 R=0.0023 F1=0.0046 |
| NEREL v1.1 holdout (Tier A) | `high_recall` | P=0.1250 R=0.0031 F1=0.0060 | P=0.3000 R=0.0073 F1=0.0143 | n=2 P=0.3864 R=0.0023 F1=0.0046 |
| Hosted Splits holdout (NEREL+TAB, 103 det) | `balanced` | P=0.9069 R=0.3418 F1=0.4965 | P=0.9455 R=0.3564 F1=0.5176 | n=103 P=0.9177 R=0.4702 F1=0.5796 |
| Hosted Splits holdout (NEREL+TAB, 103 det) | `high_recall` | P=0.8598 R=0.3959 F1=0.5422 | P=0.8978 R=0.4135 F1=0.5662 | n=103 P=0.8930 R=0.5475 F1=0.6369 |

## 3. Boundary 2 (`documents_v2`: Paired Format Parity)

| Suite | Profile | Tier | End-to-End Micro | Attempted-Only Recall | FP/MiB (raw / canonical) |
|---|---|---|---|---|---|
| stdlib_stress (179 docs) | `balanced` | `builtin` | P=0.9115 R=0.5572 F1=0.6916 | n/a | 184.91 / 84.99 |
| stdlib_stress (179 docs) | `balanced` | `future_plugin` | P=0.8421 R=0.1626 F1=0.2726 | n/a | 117.09 / 504.88 |
| stdlib_stress (179 docs) | `high_recall` | `builtin` | P=0.8959 R=0.6398 F1=0.7465 | n/a | 253.94 / 116.72 |
| stdlib_stress (179 docs) | `high_recall` | `future_plugin` | P=0.8274 R=0.1900 F1=0.3091 | n/a | 152.22 / 656.34 |
| real_writers (.venv, 16 docs) | `balanced` | `builtin` | P=0.9223 R=0.4851 F1=0.6358 | n/a | 237.23 / 743.17 |
| real_writers (.venv, 16 docs) | `balanced` | `future_plugin` | P=0.0000 R=0.0000 F1=0.0000 | n/a | 0.00 / 0.00 |
| real_writers (.venv, 16 docs) | `high_recall` | `builtin` | P=0.9023 R=0.5576 F1=0.6893 | n/a | 350.45 / 1097.86 |
| real_writers (.venv, 16 docs) | `high_recall` | `future_plugin` | P=0.0000 R=0.0000 F1=0.0000 | n/a | 0.00 / 0.00 |

## Notes

- `DocLayNet_extra.zip` (~7.5 GiB) and `SpamAssassin` external binary runs were not downloaded in this automated baseline run; external `Tier A`/`Tier C` privacy mode (`--no-store`, `include_raw_values = false`, `0700` temp dir cleanup, `SpamAssassin` `fp_mib_excluded = true`) is covered by offline unit tests.
- Zero modifications were made to `angryscan` or `angryscan-detectors`.
