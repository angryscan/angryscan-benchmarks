# Baseline Report: M3b Vectorscan Engine Plugin, Parity & Throughput Baseline

Sanitized deterministic baseline report (zero raw PII, zero secrets, zero local host paths).

## 1. Boundary 1 (`libangryscan.so` C-ABI / `angryscan eval-text`)

| Corpus | Profile | Exact Micro (P / R / F1) | Overlap (IoU>=0.5) R | Macro_sup R |
|---|---|---|---|---|
| `hosted_splits_holdout` | `balanced` | 0.9553 / 0.4330 / 0.5959 | 0.4433 | 0.5507 |
| `hosted_splits_holdout` | `high_recall` | 0.9241 / 0.4983 / 0.6475 | 0.5088 | 0.6447 |
| `hosted_splits_holdout__vectorscan` | `balanced` | 0.9553 / 0.4330 / 0.5959 | 0.4433 | 0.5507 |
| `hosted_splits_holdout__vectorscan` | `high_recall` | 0.9241 / 0.4983 / 0.6475 | 0.5088 | 0.6447 |
| `negative_noise` | `balanced` | 1.0000 / 1.0000 / 1.0000 | 1.0000 | n/a |
| `negative_noise` | `high_recall` | 1.0000 / 1.0000 / 1.0000 | 1.0000 | n/a |
| `negative_noise__vectorscan` | `balanced` | 1.0000 / 1.0000 / 1.0000 | 1.0000 | n/a |
| `negative_noise__vectorscan` | `high_recall` | 1.0000 / 1.0000 / 1.0000 | 1.0000 | n/a |
| `nerel_v1_1_holdout` | `balanced` | 0.8960 / 0.1369 / 0.2375 | 0.1381 | 0.1164 |
| `nerel_v1_1_holdout` | `high_recall` | 0.8175 / 0.1369 / 0.2346 | 0.1381 | 0.1164 |
| `nerel_v1_1_holdout__vectorscan` | `balanced` | 0.8960 / 0.1369 / 0.2375 | 0.1381 | 0.1164 |
| `nerel_v1_1_holdout__vectorscan` | `high_recall` | 0.8175 / 0.1369 / 0.2346 | 0.1381 | 0.1164 |
| `tab_holdout` | `balanced` | 0.0392 / 0.0035 / 0.0065 | 0.0836 | 0.0035 |
| `tab_holdout` | `high_recall` | 0.0392 / 0.0035 / 0.0065 | 0.0836 | 0.0035 |
| `tab_holdout__vectorscan` | `balanced` | 0.0392 / 0.0035 / 0.0065 | 0.0836 | 0.0035 |
| `tab_holdout__vectorscan` | `high_recall` | 0.0392 / 0.0035 / 0.0065 | 0.0836 | 0.0035 |

## 2. Boundary 2 (`documents_v2`: Paired Format Parity & Reveal Check)

| Suite | Profile | Tier | End-to-End (P / R / F1) | Attempted-Only R | FP/raw_MiB | Reveal Check |
|---|---|---|---|---|---|---|
| `real_writers_venv_vectorscan` | `balanced` | `builtin` | 0.9223 / 0.6234 / 0.7440 | 0.6234 | 307.3248 | enabled=True consistent=True objs=7 |
| `real_writers_venv_vectorscan` | `balanced` | `official_plugins` | 0.8957 / 0.6358 / 0.7437 | 0.6358 | 524.1133 | enabled=True consistent=True objs=7 |
| `real_writers_venv_vectorscan` | `balanced` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=7 |
| `real_writers_venv_vectorscan` | `high_recall` | `builtin` | 0.9124 / 0.7192 / 0.8043 | 0.7192 | 404.3747 | enabled=True consistent=True objs=7 |
| `real_writers_venv_vectorscan` | `high_recall` | `official_plugins` | 0.8863 / 0.6975 / 0.7807 | 0.6975 | 633.3036 | enabled=True consistent=True objs=7 |
| `real_writers_venv_vectorscan` | `high_recall` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=7 |
| `stdlib_stress_vectorscan` | `balanced` | `builtin` | 0.9350 / 0.6614 / 0.7747 | 0.6614 | 175.7373 | enabled=True consistent=True objs=12 |
| `stdlib_stress_vectorscan` | `balanced` | `official_plugins` | 0.9229 / 0.6169 / 0.7395 | 0.6169 | 228.2437 | enabled=True consistent=True objs=12 |
| `stdlib_stress_vectorscan` | `balanced` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=12 |
| `stdlib_stress_vectorscan` | `high_recall` | `builtin` | 0.9237 / 0.7490 / 0.8273 | 0.7490 | 236.2104 | enabled=True consistent=True objs=12 |
| `stdlib_stress_vectorscan` | `high_recall` | `official_plugins` | 0.9106 / 0.7127 / 0.7996 | 0.7127 | 309.7593 | enabled=True consistent=True objs=12 |
| `stdlib_stress_vectorscan` | `high_recall` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=12 |

## 3. Comparison Table (`m3b-ner-baseline-v1 -> m3b-vectorscan-baseline-v1`)

| Contour | Slice | Prev F1 | Curr F1 | Delta F1 | Prev R | Curr R | Delta R |
|---|---|---|---|---|---|---|---|
| B1 `hosted_splits_holdout` | `balanced` | 0.5959 | 0.5959 | +0.0000 | 0.4330 | 0.4330 | +0.0000 |
| B1 `hosted_splits_holdout` | `high_recall` | 0.6475 | 0.6475 | +0.0000 | 0.4983 | 0.4983 | +0.0000 |
| B1 `negative_noise` | `balanced` | 1.0000 | 1.0000 | +0.0000 | 1.0000 | 1.0000 | +0.0000 |
| B1 `negative_noise` | `high_recall` | 1.0000 | 1.0000 | +0.0000 | 1.0000 | 1.0000 | +0.0000 |
| B1 `nerel_v1_1_holdout` | `balanced` | 0.2375 | 0.2375 | +0.0000 | 0.1369 | 0.1369 | +0.0000 |
| B1 `nerel_v1_1_holdout` | `high_recall` | 0.2346 | 0.2346 | +0.0000 | 0.1369 | 0.1369 | +0.0000 |
| B1 `tab_holdout` | `balanced` | 0.0065 | 0.0065 | +0.0000 | 0.0035 | 0.0035 | +0.0000 |
| B1 `tab_holdout` | `high_recall` | 0.0065 | 0.0065 | +0.0000 | 0.0035 | 0.0035 | +0.0000 |

## 4. M3b Vectorscan Engine Parity, Throughput & Memory

### Parity Gate

| Contour / Corpus | Profile / Mode | Parity Passed | Diff Count |
|---|---|---|---|
| `B1 hosted_splits_holdout` | `balanced+high_recall (eval-text --no-engines vs libangryscan.so ctypes)` | `True` | 0 |
| `B1 hosted_splits_holdout` | `balanced+high_recall (ads-engine-vectorscan vs eval-text --no-engines)` | `True` | 0 |
| `B1 nerel_v1_1_holdout` | `balanced+high_recall (eval-text --no-engines vs libangryscan.so ctypes)` | `True` | 0 |
| `B1 nerel_v1_1_holdout` | `balanced+high_recall (ads-engine-vectorscan vs eval-text --no-engines)` | `True` | 0 |
| `B1 tab_holdout` | `balanced+high_recall (eval-text --no-engines vs libangryscan.so ctypes)` | `True` | 0 |
| `B1 tab_holdout` | `balanced+high_recall (ads-engine-vectorscan vs eval-text --no-engines)` | `True` | 0 |
| `B1 negative_noise` | `balanced+high_recall (eval-text --no-engines vs libangryscan.so ctypes)` | `True` | 0 |
| `B1 negative_noise` | `balanced+high_recall (ads-engine-vectorscan vs eval-text --no-engines)` | `True` | 0 |
| `Tier S splits/` | `pack test --check-parity (RustEngine vs ReferenceEngine vs 64B striped)` | `True` | 0 |
| `Tier S splits+negative_noise` | `balanced (vectorscan vs pure-rust, 6707 cases)` | `True` | 0 |
| `Tier S splits+negative_noise` | `high_recall (vectorscan vs pure-rust, 6707 cases)` | `True` | 0 |
| `B1 hosted_splits_holdout` | `balanced+high_recall` | `True` | 0 |
| `B1 hosted_splits_holdout__vectorscan` | `balanced+high_recall` | `True` | 0 |
| `B1 negative_noise` | `balanced+high_recall` | `True` | 0 |
| `B1 negative_noise__vectorscan` | `balanced+high_recall` | `True` | 0 |
| `B1 nerel_v1_1_holdout` | `balanced+high_recall` | `True` | 0 |
| `B1 nerel_v1_1_holdout__vectorscan` | `balanced+high_recall` | `True` | 0 |
| `B1 tab_holdout` | `balanced+high_recall` | `True` | 0 |
| `B1 tab_holdout__vectorscan` | `balanced+high_recall` | `True` | 0 |

### Throughput & Memory (`1T` / `4T`)

| Corpus | Threads | Pure-Rust MiB/s | Vectorscan MiB/s | Speedup | Rust RSS (MiB) | VS RSS (MiB) | DB / Scratch | Rust Tier (VS) | Fallback Rules | Hybrid Gave Up |
|---|---|---|---|---|---|---|---|---|---|---|
| `clean_32mib` | `1T` | 2.9774 | 11.4661 | 3.85x | 141.9180 | 159.3281 | 2.06 MiB / 27.3 KiB | `Empty` | 0 | 0 |
| `clean_32mib` | `4T` | 11.8598 | 45.8833 | 3.87x | 149.3320 | 168.4961 | 2.06 MiB / 27.3 KiB | `Empty` | 0 | 0 |
| `hosted_splits_holdout` | `1T` | 0.6887 | 2.9089 | 4.22x | 110.9570 | 129.6484 | 2.06 MiB / 27.3 KiB | `Empty` | 0 | 0 |
| `hosted_splits_holdout` | `4T` | 2.7354 | 11.5590 | 4.23x | 119.1797 | 142.3555 | 2.06 MiB / 27.3 KiB | `Empty` | 0 | 0 |
| `negative_noise` | `1T` | 3.0025 | 11.4756 | 3.82x | 109.7969 | 127.4648 | 2.06 MiB / 27.3 KiB | `Empty` | 0 | 0 |
| `negative_noise` | `4T` | 11.9353 | 46.0262 | 3.86x | 117.0703 | 136.1172 | 2.06 MiB / 27.3 KiB | `Empty` | 0 | 0 |
| `nerel_v1_1_holdout` | `1T` | 4.0986 | 5.1788 | 1.26x | 110.0508 | 124.9766 | 2.06 MiB / 27.3 KiB | `Empty` | 0 | 0 |
| `nerel_v1_1_holdout` | `4T` | 16.0791 | 20.4100 | 1.27x | 114.8438 | 125.5508 | 2.06 MiB / 27.3 KiB | `Empty` | 0 | 0 |

### Boundary 2 Combined Engine Telemetry

| Suite | Profile | Rust Tier | Active Backends | Hybrid Gave Up | `Utf8Span` | Unrecognized | Reveal Consistent |
|---|---|---|---|---|---|---|---|
| `real_writers_venv_vectorscan` | `balanced` | `Empty` | `vectorscan` | 0 | 12 | 0 | True |
| `real_writers_venv_vectorscan` | `high_recall` | `Empty` | `vectorscan` | 0 | 12 | 0 | True |
| `stdlib_stress_vectorscan` | `balanced` | `Empty` | `vectorscan` | 0 | 54 | 0 | True |
| `stdlib_stress_vectorscan` | `high_recall` | `Empty` | `vectorscan` | 0 | 54 | 0 | True |

### M3b Vectorscan Verification Gates

- `parity_zero_diff`: `True`
- `vectorscan_active_no_fallback`: `True`
- `hybrid_gave_up_zero`: `True`
- `speedup_clean_and_hosted_ge_1_5x`: `True`
- `speedup_nerel_ge_1_25x`: `True`
- `boundary2_reveal_consistent`: `True`
- `boundary2_utf8_span_unrecognized_zero`: `True`
- `all_passed`: `True`
