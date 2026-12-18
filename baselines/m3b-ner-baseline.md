# Baseline Report: M3b ML NER Analyzer (ads-analyzer-onnx-ner) & Plugin Evaluation

Sanitized deterministic baseline report (zero raw PII, zero secrets, zero local host paths).

## 1. Boundary 1 (`libangryscan.so` C-ABI / `angryscan eval-text`)

| Corpus | Profile | Exact Micro (P / R / F1) | Overlap (IoU>=0.5) R | Macro_sup R |
|---|---|---|---|---|
| `hosted_splits_holdout` | `balanced` | 0.9553 / 0.4330 / 0.5959 | 0.4433 | 0.5507 |
| `hosted_splits_holdout` | `high_recall` | 0.9241 / 0.4983 / 0.6475 | 0.5088 | 0.6447 |
| `hosted_splits_holdout__ner_boost_c1` | `balanced` | 0.9461 / 0.5780 / 0.7176 | 0.5945 | 0.5633 |
| `hosted_splits_holdout__ner_boost_c1` | `high_recall` | 0.9221 / 0.6438 / 0.7582 | 0.6605 | 0.6573 |
| `hosted_splits_holdout__ner_standalone_c1` | `balanced` | 0.9252 / 0.6327 / 0.7515 | 0.6528 | 0.5663 |
| `hosted_splits_holdout__ner_standalone_c1` | `high_recall` | 0.9058 / 0.6959 / 0.7871 | 0.7165 | 0.6565 |
| `negative_noise` | `balanced` | 1.0000 / 1.0000 / 1.0000 | 1.0000 | n/a |
| `negative_noise` | `high_recall` | 1.0000 / 1.0000 / 1.0000 | 1.0000 | n/a |
| `negative_noise__ner_boost_c1` | `balanced` | 1.0000 / 1.0000 / 1.0000 | 1.0000 | n/a |
| `negative_noise__ner_boost_c1` | `high_recall` | 1.0000 / 1.0000 / 1.0000 | 1.0000 | n/a |
| `negative_noise__ner_standalone_c1` | `balanced` | 0.0000 / 1.0000 / 0.0000 | 1.0000 | n/a |
| `negative_noise__ner_standalone_c1` | `high_recall` | 0.0000 / 1.0000 / 0.0000 | 1.0000 | n/a |
| `nerel_v1_1_holdout` | `balanced` | 0.8960 / 0.1369 / 0.2375 | 0.1381 | 0.1164 |
| `nerel_v1_1_holdout` | `high_recall` | 0.8175 / 0.1369 / 0.2346 | 0.1381 | 0.1164 |
| `nerel_v1_1_holdout__ner_boost_c1` | `balanced` | 0.8622 / 0.5318 / 0.6578 | 0.5507 | 0.6348 |
| `nerel_v1_1_holdout__ner_boost_c1` | `high_recall` | 0.8375 / 0.5324 / 0.6510 | 0.5520 | 0.6351 |
| `nerel_v1_1_holdout__ner_boost_c2` | `balanced` | 0.8622 / 0.5318 / 0.6578 | 0.5507 | 0.6348 |
| `nerel_v1_1_holdout__ner_boost_c2` | `high_recall` | 0.8375 / 0.5324 / 0.6510 | 0.5520 | 0.6351 |
| `nerel_v1_1_holdout__ner_standalone_c1` | `balanced` | 0.7762 / 0.7738 / 0.7750 | 0.8209 | 0.8303 |
| `nerel_v1_1_holdout__ner_standalone_c1` | `high_recall` | 0.7647 / 0.7769 / 0.7708 | 0.8252 | 0.8327 |
| `tab_holdout` | `balanced` | 0.0392 / 0.0035 / 0.0065 | 0.0836 | 0.0035 |
| `tab_holdout` | `high_recall` | 0.0392 / 0.0035 / 0.0065 | 0.0836 | 0.0035 |
| `tab_holdout__ner_boost_c1` | `balanced` | 0.8126 / 0.6567 / 0.7264 | 0.7588 | 0.6567 |
| `tab_holdout__ner_boost_c1` | `high_recall` | 0.8122 / 0.6585 / 0.7273 | 0.7614 | 0.6585 |
| `tab_holdout__ner_boost_c2` | `balanced` | 0.8126 / 0.6567 / 0.7264 | 0.7588 | 0.6567 |
| `tab_holdout__ner_boost_c2` | `high_recall` | 0.8122 / 0.6585 / 0.7273 | 0.7614 | 0.6585 |
| `tab_holdout__ner_standalone_c1` | `balanced` | 0.8126 / 0.6567 / 0.7264 | 0.7588 | 0.6567 |
| `tab_holdout__ner_standalone_c1` | `high_recall` | 0.8122 / 0.6585 / 0.7273 | 0.7614 | 0.6585 |

## 2. Boundary 2 (`documents_v2`: Paired Format Parity & Reveal Check)

| Suite | Profile | Tier | End-to-End (P / R / F1) | Attempted-Only R | FP/raw_MiB | Reveal Check |
|---|---|---|---|---|---|---|
| `real_writers_venv_ner_boost` | `balanced` | `builtin` | 0.9223 / 0.6234 / 0.7440 | 0.6234 | 307.3248 | enabled=True consistent=True objs=5 |
| `real_writers_venv_ner_boost` | `balanced` | `official_plugins` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=5 |
| `real_writers_venv_ner_boost` | `balanced` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=5 |
| `real_writers_venv_ner_boost` | `high_recall` | `builtin` | 0.9124 / 0.7192 / 0.8043 | 0.7192 | 404.3747 | enabled=True consistent=True objs=5 |
| `real_writers_venv_ner_boost` | `high_recall` | `official_plugins` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=5 |
| `real_writers_venv_ner_boost` | `high_recall` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=5 |
| `stdlib_stress_ner_boost` | `balanced` | `builtin` | 0.9350 / 0.6614 / 0.7747 | 0.6614 | 175.7373 | enabled=True consistent=True objs=9 |
| `stdlib_stress_ner_boost` | `balanced` | `official_plugins` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=9 |
| `stdlib_stress_ner_boost` | `balanced` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=9 |
| `stdlib_stress_ner_boost` | `high_recall` | `builtin` | 0.9237 / 0.7490 / 0.8273 | 0.7490 | 236.2104 | enabled=True consistent=True objs=9 |
| `stdlib_stress_ner_boost` | `high_recall` | `official_plugins` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=9 |
| `stdlib_stress_ner_boost` | `high_recall` | `future_plugin_ocr` | 0.0000 / 0.0000 / 0.0000 | 1.0000 | 0.0000 | enabled=True consistent=True objs=9 |

## 3. Comparison Table (`M3a -> M3b`)

| Contour | Slice | Prev F1 | Curr F1 | Delta F1 | Prev R | Curr R | Delta R |
|---|---|---|---|---|---|---|---|
| B1 `hosted_splits_holdout` | `balanced` | 0.5959 | 0.5959 | +0.0000 | 0.4330 | 0.4330 | +0.0000 |
| B1 `hosted_splits_holdout` | `high_recall` | 0.6475 | 0.6475 | +0.0000 | 0.4983 | 0.4983 | +0.0000 |
| B1 `nerel_v1_1_holdout` | `balanced` | 0.2375 | 0.2375 | +0.0000 | 0.1369 | 0.1369 | +0.0000 |
| B1 `nerel_v1_1_holdout` | `high_recall` | 0.2346 | 0.2346 | +0.0000 | 0.1369 | 0.1369 | +0.0000 |
| B1 `tab_holdout` | `balanced` | 0.0065 | 0.0065 | +0.0000 | 0.0035 | 0.0035 | +0.0000 |
| B1 `tab_holdout` | `high_recall` | 0.0065 | 0.0065 | +0.0000 | 0.0035 | 0.0035 | +0.0000 |
| B2 `real_writers_venv_ner_boost` | `balanced/builtin` | 0.7569 | 0.7440 | -0.0129 | 0.6308 | 0.6234 | -0.0074 |
| B2 `real_writers_venv_ner_boost` | `balanced/official_plugins` | 0.0000 | 0.0000 | +0.0000 | 0.0000 | 0.0000 | +0.0000 |
| B2 `real_writers_venv_ner_boost` | `balanced/future_plugin_ocr` | 0.0000 | 0.0000 | +0.0000 | 0.0000 | 0.0000 | +0.0000 |
| B2 `real_writers_venv_ner_boost` | `high_recall/builtin` | 0.8176 | 0.8043 | -0.0133 | 0.7265 | 0.7192 | -0.0074 |
| B2 `real_writers_venv_ner_boost` | `high_recall/official_plugins` | 0.0000 | 0.0000 | +0.0000 | 0.0000 | 0.0000 | +0.0000 |
| B2 `real_writers_venv_ner_boost` | `high_recall/future_plugin_ocr` | 0.0000 | 0.0000 | +0.0000 | 0.0000 | 0.0000 | +0.0000 |
| B2 `stdlib_stress_ner_boost` | `balanced/builtin` | 0.7860 | 0.7747 | -0.0112 | 0.6670 | 0.6614 | -0.0056 |
| B2 `stdlib_stress_ner_boost` | `balanced/official_plugins` | 0.0000 | 0.0000 | +0.0000 | 0.0000 | 0.0000 | +0.0000 |
| B2 `stdlib_stress_ner_boost` | `balanced/future_plugin_ocr` | 0.0000 | 0.0000 | +0.0000 | 0.0000 | 0.0000 | +0.0000 |
| B2 `stdlib_stress_ner_boost` | `high_recall/builtin` | 0.8384 | 0.8273 | -0.0111 | 0.7547 | 0.7490 | -0.0056 |
| B2 `stdlib_stress_ner_boost` | `high_recall/official_plugins` | 0.0000 | 0.0000 | +0.0000 | 0.0000 | 0.0000 | +0.0000 |
| B2 `stdlib_stress_ner_boost` | `high_recall/future_plugin_ocr` | 0.0000 | 0.0000 | +0.0000 | 0.0000 | 0.0000 | +0.0000 |

## 4. M3b ML NER Modes, Telemetry & Gates

### Model Provenance

- `model_id`: `rubert-tiny2-ner-int8-v1`
- `size_mb`: `27.9`
- `license`: `MIT`
- `holdout_overlap`: `0`

### Boundary 1 Modes (`pure-Rust` vs `ads-analyzer-onnx-ner`)

| Run Key | Mode | `org_mode` | Conc | Profile | Exact (P / R / F1) | Overlap IoU>=0.5 (P / R / F1) | Peak RSS (MiB) | Delta ML RSS (MiB) | MiB/s | docs/s |
|---|---|---|---|---|---|---|---|---|---|---|
| `hosted_splits_holdout` | `pure_rust` | `-` | `-` | `balanced` | 0.9553 / 0.4330 / 0.5959 | 0.9782 / 0.4433 / 0.6102 | 106.7461 | n/a | 0.4375 | 2450.8444 |
| `hosted_splits_holdout` | `pure_rust` | `-` | `-` | `high_recall` | 0.9241 / 0.4983 / 0.6475 | 0.9437 / 0.5088 / 0.6612 | 107.6602 | n/a | 0.5732 | 3210.9906 |
| `hosted_splits_holdout__ner_boost_c1` | `ml_ner` | `boost` | `1` | `balanced` | 0.9461 / 0.5780 / 0.7176 | 0.9730 / 0.5945 / 0.7380 | 186.5859 | 78.9257 | 0.0758 | 424.4675 |
| `hosted_splits_holdout__ner_boost_c1` | `ml_ner` | `boost` | `1` | `high_recall` | 0.9221 / 0.6438 / 0.7582 | 0.9460 / 0.6605 / 0.7779 | 189.9414 | 82.2812 | 0.0825 | 462.1467 |
| `hosted_splits_holdout__ner_standalone_c1` | `ml_ner` | `standalone` | `1` | `balanced` | 0.9252 / 0.6327 / 0.7515 | 0.9546 / 0.6528 / 0.7754 | 192.7500 | 85.0898 | 0.0820 | 459.1569 |
| `hosted_splits_holdout__ner_standalone_c1` | `ml_ner` | `standalone` | `1` | `high_recall` | 0.9058 / 0.6959 / 0.7871 | 0.9327 / 0.7165 / 0.8104 | 189.9727 | 82.3125 | 0.0803 | 449.6880 |
| `negative_noise` | `pure_rust` | `-` | `-` | `balanced` | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 107.5664 | n/a | 3.0111 | 3248.3995 |
| `negative_noise` | `pure_rust` | `-` | `-` | `high_recall` | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 107.6289 | n/a | 1.8867 | 2035.3559 |
| `negative_noise__ner_boost_c1` | `ml_ner` | `boost` | `1` | `balanced` | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 201.7344 | 94.1055 | 0.0588 | 63.4018 |
| `negative_noise__ner_boost_c1` | `ml_ner` | `boost` | `1` | `high_recall` | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 202.8125 | 95.1836 | 0.0578 | 62.3948 |
| `negative_noise__ner_standalone_c1` | `ml_ner` | `standalone` | `1` | `balanced` | 0.0000 / 1.0000 / 0.0000 | 0.0000 / 1.0000 / 0.0000 | 196.3438 | 88.7149 | 0.0589 | 63.5558 |
| `negative_noise__ner_standalone_c1` | `ml_ner` | `standalone` | `1` | `high_recall` | 0.0000 / 1.0000 / 0.0000 | 0.0000 / 1.0000 / 0.0000 | 199.6016 | 91.9727 | 0.0586 | 63.1788 |
| `nerel_v1_1_holdout` | `pure_rust` | `-` | `-` | `balanced` | 0.8960 / 0.1369 / 0.2375 | 0.9040 / 0.1381 / 0.2397 | 107.9414 | n/a | 3.9124 | 1346.2189 |
| `nerel_v1_1_holdout` | `pure_rust` | `-` | `-` | `high_recall` | 0.8175 / 0.1369 / 0.2346 | 0.8248 / 0.1381 / 0.2366 | 108.3672 | n/a | 3.7554 | 1292.2089 |
| `nerel_v1_1_holdout__ner_boost_c1` | `ml_ner` | `boost` | `1` | `balanced` | 0.8622 / 0.5318 / 0.6578 | 0.8930 / 0.5507 / 0.6813 | 196.1250 | 87.7578 | 0.1470 | 50.5770 |
| `nerel_v1_1_holdout__ner_boost_c1` | `ml_ner` | `boost` | `1` | `high_recall` | 0.8375 / 0.5324 / 0.6510 | 0.8683 / 0.5520 / 0.6749 | 195.1758 | 86.8086 | 0.1482 | 50.9833 |
| `nerel_v1_1_holdout__ner_boost_c2` | `ml_ner` | `boost` | `2` | `balanced` | 0.8622 / 0.5318 / 0.6578 | 0.8930 / 0.5507 / 0.6813 | 227.5234 | 119.1562 | 0.1496 | 51.4860 |
| `nerel_v1_1_holdout__ner_boost_c2` | `ml_ner` | `boost` | `2` | `high_recall` | 0.8375 / 0.5324 / 0.6510 | 0.8683 / 0.5520 / 0.6749 | 224.6953 | 116.3281 | 0.1508 | 51.8734 |
| `nerel_v1_1_holdout__ner_standalone_c1` | `ml_ner` | `standalone` | `1` | `balanced` | 0.7762 / 0.7738 / 0.7750 | 0.8234 / 0.8209 / 0.8222 | 192.3320 | 83.9648 | 0.1463 | 50.3567 |
| `nerel_v1_1_holdout__ner_standalone_c1` | `ml_ner` | `standalone` | `1` | `high_recall` | 0.7647 / 0.7769 / 0.7708 | 0.8123 / 0.8252 / 0.8187 | 191.9648 | 83.5976 | 0.1469 | 50.5544 |
| `tab_holdout` | `pure_rust` | `-` | `-` | `balanced` | 0.0392 / 0.0035 / 0.0065 | 0.9314 / 0.0836 / 0.1535 | 107.3008 | n/a | 1.8200 | 371.2027 |
| `tab_holdout` | `pure_rust` | `-` | `-` | `high_recall` | 0.0392 / 0.0035 / 0.0065 | 0.9314 / 0.0836 / 0.1535 | 108.3828 | n/a | 1.8243 | 372.0730 |
| `tab_holdout__ner_boost_c1` | `ml_ner` | `boost` | `1` | `balanced` | 0.8126 / 0.6567 / 0.7264 | 0.9390 / 0.7588 / 0.8393 | 198.7070 | 90.3242 | 0.0655 | 13.3649 |
| `tab_holdout__ner_boost_c1` | `ml_ner` | `boost` | `1` | `high_recall` | 0.8122 / 0.6585 / 0.7273 | 0.9392 / 0.7614 / 0.8410 | 194.0391 | 85.6563 | 0.0678 | 13.8271 |
| `tab_holdout__ner_boost_c2` | `ml_ner` | `boost` | `2` | `balanced` | 0.8126 / 0.6567 / 0.7264 | 0.9390 / 0.7588 / 0.8393 | 224.8281 | 116.4453 | 0.0677 | 13.8169 |
| `tab_holdout__ner_boost_c2` | `ml_ner` | `boost` | `2` | `high_recall` | 0.8122 / 0.6585 / 0.7273 | 0.9392 / 0.7614 / 0.8410 | 227.2969 | 118.9141 | 0.0686 | 13.9868 |
| `tab_holdout__ner_standalone_c1` | `ml_ner` | `standalone` | `1` | `balanced` | 0.8126 / 0.6567 / 0.7264 | 0.9390 / 0.7588 / 0.8393 | 195.6875 | 87.3047 | 0.0681 | 13.8947 |
| `tab_holdout__ner_standalone_c1` | `ml_ner` | `standalone` | `1` | `high_recall` | 0.8122 / 0.6585 / 0.7273 | 0.9392 / 0.7614 / 0.8410 | 194.0938 | 85.7110 | 0.0662 | 13.5100 |

### Boundary 2 Offline Reveal & `Utf8Span` Locator Diagnostics

| Suite | Profile | Total Findings | `Utf8Span` | Unrecognized | Reveal Consistent | Verified Findings |
|---|---|---|---|---|---|---|
| `real_writers_venv_ner_boost` | `balanced` | 734 | 12 | 0 | `True` | 340 |
| `real_writers_venv_ner_boost` | `high_recall` | 856 | 12 | 0 | `True` | 340 |
| `stdlib_stress_ner_boost` | `balanced` | 6658 | 51 | 0 | `True` | 518 |
| `stdlib_stress_ner_boost` | `high_recall` | 7632 | 51 | 0 | `True` | 518 |

### M3b Verification Gates

- `pure_rust_zero_regression`: `True`
- `negative_noise_boost_balanced_fp`: `0` (`fp_zero=True`)
- `max_delta_ml_rss_mib`: `119.1562` MiB (budget `<= 400.0 MiB`, within_budget=`True`)
- `boundary2_reveal_consistent`: `True`
- `boundary2_utf8_span_unrecognized_zero`: `True` (total `Utf8Span` findings: `126`)
