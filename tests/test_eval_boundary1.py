"""Offline unit tests for tools/_metrics.py and tools/eval_boundary1.py (pure Python 3 stdlib)."""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "generators") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "generators"))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import _metrics  # noqa: E402
import eval_boundary1  # noqa: E402
from _synth import ALL_103_DETECTORS  # noqa: E402
from datasets.adapters import normalize_tab_document  # noqa: E402


class _FakeCapiFunc:
    """Callable wrapper accepting ctypes argtypes/restype metadata."""

    def __init__(self, fn: Callable[..., Any]) -> None:
        self._fn = fn
        self.argtypes: list[Any] = []
        self.restype: Any = None

    def __call__(self, *args: Any) -> Any:
        return self._fn(*args)


class FakeCapiLib:
    """In-memory fake libangryscan.so implementing the exact C-ABI contract."""

    def __init__(
        self,
        *,
        detector_keys: tuple[str, ...] = ALL_103_DETECTORS,
        text_limit_bytes: int | None = None,
        record_field_limit_bytes: int | None = None,
        scan_text_fn: Callable[[bytes, int], list[dict[str, Any]]] | None = None,
        scan_record_fn: Callable[[list[tuple[bytes, bytes]], int], list[dict[str, Any]]] | None = None,
        force_small_key_buf_once: bool = True,
    ) -> None:
        self.detector_keys = tuple(detector_keys)
        self.key_to_id = {k: idx for idx, k in enumerate(self.detector_keys)}
        self.text_limit_bytes = text_limit_bytes
        self.record_field_limit_bytes = record_field_limit_bytes
        self.scan_text_fn = scan_text_fn
        self.scan_record_fn = scan_record_fn
        self.force_small_key_buf_once = force_small_key_buf_once

        self._next_handle = 100
        self.active_packs: set[int] = set()
        self.active_plans: set[int] = set()
        self.active_scratches: set[int] = set()
        self.active_findings: dict[int, list[eval_boundary1.AdsFindingViewT]] = {}
        self.active_candidates: dict[int, list[Any]] = {}
        self.double_frees: list[tuple[str, int]] = []
        self.plan_options_seen: list[dict[str, int]] = []
        self.loaded_pubkeys: list[bytes] = []
        self.last_error: bytes = b""
        self.text_calls: list[tuple[int, int]] = []  # (len, profile)
        self.record_calls: list[tuple[int, int]] = []
        self._retried_key_once = False

        self.ads_pack_load_file = _FakeCapiFunc(self._pack_load_file)
        self.ads_pack_free = _FakeCapiFunc(self._pack_free)
        self.ads_plan_new_multi = _FakeCapiFunc(self._plan_new_multi)
        self.ads_plan_free = _FakeCapiFunc(self._plan_free)
        self.ads_plan_detector_count = _FakeCapiFunc(self._plan_detector_count)
        self.ads_plan_detector_key = _FakeCapiFunc(self._plan_detector_key)
        self.ads_scratch_new = _FakeCapiFunc(self._scratch_new)
        self.ads_scratch_free = _FakeCapiFunc(self._scratch_free)
        self.ads_scan_text_ex = _FakeCapiFunc(self._scan_text_ex)
        self.ads_scan_record_ex = _FakeCapiFunc(self._scan_record_ex)
        self.ads_findings_len = _FakeCapiFunc(self._findings_len)
        self.ads_findings_get = _FakeCapiFunc(self._findings_get)
        self.ads_findings_free = _FakeCapiFunc(self._findings_free)
        self.ads_last_error_message = _FakeCapiFunc(self._last_error_message)

    def _alloc_handle(self) -> int:
        self._next_handle += 1
        return self._next_handle

    @staticmethod
    def _ptr_val(ptr: Any) -> int:
        if ptr is None:
            return 0
        if isinstance(ptr, int):
            return ptr
        if hasattr(ptr, "value"):
            return int(ptr.value or 0)
        return int(ctypes.cast(ptr, ctypes.c_void_p).value or 0)

    def _pack_load_file(
        self,
        path_utf8: bytes,
        trusted_pubkeys: Any,
        num_trusted_keys: int,
        trust_flags: int,
        out_pack: Any,
    ) -> int:
        if not path_utf8:
            self.last_error = b"empty pack path"
            return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
        if num_trusted_keys > 0 and trusted_pubkeys is not None:
            arr = ctypes.cast(trusted_pubkeys, ctypes.POINTER(eval_boundary1.AdsPubkeyT))
            for idx in range(num_trusted_keys):
                self.loaded_pubkeys.append(bytes(arr[idx].bytes))
        h = self._alloc_handle()
        self.active_packs.add(h)
        ctypes.cast(out_pack, ctypes.POINTER(ctypes.c_void_p))[0] = h
        self.last_error = b""
        return eval_boundary1.ADS_OK

    def _pack_free(self, pack: Any) -> None:
        h = self._ptr_val(pack)
        if h == 0:
            return
        if h not in self.active_packs:
            self.double_frees.append(("pack", h))
            return
        self.active_packs.remove(h)

    def _plan_new_multi(
        self,
        entries: Any,
        num_entries: int,
        options: Any,
        out_plan: Any,
    ) -> int:
        if num_entries == 0 or entries is None:
            self.last_error = b"empty entries"
            return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
        entry_arr = ctypes.cast(entries, ctypes.POINTER(eval_boundary1.AdsPackEntryT))
        for idx in range(num_entries):
            if entry_arr[idx]._reserved != 0:
                self.last_error = b"entry._reserved must be 0"
                return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
            ph = self._ptr_val(entry_arr[idx].pack)
            if ph not in self.active_packs:
                self.last_error = b"unknown pack handle"
                return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
        if options is not None:
            opts = ctypes.cast(options, ctypes.POINTER(eval_boundary1.AdsPlanOptionsT)).contents
            if opts.struct_size < ctypes.sizeof(eval_boundary1.AdsPlanOptionsT):
                return eval_boundary1.ADS_ERR_INVALID_STRUCT_SIZE
            self.plan_options_seen.append(
                {
                    "num_include_keys": int(opts.num_include_keys),
                    "num_exclude_keys": int(opts.num_exclude_keys),
                    "num_include_categories": int(opts.num_include_categories),
                    "num_include_jurisdictions": int(opts.num_include_jurisdictions),
                    "num_user_signatures": int(opts.num_user_signatures),
                }
            )
        h = self._alloc_handle()
        self.active_plans.add(h)
        ctypes.cast(out_plan, ctypes.POINTER(ctypes.c_void_p))[0] = h
        self.last_error = b""
        return eval_boundary1.ADS_OK

    def _plan_free(self, plan: Any) -> None:
        h = self._ptr_val(plan)
        if h == 0:
            return
        if h not in self.active_plans:
            self.double_frees.append(("plan", h))
            return
        self.active_plans.remove(h)

    def _plan_detector_count(self, plan: Any, out_count: Any) -> int:
        h = self._ptr_val(plan)
        if h not in self.active_plans:
            return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
        ctypes.cast(out_count, ctypes.POINTER(ctypes.c_size_t))[0] = len(self.detector_keys)
        return eval_boundary1.ADS_OK

    def _plan_detector_key(
        self,
        plan: Any,
        detector_id: int,
        out_buf: Any,
        out_cap: int,
        out_len: Any,
    ) -> int:
        if detector_id >= len(self.detector_keys):
            return eval_boundary1.ADS_ERR_DETECTOR_NOT_FOUND
        key_b = self.detector_keys[detector_id].encode("utf-8")
        ctypes.cast(out_len, ctypes.POINTER(ctypes.c_size_t))[0] = len(key_b)
        if self.force_small_key_buf_once and not self._retried_key_once:
            self._retried_key_once = True
            return eval_boundary1.ADS_ERR_BUFFER_TOO_SMALL
        if out_cap < len(key_b):
            return eval_boundary1.ADS_ERR_BUFFER_TOO_SMALL
        buf_p = ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_uint8))
        for i, b in enumerate(key_b):
            buf_p[i] = b
        return eval_boundary1.ADS_OK

    def _scratch_new(self, plan: Any, max_bytes: int, out_scratch: Any) -> int:
        if self._ptr_val(plan) not in self.active_plans:
            return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
        if 0 < max_bytes < 4096:
            return eval_boundary1.ADS_ERR_RESOURCE_LIMIT
        h = self._alloc_handle()
        self.active_scratches.add(h)
        ctypes.cast(out_scratch, ctypes.POINTER(ctypes.c_void_p))[0] = h
        return eval_boundary1.ADS_OK

    def _scratch_free(self, scratch: Any) -> None:
        h = self._ptr_val(scratch)
        if h == 0:
            return
        if h not in self.active_scratches:
            self.double_frees.append(("scratch", h))
            return
        self.active_scratches.remove(h)

    def _to_view(self, item: dict[str, Any]) -> eval_boundary1.AdsFindingViewT:
        det_key = item["detector_key"]
        det_id = self.key_to_id[det_key]
        f_idx = item.get("field_index")
        conf = float(item.get("confidence", 0.90))
        conf_bp = int(item.get("confidence_bp", round(conf * 10000)))
        return eval_boundary1.AdsFindingViewT(
            detector_id=det_id,
            severity=int(item.get("severity", 2)),
            field_index=eval_boundary1.ADS_FIELD_INDEX_NONE if f_idx is None else int(f_idx),
            flags=int(item.get("flags", 0)),
            validator_strength=int(item.get("validator_strength", 2)),
            start=int(item["start"]),
            end=int(item["end"]),
            confidence_bp=conf_bp,
            _reserved=0,
        )

    def _scan_text_ex(
        self,
        plan: Any,
        scratch: Any,
        text_ptr: Any,
        text_len: int,
        options: Any,
        out_findings: Any,
    ) -> int:
        if self._ptr_val(plan) not in self.active_plans or self._ptr_val(scratch) not in self.active_scratches:
            return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
        opts = ctypes.cast(options, ctypes.POINTER(eval_boundary1.AdsScanOptionsT)).contents
        if opts.struct_size < ctypes.sizeof(eval_boundary1.AdsScanOptionsT) or opts.flags != 0:
            return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
        profile = int(opts.profile)
        self.text_calls.append((int(text_len), profile))
        if self.text_limit_bytes is not None and int(text_len) > self.text_limit_bytes:
            self.last_error = b"scratch budget limit exceeded"
            return eval_boundary1.ADS_ERR_RESOURCE_LIMIT
        raw = b"" if (text_ptr is None or text_len == 0) else ctypes.string_at(text_ptr, text_len)
        items = self.scan_text_fn(raw, profile) if self.scan_text_fn else []
        views = [self._to_view(it) for it in items]
        fh = self._alloc_handle()
        self.active_findings[fh] = views
        ctypes.cast(out_findings, ctypes.POINTER(ctypes.c_void_p))[0] = fh
        self.last_error = b""
        return eval_boundary1.ADS_OK

    def _scan_record_ex(
        self,
        plan: Any,
        scratch: Any,
        fields_ptr: Any,
        num_fields: int,
        options: Any,
        out_findings: Any,
    ) -> int:
        if self._ptr_val(plan) not in self.active_plans or self._ptr_val(scratch) not in self.active_scratches:
            return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
        opts = ctypes.cast(options, ctypes.POINTER(eval_boundary1.AdsScanOptionsT)).contents
        profile = int(opts.profile)
        self.record_calls.append((int(num_fields), profile))
        parsed: list[tuple[bytes, bytes]] = []
        if num_fields > 0 and fields_ptr is not None:
            f_arr = ctypes.cast(fields_ptr, ctypes.POINTER(eval_boundary1.AdsFieldT))
            for idx in range(num_fields):
                cf = f_arr[idx]
                nb = b"" if (cf.name is None or cf.name_len == 0) else ctypes.string_at(cf.name, cf.name_len)
                vb = b"" if (cf.value is None or cf.value_len == 0) else ctypes.string_at(cf.value, cf.value_len)
                if self.record_field_limit_bytes is not None and len(vb) > self.record_field_limit_bytes:
                    self.last_error = b"scratch budget limit exceeded on record field"
                    return eval_boundary1.ADS_ERR_RESOURCE_LIMIT
                parsed.append((nb, vb))
        items = self.scan_record_fn(parsed, profile) if self.scan_record_fn else []
        views = [self._to_view(it) for it in items]
        fh = self._alloc_handle()
        self.active_findings[fh] = views
        ctypes.cast(out_findings, ctypes.POINTER(ctypes.c_void_p))[0] = fh
        self.last_error = b""
        return eval_boundary1.ADS_OK

    def _findings_len(self, findings: Any) -> int:
        h = self._ptr_val(findings)
        return len(self.active_findings.get(h, ()))

    def _findings_get(self, findings: Any, idx: int, out_view: Any) -> int:
        h = self._ptr_val(findings)
        views = self.active_findings.get(h)
        if views is None or idx >= len(views):
            return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
        ctypes.cast(out_view, ctypes.POINTER(eval_boundary1.AdsFindingViewT))[0] = views[idx]
        return eval_boundary1.ADS_OK

    def _findings_free(self, findings: Any) -> None:
        h = self._ptr_val(findings)
        if h == 0:
            return
        if h not in self.active_findings:
            self.double_frees.append(("findings", h))
            return
        del self.active_findings[h]

    def _last_error_message(self, out_buf: Any, out_cap: int, out_len: Any) -> int:
        msg = self.last_error + b"\x00"
        ctypes.cast(out_len, ctypes.POINTER(ctypes.c_size_t))[0] = len(msg)
        if out_cap < len(msg):
            return eval_boundary1.ADS_ERR_BUFFER_TOO_SMALL
        buf_p = ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_uint8))
        for i, b in enumerate(msg):
            buf_p[i] = b
        return eval_boundary1.ADS_OK


def _make_dummy_pack_and_pub(tmp_dir: Path) -> tuple[Path, Path, bytes]:
    pack_path = tmp_dir / "builtin.adspack"
    pack_path.write_bytes(b"ADSPACK_FAKE_PACK_BYTES")
    pk_bytes = bytes(range(32))
    pub_path = tmp_dir / "ci.pub"
    pub_path.write_text(f"# CI test key\n{pk_bytes.hex()}\n", encoding="utf-8")
    return pack_path, pub_path, pk_bytes


class CapiContractAndChunkFallbackTests(unittest.TestCase):
    def test_capi_symbols_struct_fields_and_full_103_plan_no_leaks(self) -> None:
        for sym in eval_boundary1.REQUIRED_CAPI_SYMBOLS:
            self.assertTrue(hasattr(FakeCapiLib(), sym), f"missing C-ABI symbol {sym}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, pk_bytes = _make_dummy_pack_and_pub(tmp_path)
            fake_lib = FakeCapiLib(detector_keys=ALL_103_DETECTORS)

            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=fake_lib,
            ) as engine:
                self.assertEqual(len(engine.detector_keys), 103)
                self.assertEqual(engine.detector_keys, ALL_103_DETECTORS)
                self.assertEqual(fake_lib.loaded_pubkeys, [pk_bytes])
                # Verify ads_plan_new_multi was invoked WITHOUT include_keys filtering
                self.assertEqual(len(fake_lib.plan_options_seen), 1)
                opts = fake_lib.plan_options_seen[0]
                self.assertEqual(opts["num_include_keys"], 0)
                self.assertEqual(opts["num_exclude_keys"], 0)
                self.assertEqual(opts["num_include_categories"], 0)
                self.assertEqual(opts["num_include_jurisdictions"], 0)

            # Idempotent double-close + zero leaks
            engine.close()
            self.assertEqual(fake_lib.active_packs, set())
            self.assertEqual(fake_lib.active_plans, set())
            self.assertEqual(fake_lib.active_scratches, set())
            self.assertEqual(fake_lib.active_findings, {})
            self.assertEqual(fake_lib.double_frees, [])

    def test_text_and_record_resource_limit_chunking_fallback(self) -> None:
        token = "ИНН=7707083893"
        inn_bytes = b"7707083893"

        def _scan_text(raw: bytes, profile: int) -> list[dict[str, Any]]:
            idx = raw.find(inn_bytes)
            if idx == -1:
                return []
            return [{"detector_key": "ru.inn.10", "start": idx, "end": idx + len(inn_bytes), "confidence": 0.92}]

        def _scan_record(fields: list[tuple[bytes, bytes]], profile: int) -> list[dict[str, Any]]:
            out = []
            for f_idx, (_, val) in enumerate(fields):
                pos = val.find(inn_bytes)
                if pos != -1:
                    out.append(
                        {
                            "detector_key": "ru.inn.10",
                            "field_index": f_idx,
                            "start": pos,
                            "end": pos + len(inn_bytes),
                            "confidence": 0.94,
                        }
                    )
            return out

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)
            fake_lib = FakeCapiLib(
                text_limit_bytes=700,
                record_field_limit_bytes=700,
                scan_text_fn=_scan_text,
                scan_record_fn=_scan_record,
            )

            # Place UTF-8 Cyrillic entity straddling a chunk boundary inside >1 KiB text
            prefix = ("АБВГД " * 90).encode("utf-8")
            suffix = (" абвгд" * 90).encode("utf-8")
            full_text = prefix + token.encode("utf-8") + suffix
            expected_start = len(prefix) + len("ИНН=".encode("utf-8"))
            expected_end = expected_start + len(inn_bytes)

            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                fallback_chunk_bytes=512,
                fallback_overlap_bytes=128,
                _lib_override=fake_lib,
            ) as engine:
                txt_findings = engine.scan_text(full_text, eval_boundary1.ADS_PROFILE_BALANCED)
                self.assertEqual(len(txt_findings), 1)
                self.assertEqual(txt_findings[0].detector_key, "ru.inn.10")
                self.assertEqual((txt_findings[0].start, txt_findings[0].end), (expected_start, expected_end))

                rec_findings = engine.scan_record(
                    [(b"notes", b"clean"), (b"inn", full_text)],
                    eval_boundary1.ADS_PROFILE_BALANCED,
                )
                self.assertEqual(len(rec_findings), 1)
                self.assertEqual(rec_findings[0].field_index, 1)
                self.assertEqual((rec_findings[0].start, rec_findings[0].end), (expected_start, expected_end))
                self.assertEqual(engine.chunk_fallback_count, 2)


class MatchingScopeAndPrivacyTests(unittest.TestCase):
    def test_exact_vs_overlap_record_field_index_and_n_to_1_label_group(self) -> None:
        # Text case:
        # 1) Gold PERSON at [0, 12) ("Иван Петров"): matched by ru.full_name (exact) AND us.full_name (exact) -> 1 TP, 1 FP!
        # 2) Gold ru.inn.10 at [20, 30): predicted [20, 26) -> IoU = 6/10 = 0.6 (>=0.5):
        #    - Exact: 1 FP + 1 FN
        #    - Overlap: 1 TP!
        # 3) Gold ru.snils at [40, 51): predicted [40, 44) -> IoU = 4/11 = 0.3636 (<0.5):
        #    - Exact & Overlap: 1 FP + 1 FN
        gold = [
            eval_boundary1.GoldSpan(
                start=0,
                end=12,
                label="PERSON",
                detector_key="ru.full_name",
                field_index=None,
                origin="host_gold",
                artifact_valid=True,
                raw_bytes=b"012345678901",
                compatible_detectors=frozenset({"ru.full_name", "us.full_name"}),
                is_evaluable=True,
            ),
            eval_boundary1.GoldSpan(
                start=20,
                end=30,
                label="ru.inn.10",
                detector_key="ru.inn.10",
                field_index=None,
                origin="injected",
                artifact_valid=True,
                raw_bytes=b"7707083893",
                compatible_detectors=frozenset({"ru.inn.10"}),
                is_evaluable=True,
            ),
            eval_boundary1.GoldSpan(
                start=40,
                end=51,
                label="ru.snils",
                detector_key="ru.snils",
                field_index=None,
                origin="injected",
                artifact_valid=True,
                raw_bytes=b"11223344595",
                compatible_detectors=frozenset({"ru.snils"}),
                is_evaluable=True,
            ),
        ]
        preds = [
            eval_boundary1.ScanFinding("ru.full_name", 0, None, 0, 12, 9100, 2, 0, 2),
            eval_boundary1.ScanFinding("us.full_name", 1, None, 0, 12, 8500, 2, 0, 2),
            eval_boundary1.ScanFinding("ru.inn.10", 2, None, 20, 26, 8000, 2, 0, 2),
            eval_boundary1.ScanFinding("ru.snils", 3, None, 40, 44, 7500, 2, 0, 2),
        ]

        ex = eval_boundary1.match_predictions_to_gold(
            preds,
            gold,
            doc_id="d1",
            profile="balanced",
            medium="text",
            match_mode="exact",
            schema_scope=ALL_103_DETECTORS,
            schema_scope_mode="all",
            out_of_schema_candidates_cfg=(),
        )
        ov = eval_boundary1.match_predictions_to_gold(
            preds,
            gold,
            doc_id="d1",
            profile="balanced",
            medium="text",
            match_mode="overlap",
            schema_scope=ALL_103_DETECTORS,
            schema_scope_mode="all",
            out_of_schema_candidates_cfg=(),
        )

        # Exact: descending (IoU, -|pred_start-gold_start|, pred_detector_key) picks us.full_name (idx 1) as TP,
        # leaving ru.full_name (idx 0) as extra_group_match FP + inn FP + snils FP (3 FP), inn + snils FN (2 FN)
        self.assertEqual(len(ex.pred_to_gold), 1)
        self.assertEqual(ex.pred_to_gold[1], 0)
        self.assertEqual(len(ex.fp_indices), 3)
        self.assertIn((0, "extra_group_match"), ex.fp_indices)
        self.assertEqual(ex.fn_indices, [1, 2])

        # Overlap: ru.full_name TP + ru.inn.10 (IoU=0.6) TP -> 2 TP, 2 FP, 1 FN
        self.assertEqual(len(ov.pred_to_gold), 2)
        self.assertEqual(ov.pred_to_gold[2], 1)
        self.assertEqual(len(ov.fp_indices), 2)
        self.assertEqual(ov.fn_indices, [2])

        # Record field_index precondition check: same [start, end) in wrong field_index must NOT match
        rec_gold = [
            eval_boundary1.GoldSpan(
                start=0,
                end=10,
                label="ru.inn.10",
                detector_key="ru.inn.10",
                field_index=0,
                origin="injected",
                artifact_valid=True,
                raw_bytes=b"7707083893",
                compatible_detectors=frozenset({"ru.inn.10"}),
                is_evaluable=True,
            )
        ]
        rec_preds = [
            eval_boundary1.ScanFinding("ru.inn.10", 2, 1, 0, 10, 9500, 2, 0, 2),
        ]
        rec_res = eval_boundary1.match_predictions_to_gold(
            rec_preds,
            rec_gold,
            doc_id="d_rec",
            profile="balanced",
            medium="record",
            match_mode="overlap",
            schema_scope=ALL_103_DETECTORS,
            schema_scope_mode="all",
            out_of_schema_candidates_cfg=(),
        )
        self.assertEqual(rec_res.pred_to_gold, {})
        self.assertEqual(len(rec_res.fp_indices), 1)
        self.assertEqual(rec_res.fn_indices, [0])

    def test_unconditional_fp_over_injected_and_gold_vs_out_of_schema_and_suppressed_link(self) -> None:
        # Host schema_scope is TAB-like: ["PERSON", "LOC", "DATETIME"] (does NOT include ru.inn.10 or ru.phone).
        # - [0, 10): injected us.npi; engine predicts ru.inn.10 at [0, 10) -> MUST be unconditional FP + FN(us.npi) + suppressed_by_out_of_schema link!
        # - [15, 25): host gold DATE (non-evaluable, detector_key=None); engine predicts ru.inn.10 at [15, 25) -> MUST be unconditional FP!
        # - [30, 42): unannotated text; engine predicts ru.phone -> NOT FP, MUST go to out_of_schema_candidates!
        gold = [
            eval_boundary1.GoldSpan(
                start=0,
                end=10,
                label="us.npi",
                detector_key="us.npi",
                field_index=None,
                origin="injected",
                artifact_valid=True,
                raw_bytes=b"1234567893",
                compatible_detectors=frozenset({"us.npi"}),
                is_evaluable=True,
            ),
            eval_boundary1.GoldSpan(
                start=15,
                end=25,
                label="DATETIME",
                detector_key=None,
                field_index=None,
                origin="host_gold",
                artifact_valid=True,
                raw_bytes=b"2024-03-12",
                compatible_detectors=frozenset(),
                is_evaluable=False,
            ),
        ]
        preds = [
            eval_boundary1.ScanFinding("ru.inn.10", 10, None, 0, 10, 8800, 2, 0, 2),
            eval_boundary1.ScanFinding("ru.inn.10", 10, None, 15, 25, 8100, 2, 0, 2),
            eval_boundary1.ScanFinding("ru.phone", 11, None, 30, 42, 7900, 2, 0, 2),
        ]

        res = eval_boundary1.match_predictions_to_gold(
            preds,
            gold,
            doc_id="doc_scope",
            profile="balanced",
            medium="text",
            match_mode="exact",
            schema_scope=["PERSON", "LOC", "DATETIME"],
            schema_scope_mode="whitelist",
            out_of_schema_candidates_cfg=(),
        )

        self.assertEqual(res.pred_to_gold, {})
        self.assertEqual(
            res.fp_indices,
            [(0, "incompatible_injection_overlap"), (1, "incompatible_gold_overlap")],
        )
        self.assertEqual(res.fn_indices, [0])  # Only injected us.npi is FN; DATETIME is non-target
        self.assertEqual(res.out_of_schema_indices, [2])  # ru.phone on unannotated region
        self.assertEqual(len(res.suppressed_links), 1)
        link = res.suppressed_links[0]
        self.assertEqual(link["gold_detector_key"], "us.npi")
        self.assertEqual(link["suppressor_detector_key"], "ru.inn.10")
        self.assertEqual(link["iou"], 1.0)


class EndToEndPipelineScoresAndStatsTests(unittest.TestCase):
    def test_end_to_end_scores_bhr_artifact_valid_provenance_and_ephemeral_hmac(self) -> None:
        secret_inn = "7707083893"
        secret_npi = "1234567893"
        broken_pan = "411111111111xxxx"

        # 4 records across 4 distinct source_group_ids:
        # - d1: borderline us.npi (missed by Balanced, caught by HighRecall -> B_hr!) + ru.inn.10 on unannotated text (FP in Balanced & HighRecall)
        # - d2: broken CredData span with artifact_valid=False (FN in headline, excluded in artifact_valid_only!)
        # - d3: clean doc (no spans) with 0 FPs
        # - d4: clean doc (no spans) with 1 FP in HighRecall (Clean-Doc FP Rate!)
        records = [
            {
                "doc_id": "d1",
                "source_id": "nerel",
                "source_group_id": "g1",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": f"NPI {secret_npi} and noise {secret_inn}",
                "spans": [
                    {
                        "start": 4,
                        "end": 4 + len(secret_npi),
                        "label": "us.npi",
                        "detector_key": "us.npi",
                        "origin": "injected",
                        "artifact_valid": True,
                    }
                ],
                "schema_scope": list(ALL_103_DETECTORS),
                "schema_scope_mode": "all",
                "context_level": "bare",
                "surface": "surface:canonical",
                "tags": ["real_hosted_injection", "ctx:bare", "surface:canonical", "group:BARE_HR_ONLY"],
            },
            {
                "doc_id": "d2",
                "source_id": "creddata",
                "source_group_id": "g2",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": f"card = '{broken_pan}'",
                "spans": [
                    {
                        "start": 8,
                        "end": 8 + len(broken_pan),
                        "label": "card.pan",
                        "detector_key": "card.pan",
                        "origin": "host_gold",
                        "artifact_valid": False,
                    }
                ],
                "schema_scope": ["card.pan", "secret.*"],
                "schema_scope_mode": "whitelist",
                "context_level": "strong",
                "surface": "surface:real_formats",
            },
            {
                "doc_id": "d3",
                "source_id": "nerel",
                "source_group_id": "g3",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "Совершенно чистый новостной текст без сущностей.",
                "spans": [],
                "schema_scope": list(ALL_103_DETECTORS),
                "schema_scope_mode": "all",
            },
            {
                "doc_id": "d4",
                "source_id": "nerel",
                "source_group_id": "g4",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "Второй чистый текст с шумом в high recall.",
                "spans": [],
                "schema_scope": list(ALL_103_DETECTORS),
                "schema_scope_mode": "all",
            },
        ]

        def _scan_text(raw: bytes, profile: int) -> list[dict[str, Any]]:
            txt = raw.decode("utf-8")
            findings: list[dict[str, Any]] = []
            if secret_npi in txt and profile == eval_boundary1.ADS_PROFILE_HIGH_RECALL:
                pos = len(txt[: txt.index(secret_npi)].encode("utf-8"))
                findings.append(
                    {
                        "detector_key": "us.npi",
                        "start": pos,
                        "end": pos + len(secret_npi),
                        "confidence": 0.55,
                    }
                )
            if secret_inn in txt:
                pos = len(txt[: txt.index(secret_inn)].encode("utf-8"))
                findings.append(
                    {
                        "detector_key": "ru.inn.10",
                        "start": pos,
                        "end": pos + len(secret_inn),
                        "confidence": 0.82,
                    }
                )
            if "второй чистый".lower() in txt.lower() and profile == eval_boundary1.ADS_PROFILE_HIGH_RECALL:
                findings.append(
                    {
                        "detector_key": "ru.phone",
                        "start": 0,
                        "end": 10,
                        "confidence": 0.45,
                    }
                )
            return findings

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)
            fake_lib = FakeCapiLib(scan_text_fn=_scan_text)
            scores_a = tmp_path / "scores_a.jsonl"
            scores_b = tmp_path / "scores_b.jsonl"

            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=fake_lib,
            ) as engine:
                rep1 = eval_boundary1.evaluate_boundary1(
                    engine,
                    records,
                    pack_paths=[pack_path],
                    bootstrap_b=1000,
                    seed=42,
                    scores_out_path=scores_a,
                )
                rep2 = eval_boundary1.evaluate_boundary1(
                    engine,
                    records,
                    pack_paths=[pack_path],
                    bootstrap_b=1000,
                    seed=42,
                    scores_out_path=scores_b,
                )

            # Headline key is first; provenance keys present
            self.assertEqual(next(iter(rep1.keys())), "headline")
            self.assertEqual(rep1["provenance_tier"], "tier_a")
            self.assertFalse(rep1["eval_only"])
            self.assertEqual(rep1["splits_evaluated"], ["dev"])
            self.assertEqual(rep1["python_env_lock_sha256"], "stdlib-only")
            self.assertIn(pack_path.name, rep1["packs_sha256"])

            # Balanced Exact: TP=0, FP=1 (ru.inn.10), FN=2 (us.npi + broken_pan)
            bal_ex = rep1["headline"]["profiles"]["balanced"]["exact"]["micro"]
            self.assertEqual((bal_ex["tp"], bal_ex["fp"], bal_ex["fn"]), (0, 1, 2))
            # HighRecall Exact: TP=1 (us.npi B_hr), FP=2 (ru.inn.10 + d4 ru.phone), FN=1 (broken_pan)
            hr_ex = rep1["headline"]["profiles"]["high_recall"]["exact"]["micro"]
            self.assertEqual((hr_ex["tp"], hr_ex["fp"], hr_ex["fn"]), (1, 2, 1))

            # Diagnostic artifact_valid_only excludes broken_pan FN!
            av_bal = rep1["diagnostics"]["artifact_valid_only"]["profiles"]["balanced"]["exact"]["micro"]
            av_hr = rep1["diagnostics"]["artifact_valid_only"]["profiles"]["high_recall"]["exact"]["micro"]
            self.assertEqual(rep1["diagnostics"]["artifact_valid_only"]["excluded_invalid_spans_count"], 1)
            self.assertEqual((av_bal["tp"], av_bal["fp"], av_bal["fn"]), (0, 1, 1))
            self.assertEqual((av_hr["tp"], av_hr["fp"], av_hr["fn"]), (1, 2, 0))

            # Triple noise normalization (Balanced vs HighRecall)
            nz_bal = rep1["headline"]["profiles"]["balanced"]["noise"]
            nz_hr = rep1["headline"]["profiles"]["high_recall"]["noise"]
            self.assertEqual(nz_bal["clean_docs_total"], 2)
            self.assertEqual(nz_bal["clean_docs_with_fp"], 0)
            self.assertEqual(nz_bal["clean_doc_fp_rate"], 0.0)
            self.assertEqual(nz_hr["clean_docs_total"], 2)
            self.assertEqual(nz_hr["clean_docs_with_fp"], 1)
            self.assertEqual(nz_hr["clean_doc_fp_rate"], 0.5)
            self.assertIsNotNone(nz_bal["fp_per_mib"])
            self.assertIsNotNone(nz_bal["fp_per_1000_docs"])

            # --scores JSONL includes B_hr TP from HighRecall
            score_rows = [json.loads(ln) for ln in scores_a.read_text(encoding="utf-8").splitlines() if ln.strip()]
            b_hr_rows = [r for r in score_rows if r["is_b_hr"]]
            self.assertEqual(len(b_hr_rows), 1)
            self.assertEqual(b_hr_rows[0]["profile"], "high_recall")
            self.assertTrue(b_hr_rows[0]["is_tp"])
            self.assertEqual(b_hr_rows[0]["detector_key"], "us.npi")
            for r in score_rows:
                for req_k in (
                    "provenance_tier",
                    "eval_only",
                    "split",
                    "profile",
                    "medium",
                    "detector_key",
                    "is_tp",
                    "confidence",
                ):
                    self.assertIn(req_k, r)

            # Ephemeral salted HMAC-SHA256 in misses: no raw text, no unsalted sha256, different salts per run!
            unsalted_npi = hashlib.sha256(secret_npi.encode("utf-8")).hexdigest()
            unsalted_inn = hashlib.sha256(secret_inn.encode("utf-8")).hexdigest()
            misses1_json = json.dumps(rep1["misses"], ensure_ascii=False)
            self.assertNotIn(secret_npi, misses1_json)
            self.assertNotIn(secret_inn, misses1_json)
            self.assertNotIn(broken_pan, misses1_json)
            self.assertNotIn(unsalted_npi, misses1_json)
            self.assertNotIn(unsalted_inn, misses1_json)

            hmacs_run1 = {(m["kind"], m["doc_id"], m["detector_key"]): m["span_hmac"] for m in rep1["misses"]}
            hmacs_run2 = {(m["kind"], m["doc_id"], m["detector_key"]): m["span_hmac"] for m in rep2["misses"]}
            self.assertEqual(set(hmacs_run1.keys()), set(hmacs_run2.keys()))
            for k in hmacs_run1:
                self.assertEqual(len(hmacs_run1[k]), 64)
                self.assertNotEqual(hmacs_run1[k], hmacs_run2[k])


class StatisticalRigourAndGuardsTests(unittest.TestCase):
    def test_zero_denominators_and_macro_all_vs_macro_supported(self) -> None:
        self.assertEqual(_metrics.prf(0, 0, 0), (1.0, 1.0, 1.0))
        self.assertEqual(_metrics.prf(0, 0, 5), (0.0, 0.0, 0.0))
        self.assertEqual(_metrics.prf(0, 3, 0), (0.0, 1.0, 0.0))

        counts = {
            "det_low_support": (2, 0, 0),   # support=2 (<10), P=1, R=1, F1=1
            "det_high_support": (8, 2, 2),  # support=10 (>=10), P=0.8, R=0.8, F1=0.8
            "det_zero_support": (0, 1, 0),  # support=0 (excluded from macro)
        }
        agg = _metrics.compute_micro_macro(counts, n_min=10)
        self.assertEqual(agg["macro_all"]["detectors_count"], 2)
        self.assertAlmostEqual(agg["macro_all"]["f1"], 0.9, places=6)
        self.assertEqual(agg["macro_supported"]["detectors_count"], 1)
        self.assertAlmostEqual(agg["macro_supported"]["f1"], 0.8, places=6)

    def test_cluster_block_bootstrap_and_degenerate_null(self) -> None:
        # 20 clusters, all with support=1 -> 0% degenerate -> valid percentile CI
        dense = [_metrics.ClusterStats(group_id=f"g{i}", total_tp=1 if i % 2 == 0 else 0, total_fn=0 if i % 2 == 0 else 1) for i in range(20)]
        ci = _metrics.cluster_block_bootstrap_ci(
            dense,
            lambda s: sum(c.total_tp for c in s) / sum(c.total_tp + c.total_fn for c in s),
            n_bootstrap=1000,
            seed=7,
        )
        self.assertIsNotNone(ci)
        self.assertEqual(ci["method"], "percentile")
        self.assertLessEqual(ci["low"], ci["high"])
        self.assertLessEqual(ci["degenerate_rate"], 0.05)

        # 20 clusters where only 1 has support > 0 -> (19/20)^20 ≈ 35.8% degenerate (> 5%) -> ci = None
        sparse = [_metrics.ClusterStats(group_id=f"g{i}", total_tp=1 if i == 0 else 0) for i in range(20)]
        ci_sparse = _metrics.cluster_block_bootstrap_ci(
            sparse,
            lambda s: None if sum(c.total_tp + c.total_fn for c in s) == 0 else 1.0,
            n_bootstrap=1000,
            seed=7,
        )
        self.assertIsNone(ci_sparse)

    def test_wilson_ci_guards(self) -> None:
        w = _metrics.wilson_ci(8, 10, metric_name="recall", clustered=False)
        self.assertIsNotNone(w)
        self.assertGreater(w["low"], 0.4)
        self.assertLess(w["high"], 1.0)

        for forbidden in ("f1", "fp_per_mib", "fp/mib", "fp_per_1000_docs", "fp/1000 docs"):
            with self.assertRaises(_metrics.StatisticalGuardError):
                _metrics.wilson_ci(5, 10, metric_name=forbidden, clustered=False)

        with self.assertRaises(_metrics.StatisticalGuardError):
            _metrics.wilson_ci(5, 10, metric_name="precision", clustered=True)


class CliGuardsTests(unittest.TestCase):
    def test_help_and_include_raw_values_rejection_and_tier_b_guard(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                eval_boundary1.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("--bootstrap-b", buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)
            in_jsonl = tmp_path / "in.jsonl"
            in_jsonl.write_text(
                json.dumps(
                    {
                        "doc_id": "b1",
                        "source_id": "bigcode_pii",
                        "source_group_id": "g_b",
                        "provenance_tier": "tier_b",
                        "eval_only": True,
                        "split": "holdout",
                        "medium": "text",
                        "text": "clean",
                        "spans": [],
                        "schema_scope": ["pii.email"],
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            # --include-raw-values must fail with != 0
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = eval_boundary1.main(["--input", str(in_jsonl), "--include-raw-values"])
            self.assertNotEqual(rc, 0)
            self.assertIn("include-raw-values", err_buf.getvalue())

            # Tier B without --allow-restricted must fail with PrivacyPolicyError
            fake_lib = FakeCapiLib()
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=fake_lib,
            ) as engine:
                recs = eval_boundary1.load_boundary1_records([in_jsonl])
                with self.assertRaises(_metrics.PrivacyPolicyError):
                    eval_boundary1.evaluate_boundary1(engine, recs, allow_restricted=False)

                rep = eval_boundary1.evaluate_boundary1(engine, recs, allow_restricted=True)
                self.assertEqual(rep["provenance_tier"], "tier_b")
                self.assertTrue(rep["eval_only"])

            # Tier C --local-corpus sets provenance_tier="tier_c" and eval_only=True
            byod_dir = tmp_path / "byod_local"
            byod_dir.mkdir()
            (byod_dir / "note.txt").write_text("clean local note", encoding="utf-8")
            tier_c_recs = eval_boundary1.load_boundary1_records([byod_dir], local_corpus=True)
            self.assertEqual(len(tier_c_recs), 1)
            self.assertEqual(tier_c_recs[0]["provenance_tier"], "tier_c")
            self.assertTrue(tier_c_recs[0]["eval_only"])

    def test_unclustered_vs_clustered_wilson_and_diagnostics_breakdowns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)
            fake_lib = FakeCapiLib()

            # Unclustered i.i.d. records (1 span max per doc, unique source_group_id per doc)
            iid_recs = [
                {
                    "doc_id": "iid_1",
                    "source_id": "nerel",
                    "source_group_id": "g_iid_1",
                    "provenance_tier": "tier_a",
                    "eval_only": False,
                    "split": "dev",
                    "medium": "record",
                    "fields": [{"name": "inn", "value": "7707083893"}],
                    "spans": [
                        {
                            "start": 0,
                            "end": 10,
                            "label": "ru.inn.10",
                            "detector_key": "ru.inn.10",
                            "field_index": 0,
                            "origin": "injected",
                            "artifact_valid": True,
                        }
                    ],
                    "schema_scope": list(ALL_103_DETECTORS),
                    "schema_scope_mode": "all",
                    "context_level": "strong",
                    "surface": "surface:canonical",
                },
                {
                    "doc_id": "iid_2",
                    "source_id": "nerel",
                    "source_group_id": "g_iid_2",
                    "provenance_tier": "tier_a",
                    "eval_only": False,
                    "split": "dev",
                    "medium": "text",
                    "text": "clean text",
                    "spans": [],
                    "schema_scope": list(ALL_103_DETECTORS),
                    "schema_scope_mode": "all",
                },
            ]
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=fake_lib,
            ) as engine:
                rep_iid = eval_boundary1.evaluate_boundary1(engine, iid_recs, pack_paths=[pack_path])
                # Unclustered: Wilson CI computed for recall & clean_doc_fp_rate, never for F1
                bal_ex = rep_iid["headline"]["profiles"]["balanced"]["exact"]
                self.assertIsNotNone(bal_ex["wilson_ci"])
                self.assertIn("recall", bal_ex["wilson_ci"])
                self.assertNotIn("f1", bal_ex["wilson_ci"])
                self.assertIsNotNone(rep_iid["headline"]["profiles"]["balanced"]["noise"]["wilson_ci"])
                # by_detector_profile_medium present with (detector, profile, medium)
                self.assertIn("ru.inn.10", rep_iid["headline"]["by_detector_profile_medium"])
                self.assertIn("record", rep_iid["headline"]["by_detector_profile_medium"]["ru.inn.10"]["balanced"])
                # Diagnostics context_level and surface
                self.assertIn("strong", rep_iid["diagnostics"]["by_context_level"])
                self.assertIn("surface:canonical", rep_iid["diagnostics"]["by_surface"])

                # Clustered (shared source_group_id): wilson_ci MUST be None
                iid_recs[1]["source_group_id"] = "g_iid_1"
                rep_cl = eval_boundary1.evaluate_boundary1(engine, iid_recs, pack_paths=[pack_path])
                self.assertTrue(rep_cl["clustered"])
                self.assertIsNone(rep_cl["headline"]["profiles"]["balanced"]["exact"]["wilson_ci"])
                self.assertIsNone(rep_cl["headline"]["profiles"]["balanced"]["noise"]["wilson_ci"])

            # Error mid-init (max_scratch_bytes=100 < 4096 -> ADS_ERR_RESOURCE_LIMIT in ads_scratch_new)
            # must free plan and pack cleanly with zero leaks.
            with self.assertRaises(eval_boundary1.AngryscanCapiError):
                eval_boundary1.AngryscanCapi(
                    pack_paths=[pack_path],
                    pubkey_paths=[pub_path],
                    max_scratch_bytes=100,
                    _lib_override=fake_lib,
                )
            self.assertEqual(fake_lib.active_packs, set())
            self.assertEqual(fake_lib.active_plans, set())
            self.assertEqual(fake_lib.active_scratches, set())


class ReviewRegressionTests(unittest.TestCase):
    def test_f1_tab_org_loc_and_cluener_no_fake_fn_and_scope_alignment(self) -> None:
        tab_doc = normalize_tab_document(
            {
                "doc_id": "echr_999",
                "case_id": "case_999",
                "split": "dev",
                "text": "John Miller worked at Acme Corp in Vienna and visited some street.",
                "entity_mentions": [
                    {"start_offset": 0, "end_offset": 11, "entity_type": "PERSON", "identifier_type": "DIRECT"},
                    {"start_offset": 22, "end_offset": 31, "entity_type": "ORG", "identifier_type": "QUASI"},
                    {"start_offset": 35, "end_offset": 41, "entity_type": "LOC", "identifier_type": "QUASI"},
                ],
            }
        )
        cluener_rec = {
            "doc_id": "cl_1",
            "source_id": "cluener2020",
            "source_group_id": "cl_g1",
            "provenance_tier": "tier_b",
            "eval_only": True,
            "split": "holdout",
            "medium": "text",
            "text": "张三在北京工作",
            "spans": [
                {"start": 0, "end": 6, "label": "PER", "detector_key": None, "origin": "host_gold"},
                {"start": 9, "end": 15, "label": "ORG", "detector_key": None, "origin": "host_gold"},
            ],
            "schema_scope": ["PER", "ORG", "LOC", "ADDRESS", "NAME"],
        }

        def _scan_tab(raw: bytes, profile: int) -> list[dict[str, Any]]:
            txt = raw.decode("utf-8")
            findings = []
            if "John Miller" in txt:
                findings.append({"detector_key": "us.full_name", "start": 0, "end": 11, "confidence": 0.92})
            # Unannotated us.address outside gold LOC -> should go to out_of_schema_candidates, NOT FP
            if "some street" in txt:
                pos = len(txt[: txt.index("some street")].encode("utf-8"))
                findings.append({"detector_key": "us.address", "start": pos, "end": pos + 11, "confidence": 0.80})
            # us.address overlapping TAB LOC gold span -> MUST be unconditional FP
            if "Vienna" in txt:
                pos = len(txt[: txt.index("Vienna")].encode("utf-8"))
                findings.append({"detector_key": "us.address", "start": pos, "end": pos + 6, "confidence": 0.78})
            return findings

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)
            fake_lib = FakeCapiLib(scan_text_fn=_scan_tab)
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=fake_lib,
            ) as engine:
                rep_tab = eval_boundary1.evaluate_boundary1(engine, [tab_doc], pack_paths=[pack_path])
                bal_ex = rep_tab["headline"]["profiles"]["balanced"]["exact"]["micro"]
                # Only PERSON is evaluable -> TP=1, FN=0 (NO label:ORG or label:LOC FN!)
                # Only Vienna overlap is FP (1 FP); unannotated some street is out_of_schema_candidates
                self.assertEqual((bal_ex["tp"], bal_ex["fp"], bal_ex["fn"]), (1, 1, 0))
                self.assertNotIn("label:ORG", rep_tab["headline"]["per_detector"])
                self.assertEqual(rep_tab["diagnostics"]["out_of_schema_candidates"]["by_profile_detector"]["balanced"], {"us.address": 1})

                rep_cl = eval_boundary1.evaluate_boundary1(
                    engine, [cluener_rec], pack_paths=[pack_path], allow_restricted=True
                )
                cl_ex = rep_cl["headline"]["profiles"]["balanced"]["exact"]["micro"]
                self.assertEqual((cl_ex["tp"], cl_ex["fp"], cl_ex["fn"]), (0, 0, 0))

    def test_f2_registry_defaults_exclude_out_of_schema_noise_only_and_nerel_clean(self) -> None:
        # None of these records specify schema_scope_mode; defaults must come from datasets/registry.toml
        records = [
            {
                "doc_id": "oss_1",
                "source_id": "code_search_net_mit",
                "source_group_id": "oss_g1",
                "provenance_tier": "tier_a",
                "eval_only": True,
                "split": "holdout",
                "medium": "text",
                "text": "email=a@b.io inn=7707083893",
                "spans": [],
            },
            {
                "doc_id": "fdic_1",
                "source_id": "fdic",
                "source_group_id": "fdic_g1",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "First National Bank of Springfield",
                "spans": [],
            },
            {
                "doc_id": "nerel_clean_1",
                "source_id": "nerel",
                "source_group_id": "nerel_g1",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "Чистое предложение без сущностей.",
                "spans": [],
                "schema_scope": ["PERSON", "ORGANIZATION", "DATE"],
            },
        ]

        def _scan_text(raw: bytes, profile: int) -> list[dict[str, Any]]:
            txt = raw.decode("utf-8")
            if profile != eval_boundary1.ADS_PROFILE_BALANCED:
                return []
            if "email=a@b.io" in txt:
                return [
                    {"detector_key": "pii.email", "start": 6, "end": 12, "confidence": 0.90},
                    {"detector_key": "ru.inn.10", "start": 17, "end": 27, "confidence": 0.85},
                ]
            if "Springfield" in txt:
                return [{"detector_key": "us.full_name", "start": 0, "end": 10, "confidence": 0.80}]
            if "Чистое" in txt:
                return [{"detector_key": "ru.phone", "start": 0, "end": 6, "confidence": 0.80}]
            return []

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)
            fake_lib = FakeCapiLib(scan_text_fn=_scan_text)
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=fake_lib,
            ) as engine:
                rep = eval_boundary1.evaluate_boundary1(
                    engine, records, pack_paths=[pack_path], max_diagnostic_items=1
                )

            # oss_1: pii.email -> out_of_schema_candidates, ru.inn.10 -> FP
            # fdic_1: noise_only -> us.full_name -> FP
            # nerel_clean_1: clean_sentence_fp_all_detectors -> ru.phone -> FP
            bal_ex = rep["headline"]["profiles"]["balanced"]["exact"]["micro"]
            self.assertEqual((bal_ex["tp"], bal_ex["fp"], bal_ex["fn"]), (0, 3, 0))
            oos = rep["diagnostics"]["out_of_schema_candidates"]
            self.assertEqual(oos["total_count"], 1)
            self.assertEqual(oos["by_profile_detector"]["balanced"], {"pii.email": 1})

    def test_f3_eval_only_enforcement_and_unsplit_marker_for_calibration_firewall(self) -> None:
        records = [
            # Malformed Tier B claiming eval_only=False must still be forced eval_only=True
            {
                "doc_id": "tb_1",
                "source_id": "bigcode_pii",
                "source_group_id": "g1",
                "provenance_tier": "tier_b",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "clean",
                "spans": [],
            },
            # Tier A eval_only source omitting eval_only must inherit eval_only=True from registry.toml
            {
                "doc_id": "fr_1",
                "source_id": "factrueval_2016",
                "source_group_id": "g2",
                "provenance_tier": "tier_a",
                "split": None,
                "medium": "text",
                "text": "чисто",
                "spans": [],
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)
            fake_lib = FakeCapiLib()
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=fake_lib,
            ) as engine:
                rep = eval_boundary1.evaluate_boundary1(
                    engine, records, pack_paths=[pack_path], allow_restricted=True
                )
                self.assertTrue(rep["eval_only"])
                self.assertEqual(rep["splits_evaluated"], ["dev", "unsplit"])

                # Pure Tier A factrueval_2016 omitting eval_only and having only split=None
                rep_fr = eval_boundary1.evaluate_boundary1(
                    engine, [records[1]], pack_paths=[pack_path]
                )
                self.assertTrue(rep_fr["eval_only"])
                self.assertEqual(rep_fr["splits_evaluated"], [])

    def test_f5_tier_c_anonymizes_jsonl_filenames_and_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dir_a = tmp_path / "dir_a"
            dir_b = tmp_path / "dir_b"
            dir_a.mkdir()
            dir_b.mkdir()
            (dir_a / "secret_payroll_2025.jsonl").write_text(
                json.dumps(
                    {
                        "doc_id": "CONFIDENTIAL_DOC_42",
                        "source_group_id": "CORP_SECRET_GROUP",
                        "medium": "text",
                        "text": "hello",
                        "spans": [],
                    }
                )
                + "\n"
                + json.dumps(
                    {
                        "doc_id": "CONFIDENTIAL_DOC_43",
                        "source_group_id": "CORP_SECRET_GROUP",
                        "medium": "text",
                        "text": "world",
                        "spans": [],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (dir_b / "another_private.txt").write_text("plain text", encoding="utf-8")

            recs = eval_boundary1.load_boundary1_records([dir_a, dir_b], local_corpus=True)
            self.assertEqual(len(recs), 3)
            serialized = json.dumps(recs)
            self.assertNotIn("secret_payroll_2025", serialized)
            self.assertNotIn("CONFIDENTIAL_DOC", serialized)
            self.assertNotIn("CORP_SECRET_GROUP", serialized)
            # Continuous file index across input_paths and preserved clustering
            self.assertEqual(recs[0]["doc_id"], "byod_00000_1")
            self.assertEqual(recs[1]["doc_id"], "byod_00000_2")
            self.assertEqual(recs[0]["source_group_id"], recs[1]["source_group_id"])
            self.assertEqual(recs[2]["doc_id"], "byod_00001")

    def test_f6_diagnostic_items_cap_and_f7_oserror_handling_and_empty_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_so = tmp_path / "broken.so"
            bad_so.write_bytes(b"not an elf binary")
            in_jsonl = tmp_path / "in.jsonl"
            in_jsonl.write_text(
                json.dumps(
                    {
                        "doc_id": "d1",
                        "source_id": "tab",
                        "source_group_id": "g1",
                        "provenance_tier": "tier_a",
                        "eval_only": False,
                        "split": "dev",
                        "medium": "record",
                        "fields": [],
                        "spans": [
                            {"start": 0, "end": 1, "label": "MISC", "detector_key": None}
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = eval_boundary1.main(
                    [
                        "--input",
                        str(in_jsonl),
                        "--lib",
                        str(bad_so),
                        "--packs",
                        str(pack_path),
                        "--pubkey",
                        str(pub_path),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("error:", err_buf.getvalue())

            # Empty record span keeps field_index=None (not 0)
            _, _, _, gold = eval_boundary1._extract_doc_bytes_and_gold(
                json.loads(in_jsonl.read_text(encoding="utf-8").strip()),
                eval_boundary1.DEFAULT_LABEL_GROUPS,
            )
            self.assertIsNone(gold[0].field_index)

            # Cap diagnostic items at 1 while keeping full total_count=2
            oos_rec = {
                "doc_id": "oos_cap",
                "source_id": "code_search_net_mit",
                "source_group_id": "g_oos",
                "provenance_tier": "tier_a",
                "eval_only": True,
                "split": "holdout",
                "medium": "text",
                "text": "a@b.io c@d.io",
                "spans": [],
            }
            fake_lib = FakeCapiLib(
                scan_text_fn=lambda raw, prof: (
                    [
                        {"detector_key": "pii.email", "start": 0, "end": 6, "confidence": 0.9},
                        {"detector_key": "pii.email", "start": 7, "end": 13, "confidence": 0.9},
                    ]
                    if prof == eval_boundary1.ADS_PROFILE_BALANCED
                    else []
                )
            )
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=fake_lib,
            ) as engine:
                rep_cap = eval_boundary1.evaluate_boundary1(
                    engine, [oos_rec], pack_paths=[pack_path], max_diagnostic_items=1
                )
                oos_diag = rep_cap["diagnostics"]["out_of_schema_candidates"]
                self.assertEqual(oos_diag["total_count"], 2)
                self.assertTrue(oos_diag["truncated"])
                self.assertEqual(len(oos_diag["items"]), 1)
                self.assertEqual(oos_diag["by_profile_detector"]["balanced"], {"pii.email": 2})

    def test_sub_stratum_diagnostics_with_legacy_fallback_and_headline_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)

            recs = [
                {
                    "doc_id": "sub_wrap",
                    "source_id": "nerel",
                    "source_group_id": "g_wrap",
                    "provenance_tier": "tier_a",
                    "eval_only": False,
                    "split": "dev",
                    "medium": "text",
                    "text": "77070\n83893",
                    "spans": [
                        {
                            "start": 0,
                            "end": 11,
                            "label": "ru.inn.10",
                            "detector_key": "ru.inn.10",
                            "origin": "injected",
                            "artifact_valid": True,
                        }
                    ],
                    "schema_scope": ["ru.inn.10"],
                    "schema_scope_mode": "all",
                    "surface": "surface:nbsp_linebreak",
                    "sub_stratum": "pdf_hard_wrap",
                },
                {
                    "doc_id": "sub_sep",
                    "source_id": "nerel",
                    "source_group_id": "g_sep",
                    "provenance_tier": "tier_a",
                    "eval_only": False,
                    "split": "dev",
                    "medium": "text",
                    "text": "+7\u00A0916\u00A0123\u00A045\u00A067",
                    "spans": [
                        {
                            "start": 0,
                            "end": len("+7\u00A0916\u00A0123\u00A045\u00A067".encode("utf-8")),
                            "label": "ru.phone",
                            "detector_key": "ru.phone",
                            "origin": "injected",
                            "artifact_valid": True,
                        }
                    ],
                    "schema_scope": ["ru.phone"],
                    "schema_scope_mode": "all",
                    "surface": "surface:nbsp_linebreak",
                    "sub_stratum": "nbsp_separator",
                },
                {
                    "doc_id": "sub_legacy",
                    "source_id": "nerel",
                    "source_group_id": "g_leg",
                    "provenance_tier": "tier_a",
                    "eval_only": False,
                    "split": "dev",
                    "medium": "text",
                    "text": "+7\u00A0999\u00A0111\u00A022\u00A033",
                    "spans": [
                        {
                            "start": 0,
                            "end": len("+7\u00A0999\u00A0111\u00A022\u00A033".encode("utf-8")),
                            "label": "ru.phone",
                            "detector_key": "ru.phone",
                            "origin": "injected",
                            "artifact_valid": True,
                        }
                    ],
                    "schema_scope": ["ru.phone"],
                    "schema_scope_mode": "all",
                    "surface": "surface:nbsp_linebreak",
                    # No sub_stratum field -> legacy JSONL fallback to "nbsp_separator"
                },
            ]

            def scan_text_fn(raw: bytes, prof: int) -> list[dict[str, Any]]:
                txt = raw.decode("utf-8")
                if txt.startswith("+7"):
                    return [{"detector_key": "ru.phone", "start": 0, "end": len(raw), "confidence": 0.9}]
                return []

            fake_lib = FakeCapiLib(scan_text_fn=scan_text_fn)
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=fake_lib,
            ) as engine:
                rep = eval_boundary1.evaluate_boundary1(engine, recs, pack_paths=[pack_path])

            self.assertEqual(next(iter(rep.keys())), "headline")
            by_sub = rep["diagnostics"]["by_sub_stratum"]
            self.assertIn("pdf_hard_wrap", by_sub)
            self.assertIn("nbsp_separator", by_sub)
            self.assertEqual(by_sub["pdf_hard_wrap"]["balanced"]["exact"]["micro"]["fn"], 1)
            self.assertEqual(by_sub["nbsp_separator"]["balanced"]["exact"]["micro"]["tp"], 2)

            txt_out = eval_boundary1.format_text_report(rep)
            self.assertTrue(txt_out.splitlines()[0].startswith("Boundary 1 Headline Score"))
            self.assertIn("sub_stratum", txt_out)

    def test_candidates_capi_48b_struct_subthreshold_scores_and_legacy_fallback(self) -> None:
        if ctypes.sizeof(ctypes.c_size_t) == 8:
            self.assertEqual(ctypes.sizeof(eval_boundary1.AdsCandidateViewT), 48)
        self.assertEqual(eval_boundary1.ADS_CANDIDATE_FLAG_PASSED_THRESHOLD, 1)
        self.assertEqual(eval_boundary1.ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION, 2)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack_path, pub_path, _ = _make_dummy_pack_and_pub(tmp_path)

            # 1) Legacy library without ads_scan_*_candidates -> fallback sets raw_logit=None, passed=True, survived=True
            legacy_lib = FakeCapiLib(
                scan_text_fn=lambda raw, prof: [
                    {"detector_key": "ru.inn.10", "start": 0, "end": 10, "confidence": 0.9}
                ]
            )
            legacy_rec = {
                "doc_id": "leg_1",
                "source_id": "nerel",
                "source_group_id": "g_leg",
                "provenance_tier": "tier_a",
                "eval_only": False,
                "split": "dev",
                "medium": "text",
                "text": "7707083893",
                "spans": [
                    {
                        "start": 0,
                        "end": 10,
                        "label": "ru.inn.10",
                        "detector_key": "ru.inn.10",
                        "origin": "injected",
                        "artifact_valid": True,
                    }
                ],
                "schema_scope": ["ru.inn.10"],
                "schema_scope_mode": "all",
            }
            scores_legacy = tmp_path / "scores_legacy.jsonl"
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=legacy_lib,
            ) as engine:
                self.assertFalse(engine.has_candidates_api)
                eval_boundary1.evaluate_boundary1(
                    engine, [legacy_rec], pack_paths=[pack_path], scores_out_path=scores_legacy
                )
            leg_rows = [json.loads(ln) for ln in scores_legacy.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(leg_rows), 2)
            for row in leg_rows:
                self.assertIsNone(row["raw_logit"])
                self.assertTrue(row["passed_threshold"])
                self.assertTrue(row["survived_arbitration"])

            # 2) Library WITH ads_scan_*_candidates
            cand_lib = FakeCapiLib()

            def _to_cand_view(it: dict[str, Any]) -> Any:
                det_id = cand_lib.key_to_id[it["detector_key"]]
                f_idx = it.get("field_index")
                conf = float(it.get("confidence", 0.5))
                conf_bp = int(it.get("confidence_bp", round(conf * 10000)))
                cflags = 0
                if it.get("passed_threshold", True):
                    cflags |= eval_boundary1.ADS_CANDIDATE_FLAG_PASSED_THRESHOLD
                if it.get("survived_arbitration", True):
                    cflags |= eval_boundary1.ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION
                return eval_boundary1.AdsCandidateViewT(
                    detector_id=det_id,
                    severity=int(it.get("severity", 2)),
                    confidence_bp=conf_bp,
                    _reserved0=0,
                    field_index=eval_boundary1.ADS_FIELD_INDEX_NONE if f_idx is None else int(f_idx),
                    flags=int(it.get("flags", 0)),
                    validator_strength=int(it.get("validator_strength", 2)),
                    candidate_flags=cflags,
                    start=int(it["start"]),
                    end=int(it["end"]),
                    raw_logit=float(it.get("raw_logit", 0.0)),
                )

            def _scan_text_cands(plan: Any, scratch: Any, text_ptr: Any, text_len: int, options: Any, out_cands: Any) -> int:
                opts = ctypes.cast(options, ctypes.POINTER(eval_boundary1.AdsScanOptionsT)).contents
                prof = int(opts.profile)
                raw = b"" if (text_ptr is None or text_len == 0) else ctypes.string_at(text_ptr, text_len)
                items = []
                if b"7707083893" in raw:
                    items.append({"detector_key": "ru.inn.10", "start": 0, "end": 10, "confidence": 0.91, "raw_logit": 2.31, "passed_threshold": True, "survived_arbitration": True})
                if b"1234567890" in raw:
                    # Sub-threshold valid candidate matching gold span -> is_tp=True, passed=False
                    items.append({"detector_key": "us.npi", "start": 0, "end": 10, "confidence": 0.39, "raw_logit": -0.45, "passed_threshold": False, "survived_arbitration": False})
                    # Duplicate sub-threshold candidate on same gold span -> at most 1:1 is_tp=True
                    items.append({"detector_key": "us.npi", "start": 0, "end": 10, "confidence": 0.35, "raw_logit": -0.62, "passed_threshold": False, "survived_arbitration": False})
                    # Sub-threshold non-gold noise -> is_tp=False, passed=False
                    items.append({"detector_key": "card.cvv", "start": 11, "end": 14, "confidence": 0.23, "raw_logit": -1.2, "passed_threshold": False, "survived_arbitration": False})
                    # Passed threshold but suppressed by arbitration -> passed=True, survived=False, NOT counted in Exact/IoU
                    items.append({"detector_key": "ru.okpo.10", "start": 0, "end": 10, "confidence": 0.75, "raw_logit": 1.1, "passed_threshold": True, "survived_arbitration": False})
                    # Non-finite raw_logit (NaN / Inf) MUST be normalized to None for valid RFC 8259 JSON
                    items.append({"detector_key": "auth.login", "start": 0, "end": 5, "confidence": 0.20, "raw_logit": float("nan"), "passed_threshold": False, "survived_arbitration": False})
                    items.append({"detector_key": "auth.password", "start": 0, "end": 5, "confidence": 0.20, "raw_logit": float("inf"), "passed_threshold": False, "survived_arbitration": False})
                views = [_to_cand_view(it) for it in items]
                h = cand_lib._alloc_handle()
                cand_lib.active_candidates[h] = views
                ctypes.cast(out_cands, ctypes.POINTER(ctypes.c_void_p))[0] = h
                return eval_boundary1.ADS_OK

            def _scan_record_cands(plan: Any, scratch: Any, fields_ptr: Any, num_fields: int, options: Any, out_cands: Any) -> int:
                items = [
                    {"detector_key": "card.cvv", "field_index": 0, "start": 0, "end": 3, "confidence": 0.40, "raw_logit": -0.40, "passed_threshold": False, "survived_arbitration": False}
                ]
                views = [_to_cand_view(it) for it in items]
                h = cand_lib._alloc_handle()
                cand_lib.active_candidates[h] = views
                ctypes.cast(out_cands, ctypes.POINTER(ctypes.c_void_p))[0] = h
                return eval_boundary1.ADS_OK

            def _cands_len(cands: Any) -> int:
                return len(cand_lib.active_candidates.get(cand_lib._ptr_val(cands), ()))

            def _cands_get(cands: Any, idx: int, out_view: Any) -> int:
                views = cand_lib.active_candidates.get(cand_lib._ptr_val(cands))
                if views is None or idx >= len(views):
                    return eval_boundary1.ADS_ERR_INVALID_ARGUMENT
                ctypes.cast(out_view, ctypes.POINTER(eval_boundary1.AdsCandidateViewT))[0] = views[idx]
                return eval_boundary1.ADS_OK

            def _cands_free(cands: Any) -> None:
                h = cand_lib._ptr_val(cands)
                if h == 0:
                    return
                if h not in cand_lib.active_candidates:
                    cand_lib.double_frees.append(("candidates", h))
                    return
                del cand_lib.active_candidates[h]

            cand_lib.ads_scan_text_candidates = _FakeCapiFunc(_scan_text_cands)
            cand_lib.ads_scan_record_candidates = _FakeCapiFunc(_scan_record_cands)
            cand_lib.ads_candidates_len = _FakeCapiFunc(_cands_len)
            cand_lib.ads_candidates_get = _FakeCapiFunc(_cands_get)
            cand_lib.ads_candidates_free = _FakeCapiFunc(_cands_free)

            cand_recs = [
                {
                    "doc_id": "c_tp",
                    "source_id": "nerel",
                    "source_group_id": "g_1",
                    "provenance_tier": "tier_a",
                    "eval_only": False,
                    "split": "dev",
                    "medium": "text",
                    "text": "7707083893",
                    "spans": [{"start": 0, "end": 10, "label": "ru.inn.10", "detector_key": "ru.inn.10", "origin": "injected", "artifact_valid": True}],
                    "schema_scope": ["ru.inn.10", "us.npi", "card.cvv", "ru.okpo.10"],
                    "schema_scope_mode": "all",
                },
                {
                    "doc_id": "c_sub",
                    "source_id": "nerel",
                    "source_group_id": "g_2",
                    "provenance_tier": "tier_a",
                    "eval_only": False,
                    "split": "dev",
                    "medium": "text",
                    "text": "1234567890 999",
                    "spans": [{"start": 0, "end": 10, "label": "us.npi", "detector_key": "us.npi", "origin": "injected", "artifact_valid": True}],
                    "schema_scope": ["ru.inn.10", "us.npi", "card.cvv", "ru.okpo.10"],
                    "schema_scope_mode": "all",
                },
                {
                    "doc_id": "c_rec",
                    "source_id": "nerel",
                    "source_group_id": "g_3",
                    "provenance_tier": "tier_a",
                    "eval_only": False,
                    "split": "dev",
                    "medium": "record",
                    "fields": [{"name": "cvv", "value": "742"}],
                    "spans": [{"start": 0, "end": 3, "field_index": 0, "label": "card.cvv", "detector_key": "card.cvv", "origin": "injected", "artifact_valid": True}],
                    "schema_scope": ["ru.inn.10", "us.npi", "card.cvv", "ru.okpo.10"],
                    "schema_scope_mode": "all",
                },
            ]

            scores_cand = tmp_path / "scores_cand.jsonl"
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack_path],
                pubkey_paths=[pub_path],
                _lib_override=cand_lib,
            ) as engine:
                self.assertTrue(engine.has_candidates_api)
                rep_cand = eval_boundary1.evaluate_boundary1(
                    engine, cand_recs, pack_paths=[pack_path], scores_out_path=scores_cand
                )

            self.assertEqual(cand_lib.active_candidates, {})
            self.assertEqual(cand_lib.double_frees, [])

            # Sub-threshold and arbitration-suppressed candidates MUST NOT count as Exact/Overlap detections!
            bal_ex = rep_cand["headline"]["profiles"]["balanced"]["exact"]["micro"]
            self.assertEqual((bal_ex["tp"], bal_ex["fp"], bal_ex["fn"]), (1, 0, 2))
            bal_ov = rep_cand["headline"]["profiles"]["balanced"]["overlap"]["micro"]
            self.assertEqual((bal_ov["tp"], bal_ov["fp"], bal_ov["fn"]), (1, 0, 2))

            c_rows = [json.loads(ln) for ln in scores_cand.read_text(encoding="utf-8").splitlines() if ln.strip()]
            npi_bal = [r for r in c_rows if r["doc_id"] == "c_sub" and r["profile"] == "balanced" and r["detector_key"] == "us.npi"]
            self.assertEqual(len(npi_bal), 2)
            self.assertEqual(sum(1 for r in npi_bal if r["is_tp"]), 1)
            tp_npi = next(r for r in npi_bal if r["is_tp"])
            self.assertAlmostEqual(tp_npi["raw_logit"], -0.45, places=5)
            self.assertFalse(tp_npi["passed_threshold"])
            self.assertFalse(tp_npi["survived_arbitration"])

            cvv_noise = next(r for r in c_rows if r["doc_id"] == "c_sub" and r["profile"] == "balanced" and r["detector_key"] == "card.cvv")
            self.assertFalse(cvv_noise["is_tp"])
            self.assertFalse(cvv_noise["passed_threshold"])
            self.assertAlmostEqual(cvv_noise["raw_logit"], -1.2, places=5)

            okpo_sup = next(r for r in c_rows if r["doc_id"] == "c_sub" and r["profile"] == "balanced" and r["detector_key"] == "ru.okpo.10")
            self.assertTrue(okpo_sup["passed_threshold"])
            self.assertFalse(okpo_sup["survived_arbitration"])
            self.assertAlmostEqual(okpo_sup["raw_logit"], 1.1, places=5)

            cvv_rec = next(r for r in c_rows if r["doc_id"] == "c_rec" and r["profile"] == "balanced" and r["detector_key"] == "card.cvv")
            self.assertTrue(cvv_rec["is_tp"])
            self.assertFalse(cvv_rec["passed_threshold"])
            self.assertAlmostEqual(cvv_rec["raw_logit"], -0.40, places=5)

            # NaN/Inf raw_logit serialized as JSON null (valid strict RFC 8259 JSON, parse_constant raises if NaN/Inf leaked)
            raw_jsonl = scores_cand.read_text(encoding="utf-8")
            for ln in raw_jsonl.splitlines():
                if ln.strip():
                    json.loads(ln, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Invalid JSON constant {c}")))
            nan_row = next(r for r in c_rows if r["doc_id"] == "c_sub" and r["profile"] == "balanced" and r["detector_key"] == "auth.login")
            inf_row = next(r for r in c_rows if r["doc_id"] == "c_sub" and r["profile"] == "balanced" and r["detector_key"] == "auth.password")
            self.assertIsNone(nan_row["raw_logit"])
            self.assertIsNone(inf_row["raw_logit"])

    def test_f8_evaluate_boundary1_reads_chunk_fallback_count_after_scan_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pack = root / "p.adspack"
            pack.write_bytes(b"pack")
            text = "A" * 200
            fake_lib = FakeCapiLib(
                text_limit_bytes=128,
                scan_text_fn=lambda data, prof: [],
            )
            records = [
                {
                    "doc_id": "big_doc",
                    "source_id": "nerel",
                    "source_group_id": "g1",
                    "provenance_tier": "tier_a",
                    "eval_only": False,
                    "split": "dev",
                    "medium": "text",
                    "text": text,
                    "schema_scope": ["PERSON"],
                    "schema_scope_mode": "whitelist",
                    "spans": [],
                }
            ]
            with eval_boundary1.AngryscanCapi(
                pack_paths=[pack],
                fallback_chunk_bytes=96,
                fallback_overlap_bytes=16,
                _lib_override=fake_lib,
            ) as engine:
                report = eval_boundary1.evaluate_boundary1(engine, records, pack_paths=[pack])
                self.assertEqual(engine.chunk_fallback_count, 2)
                self.assertEqual(report["diagnostics"]["chunk_fallback_events"], 2)


if __name__ == "__main__":
    unittest.main()
