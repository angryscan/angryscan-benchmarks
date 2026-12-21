#!/usr/bin/env python3
"""Boundary 1 evaluation runner over libangryscan.so via ctypes C-ABI (pure Python 3 stdlib)."""

from __future__ import annotations

import argparse
import ctypes
import fnmatch
import json
import math
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

from _metrics import (  # noqa: E402
    DEFAULT_ANGRYSCAN_ROOT,
    DEFAULT_REGISTRY_PATH,
    ClusterStats,
    EphemeralHmacRedactor,
    PrivacyPolicyError,
    cluster_block_bootstrap_multi_ci,
    collect_provenance_metadata,
    compute_ece_and_brier,
    compute_micro_macro,
    compute_noise_metrics,
    load_registry_sources_config,
    prf,
    prf_dict,
    span_iou,
    wilson_ci,
)
from bench_vectorscan import sanitize_vectorscan_payload  # noqa: E402
from build_baseline_report import parse_plugin_config_entry  # noqa: E402

# ---------------------------------------------------------------------------
# C-ABI Constants (crates/ads-capi-detect/src/runtime.rs)
# ---------------------------------------------------------------------------

ADS_OK = 0
ADS_ERR_INVALID_ARGUMENT = 1
ADS_ERR_BUFFER_TOO_SMALL = 2
ADS_ERR_INVALID_SIGNATURE = 3
ADS_ERR_UNKNOWN_SIGNING_KEY = 4
ADS_ERR_PACK_FORMAT = 5
ADS_ERR_PACK_TOO_LARGE = 6
ADS_ERR_NO_BUILTIN_PACK = 7
ADS_ERR_DETECTOR_NOT_FOUND = 8
ADS_ERR_BOUNDARY_MISMATCH = 9
ADS_ERR_UNSUPPORTED_DIALECT = 10
ADS_ERR_IO = 11
ADS_ERR_RESOURCE_LIMIT = 12
ADS_ERR_ABI_VERSION = 13
ADS_ERR_INVALID_STRUCT_SIZE = 14
ADS_ERR_INTERNAL_PANIC = 255

ADS_TRUST_REPLACE_BUILTIN = 0
ADS_TRUST_INCLUDE_BUILTIN = 1

ADS_FIELD_INDEX_NONE = 0xFFFFFFFF

ADS_PROFILE_BALANCED = 0
ADS_PROFILE_HIGH_RECALL = 1

ADS_PACK_SOURCE_BUILTIN = 0
ADS_PACK_SOURCE_EXTERNAL = 1

ADS_CANDIDATE_FLAG_PASSED_THRESHOLD = 1 << 0
ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION = 1 << 1

DEFAULT_SCRATCH_MAX_BYTES = 64 * 1024 * 1024  # 64 MiB
DEFAULT_FALLBACK_CHUNK_BYTES = 256 * 1024
DEFAULT_FALLBACK_OVERLAP_BYTES = 4096
DEFAULT_BOOTSTRAP_B = 1000
DEFAULT_SEED = 20250404
DEFAULT_MAX_DIAGNOSTIC_ITEMS = 1000

DEFAULT_LIB_CANDIDATES: tuple[Path, ...] = (
    DEFAULT_ANGRYSCAN_ROOT / "target" / "release" / "libangryscan.so",
    DEFAULT_ANGRYSCAN_ROOT / "target" / "debug" / "libangryscan.so",
)
DEFAULT_BIN_CANDIDATES: tuple[Path, ...] = (
    DEFAULT_ANGRYSCAN_ROOT / "target" / "release" / "angryscan",
    DEFAULT_ANGRYSCAN_ROOT / "target" / "debug" / "angryscan",
)
MIB_BYTES = 1_048_576.0
DEFAULT_PACKS_PATH = REPO_ROOT.parent / "angryscan-detectors" / "dist"
DEFAULT_PUBKEY_PATH = DEFAULT_PACKS_PATH / "ci.pub"

_SEVERITY_NAME_TO_INT: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_VALIDATOR_STRENGTH_NAME_TO_INT: dict[str, int] = {
    "none": 0,
    "structuralordictionary": 1,
    "structural_or_dictionary": 1,
    "checksumorcrypto": 2,
    "checksum_or_crypto": 2,
}

PROFILES: tuple[tuple[str, int], ...] = (
    ("balanced", ADS_PROFILE_BALANCED),
    ("high_recall", ADS_PROFILE_HIGH_RECALL),
)

REQUIRED_CAPI_SYMBOLS: tuple[str, ...] = (
    "ads_pack_load_file",
    "ads_pack_free",
    "ads_plan_new_multi",
    "ads_plan_free",
    "ads_plan_detector_count",
    "ads_plan_detector_key",
    "ads_scratch_new",
    "ads_scratch_free",
    "ads_scan_text_ex",
    "ads_scan_record_ex",
    "ads_findings_len",
    "ads_findings_get",
    "ads_findings_free",
    "ads_last_error_message",
)

CANDIDATE_CAPI_SYMBOLS: tuple[str, ...] = (
    "ads_scan_text_candidates",
    "ads_scan_record_candidates",
    "ads_candidates_len",
    "ads_candidates_get",
    "ads_candidates_free",
)


# ---------------------------------------------------------------------------
# C-ABI ctypes Structures (crates/ads-capi-detect/src/runtime.rs)
# ---------------------------------------------------------------------------


class AdsSliceT(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
    ]


class AdsPubkeyT(ctypes.Structure):
    _fields_ = [
        ("bytes", ctypes.c_uint8 * 32),
    ]


class AdsPackEntryT(ctypes.Structure):
    _fields_ = [
        ("pack", ctypes.c_void_p),
        ("source_kind", ctypes.c_uint32),
        ("_reserved", ctypes.c_uint32),
    ]


class AdsPlanOptionsT(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("include_keys", ctypes.POINTER(AdsSliceT)),
        ("num_include_keys", ctypes.c_size_t),
        ("exclude_keys", ctypes.POINTER(AdsSliceT)),
        ("num_exclude_keys", ctypes.c_size_t),
        ("include_categories", ctypes.POINTER(AdsSliceT)),
        ("num_include_categories", ctypes.c_size_t),
        ("include_jurisdictions", ctypes.POINTER(AdsSliceT)),
        ("num_include_jurisdictions", ctypes.c_size_t),
        ("user_signatures", ctypes.c_void_p),
        ("num_user_signatures", ctypes.c_size_t),
    ]


class AdsScanOptionsT(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("profile", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
    ]


class AdsFieldT(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.POINTER(ctypes.c_uint8)),
        ("name_len", ctypes.c_size_t),
        ("value", ctypes.POINTER(ctypes.c_uint8)),
        ("value_len", ctypes.c_size_t),
    ]


class AdsFindingViewT(ctypes.Structure):
    _fields_ = [
        ("detector_id", ctypes.c_uint16),
        ("severity", ctypes.c_uint16),
        ("field_index", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("validator_strength", ctypes.c_uint32),
        ("start", ctypes.c_size_t),
        ("end", ctypes.c_size_t),
        ("confidence_bp", ctypes.c_uint16),
        ("_reserved", ctypes.c_uint16),
    ]


class AdsCandidateViewT(ctypes.Structure):
    _fields_ = [
        ("detector_id", ctypes.c_uint16),
        ("severity", ctypes.c_uint16),
        ("confidence_bp", ctypes.c_uint16),
        ("_reserved0", ctypes.c_uint16),
        ("field_index", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("validator_strength", ctypes.c_uint32),
        ("candidate_flags", ctypes.c_uint32),
        ("start", ctypes.c_size_t),
        ("end", ctypes.c_size_t),
        ("raw_logit", ctypes.c_double),
    ]


if ctypes.sizeof(ctypes.c_size_t) == 8:
    assert ctypes.sizeof(AdsCandidateViewT) == 48, (
        f"Expected 48 B AdsCandidateViewT on 64-bit, got {ctypes.sizeof(AdsCandidateViewT)}"
    )


def configure_capi_library(lib: Any) -> Any:
    """Bind exact C-ABI argtypes and restypes on a ctypes CDLL or compatible mock."""
    c_u8_p = ctypes.POINTER(ctypes.c_uint8)
    c_size_p = ctypes.POINTER(ctypes.c_size_t)

    lib.ads_pack_load_file.argtypes = [
        ctypes.c_char_p,
        ctypes.POINTER(AdsPubkeyT),
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.ads_pack_load_file.restype = ctypes.c_int32

    lib.ads_pack_free.argtypes = [ctypes.c_void_p]
    lib.ads_pack_free.restype = None

    lib.ads_plan_new_multi.argtypes = [
        ctypes.POINTER(AdsPackEntryT),
        ctypes.c_size_t,
        ctypes.POINTER(AdsPlanOptionsT),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.ads_plan_new_multi.restype = ctypes.c_int32

    lib.ads_plan_free.argtypes = [ctypes.c_void_p]
    lib.ads_plan_free.restype = None

    lib.ads_plan_detector_count.argtypes = [ctypes.c_void_p, c_size_p]
    lib.ads_plan_detector_count.restype = ctypes.c_int32

    lib.ads_plan_detector_key.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint16,
        c_u8_p,
        ctypes.c_size_t,
        c_size_p,
    ]
    lib.ads_plan_detector_key.restype = ctypes.c_int32

    lib.ads_scratch_new.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.ads_scratch_new.restype = ctypes.c_int32

    lib.ads_scratch_free.argtypes = [ctypes.c_void_p]
    lib.ads_scratch_free.restype = None

    lib.ads_scan_text_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        c_u8_p,
        ctypes.c_size_t,
        ctypes.POINTER(AdsScanOptionsT),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.ads_scan_text_ex.restype = ctypes.c_int32

    lib.ads_scan_record_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(AdsFieldT),
        ctypes.c_size_t,
        ctypes.POINTER(AdsScanOptionsT),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.ads_scan_record_ex.restype = ctypes.c_int32

    lib.ads_findings_len.argtypes = [ctypes.c_void_p]
    lib.ads_findings_len.restype = ctypes.c_size_t

    lib.ads_findings_get.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(AdsFindingViewT),
    ]
    lib.ads_findings_get.restype = ctypes.c_int32

    lib.ads_findings_free.argtypes = [ctypes.c_void_p]
    lib.ads_findings_free.restype = None

    lib.ads_last_error_message.argtypes = [c_u8_p, ctypes.c_size_t, c_size_p]
    lib.ads_last_error_message.restype = ctypes.c_int32

    if all(hasattr(lib, sym) for sym in CANDIDATE_CAPI_SYMBOLS):
        lib.ads_scan_text_candidates.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            c_u8_p,
            ctypes.c_size_t,
            ctypes.POINTER(AdsScanOptionsT),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.ads_scan_text_candidates.restype = ctypes.c_int32

        lib.ads_scan_record_candidates.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(AdsFieldT),
            ctypes.c_size_t,
            ctypes.POINTER(AdsScanOptionsT),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.ads_scan_record_candidates.restype = ctypes.c_int32

        lib.ads_candidates_len.argtypes = [ctypes.c_void_p]
        lib.ads_candidates_len.restype = ctypes.c_size_t

        lib.ads_candidates_get.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(AdsCandidateViewT),
        ]
        lib.ads_candidates_get.restype = ctypes.c_int32

        lib.ads_candidates_free.argtypes = [ctypes.c_void_p]
        lib.ads_candidates_free.restype = None

    return lib


class AngryscanCapiError(RuntimeError):
    """Error raised when a libangryscan C-ABI call returns a non-zero status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"ads C-ABI error {status}: {message}")
        self.status = status
        self.capi_message = message


class AngryscanResourceLimitError(AngryscanCapiError):
    """Raised when ADS_ERR_RESOURCE_LIMIT persists even after chunking fallback."""


@dataclass(frozen=True)
class ScanFinding:
    """Materialized finding or diagnostic candidate returned by AngryscanCapi."""

    detector_key: str
    detector_id: int
    field_index: int | None
    start: int
    end: int
    confidence_bp: int
    severity: int
    flags: int
    validator_strength: int
    raw_logit: float | None = None
    passed_threshold: bool = True
    survived_arbitration: bool = True

    @property
    def confidence(self) -> float:
        return self.confidence_bp / 10000.0


def _bytes_ptr(buf_holder: list[Any], data: bytes) -> tuple[Any, int]:
    """Create a ctypes uint8 pointer keeping backing buffer alive in `buf_holder`."""
    if not data:
        return None, 0
    arr = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
    buf_holder.append(arr)
    return ctypes.cast(arr, ctypes.POINTER(ctypes.c_uint8)), len(data)


def parse_pubkey_file(path: Path) -> list[bytes]:
    """Parse 32-byte Ed25519 verifying key(s) from a .pub file (64-hex text or raw 32 bytes)."""
    raw = path.read_bytes()
    if not raw:
        raise ValueError(f"Empty pubkey file: {path}")
    if len(raw) == 32:
        # Distinguish 32 raw bytes from 32 ASCII chars (which cannot be 64-hex anyway).
        return [raw]

    text = raw.decode("utf-8")
    keys: list[bytes] = []
    seen: set[bytes] = set()
    for line in text.splitlines():
        content = line.split("#", 1)[0]
        for delim in (",", ";"):
            content = content.replace(delim, " ")
        for token in content.split():
            if len(token) != 64:
                raise ValueError(f"Invalid hex pubkey length ({len(token)}) in {path}")
            key_bytes = bytes.fromhex(token)
            if len(key_bytes) != 32:
                raise ValueError(f"Decoded pubkey is not 32 bytes in {path}")
            if key_bytes not in seen:
                seen.add(key_bytes)
                keys.append(key_bytes)
    if not keys:
        raise ValueError(f"No Ed25519 public keys found in {path}")
    return keys


def resolve_pubkey_files(pubkey_paths: Sequence[Path]) -> list[bytes]:
    """Resolve explicit .pub files or directories into deduplicated 32-byte Ed25519 keys."""
    keys: list[bytes] = []
    seen: set[bytes] = set()
    for p in pubkey_paths:
        if p.is_dir():
            files = sorted(p.glob("*.pub"))
            if not files:
                raise FileNotFoundError(f"No *.pub files found in {p}")
        elif p.is_file():
            files = [p]
        else:
            raise FileNotFoundError(f"Pubkey path not found: {p}")
        for fp in files:
            for k in parse_pubkey_file(fp):
                if k not in seen:
                    seen.add(k)
                    keys.append(k)
    return keys


def resolve_pack_files(pack_paths: Sequence[Path]) -> list[Path]:
    """Resolve explicit .adspack files or directories containing *.adspack."""
    resolved: list[Path] = []
    seen: set[Path] = set()
    for p in pack_paths:
        if p.is_dir():
            files = sorted(p.glob("*.adspack"))
            if not files:
                raise FileNotFoundError(f"No *.adspack files found in {p}")
        elif p.is_file():
            files = [p]
        else:
            raise FileNotFoundError(f"Pack path not found: {p}")
        for fp in files:
            rf = fp.resolve()
            if rf not in seen:
                seen.add(rf)
                resolved.append(fp)
    return resolved


def _is_utf8_cont(byte_val: int) -> bool:
    return (byte_val & 0b1100_0000) == 0b1000_0000


def _align_utf8_left(data: bytes, pos: int) -> int:
    pos = max(0, min(pos, len(data)))
    steps = 0
    while pos > 0 and pos < len(data) and _is_utf8_cont(data[pos]) and steps < 3:
        pos -= 1
        steps += 1
    return pos


def _align_utf8_right(data: bytes, pos: int) -> int:
    pos = max(0, min(pos, len(data)))
    steps = 0
    while pos < len(data) and _is_utf8_cont(data[pos]) and steps < 3:
        pos += 1
        steps += 1
    return pos


def compute_utf8_overlap_windows(
    data: bytes,
    chunk_bytes: int,
    overlap_bytes: int,
) -> list[tuple[int, int, int, int]]:
    """Split `data` into UTF-8-aligned `(core_start, core_end, win_start, win_end)` windows."""
    n = len(data)
    if n == 0:
        return [(0, 0, 0, 0)]
    step = max(1, chunk_bytes)
    ov = max(1, overlap_bytes)
    windows: list[tuple[int, int, int, int]] = []
    pos = 0
    while pos < n:
        core_end = _align_utf8_right(data, min(n, pos + step))
        if core_end <= pos:
            core_end = _align_utf8_right(data, min(n, pos + 1))
        win_start = 0 if pos == 0 else _align_utf8_left(data, max(0, pos - ov))
        win_end = n if core_end == n else _align_utf8_right(data, min(n, core_end + ov))
        windows.append((pos, core_end, win_start, win_end))
        pos = core_end
    return windows


class AngryscanCapi:
    """Safe RAII ctypes wrapper over libangryscan.so C-ABI."""

    def __init__(
        self,
        *,
        lib_path: Path | None = None,
        pack_paths: Sequence[Path] = (),
        pubkey_paths: Sequence[Path] = (),
        max_scratch_bytes: int = DEFAULT_SCRATCH_MAX_BYTES,
        fallback_chunk_bytes: int = DEFAULT_FALLBACK_CHUNK_BYTES,
        fallback_overlap_bytes: int = DEFAULT_FALLBACK_OVERLAP_BYTES,
        _lib_override: Any = None,
    ) -> None:
        if _lib_override is not None:
            self._lib = configure_capi_library(_lib_override)
        else:
            if lib_path is None:
                raise ValueError("lib_path is required when _lib_override is None")
            if not lib_path.is_file():
                raise FileNotFoundError(f"libangryscan.so not found: {lib_path}")
            self._lib = configure_capi_library(ctypes.CDLL(str(lib_path)))

        self._packs: list[ctypes.c_void_p] = []
        self._plan: ctypes.c_void_p | None = None
        self._scratch: ctypes.c_void_p | None = None
        self._closed = False
        self.max_scratch_bytes = max_scratch_bytes
        self.fallback_chunk_bytes = fallback_chunk_bytes
        self.fallback_overlap_bytes = fallback_overlap_bytes
        self.chunk_fallback_count = 0
        self.has_candidates_api = all(hasattr(self._lib, sym) for sym in CANDIDATE_CAPI_SYMBOLS)

        try:
            pubkeys = resolve_pubkey_files(pubkey_paths) if pubkey_paths else []
            if pubkeys:
                pk_array = (AdsPubkeyT * len(pubkeys))()
                for idx, kb in enumerate(pubkeys):
                    pk_array[idx].bytes = (ctypes.c_uint8 * 32).from_buffer_copy(kb)
                pk_ptr: Any = pk_array
                pk_count = len(pubkeys)
            else:
                pk_ptr = None
                pk_count = 0

            resolved_packs = resolve_pack_files(pack_paths)
            if not resolved_packs:
                raise ValueError("At least one .adspack file must be provided")

            for ppath in resolved_packs:
                pack_out = ctypes.c_void_p()
                st = self._lib.ads_pack_load_file(
                    str(ppath).encode("utf-8"),
                    pk_ptr,
                    pk_count,
                    ADS_TRUST_INCLUDE_BUILTIN,
                    ctypes.byref(pack_out),
                )
                self._check_status(st, f"ads_pack_load_file({ppath})")
                self._packs.append(pack_out)

            entries = (AdsPackEntryT * len(self._packs))()
            for idx, pack_handle in enumerate(self._packs):
                entries[idx].pack = pack_handle
                entries[idx].source_kind = ADS_PACK_SOURCE_EXTERNAL
                entries[idx]._reserved = 0

            # Strictly NO include_keys/exclude_keys/category/jurisdiction filtering:
            # compile full multi-pack plan so resolve_conflicts sees all 103 detectors.
            plan_opts = AdsPlanOptionsT(
                struct_size=ctypes.sizeof(AdsPlanOptionsT),
                include_keys=None,
                num_include_keys=0,
                exclude_keys=None,
                num_exclude_keys=0,
                include_categories=None,
                num_include_categories=0,
                include_jurisdictions=None,
                num_include_jurisdictions=0,
                user_signatures=None,
                num_user_signatures=0,
            )
            plan_out = ctypes.c_void_p()
            st = self._lib.ads_plan_new_multi(
                entries,
                len(self._packs),
                ctypes.byref(plan_opts),
                ctypes.byref(plan_out),
            )
            self._check_status(st, "ads_plan_new_multi")
            self._plan = plan_out

            det_count = ctypes.c_size_t(0)
            st = self._lib.ads_plan_detector_count(self._plan, ctypes.byref(det_count))
            self._check_status(st, "ads_plan_detector_count")

            self._id_to_key: dict[int, str] = {}
            for det_id in range(det_count.value):
                self._id_to_key[det_id] = self._read_detector_key(det_id)
            self.detector_keys: tuple[str, ...] = tuple(
                self._id_to_key[i] for i in range(det_count.value)
            )

            scratch_out = ctypes.c_void_p()
            st = self._lib.ads_scratch_new(
                self._plan,
                max_scratch_bytes,
                ctypes.byref(scratch_out),
            )
            self._check_status(st, "ads_scratch_new")
            self._scratch = scratch_out
        except Exception:
            self.close()
            raise

    def __enter__(self) -> AngryscanCapi:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Free C-ABI scratch, plan, and pack handles idempotently."""
        if self._closed:
            return
        self._closed = True
        if self._scratch is not None:
            try:
                self._lib.ads_scratch_free(self._scratch)
            finally:
                self._scratch = None
        if self._plan is not None:
            try:
                self._lib.ads_plan_free(self._plan)
            finally:
                self._plan = None
        while self._packs:
            pack_handle = self._packs.pop()
            if pack_handle:
                self._lib.ads_pack_free(pack_handle)

    def last_error_message(self) -> str:
        """Read thread-local error diagnostic via ads_last_error_message."""
        cap = 512
        buf = (ctypes.c_uint8 * cap)()
        out_len = ctypes.c_size_t(0)
        st = self._lib.ads_last_error_message(buf, cap, ctypes.byref(out_len))
        if st == ADS_ERR_BUFFER_TOO_SMALL and out_len.value > 0:
            cap = out_len.value
            buf = (ctypes.c_uint8 * cap)()
            st = self._lib.ads_last_error_message(buf, cap, ctypes.byref(out_len))
        if st != ADS_OK:
            return ""
        raw = bytes(buf[: out_len.value])
        return raw.rstrip(b"\x00").decode("utf-8", errors="replace")

    def _check_status(self, status: int, context: str) -> None:
        if status == ADS_OK:
            return
        msg = self.last_error_message() or f"status={status}"
        if status == ADS_ERR_RESOURCE_LIMIT:
            raise AngryscanResourceLimitError(status, f"{context}: {msg}")
        raise AngryscanCapiError(status, f"{context}: {msg}")

    def _read_detector_key(self, detector_id: int) -> str:
        cap = 256
        buf = (ctypes.c_uint8 * cap)()
        out_len = ctypes.c_size_t(0)
        st = self._lib.ads_plan_detector_key(
            self._plan,
            detector_id,
            buf,
            cap,
            ctypes.byref(out_len),
        )
        if st == ADS_ERR_BUFFER_TOO_SMALL and out_len.value > 0:
            cap = out_len.value
            buf = (ctypes.c_uint8 * cap)()
            st = self._lib.ads_plan_detector_key(
                self._plan,
                detector_id,
                buf,
                cap,
                ctypes.byref(out_len),
            )
        self._check_status(st, f"ads_plan_detector_key({detector_id})")
        return bytes(buf[: out_len.value]).decode("utf-8")

    def _extract_findings(self, findings_ptr: ctypes.c_void_p) -> list[ScanFinding]:
        if not findings_ptr:
            return []
        try:
            count = int(self._lib.ads_findings_len(findings_ptr))
            out: list[ScanFinding] = []
            view = AdsFindingViewT()
            for idx in range(count):
                st = self._lib.ads_findings_get(findings_ptr, idx, ctypes.byref(view))
                self._check_status(st, f"ads_findings_get({idx})")
                det_id = int(view.detector_id)
                det_key = self._id_to_key.get(det_id)
                if det_key is None:
                    det_key = self._read_detector_key(det_id)
                    self._id_to_key[det_id] = det_key
                f_idx = None if int(view.field_index) == ADS_FIELD_INDEX_NONE else int(view.field_index)
                out.append(
                    ScanFinding(
                        detector_key=det_key,
                        detector_id=det_id,
                        field_index=f_idx,
                        start=int(view.start),
                        end=int(view.end),
                        confidence_bp=int(view.confidence_bp),
                        severity=int(view.severity),
                        flags=int(view.flags),
                        validator_strength=int(view.validator_strength),
                    )
                )
            return out
        finally:
            self._lib.ads_findings_free(findings_ptr)

    def _extract_candidates(self, cands_ptr: ctypes.c_void_p) -> list[ScanFinding]:
        if not cands_ptr:
            return []
        try:
            count = int(self._lib.ads_candidates_len(cands_ptr))
            out: list[ScanFinding] = []
            view = AdsCandidateViewT()
            for idx in range(count):
                st = self._lib.ads_candidates_get(cands_ptr, idx, ctypes.byref(view))
                self._check_status(st, f"ads_candidates_get({idx})")
                det_id = int(view.detector_id)
                det_key = self._id_to_key.get(det_id)
                if det_key is None:
                    det_key = self._read_detector_key(det_id)
                    self._id_to_key[det_id] = det_key
                f_idx = None if int(view.field_index) == ADS_FIELD_INDEX_NONE else int(view.field_index)
                cflags = int(view.candidate_flags)
                passed = bool(cflags & ADS_CANDIDATE_FLAG_PASSED_THRESHOLD)
                survived = bool(cflags & ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION) and passed
                raw_logit_f = float(view.raw_logit)
                raw_logit = raw_logit_f if math.isfinite(raw_logit_f) else None
                out.append(
                    ScanFinding(
                        detector_key=det_key,
                        detector_id=det_id,
                        field_index=f_idx,
                        start=int(view.start),
                        end=int(view.end),
                        confidence_bp=int(view.confidence_bp),
                        severity=int(view.severity),
                        flags=int(view.flags),
                        validator_strength=int(view.validator_strength),
                        raw_logit=raw_logit,
                        passed_threshold=passed,
                        survived_arbitration=survived,
                    )
                )
            return out
        finally:
            self._lib.ads_candidates_free(cands_ptr)

    def _scan_text_once(
        self, text_bytes: bytes, profile_code: int, *, candidates: bool = False
    ) -> list[ScanFinding]:
        if self._closed or self._plan is None or self._scratch is None:
            raise RuntimeError("AngryscanCapi session is closed")
        holder: list[Any] = []
        ptr, length = _bytes_ptr(holder, text_bytes)
        opts = AdsScanOptionsT(
            struct_size=ctypes.sizeof(AdsScanOptionsT),
            profile=profile_code,
            flags=0,
        )
        out_ptr = ctypes.c_void_p()
        if candidates:
            st = self._lib.ads_scan_text_candidates(
                self._plan, self._scratch, ptr, length, ctypes.byref(opts), ctypes.byref(out_ptr)
            )
            if st != ADS_OK:
                if out_ptr.value:
                    self._lib.ads_candidates_free(out_ptr)
                self._check_status(st, "ads_scan_text_candidates")
            return self._extract_candidates(out_ptr)
        st = self._lib.ads_scan_text_ex(
            self._plan, self._scratch, ptr, length, ctypes.byref(opts), ctypes.byref(out_ptr)
        )
        if st != ADS_OK:
            if out_ptr.value:
                self._lib.ads_findings_free(out_ptr)
            self._check_status(st, "ads_scan_text_ex")
        return self._extract_findings(out_ptr)

    def _scan_record_once(
        self,
        fields: Sequence[tuple[bytes, bytes]],
        profile_code: int,
        *,
        candidates: bool = False,
    ) -> list[ScanFinding]:
        if self._closed or self._plan is None or self._scratch is None:
            raise RuntimeError("AngryscanCapi session is closed")
        holder: list[Any] = []
        n_fields = len(fields)
        if n_fields > 0:
            c_fields = (AdsFieldT * n_fields)()
            for idx, (name_b, val_b) in enumerate(fields):
                n_ptr, n_len = _bytes_ptr(holder, name_b)
                v_ptr, v_len = _bytes_ptr(holder, val_b)
                c_fields[idx].name = n_ptr
                c_fields[idx].name_len = n_len
                c_fields[idx].value = v_ptr
                c_fields[idx].value_len = v_len
            fields_ptr: Any = c_fields
        else:
            fields_ptr = None

        opts = AdsScanOptionsT(
            struct_size=ctypes.sizeof(AdsScanOptionsT),
            profile=profile_code,
            flags=0,
        )
        out_ptr = ctypes.c_void_p()
        if candidates:
            st = self._lib.ads_scan_record_candidates(
                self._plan, self._scratch, fields_ptr, n_fields, ctypes.byref(opts), ctypes.byref(out_ptr)
            )
            if st != ADS_OK:
                if out_ptr.value:
                    self._lib.ads_candidates_free(out_ptr)
                self._check_status(st, "ads_scan_record_candidates")
            return self._extract_candidates(out_ptr)
        st = self._lib.ads_scan_record_ex(
            self._plan, self._scratch, fields_ptr, n_fields, ctypes.byref(opts), ctypes.byref(out_ptr)
        )
        if st != ADS_OK:
            if out_ptr.value:
                self._lib.ads_findings_free(out_ptr)
            self._check_status(st, "ads_scan_record_ex")
        return self._extract_findings(out_ptr)

    @staticmethod
    def _dedup_findings(findings: Iterable[ScanFinding]) -> list[ScanFinding]:
        best: dict[tuple[str, int | None, int, int], ScanFinding] = {}
        for f in findings:
            key = (f.detector_key, f.field_index, f.start, f.end)
            prev = best.get(key)
            if prev is None or (
                f.survived_arbitration,
                f.passed_threshold,
                f.confidence_bp,
            ) > (
                prev.survived_arbitration,
                prev.passed_threshold,
                prev.confidence_bp,
            ):
                best[key] = f
        return sorted(
            best.values(),
            key=lambda x: (
                -1 if x.field_index is None else x.field_index,
                x.start,
                x.end,
                x.detector_key,
            ),
        )

    def _scan_text_chunked(
        self, text_bytes: bytes, profile_code: int, *, candidates: bool = False
    ) -> list[ScanFinding]:
        min_chunk = 64
        chunk_bytes = max(min_chunk, min(self.fallback_chunk_bytes, max(min_chunk, len(text_bytes) // 2)))
        while True:
            overlap = min(self.fallback_overlap_bytes, max(32, chunk_bytes // 4))
            windows = compute_utf8_overlap_windows(text_bytes, chunk_bytes, overlap)
            collected: list[ScanFinding] = []
            try:
                for core_s, core_e, win_s, win_e in windows:
                    chunk = text_bytes[win_s:win_e]
                    chunk_findings = self._scan_text_once(chunk, profile_code, candidates=candidates)
                    for f in chunk_findings:
                        abs_s = win_s + f.start
                        abs_e = win_s + f.end
                        if core_s <= abs_s < core_e or (core_s == core_e and abs_s == core_s):
                            collected.append(
                                ScanFinding(
                                    detector_key=f.detector_key,
                                    detector_id=f.detector_id,
                                    field_index=f.field_index,
                                    start=abs_s,
                                    end=abs_e,
                                    confidence_bp=f.confidence_bp,
                                    severity=f.severity,
                                    flags=f.flags,
                                    validator_strength=f.validator_strength,
                                    raw_logit=f.raw_logit,
                                    passed_threshold=f.passed_threshold,
                                    survived_arbitration=f.survived_arbitration,
                                )
                            )
                return self._dedup_findings(collected)
            except AngryscanResourceLimitError:
                if chunk_bytes <= min_chunk:
                    raise
                chunk_bytes = max(min_chunk, chunk_bytes // 2)

    def _scan_single_field_chunked(
        self,
        orig_field_idx: int,
        name_b: bytes,
        val_b: bytes,
        profile_code: int,
        *,
        candidates: bool = False,
    ) -> list[ScanFinding]:
        min_chunk = 64
        chunk_bytes = max(min_chunk, min(self.fallback_chunk_bytes, max(min_chunk, len(val_b) // 2)))
        while True:
            overlap = min(self.fallback_overlap_bytes, max(32, chunk_bytes // 4))
            windows = compute_utf8_overlap_windows(val_b, chunk_bytes, overlap)
            collected: list[ScanFinding] = []
            try:
                for core_s, core_e, win_s, win_e in windows:
                    chunk_findings = self._scan_record_once(
                        [(name_b, val_b[win_s:win_e])], profile_code, candidates=candidates
                    )
                    for f in chunk_findings:
                        abs_s = win_s + f.start
                        abs_e = win_s + f.end
                        if core_s <= abs_s < core_e or (core_s == core_e and abs_s == core_s):
                            collected.append(
                                ScanFinding(
                                    detector_key=f.detector_key,
                                    detector_id=f.detector_id,
                                    field_index=orig_field_idx,
                                    start=abs_s,
                                    end=abs_e,
                                    confidence_bp=f.confidence_bp,
                                    severity=f.severity,
                                    flags=f.flags,
                                    validator_strength=f.validator_strength,
                                    raw_logit=f.raw_logit,
                                    passed_threshold=f.passed_threshold,
                                    survived_arbitration=f.survived_arbitration,
                                )
                            )
                return self._dedup_findings(collected)
            except AngryscanResourceLimitError:
                if chunk_bytes <= min_chunk:
                    raise
                chunk_bytes = max(min_chunk, chunk_bytes // 2)

    def _scan_record_chunked(
        self,
        fields: Sequence[tuple[bytes, bytes]],
        profile_code: int,
        *,
        candidates: bool = False,
    ) -> list[ScanFinding]:
        collected: list[ScanFinding] = []
        n = len(fields)
        batch_size = max(1, n // 2)
        idx = 0
        while idx < n:
            end = min(n, idx + batch_size)
            batch = fields[idx:end]
            try:
                res = self._scan_record_once(batch, profile_code, candidates=candidates)
                for f in res:
                    mapped_idx = None if f.field_index is None else (idx + f.field_index)
                    collected.append(
                        ScanFinding(
                            detector_key=f.detector_key,
                            detector_id=f.detector_id,
                            field_index=mapped_idx,
                            start=f.start,
                            end=f.end,
                            confidence_bp=f.confidence_bp,
                            severity=f.severity,
                            flags=f.flags,
                            validator_strength=f.validator_strength,
                            raw_logit=f.raw_logit,
                            passed_threshold=f.passed_threshold,
                            survived_arbitration=f.survived_arbitration,
                        )
                    )
                idx = end
            except AngryscanResourceLimitError:
                if batch_size > 1:
                    batch_size = max(1, batch_size // 2)
                else:
                    name_b, val_b = fields[idx]
                    collected.extend(
                        self._scan_single_field_chunked(idx, name_b, val_b, profile_code, candidates=candidates)
                    )
                    idx += 1
        return self._dedup_findings(collected)

    def scan_text(self, text_bytes: bytes, profile_code: int) -> list[ScanFinding]:
        """Scan UTF-8 bytes in `profile_code`, falling back to overlapping chunking on resource limit."""
        try:
            return self._scan_text_once(text_bytes, profile_code, candidates=False)
        except AngryscanResourceLimitError:
            self.chunk_fallback_count += 1
            return self._scan_text_chunked(text_bytes, profile_code, candidates=False)

    def scan_record(
        self,
        fields: Sequence[tuple[bytes, bytes]],
        profile_code: int,
    ) -> list[ScanFinding]:
        """Scan record `(name_bytes, value_bytes)` fields, with chunking fallback on resource limit."""
        try:
            return self._scan_record_once(fields, profile_code, candidates=False)
        except AngryscanResourceLimitError:
            self.chunk_fallback_count += 1
            return self._scan_record_chunked(fields, profile_code, candidates=False)

    def scan_text_candidates(self, text_bytes: bytes, profile_code: int) -> list[ScanFinding]:
        """Scan UTF-8 bytes via `ads_scan_text_candidates` (falling back to `scan_text` if absent)."""
        if not self.has_candidates_api:
            return self.scan_text(text_bytes, profile_code)
        try:
            return self._scan_text_once(text_bytes, profile_code, candidates=True)
        except AngryscanResourceLimitError:
            self.chunk_fallback_count += 1
            return self._scan_text_chunked(text_bytes, profile_code, candidates=True)

    def scan_record_candidates(
        self,
        fields: Sequence[tuple[bytes, bytes]],
        profile_code: int,
    ) -> list[ScanFinding]:
        """Scan record fields via `ads_scan_record_candidates` (falling back to `scan_record` if absent)."""
        if not self.has_candidates_api:
            return self.scan_record(fields, profile_code)
        try:
            return self._scan_record_once(fields, profile_code, candidates=True)
        except AngryscanResourceLimitError:
            self.chunk_fallback_count += 1
            return self._scan_record_chunked(fields, profile_code, candidates=True)


# ---------------------------------------------------------------------------
# Subprocess Bridge for `angryscan eval-text` & Cross-Platform RSS Telemetry
# ---------------------------------------------------------------------------


class EvalTextError(RuntimeError):
    """Error raised when `angryscan eval-text` fails or emits an invalid JSONL response."""


def normalize_ru_maxrss_to_mib(
    raw_rss: int | float,
    *,
    unit: str = "auto",
    platform_name: str | None = None,
) -> float:
    """Normalize peak RSS to MiB across Linux (KiB) and macOS/Darwin (bytes).

    - `unit="kib"`: value is already in KiB (e.g. `eval-text` `summary.ru_maxrss_kib`).
    - `unit="bytes"`: value is in bytes.
    - `unit="auto"`: raw `getrusage().ru_maxrss` semantics (bytes on macOS/darwin, KiB on Linux/BSD).
    """
    val = float(raw_rss)
    if not math.isfinite(val) or val < 0.0:
        raise ValueError(f"raw_rss must be a finite non-negative number, got {raw_rss!r}")
    norm_unit = unit.strip().lower()
    if norm_unit == "kib":
        return val / 1024.0
    if norm_unit == "bytes":
        return val / MIB_BYTES
    if norm_unit == "auto":
        plat = (platform_name if platform_name is not None else sys.platform).strip().lower()
        if plat.startswith("darwin"):
            return val / MIB_BYTES
        return val / 1024.0
    raise ValueError(f"Unsupported RSS unit {unit!r}; expected 'auto', 'kib', or 'bytes'")


def compute_delta_ml_rss_mib(
    plugin_peak_rss_mib: float | None,
    baseline_peak_rss_mib: float | None,
) -> float | None:
    """Compute `peak_rss(with_plugin) - peak_rss(--no-analyzers)` in MiB."""
    if plugin_peak_rss_mib is None or baseline_peak_rss_mib is None:
        return None
    return round(float(plugin_peak_rss_mib) - float(baseline_peak_rss_mib), 4)


def compute_throughput_metrics(
    total_bytes: int,
    total_docs: int,
    total_scan_ns: int,
) -> dict[str, float | int | None]:
    """Compute MiB/s and docs/s throughput from cumulative `scan_ns`."""
    if total_scan_ns <= 0:
        return {
            "total_scan_ns": int(total_scan_ns),
            "total_input_bytes": int(total_bytes),
            "throughput_mib_per_s": None,
            "docs_per_s": None,
        }
    elapsed_s = total_scan_ns / 1_000_000_000.0
    return {
        "total_scan_ns": int(total_scan_ns),
        "total_input_bytes": int(total_bytes),
        "throughput_mib_per_s": round((total_bytes / MIB_BYTES) / elapsed_s, 4),
        "docs_per_s": round(total_docs / elapsed_s, 4),
    }


def _parse_enum_int(raw: Any, mapping: dict[str, int], default: int = 0) -> int:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        key = raw.strip().lower()
        if key in mapping:
            return mapping[key]
        try:
            return int(key)
        except ValueError:
            return default
    return default


def parse_eval_text_finding(row: dict[str, Any], *, is_candidate: bool = False) -> ScanFinding:
    """Parse an `EvalFindingJson` or `CalibrationCandidate` JSON object into `ScanFinding`."""
    raw_field_idx = row.get("field_index")
    field_idx = None if raw_field_idx is None else int(raw_field_idx)
    raw_logit_val = row.get("raw_logit")
    raw_logit: float | None = None
    if raw_logit_val is not None:
        lf = float(raw_logit_val)
        raw_logit = lf if math.isfinite(lf) else None
    passed = bool(row.get("passed_threshold", True)) if is_candidate else True
    survived = (bool(row.get("survived_arbitration", True)) and passed) if is_candidate else True
    return ScanFinding(
        detector_key=str(row["detector_key"]),
        detector_id=int(row.get("detector_id", 0)),
        field_index=field_idx,
        start=int(row["start"]),
        end=int(row["end"]),
        confidence_bp=int(row.get("confidence_bp", 0)),
        severity=_parse_enum_int(row.get("severity"), _SEVERITY_NAME_TO_INT, 0),
        flags=int(row.get("flags", 0)),
        validator_strength=_parse_enum_int(row.get("validator_strength"), _VALIDATOR_STRENGTH_NAME_TO_INT, 0),
        raw_logit=raw_logit,
        passed_threshold=passed,
        survived_arbitration=survived,
    )


@dataclass(frozen=True)
class EvalTextProfileResult:
    """Per-profile findings and optional calibration candidates from `angryscan eval-text`."""

    findings: list[ScanFinding]
    candidates: list[ScanFinding] | None = None


@dataclass(frozen=True)
class EvalTextDocResult:
    """Single-document JSONL output from `angryscan eval-text`."""

    doc_id: str
    scan_ns: int
    chunk_fallback: bool
    resource_limit: bool
    balanced: EvalTextProfileResult | None
    high_recall: EvalTextProfileResult | None
    plugin_faults: list[dict[str, Any]]


@dataclass(frozen=True)
class EvalTextSummary:
    """Final EOF summary record emitted by `angryscan eval-text`."""

    ru_maxrss_kib: int
    peak_rss_mib: float
    docs: int
    hybrid_gave_up_count: int = 0
    engine_diagnostics: dict[str, Any] | None = None
    hybrid_gave_up_count_present: bool | None = None


def _parse_eval_text_profile(obj: Any) -> EvalTextProfileResult | None:
    if obj is None:
        return None
    if not isinstance(obj, dict):
        raise EvalTextError(f"Expected profile object in eval-text output, got {type(obj).__name__}")
    raw_findings = obj.get("findings") or []
    findings = [parse_eval_text_finding(r, is_candidate=False) for r in raw_findings]
    raw_cands = obj.get("candidates")
    candidates = (
        [parse_eval_text_finding(r, is_candidate=True) for r in raw_cands]
        if isinstance(raw_cands, list)
        else None
    )
    return EvalTextProfileResult(findings=findings, candidates=candidates)


def parse_eval_text_doc_line(raw_line: str) -> EvalTextDocResult:
    """Parse one document JSONL response line from `angryscan eval-text`."""
    try:
        obj = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        raise EvalTextError(f"Invalid JSONL document line from eval-text: {exc}") from exc
    if not isinstance(obj, dict) or "doc_id" not in obj:
        raise EvalTextError(f"Expected eval-text document object with doc_id, got: {raw_line[:200]!r}")
    raw_faults = obj.get("plugin_faults")
    faults = [f for f in raw_faults if isinstance(f, dict)] if isinstance(raw_faults, list) else []
    return EvalTextDocResult(
        doc_id=str(obj["doc_id"]),
        scan_ns=int(obj.get("scan_ns", 0)),
        chunk_fallback=bool(obj.get("chunk_fallback", False)),
        resource_limit=bool(obj.get("resource_limit", False)),
        balanced=_parse_eval_text_profile(obj.get("balanced")),
        high_recall=_parse_eval_text_profile(obj.get("high_recall")),
        plugin_faults=faults,
    )


def parse_eval_text_summary_line(raw_line: str) -> EvalTextSummary:
    """Parse the trailing `{\"type\":\"summary\", ...}` JSONL line from `angryscan eval-text`."""
    try:
        obj = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        raise EvalTextError(f"Invalid JSONL summary line from eval-text: {exc}") from exc
    if not isinstance(obj, dict) or obj.get("type") != "summary":
        raise EvalTextError(f"Expected eval-text summary record, got: {raw_line[:200]!r}")
    rss_kib = int(obj.get("ru_maxrss_kib", 0))
    raw_hgu = obj.get("hybrid_gave_up_count")
    hgu_present = isinstance(raw_hgu, int) and not isinstance(raw_hgu, bool)
    hybrid_gave_up_count = int(raw_hgu) if hgu_present else 0
    raw_ed = obj.get("engine_diagnostics")
    engine_diagnostics = (
        sanitize_vectorscan_payload(raw_ed) if isinstance(raw_ed, dict) else None
    )
    return EvalTextSummary(
        ru_maxrss_kib=rss_kib,
        peak_rss_mib=round(normalize_ru_maxrss_to_mib(rss_kib, unit="kib"), 4),
        docs=int(obj.get("docs", 0)),
        hybrid_gave_up_count=hybrid_gave_up_count,
        engine_diagnostics=engine_diagnostics,
        hybrid_gave_up_count_present=hgu_present,
    )


def _resolve_default_bin() -> Path:
    for cand in DEFAULT_BIN_CANDIDATES:
        if cand.is_file():
            return cand
    return DEFAULT_BIN_CANDIDATES[0]


def _resolve_eval_text_packs_dir(pack_inputs: Sequence[Path]) -> Path:
    """Resolve CLI `--packs` argument(s) to a single `--packs-dir` path accepted by `eval-text`."""
    if not pack_inputs:
        return DEFAULT_PACKS_PATH
    if len(pack_inputs) == 1:
        return pack_inputs[0]
    parents = {p.parent.resolve() for p in pack_inputs}
    if len(parents) == 1:
        parent = pack_inputs[0].parent
        all_packs = sorted(p.resolve() for p in parent.glob("*.adspack"))
        given = sorted(p.resolve() for p in pack_inputs)
        if all_packs == given:
            return parent
    raise ValueError(
        "angryscan eval-text expects a single --packs-dir directory or single .adspack file; "
        f"got {len(pack_inputs)} distinct paths"
    )


def _merge_plugin_faults(
    dst: dict[str, dict[str, Any]],
    incoming: Sequence[dict[str, Any]],
) -> None:
    for fault in incoming:
        pid = str(fault.get("plugin_id") or "")
        if not pid:
            continue
        prev = dst.get(pid)
        if prev is None:
            dst[pid] = {
                "plugin_id": pid,
                "fault_count": int(fault.get("fault_count", 0)),
                "disabled_faulted": bool(fault.get("disabled_faulted", False)),
                "last_error": fault.get("last_error"),
            }
        else:
            prev["fault_count"] = max(int(prev["fault_count"]), int(fault.get("fault_count", 0)))
            prev["disabled_faulted"] = bool(prev["disabled_faulted"]) or bool(
                fault.get("disabled_faulted", False)
            )
            if fault.get("last_error") is not None:
                prev["last_error"] = fault.get("last_error")


class EvalTextClient:
    """Persistent JSONL subprocess client for `angryscan eval-text`."""

    def __init__(
        self,
        *,
        angryscan_bin: Path,
        packs_dir: Path,
        pubkeys: Sequence[str | Path] = (),
        profile: str = "balanced",
        scores: bool = False,
        no_analyzers: bool = False,
        no_engines: bool = False,
        plugin_dirs: Sequence[Path] = (),
        plugin_pubkeys: Sequence[str | Path] = (),
        plugin_configs: Sequence[str] = (),
        max_scratch_bytes: int = DEFAULT_SCRATCH_MAX_BYTES,
        allow_untrusted_packs: bool = False,
        _proc_override: Any = None,
    ) -> None:
        if profile not in ("balanced", "high_recall", "both"):
            raise ValueError(f"Unsupported eval-text profile {profile!r}")
        for pcfg in plugin_configs:
            parse_plugin_config_entry(str(pcfg))

        cmd: list[str] = [str(angryscan_bin)]
        if allow_untrusted_packs:
            cmd.append("--allow-untrusted-packs")
        cmd.extend(["eval-text", "--packs-dir", str(packs_dir), "--profile", profile])
        for pk in pubkeys:
            cmd.extend(["--pubkey", str(pk)])
        if scores:
            cmd.append("--scores")
        if no_analyzers:
            cmd.append("--no-analyzers")
        if no_engines:
            cmd.append("--no-engines")
        if not (no_analyzers and no_engines):
            for pdir in plugin_dirs:
                cmd.extend(["--plugin-dir", str(pdir)])
            for ppk in plugin_pubkeys:
                cmd.extend(["--plugin-pubkey", str(ppk)])
            for pcfg in plugin_configs:
                cmd.extend(["--plugin-config", str(pcfg)])
        cmd.extend(["--max-scratch-bytes", str(int(max_scratch_bytes))])

        self.cmd = cmd
        self.profile = profile
        self.scores = scores
        self._closed = False
        self._summary: EvalTextSummary | None = None
        self._stderr_tmp: Any = None

        if _proc_override is not None:
            self._proc = _proc_override
        else:
            if not angryscan_bin.is_file():
                raise FileNotFoundError(f"angryscan binary not found: {angryscan_bin}")
            self._stderr_tmp = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
            try:
                self._proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=self._stderr_tmp,
                    text=True,
                    encoding="utf-8",
                    bufsize=1,
                )
            except Exception:
                self._stderr_tmp.close()
                self._stderr_tmp = None
                raise

    def __enter__(self) -> EvalTextClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self.terminate()
        else:
            self.close()

    def _read_stderr_safe(self) -> str:
        if self._stderr_tmp is not None:
            try:
                self._stderr_tmp.flush()
                self._stderr_tmp.seek(0)
                return str(self._stderr_tmp.read() or "").strip()
            except Exception:
                return ""
        stderr = getattr(self._proc, "stderr", None)
        if stderr is None:
            return ""
        try:
            return str(stderr.read() or "").strip()
        except Exception:
            return ""

    def _close_stderr_safe(self) -> None:
        if self._stderr_tmp is not None:
            try:
                self._stderr_tmp.close()
            except OSError:
                pass
            self._stderr_tmp = None
        stderr = getattr(self._proc, "stderr", None)
        if stderr is not None:
            try:
                stderr.close()
            except OSError:
                pass

    def eval_doc(
        self,
        doc_id: str,
        *,
        mode: str = "text",
        text: str | None = None,
        fields: Sequence[tuple[str, str]] | None = None,
    ) -> EvalTextDocResult:
        """Send one document JSONL line and read back its parsed `EvalTextDocResult`."""
        if self._closed:
            raise EvalTextError("EvalTextClient is already closed")
        if mode == "text":
            payload: dict[str, Any] = {
                "doc_id": doc_id,
                "mode": "text",
                "text": text if text is not None else "",
            }
        elif mode == "record":
            payload = {
                "doc_id": doc_id,
                "mode": "record",
                "fields": [{"name": n, "value": v} for n, v in (fields or ())],
            }
        else:
            raise ValueError(f"Unsupported eval-text mode {mode!r}")

        stdin = self._proc.stdin
        stdout = self._proc.stdout
        if stdin is None or stdout is None:
            raise EvalTextError("eval-text subprocess pipes are unavailable")

        try:
            stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            stdin.flush()
        except BrokenPipeError as exc:
            rc = self._proc.wait()
            err_msg = self._read_stderr_safe()
            raise EvalTextError(f"eval-text exited prematurely (rc={rc}): {err_msg}") from exc

        line = stdout.readline()
        if not line:
            rc = self._proc.wait()
            err_msg = self._read_stderr_safe()
            raise EvalTextError(
                f"eval-text closed stdout before responding to doc_id={doc_id!r} (rc={rc}): {err_msg}"
            )
        res = parse_eval_text_doc_line(line)
        if res.doc_id != doc_id:
            raise EvalTextError(
                f"eval-text doc_id mismatch: sent {doc_id!r}, received {res.doc_id!r}"
            )
        return res

    def close(self) -> EvalTextSummary:
        """Close stdin, read the trailing summary line, and wait for process exit."""
        if self._closed:
            return self._summary or EvalTextSummary(ru_maxrss_kib=0, peak_rss_mib=0.0, docs=0)
        self._closed = True
        stdin = getattr(self._proc, "stdin", None)
        stdout = getattr(self._proc, "stdout", None)
        if stdin is not None:
            try:
                stdin.close()
            except OSError:
                pass
        summary_line: str | None = None
        rc: int | None = None
        err_msg = ""
        try:
            if stdout is not None:
                for raw_line in stdout:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    summary_line = stripped
                    break
        finally:
            if stdout is not None:
                try:
                    stdout.close()
                except OSError:
                    pass
            try:
                rc = self._proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                try:
                    self._proc.terminate()
                except Exception:
                    pass
                try:
                    rc = self._proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
                    rc = self._proc.wait()
            err_msg = self._read_stderr_safe()
            self._close_stderr_safe()
        if rc != 0:
            raise EvalTextError(f"angryscan eval-text failed (exit={rc}): {err_msg}")
        if summary_line is None:
            raise EvalTextError(f"angryscan eval-text exited without summary line: {err_msg}")
        summary = parse_eval_text_summary_line(summary_line)
        self._summary = summary
        return summary

    def terminate(self) -> None:
        """Abort subprocess immediately on error without raising."""
        if self._closed:
            return
        self._closed = True
        try:
            if getattr(self._proc, "stdin", None) is not None:
                self._proc.stdin.close()
        except OSError:
            pass
        try:
            self._proc.terminate()
        except Exception:
            pass
        try:
            self._proc.wait(timeout=5)
        except Exception:
            try:
                self._proc.kill()
            except Exception:
                pass
        self._close_stderr_safe()


# ---------------------------------------------------------------------------
# Schema Scope, N:1 Label Groups, and 1:1 Matching Semantics
# ---------------------------------------------------------------------------

DEFAULT_LABEL_GROUPS: dict[str, frozenset[str]] = {
    "PERSON": frozenset({"ru.full_name", "us.full_name"}),
    "PER": frozenset({"ru.full_name", "us.full_name"}),
    "EMAIL": frozenset({"pii.email"}),
    "PHONE": frozenset({"ru.phone", "us.phone"}),
    "INN": frozenset({"ru.inn.10", "ru.inn.12"}),
    "OGRN": frozenset({"ru.ogrn", "ru.ogrnip"}),
    "OKPO": frozenset({"ru.okpo.8", "ru.okpo.10"}),
    "BANK_ACCOUNT": frozenset({"ru.bank_account", "ru.bank_account_le"}),
    "HASH": frozenset(
        {"it.hash.md5", "it.hash.sha1", "it.hash.sha256", "it.hash.sha384", "it.hash.sha512"}
    ),
    "AUTH": frozenset({"auth.login", "auth.password", "auth.password_combo"}),
    "CREDENTIALS": frozenset({"auth.login", "auth.password", "auth.password_combo"}),
    "PEM": frozenset({"secret.pem_private_key", "it.pem_certificate"}),
    "PRIVATE_KEY": frozenset({"secret.pem_private_key", "it.pem_certificate"}),
}

# Per-source additional scope label mappings for datasets that explicitly annotate RU ORG/LOC.
_SOURCE_SCOPE_LABEL_ALIASES: dict[str, dict[str, frozenset[str]]] = {
    "nerel": {
        "ORGANIZATION": frozenset({"ru.legal_entity_name"}),
        "ORG": frozenset({"ru.legal_entity_name"}),
    },
    "factrueval_2016": {
        "ORGANIZATION": frozenset({"ru.legal_entity_name"}),
        "ORG": frozenset({"ru.legal_entity_name"}),
        "LOCORG": frozenset({"ru.legal_entity_name"}),
        "LOC": frozenset({"ru.address"}),
        "LOCATION": frozenset({"ru.address"}),
    },
}

# Sources whose native NER labels have no corresponding angryscan detector (e.g. Chinese NER).
_NON_EVALUABLE_HOST_SOURCES: frozenset[str] = frozenset({"cluener2020"})


def _scope_detectors_for_source(
    source_id: str,
    label_groups: dict[str, frozenset[str]],
) -> dict[str, frozenset[str]]:
    scope_map = dict(label_groups)
    extra = _SOURCE_SCOPE_LABEL_ALIASES.get(source_id.strip().lower())
    if extra:
        scope_map.update(extra)
    return scope_map


@dataclass(frozen=True)
class GoldSpan:
    """Normalized gold or injected span inside a Boundary 1 document."""

    start: int
    end: int
    label: str
    detector_key: str | None
    field_index: int | None
    origin: str
    artifact_valid: bool
    raw_bytes: bytes
    compatible_detectors: frozenset[str]
    is_evaluable: bool


def _matches_scope_pattern(
    detector_key: str,
    pattern: str,
    *,
    label_scope_detectors: dict[str, frozenset[str]] | None = None,
) -> bool:
    pat = pattern.strip()
    if not pat:
        return False
    if pat == "*" or pat == detector_key:
        return True
    if any(ch in pat for ch in ("*", "?", "[")):
        return fnmatch.fnmatchcase(detector_key, pat)
    scope_map = label_scope_detectors if label_scope_detectors is not None else DEFAULT_LABEL_GROUPS
    label_dets = scope_map.get(pat.upper())
    if label_dets is not None:
        return detector_key in label_dets
    return False


def is_detector_in_schema_scope(
    detector_key: str,
    *,
    schema_scope: Sequence[str],
    schema_scope_mode: str = "whitelist",
    out_of_schema_candidates: Sequence[str] = (),
    injected_detectors: frozenset[str] = frozenset(),
    label_scope_detectors: dict[str, frozenset[str]] | None = None,
) -> bool:
    """Determine whether `detector_key` belongs to the dataset's evaluated `schema_scope`."""
    if detector_key in injected_detectors:
        return True
    if out_of_schema_candidates and any(
        _matches_scope_pattern(detector_key, pat, label_scope_detectors=label_scope_detectors)
        for pat in out_of_schema_candidates
    ):
        return False
    mode = (schema_scope_mode or "whitelist").strip().lower()
    if mode in {"all", "noise_only", "byod_local"}:
        return True
    if mode == "exclude_out_of_schema":
        return True
    # Default: whitelist
    return any(
        _matches_scope_pattern(detector_key, pat, label_scope_detectors=label_scope_detectors)
        for pat in schema_scope
    )


def _extract_doc_bytes_and_gold(
    rec: dict[str, Any],
    label_groups: dict[str, frozenset[str]],
) -> tuple[str, list[tuple[bytes, bytes]], bytes, list[GoldSpan]]:
    medium = str(rec.get("medium") or "text").lower()
    if medium not in ("text", "record"):
        raise ValueError(f"Unsupported medium {medium!r} in doc {rec.get('doc_id')!r}")

    source_id = str(rec.get("source_id") or "").strip().lower()

    if medium == "text":
        text = rec.get("text")
        if not isinstance(text, str):
            raise ValueError(f"Record {rec.get('doc_id')!r} with medium='text' missing string text")
        text_bytes = text.encode("utf-8")
        fields_bytes: list[tuple[bytes, bytes]] = []
    else:
        raw_fields = rec.get("fields")
        if not isinstance(raw_fields, list):
            raise ValueError(f"Record {rec.get('doc_id')!r} with medium='record' missing fields list")
        text_bytes = b""
        fields_bytes = [
            (str(f.get("name") or "").encode("utf-8"), str(f.get("value") or "").encode("utf-8"))
            for f in raw_fields
        ]

    raw_spans = rec.get("spans")
    if raw_spans is None:
        raw_spans = rec.get("expected") or []

    gold_spans: list[GoldSpan] = []
    for sp in raw_spans:
        start = int(sp["start"])
        end = int(sp["end"])
        label = str(sp.get("label") or "")
        det_key = sp.get("detector_key")
        if det_key is not None:
            det_key = str(det_key)
        f_idx_raw = sp.get("field_index")
        f_idx = int(f_idx_raw) if (medium == "record" and f_idx_raw is not None) else None
        origin = str(sp.get("origin") or "")
        artifact_valid = bool(sp.get("artifact_valid", True))

        if medium == "text":
            raw_b = text_bytes[start:end]
        else:
            if f_idx is not None and 0 <= f_idx < len(fields_bytes):
                raw_b = fields_bytes[f_idx][1][start:end]
            else:
                raw_b = str(sp.get("value") or "").encode("utf-8")

        if origin == "injected" or (det_key and label == det_key):
            compat = frozenset({det_key}) if det_key else frozenset()
            is_eval = bool(compat)
        elif det_key is None and source_id in _NON_EVALUABLE_HOST_SOURCES:
            compat = frozenset()
            is_eval = False
        else:
            grp = label_groups.get(label.strip().upper(), frozenset())
            if grp:
                compat = grp | (frozenset({det_key}) if det_key else frozenset())
                is_eval = True
            elif det_key:
                compat = frozenset({det_key})
                is_eval = True
            else:
                compat = frozenset()
                is_eval = False

        gold_spans.append(
            GoldSpan(
                start=start,
                end=end,
                label=label,
                detector_key=det_key,
                field_index=f_idx,
                origin=origin,
                artifact_valid=artifact_valid,
                raw_bytes=raw_b,
                compatible_detectors=compat,
                is_evaluable=is_eval,
            )
        )

    return medium, fields_bytes, text_bytes, gold_spans


def _finding_raw_bytes(
    finding: ScanFinding,
    medium: str,
    text_bytes: bytes,
    fields_bytes: Sequence[tuple[bytes, bytes]],
) -> bytes:
    if medium == "text":
        return text_bytes[finding.start : finding.end]
    if finding.field_index is not None and 0 <= finding.field_index < len(fields_bytes):
        return fields_bytes[finding.field_index][1][finding.start : finding.end]
    return b""


@dataclass
class SliceEvalResult:
    """Per-document matching outcome for one profile and one slice (Exact or Overlap)."""

    pred_to_gold: dict[int, int]
    gold_to_pred: dict[int, int]
    fp_indices: list[tuple[int, str]]  # (pred_idx, reason)
    fn_indices: list[int]  # gold_idx
    out_of_schema_indices: list[int]  # pred_idx
    suppressed_links: list[dict[str, Any]]


def match_predictions_to_gold(
    findings: Sequence[ScanFinding],
    gold_spans: Sequence[GoldSpan],
    *,
    doc_id: str,
    profile: str,
    medium: str,
    match_mode: str,
    schema_scope: Sequence[str],
    schema_scope_mode: str,
    out_of_schema_candidates_cfg: Sequence[str],
    label_scope_detectors: dict[str, frozenset[str]] | None = None,
) -> SliceEvalResult:
    """1:1 greedy matching descending by (IoU, -|pred_start - gold_start|, pred_detector_key)."""
    if match_mode not in ("exact", "overlap"):
        raise ValueError(f"Unsupported match_mode: {match_mode!r}")

    active_detectors_in_doc = frozenset(
        g.detector_key for g in gold_spans if g.is_evaluable and g.detector_key
    )

    candidates: list[tuple[tuple[float, int, str, int, int], int, int]] = []
    for p_idx, pred in enumerate(findings):
        for g_idx, gold in enumerate(gold_spans):
            if not gold.is_evaluable:
                continue
            if medium == "record" and pred.field_index != gold.field_index:
                continue
            if pred.detector_key not in gold.compatible_detectors:
                continue
            if match_mode == "exact":
                if not (pred.start == gold.start and pred.end == gold.end):
                    continue
                iou = 1.0
            else:
                iou = span_iou(pred.start, pred.end, gold.start, gold.end)
                if iou < 0.5:
                    continue
            sort_key = (
                round(iou, 12),
                -abs(pred.start - gold.start),
                pred.detector_key,
                -p_idx,
                -g_idx,
            )
            candidates.append((sort_key, p_idx, g_idx))

    candidates.sort(key=lambda item: item[0], reverse=True)

    pred_to_gold: dict[int, int] = {}
    gold_to_pred: dict[int, int] = {}
    for _, p_idx, g_idx in candidates:
        if p_idx not in pred_to_gold and g_idx not in gold_to_pred:
            pred_to_gold[p_idx] = g_idx
            gold_to_pred[g_idx] = p_idx

    fp_indices: list[tuple[int, str]] = []
    out_of_schema_indices: list[int] = []
    suppressed_links: list[dict[str, Any]] = []

    for p_idx, pred in enumerate(findings):
        if p_idx in pred_to_gold:
            continue

        overlapping_golds: list[int] = []
        for g_idx, gold in enumerate(gold_spans):
            if medium == "record" and pred.field_index != gold.field_index:
                continue
            if pred.start < gold.end and gold.start < pred.end:
                overlapping_golds.append(g_idx)

        in_scope = is_detector_in_schema_scope(
            pred.detector_key,
            schema_scope=schema_scope,
            schema_scope_mode=schema_scope_mode,
            out_of_schema_candidates=out_of_schema_candidates_cfg,
            injected_detectors=active_detectors_in_doc,
            label_scope_detectors=label_scope_detectors,
        )

        if overlapping_golds:
            # Unconditional FP over any injected span or incompatible/already-matched gold span.
            if any(gold_spans[gi].origin == "injected" for gi in overlapping_golds):
                reason = "incompatible_injection_overlap"
            elif any(
                gi in gold_to_pred and pred.detector_key in gold_spans[gi].compatible_detectors
                for gi in overlapping_golds
            ):
                reason = "extra_group_match"
            else:
                reason = "incompatible_gold_overlap"
            fp_indices.append((p_idx, reason))

            if not in_scope:
                for gi in overlapping_golds:
                    g = gold_spans[gi]
                    if g.is_evaluable and gi not in gold_to_pred:
                        suppressed_links.append(
                            {
                                "doc_id": doc_id,
                                "profile": profile,
                                "medium": medium,
                                "field_index": pred.field_index,
                                "gold_detector_key": g.detector_key,
                                "gold_label": g.label,
                                "gold_start": g.start,
                                "gold_end": g.end,
                                "suppressor_detector_key": pred.detector_key,
                                "suppressor_start": pred.start,
                                "suppressor_end": pred.end,
                                "iou": round(span_iou(pred.start, pred.end, g.start, g.end), 6),
                            }
                        )
        else:
            if in_scope:
                fp_indices.append((p_idx, "unannotated_fp"))
            else:
                out_of_schema_indices.append(p_idx)

    fn_indices = [
        g_idx
        for g_idx, gold in enumerate(gold_spans)
        if gold.is_evaluable and g_idx not in gold_to_pred
    ]

    return SliceEvalResult(
        pred_to_gold=pred_to_gold,
        gold_to_pred=gold_to_pred,
        fp_indices=fp_indices,
        fn_indices=fn_indices,
        out_of_schema_indices=out_of_schema_indices,
        suppressed_links=suppressed_links,
    )


# ---------------------------------------------------------------------------
# Record Loading & Privacy Guards
# ---------------------------------------------------------------------------


def collect_input_files(input_paths: Sequence[Path]) -> list[Path]:
    """Collect JSONL files from files or directories in deterministic sorted order."""
    files: list[Path] = []
    seen: set[Path] = set()
    for p in input_paths:
        if p.is_file():
            cands = [p]
        elif p.is_dir():
            cands = sorted(p.rglob("*.jsonl"))
            if not cands:
                raise FileNotFoundError(f"No *.jsonl files found under {p}")
        else:
            raise FileNotFoundError(f"Input path not found: {p}")
        for fp in cands:
            rf = fp.resolve()
            if rf not in seen:
                seen.add(rf)
                files.append(fp)
    if not files:
        raise ValueError("No input JSONL files provided")
    return files


def load_boundary1_records(
    input_paths: Sequence[Path],
    *,
    splits_filter: Sequence[str] | None = None,
    local_corpus: bool = False,
) -> list[dict[str, Any]]:
    """Load Boundary 1 JSONL records (or local BYOD plain-text/JSONL corpus for Tier C)."""
    allowed_splits = {s.strip().lower() for s in splits_filter} if splits_filter else None
    records: list[dict[str, Any]] = []

    if local_corpus:
        # Tier C BYOD: accept JSONL or plain text files as read-only local corpus (eval_only=True).
        # Anonymize doc_id / source_group_id globally so local filenames/paths never leak into reports.
        file_idx = 0
        group_map: dict[str, str] = {}
        for p in input_paths:
            if p.is_file():
                targets = [p]
            elif p.is_dir():
                targets = sorted(fp for fp in p.rglob("*") if fp.is_file())
            else:
                raise FileNotFoundError(f"Local corpus path not found: {p}")
            for fp in targets:
                cur_file_idx = file_idx
                file_idx += 1
                if fp.suffix.lower() == ".jsonl":
                    for line_no, raw in enumerate(fp.read_text(encoding="utf-8").splitlines(), start=1):
                        stripped = raw.strip()
                        if not stripped:
                            continue
                        obj = json.loads(stripped)
                        if not isinstance(obj, dict):
                            raise ValueError(f"{fp}:{line_no}: JSONL record must be an object")
                        anon_doc_id = f"byod_{cur_file_idx:05d}_{line_no}"
                        raw_gid = str(obj.get("source_group_id") or "")
                        anon_gid = (
                            group_map.setdefault(raw_gid, f"byod_grp_{len(group_map):05d}")
                            if raw_gid
                            else anon_doc_id
                        )
                        obj["doc_id"] = anon_doc_id
                        obj.pop("id", None)
                        obj["source_id"] = "local_corpus"
                        obj["source_group_id"] = anon_gid
                        obj["provenance_tier"] = "tier_c"
                        obj["eval_only"] = True
                        obj.setdefault("schema_scope_mode", "byod_local")
                        obj.setdefault("schema_scope", ["*"])
                        records.append(obj)
                else:
                    text = fp.read_text(encoding="utf-8", errors="replace")
                    doc_id = f"byod_{cur_file_idx:05d}"
                    records.append(
                        {
                            "doc_id": doc_id,
                            "source_id": "local_corpus",
                            "source_group_id": doc_id,
                            "provenance_tier": "tier_c",
                            "eval_only": True,
                            "split": None,
                            "medium": "text",
                            "text": text,
                            "spans": [],
                            "schema_scope_mode": "byod_local",
                            "schema_scope": ["*"],
                        }
                    )
        return records

    for jpath in collect_input_files(input_paths):
        with jpath.open("r", encoding="utf-8") as fh:
            for line_no, raw in enumerate(fh, start=1):
                stripped = raw.strip()
                if not stripped:
                    continue
                obj = json.loads(stripped)
                if not isinstance(obj, dict):
                    raise ValueError(f"{jpath}:{line_no}: JSONL record must be an object")
                if allowed_splits is not None:
                    sp = str(obj.get("split") or "").strip().lower()
                    if sp not in allowed_splits:
                        continue
                records.append(obj)
    return records


def _extract_tags_metadata(rec: dict[str, Any]) -> tuple[str | None, str | None, str | None, str | None]:
    ctx_level = rec.get("context_level")
    surface = rec.get("surface")
    ctx_group = rec.get("context_group")
    sub_stratum = rec.get("sub_stratum")
    for tag in rec.get("tags") or []:
        t = str(tag)
        if ctx_level is None and t.startswith("ctx:"):
            ctx_level = t[len("ctx:") :]
        elif surface is None and t.startswith("surface:"):
            surface = t
        elif ctx_group is None and t.startswith("group:"):
            ctx_group = t[len("group:") :]
        elif sub_stratum is None and t.startswith("sub_stratum:"):
            sub_stratum = t[len("sub_stratum:") :]
    surface_s = str(surface) if surface else None
    if sub_stratum is None and surface_s == "surface:nbsp_linebreak":
        sub_stratum = "nbsp_separator"
    return (
        str(ctx_level) if ctx_level else None,
        surface_s,
        str(ctx_group) if ctx_group else None,
        str(sub_stratum) if sub_stratum else None,
    )


# ---------------------------------------------------------------------------
# Aggregation & Evaluation Core
# ---------------------------------------------------------------------------


@dataclass
class _SliceBucket:
    per_det: dict[str, list[int]] = field(default_factory=lambda: defaultdict(lambda: [0, 0, 0]))
    by_det_medium: dict[str, dict[str, list[int]]] = field(
        default_factory=lambda: defaultdict(lambda: defaultdict(lambda: [0, 0, 0]))
    )
    clusters: dict[str, ClusterStats] = field(default_factory=dict)
    total_bytes: int = 0
    total_docs: int = 0
    total_noise_fp: int = 0
    clean_docs_total: int = 0
    clean_docs_with_fp: int = 0
    clean_fp: int = 0
    clean_bytes: int = 0
    cal_samples: list[tuple[float, bool]] = field(default_factory=list)

    def ensure_cluster(self, group_id: str) -> ClusterStats:
        cs = self.clusters.get(group_id)
        if cs is None:
            cs = ClusterStats(group_id=group_id)
            self.clusters[group_id] = cs
        return cs

    def add_tp(self, group_id: str, det: str, medium: str, conf: float) -> None:
        self.per_det[det][0] += 1
        self.by_det_medium[det][medium][0] += 1
        self.ensure_cluster(group_id).add_det(det, tp=1)
        self.cal_samples.append((conf, True))

    def add_fp(self, group_id: str, det: str, medium: str, conf: float) -> None:
        self.per_det[det][1] += 1
        self.by_det_medium[det][medium][1] += 1
        self.ensure_cluster(group_id).add_det(det, fp=1)
        self.cal_samples.append((conf, False))

    def add_fn(self, group_id: str, det: str, medium: str) -> None:
        self.per_det[det][2] += 1
        self.by_det_medium[det][medium][2] += 1
        self.ensure_cluster(group_id).add_det(det, fn=1)

    def add_doc_noise(
        self,
        group_id: str,
        *,
        doc_bytes: int,
        fp_count: int,
        is_clean_doc: bool,
    ) -> None:
        self.total_bytes += doc_bytes
        self.total_docs += 1
        self.total_noise_fp += fp_count
        cs = self.ensure_cluster(group_id)
        cs.total_bytes += doc_bytes
        cs.total_docs += 1
        cs.noise_fp += fp_count
        if is_clean_doc:
            self.clean_docs_total += 1
            self.clean_bytes += doc_bytes
            self.clean_fp += fp_count
            cs.clean_docs_total += 1
            cs.clean_bytes += doc_bytes
            cs.clean_fp += fp_count
            if fp_count > 0:
                self.clean_docs_with_fp += 1
                cs.clean_docs_with_fp += 1


def _cluster_micro_metric(metric: str) -> Any:
    def _fn(sampled: Sequence[ClusterStats]) -> float | None:
        tp = sum(c.total_tp for c in sampled)
        fp = sum(c.total_fp for c in sampled)
        fn = sum(c.total_fn for c in sampled)
        if tp + fn == 0:
            return None
        p, r, f1 = prf(tp, fp, fn)
        if metric == "precision":
            return p
        if metric == "recall":
            return r
        return f1

    return _fn


def _cluster_macro_f1(n_min: int) -> Any:
    def _fn(sampled: Sequence[ClusterStats]) -> float | None:
        agg: dict[str, list[int]] = {}
        for cl in sampled:
            for det, (tp, fp, fn) in cl.per_detector.items():
                b = agg.get(det)
                if b is None:
                    agg[det] = [tp, fp, fn]
                else:
                    b[0] += tp
                    b[1] += fp
                    b[2] += fn
        f1s: list[float] = []
        for tp, fp, fn in agg.values():
            if tp + fn >= n_min:
                f1s.append(prf(tp, fp, fn)[2])
        if not f1s:
            return None
        return sum(f1s) / len(f1s)

    return _fn


def _cluster_noise_metric(metric: str) -> Any:
    def _fn(sampled: Sequence[ClusterStats]) -> float | None:
        if metric == "fp_per_mib":
            tb = sum(c.total_bytes for c in sampled)
            if tb == 0:
                return None
            return (sum(c.noise_fp for c in sampled) * 1_048_576.0) / tb
        if metric == "fp_per_1000_docs":
            td = sum(c.total_docs for c in sampled)
            if td == 0:
                return None
            return (sum(c.noise_fp for c in sampled) * 1000.0) / td
        if metric == "clean_doc_fp_rate":
            cd = sum(c.clean_docs_total for c in sampled)
            if cd == 0:
                return None
            return sum(c.clean_docs_with_fp for c in sampled) / cd
        return None

    return _fn


def _summarize_slice_bucket(
    bucket: _SliceBucket,
    *,
    is_clustered: bool,
    bootstrap_b: int,
    seed: int,
    include_cis: bool = True,
) -> dict[str, Any]:
    counts_map = {k: (v[0], v[1], v[2]) for k, v in bucket.per_det.items()}
    agg = compute_micro_macro(counts_map, n_min=10)
    ece, brier = compute_ece_and_brier(bucket.cal_samples)
    out: dict[str, Any] = {
        **agg,
        "ece": ece,
        "brier_score": brier,
    }
    if include_cis:
        clusters = [bucket.clusters[k] for k in sorted(bucket.clusters)]
        out["bootstrap_ci"] = cluster_block_bootstrap_multi_ci(
            clusters,
            {
                "micro_precision": _cluster_micro_metric("precision"),
                "micro_recall": _cluster_micro_metric("recall"),
                "micro_f1": _cluster_micro_metric("f1"),
                "macro_all_f1": _cluster_macro_f1(1),
                "macro_supported_f1": _cluster_macro_f1(10),
            },
            n_bootstrap=bootstrap_b,
            seed=seed,
        )
        micro = agg["micro"]
        if not is_clustered:
            tp = int(micro["tp"])
            fp = int(micro["fp"])
            fn = int(micro["fn"])
            out["wilson_ci"] = {
                "precision": wilson_ci(tp, tp + fp, metric_name="precision", clustered=False),
                "recall": wilson_ci(tp, tp + fn, metric_name="recall", clustered=False),
            }
        else:
            out["wilson_ci"] = None
    return out


def _summarize_noise(
    bucket: _SliceBucket,
    *,
    is_clustered: bool,
    bootstrap_b: int,
    seed: int,
) -> dict[str, Any]:
    noise = compute_noise_metrics(
        fp=bucket.total_noise_fp,
        total_bytes=bucket.total_bytes,
        total_docs=bucket.total_docs,
        clean_docs_total=bucket.clean_docs_total,
        clean_docs_with_fp=bucket.clean_docs_with_fp,
        clean_fp=bucket.clean_fp,
        clean_bytes=bucket.clean_bytes,
    )
    clusters = [bucket.clusters[k] for k in sorted(bucket.clusters)]
    noise["bootstrap_ci"] = cluster_block_bootstrap_multi_ci(
        clusters,
        {
            "fp_per_mib": _cluster_noise_metric("fp_per_mib"),
            "fp_per_1000_docs": _cluster_noise_metric("fp_per_1000_docs"),
            "clean_doc_fp_rate": _cluster_noise_metric("clean_doc_fp_rate"),
        },
        n_bootstrap=bootstrap_b,
        seed=seed + 10,
    )
    if not is_clustered and bucket.clean_docs_total > 0:
        noise["wilson_ci"] = {
            "clean_doc_fp_rate": wilson_ci(
                bucket.clean_docs_with_fp,
                bucket.clean_docs_total,
                metric_name="clean_doc_fp_rate",
                clustered=False,
            )
        }
    else:
        noise["wilson_ci"] = None
    return noise


def _resolve_record_scope_and_provenance(
    rec: dict[str, Any],
    *,
    idx: int,
    is_clean_doc: bool,
    allow_restricted: bool,
    registry_sources: dict[str, dict[str, Any]],
) -> tuple[str, bool, str | None, str, str, str, list[str], str, list[str]]:
    tier = str(rec.get("provenance_tier") or "tier_a").strip().lower()
    if tier not in {"tier_a", "tier_b", "tier_c"}:
        raise PrivacyPolicyError(f"Unsupported provenance_tier {tier!r} in Boundary 1")
    if tier == "tier_b" and not allow_restricted:
        raise PrivacyPolicyError("Tier B dataset requires explicit --allow-restricted flag")

    doc_id = str(rec.get("doc_id") or rec.get("id") or f"doc_{idx}")
    source_id = str(rec.get("source_id") or "unknown")
    source_group_id = str(rec.get("source_group_id") or doc_id)
    reg_cfg = registry_sources.get(source_id, {})

    rec_eval_only = (
        bool(rec.get("eval_only", False))
        or (tier in {"tier_b", "tier_c"})
        or bool(reg_cfg.get("eval_only", False))
    )

    raw_split = rec.get("split")
    split_val = raw_split.strip() if isinstance(raw_split, str) and raw_split.strip() else None

    raw_scope = rec.get("schema_scope")
    schema_scope = (
        [str(s) for s in raw_scope]
        if raw_scope is not None
        else list(reg_cfg.get("schema_scope") or [])
    )

    raw_mode = rec.get("schema_scope_mode")
    if raw_mode is not None and str(raw_mode).strip():
        schema_scope_mode = str(raw_mode).strip()
    elif raw_scope is None and "negative_noise" in (rec.get("tags") or []):
        schema_scope_mode = "noise_only"
    else:
        schema_scope_mode = str(reg_cfg.get("schema_scope_mode") or "whitelist")

    if is_clean_doc and bool(reg_cfg.get("clean_sentence_fp_all_detectors", False)):
        schema_scope_mode = "all"

    raw_oos = rec.get("out_of_schema_candidates")
    oos_cfg = (
        [str(s) for s in raw_oos]
        if raw_oos is not None
        else list(reg_cfg.get("out_of_schema_candidates") or [])
    )

    return (
        tier,
        rec_eval_only,
        split_val,
        doc_id,
        source_id,
        source_group_id,
        schema_scope,
        schema_scope_mode,
        oos_cfg,
    )


@dataclass
class _EvalAccumulator:
    headline_buckets: dict[str, dict[str, _SliceBucket]] = field(
        default_factory=lambda: {prof: {"exact": _SliceBucket(), "overlap": _SliceBucket()} for prof, _ in PROFILES}
    )
    valid_only_buckets: dict[str, dict[str, _SliceBucket]] = field(
        default_factory=lambda: {prof: {"exact": _SliceBucket(), "overlap": _SliceBucket()} for prof, _ in PROFILES}
    )
    ctx_level_buckets: dict[str, dict[str, dict[str, _SliceBucket]]] = field(
        default_factory=lambda: defaultdict(
            lambda: {prof: {"exact": _SliceBucket(), "overlap": _SliceBucket()} for prof, _ in PROFILES}
        )
    )
    ctx_group_buckets: dict[str, dict[str, dict[str, _SliceBucket]]] = field(
        default_factory=lambda: defaultdict(
            lambda: {prof: {"exact": _SliceBucket(), "overlap": _SliceBucket()} for prof, _ in PROFILES}
        )
    )
    surface_buckets: dict[str, dict[str, dict[str, _SliceBucket]]] = field(
        default_factory=lambda: defaultdict(
            lambda: {prof: {"exact": _SliceBucket(), "overlap": _SliceBucket()} for prof, _ in PROFILES}
        )
    )
    sub_stratum_buckets: dict[str, dict[str, dict[str, _SliceBucket]]] = field(
        default_factory=lambda: defaultdict(
            lambda: {prof: {"exact": _SliceBucket(), "overlap": _SliceBucket()} for prof, _ in PROFILES}
        )
    )
    source_buckets: dict[str, dict[str, dict[str, _SliceBucket]]] = field(
        default_factory=lambda: defaultdict(
            lambda: {prof: {"exact": _SliceBucket(), "overlap": _SliceBucket()} for prof, _ in PROFILES}
        )
    )
    out_of_schema_counts: dict[str, dict[str, int]] = field(
        default_factory=lambda: defaultdict(lambda: defaultdict(int))
    )
    out_of_schema_total: int = 0
    out_of_schema_items: list[dict[str, Any]] = field(default_factory=list)
    suppressed_by_oos_total: int = 0
    suppressed_by_oos_items: list[dict[str, Any]] = field(default_factory=list)
    misses: list[dict[str, Any]] = field(default_factory=list)
    b_hr_counts: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    excluded_invalid_spans_count: int = 0


def _match_non_surviving_candidates(
    non_surviving: Sequence[ScanFinding],
    gold_spans: Sequence[GoldSpan],
    *,
    medium: str,
    claimed_exact_golds: set[int],
    claimed_overlap_golds: set[int],
    schema_scope: Sequence[str],
    schema_scope_mode: str,
    out_of_schema_candidates_cfg: Sequence[str],
    label_scope_detectors: dict[str, frozenset[str]] | None = None,
) -> tuple[dict[int, int], dict[int, int], set[int]]:
    """Match non-surviving/sub-threshold candidates 1:1 against unmatched gold spans."""
    active_detectors_in_doc = frozenset(
        g.detector_key for g in gold_spans if g.is_evaluable and g.detector_key
    )
    exact_pairs: list[tuple[tuple[int, float, int, int, int], int, int]] = []
    overlap_pairs: list[tuple[tuple[float, int, float, int, int], int, int]] = []

    for c_idx, cand in enumerate(non_surviving):
        sub_pref = 1 if not cand.passed_threshold else 0
        logit_val = cand.raw_logit if (cand.raw_logit is not None and math.isfinite(cand.raw_logit)) else float("-inf")
        for g_idx, gold in enumerate(gold_spans):
            if not gold.is_evaluable:
                continue
            if medium == "record" and cand.field_index != gold.field_index:
                continue
            if cand.detector_key not in gold.compatible_detectors:
                continue
            if g_idx not in claimed_exact_golds and cand.start == gold.start and cand.end == gold.end:
                exact_pairs.append(((sub_pref, logit_val, cand.confidence_bp, -c_idx, -g_idx), c_idx, g_idx))
            if g_idx not in claimed_overlap_golds:
                iou = span_iou(cand.start, cand.end, gold.start, gold.end)
                if iou >= 0.5:
                    overlap_pairs.append(((round(iou, 12), sub_pref, logit_val, -c_idx, -g_idx), c_idx, g_idx))

    exact_pairs.sort(key=lambda item: item[0], reverse=True)
    exact_to_gold: dict[int, int] = {}
    used_exact_g = set(claimed_exact_golds)
    for _, c_idx, g_idx in exact_pairs:
        if c_idx not in exact_to_gold and g_idx not in used_exact_g:
            exact_to_gold[c_idx] = g_idx
            used_exact_g.add(g_idx)

    overlap_pairs.sort(key=lambda item: item[0], reverse=True)
    overlap_to_gold: dict[int, int] = {}
    used_ov_g = set(claimed_overlap_golds)
    for _, c_idx, g_idx in overlap_pairs:
        if c_idx not in overlap_to_gold and g_idx not in used_ov_g:
            overlap_to_gold[c_idx] = g_idx
            used_ov_g.add(g_idx)

    oos_indices: set[int] = set()
    for c_idx, cand in enumerate(non_surviving):
        if c_idx in exact_to_gold or c_idx in overlap_to_gold:
            continue
        overlaps_any = any(
            (medium != "record" or cand.field_index == g.field_index)
            and cand.start < g.end
            and g.start < cand.end
            for g in gold_spans
        )
        if overlaps_any:
            continue
        if not is_detector_in_schema_scope(
            cand.detector_key,
            schema_scope=schema_scope,
            schema_scope_mode=schema_scope_mode,
            out_of_schema_candidates=out_of_schema_candidates_cfg,
            injected_detectors=active_detectors_in_doc,
            label_scope_detectors=label_scope_detectors,
        ):
            oos_indices.add(c_idx)

    return exact_to_gold, overlap_to_gold, oos_indices


def _evaluate_precomputed_document(
    rec: dict[str, Any],
    *,
    idx: int,
    profile_findings: dict[str, list[ScanFinding]],
    profile_non_surviving: dict[str, list[ScanFinding]],
    allow_restricted: bool,
    registry_sources: dict[str, dict[str, Any]],
    eff_label_groups: dict[str, frozenset[str]],
    redactor: EphemeralHmacRedactor,
    acc: _EvalAccumulator,
    max_diagnostic_items: int,
    score_fh: Any,
) -> tuple[str, bool, str | None, str, str, bool]:
    medium, fields_bytes, text_bytes, gold_spans = _extract_doc_bytes_and_gold(rec, eff_label_groups)
    is_clean_doc = len(gold_spans) == 0
    (
        tier,
        rec_eval_only,
        split_val,
        doc_id,
        source_id,
        source_group_id,
        schema_scope,
        schema_scope_mode,
        oos_cfg,
    ) = _resolve_record_scope_and_provenance(
        rec,
        idx=idx,
        is_clean_doc=is_clean_doc,
        allow_restricted=allow_restricted,
        registry_sources=registry_sources,
    )

    evaluable_gold_count = sum(1 for g in gold_spans if g.is_evaluable)
    multi_span_doc = evaluable_gold_count > 1
    acc.excluded_invalid_spans_count += sum(
        1 for g in gold_spans if g.is_evaluable and not g.artifact_valid
    )
    doc_bytes = (
        len(text_bytes) if medium == "text" else sum(len(n) + len(v) for n, v in fields_bytes)
    )
    ctx_level, surface, ctx_group, sub_stratum = _extract_tags_metadata(rec)
    scope_labels = _scope_detectors_for_source(source_id, eff_label_groups)

    profile_results: dict[str, dict[str, SliceEvalResult]] = {}
    for prof_name, _ in PROFILES:
        findings = profile_findings.get(prof_name, [])
        profile_results[prof_name] = {
            slice_name: match_predictions_to_gold(
                findings,
                gold_spans,
                doc_id=doc_id,
                profile=prof_name,
                medium=medium,
                match_mode=slice_name,
                schema_scope=schema_scope,
                schema_scope_mode=schema_scope_mode,
                out_of_schema_candidates_cfg=oos_cfg,
                label_scope_detectors=scope_labels,
            )
            for slice_name in ("exact", "overlap")
        }

    bal_matched_gold_exact = set(profile_results["balanced"]["exact"].gold_to_pred.keys())

    for prof_name, _ in PROFILES:
        findings = profile_findings[prof_name]
        for slice_name in ("exact", "overlap"):
            res = profile_results[prof_name][slice_name]
            target_buckets: list[_SliceBucket] = [acc.headline_buckets[prof_name][slice_name]]
            if ctx_level:
                target_buckets.append(acc.ctx_level_buckets[ctx_level][prof_name][slice_name])
            if ctx_group:
                target_buckets.append(acc.ctx_group_buckets[ctx_group][prof_name][slice_name])
            if surface:
                target_buckets.append(acc.surface_buckets[surface][prof_name][slice_name])
            if sub_stratum:
                target_buckets.append(acc.sub_stratum_buckets[sub_stratum][prof_name][slice_name])
            target_buckets.append(acc.source_buckets[source_id][prof_name][slice_name])

            for p_idx, g_idx in res.pred_to_gold.items():
                f = findings[p_idx]
                g = gold_spans[g_idx]
                for b in target_buckets:
                    b.add_tp(source_group_id, f.detector_key, medium, f.confidence)
                if g.artifact_valid:
                    acc.valid_only_buckets[prof_name][slice_name].add_tp(
                        source_group_id, f.detector_key, medium, f.confidence
                    )

            for p_idx, reason in res.fp_indices:
                f = findings[p_idx]
                for b in target_buckets:
                    b.add_fp(source_group_id, f.detector_key, medium, f.confidence)

                overlapped_only_invalid = False
                if reason in (
                    "incompatible_gold_overlap",
                    "incompatible_injection_overlap",
                    "extra_group_match",
                ):
                    overlapping_gs = [
                        g
                        for g in gold_spans
                        if (medium != "record" or f.field_index == g.field_index)
                        and f.start < g.end
                        and g.start < f.end
                    ]
                    if overlapping_gs and all(not g.artifact_valid for g in overlapping_gs):
                        overlapped_only_invalid = True

                if not overlapped_only_invalid:
                    acc.valid_only_buckets[prof_name][slice_name].add_fp(
                        source_group_id, f.detector_key, medium, f.confidence
                    )

                if slice_name == "exact":
                    raw_b = _finding_raw_bytes(f, medium, text_bytes, fields_bytes)
                    acc.misses.append(
                        redactor.make_miss(
                            kind="FP",
                            doc_id=doc_id,
                            detector_key=f.detector_key,
                            start=f.start,
                            end=f.end,
                            raw_bytes=raw_b,
                            profile=prof_name,
                            medium=medium,
                            field_index=f.field_index,
                            reason=reason,
                        )
                    )

            for g_idx in res.fn_indices:
                g = gold_spans[g_idx]
                fn_det = g.detector_key or f"label:{g.label}"
                for b in target_buckets:
                    b.add_fn(source_group_id, fn_det, medium)
                if g.artifact_valid:
                    acc.valid_only_buckets[prof_name][slice_name].add_fn(
                        source_group_id, fn_det, medium
                    )
                if slice_name == "exact":
                    acc.misses.append(
                        redactor.make_miss(
                            kind="FN",
                            doc_id=doc_id,
                            detector_key=fn_det,
                            start=g.start,
                            end=g.end,
                            raw_bytes=g.raw_bytes,
                            profile=prof_name,
                            medium=medium,
                            field_index=g.field_index,
                            reason="missed_gold",
                        )
                    )

            fp_count_doc = len(res.fp_indices)
            for b in target_buckets:
                b.add_doc_noise(
                    source_group_id,
                    doc_bytes=doc_bytes,
                    fp_count=fp_count_doc,
                    is_clean_doc=is_clean_doc,
                )

            if slice_name == "exact":
                for p_idx in res.out_of_schema_indices:
                    f = findings[p_idx]
                    acc.out_of_schema_counts[prof_name][f.detector_key] += 1
                    acc.out_of_schema_total += 1
                    if max_diagnostic_items < 0 or len(acc.out_of_schema_items) < max_diagnostic_items:
                        raw_b = _finding_raw_bytes(f, medium, text_bytes, fields_bytes)
                        acc.out_of_schema_items.append(
                            {
                                "doc_id": doc_id,
                                "profile": prof_name,
                                "medium": medium,
                                "field_index": f.field_index,
                                "detector_key": f.detector_key,
                                "start": f.start,
                                "end": f.end,
                                "span_hmac": redactor.hmac_span(raw_b),
                            }
                        )
                for link in res.suppressed_links:
                    acc.suppressed_by_oos_total += 1
                    if max_diagnostic_items < 0 or len(acc.suppressed_by_oos_items) < max_diagnostic_items:
                        acc.suppressed_by_oos_items.append(link)

        exact_res = profile_results[prof_name]["exact"]
        overlap_res = profile_results[prof_name]["overlap"]
        oos_set = set(exact_res.out_of_schema_indices)
        for p_idx, f in enumerate(findings):
            if p_idx in oos_set:
                continue
            is_tp_exact = p_idx in exact_res.pred_to_gold
            is_tp_overlap = p_idx in overlap_res.pred_to_gold
            matched_g_idx = exact_res.pred_to_gold.get(p_idx)
            is_b_hr = (
                prof_name == "high_recall"
                and is_tp_exact
                and matched_g_idx is not None
                and matched_g_idx not in bal_matched_gold_exact
            )
            if is_b_hr:
                acc.b_hr_counts[f"{f.detector_key}|{medium}"] += 1
            if score_fh is not None:
                score_rec: dict[str, Any] = {
                    "provenance_tier": tier,
                    "eval_only": rec_eval_only,
                    "split": split_val,
                    "profile": prof_name,
                    "medium": medium,
                    "detector_key": f.detector_key,
                    "is_tp": is_tp_exact,
                    "confidence": f.confidence,
                    "confidence_bp": f.confidence_bp,
                    "raw_logit": f.raw_logit,
                    "passed_threshold": f.passed_threshold,
                    "survived_arbitration": f.survived_arbitration,
                    "is_tp_exact": is_tp_exact,
                    "is_tp_overlap": is_tp_overlap,
                    "is_b_hr": is_b_hr,
                    "doc_id": doc_id,
                    "case_id": doc_id,
                    "start": f.start,
                    "end": f.end,
                    "field_index": f.field_index,
                }
                score_fh.write(json.dumps(score_rec, ensure_ascii=False) + "\n")

        non_surviving = profile_non_surviving.get(prof_name, [])
        if score_fh is not None and non_surviving:
            ns_exact, ns_overlap, ns_oos = _match_non_surviving_candidates(
                non_surviving,
                gold_spans,
                medium=medium,
                claimed_exact_golds=set(exact_res.gold_to_pred.keys()),
                claimed_overlap_golds=set(overlap_res.gold_to_pred.keys()),
                schema_scope=schema_scope,
                schema_scope_mode=schema_scope_mode,
                out_of_schema_candidates_cfg=oos_cfg,
                label_scope_detectors=scope_labels,
            )
            for c_idx, cand in enumerate(non_surviving):
                if c_idx in ns_oos:
                    continue
                matched_g_idx = ns_exact.get(c_idx)
                is_tp_exact = matched_g_idx is not None
                is_tp_overlap = c_idx in ns_overlap
                cand_rec: dict[str, Any] = {
                    "provenance_tier": tier,
                    "eval_only": rec_eval_only,
                    "split": split_val,
                    "profile": prof_name,
                    "medium": medium,
                    "detector_key": cand.detector_key,
                    "is_tp": is_tp_exact,
                    "confidence": cand.confidence,
                    "confidence_bp": cand.confidence_bp,
                    "raw_logit": cand.raw_logit,
                    "passed_threshold": cand.passed_threshold,
                    "survived_arbitration": cand.survived_arbitration,
                    "is_tp_exact": is_tp_exact,
                    "is_tp_overlap": is_tp_overlap,
                    "is_b_hr": False,
                    "doc_id": doc_id,
                    "case_id": doc_id,
                    "start": cand.start,
                    "end": cand.end,
                    "field_index": cand.field_index,
                }
                if matched_g_idx is not None:
                    cand_rec["gold_span_id"] = f"{doc_id}:{matched_g_idx}"
                score_fh.write(json.dumps(cand_rec, ensure_ascii=False) + "\n")

    return tier, rec_eval_only, split_val, source_id, source_group_id, multi_span_doc


def _evaluate_single_document(
    engine: AngryscanCapi,
    rec: dict[str, Any],
    *,
    idx: int,
    allow_restricted: bool,
    registry_sources: dict[str, dict[str, Any]],
    eff_label_groups: dict[str, frozenset[str]],
    redactor: EphemeralHmacRedactor,
    acc: _EvalAccumulator,
    max_diagnostic_items: int,
    score_fh: Any,
) -> tuple[str, bool, str | None, str, str, bool]:
    medium, fields_bytes, text_bytes, _ = _extract_doc_bytes_and_gold(rec, eff_label_groups)
    profile_findings: dict[str, list[ScanFinding]] = {}
    profile_non_surviving: dict[str, list[ScanFinding]] = {}
    use_candidates = score_fh is not None and engine.has_candidates_api
    for prof_name, prof_code in PROFILES:
        if use_candidates:
            all_cands = (
                engine.scan_text_candidates(text_bytes, prof_code)
                if medium == "text"
                else engine.scan_record_candidates(fields_bytes, prof_code)
            )
            findings = [c for c in all_cands if c.passed_threshold and c.survived_arbitration]
            non_surviving = [c for c in all_cands if not (c.passed_threshold and c.survived_arbitration)]
        else:
            findings = (
                engine.scan_text(text_bytes, prof_code)
                if medium == "text"
                else engine.scan_record(fields_bytes, prof_code)
            )
            non_surviving = []
        profile_findings[prof_name] = findings
        profile_non_surviving[prof_name] = non_surviving

    return _evaluate_precomputed_document(
        rec,
        idx=idx,
        profile_findings=profile_findings,
        profile_non_surviving=profile_non_surviving,
        allow_restricted=allow_restricted,
        registry_sources=registry_sources,
        eff_label_groups=eff_label_groups,
        redactor=redactor,
        acc=acc,
        max_diagnostic_items=max_diagnostic_items,
        score_fh=score_fh,
    )


def _build_detector_breakdowns(
    headline_buckets: dict[str, dict[str, _SliceBucket]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    all_dets = sorted(
        set(headline_buckets["balanced"]["exact"].per_det.keys())
        | set(headline_buckets["high_recall"]["exact"].per_det.keys())
        | set(headline_buckets["balanced"]["overlap"].per_det.keys())
        | set(headline_buckets["high_recall"]["overlap"].per_det.keys())
    )
    by_detector_profile_medium: dict[str, Any] = {}
    per_detector: dict[str, Any] = {}
    for det in all_dets:
        det_prof_med: dict[str, Any] = {}
        det_prof: dict[str, Any] = {}
        for prof_name, _ in PROFILES:
            ex_b = headline_buckets[prof_name]["exact"]
            ov_b = headline_buckets[prof_name]["overlap"]
            ex_c = ex_b.per_det.get(det, [0, 0, 0])
            ov_c = ov_b.per_det.get(det, [0, 0, 0])
            det_prof[prof_name] = {
                "exact": prf_dict(ex_c[0], ex_c[1], ex_c[2]),
                "overlap": prf_dict(ov_c[0], ov_c[1], ov_c[2]),
            }
            meds = sorted(
                set(ex_b.by_det_medium.get(det, {}).keys())
                | set(ov_b.by_det_medium.get(det, {}).keys())
            )
            med_out: dict[str, Any] = {}
            for med in meds:
                m_ex = ex_b.by_det_medium.get(det, {}).get(med, [0, 0, 0])
                m_ov = ov_b.by_det_medium.get(det, {}).get(med, [0, 0, 0])
                med_out[med] = {
                    "exact": prf_dict(m_ex[0], m_ex[1], m_ex[2]),
                    "overlap": prf_dict(m_ov[0], m_ov[1], m_ov[2]),
                }
            det_prof_med[prof_name] = med_out
        by_detector_profile_medium[det] = det_prof_med
        per_detector[det] = det_prof
    return by_detector_profile_medium, per_detector


def _summarize_strata_map(
    strata_map: dict[str, dict[str, dict[str, _SliceBucket]]],
    *,
    is_clustered: bool,
    bootstrap_b: int,
    seed: int,
) -> dict[str, Any]:
    return {
        key: {
            prof_name: {
                slice_name: _summarize_slice_bucket(
                    strata_map[key][prof_name][slice_name],
                    is_clustered=is_clustered,
                    bootstrap_b=bootstrap_b,
                    seed=seed,
                    include_cis=False,
                )
                for slice_name in ("exact", "overlap")
            }
            for prof_name, _ in PROFILES
        }
        for key in sorted(strata_map)
    }


def _finalize_boundary1_report(
    records: Sequence[dict[str, Any]],
    *,
    evaluate_doc_fn: Callable[[int, dict[str, Any], EphemeralHmacRedactor, _EvalAccumulator, Any], tuple[str, bool, str | None, str, str, bool]],
    pack_paths: Sequence[Path],
    bootstrap_b: int,
    seed: int,
    scores_out_path: Path | None,
    repo_root: Path,
    angryscan_root: Path,
    registry_path: Path,
    plan_detector_count: int | None,
    chunk_fallback_events: int | Callable[[], int],
    telemetry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tiers_seen: set[str] = set()
    eval_only_any = False
    splits_seen: set[str] = set()
    saw_unsplit = False
    source_ids_seen: set[str] = set()
    group_ids_seen: set[str] = set()
    multi_span_docs = False

    redactor = EphemeralHmacRedactor()
    acc = _EvalAccumulator()

    score_fh = None
    if scores_out_path is not None:
        scores_out_path.parent.mkdir(parents=True, exist_ok=True)
        score_fh = scores_out_path.open("w", encoding="utf-8")

    try:
        for idx, rec in enumerate(records):
            tier, rec_eval_only, split_val, source_id, source_group_id, multi_doc = evaluate_doc_fn(
                idx, rec, redactor, acc, score_fh
            )
            tiers_seen.add(tier)
            if rec_eval_only:
                eval_only_any = True
            if split_val is not None:
                splits_seen.add(split_val)
            else:
                saw_unsplit = True
            source_ids_seen.add(source_id)
            group_ids_seen.add(source_group_id)
            if multi_doc:
                multi_span_docs = True
    finally:
        if score_fh is not None:
            score_fh.close()

    if "tier_c" in tiers_seen:
        overall_tier = "tier_c"
    elif "tier_b" in tiers_seen:
        overall_tier = "tier_b"
    else:
        overall_tier = "tier_a"

    if saw_unsplit and splits_seen:
        effective_splits = sorted(splits_seen | {"unsplit"})
    else:
        effective_splits = sorted(splits_seen)

    is_clustered = (len(group_ids_seen) < len(records)) or multi_span_docs

    headline_profiles: dict[str, Any] = {
        prof_name: {
            "exact": _summarize_slice_bucket(
                acc.headline_buckets[prof_name]["exact"],
                is_clustered=is_clustered,
                bootstrap_b=bootstrap_b,
                seed=seed,
                include_cis=True,
            ),
            "overlap": _summarize_slice_bucket(
                acc.headline_buckets[prof_name]["overlap"],
                is_clustered=is_clustered,
                bootstrap_b=bootstrap_b,
                seed=seed + 100,
                include_cis=True,
            ),
            "noise": _summarize_noise(
                acc.headline_buckets[prof_name]["exact"],
                is_clustered=is_clustered,
                bootstrap_b=bootstrap_b,
                seed=seed + 200,
            ),
        }
        for prof_name, _ in PROFILES
    }
    by_detector_profile_medium, per_detector = _build_detector_breakdowns(acc.headline_buckets)

    provenance = collect_provenance_metadata(
        provenance_tier=overall_tier,
        eval_only=eval_only_any,
        splits_evaluated=effective_splits,
        pack_paths=pack_paths,
        source_ids=source_ids_seen,
        repo_root=repo_root,
        angryscan_root=angryscan_root,
        registry_path=registry_path,
    )

    artifact_valid_only = {
        "excluded_invalid_spans_count": acc.excluded_invalid_spans_count,
        "profiles": {
            prof_name: {
                slice_name: _summarize_slice_bucket(
                    acc.valid_only_buckets[prof_name][slice_name],
                    is_clustered=is_clustered,
                    bootstrap_b=bootstrap_b,
                    seed=seed,
                    include_cis=False,
                )
                for slice_name in ("exact", "overlap")
            }
            for prof_name, _ in PROFILES
        },
    }

    report: dict[str, Any] = {
        "headline": {
            "profiles": headline_profiles,
            "by_detector_profile_medium": by_detector_profile_medium,
            "per_detector": per_detector,
        },
        **provenance,
        "docs_evaluated": len(records),
        "source_groups_count": len(group_ids_seen),
        "clustered": is_clustered,
        "bootstrap_b": bootstrap_b,
        "seed": seed,
        "plan_detector_count": plan_detector_count,
    }
    if telemetry is not None:
        report["telemetry"] = telemetry
    report["diagnostics"] = {
        "artifact_valid_only": artifact_valid_only,
        "by_context_level": _summarize_strata_map(
            acc.ctx_level_buckets, is_clustered=is_clustered, bootstrap_b=bootstrap_b, seed=seed
        ),
        "by_context_group": _summarize_strata_map(
            acc.ctx_group_buckets, is_clustered=is_clustered, bootstrap_b=bootstrap_b, seed=seed
        ),
        "by_surface": _summarize_strata_map(
            acc.surface_buckets, is_clustered=is_clustered, bootstrap_b=bootstrap_b, seed=seed
        ),
        "by_sub_stratum": _summarize_strata_map(
            acc.sub_stratum_buckets, is_clustered=is_clustered, bootstrap_b=bootstrap_b, seed=seed
        ),
        "by_source": _summarize_strata_map(
            acc.source_buckets, is_clustered=is_clustered, bootstrap_b=bootstrap_b, seed=seed
        ),
        "out_of_schema_candidates": {
            "total_count": acc.out_of_schema_total,
            "truncated": acc.out_of_schema_total > len(acc.out_of_schema_items),
            "by_profile_detector": {
                prof: dict(sorted(det_map.items()))
                for prof, det_map in sorted(acc.out_of_schema_counts.items())
            },
            "items": acc.out_of_schema_items,
        },
        "suppressed_by_out_of_schema": {
            "total_count": acc.suppressed_by_oos_total,
            "truncated": acc.suppressed_by_oos_total > len(acc.suppressed_by_oos_items),
            "items": acc.suppressed_by_oos_items,
        },
        "b_hr_summary": {
            "total_count": sum(acc.b_hr_counts.values()),
            "by_detector_medium": dict(sorted(acc.b_hr_counts.items())),
        },
        "chunk_fallback_events": (
            chunk_fallback_events() if callable(chunk_fallback_events) else chunk_fallback_events
        ),
    }
    report["misses"] = acc.misses
    return report


def evaluate_boundary1(
    engine: AngryscanCapi,
    records: Sequence[dict[str, Any]],
    *,
    pack_paths: Sequence[Path] = (),
    allow_restricted: bool = False,
    include_raw_values: bool = False,
    bootstrap_b: int = DEFAULT_BOOTSTRAP_B,
    seed: int = DEFAULT_SEED,
    max_diagnostic_items: int = DEFAULT_MAX_DIAGNOSTIC_ITEMS,
    label_groups: dict[str, frozenset[str]] | None = None,
    scores_out_path: Path | None = None,
    repo_root: Path = REPO_ROOT,
    angryscan_root: Path = DEFAULT_ANGRYSCAN_ROOT,
    registry_path: Path = DEFAULT_REGISTRY_PATH,
) -> dict[str, Any]:
    """Run dual-profile Boundary 1 evaluation with C-ABI engine and return sanitized report dict."""
    if bootstrap_b < 1000:
        raise ValueError(f"bootstrap_b must be >= 1000, got {bootstrap_b}")
    if include_raw_values:
        raise PrivacyPolicyError("--include-raw-values is strictly forbidden on Tier A/B/C Boundary 1 data")
    if not records:
        raise ValueError("No records to evaluate")

    eff_label_groups = dict(DEFAULT_LABEL_GROUPS)
    if label_groups:
        eff_label_groups.update(label_groups)
    registry_sources = load_registry_sources_config(registry_path)

    return _finalize_boundary1_report(
        records,
        evaluate_doc_fn=lambda idx, rec, redactor, acc, score_fh: _evaluate_single_document(
            engine,
            rec,
            idx=idx,
            allow_restricted=allow_restricted,
            registry_sources=registry_sources,
            eff_label_groups=eff_label_groups,
            redactor=redactor,
            acc=acc,
            max_diagnostic_items=max_diagnostic_items,
            score_fh=score_fh,
        ),
        pack_paths=pack_paths,
        bootstrap_b=bootstrap_b,
        seed=seed,
        scores_out_path=scores_out_path,
        repo_root=repo_root,
        angryscan_root=angryscan_root,
        registry_path=registry_path,
        plan_detector_count=len(engine.detector_keys),
        chunk_fallback_events=lambda: engine.chunk_fallback_count,
    )


def _split_eval_text_profile_output(
    prof_out: EvalTextProfileResult | None,
    *,
    use_candidates: bool,
) -> tuple[list[ScanFinding], list[ScanFinding]]:
    if prof_out is None:
        return [], []
    if use_candidates and prof_out.candidates is not None:
        findings = [c for c in prof_out.candidates if c.passed_threshold and c.survived_arbitration]
        non_surviving = [c for c in prof_out.candidates if not (c.passed_threshold and c.survived_arbitration)]
        return findings, non_surviving
    return list(prof_out.findings), []


def _record_to_eval_text_input(rec: dict[str, Any], idx: int) -> tuple[str, str, str | None, list[tuple[str, str]] | None, int]:
    doc_id = str(rec.get("doc_id") or rec.get("id") or f"doc_{idx}")
    medium = str(rec.get("medium") or "text").lower()
    if medium == "text":
        text = rec.get("text")
        if not isinstance(text, str):
            raise ValueError(f"Record {doc_id!r} with medium='text' missing string text")
        return doc_id, "text", text, None, len(text.encode("utf-8"))
    if medium == "record":
        raw_fields = rec.get("fields")
        if not isinstance(raw_fields, list):
            raise ValueError(f"Record {doc_id!r} with medium='record' missing fields list")
        fields = [(str(f.get("name") or ""), str(f.get("value") or "")) for f in raw_fields]
        nbytes = sum(len(n.encode("utf-8")) + len(v.encode("utf-8")) for n, v in fields)
        return doc_id, "record", None, fields, nbytes
    raise ValueError(f"Unsupported medium {medium!r} in doc {doc_id!r}")


def _validate_required_engine_eval_text(
    engine_diagnostics_by_profile: dict[str, dict[str, Any] | None],
    hybrid_gave_up_by_profile: dict[str, int | None],
    *,
    require_engine: str,
) -> None:
    """Verify `--require-engine <backend_id>` across executed profiles."""
    for prof_name in ("balanced", "high_recall"):
        ed = engine_diagnostics_by_profile.get(prof_name)
        if not isinstance(ed, dict):
            raise EvalTextError(
                f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
                "missing engine_diagnostics in eval-text summary"
            )
        raw_backends = ed.get("active_backends")
        active_backends = [b for b in raw_backends if isinstance(b, dict)] if isinstance(raw_backends, list) else []
        matched_backends = [b for b in active_backends if b.get("backend_id") == require_engine]
        if not matched_backends:
            found_ids = [b.get("backend_id") for b in active_backends]
            raise EvalTextError(
                f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
                f"backend not active (active_backends={found_ids})"
            )
        for matched in matched_backends:
            if matched.get("compact_fallback_active") is not False:
                raise EvalTextError(
                    f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
                    f"compact_fallback_active={matched.get('compact_fallback_active')!r}"
                )
            frc = matched.get("fallback_rule_count")
            if not isinstance(frc, int) or isinstance(frc, bool) or frc != 0:
                raise EvalTextError(
                    f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
                    f"fallback_rule_count={frc!r} (expected 0)"
                )
        erf = ed.get("estimated_rust_fallback_rules")
        if not isinstance(erf, int) or isinstance(erf, bool) or erf != 0:
            raise EvalTextError(
                f"--require-engine {require_engine!r} failed for profile {prof_name!r}: "
                f"estimated_rust_fallback_rules={erf!r} (expected 0)"
            )
        if prof_name == "balanced":
            hgu = hybrid_gave_up_by_profile.get("balanced")
            if not isinstance(hgu, int) or isinstance(hgu, bool) or hgu != 0:
                raise EvalTextError(
                    f"--require-engine {require_engine!r} failed for profile 'balanced': "
                    f"hybrid_gave_up_count={hgu!r} (expected 0)"
                )


def _extract_profile_exact_per_detector(
    report: dict[str, Any],
    prof_name: str,
) -> dict[str, dict[str, Any]]:
    headline = report.get("headline")
    if not isinstance(headline, dict):
        return {}
    profiles = headline.get("profiles")
    if isinstance(profiles, dict):
        prof = profiles.get(prof_name)
        if isinstance(prof, dict):
            exact = prof.get("exact")
            if isinstance(exact, dict) and isinstance(exact.get("per_detector"), dict):
                return {
                    str(k): v
                    for k, v in exact["per_detector"].items()
                    if isinstance(v, dict)
                }
    top_pd = headline.get("per_detector")
    if isinstance(top_pd, dict):
        out: dict[str, dict[str, Any]] = {}
        for det_key, det_val in top_pd.items():
            if not isinstance(det_val, dict):
                continue
            prof_val = det_val.get(prof_name)
            if isinstance(prof_val, dict) and isinstance(prof_val.get("exact"), dict):
                out[str(det_key)] = prof_val["exact"]
        return out
    return {}


def compare_boundary1_parity(
    reference_report: dict[str, Any],
    candidate_report: dict[str, Any],
) -> dict[str, Any]:
    """Compare two Boundary 1 reports for strict zero-diff parity (sanitized, no raw PII)."""
    diffs: list[dict[str, Any]] = []

    ref_profiles = ((reference_report.get("headline") or {}).get("profiles") or {})
    cand_profiles = ((candidate_report.get("headline") or {}).get("profiles") or {})

    def _check(prof_name: str, metric: str, ref_val: Any, cand_val: Any) -> None:
        if ref_val != cand_val:
            diffs.append(
                {
                    "profile": prof_name,
                    "metric": metric,
                    "reference": ref_val,
                    "candidate": cand_val,
                }
            )

    for prof_name in ("balanced", "high_recall"):
        ref_prof = ref_profiles.get(prof_name) if isinstance(ref_profiles, dict) else None
        cand_prof = cand_profiles.get(prof_name) if isinstance(cand_profiles, dict) else None
        if not isinstance(ref_prof, dict) or not isinstance(cand_prof, dict):
            _check(prof_name, "profile_present", isinstance(ref_prof, dict), isinstance(cand_prof, dict))
            continue

        for slice_name in ("exact", "overlap"):
            ref_micro = (ref_prof.get(slice_name) or {}).get("micro") or {}
            cand_micro = (cand_prof.get(slice_name) or {}).get("micro") or {}
            for field in ("tp", "fp", "fn", "precision", "recall", "f1"):
                _check(prof_name, f"{slice_name}.micro.{field}", ref_micro.get(field), cand_micro.get(field))

        ref_exact = ref_prof.get("exact") or {}
        cand_exact = cand_prof.get("exact") or {}
        _check(
            prof_name,
            "exact.macro_all.f1",
            (ref_exact.get("macro_all") or {}).get("f1"),
            (cand_exact.get("macro_all") or {}).get("f1"),
        )
        _check(
            prof_name,
            "exact.macro_supported.f1",
            (ref_exact.get("macro_supported") or {}).get("f1"),
            (cand_exact.get("macro_supported") or {}).get("f1"),
        )

        ref_noise = ref_prof.get("noise") or {}
        cand_noise = cand_prof.get("noise") or {}
        for field in ("fp_per_mib", "fp_per_1000_docs", "clean_doc_fp_rate"):
            _check(prof_name, f"noise.{field}", ref_noise.get(field), cand_noise.get(field))

        ref_pd = _extract_profile_exact_per_detector(reference_report, prof_name)
        cand_pd = _extract_profile_exact_per_detector(candidate_report, prof_name)
        for det_key in sorted(set(ref_pd.keys()) | set(cand_pd.keys())):
            r_det = ref_pd.get(det_key)
            c_det = cand_pd.get(det_key)
            for field in ("tp", "fp", "fn"):
                _check(
                    prof_name,
                    f"exact.per_detector.{det_key}.{field}",
                    r_det.get(field) if isinstance(r_det, dict) else None,
                    c_det.get(field) if isinstance(c_det, dict) else None,
                )

    return {
        "passed": len(diffs) == 0,
        "diff_count": len(diffs),
        "diffs": diffs,
    }


def _finding_tuple_sort_key(
    t: tuple[str, int | None, int, int, int, int],
) -> tuple[str, int, int, int, int, int, int]:
    return (t[0], 0 if t[1] is None else 1, -1 if t[1] is None else t[1], t[2], t[3], t[4], t[5])


def compare_finding_tuples(
    ref_findings: Sequence[ScanFinding],
    cand_findings: Sequence[ScanFinding],
) -> list[dict[str, Any]]:
    """Compare sorted finding tuples `(detector_key, field_index, start, end, confidence_bp, flags)` without raw PII."""
    ref_tuples = sorted(
        ((f.detector_key, f.field_index, f.start, f.end, f.confidence_bp, f.flags) for f in ref_findings),
        key=_finding_tuple_sort_key,
    )
    cand_tuples = sorted(
        ((f.detector_key, f.field_index, f.start, f.end, f.confidence_bp, f.flags) for f in cand_findings),
        key=_finding_tuple_sort_key,
    )
    if ref_tuples == cand_tuples:
        return []

    ref_counts = Counter(ref_tuples)
    cand_counts = Counter(cand_tuples)
    diffs: list[dict[str, Any]] = []
    for t in sorted(set(ref_counts) | set(cand_counts), key=_finding_tuple_sort_key):
        rc = ref_counts[t]
        cc = cand_counts[t]
        if rc != cc:
            diffs.append(
                {
                    "detector_key": t[0],
                    "field_index": t[1],
                    "start": t[2],
                    "end": t[3],
                    "confidence_bp": t[4],
                    "flags": t[5],
                    "ref_count": rc,
                    "cand_count": cc,
                    "kind": (
                        "only_in_reference"
                        if cc == 0
                        else ("only_in_candidate" if rc == 0 else "count_mismatch")
                    ),
                }
            )
    return diffs


def evaluate_boundary1_eval_text(
    records: Sequence[dict[str, Any]],
    *,
    angryscan_bin: Path,
    packs_dir: Path,
    pack_paths: Sequence[Path] = (),
    pubkeys: Sequence[str | Path] = (),
    plugin_dirs: Sequence[Path] = (),
    plugin_pubkeys: Sequence[str | Path] = (),
    plugin_configs: Sequence[str] = (),
    no_analyzers: bool = False,
    no_engines: bool = False,
    require_engine: str | None = None,
    separate_profile_processes: bool = True,
    baseline_rss_mib: float | None = None,
    max_scratch_bytes: int = DEFAULT_SCRATCH_MAX_BYTES,
    allow_restricted: bool = False,
    include_raw_values: bool = False,
    bootstrap_b: int = DEFAULT_BOOTSTRAP_B,
    seed: int = DEFAULT_SEED,
    max_diagnostic_items: int = DEFAULT_MAX_DIAGNOSTIC_ITEMS,
    label_groups: dict[str, frozenset[str]] | None = None,
    scores_out_path: Path | None = None,
    repo_root: Path = REPO_ROOT,
    angryscan_root: Path = DEFAULT_ANGRYSCAN_ROOT,
    registry_path: Path = DEFAULT_REGISTRY_PATH,
    _client_factory: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run dual-profile Boundary 1 evaluation via `angryscan eval-text` subprocess bridge.

    When `separate_profile_processes=True`, `balanced` and `high_recall` run in dedicated
    `angryscan eval-text` processes for isolated `peak_rss_mib` measurement, and per-document
    results are merged across both passes before computing `is_b_hr`.
    """
    if bootstrap_b < 1000:
        raise ValueError(f"bootstrap_b must be >= 1000, got {bootstrap_b}")
    if include_raw_values:
        raise PrivacyPolicyError("--include-raw-values is strictly forbidden on Tier A/B/C Boundary 1 data")
    if not records:
        raise ValueError("No records to evaluate")
    for pcfg in plugin_configs:
        parse_plugin_config_entry(str(pcfg))

    eff_label_groups = dict(DEFAULT_LABEL_GROUPS)
    if label_groups:
        eff_label_groups.update(label_groups)
    registry_sources = load_registry_sources_config(registry_path)

    want_scores = scores_out_path is not None
    client_ctor = _client_factory if _client_factory is not None else EvalTextClient

    prepared_inputs = [_record_to_eval_text_input(rec, idx) for idx, rec in enumerate(records)]
    total_input_bytes = sum(item[4] for item in prepared_inputs)

    per_doc_findings: list[dict[str, list[ScanFinding]]] = [
        {"balanced": [], "high_recall": []} for _ in records
    ]
    per_doc_non_surviving: list[dict[str, list[ScanFinding]]] = [
        {"balanced": [], "high_recall": []} for _ in records
    ]
    merged_faults: dict[str, dict[str, Any]] = {}
    chunk_fallback_count = 0
    resource_limit_doc_indices: set[int] = set()
    scan_ns_by_profile: dict[str, int] = {"balanced": 0, "high_recall": 0}
    peak_rss_by_profile: dict[str, float | None] = {"balanced": None, "high_recall": None}
    hybrid_gave_up_by_profile: dict[str, int] = {"balanced": 0, "high_recall": 0}
    engine_diagnostics_by_profile: dict[str, dict[str, Any] | None] = {
        "balanced": None,
        "high_recall": None,
    }
    hybrid_gave_up_for_gate: dict[str, int | None] = {
        "balanced": None,
        "high_recall": None,
    }
    total_hybrid_gave_up = 0
    total_scan_ns = 0

    if separate_profile_processes:
        for prof_name in ("balanced", "high_recall"):
            client = client_ctor(
                angryscan_bin=angryscan_bin,
                packs_dir=packs_dir,
                pubkeys=pubkeys,
                profile=prof_name,
                scores=want_scores,
                no_analyzers=no_analyzers,
                no_engines=no_engines,
                plugin_dirs=plugin_dirs,
                plugin_pubkeys=plugin_pubkeys,
                plugin_configs=plugin_configs,
                max_scratch_bytes=max_scratch_bytes,
            )
            try:
                for idx, (doc_id, mode, text, fields, _) in enumerate(prepared_inputs):
                    doc_res = client.eval_doc(doc_id, mode=mode, text=text, fields=fields)
                    scan_ns_by_profile[prof_name] += doc_res.scan_ns
                    total_scan_ns += doc_res.scan_ns
                    if doc_res.chunk_fallback:
                        chunk_fallback_count += 1
                    if doc_res.resource_limit:
                        resource_limit_doc_indices.add(idx)
                    _merge_plugin_faults(merged_faults, doc_res.plugin_faults)
                    prof_out = doc_res.balanced if prof_name == "balanced" else doc_res.high_recall
                    findings, non_surviving = _split_eval_text_profile_output(
                        prof_out, use_candidates=want_scores
                    )
                    per_doc_findings[idx][prof_name] = findings
                    per_doc_non_surviving[idx][prof_name] = non_surviving
                summary = client.close()
                peak_rss_by_profile[prof_name] = summary.peak_rss_mib
                hybrid_gave_up_by_profile[prof_name] = int(summary.hybrid_gave_up_count)
                sanitized_ed = (
                    sanitize_vectorscan_payload(summary.engine_diagnostics)
                    if isinstance(summary.engine_diagnostics, dict)
                    else None
                )
                engine_diagnostics_by_profile[prof_name] = sanitized_ed
                hybrid_gave_up_for_gate[prof_name] = (
                    None
                    if (sanitized_ed is not None and summary.hybrid_gave_up_count_present is False)
                    else int(summary.hybrid_gave_up_count)
                )
            except Exception:
                client.terminate()
                raise
        total_hybrid_gave_up = sum(hybrid_gave_up_by_profile.values())
    else:
        client = client_ctor(
            angryscan_bin=angryscan_bin,
            packs_dir=packs_dir,
            pubkeys=pubkeys,
            profile="both",
            scores=want_scores,
            no_analyzers=no_analyzers,
            no_engines=no_engines,
            plugin_dirs=plugin_dirs,
            plugin_pubkeys=plugin_pubkeys,
            plugin_configs=plugin_configs,
            max_scratch_bytes=max_scratch_bytes,
        )
        try:
            for idx, (doc_id, mode, text, fields, _) in enumerate(prepared_inputs):
                doc_res = client.eval_doc(doc_id, mode=mode, text=text, fields=fields)
                total_scan_ns += doc_res.scan_ns
                if doc_res.chunk_fallback:
                    chunk_fallback_count += 1
                if doc_res.resource_limit:
                    resource_limit_doc_indices.add(idx)
                _merge_plugin_faults(merged_faults, doc_res.plugin_faults)
                for prof_name, prof_out in (("balanced", doc_res.balanced), ("high_recall", doc_res.high_recall)):
                    findings, non_surviving = _split_eval_text_profile_output(
                        prof_out, use_candidates=want_scores
                    )
                    per_doc_findings[idx][prof_name] = findings
                    per_doc_non_surviving[idx][prof_name] = non_surviving
            summary = client.close()
            peak_rss_by_profile["balanced"] = summary.peak_rss_mib
            peak_rss_by_profile["high_recall"] = summary.peak_rss_mib
            hybrid_gave_up_by_profile["balanced"] = int(summary.hybrid_gave_up_count)
            hybrid_gave_up_by_profile["high_recall"] = int(summary.hybrid_gave_up_count)
            sanitized_ed = (
                sanitize_vectorscan_payload(summary.engine_diagnostics)
                if isinstance(summary.engine_diagnostics, dict)
                else None
            )
            engine_diagnostics_by_profile["balanced"] = sanitized_ed
            engine_diagnostics_by_profile["high_recall"] = sanitized_ed
            hgu_gate_val = (
                None
                if (sanitized_ed is not None and summary.hybrid_gave_up_count_present is False)
                else int(summary.hybrid_gave_up_count)
            )
            hybrid_gave_up_for_gate["balanced"] = hgu_gate_val
            hybrid_gave_up_for_gate["high_recall"] = hgu_gate_val
            total_hybrid_gave_up = int(summary.hybrid_gave_up_count)
        except Exception:
            client.terminate()
            raise

    if require_engine:
        _validate_required_engine_eval_text(
            engine_diagnostics_by_profile,
            hybrid_gave_up_for_gate,
            require_engine=require_engine,
        )

    primary_engine_diagnostics = (
        engine_diagnostics_by_profile["balanced"]
        if engine_diagnostics_by_profile["balanced"] is not None
        else engine_diagnostics_by_profile["high_recall"]
    )
    active_backend_ids: set[str] = set()
    for ed in engine_diagnostics_by_profile.values():
        if isinstance(ed, dict):
            raw_backends = ed.get("active_backends")
            if isinstance(raw_backends, list):
                for item in raw_backends:
                    if isinstance(item, dict):
                        bid = item.get("backend_id")
                        if isinstance(bid, str) and bid:
                            active_backend_ids.add(bid)
    sorted_backend_ids = sorted(active_backend_ids)

    rss_vals = [v for v in peak_rss_by_profile.values() if v is not None]
    peak_rss_mib = round(max(rss_vals), 4) if rss_vals else None
    delta_ml_rss_mib = compute_delta_ml_rss_mib(peak_rss_mib, baseline_rss_mib)
    if separate_profile_processes:
        tp_bal = compute_throughput_metrics(total_input_bytes, len(records), scan_ns_by_profile["balanced"])
        tp_hr = compute_throughput_metrics(total_input_bytes, len(records), scan_ns_by_profile["high_recall"])
        throughput_by_profile: dict[str, Any] = {"balanced": tp_bal, "high_recall": tp_hr}
        headline_tp = tp_bal
    else:
        headline_tp = compute_throughput_metrics(total_input_bytes, len(records), total_scan_ns)
        throughput_by_profile = {}

    telemetry: dict[str, Any] = {
        "backend": "eval_text",
        "separate_profile_processes": bool(separate_profile_processes),
        "no_analyzers": bool(no_analyzers),
        "no_engines": bool(no_engines),
        "plugins_enabled": bool(plugin_dirs) and not no_analyzers,
        "engines_enabled": bool(plugin_dirs) and not no_engines,
        "plugin_configs": list(plugin_configs),
        "peak_rss_mib": peak_rss_mib,
        "peak_rss_mib_by_profile": peak_rss_by_profile,
        "baseline_rss_mib": baseline_rss_mib,
        "delta_ml_rss_mib": delta_ml_rss_mib,
        "total_scan_ns": total_scan_ns,
        "total_input_bytes": total_input_bytes,
        "throughput_mib_per_s": headline_tp["throughput_mib_per_s"],
        "docs_per_s": headline_tp["docs_per_s"],
        "throughput_by_profile": throughput_by_profile,
        "plugin_faults": [merged_faults[k] for k in sorted(merged_faults)],
        "resource_limit_docs": len(resource_limit_doc_indices),
        "hybrid_gave_up_count": int(total_hybrid_gave_up),
        "hybrid_gave_up_count_by_profile": hybrid_gave_up_by_profile,
        "engine_diagnostics": primary_engine_diagnostics,
        "engine_diagnostics_by_profile": engine_diagnostics_by_profile,
        "active_engine_backends": sorted_backend_ids,
    }

    return _finalize_boundary1_report(
        records,
        evaluate_doc_fn=lambda idx, rec, redactor, acc, score_fh: _evaluate_precomputed_document(
            rec,
            idx=idx,
            profile_findings=per_doc_findings[idx],
            profile_non_surviving=per_doc_non_surviving[idx],
            allow_restricted=allow_restricted,
            registry_sources=registry_sources,
            eff_label_groups=eff_label_groups,
            redactor=redactor,
            acc=acc,
            max_diagnostic_items=max_diagnostic_items,
            score_fh=score_fh,
        ),
        pack_paths=pack_paths,
        bootstrap_b=bootstrap_b,
        seed=seed,
        scores_out_path=scores_out_path,
        repo_root=repo_root,
        angryscan_root=angryscan_root,
        registry_path=registry_path,
        plan_detector_count=None,
        chunk_fallback_events=chunk_fallback_count,
        telemetry=telemetry,
    )


def format_text_report(report: dict[str, Any]) -> str:
    """Format Boundary 1 report with Headline Score prominently first."""
    lines: list[str] = [
        f"Boundary 1 Headline Score (tier={report['provenance_tier']}, eval_only={report['eval_only']}, "
        f"splits={report['splits_evaluated']}, docs={report['docs_evaluated']}, "
        f"plan_detectors={report['plan_detector_count']})",
    ]
    profiles = report["headline"]["profiles"]
    for prof_name in ("balanced", "high_recall"):
        p = profiles[prof_name]
        ex_m = p["exact"]["micro"]
        ov_m = p["overlap"]["micro"]
        nz = p["noise"]
        lines.append(
            f"  [{prof_name}] Exact Micro: TP={ex_m['tp']} FP={ex_m['fp']} FN={ex_m['fn']} "
            f"P={ex_m['precision']:.4f} R={ex_m['recall']:.4f} F1={ex_m['f1']:.4f} | "
            f"Macro_all F1={p['exact']['macro_all']['f1']} Macro_sup F1={p['exact']['macro_supported']['f1']}"
        )
        lines.append(
            f"  [{prof_name}] Overlap(>=0.5) Micro: TP={ov_m['tp']} FP={ov_m['fp']} FN={ov_m['fn']} "
            f"P={ov_m['precision']:.4f} R={ov_m['recall']:.4f} F1={ov_m['f1']:.4f}"
        )
        lines.append(
            f"  [{prof_name}] Noise: FP/MiB={nz['fp_per_mib']} FP/1000docs={nz['fp_per_1000_docs']} "
            f"CleanDocFPRate={nz['clean_doc_fp_rate']}"
        )
    diag = report["diagnostics"]
    sub_parts = []
    for sub_key, sub_prof in sorted((diag.get("by_sub_stratum") or {}).items()):
        bal_sub = sub_prof.get("balanced", {}).get("exact", {}).get("micro")
        if isinstance(bal_sub, dict):
            sub_parts.append(f"{sub_key}:R={bal_sub.get('recall', 0.0):.4f}(n={bal_sub.get('support', 0)})")
    sub_suffix = f", sub_stratum=[{'; '.join(sub_parts)}]" if sub_parts else ""
    lines.append(
        f"Diagnostics: artifact_invalid_excluded={diag['artifact_valid_only']['excluded_invalid_spans_count']}, "
        f"out_of_schema={diag['out_of_schema_candidates']['total_count']}, "
        f"suppressed_by_oos={diag['suppressed_by_out_of_schema']['total_count']}, "
        f"B_hr={diag['b_hr_summary']['total_count']}, "
        f"chunk_fallbacks={diag['chunk_fallback_events']}{sub_suffix}"
    )
    tel = report.get("telemetry")
    if isinstance(tel, dict):
        extra_parts: list[str] = []
        if "hybrid_gave_up_count" in tel:
            extra_parts.append(f"hybrid_gave_up_count={tel.get('hybrid_gave_up_count')}")
        if "active_engine_backends" in tel:
            extra_parts.append(f"active_engine_backends={tel.get('active_engine_backends')}")
        extra_suffix = f", {', '.join(extra_parts)}" if extra_parts else ""
        lines.append(
            f"Telemetry ({tel.get('backend')}): peak_rss_mib={tel.get('peak_rss_mib')}, "
            f"delta_ml_rss_mib={tel.get('delta_ml_rss_mib')}, "
            f"throughput_mib_per_s={tel.get('throughput_mib_per_s')}, "
            f"docs_per_s={tel.get('docs_per_s')}, "
            f"plugin_faults={len(tel.get('plugin_faults') or [])}{extra_suffix}"
        )
    return "\n".join(lines)


def _resolve_default_lib() -> Path:
    for cand in DEFAULT_LIB_CANDIDATES:
        if cand.is_file():
            return cand
    return DEFAULT_LIB_CANDIDATES[0]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Evaluate Boundary 1 real/hosted JSONL corpora via libangryscan.so C-ABI."
    )
    parser.add_argument(
        "--input",
        type=Path,
        action="append",
        default=[],
        help="Input JSONL file or directory of *.jsonl files (repeatable).",
    )
    parser.add_argument(
        "--local-corpus",
        type=Path,
        default=None,
        help="Local Tier C BYOD corpus path (offline read-only, eval_only=true).",
    )
    parser.add_argument(
        "--splits",
        nargs="+",
        default=None,
        help="Optional split filter (e.g. train dev holdout).",
    )
    parser.add_argument(
        "--lib",
        type=Path,
        default=_resolve_default_lib(),
        help="Path to libangryscan.so shared library (default pure-Rust ctypes mode).",
    )
    parser.add_argument(
        "--eval-text-bin",
        "--angryscan-bin",
        dest="eval_text_bin",
        type=Path,
        default=None,
        help="Path to angryscan CLI binary for `eval-text` mode (auto-detected when --plugin-dir or --no-analyzers is used).",
    )
    parser.add_argument(
        "--plugin-dir",
        type=Path,
        action="append",
        default=[],
        help="Unpacked analyzer plugin module directory (or parent dir) for `angryscan eval-text` (repeatable).",
    )
    parser.add_argument(
        "--plugin-pubkey",
        type=str,
        action="append",
        default=[],
        help="Ed25519 verifying key (64-hex, .pub file, or directory) for analyzer plugins (repeatable).",
    )
    parser.add_argument(
        "--plugin-config",
        type=str,
        action="append",
        default=[],
        help="Per-plugin JSON config override `<plugin_id>=<json>` passed to `angryscan eval-text` (repeatable).",
    )
    parser.add_argument(
        "--no-analyzers",
        action="store_true",
        help="Run via `angryscan eval-text --no-analyzers` without loading analyzer plugins (parity gate & baseline RSS).",
    )
    parser.add_argument(
        "--no-engines",
        action="store_true",
        help="Run via `angryscan eval-text --no-engines` forcing pure-Rust regex engine.",
    )
    parser.add_argument(
        "--require-engine",
        type=str,
        default=None,
        help="Fail unless engine backend `<backend_id>` is active with compact_fallback_active=false, fallback_rule_count=0, and balanced hybrid_gave_up_count=0.",
    )
    parser.add_argument(
        "--check-parity-against",
        type=Path,
        default=None,
        help="Path to reference Boundary 1 JSON report; enforces strict zero-diff parity and exits with code 1 on mismatch.",
    )
    proc_mode_group = parser.add_mutually_exclusive_group()
    proc_mode_group.add_argument(
        "--separate-profile-processes",
        action="store_true",
        help="Run Balanced and HighRecall in separate `angryscan eval-text` processes (enabled automatically in eval-text mode).",
    )
    proc_mode_group.add_argument(
        "--single-profile-process",
        action="store_true",
        help="Use a single `angryscan eval-text --profile both` process instead of separate per-profile processes.",
    )
    parser.add_argument(
        "--baseline-rss-mib",
        type=float,
        default=None,
        help="Optional `--no-analyzers` baseline peak RSS (MiB) for computing `delta_ml_rss_mib`.",
    )
    parser.add_argument(
        "--packs",
        type=Path,
        action="extend",
        nargs="+",
        default=None,
        help=f"Pack directory or .adspack file(s) (default: {DEFAULT_PACKS_PATH}).",
    )
    parser.add_argument(
        "--pubkey",
        type=Path,
        action="append",
        default=None,
        help=f"Ed25519 .pub key file or directory (default: {DEFAULT_PUBKEY_PATH}).",
    )
    parser.add_argument(
        "--max-scratch-bytes",
        type=int,
        default=DEFAULT_SCRATCH_MAX_BYTES,
        help=f"Scratch budget passed to ads_scratch_new (default: {DEFAULT_SCRATCH_MAX_BYTES}).",
    )
    parser.add_argument(
        "--chunk-bytes",
        type=int,
        default=DEFAULT_FALLBACK_CHUNK_BYTES,
        help=f"Fallback chunk size on ADS_ERR_RESOURCE_LIMIT (default: {DEFAULT_FALLBACK_CHUNK_BYTES}).",
    )
    parser.add_argument(
        "--overlap-bytes",
        type=int,
        default=DEFAULT_FALLBACK_OVERLAP_BYTES,
        help=f"Fallback overlap size in bytes (default: {DEFAULT_FALLBACK_OVERLAP_BYTES}).",
    )
    parser.add_argument(
        "--bootstrap-b",
        type=int,
        default=DEFAULT_BOOTSTRAP_B,
        help=f"Cluster block-bootstrap iterations B >= 1000 (default: {DEFAULT_BOOTSTRAP_B}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic bootstrap PRNG seed (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--max-diagnostic-items",
        type=int,
        default=DEFAULT_MAX_DIAGNOSTIC_ITEMS,
        help=f"Max sample entries stored in diagnostic items lists; -1 for unlimited (default: {DEFAULT_MAX_DIAGNOSTIC_ITEMS}).",
    )
    parser.add_argument(
        "--allow-restricted",
        action="store_true",
        help="Allow Tier B restricted corpora (always marked eval_only=true).",
    )
    parser.add_argument(
        "--include-raw-values",
        action="store_true",
        help="Strictly forbidden on Tier A/B/C (fails immediately if passed).",
    )
    parser.add_argument(
        "--scores",
        type=Path,
        default=None,
        help="Optional output path for per-finding JSONL scores (for tools/calibrate_llr.py).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional output path for JSON evaluation report.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Stdout output format (default: text).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.include_raw_values:
            raise PrivacyPolicyError(
                "--include-raw-values is strictly forbidden on Tier A/B/C Boundary 1 evaluation"
            )
        if args.bootstrap_b < 1000:
            raise ValueError(f"--bootstrap-b must be >= 1000, got {args.bootstrap_b}")
        if args.local_corpus is not None and args.input:
            raise ValueError("Pass either --input or --local-corpus, not both")
        if args.local_corpus is None and not args.input:
            raise ValueError("One of --input or --local-corpus is required")

        if args.local_corpus is not None:
            records = load_boundary1_records([args.local_corpus], local_corpus=True)
        else:
            parsed_splits = (
                [tok.strip() for raw in args.splits for tok in raw.split(",") if tok.strip()]
                if args.splits
                else None
            )
            records = load_boundary1_records(args.input, splits_filter=parsed_splits, local_corpus=False)

        pack_inputs = args.packs if args.packs else [DEFAULT_PACKS_PATH]
        default_pubkeys = [
            p
            for p in (DEFAULT_PACKS_PATH / "ci.pub", DEFAULT_PACKS_PATH / "dev.pub")
            if p.exists()
        ]
        pubkey_inputs = args.pubkey if args.pubkey else default_pubkeys
        resolved_packs = resolve_pack_files(pack_inputs)

        use_eval_text = bool(
            args.plugin_dir
            or args.no_analyzers
            or args.no_engines
            or args.require_engine is not None
            or args.plugin_config
            or args.eval_text_bin is not None
            or args.separate_profile_processes
            or args.single_profile_process
        )

        if use_eval_text:
            packs_dir = _resolve_eval_text_packs_dir(pack_inputs)
            angryscan_bin = args.eval_text_bin if args.eval_text_bin is not None else _resolve_default_bin()
            sep_procs = not args.single_profile_process
            report = evaluate_boundary1_eval_text(
                records,
                angryscan_bin=angryscan_bin,
                packs_dir=packs_dir,
                pack_paths=resolved_packs,
                pubkeys=pubkey_inputs,
                plugin_dirs=args.plugin_dir,
                plugin_pubkeys=args.plugin_pubkey,
                plugin_configs=args.plugin_config,
                no_analyzers=args.no_analyzers,
                no_engines=args.no_engines,
                require_engine=args.require_engine,
                separate_profile_processes=sep_procs,
                baseline_rss_mib=args.baseline_rss_mib,
                max_scratch_bytes=args.max_scratch_bytes,
                allow_restricted=args.allow_restricted,
                include_raw_values=args.include_raw_values,
                bootstrap_b=args.bootstrap_b,
                seed=args.seed,
                max_diagnostic_items=args.max_diagnostic_items,
                scores_out_path=args.scores,
            )
        else:
            with AngryscanCapi(
                lib_path=args.lib,
                pack_paths=resolved_packs,
                pubkey_paths=pubkey_inputs,
                max_scratch_bytes=args.max_scratch_bytes,
                fallback_chunk_bytes=args.chunk_bytes,
                fallback_overlap_bytes=args.overlap_bytes,
            ) as engine:
                report = evaluate_boundary1(
                    engine,
                    records,
                    pack_paths=resolved_packs,
                    allow_restricted=args.allow_restricted,
                    include_raw_values=args.include_raw_values,
                    bootstrap_b=args.bootstrap_b,
                    seed=args.seed,
                    max_diagnostic_items=args.max_diagnostic_items,
                    scores_out_path=args.scores,
                )

        parity_failed = False
        if args.check_parity_against is not None:
            ref_report = json.loads(args.check_parity_against.read_text(encoding="utf-8"))
            if not isinstance(ref_report, dict):
                raise ValueError(f"Expected JSON object in reference report: {args.check_parity_against}")
            parity_result = compare_boundary1_parity(ref_report, report)
            report.setdefault("diagnostics", {})["parity_check"] = parity_result
            if not parity_result["passed"]:
                parity_failed = True
    except PrivacyPolicyError as exc:
        print(f"privacy error: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError, OSError, AngryscanCapiError, EvalTextError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if parity_failed:
        pc = report["diagnostics"]["parity_check"]
        print(
            f"parity check failed: {pc['diff_count']} difference(s) against {args.check_parity_against}",
            file=sys.stderr,
        )
        return 1

    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_text_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
