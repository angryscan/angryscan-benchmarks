#!/usr/bin/env python3
"""Three-tier dataset registry validator, firewall, and fetch CLI (pure Python 3 stdlib core)."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import importlib.machinery
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

try:
    from .adapters import (
        CREDDATA_PERMISSIVE_LICENSES,
        parse_ru_opendata_passport,
    )
except ImportError:
    from adapters import (  # type: ignore[no-redef]
        CREDDATA_PERMISSIVE_LICENSES,
        parse_ru_opendata_passport,
    )

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REGISTRY_PATH = REPO_ROOT / "datasets" / "registry.toml"
DEFAULT_CACHE_DIR = REPO_ROOT / ".cache"

VALID_TIERS: frozenset[str] = frozenset({"tier_a", "tier_b", "tier_c"})
VALID_FETCH_KINDS: frozenset[str] = frozenset(
    {
        "http_download",
        "github_tarball",
        "github_tarball_bundle",
        "hf_dataset",
        "hf_file",
        "ru_opendata_xml_passport",
        "portal_discovery",
        "manual_snapshot",
        "manual_restricted",
        "local_path",
    }
)

REQUIRED_TIER_A_IDS: frozenset[str] = frozenset(
    {
        "tab",
        "nerel",
        "factrueval_2016",
        "creddata",
        "gleif",
        "ffiec_nic",
        "cms_nppes",
        "fdic",
        "irs_eo_bmf",
        "sec_edgar",
        "ofac_sdn",
        "fns_opendata_ul",
        "cbr_bik_ed807",
        "rosobrnadzor_fbdrl",
        "doclaynet",
        "cuad",
        "spamassassin",
        "geonames",
        "code_search_net_mit",
        "oss_tarballs",
        "hivetrace_pii_bench",
    }
)
REQUIRED_TIER_B_IDS: frozenset[str] = frozenset(
    {
        "secretbench",
        "fpsecretbench",
        "bigcode_pii",
        "the_stack_smol",
        "loghub",
        "cluener2020",
        "rurebus",
        "wikipedia",
    }
)
REQUIRED_TIER_C_IDS: frozenset[str] = frozenset({"local_corpus"})

REQUIRED_REJECTED_PATTERNS: frozenset[str] = frozenset(
    {
        "ai4privacy",
        "gretel-pii",
        "nemotron-pii",
        "redmadrobot/pii_benchmark",
        "wolframko/russian-pii-66k",
        "redacbench",
        "enron",
        "kaggle",
    }
)

RU_OPENDATA_SOURCE_IDS: frozenset[str] = frozenset(
    {"fns_opendata_ul", "cbr_bik_ed807", "rosobrnadzor_fbdrl"}
)
RU_XML_PASSPORT_SOURCE_IDS: frozenset[str] = frozenset(
    {"fns_opendata_ul", "rosobrnadzor_fbdrl"}
)
MANDATORY_EVAL_ONLY_TIER_A_IDS: frozenset[str] = frozenset(
    {
        "factrueval_2016",
        "fns_opendata_ul",
        "cbr_bik_ed807",
        "rosobrnadzor_fbdrl",
        "doclaynet",
        "cuad",
        "spamassassin",
        "geonames",
        "code_search_net_mit",
        "oss_tarballs",
        "hivetrace_pii_bench",
    }
)
REQUIRED_OSS_OUT_OF_SCHEMA: frozenset[str] = frozenset(
    {"pii.email", "auth.*", "it.hash.*", "net.*", "secret.*"}
)
PERMISSIVE_TARBALL_TOKENS: frozenset[str] = frozenset(
    {"MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "MIT OR Apache-2.0"}
)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ID_RE = re.compile(r"^[a-z0-9_]+$")
_TARBALL_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_TARBALL_COMMIT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_HF_DATASETS_CACHE: tuple[str | None, dict[str, Any]] | None = None


class RegistryValidationError(ValueError):
    """Raised when datasets/registry.toml violates schema or firewall invariants."""


class SecurityPolicyError(PermissionError):
    """Raised on security policy violations (trust_remote_code, TLS bypass, missing User-Agent, unsafe cache)."""


class RestrictedTierError(PermissionError):
    """Raised when attempting to access Tier B sources without --allow-restricted."""


@dataclass
class RegistryValidationResult:
    """Summary of validating datasets/registry.toml."""

    ok: bool
    source_count: int
    tier_counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


class SecRateLimiter:
    """Simple strict rate limiter enforcing SEC EDGAR's <= 10 req/s policy."""

    def __init__(
        self,
        max_rps: float = 10.0,
        *,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        if max_rps <= 0.0 or max_rps > 10.0:
            raise ValueError(f"SEC EDGAR rate_limit_rps must be in (0, 10], got {max_rps!r}")
        self.max_rps = float(max_rps)
        self.min_interval = 1.0 / self.max_rps
        self._clock = clock or time.monotonic
        self._sleeper = sleeper or time.sleep
        self._last_request_ts: float | None = None

    def acquire(self) -> float:
        """Wait if needed to respect `max_rps`, returning sleep duration in seconds."""
        now = self._clock()
        slept = 0.0
        if self._last_request_ts is not None:
            elapsed = now - self._last_request_ts
            if elapsed < self.min_interval:
                slept = self.min_interval - elapsed
                self._sleeper(slept)
                now = self._clock()
        self._last_request_ts = now
        return slept


def enforce_no_trust_remote_code(trust_remote_code: bool) -> None:
    """Hard ban on trust_remote_code=True across registry, CLI, and HuggingFace loader."""
    if trust_remote_code:
        raise SecurityPolicyError(
            "trust_remote_code=True is strictly forbidden by angryscan-benchmarks security policy."
        )


def validate_sec_user_agent(user_agent: str | None) -> str:
    """Validate that SEC EDGAR requests supply a non-empty User-Agent header."""
    if not isinstance(user_agent, str) or not user_agent.strip():
        raise SecurityPolicyError(
            "SEC EDGAR requires a non-empty User-Agent (pass --sec-user-agent or set SEC_EDGAR_USER_AGENT)."
        )
    return user_agent.strip()


def _is_valid_https_url(url: Any) -> bool:
    if not isinstance(url, str):
        return False
    cleaned = url.strip()
    if not cleaned:
        return False
    parsed = urlparse(cleaned)
    return parsed.scheme.lower() == "https" and bool(parsed.netloc)


def _validate_https_url(url: Any, *, label: str = "Download URL") -> str:
    """Enforce strictly https:// URLs with non-empty host (reject file://, http://, ftp://)."""
    if not isinstance(url, str) or not url.strip():
        raise SecurityPolicyError(f"{label} must be a non-empty https:// URL, got {url!r}")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise SecurityPolicyError(
            f"{label} must use https:// (refusing scheme {parsed.scheme or 'none'!r}): {cleaned!r}"
        )
    return cleaned


def _is_safe_tarball_repo(repo: Any) -> bool:
    return (
        isinstance(repo, str)
        and bool(_TARBALL_REPO_RE.match(repo))
        and ".." not in repo
    )


def _is_safe_tarball_commit(commit: Any) -> bool:
    return (
        isinstance(commit, str)
        and bool(_TARBALL_COMMIT_RE.match(commit))
        and ".." not in commit
    )


def build_ru_ssl_context(ru_ca_bundle: Path | str | None = None) -> ssl.SSLContext:
    """Build a strict verifying SSLContext for Russian Open Data sources (never CERT_NONE)."""
    if ru_ca_bundle is not None:
        bundle_path = Path(ru_ca_bundle).expanduser().resolve()
        if not bundle_path.exists():
            raise FileNotFoundError(f"RU CA bundle not found: {bundle_path}")
        if not bundle_path.is_file():
            raise ValueError(f"RU CA bundle must be a regular file: {bundle_path}")
        ctx = ssl.create_default_context(cafile=str(bundle_path))
    else:
        ctx = ssl.create_default_context()

    if ctx.verify_mode != ssl.CERT_REQUIRED or not ctx.check_hostname:
        raise SecurityPolicyError("TLS verification must remain enabled (CERT_REQUIRED + check_hostname).")
    return ctx


def normalize_tier_arg(tier: str) -> str:
    """Normalize CLI tier argument ('a'|'b'|'c'|'tier_a'|'tier_b'|'tier_c') to canonical provenance_tier."""
    cleaned = tier.strip().lower()
    mapping = {
        "a": "tier_a",
        "tier_a": "tier_a",
        "b": "tier_b",
        "tier_b": "tier_b",
        "c": "tier_c",
        "tier_c": "tier_c",
    }
    if cleaned not in mapping:
        raise ValueError(f"Invalid tier {tier!r}; expected one of a, b, c, tier_a, tier_b, tier_c.")
    return mapping[cleaned]


def load_registry(registry_path: Path = DEFAULT_REGISTRY_PATH) -> dict[str, Any]:
    """Load and parse datasets/registry.toml via stdlib tomllib."""
    path = Path(registry_path)
    if not path.is_file():
        raise FileNotFoundError(f"Registry file not found: {path}")
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    if not isinstance(data, dict):
        raise RegistryValidationError("Registry TOML root must be a table.")
    return data


def _matches_rejected_source(entry: dict[str, Any], rejected_patterns: list[str]) -> str | None:
    haystacks = [
        str(entry.get("id", "")).lower(),
        str(entry.get("name", "")).lower(),
        str(entry.get("url", "")).lower(),
        str(entry.get("hf_dataset", "")).lower(),
    ]
    for pat in rejected_patterns:
        p = pat.lower().strip()
        if not p:
            continue
        for h in haystacks:
            if p in h:
                return pat
    return None


def validate_registry_data(data: dict[str, Any]) -> RegistryValidationResult:
    """Validate an already-parsed registry mapping against all M2.5e pin and firewall rules."""
    errors: list[str] = []
    tier_counts: dict[str, int] = {"tier_a": 0, "tier_b": 0, "tier_c": 0}

    rejected_tbl = data.get("rejected_sources")
    if not isinstance(rejected_tbl, dict):
        errors.append("Missing [rejected_sources] section.")
        rejected_patterns: list[str] = []
    else:
        raw_ids = rejected_tbl.get("ids", [])
        raw_pats = rejected_tbl.get("patterns", [])
        if not isinstance(raw_ids, list) or not isinstance(raw_pats, list):
            errors.append("[rejected_sources] 'ids' and 'patterns' must be lists.")
            rejected_patterns = []
        else:
            rejected_patterns = [str(x) for x in (*raw_ids, *raw_pats)]
            joined = " ".join(x.lower() for x in rejected_patterns)
            for req_pat in sorted(REQUIRED_REJECTED_PATTERNS):
                if req_pat not in joined:
                    errors.append(f"[rejected_sources] missing mandatory blocked pattern: {req_pat!r}")

    sources = data.get("sources")
    if not isinstance(sources, list) or not sources:
        errors.append("Registry must define a non-empty [[sources]] array.")
        return RegistryValidationResult(ok=False, source_count=0, tier_counts=tier_counts, errors=errors)

    seen_ids: set[str] = set()
    by_id: dict[str, dict[str, Any]] = {}

    for idx, src in enumerate(sources):
        if not isinstance(src, dict):
            errors.append(f"sources[{idx}] must be a table.")
            continue

        sid = src.get("id")
        if not isinstance(sid, str) or not sid or not _ID_RE.match(sid):
            errors.append(f"sources[{idx}] invalid id: {sid!r}")
            continue
        if sid in seen_ids:
            errors.append(f"Duplicate source id: {sid!r}")
            continue
        seen_ids.add(sid)
        by_id[sid] = src

        matched_rej = _matches_rejected_source(src, rejected_patterns)
        if matched_rej is not None:
            errors.append(f"Source {sid!r} matches rejected_sources pattern {matched_rej!r}.")

        if "trust_remote_code" not in src or src["trust_remote_code"] is not False:
            errors.append(f"Source {sid!r} MUST explicitly set trust_remote_code = false.")

        tier = src.get("tier")
        prov_tier = src.get("provenance_tier")
        if tier not in VALID_TIERS or prov_tier not in VALID_TIERS or tier != prov_tier:
            errors.append(f"Source {sid!r} invalid tier/provenance_tier ({tier!r} / {prov_tier!r}).")
        else:
            tier_counts[prov_tier] += 1

        if not isinstance(src.get("license"), str) or not src["license"].strip():
            errors.append(f"Source {sid!r} missing non-empty 'license'.")
        if not isinstance(src.get("eval_only"), bool):
            errors.append(f"Source {sid!r} missing boolean 'eval_only'.")
        if not isinstance(src.get("origin"), str) or not src["origin"].strip():
            errors.append(f"Source {sid!r} missing non-empty 'origin'.")
        has_locator = (
            (isinstance(src.get("url"), str) and bool(src["url"].strip()))
            or (isinstance(src.get("hf_dataset"), str) and bool(src["hf_dataset"].strip()))
        )
        if not has_locator:
            errors.append(f"Source {sid!r} must provide non-empty 'url' or 'hf_dataset'.")

        if "fetch_kind" in src and src["fetch_kind"] not in VALID_FETCH_KINDS:
            errors.append(f"Source {sid!r} has unsupported fetch_kind {src['fetch_kind']!r}.")

        if prov_tier == "tier_c":
            raw_url = src.get("url")
            if isinstance(raw_url, str) and raw_url.strip():
                parsed_url = urlparse(raw_url.strip())
                if parsed_url.scheme.lower() != "local" or not parsed_url.netloc:
                    errors.append(f"Tier C source {sid!r} URL must use local:// scheme, got {raw_url!r}.")
        else:
            raw_url = src.get("url")
            if raw_url is not None and (not isinstance(raw_url, str) or (raw_url.strip() and not _is_valid_https_url(raw_url))):
                errors.append(f"Source {sid!r} 'url' must use https:// scheme, got {raw_url!r}.")
            raw_passport_url = src.get("passport_url")
            if raw_passport_url is not None and (
                not isinstance(raw_passport_url, str)
                or (raw_passport_url.strip() and not _is_valid_https_url(raw_passport_url))
            ):
                errors.append(f"Source {sid!r} 'passport_url' must use https:// scheme, got {raw_passport_url!r}.")
            sec_urls = src.get("secondary_urls")
            if sec_urls is not None:
                if not isinstance(sec_urls, list):
                    errors.append(f"Source {sid!r} 'secondary_urls' must be a list.")
                else:
                    for su in sec_urls:
                        if not _is_valid_https_url(su):
                            errors.append(f"Source {sid!r} secondary_url must use https:// scheme, got {su!r}.")

        if not isinstance(src.get("schema_scope"), list):
            errors.append(f"Source {sid!r} must provide list 'schema_scope'.")

        pin = src.get("pin")
        if not isinstance(pin, str) or not pin.strip():
            errors.append(f"Source {sid!r} missing non-empty 'pin'.")
        if not any(k in src for k in ("commit", "sha256", "snapshot_date")):
            errors.append(f"Source {sid!r} must declare pin metadata (commit / sha256 / snapshot_date).")
        sha = src.get("sha256", "")
        if isinstance(sha, str) and sha.strip() and not _SHA256_RE.match(sha.strip()):
            errors.append(f"Source {sid!r} has invalid non-empty sha256: {sha!r}")

        # Tier-specific policies
        if prov_tier == "tier_b":
            if src.get("eval_only") is not True:
                errors.append(f"Tier B source {sid!r} must set eval_only = true.")
            if src.get("restricted") is not True:
                errors.append(f"Tier B source {sid!r} must set restricted = true.")
        elif prov_tier == "tier_c":
            if src.get("eval_only") is not True:
                errors.append(f"Tier C source {sid!r} must set eval_only = true.")
            if src.get("offline") is not True:
                errors.append(f"Tier C source {sid!r} must set offline = true.")

        if sid in MANDATORY_EVAL_ONLY_TIER_A_IDS and src.get("eval_only") is not True:
            errors.append(f"Source {sid!r} must set eval_only = true.")

    # Required source coverage checks
    for req_id in sorted(REQUIRED_TIER_A_IDS):
        if req_id not in by_id or by_id[req_id].get("provenance_tier") != "tier_a":
            errors.append(f"Missing required Tier A source: {req_id!r}")
    for req_id in sorted(REQUIRED_TIER_B_IDS):
        if req_id not in by_id or by_id[req_id].get("provenance_tier") != "tier_b":
            errors.append(f"Missing required Tier B source: {req_id!r}")
    for req_id in sorted(REQUIRED_TIER_C_IDS):
        if req_id not in by_id or by_id[req_id].get("provenance_tier") != "tier_c":
            errors.append(f"Missing required Tier C source: {req_id!r}")

    # Per-source strict invariants
    if "tab" in by_id:
        if "NO_MASK" not in by_id["tab"].get("exclude_labels", []):
            errors.append("tab must exclude 'NO_MASK' in exclude_labels.")
        if by_id["tab"].get("eval_only") is not False:
            errors.append("tab must have eval_only = false.")

    for attr_id in ("nerel", "factrueval_2016", "cuad", "geonames", *sorted(RU_OPENDATA_SOURCE_IDS)):
        if attr_id in by_id and by_id[attr_id].get("attribution_required") is not True:
            errors.append(f"Source {attr_id!r} must set attribution_required = true.")

    if "creddata" in by_id:
        allowed = set(by_id["creddata"].get("allowed_repo_licenses", []))
        if allowed != set(CREDDATA_PERMISSIVE_LICENSES):
            errors.append(
                f"creddata allowed_repo_licenses must equal {sorted(CREDDATA_PERMISSIVE_LICENSES)}, got {sorted(allowed)}"
            )
        if by_id["creddata"].get("origin") != "real_code_regex_obfuscated":
            errors.append("creddata origin must be 'real_code_regex_obfuscated'.")

    if "cms_nppes" in by_id:
        if "EIN" not in by_id["cms_nppes"].get("excluded_fields", []):
            errors.append("cms_nppes must list 'EIN' in excluded_fields.")

    if "sec_edgar" in by_id:
        sec = by_id["sec_edgar"]
        if sec.get("require_user_agent") is not True:
            errors.append("sec_edgar must set require_user_agent = true.")
        rps = sec.get("rate_limit_rps")
        if not isinstance(rps, (int, float)) or isinstance(rps, bool) or rps <= 0 or rps > 10:
            errors.append(f"sec_edgar rate_limit_rps must be in (0, 10], got {rps!r}.")

    for ru_id in sorted(RU_OPENDATA_SOURCE_IDS):
        if ru_id in by_id:
            ru = by_id[ru_id]
            if ru.get("tls_verify") is not True:
                errors.append(f"RF source {ru_id!r} must set tls_verify = true.")
            if ru.get("ru_ul_only") is not True:
                errors.append(f"RF source {ru_id!r} must set ru_ul_only = true.")
            if ru_id in RU_XML_PASSPORT_SOURCE_IDS:
                if ru.get("xml_passport_required") is not True:
                    errors.append(f"RF source {ru_id!r} must set xml_passport_required = true.")
            else:
                if ru.get("xml_passport_required") is True or ru.get("fetch_kind") == "ru_opendata_xml_passport":
                    errors.append(
                        f"RF source {ru_id!r} uses ED807/XML_bic.asp rather than 8-FZ XML passport; "
                        "do not require xml_passport_required=true or fetch_kind='ru_opendata_xml_passport'."
                    )

    if "doclaynet" in by_id:
        dl = by_id["doclaynet"]
        if dl.get("pin") != "DocLayNet_extra.zip" or dl.get("pinned_filename") != "DocLayNet_extra.zip":
            errors.append("doclaynet must strictly pin 'DocLayNet_extra.zip'.")

    if "spamassassin" in by_id and by_id["spamassassin"].get("fp_mib_excluded") is not True:
        errors.append("spamassassin must set fp_mib_excluded = true.")

    for oss_id in ("code_search_net_mit", "oss_tarballs"):
        if oss_id in by_id:
            oss = by_id[oss_id]
            if oss.get("allow_as_injection_host") is not False:
                errors.append(f"{oss_id!r} must set allow_as_injection_host = false.")
            oos = set(oss.get("out_of_schema_candidates", []))
            if not REQUIRED_OSS_OUT_OF_SCHEMA.issubset(oos):
                errors.append(f"{oss_id!r} out_of_schema_candidates missing {sorted(REQUIRED_OSS_OUT_OF_SCHEMA - oos)}")

    if "oss_tarballs" in by_id:
        tarballs = by_id["oss_tarballs"].get("tarballs", [])
        if not isinstance(tarballs, list) or not (5 <= len(tarballs) <= 10):
            errors.append("oss_tarballs must pin between 5 and 10 permissive tarballs.")
        else:
            for tidx, tb in enumerate(tarballs):
                if not isinstance(tb, dict):
                    errors.append(f"oss_tarballs.tarballs[{tidx}] must be a table.")
                    continue
                if tb.get("license") not in PERMISSIVE_TARBALL_TOKENS:
                    errors.append(f"oss_tarballs.tarballs[{tidx}] non-permissive license: {tb.get('license')!r}")
                if not _is_safe_tarball_repo(tb.get("repo")):
                    errors.append(f"oss_tarballs.tarballs[{tidx}] has invalid or unsafe repo: {tb.get('repo')!r}")
                if not _is_safe_tarball_commit(tb.get("commit")):
                    errors.append(f"oss_tarballs.tarballs[{tidx}] has invalid or unsafe commit: {tb.get('commit')!r}")
                if not _is_valid_https_url(tb.get("url")):
                    errors.append(f"oss_tarballs.tarballs[{tidx}] url must use https:// scheme: {tb.get('url')!r}")
                tb_sha = tb.get("sha256", "")
                if isinstance(tb_sha, str) and tb_sha.strip() and not _SHA256_RE.match(tb_sha.strip()):
                    errors.append(f"oss_tarballs.tarballs[{tidx}] invalid sha256: {tb_sha!r}")

    if "hivetrace_pii_bench" in by_id:
        ht = by_id["hivetrace_pii_bench"]
        if ht.get("origin") != "valid_synthetic" or ht.get("eval_only") is not True:
            errors.append("hivetrace_pii_bench must have origin='valid_synthetic' and eval_only=true.")

    return RegistryValidationResult(
        ok=len(errors) == 0,
        source_count=len(by_id),
        tier_counts=tier_counts,
        errors=errors,
    )


def validate_registry(registry_path: Path = DEFAULT_REGISTRY_PATH) -> RegistryValidationResult:
    """Load and validate registry.toml, returning RegistryValidationResult."""
    data = load_registry(registry_path)
    return validate_registry_data(data)


def index_sources(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Build a mapping source_id -> source_table after validating registry invariants."""
    res = validate_registry_data(data)
    if not res.ok:
        raise RegistryValidationError("; ".join(res.errors))
    return {src["id"]: src for src in data["sources"]}


def check_tier_b_access(source: dict[str, Any], *, allow_restricted: bool = False) -> None:
    """Block Tier B access unless --allow-restricted is explicitly set."""
    if source.get("provenance_tier") == "tier_b" and not allow_restricted:
        raise RestrictedTierError(
            f"Source {source['id']!r} belongs to Tier B (restricted: {source.get('license')}). "
            "Pass --allow-restricted to acknowledge license terms and permit read-only evaluation."
        )


def resolve_cache_target(source: dict[str, Any], cache_dir: Path = DEFAULT_CACHE_DIR) -> Path:
    """Resolve destination path strictly inside <cache_dir>/{tier_a,tier_b}/<source_id>."""
    resolved_cache = Path(cache_dir).expanduser().resolve()
    repo_root = REPO_ROOT.resolve()
    allowed_repo_cache = DEFAULT_CACHE_DIR.resolve()
    if resolved_cache == repo_root or repo_root in resolved_cache.parents:
        if resolved_cache != allowed_repo_cache and allowed_repo_cache not in resolved_cache.parents:
            raise SecurityPolicyError(
                f"Refusing to write dataset cache inside repository outside .cache/: {resolved_cache}"
            )
    tier = source["provenance_tier"]
    if tier not in {"tier_a", "tier_b"}:
        raise SecurityPolicyError(f"Source {source['id']!r} (tier={tier!r}) does not use a download cache.")
    return resolved_cache / tier / source["id"]


def _non_repo_sys_path() -> list[str]:
    repo_root = REPO_ROOT.resolve()
    filtered: list[str] = []
    for entry in sys.path:
        try:
            resolved = Path(entry or ".").resolve()
        except OSError:
            filtered.append(entry)
            continue
        if resolved == repo_root:
            continue
        filtered.append(entry)
    return filtered


def load_hf_dataset_safe(
    hf_dataset: str,
    *,
    trust_remote_code: bool = False,
    cache_dir: Path | None = None,
    **kwargs: Any,
) -> Any:
    """Lazy-import external HuggingFace `datasets` (avoiding local `datasets/` shadowing) with `trust_remote_code=False`."""
    global _HF_DATASETS_CACHE
    enforce_no_trust_remote_code(trust_remote_code)
    if kwargs.get("trust_remote_code"):
        raise SecurityPolicyError("trust_remote_code=True in kwargs is strictly forbidden.")

    call_kwargs = dict(kwargs)
    call_kwargs["trust_remote_code"] = False
    if cache_dir is not None:
        call_kwargs["cache_dir"] = str(cache_dir)

    existing = sys.modules.get("datasets")
    if existing is not None and hasattr(existing, "load_dataset"):
        return existing.load_dataset(hf_dataset, **call_kwargs)

    non_repo_paths = _non_repo_sys_path()
    spec = importlib.machinery.PathFinder.find_spec("datasets", non_repo_paths)
    if spec is None:
        raise RuntimeError(
            "Optional package 'datasets' is required for HuggingFace downloads (install optional .venv)."
        )

    saved_modules = {
        k: v for k, v in list(sys.modules.items()) if k == "datasets" or k.startswith("datasets.")
    }
    orig_sys_path = list(sys.path)
    if not saved_modules:
        # Local `datasets/` package is not loaded: keep HF `datasets` in sys.modules
        # so lazy imports on the returned dataset and repeated calls do not re-register extensions.
        try:
            sys.path[:] = non_repo_paths
            importlib.invalidate_caches()
            hf_datasets = importlib.import_module("datasets")
            if not hasattr(hf_datasets, "load_dataset"):
                raise RuntimeError(
                    "Optional package 'datasets' is required for HuggingFace downloads (install optional .venv)."
                )
            return hf_datasets.load_dataset(hf_dataset, **call_kwargs)
        finally:
            sys.path[:] = orig_sys_path

    try:
        for k in saved_modules:
            sys.modules.pop(k, None)
        sys.path[:] = non_repo_paths
        importlib.invalidate_caches()
        if _HF_DATASETS_CACHE is not None and _HF_DATASETS_CACHE[0] == spec.origin:
            sys.modules.update(_HF_DATASETS_CACHE[1])
            hf_datasets = sys.modules["datasets"]
        else:
            hf_datasets = importlib.import_module("datasets")
            if not hasattr(hf_datasets, "load_dataset"):
                raise RuntimeError(
                    "Optional package 'datasets' is required for HuggingFace downloads (install optional .venv)."
                )
        return hf_datasets.load_dataset(hf_dataset, **call_kwargs)
    finally:
        loaded_hf = {
            k: v for k, v in list(sys.modules.items()) if k == "datasets" or k.startswith("datasets.")
        }
        if loaded_hf and hasattr(loaded_hf.get("datasets"), "load_dataset"):
            _HF_DATASETS_CACHE = (spec.origin, loaded_hf)
        for k in list(sys.modules):
            if k == "datasets" or k.startswith("datasets."):
                sys.modules.pop(k, None)
        sys.modules.update(saved_modules)
        sys.path[:] = orig_sys_path


_HF_ISOLATED_SCRIPT = """
import importlib
import json
import sys
from pathlib import Path

hf_name, rev, cache_dir, repo_root_str = sys.argv[1:5]
repo_root = Path(repo_root_str).resolve()
cleaned_path = []
for entry in sys.path:
    if not entry or entry == ".":
        continue
    try:
        if Path(entry).resolve() == repo_root:
            continue
    except OSError:
        pass
    cleaned_path.append(entry)
sys.path[:] = cleaned_path
importlib.invalidate_caches()
try:
    import datasets as hf_datasets
except ImportError:
    sys.exit(42)
if not hasattr(hf_datasets, "load_dataset"):
    sys.exit(42)
kwargs = {"trust_remote_code": False, "cache_dir": cache_dir}
if rev:
    kwargs["revision"] = rev
ds = hf_datasets.load_dataset(hf_name, **kwargs)
splits = list(ds.keys()) if hasattr(ds, "keys") else []
print("__HF_RESULT__:" + json.dumps({"splits": splits}))
""".strip()


def _fetch_hf_dataset_isolated(
    hf_dataset: str,
    *,
    revision: str | None,
    cache_dir: Path,
) -> list[str]:
    """Fetch a HuggingFace dataset in an isolated Python child process without REPO_ROOT on sys.path."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["PYTHONNOUSERSITE"] = "1"
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            _HF_ISOLATED_SCRIPT,
            hf_dataset,
            revision or "",
            str(cache_dir),
            str(REPO_ROOT.resolve()),
        ],
        cwd=str(cache_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 42:
        raise RuntimeError(
            "Optional package 'datasets' is required for HuggingFace downloads (install optional .venv)."
        )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        raise RuntimeError(f"HuggingFace isolated download failed for {hf_dataset!r}: {detail}")
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("__HF_RESULT__:"):
            payload = json.loads(line.split(":", 1)[1])
            return list(payload.get("splits", []))
    raise RuntimeError(f"HuggingFace isolated download for {hf_dataset!r} produced no result payload.")


_DOWNLOAD_CHUNK_BYTES = 256 * 1024
_MAX_PASSPORT_XML_BYTES = 16 * 1024 * 1024


def _compute_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_DOWNLOAD_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _download_with_urllib(
    url: str,
    dest_path: Path,
    *,
    headers: dict[str, str] | None = None,
    ssl_context: ssl.SSLContext | None = None,
    rate_limiter: SecRateLimiter | None = None,
    expected_sha256: str = "",
    max_bytes: int | None = None,
    timeout: float = 60.0,
) -> str:
    url = _validate_https_url(url)
    if rate_limiter is not None:
        rate_limiter.acquire()
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers=headers or {})
    hasher = hashlib.sha256()
    total_bytes = 0
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest_path.parent,
            prefix=f".{dest_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_fh:
            tmp_path = Path(tmp_fh.name)
            with urllib.request.urlopen(req, context=ssl_context, timeout=timeout) as resp:
                geturl = getattr(resp, "geturl", None)
                if callable(geturl):
                    final_url = geturl()
                    if isinstance(final_url, str) and final_url.strip():
                        _validate_https_url(final_url, label="Redirected download URL")
                while True:
                    chunk = resp.read(_DOWNLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if max_bytes is not None and total_bytes > max_bytes:
                        raise ValueError(
                            f"Download from {url!r} exceeded max_bytes limit ({max_bytes} bytes)."
                        )
                    hasher.update(chunk)
                    tmp_fh.write(chunk)

        digest = hasher.hexdigest()
        expected = expected_sha256.strip()
        if expected and digest.lower() != expected.lower():
            raise SecurityPolicyError(
                f"SHA-256 mismatch for {url!r}: expected {expected}, got {digest}"
            )
        os.replace(tmp_path, dest_path)
        tmp_path = None
        return digest
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _is_ssl_verification_error(exc: BaseException) -> bool:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    if isinstance(exc, urllib.error.URLError):
        return isinstance(exc.reason, ssl.SSLCertVerificationError)
    return False


def fetch_ru_opendata_with_tls(
    source: dict[str, Any],
    *,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    ru_ca_bundle: Path | str | None = None,
    passport_url: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Fetch an RF open-data source using verified TLS (never verify=False) and XML passport parsing."""
    ctx = build_ru_ssl_context(ru_ca_bundle)
    target_dir = resolve_cache_target(source, cache_dir)
    effective_passport_url = _validate_https_url(
        passport_url or source.get("passport_url") or source.get("url"),
        label="RF open data passport URL",
    )
    if dry_run:
        return {
            "status": "dry_run_ok",
            "source_id": source["id"],
            "provenance_tier": source["provenance_tier"],
            "eval_only": source["eval_only"],
            "cache_target": str(target_dir),
            "tls_verify": True,
            "ru_ca_bundle": str(Path(ru_ca_bundle).expanduser().resolve()) if ru_ca_bundle else None,
        }

    passport_path = target_dir / "passport.xml"
    try:
        _download_with_urllib(
            effective_passport_url,
            passport_path,
            ssl_context=ctx,
            max_bytes=_MAX_PASSPORT_XML_BYTES,
        )
    except (ssl.SSLCertVerificationError, urllib.error.URLError) as exc:
        if _is_ssl_verification_error(exc):
            return {
                "status": "skipped_missing_ru_ca",
                "source_id": source["id"],
                "provenance_tier": source["provenance_tier"],
                "eval_only": source["eval_only"],
                "reason": str(exc),
                "hint": "Provide Russian Trusted Root CA bundle via --ru-ca-bundle <path>.",
            }
        raise

    passport_info = parse_ru_opendata_passport(passport_path.read_bytes())
    _validate_https_url(passport_info.data_url, label="RF open data payload URL")
    data_file = target_dir / "data_payload"
    expected_sha = str(source.get("sha256", "")).strip()
    try:
        data_sha256 = _download_with_urllib(
            passport_info.data_url,
            data_file,
            ssl_context=ctx,
            expected_sha256=expected_sha,
        )
    except (ssl.SSLCertVerificationError, urllib.error.URLError) as exc:
        if _is_ssl_verification_error(exc):
            return {
                "status": "skipped_missing_ru_ca",
                "source_id": source["id"],
                "provenance_tier": source["provenance_tier"],
                "eval_only": source["eval_only"],
                "reason": str(exc),
                "hint": "Provide Russian Trusted Root CA bundle via --ru-ca-bundle <path>.",
            }
        raise

    return {
        "status": "fetched",
        "source_id": source["id"],
        "provenance_tier": source["provenance_tier"],
        "eval_only": source["eval_only"],
        "cache_target": str(target_dir),
        "data_url": passport_info.data_url,
        "creator": passport_info.creator,
        "sha256": data_sha256,
    }


def prepare_local_corpus(local_corpus: Path | str) -> dict[str, Any]:
    """Prepare Tier C local BYOD corpus with strictly 0 network calls."""
    if not local_corpus:
        raise ValueError("--local-corpus path is required for Tier C (local_corpus).")
    resolved = Path(local_corpus).expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Local corpus path does not exist: {resolved}")
    file_count = 1 if resolved.is_file() else sum(1 for p in resolved.rglob("*") if p.is_file())
    return {
        "status": "ready_offline",
        "source_id": "local_corpus",
        "provenance_tier": "tier_c",
        "eval_only": True,
        "offline": True,
        "network_calls": 0,
        "local_corpus": str(resolved),
        "file_count": file_count,
    }


def _portal_discovery_result(
    source: dict[str, Any],
    target_dir: Path,
    *,
    instructions: str,
    tls_verify: bool | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "status": "manual_or_discovery_required",
        "source_id": source["id"],
        "provenance_tier": source["provenance_tier"],
        "eval_only": source["eval_only"],
        "fetch_kind": source.get("fetch_kind", "portal_discovery"),
        "portal_url": source["url"],
        "pin": source["pin"],
        "cache_target": str(target_dir),
        "instructions": instructions,
    }
    if tls_verify is not None:
        payload["tls_verify"] = tls_verify
    return payload


def _fetch_validated_source(
    source: dict[str, Any],
    *,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    allow_restricted: bool = False,
    trust_remote_code: bool = False,
    ru_ca_bundle: Path | str | None = None,
    ru_passport_url: str | None = None,
    local_corpus: Path | str | None = None,
    sec_user_agent: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Execute firewall-enforced fetch (or dry-run validation) on an already-validated source table."""
    source_id = source["id"]
    enforce_no_trust_remote_code(trust_remote_code)
    enforce_no_trust_remote_code(bool(source.get("trust_remote_code", False)))
    check_tier_b_access(source, allow_restricted=allow_restricted)

    if source["provenance_tier"] == "tier_c":
        if local_corpus is None:
            raise ValueError("Tier C source 'local_corpus' requires --local-corpus <path>.")
        return prepare_local_corpus(local_corpus)

    target_dir = resolve_cache_target(source, cache_dir)
    fetch_kind = source.get("fetch_kind", "http_download")

    if source_id in RU_OPENDATA_SOURCE_IDS:
        if ru_passport_url is not None:
            _validate_https_url(ru_passport_url, label="ru_passport_url")
        if dry_run:
            return fetch_ru_opendata_with_tls(
                source,
                cache_dir=cache_dir,
                ru_ca_bundle=ru_ca_bundle,
                passport_url=ru_passport_url,
                dry_run=True,
            )
        if source_id in RU_XML_PASSPORT_SOURCE_IDS:
            explicit_passport = (ru_passport_url or source.get("passport_url") or "").strip()
            if fetch_kind == "ru_opendata_xml_passport" or explicit_passport:
                return fetch_ru_opendata_with_tls(
                    source,
                    cache_dir=cache_dir,
                    ru_ca_bundle=ru_ca_bundle,
                    passport_url=explicit_passport or source["url"],
                    dry_run=False,
                )
            build_ru_ssl_context(ru_ca_bundle)
            return _portal_discovery_result(
                source,
                target_dir,
                tls_verify=True,
                instructions=(
                    f"Discover the current 8-FZ XML passport (meta.xml) at {source['url']} "
                    f"and re-run with --passport-url <https://.../meta.xml>, or place the verified UL-only payload in {target_dir}."
                ),
            )
        # cbr_bik_ed807 uses ED807 / XML_bic.asp rather than 8-FZ meta.xml
        build_ru_ssl_context(ru_ca_bundle)
        return _portal_discovery_result(
            source,
            target_dir,
            tls_verify=True,
            instructions=(
                f"CBR ED807 / XML_bic.asp is published via {source['url']} (not 8-FZ meta.xml); "
                f"download the verified ED807 archive over TLS into {target_dir}."
            ),
        )

    headers: dict[str, str] = {}
    limiter: SecRateLimiter | None = None
    if source_id == "sec_edgar":
        ua = validate_sec_user_agent(sec_user_agent or os.environ.get("SEC_EDGAR_USER_AGENT"))
        headers["User-Agent"] = ua
        limiter = SecRateLimiter(max_rps=float(source.get("rate_limit_rps", 10.0)))

    if dry_run:
        return {
            "status": "dry_run_ok",
            "source_id": source_id,
            "provenance_tier": source["provenance_tier"],
            "eval_only": source["eval_only"],
            "license": source["license"],
            "restricted_acknowledged": source["provenance_tier"] == "tier_b" and allow_restricted,
            "cache_target": str(target_dir),
            "trust_remote_code": False,
            "sec_rate_limit_rps": limiter.max_rps if limiter else None,
        }

    if fetch_kind == "manual_restricted":
        return {
            "status": "manual_restricted_required",
            "source_id": source_id,
            "provenance_tier": source["provenance_tier"],
            "eval_only": source["eval_only"],
            "cache_target": str(target_dir),
            "instructions": f"Place DPA-authorized archive into {target_dir} manually.",
        }

    if fetch_kind in {"portal_discovery", "manual_snapshot"}:
        return _portal_discovery_result(
            source,
            target_dir,
            instructions=(
                f"Portal URL {source['url']} requires snapshot discovery or manual download "
                f"(pin={source['pin']}); place the downloaded artifact into {target_dir}."
            ),
        )

    if fetch_kind == "hf_dataset":
        splits = _fetch_hf_dataset_isolated(
            source["hf_dataset"],
            revision=source.get("commit") or None,
            cache_dir=target_dir,
        )
        return {
            "status": "fetched",
            "source_id": source_id,
            "provenance_tier": source["provenance_tier"],
            "eval_only": source["eval_only"],
            "cache_target": str(target_dir),
            "splits": splits,
        }

    if fetch_kind == "hf_file":
        try:
            from huggingface_hub import hf_hub_download  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "Optional package 'huggingface_hub' is required for hf_file downloads (install optional .venv)."
            ) from exc
        local_file = hf_hub_download(
            repo_id=source["hf_dataset"],
            filename=source["pinned_filename"],
            repo_type="dataset",
            revision=source.get("commit") or None,
            cache_dir=str(target_dir),
        )
        local_path = Path(local_file)
        actual_sha = _compute_file_sha256(local_path)
        expected_sha = str(source.get("sha256", "")).strip()
        if expected_sha and actual_sha.lower() != expected_sha.lower():
            raise SecurityPolicyError(
                f"SHA-256 mismatch for {source_id!r} ({local_path.name}): expected {expected_sha}, got {actual_sha}"
            )
        return {
            "status": "fetched",
            "source_id": source_id,
            "provenance_tier": source["provenance_tier"],
            "eval_only": source["eval_only"],
            "cache_target": str(target_dir),
            "file": str(local_file),
            "sha256": actual_sha,
        }

    if fetch_kind == "github_tarball_bundle":
        fetched_tarballs = []
        ctx = ssl.create_default_context()
        resolved_target = target_dir.resolve()
        for tb in source.get("tarballs", []):
            repo = tb.get("repo")
            commit = tb.get("commit")
            if not _is_safe_tarball_repo(repo) or not _is_safe_tarball_commit(commit):
                raise SecurityPolicyError(f"Unsafe tarball repo/commit metadata: repo={repo!r}, commit={commit!r}")
            repo_slug = repo.replace("/", "__")
            dest = (target_dir / f"{repo_slug}-{commit}.tar.gz").resolve()
            if not dest.is_relative_to(resolved_target):
                raise SecurityPolicyError(f"Tarball destination escapes cache target: {dest}")
            expected_sha = str(tb.get("sha256", "")).strip()
            digest = _download_with_urllib(
                tb["url"],
                dest,
                headers=headers,
                ssl_context=ctx,
                expected_sha256=expected_sha,
            )
            fetched_tarballs.append({"repo": repo, "sha256": digest, "path": str(dest)})
        return {
            "status": "fetched",
            "source_id": source_id,
            "provenance_tier": source["provenance_tier"],
            "eval_only": source["eval_only"],
            "cache_target": str(target_dir),
            "tarballs": fetched_tarballs,
        }

    if fetch_kind not in {"github_tarball", "http_download"}:
        raise ValueError(f"Unsupported fetch_kind {fetch_kind!r} for source {source_id!r}.")

    url = source["url"]
    if fetch_kind == "github_tarball" and "github.com" in url and not url.endswith(".tar.gz"):
        ref = source.get("commit") or "main"
        url = f"{url.rstrip('/')}/archive/{ref}.tar.gz"

    urls = [url]
    for sec_url in source.get("secondary_urls", []):
        if isinstance(sec_url, str) and sec_url.strip():
            urls.append(sec_url.strip())

    ctx = ssl.create_default_context()
    expected_sha = str(source.get("sha256", "")).strip()
    downloaded_files: list[dict[str, str]] = []
    for idx, item_url in enumerate(urls):
        if len(urls) == 1:
            dest = target_dir / f"{source_id}.payload"
        else:
            url_name = Path(item_url.split("?", 1)[0]).name or f"{source_id}_{idx}.payload"
            dest = target_dir / url_name
        digest = _download_with_urllib(
            item_url,
            dest,
            headers=headers,
            ssl_context=ctx,
            rate_limiter=limiter,
            expected_sha256=expected_sha if idx == 0 else "",
        )
        downloaded_files.append({"url": item_url, "sha256": digest, "path": str(dest)})

    res_payload: dict[str, Any] = {
        "status": "fetched",
        "source_id": source_id,
        "provenance_tier": source["provenance_tier"],
        "eval_only": source["eval_only"],
        "cache_target": str(target_dir),
        "sha256": downloaded_files[0]["sha256"],
        "path": downloaded_files[0]["path"],
    }
    if len(downloaded_files) > 1:
        res_payload["files"] = downloaded_files
    return res_payload


def fetch_source(
    source_id: str,
    *,
    registry_path: Path = DEFAULT_REGISTRY_PATH,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    allow_restricted: bool = False,
    trust_remote_code: bool = False,
    ru_ca_bundle: Path | str | None = None,
    ru_passport_url: str | None = None,
    local_corpus: Path | str | None = None,
    sec_user_agent: str | None = None,
    dry_run: bool = False,
    _validated_source: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate firewall policies and fetch (or dry-run validate) a single dataset source."""
    enforce_no_trust_remote_code(trust_remote_code)
    if _validated_source is None:
        data = load_registry(registry_path)
        sources = index_sources(data)
        if source_id not in sources:
            raise KeyError(f"Unknown source id: {source_id!r}")
        source = sources[source_id]
    else:
        source = _validated_source

    return _fetch_validated_source(
        source,
        cache_dir=cache_dir,
        allow_restricted=allow_restricted,
        trust_remote_code=trust_remote_code,
        ru_ca_bundle=ru_ca_bundle,
        ru_passport_url=ru_passport_url,
        local_corpus=local_corpus,
        sec_user_agent=sec_user_agent,
        dry_run=dry_run,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Three-tier dataset pin registry validator and firewall-enforced fetcher."
    )
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY_PATH,
        help="Path to datasets/registry.toml.",
    )
    parser.add_argument(
        "--validate-registry",
        action="store_true",
        help="Validate registry.toml pins, licenses, rejected sources, and trust_remote_code=false.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all registered sources grouped by provenance tier.",
    )
    parser.add_argument(
        "--source",
        action="append",
        dest="sources",
        default=[],
        help="Dataset source id to fetch/prepare (repeatable).",
    )
    parser.add_argument(
        "--tier",
        type=str,
        default=None,
        help="Select all sources in tier (a|b|c or tier_a|tier_b|tier_c).",
    )
    parser.add_argument(
        "--allow-restricted",
        action="store_true",
        help="Acknowledge restricted license terms and allow Tier B sources.",
    )
    parser.add_argument(
        "--trust-remote-code",
        action="store_true",
        help="FORBIDDEN flag; passing it immediately aborts with non-zero status.",
    )
    parser.add_argument(
        "--ru-ca-bundle",
        type=Path,
        default=None,
        help="Path to Russian Trusted Root CA PEM bundle for RF open-data TLS verification.",
    )
    parser.add_argument(
        "--passport-url",
        type=str,
        default=None,
        help="Explicit https:// URL to 8-FZ XML passport (meta.xml) for RF open-data sources.",
    )
    parser.add_argument(
        "--local-corpus",
        type=Path,
        default=None,
        help="Path to local BYOD corpus for Tier C (0 network calls).",
    )
    parser.add_argument(
        "--sec-user-agent",
        type=str,
        default=None,
        help="Mandatory User-Agent header for SEC EDGAR (<= 10 req/s).",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=DEFAULT_CACHE_DIR,
        help="Local cache root directory (default: .cache/).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate firewall, TLS/CA, User-Agent, and cache target without network I/O.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        enforce_no_trust_remote_code(args.trust_remote_code)
    except SecurityPolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.validate_registry:
        try:
            res = validate_registry(args.registry)
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": res.ok,
                        "source_count": res.source_count,
                        "tier_counts": res.tier_counts,
                        "errors": res.errors,
                    },
                    indent=2,
                )
            )
        else:
            if res.ok:
                print(
                    f"Registry OK: {res.source_count} sources "
                    f"(tier_a={res.tier_counts['tier_a']}, tier_b={res.tier_counts['tier_b']}, tier_c={res.tier_counts['tier_c']})."
                )
            else:
                for err in res.errors:
                    print(f"ERROR: {err}", file=sys.stderr)
        return 0 if res.ok else 2

    try:
        data = load_registry(args.registry)
        sources_map = index_sources(data)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.list:
        if args.json:
            payload = [
                {
                    "id": s["id"],
                    "provenance_tier": s["provenance_tier"],
                    "license": s["license"],
                    "eval_only": s["eval_only"],
                    "pin": s["pin"],
                }
                for s in data["sources"]
            ]
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            for s in data["sources"]:
                flags = []
                if s.get("eval_only"):
                    flags.append("eval_only")
                if s.get("restricted"):
                    flags.append("restricted")
                if s.get("offline"):
                    flags.append("offline")
                flag_str = ",".join(flags) if flags else "train_ok"
                print(f"{s['provenance_tier']:6s}  {s['id']:22s}  [{flag_str}]  pin={s['pin']}  ({s['license']})")
        return 0

    selected_ids: list[str] = list(args.sources)
    if args.tier is not None:
        try:
            norm_tier = normalize_tier_arg(args.tier)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if norm_tier == "tier_b" and not args.allow_restricted:
            print(
                "ERROR: Tier B sources are restricted. Pass --allow-restricted to acknowledge license terms.",
                file=sys.stderr,
            )
            return 2
        for s in data["sources"]:
            if s["provenance_tier"] == norm_tier and s["id"] not in selected_ids:
                selected_ids.append(s["id"])

    if not selected_ids:
        if args.local_corpus is not None:
            selected_ids = ["local_corpus"]
        else:
            parser.print_help()
            return 0

    # Pre-flight policy validation for all selected sources before any network or disk side effects
    for sid in selected_ids:
        try:
            if sid not in sources_map:
                raise KeyError(f"Unknown source id: {sid!r}")
            src = sources_map[sid]
            enforce_no_trust_remote_code(bool(src.get("trust_remote_code", False)))
            check_tier_b_access(src, allow_restricted=args.allow_restricted)
            if src["provenance_tier"] == "tier_c":
                if args.local_corpus is None:
                    raise ValueError("Tier C source 'local_corpus' requires --local-corpus <path>.")
                prepare_local_corpus(args.local_corpus)
            else:
                resolve_cache_target(src, args.cache_dir)
                if sid in RU_OPENDATA_SOURCE_IDS:
                    build_ru_ssl_context(args.ru_ca_bundle)
                    if args.passport_url is not None:
                        _validate_https_url(args.passport_url, label="--passport-url")
                elif sid == "sec_edgar":
                    validate_sec_user_agent(args.sec_user_agent or os.environ.get("SEC_EDGAR_USER_AGENT"))
        except (
            RestrictedTierError,
            SecurityPolicyError,
            FileNotFoundError,
            KeyError,
            ValueError,
            RuntimeError,
            ssl.SSLError,
            urllib.error.URLError,
        ) as exc:
            print(f"ERROR [{sid}]: {exc}", file=sys.stderr)
            return 2

    results: list[dict[str, Any]] = []
    for sid in selected_ids:
        try:
            res_obj = fetch_source(
                sid,
                registry_path=args.registry,
                cache_dir=args.cache_dir,
                allow_restricted=args.allow_restricted,
                trust_remote_code=args.trust_remote_code,
                ru_ca_bundle=args.ru_ca_bundle,
                ru_passport_url=args.passport_url,
                local_corpus=args.local_corpus,
                sec_user_agent=args.sec_user_agent,
                dry_run=args.dry_run,
                _validated_source=sources_map[sid],
            )
            results.append(res_obj)
        except (
            RestrictedTierError,
            SecurityPolicyError,
            FileNotFoundError,
            KeyError,
            ValueError,
            RuntimeError,
            ssl.SSLError,
            urllib.error.URLError,
        ) as exc:
            print(f"ERROR [{sid}]: {exc}", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        for r in results:
            print(f"[{r['source_id']}] status={r['status']} tier={r['provenance_tier']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
