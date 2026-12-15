#!/usr/bin/env python3
"""Offline and .venv license auditor for angryscan-benchmarks (pure Python 3 stdlib)."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PYPROJECT = REPO_ROOT / "pyproject.toml"
DEFAULT_LOCKFILE = REPO_ROOT / "requirements-venv.lock"

REQUIRED_DIRECT_PACKAGES: frozenset[str] = frozenset(
    {
        "openpyxl",
        "python-docx",
        "reportlab",
        "odfpy",
        "pyarrow",
        "pillow",
        "datasets",
        "huggingface-hub",
    }
)

FORBIDDEN_PACKAGES: frozenset[str] = frozenset({"rl-renderpm", "py7zr"})
FORBIDDEN_EXTRAS: frozenset[str] = frozenset({"renderpm", "rl-renderpm", "py7zr"})
MPL_ALLOWED_PACKAGES: frozenset[str] = frozenset({"certifi", "tqdm"})
CHARDET_MIN_VERSION: tuple[int, ...] = (7, 0, 0)
PYTHON_MIN_VERSION: tuple[int, ...] = (3, 11, 0)

PERMISSIVE_LICENSE_TOKENS: frozenset[str] = frozenset(
    {
        "mit",
        "mit-cmu",
        "hpnd",
        "bsd",
        "bsd-2-clause",
        "bsd-3-clause",
        "bsd-0-clause",
        "0bsd",
        "apache-2.0",
        "isc",
        "psf-2.0",
        "unlicense",
        "cc0-1.0",
        "zlib",
    }
)

_PIN_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?==([^\s;#]+)(?:\s*;.*)?$"
)
_REQ_SPLIT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?\s*(.*)$")
_COPYLEFT_RE = re.compile(
    r"(?:^|[^a-z0-9])(a?gpl|lgpl|sspl|eupl)(?:[^a-z0-9]|v?\d|$)"
    r"|gnu\s+(?:affero\s+|lesser\s+|library\s+(?:or\s+lesser\s+)?)?general\s+public\s+license"
    r"|server\s+side\s+public\s+license"
    r"|european\s+union\s+public\s+license",
    re.IGNORECASE,
)
_MPL_RE = re.compile(r"(?:^|[^a-z0-9])mpl(?:[^a-z0-9]|[- ]?\d|$)", re.IGNORECASE)
_NON_PERMISSIVE_RE = re.compile(
    r"(?:^|[^a-z0-9])(epl|cddl|cpl|busl)(?:[^a-z0-9]|[- ]?\d|$)"
    r"|cc[- ]by[- ](?:nc|sa)"
    r"|eclipse\s+public\s+license"
    r"|common\s+development\s+and\s+distribution\s+license"
    r"|common\s+public\s+license"
    r"|business\s+source\s+license"
    r"|proprietary",
    re.IGNORECASE,
)
_PERMISSIVE_INSTALLED_RE = re.compile(
    r"(?:^|[^a-z0-9])(mit|bsd|0bsd|apache|isc|psf|unlicense|cc0|zlib|hpnd)(?:[^a-z0-9]|$)"
    r"|python\s+software\s+foundation"
    r"|public\s+domain"
    r"|historical\s+permission\s+notice",
    re.IGNORECASE,
)
_SPEC_OP_RE = re.compile(r"^(===|==|~=|!=|>=|<=|>|<)\s*([^\s,;]+)$")


@dataclass
class AuditResult:
    """Result of license policy verification."""

    violations: list[str] = field(default_factory=list)
    checked_pyproject_packages: list[str] = field(default_factory=list)
    checked_lock_packages: list[str] = field(default_factory=list)
    checked_installed_packages: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.violations

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "violation_count": len(self.violations),
            "violations": self.violations,
            "checked_pyproject_packages": self.checked_pyproject_packages,
            "checked_lock_packages": self.checked_lock_packages,
            "checked_installed_packages": self.checked_installed_packages,
        }


def normalize_package_name(name: str) -> str:
    """Normalize package names according to PEP 503."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def parse_semver_tuple(version: str) -> tuple[int, ...] | None:
    """Extract numeric version tuple (major, minor, patch, ...) for semver comparison."""
    parts: list[int] = []
    for segment in version.strip().split("."):
        match = re.match(r"^(\d+)", segment)
        if not match:
            break
        parts.append(int(match.group(1)))
    if not parts:
        return None
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _check_chardet_specifier(spec_tail: str, source: str) -> list[str]:
    """Ensure any chardet requirement in pyproject.toml strictly requires >= 7.0.0."""
    violations: list[str] = []
    spec_part = spec_tail.split(";", 1)[0].strip()
    if not spec_part:
        violations.append(
            f"{source}: unconstrained 'chardet' could install chardet < 7.0 (LGPL-2.1); require chardet >= 7.0.0 (0BSD) or use charset-normalizer"
        )
        return violations

    clauses = [c.strip() for c in spec_part.split(",") if c.strip()]
    has_min_7 = False
    for clause in clauses:
        match = _SPEC_OP_RE.match(clause)
        if not match:
            violations.append(f"{source}: unparseable chardet specifier '{clause}'")
            continue
        op, ver_str = match.groups()
        ver = parse_semver_tuple(ver_str)
        if ver is None:
            violations.append(f"{source}: unparseable chardet version '{ver_str}'")
            continue
        if op in ("==", "===", "~=", ">="):
            if ver < CHARDET_MIN_VERSION:
                violations.append(
                    f"{source}: forbidden chardet specifier '{clause}' allows < 7.0 (LGPL-2.1)"
                )
            else:
                has_min_7 = True
        elif op == ">":
            if ver < CHARDET_MIN_VERSION:
                violations.append(
                    f"{source}: forbidden chardet specifier '{clause}' allows < 7.0 (LGPL-2.1)"
                )
            else:
                has_min_7 = True
        elif op == "<":
            if ver <= CHARDET_MIN_VERSION:
                violations.append(
                    f"{source}: forbidden chardet specifier '{clause}' targets < 7.0 (LGPL-2.1)"
                )
        elif op == "<=":
            if ver < CHARDET_MIN_VERSION:
                violations.append(
                    f"{source}: forbidden chardet specifier '{clause}' targets < 7.0 (LGPL-2.1)"
                )
    if not has_min_7 and not violations:
        violations.append(
            f"{source}: chardet specifier '{spec_part}' does not enforce >= 7.0.0 (0BSD)"
        )
    return violations


def _parse_structured_comment(comment: str) -> dict[str, str]:
    """Parse 'key: value; key2: value2' metadata from a lockfile inline comment."""
    meta: dict[str, str] = {}
    for segment in comment.split(";"):
        segment = segment.strip()
        if not segment or ":" not in segment:
            continue
        key, value = segment.split(":", 1)
        meta[key.strip().lower()] = value.strip()
    return meta


def _tokenize_license_expression(license_expr: str) -> list[str]:
    """Split an SPDX-style license expression into normalized tokens."""
    cleaned = license_expr.replace("(", " ").replace(")", " ")
    raw_tokens = re.split(r"\s+(?:OR|AND)\s+|[/,;]+", cleaned, flags=re.IGNORECASE)
    tokens: list[str] = []
    for tok in raw_tokens:
        norm = tok.strip().lower()
        if norm:
            tokens.append(norm)
    return tokens


def _validate_license_value(pkg_norm: str, license_expr: str, source: str) -> list[str]:
    """Validate a declared license expression against project policy."""
    violations: list[str] = []
    if not license_expr.strip():
        violations.append(f"{source}: missing license declaration for '{pkg_norm}'")
        return violations

    if _COPYLEFT_RE.search(license_expr):
        violations.append(
            f"{source}: forbidden copyleft license '{license_expr}' on package '{pkg_norm}'"
        )

    if _MPL_RE.search(license_expr) and pkg_norm not in MPL_ALLOWED_PACKAGES:
        violations.append(
            f"{source}: MPL-2.0 is restricted strictly to {sorted(MPL_ALLOWED_PACKAGES)}, got '{license_expr}' on '{pkg_norm}'"
        )

    allowed_tokens = set(PERMISSIVE_LICENSE_TOKENS)
    if pkg_norm in MPL_ALLOWED_PACKAGES:
        allowed_tokens.add("mpl-2.0")

    tokens = _tokenize_license_expression(license_expr)
    if not tokens:
        violations.append(f"{source}: empty license expression for '{pkg_norm}'")
        return violations

    has_copyleft = bool(_COPYLEFT_RE.search(license_expr))
    for tok in tokens:
        if tok in allowed_tokens or has_copyleft:
            continue
        if _MPL_RE.search(tok) and pkg_norm not in MPL_ALLOWED_PACKAGES:
            continue
        violations.append(
            f"{source}: non-permissive or unrecognized license token '{tok}' on '{pkg_norm}' (full: '{license_expr}')"
        )

    return violations


def _parse_extras(extras_str: str | None) -> list[str]:
    if not extras_str:
        return []
    return [normalize_package_name(part) for part in extras_str.split(",") if part.strip()]


def _check_requires_python(requires_python: object) -> list[str]:
    if not isinstance(requires_python, str) or not requires_python.strip():
        return [
            f"pyproject.toml [project].requires-python must target '>=3.11', got {requires_python!r}"
        ]
    clauses = [c.strip() for c in requires_python.split(",") if c.strip()]
    has_min_311 = False
    for clause in clauses:
        match = _SPEC_OP_RE.match(clause)
        if not match:
            return [
                f"pyproject.toml [project].requires-python has unparseable clause {clause!r}"
            ]
        op, ver_str = match.groups()
        ver = parse_semver_tuple(ver_str)
        if ver is None:
            return [
                f"pyproject.toml [project].requires-python has unparseable version {ver_str!r}"
            ]
        if op in (">=", "==", "===", "~=", ">"):
            if ver < PYTHON_MIN_VERSION:
                return [
                    f"pyproject.toml [project].requires-python must target '>=3.11', got {requires_python!r}"
                ]
            has_min_311 = True
        elif op == "<" and ver <= PYTHON_MIN_VERSION:
            return [
                f"pyproject.toml [project].requires-python must target '>=3.11', got {requires_python!r}"
            ]
        elif op == "<=" and ver < PYTHON_MIN_VERSION:
            return [
                f"pyproject.toml [project].requires-python must target '>=3.11', got {requires_python!r}"
            ]
    if not has_min_311:
        return [
            f"pyproject.toml [project].requires-python must enforce >=3.11, got {requires_python!r}"
        ]
    return []


def audit_pyproject(pyproject_path: Path, result: AuditResult) -> None:
    """Validate pyproject.toml optional dependency groups and license policy."""
    if not pyproject_path.is_file():
        result.violations.append(f"pyproject.toml not found: {pyproject_path}")
        return

    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        result.violations.append(f"failed to parse {pyproject_path}: {exc}")
        return

    project = data.get("project")
    if not isinstance(project, dict):
        result.violations.append("pyproject.toml missing [project] table")
        return

    result.violations.extend(_check_requires_python(project.get("requires-python")))

    base_deps = project.get("dependencies")
    if base_deps != []:
        result.violations.append(
            f"pyproject.toml [project].dependencies must be empty ([]), got {base_deps!r}"
        )

    opt_deps = project.get("optional-dependencies")
    if not isinstance(opt_deps, dict) or not opt_deps:
        result.violations.append("pyproject.toml missing [project.optional-dependencies]")
        return

    seen_all: set[str] = set()
    seen_venv: set[str] = set()

    for group_name, entries in opt_deps.items():
        if not isinstance(entries, list):
            result.violations.append(
                f"pyproject.toml [project.optional-dependencies].{group_name} must be a list"
            )
            continue
        for raw_req in entries:
            if not isinstance(raw_req, str) or not raw_req.strip():
                result.violations.append(
                    f"pyproject.toml group '{group_name}' contains invalid entry {raw_req!r}"
                )
                continue
            req_clean = raw_req.split("#", 1)[0].strip()
            match = _REQ_SPLIT_RE.match(req_clean)
            if not match:
                result.violations.append(
                    f"pyproject.toml group '{group_name}': cannot parse requirement {raw_req!r}"
                )
                continue
            pkg_raw, extras_raw, spec_tail = match.groups()
            pkg_norm = normalize_package_name(pkg_raw)
            extras = _parse_extras(extras_raw)
            seen_all.add(pkg_norm)
            if group_name == "venv":
                seen_venv.add(pkg_norm)

            source = f"pyproject.toml[{group_name}] ({pkg_raw})"
            if pkg_norm in FORBIDDEN_PACKAGES:
                result.violations.append(
                    f"{source}: forbidden package '{pkg_norm}' is disallowed by license policy"
                )
            for extra in extras:
                if extra in FORBIDDEN_EXTRAS:
                    result.violations.append(
                        f"{source}: forbidden extra '[{extra}]' is disallowed by license policy"
                    )
            if pkg_norm == "chardet":
                result.violations.extend(_check_chardet_specifier(spec_tail, source))

    result.checked_pyproject_packages = sorted(seen_all)

    target_set = seen_venv if "venv" in opt_deps else seen_all
    missing = sorted(REQUIRED_DIRECT_PACKAGES - target_set)
    if missing:
        result.violations.append(
            f"pyproject.toml missing required permissive packages in [project.optional-dependencies].venv: {missing}"
        )

    tool_policy = (
        data.get("tool", {})
        .get("angryscan_benchmarks", {})
        .get("license_policy", {})
    )
    if not isinstance(tool_policy, dict) or not tool_policy:
        result.violations.append(
            "pyproject.toml missing [tool.angryscan_benchmarks.license_policy] metadata"
        )
        return

    forbidden_cfg = tool_policy.get("forbidden_packages")
    if not isinstance(forbidden_cfg, list) or {
        normalize_package_name(str(x)) for x in forbidden_cfg
    } != FORBIDDEN_PACKAGES:
        result.violations.append(
            f"pyproject.toml forbidden_packages must match {sorted(FORBIDDEN_PACKAGES)} (got {forbidden_cfg!r})"
        )

    chardet_min_cfg = tool_policy.get("chardet_min_version")
    if (
        not isinstance(chardet_min_cfg, str)
        or parse_semver_tuple(chardet_min_cfg) != CHARDET_MIN_VERSION
    ):
        result.violations.append(
            f"pyproject.toml chardet_min_version must be '7.0.0' (got {chardet_min_cfg!r})"
        )

    mpl_allowed_cfg = tool_policy.get("mpl2_allowed_packages")
    if not isinstance(mpl_allowed_cfg, list) or {
        normalize_package_name(str(x)) for x in mpl_allowed_cfg
    } != MPL_ALLOWED_PACKAGES:
        result.violations.append(
            f"pyproject.toml mpl2_allowed_packages must match {sorted(MPL_ALLOWED_PACKAGES)} (got {mpl_allowed_cfg!r})"
        )

    odfpy_choice = str(tool_policy.get("odfpy_selected_license", "")).strip()
    if odfpy_choice.lower() != "apache-2.0":
        result.violations.append(
            f"pyproject.toml must explicitly select 'Apache-2.0' for odfpy (got {odfpy_choice!r})"
        )

    pillow_attr = str(tool_policy.get("pillow_freetype_attribution", "")).strip()
    if "freetype" not in pillow_attr.lower():
        result.violations.append(
            "pyproject.toml must declare FreeType attribution for Pillow in pillow_freetype_attribution"
        )


def audit_lockfile(lockfile_path: Path, result: AuditResult) -> None:
    """Validate pinned packages and machine-readable license metadata in requirements-venv.lock."""
    if not lockfile_path.is_file():
        result.violations.append(f"lockfile not found: {lockfile_path}")
        return

    try:
        lines = lockfile_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        result.violations.append(f"failed to read {lockfile_path}: {exc}")
        return

    seen_packages: set[str] = set()

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        source = f"{lockfile_path.name}:{lineno}"
        if "#" in stripped:
            req_part, comment_part = stripped.split("#", 1)
            req_part = req_part.strip()
            comment_part = comment_part.strip()
        else:
            req_part = stripped
            comment_part = ""

        # Always detect forbidden package names even if unpinned or missing comments.
        name_match = _REQ_SPLIT_RE.match(req_part)
        if name_match:
            raw_name = name_match.group(1)
            early_norm = normalize_package_name(raw_name)
            if early_norm in FORBIDDEN_PACKAGES:
                result.violations.append(
                    f"{source}: forbidden package '{early_norm}' is disallowed by license policy"
                )

        pin_match = _PIN_RE.match(req_part)
        if not pin_match:
            result.violations.append(
                f"{source}: lockfile entry must use exact pin 'pkg==version', got {req_part!r}"
            )
            continue

        pkg_raw, extras_raw, version = pin_match.groups()
        pkg_norm = normalize_package_name(pkg_raw)
        for extra in _parse_extras(extras_raw):
            if extra in FORBIDDEN_EXTRAS:
                result.violations.append(
                    f"{source}: forbidden extra '[{extra}]' on '{pkg_norm}' is disallowed by license policy"
                )
            else:
                result.violations.append(
                    f"{source}: lockfile entries must pin resolved packages without extras ('[{extra}]' on '{pkg_norm}')"
                )

        if pkg_norm in seen_packages:
            result.violations.append(f"{source}: duplicate lockfile entry for '{pkg_norm}'")
            continue
        seen_packages.add(pkg_norm)

        if pkg_norm == "chardet":
            ver_tuple = parse_semver_tuple(version)
            if ver_tuple is None:
                result.violations.append(
                    f"{source}: cannot parse chardet version {version!r}"
                )
            elif ver_tuple < CHARDET_MIN_VERSION:
                result.violations.append(
                    f"{source}: forbidden chardet=={version} (< 7.0 is LGPL-2.1); require chardet >= 7.0.0 (0BSD) or charset-normalizer"
                )

        if not comment_part:
            result.violations.append(
                f"{source}: missing structured license comment ('# license: ...') for '{pkg_norm}'"
            )
            continue

        meta = _parse_structured_comment(comment_part)
        license_expr = meta.get("license", "")
        result.violations.extend(_validate_license_value(pkg_norm, license_expr, source))

        if pkg_norm == "odfpy":
            selected = meta.get("selected_license", "").strip()
            if selected.lower() != "apache-2.0" or license_expr.strip().lower() != "apache-2.0":
                result.violations.append(
                    f"{source}: odfpy must explicitly set 'license: Apache-2.0' and 'selected_license: Apache-2.0' (got license={license_expr!r}, selected_license={selected!r})"
                )

        if pkg_norm == "pillow":
            attr_text = f"{meta.get('attribution', '')} {meta.get('note', '')}".lower()
            if "freetype" not in attr_text:
                result.violations.append(
                    f"{source}: Pillow entry must include FreeType attribution in 'attribution' or 'note'"
                )

    result.checked_lock_packages = sorted(seen_packages)
    missing = sorted(REQUIRED_DIRECT_PACKAGES - seen_packages)
    if missing:
        result.violations.append(
            f"{lockfile_path.name}: missing required permissive packages: {missing}"
        )


def _extract_installed_license_texts(dist: importlib.metadata.Distribution) -> list[str]:
    """Collect license declarations from installed distribution metadata."""
    texts: list[str] = []
    meta = dist.metadata
    for key in ("License-Expression", "License"):
        val = meta.get(key)
        if val and val.strip() and val.strip().upper() != "UNKNOWN":
            texts.append(val.strip())
    for classifier in meta.get_all("Classifier") or []:
        if classifier.startswith("License ::"):
            texts.append(classifier.strip())
    return texts


def audit_installed_distributions(
    result: AuditResult,
    distributions: Iterable[importlib.metadata.Distribution] | None = None,
) -> None:
    """Validate packages installed in the active Python environment via importlib.metadata."""
    dists = list(importlib.metadata.distributions() if distributions is None else distributions)
    installed_names: set[str] = set()

    for dist in dists:
        raw_name = dist.metadata.get("Name") or ""
        if not raw_name:
            continue
        pkg_norm = normalize_package_name(raw_name)
        installed_names.add(pkg_norm)
        version = dist.version or ""
        source = f"installed ({raw_name}=={version})"

        if pkg_norm in FORBIDDEN_PACKAGES:
            result.violations.append(
                f"{source}: forbidden package '{pkg_norm}' is installed in environment"
            )

        if pkg_norm == "chardet":
            ver_tuple = parse_semver_tuple(version)
            if ver_tuple is None or ver_tuple < CHARDET_MIN_VERSION:
                result.violations.append(
                    f"{source}: forbidden chardet < 7.0 (LGPL-2.1) is installed"
                )

        license_texts = _extract_installed_license_texts(dist)
        combined = " | ".join(license_texts)

        if not license_texts:
            result.violations.append(
                f"{source}: installed package has empty or unknown license metadata"
            )
            continue

        if pkg_norm == "odfpy":
            if "apache" not in combined.lower():
                result.violations.append(
                    f"{source}: installed odfpy metadata does not confirm Apache-2.0 availability ({combined!r})"
                )
            continue

        flagged = False
        if _COPYLEFT_RE.search(combined):
            result.violations.append(
                f"{source}: installed package declares copyleft license ({combined!r})"
            )
            flagged = True

        has_mpl = bool(_MPL_RE.search(combined) or "mozilla public license" in combined.lower())
        if has_mpl:
            if pkg_norm not in MPL_ALLOWED_PACKAGES:
                result.violations.append(
                    f"{source}: installed package uses MPL outside allowlist {sorted(MPL_ALLOWED_PACKAGES)} ({combined!r})"
                )
                flagged = True
            elif re.search(r"mpl[- ]?1\.|mozilla public license\s+1\.", combined, re.IGNORECASE):
                result.violations.append(
                    f"{source}: only MPL-2.0 is allowed for {pkg_norm}, got ({combined!r})"
                )
                flagged = True

        if _NON_PERMISSIVE_RE.search(combined):
            result.violations.append(
                f"{source}: installed package declares non-permissive/weak-copyleft license ({combined!r})"
            )
            flagged = True

        if not flagged and not _PERMISSIVE_INSTALLED_RE.search(combined):
            if not (has_mpl and pkg_norm in MPL_ALLOWED_PACKAGES):
                result.violations.append(
                    f"{source}: installed package license is not in permissive allowlist ({combined!r})"
                )

    result.checked_installed_packages = sorted(installed_names)
    missing = sorted(REQUIRED_DIRECT_PACKAGES - installed_names)
    if missing:
        result.violations.append(
            f"installed environment is missing required permissive packages: {missing}"
        )


def run_audit(
    pyproject_path: Path = DEFAULT_PYPROJECT,
    lockfile_path: Path = DEFAULT_LOCKFILE,
    check_installed: bool = False,
) -> AuditResult:
    """Run offline pyproject/lockfile audit and optional installed .venv audit."""
    result = AuditResult()
    audit_pyproject(pyproject_path, result)
    audit_lockfile(lockfile_path, result)
    if check_installed:
        audit_installed_distributions(result)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit pyproject.toml, requirements-venv.lock, and optional .venv licenses."
    )
    parser.add_argument(
        "--pyproject",
        type=Path,
        default=DEFAULT_PYPROJECT,
        help="Path to pyproject.toml (default: repo root)",
    )
    parser.add_argument(
        "--lock",
        type=Path,
        default=DEFAULT_LOCKFILE,
        help="Path to requirements-venv.lock (default: repo root)",
    )
    parser.add_argument(
        "--check-installed",
        action="store_true",
        help="Also audit currently installed Python packages via importlib.metadata",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit audit report as JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    result = run_audit(
        pyproject_path=args.pyproject,
        lockfile_path=args.lock,
        check_installed=args.check_installed,
    )

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    elif result.ok:
        print(
            "OK: license audit passed "
            f"(pyproject={len(result.checked_pyproject_packages)} pkgs, "
            f"lock={len(result.checked_lock_packages)} pkgs"
            + (
                f", installed={len(result.checked_installed_packages)} pkgs"
                if args.check_installed
                else ""
            )
            + ")."
        )
    else:
        print(
            f"FAIL: license audit found {len(result.violations)} violation(s):",
            file=sys.stderr,
        )
        for violation in result.violations:
            print(f"  - {violation}", file=sys.stderr)

    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
