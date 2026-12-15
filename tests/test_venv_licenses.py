"""Unit tests for tools/check_venv_licenses.py, pyproject.toml, and requirements-venv.lock."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import check_venv_licenses  # noqa: E402

REAL_PYPROJECT = REPO_ROOT / "pyproject.toml"
REAL_LOCKFILE = REPO_ROOT / "requirements-venv.lock"


class _FakeMetadata(dict):
    def get_all(self, name: str, failobj=None):
        val = super().get(name)
        if val is None:
            return failobj
        if isinstance(val, list):
            return val
        return [val]


def _make_fake_dist(name: str, version: str, license_expr: str = "", classifiers: list[str] | None = None):
    meta = _FakeMetadata({"Name": name})
    if license_expr:
        meta["License-Expression"] = license_expr
    if classifiers:
        meta["Classifier"] = classifiers
    return SimpleNamespace(metadata=meta, version=version)


class VenvLicensesTests(unittest.TestCase):
    def _write_modified_lock(self, tmp_dir: Path, extra_lines: list[str] | None = None, transform=None) -> Path:
        text = REAL_LOCKFILE.read_text(encoding="utf-8")
        if transform is not None:
            text = transform(text)
        if extra_lines:
            text = text.rstrip("\n") + "\n" + "\n".join(extra_lines) + "\n"
        lock_path = tmp_dir / "requirements-venv.lock"
        lock_path.write_text(text, encoding="utf-8")
        return lock_path

    def _write_modified_pyproject(self, tmp_dir: Path, transform) -> Path:
        text = REAL_PYPROJECT.read_text(encoding="utf-8")
        pyproject_path = tmp_dir / "pyproject.toml"
        pyproject_path.write_text(transform(text), encoding="utf-8")
        return pyproject_path

    def test_real_pyproject_and_lockfile_pass_audit(self) -> None:
        result = check_venv_licenses.run_audit(REAL_PYPROJECT, REAL_LOCKFILE)
        self.assertTrue(result.ok, msg=f"Unexpected violations: {result.violations}")
        self.assertEqual(
            set(result.checked_pyproject_packages),
            check_venv_licenses.REQUIRED_DIRECT_PACKAGES,
        )
        self.assertTrue(
            check_venv_licenses.REQUIRED_DIRECT_PACKAGES.issubset(
                set(result.checked_lock_packages)
            )
        )

    def test_cli_succeeds_on_real_files_and_supports_json_and_help(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = check_venv_licenses.main(["--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["violation_count"], 0)

        help_buf = io.StringIO()
        with contextlib.redirect_stdout(help_buf):
            with self.assertRaises(SystemExit) as ctx:
                check_venv_licenses.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("--check-installed", help_buf.getvalue())

    def test_rejects_rl_renderpm_in_lockfile_and_pyproject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_lock = self._write_modified_lock(
                tmp_path,
                extra_lines=["rl-renderPM==4.0.3 # license: LGPL-2.1; role: transitive; note: forbidden libart_lgpl"],
            )
            res = check_venv_licenses.run_audit(REAL_PYPROJECT, bad_lock)
            self.assertFalse(res.ok)
            self.assertTrue(any("rl-renderpm" in v.lower() for v in res.violations))

            bad_pyproject = self._write_modified_pyproject(
                tmp_path,
                lambda s: s.replace('"reportlab==4.3.1",', '"reportlab==4.3.1",\n  "rl-renderPM==4.0.3",', 1),
            )
            res2 = check_venv_licenses.run_audit(bad_pyproject, REAL_LOCKFILE)
            self.assertFalse(res2.ok)
            self.assertTrue(any("rl-renderpm" in v.lower() for v in res2.violations))

    def test_rejects_py7zr_in_lockfile_and_pyproject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_lock = self._write_modified_lock(
                tmp_path,
                extra_lines=["py7zr==0.22.0 # license: LGPL-2.1-or-later; role: direct; note: forbidden"],
            )
            res = check_venv_licenses.run_audit(REAL_PYPROJECT, bad_lock)
            self.assertFalse(res.ok)
            self.assertTrue(any("py7zr" in v.lower() for v in res.violations))

            bad_pyproject = self._write_modified_pyproject(
                tmp_path,
                lambda s: s.replace('"pyarrow==19.0.1",', '"pyarrow==19.0.1",\n  "py7zr>=0.22.0",', 1),
            )
            res2 = check_venv_licenses.run_audit(bad_pyproject, REAL_LOCKFILE)
            self.assertFalse(res2.ok)
            self.assertTrue(any("py7zr" in v.lower() for v in res2.violations))

    def test_rejects_chardet_below_7_in_lockfile_and_pyproject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_lock = self._write_modified_lock(
                tmp_path,
                extra_lines=["chardet==5.2.0 # license: LGPL-2.1; role: transitive; note: legacy LGPL chardet"],
            )
            res = check_venv_licenses.run_audit(REAL_PYPROJECT, bad_lock)
            self.assertFalse(res.ok)
            self.assertTrue(any("chardet" in v.lower() and "7.0" in v for v in res.violations))

            bad_pyproject = self._write_modified_pyproject(
                tmp_path,
                lambda s: s.replace('"reportlab==4.3.1",', '"reportlab==4.3.1",\n  "chardet==5.2.0",', 1),
            )
            res2 = check_venv_licenses.run_audit(bad_pyproject, REAL_LOCKFILE)
            self.assertFalse(res2.ok)
            self.assertTrue(any("chardet" in v.lower() for v in res2.violations))

    def test_rejects_third_party_gpl_and_lgpl_packages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gpl_lock = self._write_modified_lock(
                tmp_path,
                extra_lines=["some-gpl-pkg==1.2.3 # license: GPL-3.0; role: transitive; note: test"],
            )
            res_gpl = check_venv_licenses.run_audit(REAL_PYPROJECT, gpl_lock)
            self.assertFalse(res_gpl.ok)
            self.assertTrue(any("some-gpl-pkg" in v and "gpl" in v.lower() for v in res_gpl.violations))

            lgpl_lock = self._write_modified_lock(
                tmp_path,
                extra_lines=["some-lgpl-pkg==0.9.1 # license: LGPL-2.1; role: transitive; note: test"],
            )
            res_lgpl = check_venv_licenses.run_audit(REAL_PYPROJECT, lgpl_lock)
            self.assertFalse(res_lgpl.ok)
            self.assertTrue(any("some-lgpl-pkg" in v and "lgpl" in v.lower() for v in res_lgpl.violations))

    def test_rejects_mpl2_on_disallowed_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_lock = self._write_modified_lock(
                tmp_path,
                extra_lines=["unauthorized-mpl==1.0.0 # license: MPL-2.0; role: transitive; note: not allowed"],
            )
            res = check_venv_licenses.run_audit(REAL_PYPROJECT, bad_lock)
            self.assertFalse(res.ok)
            self.assertEqual(len(res.violations), 1)
            self.assertTrue(
                any("unauthorized-mpl" in v and "mpl-2.0" in v.lower() for v in res.violations)
            )

            mpl11_certifi_lock = self._write_modified_lock(
                tmp_path,
                transform=lambda s: s.replace(
                    "certifi==2025.1.31 # license: MPL-2.0;",
                    "certifi==2025.1.31 # license: MPL-1.1;",
                ),
            )
            res_mpl11 = check_venv_licenses.run_audit(REAL_PYPROJECT, mpl11_certifi_lock)
            self.assertFalse(res_mpl11.ok)
            self.assertTrue(any("certifi" in v and "mpl-1.1" in v.lower() for v in res_mpl11.violations))

    def test_rejects_odfpy_without_explicit_apache_selection_or_with_gpl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            missing_sel_lock = self._write_modified_lock(
                tmp_path,
                transform=lambda s: s.replace(
                    "odfpy==1.4.1 # license: Apache-2.0; selected_license: Apache-2.0; dual_license: Apache-2.0 OR GPL-2.0-or-later; role: direct; note: ODF writer with explicit Apache-2.0 selection",
                    "odfpy==1.4.1 # license: Apache-2.0/GPL-2.0+; role: direct; note: dual without selection",
                ),
            )
            res = check_venv_licenses.run_audit(REAL_PYPROJECT, missing_sel_lock)
            self.assertFalse(res.ok)
            self.assertTrue(any("odfpy" in v.lower() for v in res.violations))

            gpl_odfpy_lock = self._write_modified_lock(
                tmp_path,
                transform=lambda s: s.replace(
                    "odfpy==1.4.1 # license: Apache-2.0; selected_license: Apache-2.0; dual_license: Apache-2.0 OR GPL-2.0-or-later; role: direct; note: ODF writer with explicit Apache-2.0 selection",
                    "odfpy==1.4.1 # license: GPL-2.0+; selected_license: GPL-2.0+; role: direct; note: wrong selection",
                ),
            )
            res2 = check_venv_licenses.run_audit(REAL_PYPROJECT, gpl_odfpy_lock)
            self.assertFalse(res2.ok)
            self.assertTrue(any("odfpy" in v.lower() for v in res2.violations))

            bad_pyproject = self._write_modified_pyproject(
                tmp_path,
                lambda s: s.replace('odfpy_selected_license = "Apache-2.0"', 'odfpy_selected_license = "GPL-2.0+"'),
            )
            res3 = check_venv_licenses.run_audit(bad_pyproject, REAL_LOCKFILE)
            self.assertFalse(res3.ok)
            self.assertTrue(any("odfpy" in v.lower() for v in res3.violations))

            only_missing_selected = self._write_modified_lock(
                tmp_path,
                transform=lambda s: s.replace(
                    "odfpy==1.4.1 # license: Apache-2.0; selected_license: Apache-2.0; dual_license: Apache-2.0 OR GPL-2.0-or-later; role: direct; note: ODF writer with explicit Apache-2.0 selection",
                    "odfpy==1.4.1 # license: Apache-2.0; role: direct; note: missing selected_license",
                ),
            )
            res4 = check_venv_licenses.run_audit(REAL_PYPROJECT, only_missing_selected)
            self.assertFalse(res4.ok)
            self.assertTrue(any("selected_license" in v for v in res4.violations))

    def test_rejects_pillow_without_freetype_attribution_and_cli_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_lock = self._write_modified_lock(
                tmp_path,
                transform=lambda s: s.replace(
                    "Pillow==11.1.0 # license: MIT-CMU; role: direct; attribution: FreeType (FTL); note: PNG/TIFF writer with FreeType attribution and system libfribidi check",
                    "Pillow==11.1.0 # license: MIT-CMU; role: direct; note: PNG/TIFF writer",
                ),
            )
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = check_venv_licenses.main(
                    ["--pyproject", str(REAL_PYPROJECT), "--lock", str(bad_lock)]
                )
            self.assertNotEqual(rc, 0)
            self.assertIn("FreeType", err_buf.getvalue())

    def test_allows_chardet_7_charset_normalizer_certifi_and_tqdm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            good_lock = self._write_modified_lock(
                tmp_path,
                extra_lines=[
                    "chardet==7.0.0 # license: 0BSD; role: transitive; note: permissive chardet >= 7.0",
                ],
            )
            good_pyproject = self._write_modified_pyproject(
                tmp_path,
                lambda s: s.replace(
                    '"reportlab==4.3.1",',
                    '"reportlab==4.3.1",\n  "chardet>=7.0.0",',
                    1,
                ),
            )
            res = check_venv_licenses.run_audit(good_pyproject, good_lock)
            self.assertTrue(res.ok, msg=f"Unexpected violations: {res.violations}")
            self.assertIn("chardet", res.checked_lock_packages)
            self.assertIn("charset-normalizer", res.checked_lock_packages)
            self.assertIn("certifi", res.checked_lock_packages)
            self.assertIn("tqdm", res.checked_lock_packages)

    def test_installed_distribution_audit_checks_required_and_forbidden(self) -> None:
        valid_dists = [
            _make_fake_dist("openpyxl", "3.1.5", "MIT"),
            _make_fake_dist("python-docx", "1.1.2", "MIT"),
            _make_fake_dist("reportlab", "4.3.1", "BSD-3-Clause"),
            _make_fake_dist(
                "odfpy",
                "1.4.1",
                "",
                [
                    "License :: OSI Approved :: Apache Software License",
                    "License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)",
                ],
            ),
            _make_fake_dist("pyarrow", "19.0.1", "Apache-2.0"),
            _make_fake_dist("Pillow", "11.1.0", "MIT-CMU"),
            _make_fake_dist("datasets", "3.3.2", "Apache-2.0"),
            _make_fake_dist("huggingface_hub", "0.29.3", "Apache-2.0"),
            _make_fake_dist("certifi", "2025.1.31", "MPL-2.0"),
            _make_fake_dist("tqdm", "4.67.1", "MPL-2.0 AND MIT"),
            _make_fake_dist("charset-normalizer", "3.4.1", "MIT"),
            _make_fake_dist("chardet", "7.0.0", "0BSD"),
        ]
        ok_res = check_venv_licenses.AuditResult()
        check_venv_licenses.audit_installed_distributions(ok_res, valid_dists)
        self.assertTrue(ok_res.ok, msg=f"Unexpected violations: {ok_res.violations}")

        bad_dists = valid_dists + [
            _make_fake_dist("chardet", "5.2.0", "LGPL-2.1"),
            _make_fake_dist("evil-mpl", "0.1.0", "MPL-2.0"),
            _make_fake_dist(
                "verbose-agpl",
                "1.0.0",
                "",
                ["License :: OSI Approved :: GNU Affero General Public License v3"],
            ),
            _make_fake_dist("verbose-gpl", "1.0.0", "GNU General Public License v3"),
            _make_fake_dist("verbose-lgpl", "1.0.0", "GNU Lesser General Public License"),
        ]
        bad_res = check_venv_licenses.AuditResult()
        check_venv_licenses.audit_installed_distributions(bad_res, bad_dists)
        self.assertFalse(bad_res.ok)
        self.assertTrue(any("chardet==5.2.0" in v for v in bad_res.violations))
        self.assertTrue(any("evil-mpl" in v for v in bad_res.violations))
        self.assertTrue(any("verbose-agpl" in v for v in bad_res.violations))
        self.assertTrue(any("verbose-gpl" in v for v in bad_res.violations))
        self.assertTrue(any("verbose-lgpl" in v for v in bad_res.violations))

    def test_installed_distribution_audit_rejects_empty_and_non_permissive_licenses(self) -> None:
        base_valid = [
            _make_fake_dist("openpyxl", "3.1.5", "MIT"),
            _make_fake_dist("python-docx", "1.1.2", "MIT"),
            _make_fake_dist("reportlab", "4.3.1", "BSD-3-Clause"),
            _make_fake_dist("odfpy", "1.4.1", "Apache-2.0"),
            _make_fake_dist("pyarrow", "19.0.1", "Apache-2.0"),
            _make_fake_dist("Pillow", "11.1.0", "MIT-CMU"),
            _make_fake_dist("datasets", "3.3.2", "Apache-2.0"),
            _make_fake_dist("huggingface_hub", "0.29.3", "Apache-2.0"),
        ]
        bad_cases = [
            ("empty-license-pkg", ""),
            ("unknown-license-pkg", "UNKNOWN"),
            ("epl-pkg", "EPL-2.0"),
            ("cddl-pkg", "CDDL-1.0"),
            ("cpl-pkg", "CPL-1.0"),
            ("cc-nc-pkg", "CC-BY-NC-4.0"),
            ("cc-sa-pkg", "CC-BY-SA-4.0"),
            ("busl-pkg", "BUSL-1.1"),
            ("proprietary-pkg", "Proprietary"),
            ("unrecognized-pkg", "Custom Source Available License"),
        ]
        for pkg_name, lic in bad_cases:
            res = check_venv_licenses.AuditResult()
            check_venv_licenses.audit_installed_distributions(
                res,
                base_valid + [_make_fake_dist(pkg_name, "1.0.0", lic)],
            )
            self.assertFalse(res.ok, msg=f"Expected {pkg_name} ({lic!r}) to be rejected")
            self.assertTrue(
                any(pkg_name in v for v in res.violations),
                msg=f"Expected violation mentioning {pkg_name}, got: {res.violations}",
            )

    def test_rejects_forbidden_extras_in_pyproject_and_lockfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_pyproject = self._write_modified_pyproject(
                tmp_path,
                lambda s: s.replace('"reportlab==4.3.1",', '"reportlab[renderpm]==4.3.1",', 1),
            )
            res = check_venv_licenses.run_audit(bad_pyproject, REAL_LOCKFILE)
            self.assertFalse(res.ok)
            self.assertTrue(any("renderpm" in v.lower() for v in res.violations))

            bad_lock = self._write_modified_lock(
                tmp_path,
                transform=lambda s: s.replace("reportlab==4.3.1", "reportlab[renderpm]==4.3.1"),
            )
            res2 = check_venv_licenses.run_audit(REAL_PYPROJECT, bad_lock)
            self.assertFalse(res2.ok)
            self.assertTrue(any("renderpm" in v.lower() for v in res2.violations))

    def test_chardet_specifier_edge_cases(self) -> None:
        self.assertTrue(check_venv_licenses._check_chardet_specifier(">6.999999.999999", "test"))
        self.assertTrue(check_venv_licenses._check_chardet_specifier(">=7.0.0 garbage", "test"))
        self.assertEqual(
            check_venv_licenses._check_chardet_specifier(">=7.0.0,<=7.0.0", "test"),
            [],
        )

    def test_pyproject_policy_sync_and_requires_python_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            drifted_policy = self._write_modified_pyproject(
                tmp_path,
                lambda s: s.replace('chardet_min_version = "7.0.0"', 'chardet_min_version = "5.0.0"'),
            )
            res = check_venv_licenses.run_audit(drifted_policy, REAL_LOCKFILE)
            self.assertFalse(res.ok)
            self.assertTrue(any("chardet_min_version" in v for v in res.violations))

            bad_py_lt = self._write_modified_pyproject(
                tmp_path,
                lambda s: s.replace('requires-python = ">=3.11"', 'requires-python = "<3.11"'),
            )
            res_lt = check_venv_licenses.run_audit(bad_py_lt, REAL_LOCKFILE)
            self.assertFalse(res_lt.ok)
            self.assertTrue(any("requires-python" in v for v in res_lt.violations))

            good_py_312 = self._write_modified_pyproject(
                tmp_path,
                lambda s: s.replace('requires-python = ">=3.11"', 'requires-python = ">=3.12"'),
            )
            res_312 = check_venv_licenses.run_audit(good_py_312, REAL_LOCKFILE)
            self.assertTrue(res_312.ok, msg=f"Unexpected violations: {res_312.violations}")


if __name__ == "__main__":
    unittest.main()
