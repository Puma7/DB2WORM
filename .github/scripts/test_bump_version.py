#!/usr/bin/env python3
"""Unit tests for .github/scripts/bump_version.py."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bump_version as bv  # noqa: E402


class BumpVersionTests(unittest.TestCase):
    def test_parse_and_msi_encoding(self) -> None:
        rc14 = bv.parse_version("1.0.0-rc.14")
        self.assertEqual(rc14.canonical, "1.0.0-rc.14")
        self.assertEqual(rc14.tag, "v1.0.0-rc.14")
        self.assertEqual(rc14.msi_version, "1.0.314")
        self.assertTrue(rc14.is_prerelease)

        stable = bv.parse_version("v1.0.0")
        self.assertEqual(stable.canonical, "1.0.0")
        self.assertEqual(stable.msi_version, "1.0.999")
        self.assertFalse(stable.is_prerelease)

        patch_rc = bv.parse_version("1.0.1-alpha.2")
        self.assertEqual(patch_rc.msi_version, "1.0.1102")

        with self.assertRaises(ValueError):
            bv.parse_version("1.0.0-rc.100")
        with self.assertRaises(ValueError):
            bv.parse_version("256.0.0")
        with self.assertRaises(ValueError):
            bv.parse_version("1.0.65")
        with self.assertRaises(ValueError):
            bv.parse_version("not-a-version")

    def test_compute_next_version_transitions(self) -> None:
        rc14 = bv.parse_version("1.0.0-rc.14")
        self.assertEqual(bv.compute_next_version(rc14, "rc").canonical, "1.0.0-rc.15")
        self.assertEqual(bv.compute_next_version(rc14, "stable").canonical, "1.0.0")
        self.assertEqual(bv.compute_next_version(rc14, "patch").canonical, "1.0.1")
        self.assertEqual(bv.compute_next_version(rc14, "minor").canonical, "1.1.0")
        self.assertEqual(bv.compute_next_version(rc14, "major").canonical, "2.0.0")
        self.assertEqual(
            bv.compute_next_version(rc14, "custom", "v1.0.0-rc.20").canonical,
            "1.0.0-rc.20",
        )

        stable = bv.parse_version("1.0.0")
        self.assertEqual(bv.compute_next_version(stable, "rc").canonical, "1.0.1-rc.1")
        self.assertEqual(bv.compute_next_version(stable, "patch").canonical, "1.0.1")
        with self.assertRaises(ValueError):
            bv.compute_next_version(stable, "stable")
        # Refuse downgrade or equal version in custom mode
        with self.assertRaises(ValueError):
            bv.compute_next_version(rc14, "custom", "1.0.0-rc.14")
        with self.assertRaises(ValueError):
            bv.compute_next_version(rc14, "custom", "1.0.0-beta.9")

    def test_update_cargo_toml_and_lock_and_changelog(self) -> None:
        toml_src = (
            '[workspace]\nmembers = ["crates/a", "crates/b"]\n\n'
            '[workspace.package]\nversion = "1.0.0-rc.14"\nedition = "2024"\n\n'
            '[workspace.dependencies]\nfoo = { version = "1.0.0-rc.14" }\n'
        )
        toml_out = bv.update_cargo_toml_text(toml_src, "1.0.0-rc.14", "1.0.0-rc.15")
        self.assertIn('[workspace.package]\nversion = "1.0.0-rc.15"', toml_out)
        # Dependency version outside [workspace.package] must stay untouched!
        self.assertIn('foo = { version = "1.0.0-rc.14" }', toml_out)

        lock_src = (
            '[[package]]\nname = "a"\nversion = "1.0.0-rc.14"\n\n'
            '[[package]]\nname = "b"\nversion = "1.0.0-rc.14"\n\n'
            '[[package]]\nname = "external"\nversion = "1.0.0-rc.14"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        lock_out = bv.update_cargo_lock_text(
            lock_src, {"a", "b"}, "1.0.0-rc.14", "1.0.0-rc.15"
        )
        self.assertIn('name = "a"\nversion = "1.0.0-rc.15"', lock_out)
        self.assertIn('name = "b"\nversion = "1.0.0-rc.15"', lock_out)
        self.assertIn('name = "external"\nversion = "1.0.0-rc.14"', lock_out)

        changelog_with_entries = (
            "# Changelog\n\n## [Unreleased]\n\n### Added\n- Great feature.\n\n"
            "## [1.0.0-rc.14] - 2026-12-19\n\n### Fixed\n- Old fix.\n"
        )
        cl_out = bv.update_changelog_text(
            changelog_with_entries, "1.0.0-rc.15", "2026-12-20"
        )
        self.assertIn(
            "## [Unreleased]\n\n## [1.0.0-rc.15] - 2026-12-20\n\n### Added\n- Great feature.",
            cl_out,
        )
        with self.assertRaises(ValueError):
            bv.update_changelog_text(cl_out, "1.0.0-rc.15", "2026-12-20")

        changelog_empty = (
            "# Changelog\n\n## [Unreleased]\n\n## [1.0.0-rc.14] - 2026-12-19\n"
        )
        cl_empty_out = bv.update_changelog_text(
            changelog_empty, "1.0.0-rc.15", "2026-12-20"
        )
        self.assertIn("## [1.0.0-rc.15] - 2026-12-20\n\n### Changed\n- Maintenance release.", cl_empty_out)

    def test_end_to_end_cli_dry_run_and_temp_write(self) -> None:
        # Inspect the live workspace (valid for every supported SemVer, including rc.99)
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        cur, members = bv.read_workspace_info(repo_root)
        self.assertGreaterEqual(len(members), 10)
        self.assertTrue(cur.canonical)
        self.assertEqual(bv.main(["--repo-root", str(repo_root), "--inspect"]), 0)

        # Verify rc.99 boundary explicitly: rc.99 -> stable succeeds, rc.99 -> rc rejects
        rc99 = bv.parse_version("1.0.0-rc.99")
        self.assertEqual(bv.compute_next_version(rc99, "stable").canonical, "1.0.0")
        with self.assertRaises(ValueError):
            bv.compute_next_version(rc99, "rc")

        # Exercise --bump --dry-run and real file writes against a fixed fixture
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "crates" / "demo").mkdir(parents=True)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/demo"]\n\n'
                '[workspace.package]\nversion = "1.0.0-rc.14"\n',
                encoding="utf-8",
            )
            (root / "crates" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion.workspace = true\n',
                encoding="utf-8",
            )
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "demo"\nversion = "1.0.0-rc.14"\n',
                encoding="utf-8",
            )
            (root / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [Unreleased]\n\n### Added\n- Demo.\n",
                encoding="utf-8",
            )
            self.assertEqual(
                bv.main(["--repo-root", str(root), "--bump", "rc", "--dry-run"]), 0
            )
            # Dry-run must leave fixture untouched
            self.assertIn(
                'version = "1.0.0-rc.14"',
                (root / "Cargo.toml").read_text(encoding="utf-8"),
            )

            gh_out = root / "gh_out.txt"
            rc = bv.main(
                [
                    "--repo-root",
                    str(root),
                    "--bump",
                    "rc",
                    "--date",
                    "2026-12-19",
                    "--github-output",
                    str(gh_out),
                ]
            )
            self.assertEqual(rc, 0)
            out_text = gh_out.read_text(encoding="utf-8")
            self.assertIn("new_version=1.0.0-rc.15\n", out_text)
            self.assertIn("release_tag=v1.0.0-rc.15\n", out_text)
            self.assertIn("msi_version=1.0.315\n", out_text)
            self.assertIn("is_prerelease=true\n", out_text)
            self.assertIn('version = "1.0.0-rc.15"', (root / "Cargo.toml").read_text(encoding="utf-8"))
            self.assertIn('version = "1.0.0-rc.15"', (root / "Cargo.lock").read_text(encoding="utf-8"))
            self.assertIn("## [1.0.0-rc.15] - 2026-12-19", (root / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
