#!/usr/bin/env python3
"""Single-source-of-truth workspace version validator, MSI encoder, and release bumper.

Uses only the Python 3.11+ standard library (`tomllib`) so GitHub Actions workflows
and local operators share identical SemVer, Windows MSI ProductVersion, Cargo.lock,
and Keep-a-Changelog rules.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import pathlib
import re
import sys
import tomllib
from dataclasses import dataclass

SEMVER_RE = re.compile(
    r"^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-(alpha|beta|rc)\.([0-9]+))?$"
)
STAGE_OFFSETS = {"alpha": 100, "beta": 200, "rc": 300}
MAX_MSI_MAJOR_MINOR = 255
MAX_MSI_PRERELEASE = 99
MAX_MSI_BUILD = 65535


@dataclass(frozen=True)
class ParsedVersion:
    major: int
    minor: int
    patch: int
    stage: str | None = None
    pre: int | None = None

    @property
    def is_prerelease(self) -> bool:
        return self.stage is not None

    @property
    def canonical(self) -> str:
        core = f"{self.major}.{self.minor}.{self.patch}"
        if self.stage is not None:
            return f"{core}-{self.stage}.{self.pre}"
        return core

    @property
    def tag(self) -> str:
        return f"v{self.canonical}"

    @property
    def msi_build(self) -> int:
        if self.stage is not None:
            assert self.pre is not None
            return self.patch * 1000 + STAGE_OFFSETS[self.stage] + self.pre
        return self.patch * 1000 + 999

    @property
    def msi_tuple(self) -> tuple[int, int, int]:
        return (self.major, self.minor, self.msi_build)

    @property
    def msi_version(self) -> str:
        return f"{self.major}.{self.minor}.{self.msi_build}"


def parse_version(raw: str) -> ParsedVersion:
    cleaned = raw.strip()
    match = SEMVER_RE.match(cleaned)
    if not match:
        raise ValueError(
            f"Invalid version '{raw}' (expected X.Y.Z or X.Y.Z-{{alpha|beta|rc}}.N)"
        )
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3))
    stage = match.group(4)
    pre = int(match.group(5)) if match.group(5) is not None else None

    if major > MAX_MSI_MAJOR_MINOR or minor > MAX_MSI_MAJOR_MINOR:
        raise ValueError(
            f"Major/minor version '{major}.{minor}' exceeds Windows Installer limit (0..={MAX_MSI_MAJOR_MINOR})"
        )
    if pre is not None and pre > MAX_MSI_PRERELEASE:
        raise ValueError(
            f"Pre-release number '{pre}' exceeds monotonic MSI cap (0..={MAX_MSI_PRERELEASE})"
        )
    ver = ParsedVersion(major=major, minor=minor, patch=patch, stage=stage, pre=pre)
    if ver.msi_build > MAX_MSI_BUILD:
        raise ValueError(
            f"Encoded MSI build number '{ver.msi_build}' exceeds Windows Installer limit ({MAX_MSI_BUILD})"
        )
    return ver


def compute_next_version(
    current: ParsedVersion, bump: str, custom_version: str | None = None
) -> ParsedVersion:
    kind = bump.strip().lower()
    if kind == "rc":
        if current.stage == "rc":
            assert current.pre is not None
            nxt = ParsedVersion(
                current.major, current.minor, current.patch, "rc", current.pre + 1
            )
        elif current.stage in ("alpha", "beta"):
            nxt = ParsedVersion(current.major, current.minor, current.patch, "rc", 1)
        else:
            nxt = ParsedVersion(
                current.major, current.minor, current.patch + 1, "rc", 1
            )
    elif kind == "stable":
        if not current.is_prerelease:
            raise ValueError(
                f"Workspace version '{current.canonical}' is already stable; use patch, minor, major, or custom."
            )
        nxt = ParsedVersion(current.major, current.minor, current.patch)
    elif kind == "patch":
        nxt = ParsedVersion(current.major, current.minor, current.patch + 1)
    elif kind == "minor":
        nxt = ParsedVersion(current.major, current.minor + 1, 0)
    elif kind == "major":
        nxt = ParsedVersion(current.major + 1, 0, 0)
    elif kind == "custom":
        if not custom_version or not custom_version.strip():
            raise ValueError("bump='custom' requires a non-empty --custom-version value.")
        nxt = parse_version(custom_version)
    else:
        raise ValueError(
            f"Unsupported bump kind '{bump}' (expected rc, stable, patch, minor, major, or custom)."
        )

    # Re-validate MSI limits on the computed version.
    nxt = parse_version(nxt.canonical)
    if nxt.msi_tuple <= current.msi_tuple:
        raise ValueError(
            f"Next version '{nxt.canonical}' (MSI {nxt.msi_version}) must be strictly greater than "
            f"current version '{current.canonical}' (MSI {current.msi_version})."
        )
    return nxt


def read_workspace_info(repo_root: pathlib.Path) -> tuple[ParsedVersion, set[str]]:
    cargo_toml_path = repo_root / "Cargo.toml"
    data = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    raw_ver = data.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(raw_ver, str):
        raise ValueError("Could not locate [workspace.package].version in Cargo.toml")
    current = parse_version(raw_ver)

    member_names: set[str] = set()
    for rel_member in data.get("workspace", {}).get("members", []):
        member_toml = repo_root / rel_member / "Cargo.toml"
        member_data = tomllib.loads(member_toml.read_text(encoding="utf-8"))
        pkg_name = member_data.get("package", {}).get("name")
        if isinstance(pkg_name, str) and pkg_name:
            member_names.add(pkg_name)
    if not member_names:
        raise ValueError("No workspace member crates discovered from Cargo.toml")
    return current, member_names


def update_cargo_toml_text(text: str, old_ver: str, new_ver: str) -> str:
    lines = text.splitlines(keepends=True)
    in_ws_pkg = False
    replaced = 0
    ver_re = re.compile(r'^(\s*version\s*=\s*")' + re.escape(old_ver) + r'(".*)$')
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and not stripped.startswith("[["):
            in_ws_pkg = stripped == "[workspace.package]"
        elif in_ws_pkg:
            m = ver_re.match(line.rstrip("\r\n"))
            if m:
                eol = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                line = f"{m.group(1)}{new_ver}{m.group(2)}{eol}"
                replaced += 1
        out.append(line)

    if replaced != 1:
        raise ValueError(
            f"Expected exactly 1 [workspace.package].version = \"{old_ver}\" replacement in Cargo.toml, got {replaced}"
        )
    updated = "".join(out)

    # Verify via tomllib that ONLY workspace.package.version changed.
    old_parsed = tomllib.loads(text)
    new_parsed = tomllib.loads(updated)
    expected = copy.deepcopy(old_parsed)
    expected["workspace"]["package"]["version"] = new_ver
    if new_parsed != expected:
        raise ValueError("Cargo.toml verification failed: unexpected structural diff.")
    return updated


def update_cargo_lock_text(
    text: str, workspace_names: set[str], old_ver: str, new_ver: str
) -> str:
    lines = text.splitlines(keepends=True)
    in_pkg = False
    current_pkg_name: str | None = None
    updated_pkgs: set[str] = set()
    name_re = re.compile(r'^\s*name\s*=\s*"([^"]+)"\s*$')
    ver_re = re.compile(r'^(\s*version\s*=\s*")' + re.escape(old_ver) + r'(".*)$')
    out: list[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped == "[[package]]":
            in_pkg = True
            current_pkg_name = None
        elif stripped.startswith("["):
            in_pkg = False
            current_pkg_name = None
        elif in_pkg:
            nm = name_re.match(stripped)
            if nm:
                current_pkg_name = nm.group(1)
            elif current_pkg_name in workspace_names:
                vm = ver_re.match(line.rstrip("\r\n"))
                if vm:
                    eol = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                    line = f"{vm.group(1)}{new_ver}{vm.group(2)}{eol}"
                    updated_pkgs.add(current_pkg_name)
        out.append(line)

    missing = sorted(workspace_names - updated_pkgs)
    if missing:
        raise ValueError(
            f"Cargo.lock did not contain version '{old_ver}' for workspace crate(s): {', '.join(missing)}"
        )
    updated = "".join(out)

    # Validate updated Cargo.lock is valid TOML and matches pure-bump normalization.
    old_parsed = tomllib.loads(text)
    new_parsed = tomllib.loads(updated)
    expected = copy.deepcopy(old_parsed)
    for pkg in expected.get("package", []):
        if pkg.get("name") in workspace_names and "source" not in pkg:
            pkg["version"] = new_ver
    if new_parsed != expected:
        raise ValueError("Cargo.lock verification failed: unexpected structural diff.")
    return updated


def update_changelog_text(text: str, new_ver: str, release_date: str) -> str:
    duplicate_re = re.compile(
        r"^##\s+\[" + re.escape(new_ver) + r"\]", re.MULTILINE
    )
    if duplicate_re.search(text):
        raise ValueError(f"CHANGELOG.md already contains a section for [{new_ver}].")

    unreleased_re = re.compile(r"^(## \[Unreleased\][ \t]*\r?\n)", re.MULTILINE)
    m = unreleased_re.search(text)
    if not m:
        raise ValueError("CHANGELOG.md is missing the '## [Unreleased]' heading.")

    after_unreleased = text[m.end() :]
    next_heading = re.search(r"^## \[", after_unreleased, re.MULTILINE)
    unreleased_body = (
        after_unreleased[: next_heading.start()] if next_heading else after_unreleased
    )
    has_entries = bool(unreleased_body.strip())

    if has_entries:
        remainder = after_unreleased.lstrip("\r\n")
        insertion = f"\n## [{new_ver}] - {release_date}\n\n{remainder}"
    else:
        remainder = after_unreleased.lstrip("\r\n")
        insertion = (
            f"\n## [{new_ver}] - {release_date}\n\n"
            f"### Changed\n- Maintenance release.\n\n{remainder}"
        )
    return text[: m.end()] + insertion


def emit_kv(pairs: dict[str, str], github_output: str | None) -> None:
    lines = [f"{k}={v}" for k, v in pairs.items()]
    for line in lines:
        print(line)
    if github_output:
        with open(github_output, "a", encoding="utf-8", newline="\n") as fh:
            for line in lines:
                fh.write(f"{line}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DB2WORM release version helper")
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Path to repository root (default: current directory)",
    )
    parser.add_argument(
        "--github-output",
        default=None,
        help="Optional path to $GITHUB_OUTPUT to append key=value pairs",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--inspect",
        action="store_true",
        help="Read current workspace version & MSI encoding from Cargo.toml",
    )
    mode.add_argument(
        "--validate-tag",
        metavar="TAG",
        help="Validate a release tag/version and compute its MSI encoding",
    )
    mode.add_argument(
        "--bump",
        choices=["rc", "stable", "patch", "minor", "major", "custom"],
        help="Compute next version and update Cargo.toml, Cargo.lock & CHANGELOG.md",
    )
    parser.add_argument(
        "--custom-version",
        default=None,
        help="Explicit SemVer version when --bump=custom",
    )
    parser.add_argument(
        "--date",
        default=None,
        help="Release date YYYY-MM-DD for CHANGELOG.md (default: UTC today)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compute & validate bump without writing files",
    )

    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    if args.inspect:
        cur, _ = read_workspace_info(repo_root)
        emit_kv(
            {
                "version": cur.canonical,
                "release_tag": cur.tag,
                "msi_version": cur.msi_version,
                "is_prerelease": "true" if cur.is_prerelease else "false",
            },
            args.github_output,
        )
        return 0

    if args.validate_tag:
        parsed = parse_version(args.validate_tag)
        emit_kv(
            {
                "version": parsed.canonical,
                "release_tag": parsed.tag,
                "msi_version": parsed.msi_version,
                "is_prerelease": "true" if parsed.is_prerelease else "false",
            },
            args.github_output,
        )
        return 0

    cur, member_names = read_workspace_info(repo_root)
    nxt = compute_next_version(cur, args.bump, args.custom_version)
    release_date = args.date or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    cargo_toml_path = repo_root / "Cargo.toml"
    cargo_lock_path = repo_root / "Cargo.lock"
    changelog_path = repo_root / "CHANGELOG.md"

    new_toml = update_cargo_toml_text(
        cargo_toml_path.read_text(encoding="utf-8"), cur.canonical, nxt.canonical
    )
    new_lock = update_cargo_lock_text(
        cargo_lock_path.read_text(encoding="utf-8"),
        member_names,
        cur.canonical,
        nxt.canonical,
    )
    new_changelog = update_changelog_text(
        changelog_path.read_text(encoding="utf-8"), nxt.canonical, release_date
    )

    if not args.dry_run:
        cargo_toml_path.write_text(new_toml, encoding="utf-8", newline="\n")
        cargo_lock_path.write_text(new_lock, encoding="utf-8", newline="\n")
        changelog_path.write_text(new_changelog, encoding="utf-8", newline="\n")

    emit_kv(
        {
            "old_version": cur.canonical,
            "new_version": nxt.canonical,
            "release_tag": nxt.tag,
            "msi_version": nxt.msi_version,
            "is_prerelease": "true" if nxt.is_prerelease else "false",
        },
        args.github_output,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
