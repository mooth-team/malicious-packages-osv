#!/usr/bin/env python3
"""Generic public-repository hygiene & leak-prevention checker.

Blocks secrets, database URLs, private IPs, forbidden archives/binaries,
and optional terms loaded from an external private denylist file outside
this repository. Contains zero organization-specific internal terms.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_BASENAMES = frozenset({".env", ".envrc", ".npmrc", ".pypirc"})
FORBIDDEN_SUFFIXES = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".tgz",
    ".tar.gz",
    ".whl",
    ".egg",
    ".zip",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "database connection URI",
        re.compile(r"\b(?:mysql|mariadb|postgres|postgresql|mongodb(?:\+srv)?|redis)://\S+", re.I),
    ),
    (
        "private key header",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    (
        "GitHub token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "AWS access key ID",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "generic API secret key",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9]{20,}\b"),
    ),
)

PRIVATE_IPV4_RE = re.compile(
    r"(?<![\d.])(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?![\d.])"
)


def _git_output(repo_root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout


def _resolve_denylist_path(repo_root: Path, cli_path: str | None) -> tuple[Path | None, bool]:
    """Return (resolved_path, is_explicitly_configured)."""
    import os

    raw = cli_path or os.environ.get("OSV_PRIVATE_DENYLIST_FILE", "").strip()
    if not raw:
        raw = _git_output(repo_root, "config", "--get", "osv.privateDenylistFile").strip()
    if not raw:
        return None, False
    p = Path(raw).expanduser()
    if not p.is_absolute():
        p = (repo_root / p).resolve()
    return p, True


def load_denylist(path: Path) -> list[str]:
    terms: list[str] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        terms.append(line)
    return terms


def check_file_path_and_content(
    rel_path: str,
    content_bytes: bytes,
    *,
    denylist_terms: list[str] | None = None,
) -> list[str]:
    """Check one file's relative path and raw bytes; return list of violation messages."""
    errors: list[str] = []
    lower_path = rel_path.lower()
    basename = Path(rel_path).name.lower()

    if basename in FORBIDDEN_BASENAMES or basename.startswith(".env."):
        errors.append(f"{rel_path}: environment/credential file is forbidden in public repository")

    if any(lower_path.endswith(sfx) for sfx in FORBIDDEN_SUFFIXES):
        errors.append(f"{rel_path}: archive, binary, or key file is forbidden in public repository")

    if b"\x00" in content_bytes:
        errors.append(f"{rel_path}: binary file content is forbidden in public repository")
        return errors

    try:
        text = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        errors.append(f"{rel_path}: non-UTF-8 file content is forbidden in public repository")
        return errors

    is_test_file = rel_path.startswith("tests/")
    for label, pattern in SECRET_PATTERNS:
        if not is_test_file and pattern.search(text):
            errors.append(f"{rel_path}: matched forbidden {label} pattern")

    if not is_test_file and PRIVATE_IPV4_RE.search(text):
        errors.append(f"{rel_path}: contains RFC1918 private IPv4 address")

    if denylist_terms:
        text_lower = text.lower()
        for term in denylist_terms:
            if term.lower() in text_lower:
                errors.append(f"{rel_path}: matched external private denylist entry")
                break

    return errors


def _staged_files(repo_root: Path) -> list[tuple[str, bytes]]:
    out = _git_output(repo_root, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
    items: list[tuple[str, bytes]] = []
    for rel in [ln.strip() for ln in out.splitlines() if ln.strip()]:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "show", f":{rel}"],
            capture_output=True,
        )
        if proc.returncode == 0:
            items.append((rel, proc.stdout))
    return items


def _all_tracked_files(repo_root: Path) -> list[tuple[str, bytes]]:
    out = _git_output(repo_root, "ls-files")
    items: list[tuple[str, bytes]] = []
    for rel in [ln.strip() for ln in out.splitlines() if ln.strip()]:
        fp = repo_root / rel
        if fp.is_file():
            items.append((rel, fp.read_bytes()))
    return items


def main() -> int:
    parser = argparse.ArgumentParser(description="Check public repository hygiene and leak prevention.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true", help="Inspect git staged content")
    mode.add_argument("--all", action="store_true", help="Inspect all tracked files")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--denylist", type=str, default=None, help="Optional external private denylist path")
    args = parser.parse_args()

    repo_root = args.repo.resolve()
    denylist_path, configured = _resolve_denylist_path(repo_root, args.denylist)
    denylist_terms: list[str] = []
    if configured:
        if not denylist_path or not denylist_path.is_file():
            print(
                f"FAILED: configured private denylist file not found: {denylist_path}",
                file=sys.stderr,
            )
            return 1
        denylist_terms = load_denylist(denylist_path)

    items = _staged_files(repo_root) if args.staged else _all_tracked_files(repo_root)
    errors: list[str] = []
    for rel, raw in items:
        errors.extend(check_file_path_and_content(rel, raw, denylist_terms=denylist_terms))

    if errors:
        print(f"FAILED: {len(errors)} public hygiene violation(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    scope = "staged" if args.staged else "tracked"
    dl_note = f" (with external denylist: {len(denylist_terms)} term(s))" if configured else ""
    print(f"OK: {len(items)} {scope} file(s) passed public hygiene checks{dl_note}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
