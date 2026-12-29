#!/usr/bin/env python3
"""Strict local and CI validator for OSV malicious package reports.

Enforces OpenSSF Malicious Packages ingestion safety rules so malformed,
recursive, multi-package, or non-JSON files never land under osv/.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

ALLOWED_ECOSYSTEM_DIRS = {
    "npm": "npm",
    "pypi": "PyPI",
}

PYPI_PEP503_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
NPM_NAME_RE = re.compile(
    r"^(?:@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$"
)
MAL_ID_RE = re.compile(r"^MAL-\d{4}-\d+$", re.I)
RFC3339_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$"
)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
HEX_DIGEST_LEN = {
    "md5": 32,
    "sha1": 40,
    "sha256": 64,
}
TLSH_RE = re.compile(r"^(?:T1)?[0-9a-fA-F]{70}$")
ARCHIVE_SUFFIXES = (".tgz", ".tar.gz", ".whl", ".egg")

VALID_REF_TYPES = frozenset({
    "ADVISORY",
    "ARTICLE",
    "DETECTION",
    "DISCUSSION",
    "EVIDENCE",
    "FIX",
    "GIT",
    "INTRODUCED",
    "PACKAGE",
    "REPORT",
    "WEB",
})
VALID_CREDIT_TYPES = frozenset({
    "FINDER",
    "REPORTER",
    "ANALYST",
    "COORDINATOR",
    "REMEDIATION_DEVELOPER",
    "REMEDIATION_REVIEWER",
    "REMEDIATION_VERIFIER",
    "TOOL",
    "SPONSOR",
    "OTHER",
})
VALID_FILE_SOURCES = frozenset({"PACKAGE_ARCHIVE", "DROPPED", "IN_MEMORY"})


def _is_valid_rfc3339_utc(value: object) -> bool:
    if not isinstance(value, str) or not RFC3339_UTC_RE.match(value):
        return False
    # Python 3.11 fromisoformat supports up to 6 fractional digits
    normalized = re.sub(r"\.(\d{6})\d+Z$", r".\1+00:00", value)
    normalized = normalized.replace("Z", "+00:00")
    try:
        datetime.fromisoformat(normalized)
        return True
    except ValueError:
        return False


def _validate_iocs(iocs: object, errors: list[str]) -> None:
    if not isinstance(iocs, dict):
        errors.append("database_specific.iocs must be a JSON object")
        return

    allowed_keys = {"domains", "urls", "ips", "files"}
    extra_keys = set(iocs.keys()) - allowed_keys
    if extra_keys:
        errors.append(f"database_specific.iocs has unsupported keys: {sorted(extra_keys)}")

    domains = iocs.get("domains")
    if domains is not None:
        if not isinstance(domains, list):
            errors.append("database_specific.iocs.domains must be a list")
        else:
            for i, d in enumerate(domains):
                if not isinstance(d, str) or not d.isascii() or not DOMAIN_RE.match(d):
                    errors.append(f"database_specific.iocs.domains[{i}] invalid domain: {d!r}")

    ips = iocs.get("ips")
    if ips is not None:
        if not isinstance(ips, list):
            errors.append("database_specific.iocs.ips must be a list")
        else:
            for i, ip in enumerate(ips):
                if not isinstance(ip, str):
                    errors.append(f"database_specific.iocs.ips[{i}] must be a string")
                    continue
                try:
                    ipaddress.ip_network(ip, strict=False)
                except ValueError:
                    errors.append(f"database_specific.iocs.ips[{i}] invalid IP/CIDR: {ip!r}")

    urls = iocs.get("urls")
    if urls is not None:
        if not isinstance(urls, list):
            errors.append("database_specific.iocs.urls must be a list")
        else:
            for i, u in enumerate(urls):
                if not isinstance(u, str):
                    errors.append(f"database_specific.iocs.urls[{i}] must be a string")
                    continue
                parsed = urlparse(u)
                if parsed.scheme not in ("http", "https") or not parsed.netloc:
                    errors.append(f"database_specific.iocs.urls[{i}] must include http(s) scheme and host: {u!r}")

    files = iocs.get("files")
    if files is not None:
        if not isinstance(files, list):
            errors.append("database_specific.iocs.files must be a list")
        else:
            for i, fentry in enumerate(files):
                if not isinstance(fentry, dict):
                    errors.append(f"database_specific.iocs.files[{i}] must be an object")
                    continue
                paths = fentry.get("paths")
                digests = fentry.get("digests")
                if not paths and not digests:
                    errors.append(
                        f"database_specific.iocs.files[{i}] must specify at least one path or digest"
                    )
                if paths is not None:
                    if not isinstance(paths, list) or not all(isinstance(p, str) and p.strip() for p in paths):
                        errors.append(f"database_specific.iocs.files[{i}].paths must be a list of non-empty strings")
                    else:
                        for p in paths:
                            if len(p) > 1024:
                                errors.append(f"database_specific.iocs.files[{i}].paths exceeds 1024 chars")
                            if p.lower().endswith(ARCHIVE_SUFFIXES):
                                errors.append(
                                    f"database_specific.iocs.files[{i}].paths must not list whole package archive {p!r}"
                                )
                src = fentry.get("source")
                if src is not None and src not in VALID_FILE_SOURCES:
                    errors.append(
                        f"database_specific.iocs.files[{i}].source must be one of {sorted(VALID_FILE_SOURCES)}"
                    )
                note = fentry.get("note")
                if note is not None and (not isinstance(note, str) or len(note) > 512):
                    errors.append(f"database_specific.iocs.files[{i}].note must be a string <= 512 chars")
                if digests is not None:
                    if not isinstance(digests, dict) or not digests:
                        errors.append(f"database_specific.iocs.files[{i}].digests must be a non-empty object")
                    else:
                        for alg, val in digests.items():
                            if not isinstance(val, str):
                                errors.append(f"database_specific.iocs.files[{i}].digests.{alg} must be a string")
                                continue
                            if alg in HEX_DIGEST_LEN:
                                expected = HEX_DIGEST_LEN[alg]
                                if not re.fullmatch(rf"[0-9a-fA-F]{{{expected}}}", val):
                                    errors.append(
                                        f"database_specific.iocs.files[{i}].digests.{alg} must be {expected} hex chars"
                                    )
                            elif alg == "tlsh":
                                if not TLSH_RE.match(val):
                                    errors.append(f"database_specific.iocs.files[{i}].digests.tlsh invalid format")
                            elif alg == "ssdeep":
                                if not re.fullmatch(r"\d+:[^:]+:[^:]+", val):
                                    errors.append(f"database_specific.iocs.files[{i}].digests.ssdeep invalid format")
                            else:
                                errors.append(f"database_specific.iocs.files[{i}].digests unsupported algorithm {alg!r}")


def validate_report_file(path: Path, osv_root: Path) -> list[str]:
    """Validate a single file under osv_root and return a list of errors."""
    errors: list[str] = []
    rel = path.relative_to(osv_root)

    # Every file under osv/ MUST be a .json report inside an allowed ecosystem dir.
    if len(rel.parts) < 2 or rel.parts[0] not in ALLOWED_ECOSYSTEM_DIRS:
        return [
            f"{rel}: files under osv/ must be placed inside one of {sorted(ALLOWED_ECOSYSTEM_DIRS)}"
        ]
    if path.suffix != ".json" or path.name.startswith("."):
        return [
            f"{rel}: non-JSON or hidden file is forbidden under osv/ (breaks OSSF GitStorage ingestion)"
        ]

    expected_eco = ALLOWED_ECOSYSTEM_DIRS[rel.parts[0]]
    try:
        raw_text = path.read_text(encoding="utf-8")
    except Exception as exc:
        return [f"{rel}: cannot read UTF-8 text: {exc}"]

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return [f"{rel}: invalid JSON: {exc}"]

    if not isinstance(data, dict):
        return [f"{rel}: top-level JSON value must be an object"]

    # Check schema_version
    sv = data.get("schema_version")
    if not isinstance(sv, str) or not re.fullmatch(r"\d+\.\d+\.\d+", sv):
        errors.append(f"{rel}: schema_version must be a semver string (e.g. '1.7.0')")

    # Prevent MAL-* recursion (OSSF cmd/ingest aborts on recursive reports)
    top_id = data.get("id")
    if top_id is not None:
        if not isinstance(top_id, str) or not top_id.strip():
            errors.append(f"{rel}: id must be a non-empty string if present")
        elif MAL_ID_RE.match(top_id.strip()):
            errors.append(f"{rel}: top-level id must not be a MAL-* ID ({top_id!r})")

    for field in ("aliases", "related"):
        vals = data.get(field)
        if vals is not None:
            if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
                errors.append(f"{rel}: {field} must be a list of strings")
            else:
                for v in vals:
                    if MAL_ID_RE.match(v.strip()):
                        errors.append(f"{rel}: {field} must not reference MAL-* ID ({v!r}) to avoid OSSF recursion")

    # Timestamps
    if not _is_valid_rfc3339_utc(data.get("modified")):
        errors.append(f"{rel}: modified is required and must be an RFC3339 UTC timestamp ending in 'Z'")
    if "published" in data and not _is_valid_rfc3339_utc(data.get("published")):
        errors.append(f"{rel}: published must be an RFC3339 UTC timestamp ending in 'Z'")
    if "withdrawn" in data and not _is_valid_rfc3339_utc(data.get("withdrawn")):
        errors.append(f"{rel}: withdrawn must be an RFC3339 UTC timestamp ending in 'Z'")

    # Details
    details = data.get("details")
    if not isinstance(details, str) or len(details.strip()) < 20:
        errors.append(f"{rel}: details is required and must be a clear human-readable description (>= 20 chars)")

    # Affected: strictly 1 package
    affected = data.get("affected")
    if not isinstance(affected, list) or len(affected) != 1 or not isinstance(affected[0], dict):
        errors.append(f"{rel}: affected must be a list with strictly 1 package entry")
    else:
        entry = affected[0]
        pkg = entry.get("package")
        if not isinstance(pkg, dict):
            errors.append(f"{rel}: affected[0].package must be an object")
        else:
            eco = pkg.get("ecosystem")
            name = pkg.get("name")
            if eco != expected_eco:
                errors.append(
                    f"{rel}: affected[0].package.ecosystem is {eco!r}, expected {expected_eco!r} for osv/{rel.parts[0]}/"
                )
            if not isinstance(name, str) or not name.strip():
                errors.append(f"{rel}: affected[0].package.name must be a non-empty string")
            else:
                if expected_eco == "PyPI" and not PYPI_PEP503_RE.match(name):
                    errors.append(f"{rel}: PyPI package name {name!r} must be PEP 503 normalized (lowercase + hyphens)")
                elif expected_eco == "npm" and not NPM_NAME_RE.match(name):
                    errors.append(f"{rel}: npm package name {name!r} is not a valid npm package name")

            purl = pkg.get("purl")
            if purl is not None:
                expected_prefix = "pkg:pypi/" if expected_eco == "PyPI" else "pkg:npm/"
                if not isinstance(purl, str) or not purl.startswith(expected_prefix):
                    errors.append(f"{rel}: affected[0].package.purl must start with {expected_prefix!r}")

        versions = entry.get("versions")
        ranges = entry.get("ranges")
        if not versions and not ranges:
            errors.append(f"{rel}: affected[0] must specify explicit versions or ranges")

        if versions is not None:
            if not isinstance(versions, list) or not versions or not all(isinstance(v, str) and v.strip() for v in versions):
                errors.append(f"{rel}: affected[0].versions must be a non-empty list of non-empty strings")
            else:
                for v in versions:
                    if "*" in v or "0.0.1-security" in v:
                        errors.append(f"{rel}: affected[0].versions contains forbidden wildcard/placeholder {v!r}")

        if ranges is not None:
            if not isinstance(ranges, list) or not ranges:
                errors.append(f"{rel}: affected[0].ranges must be a non-empty list if present")
            else:
                for rng in ranges:
                    events = rng.get("events") if isinstance(rng, dict) else None
                    if (
                        isinstance(events, list)
                        and len(events) == 1
                        and isinstance(events[0], dict)
                        and events[0].get("introduced") == "0"
                        and not versions
                    ):
                        errors.append(
                            f"{rel}: open-ended range introduced='0' without explicit versions is forbidden"
                        )

    # References
    refs = data.get("references")
    if refs is not None:
        if not isinstance(refs, list):
            errors.append(f"{rel}: references must be a list")
        else:
            for i, ref in enumerate(refs):
                if not isinstance(ref, dict):
                    errors.append(f"{rel}: references[{i}] must be an object")
                    continue
                if ref.get("type") not in VALID_REF_TYPES:
                    errors.append(f"{rel}: references[{i}].type invalid: {ref.get('type')!r}")
                url = ref.get("url")
                parsed = urlparse(url) if isinstance(url, str) else None
                if not parsed or parsed.scheme not in ("http", "https") or not parsed.netloc:
                    errors.append(f"{rel}: references[{i}].url must be a valid http(s) URL")

    # Credits
    credits_list = data.get("credits")
    if credits_list is not None:
        if not isinstance(credits_list, list):
            errors.append(f"{rel}: credits must be a list")
        else:
            for i, cred in enumerate(credits_list):
                if not isinstance(cred, dict):
                    errors.append(f"{rel}: credits[{i}] must be an object")
                    continue
                if not isinstance(cred.get("name"), str) or not cred["name"].strip():
                    errors.append(f"{rel}: credits[{i}].name must be a non-empty string")
                ctype = cred.get("type")
                if ctype is not None and ctype not in VALID_CREDIT_TYPES:
                    errors.append(f"{rel}: credits[{i}].type invalid: {ctype!r}")

    # database_specific.iocs
    db_spec = data.get("database_specific")
    if db_spec is not None:
        if not isinstance(db_spec, dict):
            errors.append(f"{rel}: database_specific must be an object")
        elif "iocs" in db_spec:
            _validate_iocs(db_spec["iocs"], errors)

    return errors


def validate_directory(osv_root: Path) -> tuple[int, list[str]]:
    if not osv_root.exists():
        return 0, []
    files = sorted(p for p in osv_root.rglob("*") if p.is_file())
    all_errors: list[str] = []
    for f in files:
        all_errors.extend(validate_report_file(f, osv_root))
    return len(files), all_errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate OSV malicious package reports.")
    parser.add_argument(
        "--osv-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "osv",
        help="Path to osv/ directory (default: <repo>/osv)",
    )
    args = parser.parse_args()
    count, errors = validate_directory(args.osv_dir)
    if errors:
        print(f"FAILED: {len(errors)} validation error(s) across {count} file(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"OK: {count} OSV report(s) validated with 0 errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
