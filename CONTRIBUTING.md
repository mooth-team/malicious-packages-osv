# Repository Standards & Contribution Rules

This repository is a **public** OSV data feed consumed by automated downstream tooling (including OpenSSF Malicious Packages). Every contributor and automated tool must follow these rules without exception.

## Hard Rules

1. **Public-Safe Content Only**
   - Never commit credentials, tokens, `.env` files, database connection strings, internal table/schema names, private hostnames, RFC1918 private IPs, or internal tooling code.
   - All database extraction, enrichment, and internal filtering scripts must live in a separate private repository. This repository stores only sanitized OSV JSON reports and generic public validation utilities.
2. **No Malicious Artifacts**
   - Never commit malicious source code, package archives (`.tgz`, `.tar.gz`, `.whl`, `.zip`, `.egg`), or compiled binaries (`.exe`, `.dll`, `.so`, `.dylib`).
3. **JSON-Only Data Prefixes (`osv/npm/` and `osv/pypi/`)**
   - Only valid OSV `.json` files may exist under `osv/npm/` and `osv/pypi/`.
   - Never place `.gitkeep`, `README.md`, or hidden files inside `osv/`—downstream Git ingestion parses every file under configured prefixes as OSV JSON.
4. **Strict OSV Report Quality**
   - One package per JSON file (`affected` must contain strictly 1 entry).
   - Ecosystem must match directory (`npm` under `osv/npm/`, `PyPI` under `osv/pypi/` with PEP 503 normalized package names).
   - Explicit verified versions only: no `*` wildcards, no `0.0.1-security` placeholders, and no bare open-ended `introduced: "0"` ranges.
   - Never put `MAL-*` IDs in `id`, `aliases`, or `related` (prevents recursive ingestion errors).
   - `details` must be concise, objective English (2–4 sentences describing trigger, malicious behavior, and scope) without promotional language.
   - `database_specific.iocs.files` may list only extracted malicious files, dropped payloads, or in-memory payloads—never whole package archives.
5. **Append-Only `main` Branch**
   - Never rewrite history, `force-push`, or delete `main`. Downstream Git cursors depend on existing commit hashes.
   - Deleting a file here does not automatically withdraw a report already ingested upstream; confirmed false positives must be handled via explicit withdrawal updates and upstream coordination.

## Mandatory Local Hook Setup

Enable the repository's local Git hooks before making any commit:

```bash
git config core.hooksPath .githooks
```

Optional local-only safeguards (stored in local `.git/config`, never committed):

```bash
# Enforce a specific git commit author name before pushing
git config osv.expectedAuthor "<your-github-handle>"

# Point to an external private denylist file (outside this public repo)
git config osv.privateDenylistFile "/path/to/private-denylist.txt"
```

## Pre-Push Verification

```bash
python3 -m unittest discover -s tests -v
python3 scripts/validate_osv.py
python3 scripts/check_public_hygiene.py --all
```
