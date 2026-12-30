# Malicious Packages OSV Feed

This repository publishes verified reports of malicious open-source packages in the [Open Source Vulnerability (OSV)](https://ossf.github.io/osv-schema/) JSON format, designed for automated consumption by [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) and downstream security tooling.

## Scope

- Supported ecosystems: **npm** and **PyPI**
- Reports cover verified malicious packages published to public package registries.
- **No malicious artifacts hosted:** This repository stores OSV JSON metadata and validation tooling only. It does not and will not host malicious package source code, tarballs, wheels, or binary payloads.

## Repository Layout

```text
osv/
  npm/     # Verified malicious npm package reports (one package per JSON file)
  pypi/    # Verified malicious PyPI package reports (PEP 503 normalized names)
scripts/
  validate_osv.py
tests/
  test_validate_osv.py
```

### Operational Policies

- **Append-only `main` branch:** History on `main` is never rewritten (`force-push` and branch deletion are disabled) so downstream Git-based ingestion cursors remain valid.
- **Strict JSON-only data prefixes:** Only validated OSV `.json` files may be committed under `osv/npm/` and `osv/pypi/`.
- **Single-package reports & explicit versions:** Each report targets exactly one package and lists verified affected versions rather than wildcard or placeholder values.

## Local Validation & Standards

See [CONTRIBUTING.md](CONTRIBUTING.md) for repository rules and Git hook setup (`git config core.hooksPath .githooks`).

```bash
python3 -m unittest discover -s tests -v
python3 scripts/validate_osv.py
python3 scripts/check_public_hygiene.py --all
```

## False Positives & Feedback

If you believe a package or version reported here is a false positive or requires a version constraint, please open an issue in this repository with the package name, ecosystem, affected versions, and supporting evidence.
