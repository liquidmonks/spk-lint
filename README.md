# spk-lint

[![CI](https://github.com/liquidmonks/spk-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/liquidmonks/spk-lint/actions/workflows/ci.yml)
[![Dependencies](https://img.shields.io/badge/dependencies-0-10b981)](./pyproject.toml)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab?logo=python&logoColor=white)](./pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

**Zero-dependency static analyzer & security linter** for **Synology DSM 7 `.spk` packages**, unpacked package source trees, and **Package Center JSON feeds** (`packages-dsm7.json`) — built by **[Liquid Monks](https://liquidmonks.com)**.

Synology DSM 7+ enforces strict confinement rules (`conf/privilege` `run-as: "package"`, `os_min_ver >= 7.0-40000`, non-interactive `silent_upgrade` scripts, PNG icon dimensions, and wizard UI JSON schemas) that otherwise only fail late during manual NAS installation. `spk-lint` catches them in `<50ms` locally or in GitHub Actions with **pure Python stdlib and zero third-party packages**.

---

## Quick Start

### CLI Installation

```bash
pip install git+https://github.com/liquidmonks/spk-lint.git
```

Or run directly from source with zero dependencies:

```bash
git clone https://github.com/liquidmonks/spk-lint.git
python3 -m spk_lint.cli ./dist/my-app-1.0.0-1-x86_64.spk
```

### Usage

```bash
# 1. Lint a built .spk archive
spk-lint ./dist/silo-0.1.0-2-x86_64.spk

# 2. Lint an unpacked package source directory before building
spk-lint ./my-synology-package/

# 3. Validate a Synology Package Center repository JSON feed
spk-lint ./packages-dsm7.json

# 4. Strict mode + machine-readable JSON output for CI pipelines
spk-lint --strict --format json ./dist/my-app.spk
```

### GitHub Actions Integration

```yaml
- name: Lint Synology DSM 7 SPK
  uses: liquidmonks/spk-lint@v0.1.0
  with:
    target: ./dist/my-app-x86_64.spk
    strict: "true"
```

---

## Rules Reference

| Rule ID | Severity | Check |
| :--- | :--- | :--- |
| `SPK001`–`SPK002` | Error | Valid `.spk` tar archive containing `INFO`, `package.tgz`/`package.txz`, `PACKAGE_ICON.PNG`, and `conf/privilege` |
| `SPK003`–`SPK005` | Error / Warn | Binary PNG header & `IHDR` dimensions check (`72×72` `PACKAGE_ICON.PNG` + `256×256` `PACKAGE_ICON_256.PNG`) |
| `SPK010`–`SPK015` | Error / Warn | `INFO` required fields, `<upstream>-<rev>` version syntax, DSM 7 `os_min_ver`, boolean `silent_*` values, and leaked LAN/localhost URLs |
| `SPK020`–`SPK025` | Error / Warn | `conf/privilege` & `conf/resource` JSON validity; flags DSM 7-blocked `run-as: "root"` in `defaults` or `ctrl-script` |
| `SPK030`–`SPK036` | Error / Warn | Executable bits (`+x`), `#!` shebangs, forbidden `sudo`, interactive `read` prompts under `silent_upgrade="yes"`, and `WIZARD_UIFILES` JSON step schemas |
| `FEED001`–`FEED006` | Error | Synology Package Source feed schema, required package keys, mandatory HTTPS download links, LAN host leak detection, and 32-hex MD5 integrity |

---

## License

MIT © [Liquid Monks](https://liquidmonks.com) — Companion tooling created alongside [`silo-synology`](https://github.com/liquidmonks/silo-synology).
