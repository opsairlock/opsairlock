# AGENTS.md — OpsAirlock Open-Source Client Engineering Rules

This repository (`opsairlock/opsairlock`, Apache-2.0) is the **open-source Linux client & MCP guardrail** for OpsAirlock. Any human contributor or AI coding agent working in this repository MUST follow these rules.

## 1. Semantic Versioning (SemVer / PEP 440) Policy
- **Pre-GA Beta (`0.x.y`)**: Until General Availability (`1.0.0`) is explicitly approved by the repository owner, ALL releases stay in the `0.x.y` series starting at `0.1.0`.
  - **PATCH (`0.1.x`)**: Bug fixes, security patches, docs/packaging tweaks with no breaking CLI or protocol changes.
  - **MINOR (`0.x.0`)**: Backward-compatible new CLI flags, sandbox profiles, or MCP tools.
  - **MAJOR (`1.0.0+`)**: Reserved strictly for owner-approved GA or breaking contract changes.
- **Single Source of Version**: Every release bump MUST update the version consistently across:
  1. `pyproject.toml` (`version`)
  2. `opsairlock/__init__.py` (`__version__`)
  3. `install.sh` (header)
  4. `server.json` (`version` & `packages[0].version`)
  5. `tests/test_install_and_packaging.py`
  *(Note: `opsairlock/daemon.py`, `approval.py`, `cli.py`, and `mcp_server.py` derive their version dynamically from `opsairlock.__version__`.)*
- **PyPI Immutability**: Never reuse or overwrite an already-published PyPI version number. Always bump cleanly before tagging (`git tag vX.Y.Z`) and uploading.

## 2. Strict Open-Core Repository Boundary
- This public repository contains **ONLY** the open-source client (`opsairlock`, `opsairlock-mcp`), installer (`install.sh`), `server.json`, `README.md`, `AGENTS.md`, `LICENSE`, `NOTICE`, `templates/`, and `tests/`.
- **NEVER** commit commercial control-plane code, marketing website files (`web/`), billing/payment logic, private internal specs (`SPEC.md`, `OPS_RUNBOOK.md`, `BRAND_ASSETS.md`), or `.env` secrets into this repository.

## 3. Core Engineering Constraints
- **Zero Third-Party Python Dependencies**: Keep `dependencies = []` in `pyproject.toml` (Python 3.9+ stdlib only).
- **Zero Hidden Telemetry**: All session recordings and audit logs remain strictly local on the host.
- **Real OS Isolation**: Sandbox profiles (`readonly`, `workspace`, `deploy`) must NEVER add temporary users to the `docker` group or grant unrestricted `root`.
- **Mandatory Offline Test Gate**: Before every commit, tag, or PyPI build, run:
  ```bash
  python3 -m unittest discover -s tests -v
  ```
  All tests must pass with zero warnings or leftover `__pycache__` artifacts.

## 4. Automated OIDC Release Pipeline
- Pushing a SemVer tag (`vX.Y.Z`) to `opsairlock/opsairlock` automatically triggers `.github/workflows/release.yml`:
  1. Verifies version parity across the git tag, `pyproject.toml`, `opsairlock/__init__.py`, and `server.json`.
  2. Runs the full offline `unittest` suite.
  3. Publishes wheel & sdist to PyPI via **Trusted Publishing (OIDC)** (zero API tokens).
  4. Publishes `io.github.opsairlock/opsairlock-mcp` to the Official MCP Registry via **GitHub Actions OIDC** (`mcp-publisher login github-oidc`).
- Always preserve `.github/workflows/release.yml` in every release archive.
