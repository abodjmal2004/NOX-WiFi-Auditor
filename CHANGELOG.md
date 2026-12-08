# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Publish a Draft 2020-12 schema for scan reports and add optional CLI validation.

## [2.0.2] - 2026-12-08

### Added
- Session reports now include the networks from the newest recon capture, so
  `report --session` and the web report show the target table too.

### Changed
- Alternative tools (bully for WPS, systemctl) are marked optional and no
  longer make a feature look unready.
- Tool versions are cleaned before display; binaries that do not support
  `--version` now show `-` instead of usage noise.

## [2.0.1] - 2026-12-08

### Fixed
- SQLite connections are now closed after every operation instead of relying on
  garbage collection. This stops file-descriptor growth in long sessions and
  removes the Python 3.13 resource warnings that broke the test matrix.
- Web tests skip cleanly when the FastAPI test client dependencies are absent
  instead of failing collection.

## [2.0.0] - 2026-12-08

NOX becomes an audit platform: the same CLI still works, but underneath it is a
feature-flagged engine that orchestrates the best tool for each job and records
every engagement as a reproducible session. See `docs/FEATURES.md` for the
comparison with bettercap, Wifite2, Airgeddon, Wifiphisher, aircrack-ng,
hcxdumptool, Kismet and Responder, and `docs/ROADMAP.md` for the plan.

### Added
- `nox.engine`: config with feature flags and scope rules, dry-run/subprocess
  runners with a global runtime budget, tool registry with per-feature
  readiness, SQLite sessions (events, commands, captures, findings), severity
  model and 0-100 risk score with grade.
- Modules: `recon`, `passive` (Kismet + `.netxml`), `pmkid`, `handshake`,
  `deauth` (bounded), `wps` + `wps-pixie`, `evil-twin` (hostapd + dnsmasq +
  captive portal), `enterprise` (hostapd-mana), `responder`, `crack` (hashcat
  22000/2500) and `bettercap` (generated caplet).
- New CLI commands: `features`, `modules`, `plan`, `audit`, `sessions`,
  `show`, `web`; `report --session` renders a stored session.
- Web dashboard and REST API (`pip install "nox-wifi-auditor[web]"`), with
  feature toggles, tool readiness, audit runs and session reports.
- Unified report (schema 2) with findings, risk score, grade, captures and
  commands.

### Changed
- Dry run is the default for `audit`; `--execute` is required for real runs.
- Active attacks (`deauth`, `evil_twin`, `enterprise`, `responder`) are off by
  default and must be enabled per run or in the config.
- Live runs require a scope (`--scope-bssid` / `--scope-ssid`) unless
  `--allow-any-target` is passed explicitly.
- `doctor` now also prints the engine tool registry.

### Fixed
- `wash` parsing keeps the vendor column out of the ESSID.

## [1.1.0] - 2026-12-08

### Added
- `--min-signal`, `--encryption wpa2,wpa3` and `--hide-hidden` filters for both
  `scan` and `report`, sharing one `filter_targets` helper (#6, #10).

### Fixed
- CI runs on ubuntu-22.04 so the Python 3.9 job can find its interpreter.

### Thanks
- [@Abdulrehman1978](https://github.com/Abdulrehman1978) for the filters and tests.

## [1.0.0] - 2026-12-07

First release as an installable package. The interactive framework is unchanged;
everything below is new around it.

### Added
- `pyproject.toml`: installable as `nox-wifi-auditor`, console scripts
  `nox-auditor` and `nox`, Python 3.9+.
- Scriptable CLI: `scan`, `report`, `doctor`, `interactive`.
- `nox.parser`: pure parsers for airodump-ng CSV and terminal output, with
  duplicate handling, hidden SSID labelling and client counting.
- `nox.report`: versioned JSON reports (schema 1), Markdown and standalone HTML,
  with encryption classification and recommendations.
- `nox.core.dependencies`: environment doctor with injectable `which` lookup.
- `nox.scanner.capture`: fixed-duration capture with an injectable runner, so it
  is testable without hardware.
- `--authorized` confirmation before any scan, plus a legal notice in `--help`.
- 31 tests, ruff linting, GitHub Actions matrix on Python 3.9–3.13.
- `SECURITY.md`, `CHANGELOG.md`, architecture notes and a pull request template.

### Changed
- `Target` gained `to_dict` / `from_dict` / `__eq__`, which makes reports and
  comparisons stable.
- `nox-auditor.py` now delegates to the CLI entry point.

### Removed
- Duplicate inline CSV parsing in the interactive scanner is kept for live
  display, but the canonical parser is now `nox.parser`.

[2.0.2]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v2.0.2
[2.0.1]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v2.0.1
[2.0.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v2.0.0
[1.1.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v1.1.0
[1.0.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v1.0.0
