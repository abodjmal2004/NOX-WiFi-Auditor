# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [2.5.0] - 2026-12-29

Community contribution from [@ZweeTy23](https://github.com/ZweeTy23).

### Added
- `nox-auditor report -i scan.netxml` accepts airodump-ng `netxml` captures:
  infrastructure networks, WPA2/WPA3/WPA/WEP/OPN detection, hidden SSIDs,
  client counts and a WPS-configured hint on each target (#18).

## [2.4.0] - 2026-12-13

First community release: two pull requests from
[@Abdulrehman1978](https://github.com/Abdulrehman1978).

### Added
- A Draft 2020-12 JSON Schema for scan reports (`schema/scan-report.schema.json`)
  and an optional `nox-auditor report --validate` check, shipped as the `schema`
  extra so the runtime stays dependency-free (#11).
- Regression coverage for applying `--min-signal` when `report` reads an existing
  JSON report (#12).

## [2.3.0] - 2026-12-08

The parity release: the three things Wifite2 and Airgeddon operators expect and
NOX did not have yet — resumable attacks, the attack flow in the dashboard, and
the advanced radio features.

### Added
- Session-backed attack plans: `attack_targets` records every chosen BSSID
  (`pending`, `running`, `done`, `failed`, `skipped`), `attack --resume SESSION`
  continues exactly the pending and failed targets, and `show`/export includes
  the plan and its progress.
- `nox.engine.attack`: the chain (PMKID, handshake, WPA3, PMF, WPS, hashcat)
  shared by the CLI and the dashboard, so both run the same code.
- Dashboard "Attack mode": load targets from the latest recon, filter by
  signal, encryption and band, tick targets, start the chain and watch the live
  log. New endpoints `GET /api/targets`, `POST /api/attack` and
  `GET /api/sessions/{id}/attack`.
- 5 GHz: `attack --band a|abg` and `recon --option band=...`, plus
  `--option channel=N` to pin a channel (channel hopping is airodump-ng's).
- `pmf` module: parse `iw scan` and report 802.11w state per AP (required,
  transition/MFP-capable, absent) — an honest assessment, not a bypass claim.
- `karma` module: hostapd-mana karma AP answering every probe request
  (opt-in, `evil_twin` feature), credentials log included.

### Changed
- `attack` is now a thin wrapper around the shared orchestration; failures on
  one target are recorded and the chain continues with the next.

## [2.2.0] - 2026-12-08

The operator-experience release: NOX now does what people actually use Wifite2
and Airgeddon for — scan, pick a target from a table, run the chain, crack,
report — with the audit trail kept intact.

### Added
- `attack` command: recon (or `--from-json scan.json`), a ranked target table
  (WEP → WPA → WPA2 → WPA3 → Open, then signal), `--pick` with `1,3-5`/`all`
  selections, an automatic scope entry per chosen BSSID, the per-target chain
  (PMKID + handshake + WPA3 + WPS pixie dust) and hashcat on every new
  `.22000` file, ending in one report for the whole engagement.
- `interface` module: stop NetworkManager/wpa_supplicant, switch monitor or
  managed mode, randomise/restore/set the MAC (`macchanger`) and verify
  injection with `aireplay-ng --test`.
- `wpa3` module: classify SAE-only, transition and WPA2 networks, report
  SAE-only as safe-by-design, and for transition networks force a WPA2
  association with a bounded deauth and capture the downgraded handshake.
- `beacon-flood` module: mdk4 beacon flood with a logged SSID list (opt-in,
  uses the `deauth` feature flag).
- Captive portal scenarios: `default`, `router-update`, `wifi-password` and
  `staff-login`, generated as `portal.html` + `success.html` +
  `portal_server.py` (stdlib only). Every submitted form is logged locally,
  reported as a masked critical finding, and registered as a capture.
- `wordlist` command and `nox.wordlist` helpers: merge, deduplicate, filter by
  length, and estimate cracking time at 100k H/s.
- `tests/test_engine_v22.py`: 35 tests for the picker, wordlists, interface
  module, WPA3 classification/findings, beacon flood, portals and the CLI.

### Changed
- New feature flags `interface` (on by default) and `wpa3` (off by default,
  because it sends deauth frames).
- The evil-twin module now serves the portal and parses its credential log; the
  old static page is replaced by the scenario templates.

## [2.1.0] - 2026-12-08

The "close the gap" release: the capabilities that made the established tools
worth using (WPS PIN brute force, GPS mapping, evil-twin detection, deep
Enterprise/Responder analysis) now run inside the audit framework, and the
framework itself became extensible.

### Added
- `wps-brute` module: lock-aware WPS PIN brute force with reaver (`-L -N -d -T`),
  a configurable delay and PIN timeout, and a parser that reports the PIN, the
  PSK, AP lockouts, rate limiting and association failures as findings.
- Plugin system: modules loaded from the `nox.plugins` entry point group, from
  `--plugin-dir` / `NOX_PLUGIN_DIR` or from `~/.config/nox/plugins`. Plugins are
  validated (a real `Module`, a known feature flag, no shadowing a built-in), a
  broken plugin is reported instead of crashing, and every plugin is listed with
  its source in `nox-auditor modules`, in the session log and in `/api/plugins`.
- `nox-auditor plugins` command (table or `--json`) to see what loaded and why.
- Profiles: `quick` (recon + PMKID + handshake), `full` (every module, active
  features on) and `stealth` (passive only) via `--profile`, stored in the config
  file and applied by the engine.
- Live run log: `POST /api/run` accepts `"background": true`, and
  `/api/sessions/{id}/events` streams the session log over Server-Sent Events;
  the dashboard shows the log live and links the report when the run finishes.
- Kismet GPS parsing, `networks_to_geojson()` and `nox-auditor geojson` to export
  every located network as a GeoJSON `FeatureCollection`.
- Duplicate-SSID detection: an ESSID advertised by several BSSIDs is reported as
  a probable evil twin.
- Deep Enterprise analysis: `parse_mana_creds` reads both hostapd-mana formats
  and reports identities, MSCHAPv2 challenges and masked usernames.
- Deep Responder analysis: `parse_responder_log` reports protocol, user, domain,
  challenge and response per captured hash, plus an NTLMv1 finding.
- `tests/test_engine_v21.py`: tests for the new parsers, modules, profiles,
  plugins, GeoJSON export and SSE streaming.

### Changed
- `AuditEngine.run()` accepts an existing session (used for background web runs)
  and a profile; `create_session()` lets a caller pre-create a session.
- Module listing, `plan` and `audit` now include plugin modules; `-m` still wins
  over `--profile`.
- `NoxConfig` gains `plugin_dirs` and `profile`, both persisted in `nox.json`.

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

[2.3.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v2.3.0
[2.2.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v2.2.0
[2.1.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v2.1.0
[2.0.2]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v2.0.2
[2.0.1]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v2.0.1
[2.0.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v2.0.0
[1.1.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v1.1.0
[1.0.0]: https://github.com/abodjmal2004/NOX-WiFi-Auditor/releases/tag/v1.0.0
