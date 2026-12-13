# NOX Roadmap - from scanner to full audit platform

NOX started as a WiFi scanner with reports. The goal of this roadmap is to
combine the strongest capabilities of the established wireless security tools
(bettercap, Wifite2, Airgeddon, Wifiphisher, Pwnagotchi, aircrack-ng, hcxtools,
Kismet, Responder, eaphammer) into one framework that is **more stable, more
scriptable and easier to report from** than any of them.

The differentiator is not "one more attack tool". It is the only project in the
space that treats an audit as a reproducible engagement: feature flags, scope,
session database, command audit trail, findings, risk score and a shareable
report, with a clean Python API and tests.

## Design principles

1. **Orchestrate, do not reimplement.** NOX drives the best binary for each job
   (airodump-ng, hcxdumptool, hashcat, hostapd, Kismet) and parses its output.
2. **Everything is switchable.** Every capability is a feature flag that can be
   turned on or off from the CLI, the config file or the dashboard.
3. **Safe by default.** Dry-run is the default, active attacks are off, real
   runs need `--authorized`, target modules need a scope entry.
4. **Testable without hardware.** Modules build commands; a dry-run runner and
   fixtures make the whole pipeline testable in CI.
5. **Stable contracts.** Reports and session exports are versioned JSON.

## Phases

### Phase 1 - Engine foundations (v2.0)
- [x] Feature flags, config file and scope rules (`nox/engine/config.py`)
- [x] Dry-run/subprocess runners with a global runtime budget (`runner.py`)
- [x] Tool registry, per-feature readiness and doctor (`capabilities.py`)
- [x] SQLite sessions, commands, captures and findings (`session.py`)
- [x] Module base class with authorization/scope guards (`modules/base.py`)
- [x] Risk scoring and severity model (`findings.py`)

### Phase 2 - Recon and capture (v2.0)
- [x] Active discovery with airodump-ng and encryption findings
- [x] Passive monitoring with Kismet (.netxml import)
- [x] PMKID capture with hcxdumptool + hcxpcapngtool conversion
- [x] Targeted handshake capture with bounded deauth and hashcat conversion
- [x] Bounded deauthentication module

### Phase 3 - Active attacks, opt-in (v2.0)
- [x] WPS discovery (wash) and pixie dust (reaver/bully)
- [x] Rogue AP + captive portal (hostapd + dnsmasq) config generation
- [x] WPA-Enterprise capture (hostapd-mana)
- [x] Responder (LLMNR/NBT-NS/mDNS) wrapper
- [x] bettercap caplet generation
- [x] WPS PIN brute force with lockout/rate-limit detection (v2.1)
- [x] Deeper Enterprise/Responder analysis: MSCHAPv2 challenges and per-protocol findings (v2.1)

### Phase 4 - Cracking and reporting (v2.0)
- [x] hashcat pipeline (22000/2500, rules, masks, potfile)
- [x] Unified report with findings, score, grade and captures
- [x] `report --session` from the session database

### Phase 5 - Interface and automation (v2.0)
- [x] REST API + web dashboard (feature `web`)
- [x] Feature toggles from the dashboard
- [x] Live run log streaming over Server-Sent Events (v2.1)
- [ ] Scheduler and recurring audits (v2.2)

### Phase 6 - Ecosystem (v2.1+)
- [x] Plugin entry points (`nox.plugins`) and plugin directories so third parties add modules
- [x] Attack profiles (quick / full / stealth) as built-in presets
- [ ] Profiles as a YAML file so users can define their own
- [x] GPS and map export from Kismet logs (`nox-auditor geojson`)
- [ ] Debian/Kali package and a Docker image with the toolchain
- [ ] Comparison page in the README against the tools above

### Phase 7 - Operator experience (v2.2)
- [x] `attack` command: scan, ranked target picker, per-target chain, hashcat, report
- [x] Interface preparation: monitor mode, MAC randomisation, injection test
- [x] WPA3-SAE and transition-mode downgrade assessment
- [x] Captive portal scenarios with a logging portal server
- [x] Beacon flood (mdk4) and wordlist merge/filter/time estimates
- [x] Resume an interrupted attack from its session (v2.3)
- [x] Same attack flow from the web dashboard (v2.3)
- [x] 5 GHz / `--band abg` scanning, PMF state per AP, karma attack (v2.3)

## Stability plan

- CI: ruff + pytest on Python 3.9-3.13 for every push.
- Every module ships command-builder unit tests; parsing is fixture-tested.
- No module may block the process: all external calls have timeouts and a
  global runtime budget.
- Report and session schemas are versioned; changes require a migration note.
- Release notes list every feature flag change.
