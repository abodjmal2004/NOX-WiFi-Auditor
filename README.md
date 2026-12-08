<p align="center">
  <img src="assets/nox_animated_gif.gif" alt="NOX WiFi Auditor Banner" width="800">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/NOX-WiFi--Auditor-blue?style=for-the-badge&logo=wi-fi&logoColor=white" alt="NOX Badge">
  <img src="https://img.shields.io/github/license/abodjmal2004/NOX-WiFi-Auditor?style=for-the-badge" alt="License">
  <img src="https://img.shields.io/github/stars/abodjmal2004/NOX-WiFi-Auditor?style=for-the-badge" alt="Stars">
  <a href="https://github.com/abodjmal2004/NOX-WiFi-Auditor/actions/workflows/ci.yml"><img src="https://github.com/abodjmal2004/NOX-WiFi-Auditor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/nox-wifi-auditor/"><img src="https://img.shields.io/pypi/v/nox-wifi-auditor?style=for-the-badge" alt="PyPI"></a>
  <a href="https://pypi.org/project/nox-wifi-auditor/"><img src="https://img.shields.io/pypi/pyversions/nox-wifi-auditor?style=for-the-badge" alt="Python"></a>
</p>

<p align="center">
  <strong>Advanced Modular Wireless Auditing Framework</strong><br>
  <i>Empowering Security Researchers with Automated Intelligence</i>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9+-blue.svg?style=flat-square&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Linux-lightgrey.svg?style=flat-square&logo=linux&logoColor=white" alt="Platform">
</p>

---

## 📖 Overview

<p align="center">
  <img src="assets/logo.png" alt="NOX Owl Logo" width="200">
</p>

**NOX WiFi Auditor** is a professional-grade, modular wireless security framework designed for automated penetration testing. It bridges the gap between classic tools and modern automation, providing a stable, extensible, and high-performance environment for auditing WPA/WPA2/WPA3 networks.

---

## 🚀 Key Features

NOX v2 is an **audit engine**, not a pile of scripts. Every capability is a module
with a feature flag, a tool dependency, a command builder and a finding parser,
and every run is stored as a reproducible session. See
[docs/FEATURES.md](docs/FEATURES.md) for the comparison with bettercap, Wifite2,
Airgeddon, Wifiphisher, aircrack-ng, hcxdumptool, Kismet and Responder.

| Area | What NOX does |
| --- | --- |
| Discovery | airodump-ng capture with encryption findings; hidden SSID detection |
| Passive | Kismet headless capture and `.netxml` import |
| PMKID | hcxdumptool capture, hcxpcapngtool conversion, hash count findings |
| Handshake | channel-targeted capture, bounded deauth, hashcat 22000 conversion |
| Deauth test | capped burst that proves 802.11w/MFP is missing (opt-in) |
| WPS | wash discovery and reaver pixie dust (opt-in) |
| Evil twin | generated hostapd + dnsmasq + captive portal set (opt-in) |
| Enterprise | hostapd-mana profile and EAP credential capture (opt-in) |
| Responder | LLMNR/NBT-NS/mDNS poisoning, analyze mode by default (opt-in) |
| Cracking | hashcat 22000/2500 with potfile, rules and masks |
| MITM | bettercap caplet generation |
| Reporting | one JSON/Markdown/HTML report with findings, risk score and grade |
| Dashboard | REST API and single-page web UI with live feature toggles |
| Safety | dry-run default, scope allow-list, bounded commands, command audit trail |

### Why NOX and not one more script?

The established tools are excellent at **execution**; almost none of them treats
an engagement as a **record**: a session with the exact commands that ran, the
captures that were written, findings with severity, a 0-100 risk score and a
report you can hand to a client. NOX orchestrates the best binary for each job
instead of reimplementing packet capture, and keeps everything testable without
hardware through a dry-run runner. The comparison table and the roadmap are in
[docs/FEATURES.md](docs/FEATURES.md) and [docs/ROADMAP.md](docs/ROADMAP.md).

---

## 📂 Project Structure

```text
NOX-WiFi-Auditor/
├── nox/
│   ├── core/       # Configuration, Database, and UI logic
│   ├── engine/     # Feature flags, modules, sessions, scoring, reporting, web
│   │   └── modules # recon, passive, pmkid, handshake, deauth, wps, evil twin, enterprise, responder, crack, bettercap
│   ├── interface/  # Wireless hardware management
│   ├── scanner/    # Network discovery and analysis
│   ├── attacks/    # Attack vector implementations
│   ├── models/     # Data objects and models
│   └── tools/      # External tool wrappers
├── assets/         # Project visual assets (GIFs, Logos)
├── nox-auditor.py  # Main entry point (Launcher)
├── test_wordlist.txt # Fast-track testing dictionary
└── README.md       # Professional Documentation
```

---

## 📥 Installation

### From PyPI (recommended)

```bash
pipx install nox-wifi-auditor
nox-auditor doctor
```

`pipx` keeps the tool isolated; plain `pip install nox-wifi-auditor` works too, and the repository is still the place for the latest code.

### Requirements
- **OS**: Kali Linux, Parrot Security, or any Linux with monitor mode and packet injection.
- **Hardware**: a wireless adapter that supports **monitor mode** and **packet injection**.
- **Tools**: `aircrack-ng`, `iw`; optional `hcxdumptool`, `hcxtools`, `hashcat`, `hostapd`, `hostapd-mana`, `dnsmasq`, `kismet`, `reaver`, `wash`, `bettercap`, `responder`.

```bash
sudo apt update && sudo apt install aircrack-ng iw hcxdumptool hcxtools hashcat hostapd dnsmasq kismet reaver bettercap -y
nox-auditor doctor      # tells you exactly what is missing
```

### From source

```bash
git clone https://github.com/abodjmal2004/NOX-WiFi-Auditor.git
cd NOX-WiFi-Auditor
pip install -e ".[dev]"
pytest
```

---

## 🎮 Usage

### Scriptable CLI

Every command is non-interactive and safe to run from a script, a cron job or a CI pipeline. Scanning needs root, a monitor-mode interface and an explicit confirmation that you are allowed to audit the area:

```bash
sudo nox-auditor scan -i wlan0mon -d 60 -f json -o scan.json --authorized
nox-auditor report -i scan.json -f md -o report.md
nox-auditor report -i scan.json -f html -o report.html
nox-auditor report -i scan.json -f md -o nearby.md --min-signal -70 --encryption wpa2,wpa3 --hide-hidden
nox-auditor doctor
```

`--min-signal` keeps networks at or above the given dBm value. `--encryption` accepts comma-separated categories (`wep`, `wpa`, `wpa2`, `wpa3`, `open`, `unknown`), and `--hide-hidden` removes networks without a visible SSID. The same filters are available on `scan` and `report`.

Install the optional `schema` extra to validate a JSON scan report against the
published Draft 2020-12 schema:

```bash
pip install 'nox-wifi-auditor[schema]'
nox-auditor report -i scan.json --validate
```

`report` also accepts a raw `airodump-ng` CSV, so you can audit a capture made earlier:

```bash
nox-auditor report -i capture-01.csv -f html -o audit.html
```

| Command | What it does |
| --- | --- |
| `nox-auditor doctor` | Checks every external tool, prints the exact `apt install` line |
| `nox-auditor scan` | Fixed-duration capture, parsed and rendered in `json`, `md` or `html` |
| `nox-auditor report` | Converts a scan JSON or a raw airodump CSV into a report |
| `nox-auditor report --validate` | Validates report data against the published JSON Schema |
| `--min-signal -70` | Keep only networks at least this strong |
| `--encryption wpa2,wpa3` | Keep only the given encryption classes |
| `--hide-hidden` | Drop networks without a visible SSID |
| `nox-auditor interactive` | The classic menu (same as `sudo python3 nox-auditor.py`) |

Reports include a table of every network (SSID, BSSID, channel, signal, encryption, clients) and plain-language recommendations: WEP is flagged as broken, WPA/TKIP as deprecated, open networks as unencrypted, WPA3 as current. The JSON report is versioned (`"schema": 1`) so other tools can consume it.

### The audit engine (v2)

`audit` runs any combination of modules, stores everything in a SQLite session and
renders a report. It is a **dry run by default**: it prints every command it would
run. Add `--execute` only when you have a scope and written permission.

```bash
# 1. See what would run - no hardware needed, nothing is executed
nox-auditor plan -m recon,pmkid -i wlan0mon

# 2. Real recon on your own lab
sudo nox-auditor audit -m recon,passive -i wlan0mon --authorized --execute \
  --scope-ssid HomeLab -f html -o lab-report.html

# 3. Target one AP: handshake + PMKID + WPS check
sudo nox-auditor audit -m handshake,pmkid,wps -i wlan0mon \
  --bssid aa:bb:cc:dd:ee:ff --essid HomeLab --channel 6 \
  --scope-bssid aa:bb:cc:dd:ee:ff --authorized --execute

# 4. Crack the captured hashes
sudo nox-auditor audit -m crack --option hash_file=./nox-out/hs-*.22000 \
  --option wordlist=/usr/share/wordlists/rockyou.txt --authorized --execute

# 5. Read sessions back
nox-auditor sessions
nox-auditor report --session <id> -f md
nox-auditor show <id>            # full JSON export
```

Every feature can be switched off, per run or permanently:

```bash
nox-auditor features                       # table: state + missing tools
nox-auditor features --disable deauth,responder --save
nox-auditor audit ... --enable deauth      # for one run only
```

Active attacks (`deauth`, `evil_twin`, `enterprise`, `responder`) are **off by
default**. Target modules require the target to be inside the scope allow-list
(`--scope-bssid` / `--scope-ssid`), and a live run without a scope is refused
unless you pass `--allow-any-target` and accept responsibility.

### Web dashboard

```bash
pipx install "nox-wifi-auditor[web]"
nox-auditor web --authorized --execute --host 127.0.0.1 --port 8765
```

![NOX dashboard](assets/screenshots/dashboard.png)

The dashboard shows feature readiness (which binaries are missing), lets you
toggle features, starts audits, lists sessions with their risk score and opens
the HTML/Markdown report. The same data is available over the REST API
(`/api/status`, `/api/features/{name}`, `/api/run`, `/api/sessions/{id}/report`).
Set `NOX_WEB_TOKEN` to require an `X-NOX-Token` header, and keep the bind
address on localhost.

![NOX audit report](assets/screenshots/report.png)

The same run as a report, with findings, risk score, grade, networks and captures.

![NOX CLI](assets/screenshots/cli.png)

### Library use of the engine

```python
from nox.engine import AuditEngine, NoxConfig
from nox.engine.runner import DryRunRunner

config = NoxConfig(interface="wlan0mon", authorized=True, dry_run=True)
engine = AuditEngine(config=config, runner=DryRunRunner(), output_dir="nox-out")
outcome = engine.run(modules=["recon", "pmkid"])
print(outcome.summary)          # score, grade, worst severity
print(outcome.results[0].commands)
```

### Interactive mode

```bash
sudo nox-auditor interactive
```

### Library use

The parsers and reports are importable and hardware-free, which is what the test suite runs against:

```python
from nox.parser import parse_airodump_csv
from nox.report import ScanReport

targets = parse_airodump_csv(open("capture-01.csv").read())
print(ScanReport.create("wlan0mon", targets).to_markdown())
```

---

## 🗺 Roadmap

- [x] Installable package on PyPI with a scriptable CLI.
- [x] JSON / Markdown / HTML audit reports.
- [x] Environment doctor and CI test suite.
- [x] Audit engine: feature flags, scope, dry-run runner, sessions (v2.0).
- [x] Modules for recon, Kismet, PMKID, handshake, deauth, WPS, evil twin, enterprise, Responder, hashcat, bettercap (v2.0).
- [x] Unified report with risk score and grade, plus `report --session` (v2.0).
- [x] Web dashboard and REST API (v2.0).
- [ ] Multi-interface simultaneous scanning and attacking.
- [ ] Live scan streaming over websockets.
- [ ] Plugin entry points for third-party modules.
- [ ] PDF export and attack profiles (quick / full / stealth).

The full plan, design principles and stability guarantees live in
[docs/ROADMAP.md](docs/ROADMAP.md).

---

## ⚖️ Legal Disclaimer

> **WARNING**: This software is intended for **educational purposes** and **authorized security auditing** only. Unauthorized access to wireless networks is illegal. The developer is not responsible for any misuse of this tool. Use it ethically and legally.

---

## 🤝 Contributing

New modules, hardware fixes, and documentation are all welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request — the short version is: keep modules self-contained under `nox/`, never hard-code an interface name, and test against your own lab network. Good starting points are the issues labelled [`good first issue`](https://github.com/abodjmal2004/NOX-WiFi-Auditor/labels/good%20first%20issue).

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

---

## 📜 License

Released under the [MIT License](LICENSE) — Copyright (c) 2026 Abd Alrahman Shohada. Use it legally, and keep the license notice in forks and redistributions.

---

## 👤 Developer & Support

<div align="center">
  <p><strong>Developed by Abd Alrahman Shohada</strong></p>
  <a href="https://t.me/G0C_C">
    <img src="https://img.shields.io/badge/Telegram-Join%20Channel-blue?style=for-the-badge&logo=telegram" alt="Telegram">
  </a>
</div>

<p align="center">
  <i>"Automating the art of wireless auditing."</i>
</p>
