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
| Attack mode | one command: recon (2.4/5 GHz) → ranked target table → pick targets → PMKID + handshake + WPA3 + PMF + WPS → hashcat → report, resumable from the session |
| Interface prep | kill interfering services, monitor/managed mode, MAC randomise/restore, injection test |
| Discovery | airodump-ng capture with encryption findings; hidden SSID detection |
| Passive | Kismet headless capture, `.netxml` import, GPS, GeoJSON map export, duplicate-SSID (evil twin) detection |
| PMKID | hcxdumptool capture, hcxpcapngtool conversion, hash count findings |
| Handshake | channel-targeted capture, bounded deauth, hashcat 22000 conversion |
| Deauth test | capped burst that proves 802.11w/MFP is missing (opt-in) |
| WPA3 | SAE-only detection, transition-mode downgrade with forced WPA2 handshake (opt-in) |
| PMF | 802.11w state per AP: required, transition (MFP-capable) or absent |
| WPS | wash discovery, reaver pixie dust and lock-aware PIN brute force (opt-in) |
| Evil twin | generated hostapd + dnsmasq + captive portal with four scenarios, and submitted-credential findings (opt-in) |
| Beacon flood | mdk4 beacon flood with a logged SSID list, to test client behaviour (opt-in) |
| Karma | hostapd-mana karma AP that answers every probe request (opt-in) |
| Enterprise | hostapd-mana profile, EAP identity capture and MSCHAPv2 challenge findings (opt-in) |
| Responder | LLMNR/NBT-NS/mDNS poisoning, analyze mode by default, per-protocol hash findings (opt-in) |
| Cracking | hashcat 22000/2500 with potfile, rules and masks |
| Wordlists | merge, dedupe and length-filter wordlists with time estimates before cracking |
| MITM | bettercap caplet generation |
| Reporting | one JSON/Markdown/HTML report with findings, risk score and grade |
| Dashboard | REST API and single-page web UI with live feature toggles and a streaming run log (SSE) |
| Profiles | `quick`, `full` and `stealth` presets that set modules and feature flags in one flag |
| Plugins | third-party modules from `nox.plugins` entry points or a directory, shown next to the built-ins |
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

### Profiles: one flag instead of ten

```bash
nox-auditor plan --profile quick       # recon + PMKID + handshake
nox-auditor audit --profile stealth --authorized --execute    # passive only, transmits nothing
nox-auditor audit --profile full --authorized --execute --scope-ssid HomeLab
```

| Profile | Modules | What it switches on |
| --- | --- | --- |
| `quick` | recon, pmkid, handshake | nothing active |
| `full` | every registered module | deauth, evil twin, enterprise, responder |
| `stealth` | passive (Kismet) | turns recon and deauth off |

`-m/--module` always wins over a profile, so you can start from `quick` and add
one module.

### Attack mode: one command, Wifite-style

`attack` scans, ranks the networks it found, lets you pick targets, runs the
capture chain on each of them and cracks whatever it caught — all in one
session, so the report covers the whole engagement.

```bash
# See the whole plan first (dry run, nothing is transmitted)
nox-auditor attack --authorized --limit 3

# Real run on your lab, choosing targets from a numbered table
sudo nox-auditor attack -i wlan0mon --authorized --execute --pick \
  --min-signal -70 --encryption wpa2,wpa3 --limit 2 -f html -o attack.html

# Replay an earlier scan instead of scanning again
nox-auditor attack --authorized --from-json scan.json --pick --no-wps
```

The ranked table puts weak ciphers first (WEP → WPA → WPA2 → WPA3 → Open) and
then the strongest signal, and every picked BSSID is added to the scope
automatically — you chose it, so it is in scope. The chain per target is PMKID,
handshake, WPA3 (when the feature is on) and WPS pixie dust (unless `--no-wps`),
followed by hashcat on every `.22000` file (unless `--no-crack`).

Scan 5 GHz as well with `--band a` (5 GHz only) or `--band abg` (both bands;
airodump-ng hops channels for you), and pin one channel with
`--option channel=36`.

**Interrupted?** The plan is written to the session before the first command:
each target is `pending`, `running`, `done`, `failed` or `skipped`, and
`--resume` picks up exactly the pending and failed ones.

```bash
nox-auditor attack --authorized --resume 94f8629aa495
nox-auditor show 94f8629aa495          # attack_targets + progress in the JSON
```

**From the dashboard** the same flow is a button: *Load targets from the latest
recon* fills a table with checkboxes (signal, encryption and band filters), and
*Attack selected targets* streams the session log exactly like a normal run and
links the report when it finishes. The REST side is `GET /api/targets`,
`POST /api/attack` and `GET /api/sessions/{id}/attack`.

Before the first capture, prepare the card the same way the other suites do:

```bash
sudo nox-auditor audit -m interface --authorized --execute \
  --option mac=random --option injection_test=1
```

That stops NetworkManager/wpa_supplicant, switches the interface to monitor
mode, randomises the MAC and verifies injection — each step recorded in the
session.

### Captive portal scenarios

The evil-twin module now writes a working portal instead of a static page:
`portal.html`, `success.html` and a stdlib-only `portal_server.py` that logs
every submitted form to `portal-creds.log` and redirects to the success page.
Every submission becomes a masked finding.

```bash
sudo nox-auditor audit -m evil-twin --bssid aa:bb:cc:dd:ee:ff --channel 6 \
  --scope-bssid aa:bb:cc:dd:ee:ff --authorized --execute \
  --option portal=router-update --option portal_port=80
```

| `--option portal=` | The page claims |
| --- | --- |
| `default` | the network needs a quick confirmation |
| `router-update` | a critical firmware update needs the router password |
| `wifi-password` | the Wi-Fi password changed and must be re-entered |
| `staff-login` | a corporate single sign-on is required |

Only use these against networks and people who agreed to the test — the portal
captures real credentials, which is exactly why the report masks them.

### Wordlists before hashcat

```bash
nox-auditor wordlist rockyou.txt common-passwords.txt --min-length 8 -o wpa.txt --stats
```

`wordlist` merges, deduplicates and filters by length, and prints word count,
length range and an estimated cracking time at 100k H/s so you know what you
are starting before hashcat does.

### Plugins: your module, next to the built-ins

A plugin is a normal `Module` subclass exported as `MODULES` (or `module`) from a
Python file, or registered under the `nox.plugins` entry point group:

```python
# my_plugins/rogue_check.py
from nox.engine.findings import ModuleResult
from nox.engine.modules.base import Module


class RogueCheck(Module):
    name = "rogue-check"
    feature = "recon"          # must be one of the existing feature flags
    description = "Flag APs whose SSID is advertised by several BSSIDs"

    def run(self, ctx):
        ctx.log("looking for duplicate SSIDs")
        return ModuleResult(module=self.name, executed=False, skipped_reason="example")


MODULES = [RogueCheck()]
```

```bash
nox-auditor plugins --plugin-dir ./my_plugins     # what loaded, from where
nox-auditor modules --plugin-dir ./my_plugins     # built-ins + plugins
nox-auditor audit -m rogue-check --plugin-dir ./my_plugins --authorized
NOX_PLUGIN_DIR=./my_plugins nox-auditor plugins   # or via the environment
```

Plugins are listed with their source in `nox-auditor modules`, in the session
log and in `/api/plugins`. A plugin cannot replace a built-in module, must use a
known feature flag, and a broken plugin is reported instead of taking the
framework down. `~/.config/nox/plugins` is loaded automatically when it exists.

### Mapping Kismet captures

```bash
nox-auditor geojson --out-dir nox-out -o nox-out/map.geojson
```

Every `kismet-*.netxml` with `gps-info` becomes a GeoJSON `FeatureCollection`
(BSSID, ESSID, channel, encryption, client count), ready for QGIS, kepler.gl or
any Leaflet/MapLibre layer. The passive module also flags an SSID advertised by
more than one BSSID as a likely evil twin.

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
the HTML/Markdown report. Runs start in the background and their session log is
streamed into the page with Server-Sent Events, so you watch a capture happen
instead of waiting for a spinner. The same data is available over the REST API
(`/api/status`, `/api/features/{name}`, `/api/run`, `/api/run` with
`"background": true`, `/api/sessions/{id}/events`, `/api/plugins`,
`/api/sessions/{id}/report`).
Set `NOX_WEB_TOKEN` to require an `X-NOX-Token` header, and keep the bind
address on localhost.

![Live run log in the dashboard](assets/screenshots/live-log.png)

A background run streaming into the dashboard: every module, every command and
every skip reason appears as it happens.

Attack mode in the same dashboard: pick the targets (5 GHz channels included),
tick them and start the chain; the log streams under the table and ends with a
link to the report.

![Attack mode target picker in the dashboard](assets/screenshots/attack-mode.png)

![Attack chain running from the dashboard](assets/screenshots/attack-log.png)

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
- [x] Live run log streaming into the dashboard over SSE (v2.1).
- [x] Plugin entry points and plugin directories for third-party modules (v2.1).
- [x] Attack profiles: quick / full / stealth (v2.1).
- [x] GPS and GeoJSON map export from Kismet captures, duplicate-SSID detection (v2.1).
- [x] WPS PIN brute force with lockout detection (v2.1).
- [x] Attack mode with ranked target picker, interface prep and wordlist tools (v2.2).
- [x] WPA3/transition-mode downgrade checks and beacon flood (v2.2).
- [x] Captive portal scenarios with logged, masked credential findings (v2.2).
- [x] Resumable attacks: the plan lives in the session, `--resume` finishes the pending targets (v2.3).
- [x] Attack flow in the web dashboard: target table, selection, live log (v2.3).
- [x] 5 GHz / `--band abg` scanning, PMF state per AP and the karma attack (v2.3).
- [ ] Multi-interface simultaneous scanning and attacking.
- [ ] PDF export and a YAML profile file.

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
