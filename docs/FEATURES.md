# NOX compared with the established wireless tools

The point of this table is honesty, not marketing. Each tool below is excellent
at what it was built for, and NOX does not replace them: it drives them. What
NOX adds is the audit layer around them - sessions, scope, findings, scoring,
reports and a switch for every capability.

Legend: **yes** = built in or orchestrated by the tool, **partial** = possible
with extra setup or a limited version, **no** = not part of the project.

| Capability | NOX v2 | bettercap | Wifite2 | Airgeddon | Wifiphisher | aircrack-ng | hcxdumptool | Kismet | Responder |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AP and client discovery | yes | yes | yes | yes | partial | yes | no | yes | no |
| Passive monitoring / IDS | yes (Kismet) | partial | no | no | no | no | no | yes | no |
| WPA/WPA2 handshake capture | yes | partial | yes | yes | no | yes | yes | partial | no |
| PMKID capture | yes (hcxdumptool) | no | yes | yes | no | partial | yes | no | no |
| WPS discovery + pixie dust | yes | no | yes | yes | no | no | no | no | no |
| Bounded deauth test | yes | yes | yes | yes | no | yes | no | no | no |
| Evil twin / rogue AP | yes (configs) | partial | no | yes | yes | partial | no | no | no |
| Captive portal | yes (template) | no | no | yes | yes | no | no | no | no |
| WPA-Enterprise / EAP capture | yes (hostapd-mana) | no | no | partial | no | no | no | no | no |
| LLMNR/NBT-NS/mDNS poisoning | yes (Responder) | no | no | no | no | no | no | no | yes |
| Offline cracking pipeline | yes (hashcat) | no | yes | yes | no | yes | no | no | no |
| Shareable audit report | yes | no | no | partial | no | no | no | partial | no |
| Risk score and grade | yes | no | no | no | no | no | no | no | no |
| Session database + command trail | yes | partial | partial | no | no | no | no | no | no |
| Feature flags per capability | yes | partial | no | no | no | no | no | no | no |
| Scope allow-list and dry run | yes | no | no | no | no | no | no | no | no |
| REST API | yes | yes | no | no | no | no | no | yes | no |
| Web dashboard | yes | yes | no | no | no | no | no | yes | no |
| Installable package (PyPI) | yes | yes (binaries) | yes | yes (script) | yes | yes | yes | yes | yes |
| Automated test suite | yes | partial | no | no | no | yes | no | partial | no |
| WPS PIN brute force with lockout/rate-limit detection | yes | yes | yes | no | no | no | no | no | no |
| GPS-aware capture and GeoJSON map export | yes (Kismet) | partial | no | no | no | no | no | yes | no |
| Duplicate-SSID (evil twin) detection | yes | no | no | no | no | no | no | partial | no |
| Plugin modules (entry points + directories) | yes | no | no | no | no | no | no | no | no |
| Live run log streaming (SSE) | yes | yes | no | no | no | no | no | yes | no |
| One-flag attack profiles (quick/full/stealth) | yes | no | yes (menus) | yes (menus) | no | no | no | no | no |
| One-command attack chain (scan → pick → capture → crack → report) | yes | no | yes | partial | no | no | no | no | no |
| Ranked, interactive target picker | yes | yes | yes | yes | no | no | no | no | no |
| Monitor mode + MAC randomisation + injection test | yes | partial | yes | yes | no | no | no | no | no |
| WPA3 / transition-mode downgrade check | yes | no | partial | partial | no | no | no | no | no |
| Captive portal scenarios with credential logging | yes | no | no | yes | yes | no | no | no | no |
| Beacon flood | yes (mdk4) | no | no | yes | no | no | partial | no | no |
| Wordlist merge/dedupe/time estimate | yes | no | partial | no | no | no | no | no | no |
| Resumable attacks from the session | yes | yes | partial | no | no | no | no | no | no |
| Attack flow from the web dashboard | yes | no | no | no | no | no | no | no | no |
| 5 GHz / dual-band scanning | yes | partial | yes | yes | no | yes | yes | partial | no |
| PMF (802.11w) state per AP | yes | no | no | no | no | no | yes | no | no |
| Karma AP (hostapd-mana) | yes | no | partial | yes | no | no | no | no | yes |

## Where each tool is stronger, and what NOX does about it

**bettercap** has a deeper MITM engine (ARP/DNS spoofing, HTTP proxy, BLE, HID)
and a mature event system. NOX generates bettercap caplets instead of competing:
the `bettercap` module writes a reviewable caplet and runs it, so the audit
session still records what happened.

**Wifite2** automates target selection and cracking end to end. NOX keeps the
operator in the loop on purpose (scope + authorization) but copies the useful
part: one command runs capture, conversion and hashcat.

**Airgeddon** has the widest attack menu in Bash. NOX ports the high-value
pieces as Python modules (WPS pixie dust and lock-aware PIN brute force, evil
twin, enterprise) with generated configs you can read before running.

**Wifite2 / Reaver** brute force the WPS PIN but report progress as text. NOX's
`wps-brute` module runs reaver with a bounded delay and PIN timeout, then parses
the log for the PIN, the PSK, AP lockouts and rate limiting, and turns each of
those into a finding instead of a scrolling terminal.

**Kismet** is the passive engine, and its GPS support is excellent; what it does
not do is hand you a map layer and a risk report. NOX parses `.netxml` (including
`gps-info`), flags an SSID advertised by several BSSIDs as a probable evil twin,
and `nox-auditor geojson` exports every located network as a GeoJSON
`FeatureCollection` for QGIS, kepler.gl or MapLibre.

**Wifite2** wins on flow: scan, pick, attack, crack. NOX's `attack` command copies
that flow (ranked table, `1,3-5` selection, one chain per target) but keeps the
part Wifite2 leaves out: the chosen targets are added to the scope, every step is
recorded, and the result is a report instead of a terminal.

**Wifiphisher** has the best phishing pages. NOX ships four reviewable scenarios
(`default`, `router-update`, `wifi-password`, `staff-login`) with a stdlib portal
server that logs submissions into the session directory; each submission becomes
a masked critical finding in the report.

**Wifiphisher** has polished phishing scenarios. NOX ships a neutral captive
portal template; scenarios can be added as files without touching code.

**aircrack-ng / hcxdumptool / Kismet / Responder** are the engines. NOX calls
them, parses their output and turns it into findings, which is exactly the layer
they intentionally do not provide.

## Design consequences

Because NOX orchestrates binaries, installing it is light (no compiler, no GPU
dependency) and every module is testable with a dry-run runner. The trade-off is
that the external tools must be installed; `nox-auditor doctor` and the dashboard
show exactly which ones are missing for each feature.
