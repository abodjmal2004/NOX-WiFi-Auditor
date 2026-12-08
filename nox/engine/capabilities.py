"""External tool registry: what NOX needs, why, and what is installed.

The framework deliberately orchestrates the best tool for each job instead of
reimplementing packet capture: aircrack-ng for discovery, hcxdumptool for
PMKID, hashcat for cracking, hostapd(-mana) for rogue APs, Kismet for passive
monitoring. This module maps features to binaries and reports readiness.
"""

from __future__ import annotations

import shutil
import subprocess
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class Tool:
    binary: str
    purpose: str
    package: str
    features: Tuple[str, ...] = ()
    required: bool = False
    optional: bool = False
    version_args: Optional[Tuple[str, ...]] = ("--version",)


TOOLS: Dict[str, Tool] = {
    "airmon-ng": Tool("airmon-ng", "monitor-mode management", "aircrack-ng", ("recon", "handshake", "deauth", "pmkid"), version_args=None),
    "airodump-ng": Tool("airodump-ng", "discovery and capture", "aircrack-ng", ("recon", "handshake"), required=True, version_args=None),
    "aireplay-ng": Tool("aireplay-ng", "deauthentication and injection", "aircrack-ng", ("deauth", "handshake"), version_args=None),
    "hcxdumptool": Tool("hcxdumptool", "fast PMKID/handshake capture", "hcxdumptool", ("pmkid",)),
    "hcxpcapngtool": Tool("hcxpcapngtool", "pcapng to hashcat conversion", "hcxtools", ("pmkid", "handshake")),
    "hashcat": Tool("hashcat", "offline WPA cracking", "hashcat", ("crack",)),
    "wash": Tool("wash", "WPS access point discovery", "reaver", ("wps",), version_args=None),
    "reaver": Tool("reaver", "WPS attacks", "reaver", ("wps",), version_args=None),
    "bully": Tool("bully", "WPS pixie dust alternative", "bully", ("wps",), optional=True),
    "hostapd": Tool("hostapd", "rogue access point", "hostapd", ("evil_twin",), version_args=("-v",)),
    "hostapd-mana": Tool("hostapd-mana", "EAP/enterprise rogue AP and karma", "hostapd-mana", ("enterprise", "evil_twin")),
    "dnsmasq": Tool("dnsmasq", "DHCP/DNS for rogue AP", "dnsmasq", ("evil_twin", "enterprise")),
    "kismet": Tool("kismet", "passive wireless monitoring", "kismet", ("passive",)),
    "bettercap": Tool("bettercap", "MITM and WiFi caplets", "bettercap", ("bettercap",)),
    "responder": Tool("responder", "LLMNR/NBT-NS/mDNS poisoning", "responder", ("responder",)),
    "iw": Tool("iw", "interface and regulatory control", "iw", ("recon", "deauth", "interface", "wpa3")),
    "ip": Tool("ip", "bring interfaces up/down", "iproute2", ("interface",), optional=True),
    "macchanger": Tool("macchanger", "MAC address randomisation", "macchanger", ("interface",), optional=True),
    "mdk4": Tool("mdk4", "beacon flooding and frame tests", "mdk4", ("deauth",), optional=True),
    "python3": Tool("python3", "captive portal server", "python3", ("evil_twin",), optional=True),
    "systemctl": Tool("systemctl", "stop conflicting services", "systemd", ("recon",), optional=True),
}


@dataclass
class ToolStatus:
    name: str
    tool: Tool
    path: Optional[str] = None
    version: str = ""

    @property
    def installed(self) -> bool:
        return self.path is not None


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
NOISE = ("unrecognized option", "invalid option", "for help", "usage:", "please install")


def _clean_version(text: str) -> str:
    line = ANSI_RE.sub("", text or "").strip().splitlines()[0] if (text or "").strip() else ""
    if not line or any(marker in line.lower() for marker in NOISE):
        return ""
    return line[:80]


def _read_version(binary: str, args: Sequence[str]) -> str:
    try:
        completed = subprocess.run(
            [binary, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return _clean_version(completed.stdout or completed.stderr or "")


def detect(names: Optional[Sequence[str]] = None) -> List[ToolStatus]:
    statuses: List[ToolStatus] = []
    for name in names or TOOLS:
        tool = TOOLS[name]
        path = shutil.which(tool.binary)
        version = _read_version(tool.binary, tool.version_args) if path and tool.version_args is not None else ""
        statuses.append(ToolStatus(name=name, tool=tool, path=path, version=version))
    return statuses


def status_map(names: Optional[Sequence[str]] = None) -> Dict[str, ToolStatus]:
    return {status.name: status for status in detect(names)}


def missing_for(features: Sequence[str]) -> List[str]:
    """Binaries needed by the given features that are not installed."""
    wanted = set(features)
    return [
        tool.binary
        for tool in TOOLS.values()
        if not tool.optional and wanted.intersection(tool.features) and shutil.which(tool.binary) is None
    ]


def tools_for(feature: str) -> List[Tool]:
    return [tool for tool in TOOLS.values() if feature in tool.features]


def doctor_text() -> str:
    statuses = detect()
    lines = ["NOX tool status", "=" * 15]
    width = max(len(s.tool.binary) for s in statuses) + 2
    for status in statuses:
        mark = "ok " if status.installed else "-- "
        version = f"  ({status.version})" if status.version else ""
        lines.append(f"[{mark}] {status.tool.binary.ljust(width)} {status.tool.purpose}{version}")
        if not status.installed:
            lines.append(f"       install: {status.tool.package}")
    missing_required = [s.tool.binary for s in statuses if s.tool.required and not s.installed]
    lines.append("")
    lines.append("required missing: " + (", ".join(missing_required) if missing_required else "none"))
    return "\n".join(lines)


def readiness(features: Sequence[str]) -> Dict[str, Dict[str, object]]:
    """Per-feature readiness used by the dashboard."""
    statuses = status_map()
    report: Dict[str, Dict[str, object]] = {}
    for feature in features:
        tools = [tool for tool in tools_for(feature) if not tool.optional]
        missing = [t.binary for t in tools if not statuses[t.binary].installed]
        report[feature] = {
            "ready": not missing,
            "tools": [t.binary for t in tools],
            "missing": missing,
        }
    return report
