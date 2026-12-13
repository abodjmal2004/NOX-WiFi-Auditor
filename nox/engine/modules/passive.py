"""Passive monitoring with Kismet: .netxml import, GPS and rogue-AP detection.

Kismet sees management, control and data frames, detects rogue APs, logs GPS
and can export .netxml. NOX runs it headless, imports the networks, flags
duplicate SSIDs (a classic evil-twin sign) and writes a GeoJSON map layer.
"""

from __future__ import annotations

import json
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional

from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext


def _gps(network: ET.Element) -> Optional[Dict[str, float]]:
    gps = network.find("gps-info")
    if gps is None:
        return None
    def number(tag: str) -> Optional[float]:
        value = gps.findtext(tag)
        try:
            return float(value) if value not in (None, "") else None
        except (TypeError, ValueError):
            return None
    lat = number("peak-lat") or number("max-lat") or number("min-lat")
    lon = number("peak-lon") or number("max-lon") or number("min-lon")
    if lat is None or lon is None or (lat == 0 and lon == 0):
        return None
    return {"lat": lat, "lon": lon}


def parse_netxml(path: Path) -> List[dict]:
    """Read the subset of Kismet .netxml that NOX needs, including GPS."""
    try:
        root = ET.parse(str(path)).getroot()
    except (ET.ParseError, OSError):
        return []
    networks: List[dict] = []
    for network in root.iter("wireless-network"):
        ssid_element = network.find("SSID")
        ssid = ""
        if ssid_element is not None:
            ssid = (ssid_element.findtext("essid") or "").strip()
        encryption = ""
        for field in network.findall("SSID/encryption"):
            encryption = (field.text or "").strip()
        channel = network.findtext("channel") or ""
        bssid = network.findtext("BSSID") or ""
        clients = len(network.findall("wireless-client"))
        networks.append(
            {
                "bssid": bssid,
                "essid": ssid or "<Hidden>",
                "channel": channel,
                "encryption": encryption or "Unknown",
                "clients": clients,
                "gps": _gps(network),
            }
        )
    return networks


def networks_to_geojson(networks: List[dict]) -> Dict[str, object]:
    features = []
    for network in networks:
        gps = network.get("gps")
        if not gps:
            continue
        features.append(
            {
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": [gps["lon"], gps["lat"]]},
                "properties": {
                    "bssid": network["bssid"],
                    "essid": network["essid"],
                    "channel": network["channel"],
                    "encryption": network["encryption"],
                    "clients": network["clients"],
                },
            }
        )
    return {"type": "FeatureCollection", "features": features}


def find_duplicate_ssids(networks: List[dict]) -> Dict[str, List[str]]:
    """SSIDs advertised by more than one BSSID, a common evil-twin indicator."""
    grouped: Dict[str, List[str]] = {}
    for network in networks:
        essid = network["essid"].strip()
        if not essid or essid == "<Hidden>":
            continue
        grouped.setdefault(essid.casefold(), []).append(network["bssid"])
    return {essid: bssids for essid, bssids in grouped.items() if len(set(bssids)) > 1}


class PassiveModule(Module):
    name = "passive"
    description = "Passive wireless monitoring with Kismet (.netxml, GPS, rogue APs)"
    feature = "passive"
    requires = ("kismet",)

    def plan(self, ctx: ModuleContext) -> List[Command]:
        prefix = ctx.path(f"kismet-{time.strftime('%Y%m%d-%H%M%S')}")
        ctx.log(f"passive: monitoring {ctx.config.interface} with Kismet")
        return [
            Command(
                [
                    "kismet",
                    "-c",
                    ctx.config.interface,
                    "--no-ncurses",
                    "--log-prefix",
                    str(prefix),
                    "--log-types",
                    "kismet,netxml",
                ],
                timeout=ctx.config.limit("capture_seconds"),
                note="kismet passive capture",
            )
        ]

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run:
            return []
        findings: List[Finding] = []
        all_networks: List[dict] = []
        for netxml in sorted(ctx.output_dir.glob("kismet-*.netxml")):
            ctx.register_capture("kismet-netxml", netxml)
            networks = parse_netxml(netxml)
            all_networks.extend(networks)
            for network in networks:
                value = network["encryption"].upper()
                if "OPEN" in value or not value:
                    findings.append(
                        Finding(
                            severity="medium",
                            title=f"Open or unprotected network seen by Kismet: {network['essid']}",
                            detail=f"{network['bssid']} channel {network['channel']} with {network['clients']} client(s).",
                            target=network["bssid"],
                            evidence=network["encryption"],
                        )
                    )
                if "WEP" in value:
                    findings.append(
                        Finding(
                            severity="critical",
                            title=f"WEP network seen by Kismet: {network['essid']}",
                            detail=f"{network['bssid']} still uses WEP.",
                            target=network["bssid"],
                            evidence=network["encryption"],
                        )
                    )

        duplicates = find_duplicate_ssids(all_networks)
        for essid, bssids in duplicates.items():
            findings.append(
                Finding(
                    severity="high",
                    title=f"SSID advertised by {len(set(bssids))} BSSIDs: {essid}",
                    detail=(
                        "Multiple access points use the same SSID ("
                        + ", ".join(sorted(set(bssids))[:6])
                        + "). Confirm this is a legitimate roaming setup and not an evil twin."
                    ),
                    evidence="duplicate SSID",
                )
            )

        geojson = networks_to_geojson(all_networks)
        if geojson["features"]:
            path = ctx.path(f"kismet-{time.strftime('%Y%m%d-%H%M%S')}.geojson")
            path.write_text(json.dumps(geojson, indent=2), encoding="utf-8")
            ctx.register_capture("kismet-geojson", path)
            ctx.log(f"passive: wrote {len(geojson['features'])} GPS points to {path}")
        return findings
