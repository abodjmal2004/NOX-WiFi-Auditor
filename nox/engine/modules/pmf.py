"""802.11w (PMF) assessment.

A real PMF bypass does not exist: when management frame protection is
*required*, forged deauth frames are dropped by the client. The useful question
is therefore which mode an AP is in, and ``iw scan`` answers it directly:
MFP-required (deauth blocked), MFP-capable (transition - deauth still works on
clients that did not negotiate PMF) or no PMF at all. NOX reports that instead
of pretending to break PMF.
"""

from __future__ import annotations

import re
from typing import Dict, List

from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext

BSS_RE = re.compile(r"^BSS\s+([0-9a-fA-F:]{17})")


def parse_pmf(text: str) -> Dict[str, Dict[str, str]]:
    """Map BSSID -> {'ssid': ..., 'mfp': 'required'|'capable'|'none'}."""
    networks: Dict[str, Dict[str, str]] = {}
    current = ""
    for line in text.splitlines():
        match = BSS_RE.match(line.strip())
        if match:
            current = match.group(1).lower()
            networks[current] = {"ssid": "", "mfp": "none"}
            continue
        if not current:
            continue
        stripped = line.strip()
        if stripped.lower().startswith("ssid:"):
            networks[current]["ssid"] = stripped.split(":", 1)[1].strip()
        if "MFP-required" in line:
            networks[current]["mfp"] = "required"
        elif "MFP-capable" in line and networks[current]["mfp"] != "required":
            networks[current]["mfp"] = "capable"
    return networks


class PmfModule(Module):
    name = "pmf"
    description = "Check 802.11w/PMF state per AP (required, transition or absent)"
    feature = "recon"
    requires = ("iw",)

    def plan(self, ctx: ModuleContext) -> List[Command]:
        ctx.log(f"pmf: scanning with iw to read RSN capabilities on {ctx.config.interface}")
        return [
            Command(
                ["iw", "dev", ctx.config.interface, "scan"],
                timeout=90,
                note="iw scan: read MFP-required / MFP-capable per BSS",
            )
        ]

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run or not results:
            return []
        networks = parse_pmf("\n".join(result.stdout for result in results))
        findings: List[Finding] = []
        for bssid, network in networks.items():
            essid = network["ssid"] or "<Hidden>"
            mode = network["mfp"]
            if mode == "required":
                findings.append(
                    Finding(
                        severity="info",
                        title=f"PMF required: {essid}",
                        detail=f"{bssid} requires 802.11w, so forged deauth frames are rejected.",
                        target=bssid,
                    )
                )
            elif mode == "capable":
                findings.append(
                    Finding(
                        severity="high",
                        title=f"PMF optional (transition mode): {essid}",
                        detail=(
                            f"{bssid} advertises MFP-capable but not MFP-required. Clients that do not "
                            "negotiate PMF can still be deauthenticated, which enables handshake capture "
                            "and evil-twin attacks. Require PMF."
                        ),
                        target=bssid,
                        evidence="MFP-capable",
                    )
                )
            else:
                findings.append(
                    Finding(
                        severity="medium",
                        title=f"No PMF: {essid}",
                        detail=(
                            f"{bssid} has no management frame protection; deauth frames are accepted, "
                            "so handshake capture and rogue-AP attacks are trivial."
                        ),
                        target=bssid,
                    )
                )
        if not findings:
            ctx.log("pmf: no networks in the scan output", "warning")
        return findings
