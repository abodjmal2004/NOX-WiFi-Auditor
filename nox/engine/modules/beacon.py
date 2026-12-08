"""Beacon flood with mdk4.

Airgeddon and similar suites ship a beacon flood to test how clients and
scanners behave when hundreds of fake SSIDs appear. NOX keeps it bounded by the
capture window and logs the generated SSID list, so the test is reproducible.
"""

from __future__ import annotations

from typing import List

from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext

DEFAULT_SSIDS = [
    "Free WiFi",
    "FreeWiFi",
    "Public Hotspot",
    "Guest Network",
    "Airport WiFi",
    "CoffeeShop",
    "Hotel Guest",
    "Mall Free WiFi",
]


class BeaconFloodModule(Module):
    name = "beacon-flood"
    description = "Beacon flood with mdk4 to test client/scanner behaviour (opt-in)"
    feature = "deauth"
    requires = ("mdk4",)

    def plan(self, ctx: ModuleContext) -> List[Command]:
        ssids = [item.strip() for item in (ctx.options.get("ssids") or "").split(",") if item.strip()]
        ssids = ssids or DEFAULT_SSIDS
        listing = ctx.path("beacon-ssids.txt")
        listing.write_text("\n".join(ssids) + "\n", encoding="utf-8")
        ctx.register_capture("beacon-ssid-list", listing)
        rate = ctx.options.get("beacon_rate", "100")
        channel = ctx.options.get("beacon_channel", "1")
        ctx.log(f"beacon-flood: {len(ssids)} SSIDs at {rate} beacons/s on channel {channel}")
        return [
            Command(
                ["mdk4", ctx.config.interface, "b", "-f", str(listing), "-s", str(rate), "-c", str(channel)],
                timeout=ctx.config.limit("capture_seconds"),
                note="flood the air with fake beacons (bounded)",
            )
        ]

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run or not results:
            return []
        return [
            Finding(
                severity="medium",
                title="Beacon flood ran",
                detail=(
                    "Fake SSIDs were broadcast for the configured window. Clients that auto-connect "
                    "to open networks may have joined one; prefer WPA2/WPA3 and disable auto-join for open SSIDs."
                ),
                evidence=f"{len(results)} command(s)",
            )
        ]
