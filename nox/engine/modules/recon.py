"""Active discovery: capture with airodump-ng and turn the CSV into findings."""

from __future__ import annotations

import time
from pathlib import Path
from typing import List

from ...models.target import Target
from ...parser import parse_airodump_csv
from ...report import classify_encryption
from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext

ENCRYPTION_FINDINGS = {
    "open": ("high", "Open network: traffic is not encrypted"),
    "wep": ("critical", "WEP is broken and can be cracked in minutes"),
    "wpa": ("medium", "WPA/TKIP is deprecated"),
    "unknown": ("low", "Encryption could not be classified"),
}


class ReconModule(Module):
    name = "recon"
    description = "Discover access points and clients with airodump-ng"
    feature = "recon"
    requires = ("airodump-ng",)

    def prefix(self, ctx: ModuleContext) -> Path:
        return ctx.path(f"recon-{time.strftime('%Y%m%d-%H%M%S')}")

    def plan(self, ctx: ModuleContext) -> List[Command]:
        prefix = self.prefix(ctx)
        band = (ctx.options.get("band") or "").strip()
        if band and band not in ("bg", "a", "abg"):
            raise ValueError("band must be one of: bg (2.4 GHz), a (5 GHz), abg (both)")
        argv = [
            "airodump-ng",
            ctx.config.interface,
            "--write",
            str(prefix),
            "--output-format",
            "csv",
            "--write-interval",
            "1",
        ]
        if band:
            argv += ["--band", band]
        if ctx.options.get("channel"):
            argv += ["-c", str(ctx.options["channel"])]
        ctx.log(
            f"recon: capturing {ctx.config.limit('capture_seconds'):.0f}s on {ctx.config.interface}"
            + (f" (band {band})" if band else "")
        )
        return [
            Command(
                argv,
                timeout=ctx.config.limit("capture_seconds"),
                note="airodump-ng discovery" + (f" on band {band}" if band else ""),
            )
        ]

    def parse_targets(self, ctx: ModuleContext) -> List[Target]:
        for csv_path in sorted(ctx.output_dir.glob("recon-*.csv")):
            try:
                targets = parse_airodump_csv(csv_path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            if targets:
                ctx.register_capture("airodump-csv", csv_path)
                return targets
        return []

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run:
            return []
        targets = self.parse_targets(ctx)
        findings: List[Finding] = []
        for target in targets:
            category = classify_encryption(target.encryption)
            if category in ENCRYPTION_FINDINGS:
                severity, title = ENCRYPTION_FINDINGS[category]
                findings.append(
                    Finding(
                        severity=severity,
                        title=f"{title}: {target.essid}",
                        detail=(
                            f"{target.bssid} on channel {target.channel} uses {target.encryption} "
                            f"with {target.clients} client(s) at {target.power} dBm."
                        ),
                        target=target.bssid,
                        evidence=target.encryption,
                    )
                )
            if target.essid.strip().casefold() in ("", "<hidden>"):
                findings.append(
                    Finding(
                        severity="info",
                        title="Hidden SSID detected",
                        detail=f"{target.bssid} does not broadcast its name; it is still discoverable by clients.",
                        target=target.bssid,
                    )
                )
        ctx.log(f"recon: parsed {len(targets)} access points")
        return findings
