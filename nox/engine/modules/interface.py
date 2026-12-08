"""Interface preparation: monitor mode, MAC change and injection check.

Wifite2 and Airgeddon spend their first minutes on this - killing
NetworkManager, switching the card to monitor mode and randomising the MAC.
NOX makes it an explicit, recorded step instead of hidden magic, and never
touches an interface unless the user asked for it.
"""

from __future__ import annotations

import re
from typing import List

from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext

MAC_RE = re.compile(r"Current MAC:\s*([0-9a-fA-F:]{17})")
TYPE_RE = re.compile(r"type\s+(\w+)")


class InterfaceModule(Module):
    name = "interface"
    description = "Monitor mode, MAC change and injection check (iw, ip, macchanger)"
    feature = "interface"
    requires = ("iw",)

    def plan(self, ctx: ModuleContext) -> List[Command]:
        iface = ctx.config.interface
        mode = ctx.options.get("mode", "monitor").lower()
        if mode not in ("monitor", "managed"):
            raise ValueError("interface mode must be 'monitor' or 'managed'")
        commands: List[Command] = []
        if ctx.options.get("kill_interfering", "1") != "0":
            commands.append(
                Command(
                    ["airmon-ng", "check", "kill"],
                    timeout=60,
                    note="stop NetworkManager/wpa_supplicant that fight for the interface",
                )
            )
        commands.extend(
            [
                Command(["ip", "link", "set", iface, "down"], timeout=15, note=f"bring {iface} down"),
                Command(["iw", "dev", iface, "set", "type", mode], timeout=15, note=f"switch {iface} to {mode}"),
                Command(["ip", "link", "set", iface, "up"], timeout=15, note=f"bring {iface} up"),
            ]
        )
        mac = (ctx.options.get("mac") or "").strip()
        if mac:
            if mac == "random":
                commands.append(Command(["macchanger", "-r", iface], timeout=15, note="randomise the MAC address"))
            elif mac == "restore":
                commands.append(Command(["macchanger", "-p", iface], timeout=15, note="restore the permanent MAC"))
            elif re.match(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$", mac):
                commands.append(Command(["macchanger", "-m", mac, iface], timeout=15, note=f"set MAC to {mac}"))
            else:
                raise ValueError("--option mac=random|restore|aa:bb:cc:dd:ee:ff")
        commands.append(Command(["iw", "dev", iface, "info"], timeout=15, note="verify the interface state"))
        if ctx.options.get("injection_test", "0") == "1":
            commands.append(
                Command(["aireplay-ng", "--test", iface], timeout=60, note="verify packet injection")
            )
        return commands

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run or not results:
            return []
        text = "\n".join(result.stdout for result in results)
        interface_type = TYPE_RE.search(text)
        mac = MAC_RE.search(text)
        findings: List[Finding] = []
        if interface_type:
            value = interface_type.group(1).lower()
            findings.append(
                Finding(
                    severity="info" if value == "monitor" else "low",
                    title=f"Interface is in {value} mode",
                    detail=(
                        f"{ctx.config.interface} reports type {value}."
                        + (" Captures can start." if value == "monitor" else " Run the module with mode=monitor before capturing.")
                    ),
                    evidence=mac.group(1) if mac else "",
                )
            )
        return findings
