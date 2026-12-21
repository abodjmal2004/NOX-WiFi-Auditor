from __future__ import annotations

from typing import Any, Dict


class Target:
    """One access point discovered during a scan."""

    def __init__(self, bssid, channel, power, encryption, essid, clients=0, wps=False):
        self.bssid = bssid
        self.channel = channel
        self.power = power
        self.encryption = encryption
        self.essid = essid if essid and essid.strip() else "<Hidden>"
        self.clients = clients
        self.wps = bool(wps)   # runtime hint from netxml input; not part of the report schema

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bssid": self.bssid,
            "channel": str(self.channel),
            "power": int(self.power),
            "encryption": self.encryption,
            "essid": self.essid,
            "clients": int(self.clients),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Target":
        return cls(
            bssid=str(data.get("bssid", "")),
            channel=data.get("channel", ""),
            power=data.get("power", -100),
            encryption=data.get("encryption", "Unknown"),
            essid=data.get("essid", "<Hidden>"),
            clients=data.get("clients", 0),
        )

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Target) and self.to_dict() == other.to_dict()

    def __str__(self):
        return f"{self.essid} ({self.bssid}) - Ch: {self.channel}, Pwr: {self.power}, Enc: {self.encryption}, Clients: {self.clients}"
