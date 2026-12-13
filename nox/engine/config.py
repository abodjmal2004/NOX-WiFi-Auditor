"""Configuration, feature flags and scope rules for the NOX engine.

Every capability of the framework is a named feature that can be switched on
or off from the CLI, the config file or the web dashboard. Dangerous features
(active attacks) are off by default and must be enabled explicitly.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

CONFIG_VERSION = 2
DEFAULT_CONFIG_PATH = Path(os.environ.get("NOX_CONFIG", "~/.config/nox/nox.json")).expanduser()

#: Human readable description of every switchable feature.
FEATURES: Dict[str, str] = {
    "recon": "Access point discovery and client enumeration (airodump-ng)",
    "passive": "Passive monitoring with Kismet (detection, GPS, .netxml export)",
    "pmkid": "PMKID capture with hcxdumptool and hcxtools conversion",
    "handshake": "WPA/WPA2 4-way handshake capture and hashcat conversion",
    "deauth": "Targeted deauthentication to force handshakes (bounded)",
    "wps": "WPS discovery (wash) and pixie-dust attacks (reaver/bully)",
    "evil_twin": "Rogue access point with captive portal (hostapd + dnsmasq)",
    "enterprise": "WPA-Enterprise/EAP capture with hostapd-mana",
    "responder": "LLMNR/NBT-NS/mDNS poisoning with Responder",
    "crack": "Offline cracking pipeline with hashcat",
    "bettercap": "bettercap caplets for MITM and WiFi recon",
    "interface": "Monitor mode, MAC change and injection check",
    "wpa3": "WPA3-SAE and transition-mode downgrade assessment",
    "web": "Web dashboard and REST API",
    "report": "Unified JSON/Markdown/HTML reporting",
}

#: Features that actively interfere with a network; opt-in only.
DANGEROUS_FEATURES = frozenset({"deauth", "evil_twin", "enterprise", "responder", "wpa3"})

DEFAULT_ENABLED: Dict[str, bool] = {
    name: name not in DANGEROUS_FEATURES for name in FEATURES
}

#: Curated module sets: "quick" for a first look, "full" for everything,
#: "stealth" for passive-only monitoring that never transmits.
PROFILES: Dict[str, Dict[str, Any]] = {
    "quick": {
        "description": "Fast first look: recon, PMKID and handshake capture",
        "modules": ["recon", "pmkid", "handshake"],
        "features": {},
    },
    "full": {
        "description": "Every module, including active attacks (needs scope)",
        "modules": None,
        "features": {"deauth": True, "evil_twin": True, "enterprise": True, "responder": True, "wpa3": True},
    },
    "stealth": {
        "description": "Passive only: Kismet monitoring, no frames transmitted",
        "modules": ["passive"],
        "features": {"recon": False, "deauth": False},
    },
}

BSSID_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def normalize_bssid(value: str) -> str:
    return (value or "").strip().lower().replace("-", ":")


@dataclass
class NoxConfig:
    """Everything the engine needs to know before it runs a module."""

    interface: str = "wlan0mon"
    output_dir: str = "nox-out"
    authorized: bool = False
    dry_run: bool = True
    allow_any_target: bool = False
    scope_bssids: List[str] = field(default_factory=list)
    scope_ssids: List[str] = field(default_factory=list)
    features: Dict[str, bool] = field(default_factory=lambda: dict(DEFAULT_ENABLED))
    plugin_dirs: List[str] = field(default_factory=list)
    profile: str = ""
    limits: Dict[str, float] = field(
        default_factory=lambda: {
            "capture_seconds": 60,
            "deauth_count": 10,
            "deauth_rate": 1.0,
            "crack_timeout": 3600,
            "max_runtime": 900,
        }
    )

    # -- features ---------------------------------------------------------
    def is_enabled(self, name: str) -> bool:
        if name not in FEATURES:
            raise KeyError(f"unknown feature: {name}")
        return bool(self.features.get(name, DEFAULT_ENABLED[name]))

    def set_feature(self, name: str, enabled: bool) -> None:
        if name not in FEATURES:
            raise KeyError(f"unknown feature: {name}")
        self.features[name] = bool(enabled)

    def enabled_features(self) -> List[str]:
        return [name for name in FEATURES if self.is_enabled(name)]

    def disabled_features(self) -> List[str]:
        return [name for name in FEATURES if not self.is_enabled(name)]

    def require_feature(self, name: str) -> None:
        if not self.is_enabled(name):
            raise FeatureDisabled(f"feature '{name}' is disabled; enable it with 'nox-auditor features --enable {name}'")

    # -- scope ------------------------------------------------------------
    def add_scope(self, bssids: Iterable[str] = (), ssids: Iterable[str] = ()) -> None:
        for bssid in bssids:
            value = normalize_bssid(bssid)
            if not BSSID_RE.match(value):
                raise ValueError(f"invalid BSSID in scope: {bssid!r}")
            if value not in self.scope_bssids:
                self.scope_bssids.append(value)
        for ssid in ssids:
            if ssid and ssid not in self.scope_ssids:
                self.scope_ssids.append(ssid)

    def has_scope(self) -> bool:
        return bool(self.scope_bssids or self.scope_ssids)

    def in_scope(self, bssid: Optional[str] = None, essid: Optional[str] = None) -> bool:
        """True when a target is inside the authorized scope.

        With no scope rules configured only ``allow_any_target`` authorizes a
        target, which keeps accidental attacks on neighbours impossible.
        """
        if not self.has_scope():
            return self.allow_any_target
        if bssid and normalize_bssid(bssid) in self.scope_bssids:
            return True
        if essid:
            wanted = essid.strip().casefold()
            for allowed in self.scope_ssids:
                if allowed.strip().casefold() == wanted:
                    return True
        return False

    # -- profiles ---------------------------------------------------------
    def apply_profile(self, name: str) -> List[str]:
        """Switch on the features a profile needs and return its modules.

        An empty list means "every registered module" (the ``full`` profile).
        """
        if name not in PROFILES:
            raise KeyError(f"unknown profile: {name} (choose from {', '.join(PROFILES)})")
        profile = PROFILES[name]
        for feature, enabled in profile["features"].items():
            self.set_feature(feature, enabled)
        self.profile = name
        return list(profile["modules"] or [])

    def limit(self, name: str) -> float:
        return float(self.limits.get(name, 0))

    # -- serialization ----------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": CONFIG_VERSION,
            "interface": self.interface,
            "output_dir": self.output_dir,
            "authorized": self.authorized,
            "dry_run": self.dry_run,
            "allow_any_target": self.allow_any_target,
            "scope": {"bssids": list(self.scope_bssids), "ssids": list(self.scope_ssids)},
            "features": dict(self.features),
            "plugin_dirs": list(self.plugin_dirs),
            "profile": self.profile,
            "limits": dict(self.limits),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NoxConfig":
        scope = data.get("scope") or {}
        config = cls(
            interface=data.get("interface", "wlan0mon"),
            output_dir=data.get("output_dir", "nox-out"),
            authorized=bool(data.get("authorized", False)),
            dry_run=bool(data.get("dry_run", True)),
            allow_any_target=bool(data.get("allow_any_target", False)),
            features=dict(DEFAULT_ENABLED),
            plugin_dirs=[str(item) for item in data.get("plugin_dirs", [])],
            profile=str(data.get("profile", "")),
            limits=dict(cls().limits),
        )
        for bssid in scope.get("bssids", []):
            config.add_scope(bssids=[bssid])
        config.add_scope(ssids=scope.get("ssids", []))
        for name, enabled in (data.get("features") or {}).items():
            if name in FEATURES:
                config.set_feature(name, enabled)
        for name, value in (data.get("limits") or {}).items():
            if name in config.limits:
                config.limits[name] = float(value)
        return config

    def save(self, path: Optional[Path] = None) -> Path:
        target = Path(path) if path else DEFAULT_CONFIG_PATH
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "NoxConfig":
        target = Path(path) if path else DEFAULT_CONFIG_PATH
        if not target.exists():
            return cls()
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ValueError(f"could not read config {target}: {error}") from error
        return cls.from_dict(data)


class FeatureDisabled(RuntimeError):
    """Raised when a module's feature flag is off."""
