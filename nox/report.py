"""Scan reports: JSON for machines, Markdown and HTML for humans."""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import sysconfig
from typing import Any, Dict, Iterable, List, Optional, Set

from .models.target import Target

SCHEMA_VERSION = 1


def validate_scan_report(data: Any) -> None:
    """Validate report data against the published JSON Schema."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError as error:
        raise ValueError(
            "JSON report validation needs the optional dependency; install "
            "nox-wifi-auditor[schema]"
        ) from error

    schema_path = Path(__file__).resolve().parents[1] / "schema" / "scan-report.schema.json"
    if not schema_path.is_file():
        schema_path = (
            Path(sysconfig.get_path("data"))
            / "share"
            / "nox-wifi-auditor"
            / "schema"
            / "scan-report.schema.json"
        )
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ValueError("the scan report JSON Schema could not be found") from error

    validator = Draft202012Validator(schema)
    error = next(validator.iter_errors(data), None)
    if error is None:
        return
    location = "$"
    for part in error.absolute_path:
        location += f"[{part}]" if isinstance(part, int) else f".{part}"
    raise ValueError(f"report validation failed at {location}: {error.message}")


def classify_encryption(encryption: str) -> str:
    """Map an airodump encryption string to a coarse security class."""
    value = (encryption or "").upper()
    if "WPA3" in value or "SAE" in value:
        return "wpa3"
    if "WPA2" in value or "WPA" in value:
        return "wpa2" if "WPA2" in value else "wpa"
    if "WEP" in value:
        return "wep"
    if "OPN" in value or "OPEN" in value:
        return "open"
    return "unknown"


RECOMMENDATIONS: Dict[str, str] = {
    "wep": "WEP is broken. Replace the router or switch it to WPA2/WPA3 immediately.",
    "wpa": "WPA (TKIP) is deprecated. Use WPA2-AES or WPA3.",
    "wpa2": "WPA2 is acceptable; prefer WPA3 and a long random passphrase.",
    "wpa3": "WPA3 is the current standard. Keep firmware updated.",
    "open": "Open network: traffic is unencrypted. Use a VPN or a captive portal with isolation.",
    "unknown": "Encryption could not be classified; inspect the device manually.",
}


def filter_targets(
    targets: Iterable[Target],
    min_signal: Optional[int] = None,
    encryption: Optional[Set[str]] = None,
    hide_hidden: bool = False,
) -> List[Target]:
    """Apply the same optional signal, encryption and hidden-network filters to any target list."""
    filtered = []
    for target in targets:
        if min_signal is not None and target.power < min_signal:
            continue
        if encryption is not None and classify_encryption(target.encryption) not in encryption:
            continue
        if hide_hidden and target.essid.strip().casefold() in ("", "<hidden>"):
            continue
        filtered.append(target)
    return filtered


@dataclass
class ScanReport:
    interface: str
    targets: List[Target] = field(default_factory=list)
    started_at: str = ""
    duration_seconds: float = 0.0
    tool_version: str = ""
    schema: int = SCHEMA_VERSION

    @classmethod
    def create(cls, interface: str, targets: List[Target], duration: float = 0.0, version: str = "") -> "ScanReport":
        return cls(
            interface=interface,
            targets=list(targets),
            started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            duration_seconds=round(duration, 2),
            tool_version=version,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "tool": "nox-wifi-auditor",
            "tool_version": self.tool_version,
            "interface": self.interface,
            "started_at": self.started_at,
            "duration_seconds": self.duration_seconds,
            "targets": [target.to_dict() for target in self.targets],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanReport":
        if data.get("schema") != SCHEMA_VERSION:
            raise ValueError(f"unsupported report schema: {data.get('schema')!r}")
        return cls(
            interface=data.get("interface", ""),
            targets=[Target.from_dict(item) for item in data.get("targets", [])],
            started_at=data.get("started_at", ""),
            duration_seconds=float(data.get("duration_seconds", 0)),
            tool_version=data.get("tool_version", ""),
        )

    @classmethod
    def from_json(cls, text: str) -> "ScanReport":
        return cls.from_dict(json.loads(text))

    def risks(self) -> List[str]:
        seen: List[str] = []
        for target in self.targets:
            note = RECOMMENDATIONS[classify_encryption(target.encryption)]
            if note not in seen:
                seen.append(note)
        return seen

    def to_markdown(self) -> str:
        rows = ["| SSID | BSSID | Channel | Signal | Encryption | Clients |", "| --- | --- | --- | --- | --- | --- |"]
        for target in self.targets:
            rows.append(
                f"| {html.escape(target.essid)} | `{target.bssid}` | {target.channel} | {target.power} dBm "
                f"| {html.escape(target.encryption)} | {target.clients} |"
            )
        lines = [
            "# NOX WiFi Auditor - scan report",
            "",
            f"- Interface: `{self.interface}`",
            f"- Started: {self.started_at}",
            f"- Duration: {self.duration_seconds}s",
            f"- Networks found: {len(self.targets)}",
            "",
            "## Networks",
            "",
            *(rows if self.targets else ["_No access points were captured._"]),
            "",
            "## Recommendations",
            "",
            *([f"- {note}" for note in self.risks()] or ["- Nothing to report."]),
            "",
            "_Only audit networks you own or have written permission to test._",
        ]
        return "\n".join(lines)

    def to_html(self) -> str:
        rows = "".join(
            f"<tr><td>{html.escape(target.essid)}</td><td><code>{target.bssid}</code></td>"
            f"<td>{html.escape(str(target.channel))}</td><td>{target.power} dBm</td>"
            f"<td>{html.escape(target.encryption)}</td><td>{target.clients}</td></tr>"
            for target in self.targets
        )
        notes = "".join(f"<li>{html.escape(note)}</li>" for note in self.risks()) or "<li>Nothing to report.</li>"
        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>NOX scan report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#111;background:#fafafa}}
h1{{margin-bottom:.2rem}} table{{border-collapse:collapse;width:100%;background:#fff}}
th,td{{border:1px solid #ddd;padding:.5rem .6rem;text-align:left;font-size:.92rem}}
th{{background:#111;color:#fff}} code{{font-size:.85rem}}
.meta{{color:#555}} footer{{margin-top:2rem;color:#777;font-size:.85rem}}
</style></head><body>
<h1>NOX WiFi Auditor</h1>
<p class="meta">Interface <code>{html.escape(self.interface)}</code> &middot; {html.escape(self.started_at)}
&middot; {self.duration_seconds}s &middot; {len(self.targets)} networks</p>
<table><thead><tr><th>SSID</th><th>BSSID</th><th>Channel</th><th>Signal</th><th>Encryption</th><th>Clients</th></tr></thead>
<tbody>{rows or '<tr><td colspan="6">No access points captured.</td></tr>'}</tbody></table>
<h2>Recommendations</h2><ul>{notes}</ul>
<footer>Only audit networks you own or have written permission to test.</footer>
</body></html>"""

    def render(self, fmt: str) -> str:
        if fmt == "json":
            return self.to_json()
        if fmt == "md":
            return self.to_markdown()
        if fmt == "html":
            return self.to_html()
        raise ValueError(f"unknown format: {fmt}")
