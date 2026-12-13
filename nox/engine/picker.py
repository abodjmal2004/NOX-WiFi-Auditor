"""Target selection, the way Wifite2 and Airgeddon do it.

A scan produces a numbered table, the operator picks numbers (or lets NOX pick
the strongest WPA/WPS networks), and only those targets are added to the scope.
The parsing helpers are pure functions so the whole flow is testable without
hardware.
"""

from __future__ import annotations

import re
from typing import Callable, Iterable, List, Optional, Sequence, Set

from ..models.target import Target
from ..report import classify_encryption, filter_targets

SELECTION_RE = re.compile(r"^\s*(\d+)\s*-\s*(\d+)\s*$")


def candidates(
    targets: Iterable[Target],
    min_signal: Optional[int] = None,
    encryption: Optional[Set[str]] = None,
    hide_hidden: bool = False,
    limit: Optional[int] = None,
) -> List[Target]:
    """Filter, then sort by attackability: WPS/weak ciphers first, then signal."""
    def score(target: Target) -> tuple:
        category = classify_encryption(target.encryption)
        priority = {"wep": 0, "wpa": 1, "wpa2": 2, "unknown": 3, "wpa3": 4, "open": 5}.get(category, 3)
        return (priority, -int(target.power or -100), -int(target.clients or 0))

    filtered = filter_targets(targets, min_signal=min_signal, encryption=encryption, hide_hidden=hide_hidden)
    ordered = sorted(filtered, key=score)
    return ordered[:limit] if limit else ordered


def format_table(targets: Sequence[Target]) -> str:
    lines = [f"{'#':>3}  {'BSSID':17} {'CH':>3} {'PWR':>4} {'CLIENTS':>7}  {'ENC':10} ESSID"]
    for index, target in enumerate(targets, start=1):
        lines.append(
            f"{index:>3}  {target.bssid:17} {str(target.channel):>3} {int(target.power):>4} "
            f"{int(target.clients):>7}  {classify_encryption(target.encryption):10} {target.essid}"
        )
    return "\n".join(lines)


def parse_selection(raw: str, count: int) -> List[int]:
    """Parse ``1,3-5`` / ``all`` into zero-based indexes, raising on bad input."""
    text = (raw or "").strip().lower()
    if not text:
        raise ValueError("empty selection")
    if text == "all":
        return list(range(count))
    picked: List[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        match = SELECTION_RE.match(part)
        if match:
            start, end = int(match.group(1)), int(match.group(2))
            if start > end:
                start, end = end, start
            numbers = range(start, end + 1)
        elif part.isdigit():
            numbers = [int(part)]
        else:
            raise ValueError(f"invalid selection: {part!r}")
        for number in numbers:
            if not 1 <= number <= count:
                raise ValueError(f"selection out of range: {number} (1-{count})")
            if number - 1 not in picked:
                picked.append(number - 1)
    if not picked:
        raise ValueError("nothing selected")
    return picked


def select(
    targets: Sequence[Target],
    ask: Optional[Callable[[str], str]] = None,
    show: Callable[[str], None] = print,
    limit: Optional[int] = None,
) -> List[Target]:
    """Interactive picker: print the table, read a selection, return the targets."""
    if not targets:
        return []
    ask = ask or input
    show(format_table(targets))
    answer = ask("Targets to audit (e.g. 1,3-5 or all, Enter = first): ").strip() or "1"
    picked = parse_selection(answer, len(targets))
    chosen = [targets[index] for index in picked]
    return chosen[:limit] if limit else chosen
