"""Wordlist preparation: merge, deduplicate, filter and describe.

Cracking time is dominated by the wordlist, and the popular WiFi suites expect
the operator to prepare it by hand. These helpers are pure functions, so they
work the same from the CLI and from a script.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence


def read_words(paths: Iterable[Path]) -> List[str]:
    words: List[str] = []
    for path in paths:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        words.extend(line.strip() for line in text.splitlines())
    return [word for word in words if word]


def merge(
    paths: Iterable[Path],
    min_length: int = 0,
    max_length: int = 0,
    dedupe: bool = True,
) -> List[str]:
    """Merge wordlists, optionally filtering by length and removing duplicates."""
    words = read_words(paths)
    if min_length:
        words = [word for word in words if len(word) >= min_length]
    if max_length:
        words = [word for word in words if len(word) <= max_length]
    if dedupe:
        seen: set[str] = set()
        unique: List[str] = []
        for word in words:
            if word not in seen:
                seen.add(word)
                unique.append(word)
        words = unique
    return words


def stats(words: Sequence[str]) -> Dict[str, object]:
    lengths = [len(word) for word in words] or [0]
    return {
        "words": len(words),
        "unique": len(set(words)),
        "min_length": min(lengths),
        "max_length": max(lengths),
        "average_length": round(sum(lengths) / len(lengths), 2),
        "estimated_hours_100khps": round(len(words) / 100_000 / 3600, 3),
    }


def write(path: Path, words: Sequence[str]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(words) + ("\n" if words else ""), encoding="utf-8")
    return path


def default_wordlist() -> Path:
    return Path("/usr/share/wordlists/rockyou.txt")
