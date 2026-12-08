"""Attack orchestration shared by the CLI and the dashboard.

The plan (which targets, which chain) is stored in the session before the
first command runs, and every target is marked running/done/failed. That is
what makes ``--resume`` possible: a crash, a Ctrl+C or a dead adapter leaves a
session whose pending targets can be picked up again instead of starting over.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence

from ..models.target import Target
from .engine import AuditEngine
from .session import Session


def chain_modules(config, wps: bool = True, wpa3: bool = True, pmf: bool = False) -> List[str]:
    """Modules for one target, respecting the feature flags."""
    modules = ["pmkid", "handshake"]
    if wpa3 and config.is_enabled("wpa3"):
        modules.append("wpa3")
    if pmf:
        modules.append("pmf")
    if wps and config.is_enabled("wps"):
        modules.append("wps-pixie")
    return modules


def targets_from_dicts(items: Sequence[Dict[str, object]]) -> List[Target]:
    return [Target.from_dict(dict(item)) for item in items]


def plan(engine: AuditEngine, session: Session, targets: Sequence[Target]) -> int:
    added = engine.store.plan_attack_targets(session.id, list(targets))
    engine.store.log(session.id, f"attack plan: {len(targets)} target(s), {added} new")
    return added


def run_chain(
    engine: AuditEngine,
    session: Session,
    targets: Optional[Sequence[Target]] = None,
    options: Optional[Dict[str, str]] = None,
    wps: bool = True,
    wpa3: bool = True,
    pmf: bool = False,
    crack: bool = True,
    wordlist: Optional[str] = None,
    logger=None,
) -> Dict[str, object]:
    """Run the chain for every pending target, then crack what was captured."""
    say = logger or (lambda message: None)
    if targets:
        plan(engine, session, targets)

    modules = chain_modules(engine.config, wps=wps, wpa3=wpa3, pmf=pmf)
    engine.store.log(session.id, "chain: " + ", ".join(modules))
    statuses: Dict[str, str] = {}
    for item in engine.store.pending_attack_targets(session.id):
        target = Target.from_dict(dict(item))
        engine.config.add_scope(bssids=[target.bssid])
        engine.store.mark_attack_target(session.id, target.bssid, "running")
        engine.store.log(
            session.id,
            f"attack: {target.essid} ({target.bssid}) on channel {target.channel}",
        )
        say(f"== {target.essid} ({target.bssid}) channel {target.channel}")
        try:
            outcome = engine.run(
                modules=modules,
                target=target,
                options=options or {},
                session=session,
                mode="attack",
            )
            status = "done" if any(result.executed for result in outcome.results) else "skipped"
        except Exception as error:  # noqa: BLE001 - record and keep going
            engine.store.log(session.id, f"attack failed on {target.bssid}: {error}", "error")
            status = "failed"
        engine.store.mark_attack_target(session.id, target.bssid, status)
        statuses[target.bssid] = status

    if crack and engine.config.is_enabled("crack"):
        for hashes in sorted(engine.output_dir.glob("*.22000")):
            events = engine.store.events(session.id)
            if any(f"cracked {hashes.name}" in event["message"] for event in events):
                continue
            say(f"== cracking {hashes.name}")
            try:
                engine.run(
                    modules=["crack"],
                    options={"hash_file": str(hashes), "wordlist": wordlist or "/usr/share/wordlists/rockyou.txt"},
                    session=session,
                    mode="attack",
                )
                engine.store.log(session.id, f"cracked {hashes.name}")
            except ValueError as error:
                engine.store.log(session.id, f"crack skipped for {hashes.name}: {error}", "warning")

    engine.store.finish_session(session.id)
    return {
        "session": session.to_dict(),
        "modules": modules,
        "statuses": statuses,
        "progress": engine.store.attack_progress(session.id),
    }
