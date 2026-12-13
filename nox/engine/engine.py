"""The audit engine: guards, sessions and module orchestration."""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from ..models.target import Target
from .capabilities import readiness, status_map
from .config import FEATURES, NoxConfig
from .findings import Finding, ModuleResult, summarize
from .modules import Module, ModuleContext, select
from . import plugins
from .runner import Runner, make_runner
from .session import Session, SessionStore


@dataclass
class AuditOutcome:
    session: Session
    results: List[ModuleResult] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    targets: List[Target] = field(default_factory=list)

    @property
    def summary(self) -> Dict[str, object]:
        return summarize(self.findings)

    def to_dict(self) -> Dict[str, object]:
        return {
            "session": self.session.to_dict(),
            "summary": self.summary,
            "targets": [target.to_dict() for target in self.targets],
            "results": [result.to_dict() for result in self.results],
            "findings": [finding.to_dict() for finding in self.findings],
        }


class AuditEngine:
    def __init__(
        self,
        config: Optional[NoxConfig] = None,
        runner: Optional[Runner] = None,
        output_dir: Optional[str] = None,
        logger: Callable[[str], None] = lambda message: None,
    ) -> None:
        self.config = config or NoxConfig()
        self.output_dir = Path(output_dir or self.config.output_dir).expanduser()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.runner = runner or make_runner(self.config.dry_run, self.config.limit("max_runtime"))
        self.store = SessionStore(self.output_dir / "nox.sqlite3")
        self.logger = logger
        plugins.configure(self.config.plugin_dirs)
        try:
            plugins.load_plugins()
        except plugins.PluginError as error:
            self.logger(f"plugin error: {error}")

    # -- introspection ----------------------------------------------------
    def modules(self) -> List[Module]:
        from .modules import all_modules

        return all_modules()

    def feature_table(self) -> List[Dict[str, object]]:
        ready = readiness(list(FEATURES))
        return [
            {
                "name": name,
                "description": description,
                "enabled": self.config.is_enabled(name),
                "ready": ready[name]["ready"],
                "missing": ready[name]["missing"],
            }
            for name, description in FEATURES.items()
        ]

    def tools(self) -> List[Dict[str, object]]:
        return [
            {
                "binary": status.tool.binary,
                "purpose": status.tool.purpose,
                "installed": status.installed,
                "version": status.version,
                "package": status.tool.package,
            }
            for status in status_map().values()
        ]

    # -- execution --------------------------------------------------------
    def run(
        self,
        modules: Optional[Sequence[str]] = None,
        target: Optional[Target] = None,
        options: Optional[Dict[str, str]] = None,
        mode: str = "audit",
        notes: str = "",
        session: Optional[Session] = None,
        profile: str = "",
    ) -> AuditOutcome:
        if not self.config.authorized:
            raise PermissionError("authorization not confirmed; pass --authorized after obtaining written permission")
        if not self.config.dry_run and not self.config.has_scope() and not self.config.allow_any_target:
            raise PermissionError(
                "a real run needs a scope: add --scope-bssid/--scope-ssid, "
                "or pass --allow-any-target to accept responsibility"
            )
        requested = list(modules) if modules else None
        if profile:
            profile_modules = self.config.apply_profile(profile)
            if requested is None:
                requested = profile_modules or None
        selected = select(requested)
        if session is None:
            session = self.create_session(mode=mode, notes=notes)
        self.store.log(
            session.id,
            f"session started: mode={mode} interface={self.config.interface} dry_run={self.config.dry_run}",
        )
        for module in selected:
            if getattr(module, "plugin_source", ""):
                self.store.log(session.id, f"plugin module: {module.name} ({module.plugin_source})")
        if target:
            self.store.log(session.id, f"target: {target.bssid} ({target.essid}) channel {target.channel}")
            self.store.log(
                session.id,
                f"scope check: {'inside' if self.config.in_scope(target.bssid, target.essid) else 'outside'}",
                "info" if self.config.in_scope(target.bssid, target.essid) else "warning",
            )

        outcome = AuditOutcome(session=session)
        for module in selected:
            ctx = ModuleContext(
                config=self.config,
                runner=self.runner,
                output_dir=self.output_dir,
                store=self.store,
                session_id=session.id,
                target=target,
                options=dict(options or {}),
                logger=self.logger,
            )
            result = module.run(ctx)
            outcome.results.append(result)
            outcome.findings.extend(result.findings)

        if not target:
            outcome.targets = self._collect_targets()

        self.store.finish_session(session.id)
        summary = outcome.summary
        self.store.log(
            session.id,
            f"session finished: {len(outcome.findings)} findings, risk {summary['score']} ({summary['grade']})",
        )
        return outcome

    def _collect_targets(self) -> List[Target]:
        """Reuse the last recon CSV so a follow-up run has a target list."""
        from ..parser import parse_airodump_csv

        for csv_path in sorted(self.output_dir.glob("recon-*.csv"), reverse=True):
            try:
                targets = parse_airodump_csv(csv_path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            if targets:
                return targets
        return []

    def latest_targets(self) -> List[Target]:
        """Targets from the newest recon capture in the output directory."""
        return self._collect_targets()

    # -- sessions ---------------------------------------------------------
    def create_session(self, mode: str = "audit", notes: str = "") -> Session:
        """Create a session up front so a background run can stream its logs."""
        session = self.store.create_session(
            interface=self.config.interface,
            mode=mode,
            dry_run=self.config.dry_run,
            notes=notes,
        )
        self.store.log(session.id, "session queued")
        return session

    def export(self, session_id: str) -> Dict[str, object]:
        return self.store.export(session_id)

    def latest_session(self) -> Optional[Session]:
        return self.store.latest_session()


def tool_summary() -> str:
    lines = []
    for status in status_map().values():
        mark = "ok" if status.installed else "--"
        lines.append(f"[{mark}] {status.tool.binary:16} {status.tool.purpose}")
    return "\n".join(lines)
