"""Third-party modules: entry points and local plugin directories.

A plugin is a :class:`nox.engine.modules.base.Module` instance exported as
``MODULES`` (list) or ``module`` (single) from a Python file, or registered
under the ``nox.plugins`` entry point group. Plugins cannot shadow built-in
modules and must use a known feature flag, so the dashboard stays consistent.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .config import FEATURES
from .modules.base import Module

PLUGIN_ENV = "NOX_PLUGIN_DIR"
ENTRY_POINT_GROUP = "nox.plugins"

_cache: Dict[Tuple[str, ...], List[Module]] = {}
_configured: List[str] = []
_last_error: Optional[str] = None


class PluginError(RuntimeError):
    """Raised when a plugin cannot be loaded or is invalid."""


def configure(dirs: Sequence[str]) -> None:
    """Set the directories used by later implicit loads (engine startup)."""
    global _configured
    _configured = [str(Path(item).expanduser()) for item in dirs]


def last_error() -> Optional[str]:
    return _last_error


def _validate(module: object, source: str) -> Module:
    if not isinstance(module, Module):
        raise PluginError(f"{source}: exported object is not a Module instance")
    if not module.name or not module.name.isidentifier():
        raise PluginError(f"{source}: module needs a valid name")
    if module.feature and module.feature not in FEATURES:
        raise PluginError(f"{source}: unknown feature '{module.feature}'")
    module.plugin_source = source  # type: ignore[attr-defined]
    return module


def load_file(path: Path) -> List[Module]:
    name = f"nox_plugin_{path.stem}_{abs(hash(str(path.resolve()))) % 10**8}"
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise PluginError(f"{path}: cannot import")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as error:  # noqa: BLE001 - surface plugin errors with context
        raise PluginError(f"{path}: {error}") from error

    exported = getattr(module, "MODULES", None)
    if exported is None:
        single = getattr(module, "module", None) or getattr(module, "MODULE", None)
        exported = [single] if single is not None else []
    if not isinstance(exported, (list, tuple)):
        raise PluginError(f"{path}: MODULES must be a list of Module instances")
    return [_validate(item, str(path)) for item in exported]


def load_directory(directory: Path) -> List[Module]:
    if not directory.is_dir():
        raise PluginError(f"{directory}: not a directory")
    modules: List[Module] = []
    for path in sorted(directory.glob("*.py")):
        if path.name.startswith("_"):
            continue
        modules.extend(load_file(path))
    return modules


def load_entry_points() -> List[Module]:
    try:
        discovered = importlib.metadata.entry_points()
    except Exception:  # pragma: no cover - very old metadata backends
        return []
    if hasattr(discovered, "select"):
        selected = discovered.select(group=ENTRY_POINT_GROUP)
    else:  # pragma: no cover - Python 3.9
        selected = discovered.get(ENTRY_POINT_GROUP, [])
    modules: List[Module] = []
    for entry_point in selected:
        try:
            loaded = entry_point.load()
        except Exception as error:  # noqa: BLE001
            raise PluginError(f"entry point {entry_point.name}: {error}") from error
        candidates = loaded if isinstance(loaded, (list, tuple)) else [loaded]
        for candidate in candidates:
            modules.append(_validate(candidate, f"entry point:{entry_point.name}"))
    return modules


def default_dirs() -> List[Path]:
    dirs: List[Path] = []
    env = os.environ.get(PLUGIN_ENV, "")
    for item in env.split(os.pathsep):
        if item.strip():
            dirs.append(Path(item).expanduser())
    local = Path.home() / ".config" / "nox" / "plugins"
    if local.is_dir():
        dirs.append(local)
    return dirs


def load_plugins(dirs: Optional[Sequence[str]] = None, use_entry_points: bool = True) -> List[Module]:
    """Load plugins once per set of directories (entry points included)."""
    global _last_error
    directories = tuple(str(Path(item).expanduser()) for item in (dirs if dirs is not None else _configured))
    key = directories + (str(use_entry_points),)
    if key in _cache:
        return list(_cache[key])

    try:
        loaded: List[Module] = []
        seen: set[str] = set()
        sources = list(directories) if directories else [str(path) for path in default_dirs()]
        for source in sources:
            for module in load_directory(Path(source)):
                if module.name in seen:
                    raise PluginError(f"duplicate plugin name: {module.name}")
                seen.add(module.name)
                loaded.append(module)
        if use_entry_points:
            for module in load_entry_points():
                if module.name in seen:
                    continue
                seen.add(module.name)
                loaded.append(module)

        from .modules import MODULES  # local import to avoid a cycle

        builtin = {module.name for module in MODULES}
        clash = builtin.intersection({module.name for module in loaded})
        if clash:
            raise PluginError("plugins cannot replace built-in modules: " + ", ".join(sorted(clash)))
    except PluginError as error:
        _last_error = str(error)
        raise

    _last_error = None
    _cache[key] = loaded
    return list(loaded)


def reset() -> None:
    _cache.clear()
