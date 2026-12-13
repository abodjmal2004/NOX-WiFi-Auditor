"""Module registry: every capability NOX ships, in a stable order."""

from __future__ import annotations

from typing import Dict, List, Optional

from .base import Module, ModuleContext, TargetModule
from .bettercap import BettercapModule
from .crack import CrackModule
from .deauth import DeauthModule
from .enterprise import EnterpriseModule
from .evil_twin import EvilTwinModule
from .handshake import HandshakeModule
from .passive import PassiveModule
from .pmkid import PmkidModule
from .recon import ReconModule
from .responder import ResponderModule
from .beacon import BeaconFloodModule
from .interface import InterfaceModule
from .karma import KarmaModule
from .pmf import PmfModule
from .wpa3 import Wpa3Module
from .wps import WpsBruteModule, WpsPixieModule, WpsScanModule

MODULES: List[Module] = [
    ReconModule(),
    PassiveModule(),
    PmkidModule(),
    HandshakeModule(),
    DeauthModule(),
    WpsScanModule(),
    WpsPixieModule(),
    WpsBruteModule(),
    InterfaceModule(),
    PmfModule(),
    KarmaModule(),
    Wpa3Module(),
    BeaconFloodModule(),
    EvilTwinModule(),
    EnterpriseModule(),
    ResponderModule(),
    CrackModule(),
    BettercapModule(),
]

BY_NAME: Dict[str, Module] = {module.name: module for module in MODULES}


def all_modules() -> List[Module]:
    """Built-in modules plus any plugins that loaded successfully."""
    from ..plugins import PluginError, load_plugins

    builtin = list(MODULES)
    names = {module.name for module in builtin}
    try:
        extra = [module for module in load_plugins() if module.name not in names]
    except PluginError:
        # A broken plugin must not take the framework down; `nox-auditor plugins`
        # and the engine logger surface the reason.
        extra = []
    return builtin + extra


def names() -> List[str]:
    return [module.name for module in all_modules()]


def get(name: str) -> Module:
    for module in all_modules():
        if module.name == name:
            return module
    raise KeyError(f"unknown module: {name}")


def select(requested: Optional[List[str]] = None) -> List[Module]:
    available = all_modules()
    if not requested:
        return available
    by_name = {module.name: module for module in available}
    return [by_name[name] for name in requested]


__all__ = [
    "MODULES",
    "BY_NAME",
    "Module",
    "ModuleContext",
    "TargetModule",
    "get",
    "names",
    "select",
]
