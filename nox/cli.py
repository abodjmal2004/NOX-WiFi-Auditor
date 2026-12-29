"""Command line interface.

``nox-auditor`` exposes small, scriptable commands next to the interactive
menu. Everything that needs hardware is behind an explicit ``--authorized``
flag, active attacks are feature flags that are off by default, and dry-run is
the default so the first contact with the tool is always safe.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from . import __version__
from .core.dependencies import check_tools, doctor_text, missing_required, platform_supported
from .engine.capabilities import doctor_text as engine_doctor_text
from .engine import attack as attack_flow
from .engine import picker
from .engine.config import FEATURES, PROFILES, NoxConfig
from .engine.engine import AuditEngine
from .engine.modules import all_modules, names as module_names
from .engine.modules.passive import networks_to_geojson, parse_netxml
from .engine.reporting import AuditReport
from .models.target import Target
from .parser import parse_airodump_csv, parse_airodump_netxml
from .report import ScanReport, filter_targets, validate_scan_report
from .scanner.capture import ScanError, run_scan, scan_available

LEGAL_NOTICE = (
    "NOX audits wireless networks. Use it only on networks you own or have\n"
    "written permission to test. Unauthorized interception is illegal in most\n"
    "countries and this project cannot take responsibility for misuse."
)

FORMATS = ("json", "md", "html")
ENCRYPTION_CATEGORIES = {"wep", "wpa", "wpa2", "wpa3", "open", "unknown"}


def parse_encryption_filter(value: str) -> set[str]:
    categories = [item.strip().lower() for item in value.split(",")]
    if not categories or any(item not in ENCRYPTION_CATEGORIES for item in categories):
        allowed = ", ".join(sorted(ENCRYPTION_CATEGORIES))
        raise argparse.ArgumentTypeError(f"choose comma-separated encryption categories from: {allowed}")
    return set(categories)


def _csv_list(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _parse_options(values: Sequence[str]) -> Dict[str, str]:
    options: Dict[str, str] = {}
    for item in values or []:
        if "=" not in item:
            raise argparse.ArgumentTypeError(f"option must be key=value: {item!r}")
        key, value = item.split("=", 1)
        options[key.strip()] = value.strip()
    return options


def _add_report_filters(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--min-signal", type=int, metavar="DBM",
                        help="keep networks with signal at least this strong, e.g. -70")
    parser.add_argument("--encryption", type=parse_encryption_filter, metavar="CATEGORIES",
                        help="comma-separated categories: wpa2,wpa3")
    parser.add_argument("--hide-hidden", action="store_true", help="omit networks without a visible SSID")


def _filter_report_targets(targets, args) -> list:
    return filter_targets(targets, min_signal=args.min_signal,
                          encryption=args.encryption, hide_hidden=args.hide_hidden)


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", help="path to nox.json (default ~/.config/nox/nox.json)")
    parser.add_argument("--out-dir", help="directory for sessions, captures and reports")
    parser.add_argument("--enable", action="append", default=[], metavar="FEATURE",
                        help="enable a feature for this run (repeatable or comma separated)")
    parser.add_argument("--disable", action="append", default=[], metavar="FEATURE",
                        help="disable a feature for this run (repeatable or comma separated)")
    parser.add_argument("--authorized", action="store_true", help="confirm you have written permission")
    parser.add_argument("--scope-bssid", action="append", default=[], metavar="BSSID",
                        help="allow only this BSSID (repeatable)")
    parser.add_argument("--scope-ssid", action="append", default=[], metavar="SSID",
                        help="allow only this SSID (repeatable)")
    parser.add_argument("--allow-any-target", action="store_true",
                        help="accept responsibility for every target when no scope is set")
    parser.add_argument("--plugin-dir", action="append", default=[], metavar="DIR",
                        help="load extra modules from this directory (repeatable)")
    parser.add_argument("--profile", choices=sorted(PROFILES), help="curated module set: "
                        + ", ".join(f"{name} ({PROFILES[name]['description']})" for name in sorted(PROFILES)))


def _add_target_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--bssid", help="target BSSID")
    parser.add_argument("--essid", help="target ESSID")
    parser.add_argument("--channel", default="1", help="target channel (default 1)")
    parser.add_argument("--power", type=int, default=-60, help="recorded signal (default -60)")
    parser.add_argument("--encryption", default="WPA2", help="recorded encryption (default WPA2)")


def _load_config(args: argparse.Namespace) -> NoxConfig:
    config = NoxConfig.load(Path(args.config).expanduser() if args.config else None)
    for group in getattr(args, "enable", []) or []:
        for name in _csv_list(group):
            config.set_feature(name, True)
    for group in getattr(args, "disable", []) or []:
        for name in _csv_list(group):
            config.set_feature(name, False)
    if getattr(args, "authorized", False):
        config.authorized = True
    if getattr(args, "allow_any_target", False):
        config.allow_any_target = True
    if getattr(args, "scope_bssid", None):
        config.add_scope(bssids=args.scope_bssid)
    if getattr(args, "scope_ssid", None):
        config.add_scope(ssids=args.scope_ssid)
    if getattr(args, "interface", None):
        config.interface = args.interface
    if getattr(args, "dry_run", None) is not None:
        config.dry_run = bool(args.dry_run)
    if getattr(args, "out_dir", None):
        config.output_dir = args.out_dir
    for directory in getattr(args, "plugin_dir", []) or []:
        if directory not in config.plugin_dirs:
            config.plugin_dirs.append(directory)
    if getattr(args, "profile", None):
        config.apply_profile(args.profile)
    return config


def _engine(config: NoxConfig) -> AuditEngine:
    return AuditEngine(config=config, logger=lambda message: print(f"[nox] {message}", file=sys.stderr))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nox-auditor",
        description="NOX WiFi Auditor - modular wireless security auditing framework.",
        epilog=LEGAL_NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"nox-wifi-auditor {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="capture access points for a fixed number of seconds")
    scan.add_argument("-i", "--interface", required=True, help="wireless interface in monitor mode, e.g. wlan0mon")
    scan.add_argument("-d", "--duration", type=float, default=30, help="capture window in seconds (1-3600, default 30)")
    scan.add_argument("-f", "--format", choices=FORMATS, default="json", help="output format (default json)")
    scan.add_argument("-o", "--output", help="write to a file instead of stdout")
    scan.add_argument("--authorized", action="store_true", help="confirm you have permission to audit nearby networks")
    _add_report_filters(scan)

    report = sub.add_parser("report", help="render a scan file or a stored audit session")
    source = report.add_mutually_exclusive_group(required=True)
    source.add_argument("-i", "--input", help="scan JSON, airodump-ng CSV or airodump-ng .netxml file")
    source.add_argument("--session", help="audit session id (see 'sessions')")
    report.add_argument("-f", "--format", choices=FORMATS, default="md", help="output format (default md)")
    report.add_argument("-o", "--output", help="write to a file instead of stdout")
    report.add_argument("--interface", default="unknown", help="interface name to record in the report")
    report.add_argument("--validate", action="store_true", help="validate JSON reports against the published schema")
    report.add_argument("--config", help="path to nox.json")
    report.add_argument("--out-dir", help="directory that holds nox.sqlite3")
    _add_report_filters(report)

    sub.add_parser("doctor", help="check the external tools this framework needs")

    features = sub.add_parser("features", help="list, enable or disable capabilities")
    features.add_argument("--config", help="path to nox.json")
    features.add_argument("--enable", action="append", default=[], metavar="FEATURE")
    features.add_argument("--disable", action="append", default=[], metavar="FEATURE")
    features.add_argument("--save", action="store_true", help="persist changes to the config file")
    features.add_argument("--json", action="store_true", help="machine readable output")

    modules = sub.add_parser("modules", help="list the audit modules")
    modules.add_argument("--json", action="store_true", help="machine readable output")
    modules.add_argument("--plugin-dir", action="append", default=[], metavar="DIR",
                         help="also load modules from this directory")

    plugins_cmd = sub.add_parser("plugins", help="list loaded plugins and their source")
    plugins_cmd.add_argument("--plugin-dir", action="append", default=[], metavar="DIR",
                             help="directory to inspect (repeatable)")
    plugins_cmd.add_argument("--json", action="store_true", help="machine readable output")

    attack = sub.add_parser("attack", help="scan, pick targets and run the full chain (Wifite-style)")
    _add_config_args(attack)
    attack.add_argument("-i", "--interface", help="wireless interface in monitor mode")
    attack.add_argument("--execute", action="store_true", help="really run commands (default: dry run)")
    attack.add_argument("--no-dry-run", dest="dry_run", action="store_false", default=None, help="same as --execute")
    _add_report_filters(attack)
    attack.add_argument("--limit", type=int, default=3, help="how many targets to attack (default 3)")
    attack.add_argument("--pick", action="store_true", help="choose targets from a numbered table")
    attack.add_argument("--from-json", help="use a scan JSON instead of a live recon capture")
    attack.add_argument("--no-wps", action="store_true", help="skip the WPS pixie-dust step")
    attack.add_argument("--no-crack", action="store_true", help="skip hashcat on the new captures")
    attack.add_argument("--no-pmf", action="store_true", help="skip the PMF/802.11w check in the chain")
    attack.add_argument("--band", choices=("bg", "a", "abg"), help="scan band: bg (2.4 GHz), a (5 GHz) or abg (both)")
    attack.add_argument("--resume", metavar="SESSION", help="resume the pending targets of an attack session")
    attack.add_argument("--wordlist", default="/usr/share/wordlists/rockyou.txt", help="wordlist for hashcat")
    attack.add_argument("-f", "--format", choices=FORMATS, default="md", help="report format (default md)")
    attack.add_argument("-o", "--output", help="write the attack report to this file")
    attack.add_argument("--notes", default="", help="free-form note stored with the session")

    wordlist = sub.add_parser("wordlist", help="merge, dedupe and filter wordlists for hashcat")
    wordlist.add_argument("inputs", nargs="+", help="one or more wordlists")
    wordlist.add_argument("--min-length", type=int, default=0, help="drop shorter words")
    wordlist.add_argument("--max-length", type=int, default=0, help="drop longer words")
    wordlist.add_argument("--keep-duplicates", action="store_true", help="do not deduplicate")
    wordlist.add_argument("-o", "--output", help="write the merged list here")
    wordlist.add_argument("--stats", action="store_true", help="print statistics")
    wordlist.add_argument("--json", action="store_true", help="machine readable statistics")

    geojson = sub.add_parser("geojson", help="export Kismet captures with GPS as a GeoJSON map layer")
    geojson.add_argument("--out-dir", help="directory that holds kismet-*.netxml")
    geojson.add_argument("-o", "--output", help="write the FeatureCollection to this file")

    plan = sub.add_parser("plan", help="print the commands an audit would run (always dry run)")
    _add_config_args(plan)
    _add_target_args(plan)
    plan.add_argument("-i", "--interface", help="wireless interface in monitor mode")
    plan.add_argument("-m", "--module", action="append", default=[], help="module name (repeatable or comma separated)")
    plan.add_argument("--option", action="append", default=[], metavar="KEY=VALUE", help="module option")

    audit = sub.add_parser("audit", help="run a full audit and store it as a session")
    _add_config_args(audit)
    _add_target_args(audit)
    audit.add_argument("-i", "--interface", help="wireless interface in monitor mode")
    audit.add_argument("-m", "--module", action="append", default=[], help="module name (repeatable or comma separated)")
    audit.add_argument("--execute", action="store_true", help="really run commands (default: dry run)")
    audit.add_argument("--no-dry-run", dest="dry_run", action="store_false", default=None,
                       help="same as --execute")
    audit.add_argument("--option", action="append", default=[], metavar="KEY=VALUE", help="module option")
    audit.add_argument("-f", "--format", choices=FORMATS, default="md", help="report format (default md)")
    audit.add_argument("-o", "--output", help="write the report to this file")
    audit.add_argument("--notes", default="", help="free-form note stored with the session")

    sub.add_parser("sessions", help="list stored audit sessions").add_argument("--out-dir")
    show = sub.add_parser("show", help="print one session as JSON")
    show.add_argument("session_id")
    show.add_argument("--out-dir")

    web = sub.add_parser("web", help="serve the dashboard and REST API")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8765)
    web.add_argument("--config", help="path to nox.json")
    web.add_argument("--out-dir", help="directory that holds nox.sqlite3")
    web.add_argument("--authorized", action="store_true", help="allow live runs from the dashboard")
    web.add_argument("--execute", action="store_true", help="allow real (non dry-run) runs")

    sub.add_parser("interactive", help="start the classic interactive menu (needs root)")
    return parser


def _write(text: str, output: Optional[str]) -> None:
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        print(f"wrote {path}")
    else:
        print(text)


def _load_report(path: Path, interface: str) -> ScanReport:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json":
        return ScanReport.from_json(text)
    if path.suffix.lower() == ".netxml":
        return ScanReport.create(interface, parse_airodump_netxml(text), version=__version__)
    return ScanReport.create(interface, parse_airodump_csv(text), version=__version__)


def cmd_scan(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("Refusing to scan: pass --authorized after confirming you have permission.", file=sys.stderr)
        return 2
    if not platform_supported():
        print("Scanning requires Linux, monitor mode and root.", file=sys.stderr)
        return 2
    if not scan_available():
        print("Scanning requires root. Re-run with sudo.", file=sys.stderr)
        return 2
    try:
        targets, elapsed = run_scan(args.interface, args.duration)
    except (ScanError, ValueError) as error:
        print(f"scan failed: {error}", file=sys.stderr)
        return 1
    captured_count = len(targets)
    targets = _filter_report_targets(targets, args)
    report = ScanReport.create(args.interface, targets, duration=elapsed, version=__version__)
    _write(report.render(args.format), args.output)
    print(f"captured {captured_count} networks in {elapsed:.1f}s", file=sys.stderr)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    if args.session:
        config = _load_config(argparse.Namespace(config=args.config, out_dir=args.out_dir))
        engine = _engine(config)
        try:
            exported = engine.export(args.session)
        except KeyError as error:
            print(str(error), file=sys.stderr)
            return 1
        audit_report = AuditReport.from_export(
            exported, targets=engine.latest_targets(), tool_version=__version__
        )
        _write(audit_report.render(args.format), args.output)
        return 0
    path = Path(args.input)
    if not path.exists():
        print(f"input not found: {path}", file=sys.stderr)
        return 1
    if args.validate and path.suffix.lower() != ".json":
        print("report validation requires a JSON input file", file=sys.stderr)
        return 2
    try:
        if args.validate and path.suffix.lower() == ".json":
            validate_scan_report(json.loads(path.read_text(encoding="utf-8", errors="replace")))
        report = _load_report(path, args.interface)
    except (ValueError, KeyError) as error:
        print(f"could not read report: {error}", file=sys.stderr)
        return 1
    report.targets = _filter_report_targets(report.targets, args)
    _write(report.render(args.format), args.output)
    return 0


def cmd_doctor(_: argparse.Namespace) -> int:
    statuses = check_tools()
    print(doctor_text(statuses))
    print()
    print(engine_doctor_text())
    return 0 if not missing_required(statuses) else 1


def cmd_features(args: argparse.Namespace) -> int:
    config = _load_config(argparse.Namespace(config=args.config))
    for group in args.enable or []:
        for name in _csv_list(group):
            config.set_feature(name, True)
    for group in args.disable or []:
        for name in _csv_list(group):
            config.set_feature(name, False)
    if args.save:
        print(f"saved {config.save(Path(args.config).expanduser() if args.config else None)}", file=sys.stderr)
    if args.json:
        print(json.dumps(config.features, indent=2))
        return 0
    engine = _engine(config)
    print(f"{'feature':14} {'state':8} {'tools':6} description")
    for item in engine.feature_table():
        state = "on" if item["enabled"] else "off"
        ready = "ready" if item["ready"] else "missing"
        missing = f" ({', '.join(item['missing'])})" if item["missing"] else ""
        print(f"{item['name']:14} {state:8} {ready:6} {item['description']}{missing}")
    return 0


def cmd_modules(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps([
            {
                "name": module.name,
                "description": module.description,
                "feature": module.feature,
                "requires": list(module.requires),
                "needs_target": module.needs_target,
                "active": module.active,
                "available": module.available(),
            }
            for module in all_modules()
        ], indent=2))
        return 0
    print(f"{'module':14} {'feature':12} {'target':8} description")
    for module in all_modules():
        target = "yes" if module.needs_target else "no"
        source = " [plugin]" if getattr(module, "plugin_source", "") else ""
        print(f"{module.name:14} {str(module.feature):12} {target:8} {module.description}{source}")
    return 0


def _selected_modules(values: Sequence[str]) -> Optional[List[str]]:
    if not values:
        return None
    selected: List[str] = []
    for group in values:
        selected.extend(_csv_list(group))
    unknown = [name for name in selected if name not in module_names()]
    if unknown:
        raise ValueError("unknown modules: " + ", ".join(unknown))
    return selected


def _target_from_args(args: argparse.Namespace) -> Optional[Target]:
    if not args.bssid and not args.essid:
        return None
    return Target(
        bssid=args.bssid or "",
        channel=args.channel,
        power=args.power,
        encryption=args.encryption,
        essid=args.essid or "<Hidden>",
    )


def _run_engine(args: argparse.Namespace, dry_run: bool) -> int:
    config = _load_config(args)
    config.dry_run = dry_run
    if not config.authorized:
        print("Refusing to run: pass --authorized after confirming you have written permission.", file=sys.stderr)
        return 2
    engine = _engine(config)
    target = _target_from_args(args)
    options = _parse_options(args.option)
    requested = _selected_modules(args.module)
    profile = config.profile if not requested else ""
    try:
        outcome = engine.run(modules=requested, target=target, options=options, notes=args.notes,
                             profile=profile)
    except PermissionError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    except (ValueError, KeyError) as error:
        print(f"audit failed: {error}", file=sys.stderr)
        return 1

    if config.dry_run:
        for result in outcome.results:
            if result.commands:
                print(f"\n# {result.module}")
                for command in result.commands:
                    print(command)
    summary = outcome.summary
    print(
        f"\nsession {outcome.session.id}: {summary['total']} findings, "
        f"risk {summary['score']}/100 (grade {summary['grade']}), worst {summary['worst']}",
        file=sys.stderr,
    )
    if not config.dry_run:
        exported = engine.export(outcome.session.id)
        report = AuditReport.from_export(exported, targets=outcome.targets, tool_version=__version__)
        _write(report.render(args.format), args.output)
    return 0


def cmd_plugins(args: argparse.Namespace) -> int:
    from .engine import plugins

    plugins.configure(args.plugin_dir or [])
    error = ""
    try:
        loaded = plugins.load_plugins(args.plugin_dir if args.plugin_dir else None)
    except plugins.PluginError as problem:
        loaded, error = [], str(problem)
    if args.json:
        print(json.dumps({
            "plugins": [
                {"name": module.name, "feature": module.feature,
                 "description": module.description,
                 "source": getattr(module, "plugin_source", "")}
                for module in loaded
            ],
            "error": error,
        }, indent=2))
        return 1 if error else 0
    if error:
        print(f"plugin error: {error}", file=sys.stderr)
    if not loaded:
        print("no plugins loaded (use --plugin-dir DIR or set NOX_PLUGIN_DIR)")
    for module in loaded:
        print(f"{module.name:14} {str(module.feature):12} {getattr(module, 'plugin_source', '')}")
    return 1 if error else 0


def cmd_geojson(args: argparse.Namespace) -> int:
    config = NoxConfig.load(Path(args.config).expanduser() if getattr(args, "config", None) else None)
    out_dir = Path(args.out_dir or config.output_dir).expanduser()
    files = sorted(out_dir.glob("kismet-*.netxml"))
    features: List[dict] = []
    for path in files:
        features.extend(networks_to_geojson(parse_netxml(path))["features"])
    collection = {"type": "FeatureCollection", "features": features}
    _write(json.dumps(collection, indent=2), args.output)
    print(f"{len(features)} geolocated networks from {len(files)} capture(s)", file=sys.stderr)
    return 0 if features else 1


def cmd_wordlist(args: argparse.Namespace) -> int:
    from . import wordlist as wordlists

    paths = [Path(item).expanduser() for item in args.inputs]
    missing = [str(path) for path in paths if not path.exists()]
    if missing:
        print("wordlist not found: " + ", ".join(missing), file=sys.stderr)
        return 1
    words = wordlists.merge(paths, args.min_length, args.max_length, dedupe=not args.keep_duplicates)
    if not words:
        print("no words left after filtering", file=sys.stderr)
        return 1
    if args.output:
        written = wordlists.write(Path(args.output).expanduser(), words)
        print(f"wrote {len(words)} words to {written}")
    elif not args.stats and not args.json:
        print("\n".join(words))
    if args.stats or args.json:
        report = wordlists.stats(words)
        print(json.dumps(report, indent=2) if args.json else "\n".join(f"{key:24} {value}" for key, value in report.items()))
    return 0


def cmd_attack(args: argparse.Namespace) -> int:
    config = _load_config(args)
    config.dry_run = not bool(args.execute or args.dry_run is False)
    if not config.authorized:
        print("Refusing to attack: pass --authorized after confirming you have written permission.", file=sys.stderr)
        return 2
    engine = _engine(config)
    say = lambda message: print(message, file=sys.stderr)  # noqa: E731
    options: Dict[str, str] = {}
    if args.band:
        options["band"] = args.band

    if args.resume:
        session = engine.store.get_session(args.resume)
        if session is None:
            print(f"unknown session: {args.resume}", file=sys.stderr)
            return 1
        pending = engine.store.pending_attack_targets(session.id)
        if not pending:
            print(f"session {session.id} has no pending targets", file=sys.stderr)
            return 0
        chosen = attack_flow.targets_from_dicts(pending)
        print(picker.format_table(chosen))
        attack_flow.run_chain(
            engine, session, targets=None, options=options,
            wps=not args.no_wps, wpa3=True, pmf=not args.no_pmf,
            crack=not args.no_crack, wordlist=args.wordlist, logger=say,
        )
        report = AuditReport.from_export(engine.export(session.id), targets=chosen, tool_version=__version__)
        _write(report.render(args.format), args.output)
        print(f"resumed session {session.id}: {len(chosen)} pending target(s)", file=sys.stderr)
        return 0

    session = engine.create_session(mode="attack", notes=args.notes)
    targets: List[Target] = []
    if args.from_json:
        try:
            targets = ScanReport.from_json(Path(args.from_json).read_text(encoding="utf-8")).targets
        except (OSError, ValueError) as error:
            print(f"could not read scan JSON: {error}", file=sys.stderr)
            return 1
    else:
        engine.run(modules=["recon"], options=options, session=session, mode="attack")
        targets = engine.latest_targets()

    pool = picker.candidates(targets, args.min_signal, args.encryption, args.hide_hidden)
    if not pool:
        print("no targets: nothing was captured (dry runs do not scan). Pass --from-json scan.json or run with --execute.", file=sys.stderr)
        return 1
    chosen = picker.select(pool, limit=args.limit) if args.pick else picker.candidates(pool, limit=args.limit)
    print(picker.format_table(chosen))

    result = attack_flow.run_chain(
        engine, session, targets=chosen, options=options,
        wps=not args.no_wps, wpa3=True, pmf=not args.no_pmf,
        crack=not args.no_crack, wordlist=args.wordlist, logger=say,
    )
    report = AuditReport.from_export(engine.export(session.id), targets=chosen, tool_version=__version__)
    _write(report.render(args.format), args.output)
    progress = result["progress"]
    findings = engine.export(session.id).get("findings") or []
    print(
        f"\nsession {session.id}: {len(findings)} findings, "
        f"{progress['done']} target(s) done, {progress['failed']} failed, {progress['skipped']} skipped",
        file=sys.stderr,
    )
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    config = _load_config(args)
    config.dry_run = True
    config.authorized = True
    engine = _engine(config)
    target = _target_from_args(args)
    requested = _selected_modules(args.module)
    outcome = engine.run(modules=requested, target=target,
                         options=_parse_options(args.option), mode="plan",
                         profile=config.profile if not requested else "")
    for result in outcome.results:
        status = "skip" if not result.executed else "run"
        print(f"\n# {result.module} [{status}] {result.skipped_reason}")
        for command in result.commands:
            print(command)
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    return _run_engine(args, dry_run=not (args.execute or args.dry_run is False))


def cmd_sessions(args: argparse.Namespace) -> int:
    config = _load_config(argparse.Namespace(config=None, out_dir=args.out_dir))
    engine = _engine(config)
    rows = engine.store.list_sessions(limit=50)
    if not rows:
        print("no sessions yet")
        return 0
    print(f"{'id':14} {'started':22} {'interface':14} {'mode':8} {'dry':4} findings")
    for session in rows:
        summary = engine.store.findings(session.id)
        print(
            f"{session.id:14} {session.started_at:22} {session.interface:14} {session.mode:8} "
            f"{'yes' if session.dry_run else 'no':4} {len(summary)}"
        )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    config = _load_config(argparse.Namespace(config=None, out_dir=args.out_dir))
    engine = _engine(config)
    try:
        print(engine.store.export_json(args.session_id))
    except KeyError as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


def cmd_web(args: argparse.Namespace) -> int:
    from .engine.web import serve

    config = _load_config(argparse.Namespace(config=args.config, out_dir=args.out_dir))
    config.authorized = args.authorized
    config.dry_run = not args.execute
    serve(_engine(config), host=args.host, port=args.port)
    return 0


def cmd_interactive(_: argparse.Namespace) -> int:
    from .main import NoxApp

    NoxApp().run()
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {
        "scan": cmd_scan,
        "report": cmd_report,
        "doctor": cmd_doctor,
        "features": cmd_features,
        "modules": cmd_modules,
        "plugins": cmd_plugins,
        "geojson": cmd_geojson,
        "attack": cmd_attack,
        "wordlist": cmd_wordlist,
        "plan": cmd_plan,
        "audit": cmd_audit,
        "sessions": cmd_sessions,
        "show": cmd_show,
        "web": cmd_web,
        "interactive": cmd_interactive,
    }
    try:
        return handlers[args.command](args)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
