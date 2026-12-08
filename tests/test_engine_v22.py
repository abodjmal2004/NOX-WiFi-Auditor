"""Tests for the 2.2 features: picker, interface prep, WPA3, portals, wordlists."""

import json
import textwrap

import pytest

from nox import wordlist
from nox.engine import picker, portals
from nox.engine.config import NoxConfig
from nox.engine.engine import AuditEngine
from nox.engine.findings import ModuleResult
from nox.engine.modules import get, names
from nox.engine.modules.beacon import BeaconFloodModule
from nox.engine.modules.evil_twin import EvilTwinModule
from nox.engine.modules.interface import InterfaceModule
from nox.engine.modules.wpa3 import Wpa3Module, classify
from nox.engine.runner import Command, DryRunRunner, Result
from nox.models.target import Target


@pytest.fixture(autouse=True)
def fake_tools(monkeypatch):
    """CI has no aircrack-ng/hostapd; module guards only need a path."""
    monkeypatch.setattr("nox.engine.modules.base.shutil.which", lambda name: f"/usr/bin/{name}")


def make_engine(tmp_path, **overrides):
    config = NoxConfig(authorized=True, dry_run=True, output_dir=str(tmp_path), **overrides)
    for name in ("deauth", "evil_twin", "enterprise", "responder", "wps", "wpa3", "interface"):
        config.set_feature(name, True)
    runner = DryRunRunner()
    return AuditEngine(config=config, runner=runner, output_dir=str(tmp_path)), runner


def target(encryption="WPA2", bssid="aa:bb:cc:dd:ee:ff", power=-45, essid="LabNet"):
    return Target(bssid, "6", power, encryption, essid, clients=2)


def live_engine(tmp_path, target_obj=None):
    """Engine that records findings: real mode, target already in scope."""
    engine, runner = make_engine(tmp_path)
    engine.config.dry_run = False
    if target_obj is not None:
        engine.config.add_scope(bssids=[target_obj.bssid])
    return engine, runner


def context(tmp_path, module_engine, target_obj=None):
    from nox.engine.modules.base import ModuleContext

    return ModuleContext(
        config=module_engine.config,
        runner=module_engine.runner,
        output_dir=tmp_path,
        store=module_engine.store,
        session_id="test-session",
        target=target_obj,
    )


# -- picker ---------------------------------------------------------------
def test_candidates_rank_weak_ciphers_first():
    pool = [
        target("WPA3", "aa:00:00:00:00:01", power=-40),
        target("WEP", "aa:00:00:00:00:02", power=-80),
        target("WPA2", "aa:00:00:00:00:03", power=-50),
        target("Open", "aa:00:00:00:00:04", power=-30),
    ]
    ordered = picker.candidates(pool)
    assert [item.bssid[-2:] for item in ordered] == ["02", "03", "01", "04"]
    assert picker.candidates(pool, min_signal=-60)[0].bssid.endswith("03")
    assert len(picker.candidates(pool, limit=2)) == 2


def test_parse_selection_handles_ranges_and_errors():
    assert picker.parse_selection("1", 3) == [0]
    assert picker.parse_selection("1,3", 3) == [0, 2]
    assert picker.parse_selection("2-3", 3) == [1, 2]
    assert picker.parse_selection("3-2", 3) == [1, 2]
    assert picker.parse_selection("all", 3) == [0, 1, 2]
    assert picker.parse_selection("1,1", 3) == [0]
    with pytest.raises(ValueError):
        picker.parse_selection("9", 3)
    with pytest.raises(ValueError):
        picker.parse_selection("x", 3)
    with pytest.raises(ValueError):
        picker.parse_selection("", 3)


def test_select_asks_and_limits():
    pool = [target(bssid=f"aa:00:00:00:00:0{i}") for i in range(1, 4)]
    shown = []
    chosen = picker.select(pool, ask=lambda prompt: "2-3", show=shown.append, limit=1)
    assert [item.bssid[-2:] for item in chosen] == ["02"]
    assert "#" in shown[0]


def test_format_table_lists_rows():
    table = picker.format_table([target()])
    assert "aa:bb:cc:dd:ee:ff" in table
    assert "LabNet" in table


# -- wordlist -------------------------------------------------------------
def test_wordlist_merge_filters_and_stats(tmp_path):
    one = tmp_path / "one.txt"
    two = tmp_path / "two.txt"
    one.write_text("alpha\nbeta\n", encoding="utf-8")
    two.write_text("beta\ngamma\nlongpassword\n", encoding="utf-8")
    merged = wordlist.merge([one, two])
    assert merged == ["alpha", "beta", "gamma", "longpassword"]
    assert wordlist.merge([one, two], min_length=5) == ["alpha", "gamma", "longpassword"]
    assert wordlist.merge([one, two], max_length=4) == ["beta"]
    assert len(wordlist.merge([one, two], dedupe=False)) == 5
    report = wordlist.stats(merged)
    assert report["words"] == 4 and report["max_length"] == 12
    written = wordlist.write(tmp_path / "out" / "merged.txt", merged)
    assert written.read_text(encoding="utf-8").splitlines() == merged


# -- interface ------------------------------------------------------------
def test_interface_monitor_commands_and_mac(tmp_path):
    engine, runner = make_engine(tmp_path)
    outcome = engine.run(modules=["interface"], options={"mac": "random", "injection_test": "1"})
    argv = [command.argv for command in runner.commands]
    assert any(cmd[:3] == ["ip", "link", "set"] for cmd in argv)
    assert ["iw", "dev", "wlan0mon", "set", "type", "monitor"] in argv
    assert ["macchanger", "-r", "wlan0mon"] in argv
    assert ["aireplay-ng", "--test", "wlan0mon"] in argv
    assert outcome.results[0].executed


def test_interface_rejects_bad_mac_and_mode(tmp_path):
    engine, _ = make_engine(tmp_path)
    with pytest.raises(ValueError):
        engine.run(modules=["interface"], options={"mac": "not-a-mac"})
    with pytest.raises(ValueError):
        engine.run(modules=["interface"], options={"mode": "promiscuous"})


def test_interface_interpret_reads_iw_info(tmp_path):
    engine, _ = live_engine(tmp_path)
    ctx = context(tmp_path, engine)
    command = Command(["iw", "dev", "wlan0mon", "info"])
    result = Result(command=command, returncode=0, stdout="type monitor\naddr 02:11:22:33:44:55\n")
    findings = InterfaceModule().interpret(ctx, [result])
    assert findings[0].severity == "info"
    assert "monitor" in findings[0].title


# -- WPA3 -----------------------------------------------------------------
@pytest.mark.parametrize(
    "encryption,kind",
    [
        ("WPA2", "wpa2"),
        ("WPA2 WPA3", "transition"),
        ("WPA3 SAE", "sae-only"),
        ("WPA3 Transition", "transition"),
        ("Open", "unknown"),
    ],
)
def test_classify_wpa3(encryption, kind):
    assert classify(encryption) == kind


def test_wpa3_sae_only_reports_without_commands(tmp_path):
    engine, runner = live_engine(tmp_path, target("WPA3 SAE"))
    outcome = engine.run(modules=["wpa3"], target=target("WPA3 SAE"))
    assert outcome.results[0].executed
    assert runner.commands == []


def test_wpa3_sae_only_finding(tmp_path):
    engine, _ = live_engine(tmp_path)
    ctx = context(tmp_path, engine, target("WPA3 SAE"))
    ctx.wpa3_kind = "sae-only"
    findings = Wpa3Module().interpret(ctx, [])
    assert findings[0].title.startswith("WPA3-SAE only")
    assert findings[0].severity == "info"


def test_wpa3_transition_downgrade_commands(tmp_path):
    engine, runner = live_engine(tmp_path, target("WPA2 WPA3"))
    outcome = engine.run(modules=["wpa3"], target=target("WPA2 WPA3"))
    argv = [command.argv for command in runner.commands]
    assert any(cmd[0] == "airodump-ng" for cmd in argv)
    assert any(cmd[:2] == ["aireplay-ng", "--deauth"] for cmd in argv)
    assert any(cmd[0] == "hcxpcapngtool" for cmd in argv)
    assert [finding.severity for finding in outcome.results[0].findings] == ["high"]


def test_wpa3_transition_findings_with_captured_hash(tmp_path):
    engine, _ = live_engine(tmp_path)
    target_obj = target("WPA2 WPA3")
    ctx = context(tmp_path, engine, target_obj)
    ctx.wpa3_kind = "transition"
    hashes = tmp_path / "wpa3-test.22000"
    hashes.write_text("WPA*02*...\n", encoding="utf-8")
    ctx.wpa3_hashes = hashes
    findings = Wpa3Module().interpret(ctx, [])
    assert [finding.severity for finding in findings] == ["high", "critical"]


def test_wpa3_requires_scope(tmp_path):
    engine, runner = make_engine(tmp_path)
    outcome = engine.run(modules=["wpa3"], target=target("WPA2 WPA3"))
    assert not outcome.results[0].executed
    assert "scope" in outcome.results[0].skipped_reason


# -- beacon flood ---------------------------------------------------------
def test_beacon_flood_builds_mdk4_command(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.run(modules=["beacon-flood"], options={"ssids": "One,Two", "beacon_rate": "50"})
    argv = runner.commands[0].argv
    assert argv[0] == "mdk4" and argv[2] == "b"
    listing = tmp_path / "beacon-ssids.txt"
    assert listing.read_text(encoding="utf-8").splitlines() == ["One", "Two"]
    assert argv[argv.index("-s") + 1] == "50"


def test_beacon_flood_respects_feature_flag(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.config.set_feature("deauth", False)
    outcome = engine.run(modules=["beacon-flood"])
    assert not outcome.results[0].executed
    assert runner.commands == []


# -- captive portals ------------------------------------------------------
def test_portal_render_contains_scenario_fields():
    html = portals.render("router-update")
    assert "Router password" in html
    assert 'action="/login"' in html
    assert "Firmware 4.2.1" in html


def test_write_portal_creates_server_and_rewrites_port(tmp_path):
    pages = portals.write_portal(tmp_path, "wifi-password", port=8080)
    assert pages["portal"].exists() and pages["success"].exists()
    script = pages["server"].read_text(encoding="utf-8")
    assert "PORT = 8080" in script
    assert "portal-creds.log" in script


def test_parse_portal_creds_ignores_bad_lines(tmp_path):
    log = tmp_path / "portal-creds.log"
    log.write_text(
        '{"ts": "2026-01-01T10:00:00", "fields": {"password": "hunter2"}}\n'
        "not json\n"
        '{"ts": "x", "fields": "nope"}\n',
        encoding="utf-8",
    )
    entries = portals.parse_portal_creds(log)
    assert len(entries) == 1
    assert entries[0]["fields"]["password"] == "hunter2"
    assert portals.parse_portal_creds(tmp_path / "missing.log") == []


def test_portal_mask_hides_middle():
    masked = portals.mask("hunter2")
    assert masked.startswith("h") and masked.endswith("2") and "unter" not in masked
    assert portals.mask("") == ""


def test_evil_twin_writes_portal_and_serves_it(tmp_path):
    engine, runner = live_engine(tmp_path, target())
    target_obj = target()
    outcome = engine.run(modules=["evil-twin"], target=target_obj, options={"portal": "staff-login", "portal_port": "8081"})
    base = tmp_path / "eviltwin-aabbccddeeff"
    assert (base / "portal.html").exists()
    assert "Work email" in (base / "portal.html").read_text(encoding="utf-8")
    commands = [command.argv for command in runner.commands]
    assert any(cmd[0] == "hostapd" for cmd in commands)
    assert any(cmd[0] == "python3" and str(base / "portal_server.py") in cmd for cmd in commands)
    assert outcome.results[0].findings[0].severity == "high"


def test_evil_twin_reports_captured_credentials(tmp_path):
    engine, _ = live_engine(tmp_path)
    target_obj = target()
    ctx = context(tmp_path, engine, target_obj)
    base = tmp_path / "eviltwin-aabbccddeeff"
    base.mkdir()
    (base / "portal-creds.log").write_text(
        '{"ts": "2026-01-01T10:00:00", "fields": {"password": "hunter2"}}\n', encoding="utf-8"
    )
    findings = EvilTwinModule().interpret(ctx, [Result(Command(["hostapd", "x"]), 0)])
    titles = [finding.title for finding in findings]
    assert any("credentials" in title for title in titles)
    assert any("Rogue access point" in title for title in titles)
    assert "hunter2" not in findings[0].detail


# -- registry / config ----------------------------------------------------
def test_new_modules_are_registered():
    for name in ("interface", "wpa3", "beacon-flood"):
        assert name in names()


def test_new_features_are_off_by_default_when_dangerous():
    config = NoxConfig()
    assert config.is_enabled("interface") is True
    assert config.is_enabled("wpa3") is False
    assert config.apply_profile("full") == []
    assert config.is_enabled("wpa3") is True


# -- CLI ------------------------------------------------------------------
def _scan_json(tmp_path):
    from nox.report import ScanReport

    report = ScanReport.create(
        "wlan0mon",
        [target("WPA2", "aa:00:00:00:00:01"), target("WEP", "aa:00:00:00:00:02", power=-80)],
        version="test",
    )
    path = tmp_path / "scan.json"
    path.write_text(report.to_json(), encoding="utf-8")
    return path


def test_cli_attack_from_json_dry_run(tmp_path):
    from nox.cli import main

    scan = _scan_json(tmp_path)
    output = tmp_path / "attack.md"
    code = main(
        [
            "attack",
            "--authorized",
            "--from-json",
            str(scan),
            "--out-dir",
            str(tmp_path / "out"),
            "--limit",
            "1",
            "--no-wps",
            "-o",
            str(output),
        ]
    )
    assert code == 0
    assert output.exists()
    assert "findings" in output.read_text(encoding="utf-8").lower() or "risk" in output.read_text(encoding="utf-8").lower()


def test_cli_attack_requires_authorization(tmp_path):
    from nox.cli import main

    assert main(["attack", "--from-json", str(_scan_json(tmp_path)), "--out-dir", str(tmp_path / "o")]) == 2


def test_cli_attack_without_targets(tmp_path):
    from nox.cli import main

    code = main(["attack", "--authorized", "--out-dir", str(tmp_path / "o")])
    assert code == 1


def test_cli_attack_pick_reads_selection(tmp_path, monkeypatch):
    from nox.cli import main

    monkeypatch.setattr("builtins.input", lambda prompt="": "2")
    code = main(
        [
            "attack",
            "--authorized",
            "--from-json",
            str(_scan_json(tmp_path)),
            "--out-dir",
            str(tmp_path / "out"),
            "--pick",
            "--limit",
            "1",
            "--no-wps",
            "-o",
            str(tmp_path / "attack.md"),
        ]
    )
    assert code == 0


def test_cli_wordlist_merge(tmp_path):
    from nox.cli import main

    one = tmp_path / "a.txt"
    one.write_text("x\ny\n", encoding="utf-8")
    output = tmp_path / "merged.txt"
    assert main(["wordlist", str(one), "--min-length", "1", "-o", str(output)]) == 0
    assert output.read_text(encoding="utf-8").splitlines() == ["x", "y"]


def test_cli_wordlist_stats_json(tmp_path, capsys):
    from nox.cli import main

    one = tmp_path / "a.txt"
    one.write_text("abc\n", encoding="utf-8")
    assert main(["wordlist", str(one), "--stats", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["words"] == 1


def test_cli_wordlist_missing_file(tmp_path):
    from nox.cli import main

    assert main(["wordlist", str(tmp_path / "nope.txt")]) == 1
