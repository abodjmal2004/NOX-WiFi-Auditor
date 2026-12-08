"""Tests for the 2.1 features: WPS brute force, deep parsers, plugins, profiles."""

import json
import textwrap
from pathlib import Path

import pytest

from nox.engine import plugins
from nox.engine.config import NoxConfig
from nox.engine.engine import AuditEngine
from nox.engine.modules import all_modules, names
from nox.engine.modules.enterprise import mask as mask_enterprise
from nox.engine.modules.enterprise import parse_mana_creds
from nox.engine.modules.passive import find_duplicate_ssids, networks_to_geojson, parse_netxml
from nox.engine.modules.responder import parse_responder_log
from nox.engine.modules.wps import parse_reaver, parse_wash
from nox.engine.runner import DryRunRunner
from nox.models.target import Target

NETXML = """<?xml version="1.0" encoding="UTF-8"?>
<detection-run version="1">
  <wireless-network number="1">
    <SSID><essid>LabNet</essid><encryption>WPA2-PSK</encryption></SSID>
    <BSSID>AA:BB:CC:DD:EE:01</BSSID>
    <channel>6</channel>
    <gps-info><peak-lat>31.5017</peak-lat><peak-lon>34.4668</peak-lon></gps-info>
    <wireless-client number="1"><client-mac>11:22:33:44:55:66</client-mac></wireless-client>
  </wireless-network>
  <wireless-network number="2">
    <SSID><essid>LabNet</essid><encryption>WPA2-PSK</encryption></SSID>
    <BSSID>AA:BB:CC:DD:EE:02</BSSID>
    <channel>11</channel>
  </wireless-network>
</detection-run>
"""


@pytest.fixture(autouse=True)
def clean_plugins(monkeypatch):
    monkeypatch.delenv(plugins.PLUGIN_ENV, raising=False)
    plugins.reset()
    plugins.configure([])
    yield
    plugins.reset()
    plugins.configure([])


def make_engine(tmp_path, **overrides):
    config = NoxConfig(authorized=True, dry_run=True, output_dir=str(tmp_path), **overrides)
    for name in ("deauth", "evil_twin", "enterprise", "responder", "wps"):
        config.set_feature(name, True)
    runner = DryRunRunner()
    return AuditEngine(config=config, runner=runner, output_dir=str(tmp_path)), runner


def target():
    return Target("aa:bb:cc:dd:ee:ff", "6", -50, "WPA2", "LabNet")


def make_web_client(engine):
    """TestClient only exists when fastapi *and* httpx are installed."""
    pytest.importorskip("fastapi")
    try:
        from fastapi.testclient import TestClient
    except Exception:  # pragma: no cover - depends on starlette/httpx pairing
        pytest.skip("fastapi TestClient dependencies are not installed")
    from nox.engine.web import create_app

    return TestClient(create_app(engine))


# -- WPS ------------------------------------------------------------------
def test_parse_wash_rows():
    text = "AA:BB:CC:DD:EE:FF 6 -52 2.0 Yes TP-Link LabNet\n"
    assert parse_wash(text) == [
        {
            "bssid": "AA:BB:CC:DD:EE:FF",
            "channel": "6",
            "signal": "-52",
            "wps": "2.0",
            "locked": "Yes",
            "vendor": "TP-Link",
            "essid": "LabNet",
        }
    ]


def test_parse_reaver_pin_and_lockout():
    found = parse_reaver(
        textwrap.dedent(
            """
            [+] Trying pin 12345670
            [+] Associated with AA:BB:CC:DD:EE:FF (ESSID: LabNet)
            [+] WPS PIN: '12345670'
            [+] WPA PSK: 'correct horse battery staple'
            [+] AP SSID: 'LabNet'
            """
        )
    )
    assert found["pin"] == "12345670"
    assert found["psk"] == "correct horse battery staple"
    assert found["associated"] is True

    locked = parse_reaver("[-] WPS locked.\n[-] Detected AP rate limiting, waiting 60 seconds.")
    assert locked["locked"] is True and locked["rate_limited"] is True


def test_wps_brute_builds_bounded_reaver_command(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.config.add_scope(bssids=["aa:bb:cc:dd:ee:ff"])
    engine.run(modules=["wps-brute"], target=target(), options={"wps_delay": "2"})
    argv = runner.commands[0].argv
    assert argv[0] == "reaver"
    for flag in ("-L", "-N", "-d", "-T", "-vv"):
        assert flag in argv
    assert argv[argv.index("-d") + 1] == "2"


def test_wps_brute_requires_feature_flag(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.config.set_feature("wps", False)
    engine.config.add_scope(bssids=["aa:bb:cc:dd:ee:ff"])
    outcome = engine.run(modules=["wps-brute"], target=target())
    assert not outcome.results[0].executed
    assert "wps" in outcome.results[0].skipped_reason


# -- Enterprise / Responder ------------------------------------------------
def test_parse_mana_creds_key_value_and_colon_formats():
    text = (
        'username="alice" challenge=1122334455667788 response=aabbccddeeff0011\n'
        '"bob":::::9988776655443322:0011223344556677\n'
    )
    creds = parse_mana_creds(text)
    assert [cred["username"] for cred in creds] == ["alice", "bob"]
    assert creds[0]["challenge"] == "1122334455667788"
    assert creds[1]["response"] == "0011223344556677"


def test_enterprise_masks_identities():
    masked = mask_enterprise("alice")
    assert masked.startswith("a") and "*" in masked and "alice" not in masked


def test_parse_responder_log_protocol_and_user():
    text = textwrap.dedent(
        """
        [SMB] NTLMv2-SSP Client   : 192.168.1.20
        [SMB] NTLMv2-SSP Username : CORP\\alice
        [SMB] NTLMv2-SSP Hash     : alice::CORP:1122334455667788:AABBCCDDEEFF00112233445566778899:0101000000
        """
    )
    hashes = parse_responder_log(text)
    assert hashes
    assert hashes[0]["user"] == "alice"
    assert hashes[0]["domain"] == "CORP"
    assert hashes[0]["protocol"] == "NTLMV2-SSP"
    assert hashes[0]["challenge"] == "1122334455667788"


# -- Kismet GPS / GeoJSON / evil twins ------------------------------------
def test_netxml_gps_geojson_and_duplicates(tmp_path):
    path = tmp_path / "kismet-test.netxml"
    path.write_text(NETXML, encoding="utf-8")
    networks = parse_netxml(path)
    assert len(networks) == 2
    assert networks[0]["gps"] == {"lat": 31.5017, "lon": 34.4668}
    assert networks[1]["gps"] is None
    assert networks[0]["clients"] == 1

    collection = networks_to_geojson(networks)
    assert collection["type"] == "FeatureCollection"
    assert len(collection["features"]) == 1
    feature = collection["features"][0]
    assert feature["geometry"]["coordinates"] == [34.4668, 31.5017]
    assert feature["properties"]["essid"] == "LabNet"

    duplicates = find_duplicate_ssids(networks)
    assert duplicates == {"labnet": ["AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"]}


def test_parse_netxml_survives_broken_file(tmp_path):
    path = tmp_path / "kismet-broken.netxml"
    path.write_text("<not-xml", encoding="utf-8")
    assert parse_netxml(path) == []


# -- profiles -------------------------------------------------------------
def test_profiles_switch_features_and_modules():
    config = NoxConfig()
    assert config.apply_profile("quick") == ["recon", "pmkid", "handshake"]
    assert config.profile == "quick"
    assert config.is_enabled("deauth") is False

    full = NoxConfig()
    assert full.apply_profile("full") == []
    assert full.is_enabled("deauth") is True

    stealth = NoxConfig()
    assert stealth.apply_profile("stealth") == ["passive"]
    assert stealth.is_enabled("recon") is False

    with pytest.raises(KeyError):
        config.apply_profile("nope")


def test_profile_round_trips_through_config_file(tmp_path):
    config = NoxConfig(plugin_dirs=["/tmp/plugins"], profile="stealth")
    path = tmp_path / "nox.json"
    config.save(path)
    loaded = NoxConfig.load(path)
    assert loaded.profile == "stealth"
    assert loaded.plugin_dirs == ["/tmp/plugins"]


def test_engine_run_uses_profile(tmp_path):
    engine, runner = make_engine(tmp_path)
    outcome = engine.run(profile="quick")
    assert [result.module for result in outcome.results] == ["recon", "pmkid", "handshake"]
    assert runner.commands


# -- plugins --------------------------------------------------------------
PLUGIN_CODE = textwrap.dedent(
    '''
    from nox.engine.findings import ModuleResult
    from nox.engine.modules.base import Module


    class HelloModule(Module):
        name = "hello"
        feature = "recon"
        description = "Plugin that says hello"

        def run(self, ctx):
            ctx.log("hello from plugin")
            return ModuleResult(module=self.name, executed=False, skipped_reason="demo")


    MODULES = [HelloModule()]
    '''
)


def test_plugin_directory_is_loaded(tmp_path):
    (tmp_path / "hello.py").write_text(PLUGIN_CODE, encoding="utf-8")
    loaded = plugins.load_plugins([str(tmp_path)])
    assert [module.name for module in loaded] == ["hello"]
    plugins.configure([str(tmp_path)])
    assert "hello" in names()

    engine, _ = make_engine(tmp_path / "out", plugin_dirs=[str(tmp_path)])
    outcome = engine.run(modules=["hello"])
    assert outcome.results[0].skipped_reason == "demo"
    messages = [event["message"] for event in engine.store.events(outcome.session.id)]
    assert any("hello from plugin" in message for message in messages)
    assert any("plugin module: hello" in message for message in messages)


def test_plugin_with_unknown_feature_is_rejected(tmp_path):
    (tmp_path / "bad.py").write_text(
        textwrap.dedent(
            '''
            from nox.engine.modules.base import Module


            class BadModule(Module):
                name = "bad"
                feature = "does-not-exist"
                description = "bad"


            MODULES = [BadModule()]
            '''
        ),
        encoding="utf-8",
    )
    with pytest.raises(plugins.PluginError, match="unknown feature"):
        plugins.load_plugins([str(tmp_path)])
    assert "unknown feature" in (plugins.last_error() or "")


def test_plugin_cannot_replace_builtin(tmp_path):
    (tmp_path / "clash.py").write_text(
        textwrap.dedent(
            '''
            from nox.engine.modules.base import Module


            class ClashModule(Module):
                name = "recon"
                feature = "recon"
                description = "impostor"


            MODULES = [ClashModule()]
            '''
        ),
        encoding="utf-8",
    )
    with pytest.raises(plugins.PluginError, match="built-in"):
        plugins.load_plugins([str(tmp_path)])


def test_plugin_file_must_export_modules(tmp_path):
    (tmp_path / "empty.py").write_text("VALUE = 1\n", encoding="utf-8")
    assert plugins.load_plugins([str(tmp_path)]) == []
    (tmp_path / "wrong.py").write_text("MODULES = [object()]\n", encoding="utf-8")
    plugins.reset()
    with pytest.raises(plugins.PluginError, match="not a Module"):
        plugins.load_plugins([str(tmp_path)])


def test_broken_plugin_does_not_break_module_listing(tmp_path, monkeypatch):
    (tmp_path / "boom.py").write_text("raise RuntimeError('boom')\n", encoding="utf-8")
    monkeypatch.setenv(plugins.PLUGIN_ENV, str(tmp_path))
    plugins.reset()
    assert "recon" in names()
    assert "boom" not in names()


def test_cli_plugins_and_modules_list_plugin(tmp_path):
    from nox.cli import main

    (tmp_path / "hello.py").write_text(PLUGIN_CODE, encoding="utf-8")
    assert main(["plugins", "--plugin-dir", str(tmp_path), "--json"]) == 0
    plugins.reset()
    plugins.configure([str(tmp_path)])
    assert "hello" in [module.name for module in all_modules()]
    plugins.reset()
    plugins.configure([])


def test_cli_geojson_exports_collection(tmp_path):
    from nox.cli import main

    (tmp_path / "kismet-1.netxml").write_text(NETXML, encoding="utf-8")
    output = tmp_path / "map.geojson"
    assert main(["geojson", "--out-dir", str(tmp_path), "-o", str(output)]) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["type"] == "FeatureCollection"
    assert len(data["features"]) == 1


def test_cli_geojson_without_captures(tmp_path):
    from nox.cli import main

    assert main(["geojson", "--out-dir", str(tmp_path)]) == 1


def test_cli_audit_profile_quick(tmp_path):
    from nox.cli import main

    code = main(
        [
            "audit",
            "--authorized",
            "--out-dir",
            str(tmp_path),
            "--profile",
            "quick",
            "--disable",
            "pmkid,handshake",
        ]
    )
    assert code == 0
    session = AuditEngine(NoxConfig(output_dir=str(tmp_path))).latest_session()
    assert session is not None


def test_plugin_source_is_reported_in_web_api(tmp_path):
    (tmp_path / "hello.py").write_text(PLUGIN_CODE, encoding="utf-8")
    engine, _ = make_engine(tmp_path / "out", plugin_dirs=[str(tmp_path)])
    test_client = make_web_client(engine)
    payload = test_client.get("/api/plugins").json()
    names_seen = {item["name"]: item for item in payload["modules"]}
    assert "hello" in names_seen
    assert names_seen["hello"]["plugin"].endswith("hello.py")
    assert names_seen["recon"]["plugin"] == ""


def test_background_run_streams_events(tmp_path):
    engine, _ = make_engine(tmp_path)
    test_client = make_web_client(engine)
    response = test_client.post("/api/run", json={"modules": ["recon"], "background": True})
    assert response.status_code == 200
    payload = response.json()
    assert payload["background"] is True
    session_id = payload["session"]["id"]

    with test_client.stream("GET", f"/api/sessions/{session_id}/events") as stream:
        body = "".join(stream.iter_text())
    assert "session started" in body
    assert "session finished" in body
    assert "event: done" in body


def test_events_for_unknown_session_is_404(tmp_path):
    engine, _ = make_engine(tmp_path)
    assert make_web_client(engine).get("/api/sessions/nope/events").status_code == 404


def test_explicit_modules_win_over_profile(tmp_path):
    engine, _ = make_engine(tmp_path)
    outcome = engine.run(modules=["recon"], profile="quick")
    assert [result.module for result in outcome.results] == ["recon"]
    assert engine.config.profile == "quick"
