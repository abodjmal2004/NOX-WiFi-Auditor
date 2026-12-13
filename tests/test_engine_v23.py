"""Tests for 2.3: resumable attacks, web attack flow, PMF, karma and band scanning."""

import shutil
import time
from pathlib import Path

import pytest

from nox.engine import attack as attack_flow
from nox.engine.config import NoxConfig
from nox.engine.engine import AuditEngine
from nox.engine.modules.karma import KarmaModule
from nox.engine.modules.pmf import PmfModule, parse_pmf
from nox.engine.runner import Command, DryRunRunner, Result
from nox.models.target import Target

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


@pytest.fixture(autouse=True)
def fake_tools(monkeypatch):
    monkeypatch.setattr("nox.engine.modules.base.shutil.which", lambda name: f"/usr/bin/{name}")


def make_engine(tmp_path, dry_run=True, **overrides):
    overrides.setdefault("authorized", True)
    config = NoxConfig(dry_run=dry_run, output_dir=str(tmp_path), **overrides)
    for name in ("deauth", "evil_twin", "enterprise", "responder", "wps", "wpa3", "interface"):
        config.set_feature(name, True)
    return AuditEngine(config=config, runner=DryRunRunner(), output_dir=str(tmp_path))


def targets():
    return [
        Target("aa:bb:cc:dd:ee:01", "6", -45, "WPA2", "LabNet", clients=2),
        Target("aa:bb:cc:dd:ee:02", "11", -60, "WEP", "OldNet"),
    ]


def seed_recon(tmp_path):
    shutil.copy(FIXTURE, tmp_path / "recon-20260101-000000-01.csv")


# -- session plan ---------------------------------------------------------
def test_attack_plan_and_progress(tmp_path):
    engine = make_engine(tmp_path)
    session = engine.create_session(mode="attack")
    assert engine.store.plan_attack_targets(session.id, targets()) == 2
    assert engine.store.plan_attack_targets(session.id, targets()) == 0  # idempotent
    progress = engine.store.attack_progress(session.id)
    assert progress == {"pending": 2, "running": 0, "done": 0, "failed": 0, "skipped": 0, "total": 2}

    engine.store.mark_attack_target(session.id, "aa:bb:cc:dd:ee:01", "done")
    assert engine.store.attack_progress(session.id)["done"] == 1
    assert [item["bssid"] for item in engine.store.pending_attack_targets(session.id)] == ["aa:bb:cc:dd:ee:02"]

    with pytest.raises(ValueError):
        engine.store.mark_attack_target(session.id, "aa:bb:cc:dd:ee:01", "exploded")


# -- chain / resume -------------------------------------------------------
def test_run_chain_marks_targets_done(tmp_path):
    engine = make_engine(tmp_path)
    session = engine.create_session(mode="attack")
    result = attack_flow.run_chain(
        engine, session, targets=targets(), wps=False, pmf=False, crack=False, wordlist=None
    )
    assert result["modules"] == ["pmkid", "handshake", "wpa3"]
    assert result["statuses"] == {"aa:bb:cc:dd:ee:01": "done", "aa:bb:cc:dd:ee:02": "done"}
    assert result["progress"]["done"] == 2
    events = [event["message"] for event in engine.store.events(session.id)]
    assert any("attack plan: 2 target(s)" in message for message in events)
    assert any("chain: pmkid, handshake, wpa3" in message for message in events)


def test_run_chain_resumes_failed_targets_only(tmp_path):
    engine = make_engine(tmp_path)
    session = engine.create_session(mode="attack")
    attack_flow.run_chain(engine, session, targets=targets(), wps=False, pmf=False, crack=False)
    engine.store.mark_attack_target(session.id, "aa:bb:cc:dd:ee:02", "failed")

    second = attack_flow.run_chain(engine, session, targets=None, wps=False, pmf=False, crack=False)
    assert second["statuses"] == {"aa:bb:cc:dd:ee:02": "done"}
    assert second["progress"]["done"] == 2
    assert second["progress"]["failed"] == 0


def test_run_chain_records_failures_and_continues(tmp_path):
    engine = make_engine(tmp_path)

    class Boom(DryRunRunner):
        def run(self, command):
            if "airodump-ng" in command.argv:
                raise RuntimeError("adapter died")
            return super().run(command)

    engine.runner = Boom()
    session = engine.create_session(mode="attack")
    result = attack_flow.run_chain(engine, session, targets=targets(), wps=False, pmf=False, crack=False)
    assert set(result["statuses"].values()) == {"failed"}
    events = [event["message"] for event in engine.store.events(session.id)]
    assert any("attack failed" in message for message in events)


def test_chain_modules_respects_flags(tmp_path):
    engine = make_engine(tmp_path)
    engine.config.set_feature("wps", False)
    engine.config.set_feature("wpa3", False)
    assert attack_flow.chain_modules(engine.config, wps=True, wpa3=True, pmf=True) == [
        "pmkid",
        "handshake",
        "pmf",
    ]


def test_cli_attack_resume(tmp_path, capsys):
    from nox.cli import main

    engine = make_engine(tmp_path)
    session = engine.create_session(mode="attack")
    engine.store.plan_attack_targets(session.id, targets())
    engine.store.mark_attack_target(session.id, "aa:bb:cc:dd:ee:01", "failed")

    output = tmp_path / "resumed.md"
    code = main(
        [
            "attack",
            "--authorized",
            "--resume",
            session.id,
            "--out-dir",
            str(tmp_path),
            "--no-wps",
            "--no-pmf",
            "--no-crack",
            "-o",
            str(output),
        ]
    )
    assert code == 0
    assert output.exists()
    assert engine.store.attack_progress(session.id)["done"] == 2


def test_cli_attack_resume_unknown_session(tmp_path):
    from nox.cli import main

    assert main(["attack", "--authorized", "--resume", "nope", "--out-dir", str(tmp_path)]) == 1


def test_cli_attack_resume_without_pending(tmp_path):
    from nox.cli import main

    engine = make_engine(tmp_path)
    session = engine.create_session(mode="attack")
    assert main(["attack", "--authorized", "--resume", session.id, "--out-dir", str(tmp_path)]) == 0


# -- band / 5 GHz ---------------------------------------------------------
def test_recon_band_and_channel(tmp_path):
    engine = make_engine(tmp_path)
    engine.run(modules=["recon"], options={"band": "abg", "channel": "36"})
    argv = engine.runner.commands[0].argv
    assert argv[argv.index("--band") + 1] == "abg"
    assert argv[argv.index("-c") + 1] == "36"


def test_recon_rejects_bad_band(tmp_path):
    engine = make_engine(tmp_path)
    with pytest.raises(ValueError):
        engine.run(modules=["recon"], options={"band": "6ghz"})


# -- PMF ------------------------------------------------------------------
PMF_OUTPUT = """
BSS aa:bb:cc:dd:ee:01(on wlan0mon)
\tSSID: StrongNet
\tRSN:\t * Version: 1
\t\t * Capabilities: MFP-required
BSS aa:bb:cc:dd:ee:02(on wlan0mon)
\tSSID: LegacyNet
\tRSN:\t * Version: 1
\t\t * Capabilities: MFP-capable
BSS aa:bb:cc:dd:ee:03(on wlan0mon)
\tSSID: OpenNet
\tRSN:\t * Version: 1
"""


def test_parse_pmf_modes():
    parsed = parse_pmf(PMF_OUTPUT)
    assert parsed["aa:bb:cc:dd:ee:01"]["mfp"] == "required"
    assert parsed["aa:bb:cc:dd:ee:02"]["mfp"] == "capable"
    assert parsed["aa:bb:cc:dd:ee:03"]["mfp"] == "none"
    assert parsed["aa:bb:cc:dd:ee:01"]["ssid"] == "StrongNet"


def test_pmf_module_builds_iw_scan(tmp_path):
    engine = make_engine(tmp_path)
    outcome = engine.run(modules=["pmf"])
    assert outcome.results[0].executed
    assert engine.runner.commands[0].argv == ["iw", "dev", "wlan0mon", "scan"]


def test_pmf_findings(tmp_path):
    engine = make_engine(tmp_path, dry_run=False)
    from nox.engine.modules.base import ModuleContext

    ctx = ModuleContext(config=engine.config, runner=engine.runner, output_dir=tmp_path)
    findings = PmfModule().interpret(ctx, [Result(Command(["iw", "dev", "wlan0mon", "scan"]), 0, stdout=PMF_OUTPUT)])
    by_target = {finding.target: finding.severity for finding in findings}
    assert by_target == {
        "aa:bb:cc:dd:ee:01": "info",
        "aa:bb:cc:dd:ee:02": "high",
        "aa:bb:cc:dd:ee:03": "medium",
    }


# -- Karma ----------------------------------------------------------------
def test_karma_writes_profile_and_runs(tmp_path):
    engine = make_engine(tmp_path)
    outcome = engine.run(modules=["karma"], options={"ssid": "Cafe", "karma_channel": "6"})
    conf = tmp_path / "karma" / "karma.conf"
    assert conf.exists()
    text = conf.read_text(encoding="utf-8")
    assert "mana_wpe=1" in text and "ssid=Cafe" in text and "channel=6" in text
    assert engine.runner.commands[0].argv == ["hostapd-mana", str(conf)]
    assert outcome.results[0].executed


def test_karma_respects_feature_flag(tmp_path):
    engine = make_engine(tmp_path)
    engine.config.set_feature("evil_twin", False)
    outcome = engine.run(modules=["karma"])
    assert not outcome.results[0].executed


def test_karma_finding(tmp_path):
    engine = make_engine(tmp_path, dry_run=False)
    from nox.engine.modules.base import ModuleContext

    ctx = ModuleContext(config=engine.config, runner=engine.runner, output_dir=tmp_path)
    findings = KarmaModule().interpret(ctx, [Result(Command(["hostapd-mana", "x"]), 0)])
    assert findings[0].severity == "high"
    assert "Karma" in findings[0].title


# -- web ------------------------------------------------------------------
def web_client(tmp_path, authorized=True):
    pytest.importorskip("fastapi")
    try:
        from fastapi.testclient import TestClient
    except Exception:  # pragma: no cover
        pytest.skip("fastapi TestClient dependencies are not installed")
    from nox.engine.web import create_app

    engine = make_engine(tmp_path, authorized=authorized)
    return TestClient(create_app(engine)), engine


def wait_for(predicate, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_web_targets_endpoint(tmp_path):
    seed_recon(tmp_path)
    client, _ = web_client(tmp_path)
    payload = client.get("/api/targets").json()
    assert payload["count"] >= 2
    assert {"bssid", "essid", "channel", "power", "encryption", "clients"} <= set(payload["targets"][0])
    filtered = client.get("/api/targets", params={"encryption": "wep"}).json()
    assert all(item["encryption"].lower().startswith("wep") for item in filtered["targets"])


def test_web_targets_without_recon(tmp_path):
    client, _ = web_client(tmp_path)
    assert client.get("/api/targets").json()["count"] == 0


def test_web_attack_runs_selected_targets(tmp_path):
    seed_recon(tmp_path)
    client, engine = web_client(tmp_path)
    pool = client.get("/api/targets").json()["targets"]
    selected = [pool[0]["bssid"]]
    response = client.post(
        "/api/attack",
        json={"targets": selected, "dry_run": True, "wps": False, "pmf": False, "crack": False},
    )
    assert response.status_code == 200
    session_id = response.json()["session"]["id"]
    assert wait_for(lambda: engine.store.attack_progress(session_id)["done"] == 1)
    progress = client.get(f"/api/sessions/{session_id}/attack").json()
    assert progress["progress"]["total"] == 1
    assert progress["targets"][0]["status"] == "done"
    with client.stream("GET", f"/api/sessions/{session_id}/events") as stream:
        body = "".join(stream.iter_text())
    assert "attack plan" in body


def test_web_attack_requires_authorization(tmp_path):
    seed_recon(tmp_path)
    client, _ = web_client(tmp_path, authorized=False)
    response = client.post("/api/attack", json={"targets": [], "dry_run": True})
    assert response.status_code == 403


def test_web_attack_without_targets_is_400(tmp_path):
    client, _ = web_client(tmp_path)
    assert client.post("/api/attack", json={"dry_run": True}).status_code == 400


def test_web_attack_progress_unknown_session(tmp_path):
    client, _ = web_client(tmp_path)
    assert client.get("/api/sessions/nope/attack").status_code == 404


def test_dashboard_has_attack_section(tmp_path):
    client, _ = web_client(tmp_path)
    assert "Attack mode" in client.get("/").text
