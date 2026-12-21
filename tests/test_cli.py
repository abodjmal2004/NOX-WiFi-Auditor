import json
import subprocess
from pathlib import Path

import pytest

from nox import cli
from nox.core.dependencies import check_tools, doctor_text, missing_required, platform_supported
from nox.scanner.capture import ScanError, build_command, run_scan, validate_duration

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


def test_doctor_reports_missing_tools():
    statuses = check_tools(which=lambda name: "/usr/bin/iw" if name == "iw" else None)
    assert len(statuses) == len(check_tools(which=lambda _: None))
    missing = missing_required(statuses)
    assert missing
    text = doctor_text(statuses, platform="linux")
    assert "[ok  ] iw" in text
    assert "sudo apt install" in text
    assert "permission" in text


def test_doctor_is_happy_with_all_tools():
    statuses = check_tools(which=lambda name: f"/usr/bin/{name}")
    assert missing_required(statuses) == []
    assert "All required tools are installed" in doctor_text(statuses, platform="linux")


def test_non_linux_is_flagged():
    assert not platform_supported("darwin")
    text = doctor_text([], platform="darwin")
    assert "not Linux" in text


def test_duration_validation():
    assert validate_duration(30) == 30.0
    for bad in (0, -1, 3601):
        with pytest.raises(ValueError):
            validate_duration(bad)


def test_build_command_is_non_interactive():
    command = build_command("wlan0mon", "/tmp/nox_scan")
    assert command[0] == "airodump-ng"
    assert "--output-format" in command


def test_run_scan_parses_what_the_runner_writes():
    def fake_runner(command, **kwargs):
        prefix = command[command.index("--write") + 1]
        Path(prefix + "-01.csv").write_text(FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0)

    targets, elapsed = run_scan("wlan0mon", 5, runner=fake_runner)
    assert len(targets) == 4
    assert elapsed >= 0


def test_run_scan_without_csv_raises():
    with pytest.raises(ScanError):
        run_scan("wlan0mon", 5, runner=lambda command, **kwargs: subprocess.CompletedProcess(command, 0))


def test_run_scan_missing_binary():
    def missing(command, **kwargs):
        raise FileNotFoundError("airodump-ng")

    with pytest.raises(ScanError, match="aircrack-ng"):
        run_scan("wlan0mon", 5, runner=missing)


def test_report_command_converts_csv(tmp_path, capsys):
    output = tmp_path / "report.md"
    code = cli.main(["report", "-i", str(FIXTURE), "-f", "md", "-o", str(output), "--interface", "wlan0mon"])
    assert code == 0
    assert "HomeNet" in output.read_text(encoding="utf-8")
    assert "wrote" in capsys.readouterr().out


def test_report_command_json_roundtrip(tmp_path, capsys):
    first = tmp_path / "scan.json"
    assert cli.main(["report", "-i", str(FIXTURE), "-f", "json", "-o", str(first)]) == 0
    data = json.loads(first.read_text(encoding="utf-8"))
    assert data["schema"] == 1
    assert cli.main(["report", "-i", str(first), "-f", "html", "-o", str(tmp_path / "r.html")]) == 0


def test_report_command_validates_json_and_reports_schema_errors(tmp_path, capsys):
    report_path = tmp_path / "scan.json"
    assert cli.main(["report", "-i", str(FIXTURE), "-f", "json", "-o", str(report_path)]) == 0
    assert cli.main(["report", "-i", str(report_path), "--validate", "-f", "json"]) == 0

    invalid = json.loads(report_path.read_text(encoding="utf-8"))
    invalid["targets"][0]["power"] = "strong"
    report_path.write_text(json.dumps(invalid), encoding="utf-8")
    assert cli.main(["report", "-i", str(report_path), "--validate"]) == 1
    assert "report validation failed at $.targets[0].power" in capsys.readouterr().err


def test_report_command_applies_requested_filters(tmp_path):
    output = tmp_path / "filtered.md"
    code = cli.main(["report", "-i", str(FIXTURE), "-f", "md", "-o", str(output),
                     "--min-signal", "-60", "--encryption", "wpa2,wpa3", "--hide-hidden"])
    text = output.read_text(encoding="utf-8")
    assert code == 0
    assert "HomeNet" in text
    assert "Office5" in text
    assert "<Hidden>" not in text
    assert "Cafe" not in text


def test_report_command_applies_filters_to_json_input(tmp_path):
    scan = tmp_path / "scan.json"
    filtered = tmp_path / "filtered.md"
    assert cli.main(["report", "-i", str(FIXTURE), "-f", "json", "-o", str(scan)]) == 0

    code = cli.main(["report", "-i", str(scan), "-f", "md", "-o", str(filtered),
                     "--min-signal", "-60"])
    text = filtered.read_text(encoding="utf-8")
    assert code == 0
    assert "HomeNet" in text
    assert "Cafe" not in text


def test_encryption_filter_rejects_unknown_category():
    with pytest.raises(SystemExit) as error:
        cli.build_parser().parse_args(["report", "-i", str(FIXTURE), "--encryption", "wpa2,wat"])
    assert error.value.code == 2


def test_report_command_missing_file(tmp_path, capsys):
    assert cli.main(["report", "-i", str(tmp_path / "nope.json")]) == 1
    assert "input not found" in capsys.readouterr().err


def test_scan_requires_authorization(capsys):
    code = cli.main(["scan", "-i", "wlan0mon", "--duration", "5"])
    assert code == 2
    assert "--authorized" in capsys.readouterr().err


def test_help_and_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])
    assert exit_info.value.code == 0
    assert "nox-wifi-auditor" in capsys.readouterr().out


def test_report_command_reads_netxml(tmp_path):
    netxml = Path(__file__).parent / "fixtures" / "sample.netxml"
    output = tmp_path / "from-netxml.md"
    assert cli.main(["report", "-i", str(netxml), "-f", "md", "-o", str(output)]) == 0
    text = output.read_text(encoding="utf-8")
    assert "HomeNet" in text and "Office5" in text
