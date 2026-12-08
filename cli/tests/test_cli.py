"""CLI smoke tests."""

import json
from pathlib import Path

from click.testing import CliRunner

from cli.main import cli

ROOT = Path(__file__).resolve().parents[2]
ASA = str(ROOT / "parsers/cisco_asa/tests/fixtures/config-medium.conf")
PA_MED = str(ROOT / "parsers/paloalto/tests/fixtures/config-medium.xml")
PA_CPX = str(ROOT / "parsers/paloalto/tests/fixtures/config-complex.xml")


def test_analyze_autodetects_vendor():
    result = CliRunner().invoke(cli, ["analyze", ASA])
    assert result.exit_code == 0, result.output
    assert "cisco_asa" in result.output


def test_analyze_exit_on_severity():
    result = CliRunner().invoke(cli, ["analyze", ASA, "--exit-on-severity", "high"])
    assert result.exit_code == 1


def test_analyze_json_output(tmp_path):
    out = tmp_path / "a.json"
    result = CliRunner().invoke(cli, ["analyze", ASA, "-o", str(out)])
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text())
    assert data["vendor"] == "cisco_asa"
    assert all(isinstance(f["severity"], str) for f in data["findings"])


def test_export_json(tmp_path):
    out = tmp_path / "e.json"
    result = CliRunner().invoke(cli, ["export", PA_MED, "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert json.loads(out.read_text())["vendor"] == "paloalto"


def test_diff_lists_changes():
    result = CliRunner().invoke(cli, ["diff", PA_MED, PA_CPX])
    assert result.exit_code == 0, result.output
    assert "Added rules:" in result.output and "  + " in result.output


def test_unknown_vendor_is_a_clean_error(tmp_path):
    junk = tmp_path / "junk.txt"
    junk.write_text("hello")
    result = CliRunner().invoke(cli, ["analyze", str(junk)])
    assert result.exit_code == 1
    assert "Could not detect the vendor" in result.output
    assert "Traceback" not in result.output
