import json
import subprocess
import sys
from pathlib import Path

from ssh_sentinel.cli import main

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = str(ROOT / "samples" / "auth.log")


def run_json(tmp_path, *extra):
    output = tmp_path / "report.json"
    assert main([SAMPLE, "--year", "2026", "-f", "json", "-o", str(output), *extra]) == 0
    return json.loads(output.read_text())


def test_sample_log_finds_every_planted_attack(tmp_path):
    report = run_json(tmp_path)
    found = {(f["rule_id"], f["subject"]) for f in report["findings"]}
    assert found == {
        ("SSH-004", "203.0.113.77"),   # brute force that succeeded
        ("SSH-001", "203.0.113.45"),   # brute force on root
        ("SSH-001", "203.0.113.77"),
        ("SSH-002", "198.51.100.23"),  # password spray
        ("SSH-003", "admin"),          # distributed attack
        ("SSH-005", "root"),
        ("SSH-006", "10.0.0.5"),       # root password login
    }
    assert report["findings"][0]["severity"] == "critical"
    distributed = next(f for f in report["findings"] if f["rule_id"] == "SSH-003")
    assert sorted(distributed["ips"]) == sorted(f"192.0.2.{n}" for n in range(10, 18))


def test_benign_users_are_not_flagged(tmp_path):
    report = run_json(tmp_path)
    flagged = {ip for f in report["findings"] if f["rule_id"] != "SSH-006" for ip in f["ips"]}
    assert not any(ip.startswith("10.") for ip in flagged)


def test_min_severity_filters_output(tmp_path):
    report = run_json(tmp_path, "--min-severity", "high")
    assert {f["severity"] for f in report["findings"]} == {"critical", "high"}


def test_fail_on_exit_code(tmp_path):
    assert main([SAMPLE, "--year", "2026", "-o", str(tmp_path / "r.txt"), "--fail-on", "critical"]) == 2


def test_blocklist(tmp_path):
    blocklist = tmp_path / "block.sh"
    code = main([SAMPLE, "--year", "2026", "-o", str(tmp_path / "r.txt"),
                 "--blocklist", str(blocklist), "--blocklist-format", "iptables"])
    assert code == 0
    lines = blocklist.read_text().splitlines()
    assert lines[0].startswith("#")
    assert lines[1:] == [
        f"iptables -I INPUT -s {ip} -p tcp --dport 22 -j DROP"
        for ip in ("198.51.100.23", "203.0.113.45", "203.0.113.77")
    ]


def test_markdown_report(tmp_path):
    output = tmp_path / "report.md"
    assert main([SAMPLE, "--year", "2026", "-f", "markdown", "-o", str(output)]) == 0
    text = output.read_text()
    assert text.startswith("# SSH Sentinel report")
    assert "[T1078](https://attack.mitre.org/techniques/T1078/)" in text


def test_missing_file_returns_error(tmp_path, capsys):
    assert main([str(tmp_path / "nope.log")]) == 1
    assert "error" in capsys.readouterr().err


def test_sample_log_is_reproducible(tmp_path):
    regenerated = tmp_path / "auth.log"
    subprocess.run(
        [sys.executable, str(ROOT / "tools" / "generate_sample_log.py"), "-o", str(regenerated)],
        check=True,
        capture_output=True,
    )
    assert regenerated.read_text() == Path(SAMPLE).read_text()
