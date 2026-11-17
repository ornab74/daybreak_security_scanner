import json
from pathlib import Path

from security_lab import main


def test_surface_cli_is_separate_and_nonexecuting(tmp_path, capsys):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({
        "findings": [{
            "fingerprint": "a" * 20,
            "rule_id": "DBS201",
            "engine": "command",
            "severity": "high",
            "confidence": 0.9,
            "path": "src/a.py",
            "line": 1,
            "title": "shell",
            "evidence": "subprocess.run(x, shell=True)",
            "guidance": "use argv",
        }]
    }), encoding="utf-8")
    assert main(["surface", "--report", str(report)]) == 0
    output = json.loads(capsys.readouterr().out)
    assert len(output["surfaces"]) == 1
    assert output["surfaces"][0]["address"]


def test_digitalocean_bootstrap_uses_runsc_forced_command_and_metadata_block():
    root = Path(__file__).parent / "infra" / "digitalocean"
    cloud = (root / "cloud-init.sh.tftpl").read_text(encoding="utf-8")
    terraform = (root / "main.tf").read_text(encoding="utf-8")
    assert "--platform=systrap" in cloud
    assert 'command="/usr/bin/sudo -n /usr/local/bin/daybreak-node validate-stdin",restrict' in cloud
    assert "daybreak-runner ALL=(root) NOPASSWD: /usr/local/bin/daybreak-node validate-stdin" in cloud
    assert "PermitRootLogin no" in cloud
    assert "PasswordAuthentication no" in cloud
    assert "169.254.169.254/32" in cloud
    assert 'port_range       = "22"' in terraform
    assert "destination_addresses" in terraform
