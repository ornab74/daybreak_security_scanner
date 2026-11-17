import pytest

from remote_validation import RemoteNode


def test_remote_ssh_transport_requires_strict_host_keys_and_disables_forwarding(tmp_path):
    key = tmp_path / "id_ed25519"
    known = tmp_path / "known_hosts"
    key.write_text("dummy", encoding="utf-8")
    known.write_text("example.test ssh-ed25519 AAAA", encoding="utf-8")
    command = RemoteNode("daybreak-runner@example.test", key, known).ssh_command()
    joined = " ".join(command)
    assert "StrictHostKeyChecking=yes" in joined
    assert "PasswordAuthentication=no" in joined
    assert "ClearAllForwardings=yes" in joined
    assert "ForwardAgent=no" in joined
    assert command[-2:] == ["daybreak-node", "validate-stdin"]


def test_remote_host_rejects_shell_metacharacters(tmp_path):
    key = tmp_path / "k"
    known = tmp_path / "h"
    key.write_text("x", encoding="utf-8")
    known.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        RemoteNode("user@example.test;rm", key, known).validate()
