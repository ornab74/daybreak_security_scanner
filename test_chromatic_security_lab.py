from chromatic_security import SecuritySurfaceCompiler, rank_surfaces


def finding(**overrides):
    item = {
        "rule_id": "DBS201",
        "engine": "command",
        "severity": "high",
        "confidence": 0.88,
        "title": "Shell command execution enabled",
        "path": "src/runner.py",
        "line": 42,
        "evidence": "subprocess.run(user_value, shell=True)",
        "guidance": "Use a non-shell argument array.",
        "fingerprint": "abc123def456abc123de",
    }
    item.update(overrides)
    return item


def test_chromatic_security_surface_is_deterministic_and_hierarchical():
    left = SecuritySurfaceCompiler.compile(finding())
    right = SecuritySurfaceCompiler.compile(finding())
    assert left.address.address == right.address.address
    assert len(left.address.address) == 16
    assert left.l0 == "security:command"
    assert "process" in left.l1
    assert "src/runner.py" in left.l2
    assert "DBS201" in left.l3


def test_validation_changes_coordinate_without_changing_location():
    before = SecuritySurfaceCompiler.compile(finding(), validation_status="unvalidated")
    after = SecuritySurfaceCompiler.compile(finding(), validation_status="reproduced")
    assert before.l2 == after.l2
    assert before.address.address != after.address.address
    assert before.address.distance(after.address) > 0


def test_related_command_surface_ranks_ahead_of_unrelated_tls_surface():
    query = SecuritySurfaceCompiler.compile(finding())
    related = SecuritySurfaceCompiler.compile(finding(fingerprint="b" * 20, path="src/worker.py"))
    unrelated = SecuritySurfaceCompiler.compile(finding(
        fingerprint="c" * 20,
        rule_id="DBS601",
        engine="tls",
        title="TLS validation disabled",
        path="src/http.py",
        evidence="verify=False",
    ))
    ranked = rank_surfaces(query, [unrelated, related], limit=2)
    assert ranked[0][0].fingerprint == related.fingerprint
