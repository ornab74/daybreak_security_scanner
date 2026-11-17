from main import Finding, render_sarif, result_document


def _finding():
    return Finding(
        rule_id="DBS201",
        engine="command",
        severity="high",
        confidence=0.9,
        title="Shell command execution enabled",
        path="src/runner.py",
        line=4,
        column=1,
        evidence="subprocess.run(value, shell=True)",
        guidance="Use an argv array.",
    ).finalize()


def test_json_report_embeds_chromatic_security_surface():
    finding = _finding()
    document = result_document([finding], {"files_scanned": 1})
    surface = document["findings"][0]["chromatic_surface"]
    assert document["metadata"]["chromatic_security_version"] == 1
    assert surface["fingerprint"] == finding.fingerprint
    assert surface["l0"] == "security:command"
    assert len(surface["address"]) == 32


def test_sarif_embeds_chromatic_security_properties():
    finding = _finding()
    sarif = render_sarif([finding], {"notes": [], "files_scanned": 1})
    properties = sarif["runs"][0]["results"][0]["properties"]["chromaticSecurity"]
    assert properties["rule_id"] == "DBS201"
    assert properties["trust_boundary"] == "process"
