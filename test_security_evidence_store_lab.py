from security_evidence_store import SecurityEvidenceStore


def finding(fp, path="src/a.py", rule="DBS201", engine="command"):
    return {
        "fingerprint": fp,
        "rule_id": rule,
        "engine": engine,
        "severity": "high",
        "confidence": 0.9,
        "path": path,
        "line": 10,
        "title": "test finding",
        "evidence": "subprocess.run(x, shell=True)" if engine == "command" else "verify=False",
        "guidance": "fix it",
    }


def test_evidence_store_ranks_related_surfaces_and_updates_validation_status(tmp_path):
    store = SecurityEvidenceStore(tmp_path / "security.sqlite3")
    store.upsert_finding(finding("a" * 20))
    store.upsert_finding(finding("b" * 20, path="src/b.py"))
    store.upsert_finding(finding("c" * 20, path="src/http.py", rule="DBS601", engine="tls"))

    hits = store.similar("a" * 20, limit=3)
    assert hits
    assert hits[0]["surface"]["engine"] == "command"

    store.record_receipt({
        "receipt_sha256": "d" * 64,
        "finding_fingerprint": "a" * 20,
        "job_id": "daybreak-test",
        "node_id": "validator",
        "outcome": "reproduced",
        "runtime": "runsc",
        "source_digest": "e" * 64,
    })
    refreshed = store.similar("a" * 20, limit=1)
    assert refreshed[0]["surface"]["validation_status"] == "reproduced"
    assert store.stats()["validation_receipts"] == 1
