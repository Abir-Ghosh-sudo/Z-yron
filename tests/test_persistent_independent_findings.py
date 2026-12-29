from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_pipeline_persists_durable_cross_agent_observations():
    source = (ROOT / "apps/api/zyron_api/persistence/findings.py").read_text()
    function = source.split("async def record_pipeline_finding", 1)[1]
    assert "finding_evidence_observations" in function
    assert "pg_advisory_xact_lock" in function
    assert "IndependentEvidenceCollector" in function
    assert "independent_source_count" in function
    assert "ON CONFLICT (scan_id, agent_id, target, title)" in function


def test_passive_header_findings_use_shared_pipeline():
    source = (ROOT / "apps/api/zyron_api/persistence/evidence.py").read_text()
    function = source.split("async def record_security_header_findings", 1)[1]
    assert "record_pipeline_finding(" in function
    assert "passive-http" in function


def test_forward_migration_creates_idempotent_observation_store():
    migration = (ROOT / "infra/postgres/026_independent_finding_evidence.sql").read_text()
    assert "UNIQUE (scan_id, evidence_hash)" in migration
    assert "independently_verified BOOLEAN" in migration
    assert "CHECK (outcome IN ('supports', 'refutes', 'inconclusive'))" in migration
