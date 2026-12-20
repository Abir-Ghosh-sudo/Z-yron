-- Idempotency key for deterministic passive findings across worker retries.
CREATE UNIQUE INDEX idx_findings_scan_agent_target_title
    ON findings (scan_id, agent_id, target, title);
