-- Suar v3.6.1: Encrypted approval payload storage for HITL secret parameters & MCP arguments.
-- Additive, idempotent migration; eliminates plaintext raw_arguments_json exposure in payload_summary.

ALTER TABLE approval_requests
    ADD COLUMN IF NOT EXISTS payload_enc TEXT;
