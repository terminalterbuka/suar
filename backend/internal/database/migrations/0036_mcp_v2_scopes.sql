-- Suar v3.0.0: MCP Server v2 granular token scopes and runbook opt-in execution flag.
-- Backward-compatible least privilege: existing tokens inherit ['observability:read'],
-- and existing runbooks inherit mcp_allowed = FALSE.
-- Note: audit_events.source ('web' | 'mcp') and its index were added in 0017_mcp_tokens.sql.

ALTER TABLE mcp_tokens
    ADD COLUMN IF NOT EXISTS scopes TEXT[] NOT NULL DEFAULT ARRAY['observability:read']::text[];

ALTER TABLE mcp_tokens
    DROP CONSTRAINT IF EXISTS chk_mcp_tokens_scopes;

ALTER TABLE mcp_tokens
    ADD CONSTRAINT chk_mcp_tokens_scopes
    CHECK (
        cardinality(scopes) > 0
        AND scopes <@ ARRAY[
            'observability:read',
            'logs:read',
            'triage:run',
            'alerts:manage',
            'maintenance:manage',
            'runbooks:execute'
        ]::text[]
    );

ALTER TABLE runbooks
    ADD COLUMN IF NOT EXISTS mcp_allowed BOOLEAN NOT NULL DEFAULT FALSE;
