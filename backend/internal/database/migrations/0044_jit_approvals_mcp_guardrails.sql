-- Suar v3.6.0: Just-in-Time Access, HITL Approvals & MCP Guardrails (Stage 5 Security Roadmap).
-- Additive, idempotent migration; existing servers, runbooks, and MCP tokens upgrade safely with zero breaking changes.

-- 1. Per-server Just-in-Time (JIT) access policy columns.
ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS jit_approval_required BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS jit_max_duration_minutes INTEGER NOT NULL DEFAULT 60
        CHECK (jit_max_duration_minutes BETWEEN 5 AND 480),
    ADD COLUMN IF NOT EXISTS jit_enforce_for_admins BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. Per-runbook Human-in-the-Loop (HITL) approval flag.
ALTER TABLE runbooks
    ADD COLUMN IF NOT EXISTS require_approval BOOLEAN NOT NULL DEFAULT FALSE;

-- 3. Per-MCP-token guardrail policy (DB default 'none' preserves existing production tokens on upgrade;
-- application layer defaults newly created write/exec tokens to 'mutating_only').
ALTER TABLE mcp_tokens
    ADD COLUMN IF NOT EXISTS approval_mode TEXT NOT NULL DEFAULT 'none'
        CHECK (approval_mode IN ('none', 'mutating_only', 'all_exec')),
    ADD COLUMN IF NOT EXISTS max_blast_radius INTEGER NOT NULL DEFAULT 5
        CHECK (max_blast_radius BETWEEN 1 AND 500);

-- 4. Unified approval_requests queue for JIT access, runbook execution, and MCP actions.
CREATE TABLE IF NOT EXISTS approval_requests (
    id                         BIGSERIAL PRIMARY KEY,
    kind                       TEXT NOT NULL CHECK (kind IN ('jit_access', 'runbook_exec', 'mcp_action')),
    status                     TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'revoked', 'cancelled')),
    requester_user_id          BIGINT REFERENCES users(id) ON DELETE SET NULL,
    requester_mcp_token_id     BIGINT REFERENCES mcp_tokens(id) ON DELETE SET NULL,
    target_server_ids          JSONB NOT NULL DEFAULT '[]'::jsonb,
    capabilities               JSONB NOT NULL DEFAULT '[]'::jsonb,
    reason                     TEXT NOT NULL CHECK (length(trim(reason)) >= 10 AND length(reason) <= 500),
    payload_summary            JSONB NOT NULL DEFAULT '{}'::jsonb,
    payload_digest             TEXT NOT NULL DEFAULT '',
    requested_duration_minutes INTEGER NOT NULL DEFAULT 0 CHECK (requested_duration_minutes BETWEEN 0 AND 480),
    pending_expires_at         TIMESTAMPTZ NOT NULL,
    decided_by                 BIGINT REFERENCES users(id) ON DELETE SET NULL,
    decided_at                 TIMESTAMPTZ,
    decision_note              TEXT NOT NULL DEFAULT '' CHECK (length(decision_note) <= 500),
    grant_expires_at           TIMESTAMPTZ,
    revoked_by                 BIGINT REFERENCES users(id) ON DELETE SET NULL,
    revoked_at                 TIMESTAMPTZ,
    execution_ref_id           TEXT NOT NULL DEFAULT '',
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_approval_requests_status_exp
    ON approval_requests (status, pending_expires_at, grant_expires_at);

CREATE INDEX IF NOT EXISTS idx_approval_requests_requester_active
    ON approval_requests (requester_user_id, kind, status, grant_expires_at);
