-- Ordered multi-hop SSH jump host chain per server (SUAR v1.7.0).
-- A flat, explicit chain of up to 5 hops: position 1 is the first hop the
-- Suar host connects to. The legacy servers.jump_host_id column is kept in
-- sync (position 1) for backward compatibility during v1.7.x.
CREATE TABLE server_jump_hosts (
    server_id    BIGINT   NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    jump_host_id BIGINT   NOT NULL REFERENCES servers(id) ON DELETE RESTRICT,
    position     SMALLINT NOT NULL CHECK (position >= 1),
    PRIMARY KEY (server_id, position),
    UNIQUE (server_id, jump_host_id),
    CONSTRAINT server_jump_hosts_not_self CHECK (server_id <> jump_host_id)
);

CREATE INDEX server_jump_hosts_jump_host_id_idx ON server_jump_hosts (jump_host_id);

-- Idempotent backfill of existing single jump hosts as hop 1.
INSERT INTO server_jump_hosts (server_id, jump_host_id, position)
SELECT id, jump_host_id, 1 FROM servers WHERE jump_host_id IS NOT NULL
ON CONFLICT DO NOTHING;
