-- Optional 1-hop SSH Jump Host (Bastion) reference per server.
-- ON DELETE RESTRICT prevents accidental deletion of a bastion server still
-- referenced by target servers. Self-reference is rejected by CHECK constraint.
ALTER TABLE servers
    ADD COLUMN jump_host_id BIGINT REFERENCES servers (id) ON DELETE RESTRICT,
    ADD CONSTRAINT servers_jump_host_not_self CHECK (jump_host_id IS NULL OR jump_host_id <> id);

CREATE INDEX servers_jump_host_id ON servers (jump_host_id)
    WHERE jump_host_id IS NOT NULL;
