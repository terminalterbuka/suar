-- Scoped RBAC: per-user group and tag server access restriction.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS access_scope TEXT NOT NULL DEFAULT 'all'
        CHECK (access_scope IN ('all', 'restricted'));

CREATE TABLE user_server_groups (
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id   BIGINT NOT NULL REFERENCES server_groups(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, group_id)
);

CREATE INDEX user_server_groups_group_id ON user_server_groups (group_id);

CREATE TABLE user_server_tags (
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tag_id     BIGINT NOT NULL REFERENCES server_tags(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, tag_id)
);

CREATE INDEX user_server_tags_tag_id ON user_server_tags (tag_id);
