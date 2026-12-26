-- Suar v2.9.0: In-App Notification Center and per-user notification/release preferences.

CREATE TABLE IF NOT EXISTS in_app_notifications (
    id BIGSERIAL PRIMARY KEY,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    server_id BIGINT REFERENCES servers(id) ON DELETE CASCADE,
    probe_id BIGINT REFERENCES endpoint_probes(id) ON DELETE CASCADE,
    rule_id BIGINT REFERENCES alert_rules(id) ON DELETE SET NULL,
    link_path TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_in_app_notifications_created_id
    ON in_app_notifications (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_in_app_notifications_server_id
    ON in_app_notifications (server_id) WHERE server_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_in_app_notifications_probe_id
    ON in_app_notifications (probe_id) WHERE probe_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS user_notification_prefs (
    user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    last_read_notification_id BIGINT NOT NULL DEFAULT 0,
    last_seen_version TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
