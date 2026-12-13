-- Agentless read-only OS package update counts and reboot-required indicator
-- stored on the latest per-server monitoring snapshot.

ALTER TABLE server_monitoring_snapshots
    ADD COLUMN pending_updates  INT,
    ADD COLUMN security_updates INT,
    ADD COLUMN reboot_required  BOOLEAN,
    ADD COLUMN package_manager  TEXT;
