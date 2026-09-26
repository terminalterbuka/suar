# Suar Database Model

## Initial entities

### users
id, username, password_hash, role, created_at, updated_at

### servers
id, name, hostname, port, username, credential_id, host_key, os, architecture, status, created_at, updated_at

### credentials
id, type, encrypted_secret, metadata, created_at, updated_at

### groups
id, name, description, created_at, updated_at

### server_groups
server_id, group_id

### capabilities
server_id, capability, available, detected_at

### audit_events
id, user_id, action, resource_type, resource_id, outcome, metadata, created_at

## Future entities
metrics, jobs, job_targets, alerts, alert_rules, certificates, notification_channels.

Do not implement deferred entities merely because they appear here.

## Rules
IDs stable, timestamps consistent, secrets encrypted, migrations versioned, destructive migrations documented.
