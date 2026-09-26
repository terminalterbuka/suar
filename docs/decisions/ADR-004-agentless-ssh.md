# ADR-004: Agentless SSH-first Management

Status: Accepted

Suar does not require a dedicated agent on managed servers. SSH and SFTP are the primary mechanisms.

Benefits include simple onboarding, no agent lifecycle and compatibility with many Linux distributions and immutable systems.
