# Suar Product Specification

## Product
**Suar** — Remote Server Operations Platform

**Tagline:** Observe. Access. Operate.

## Description
Suar is a web-first, agentless remote server operations platform for observing, accessing, and operating Linux servers through standard SSH/SFTP and related system interfaces.

*Suar* is the Indonesian word for a lighthouse or beacon. The project draws conceptual inspiration from Lightkeeper but is an independent implementation with its own architecture, code and roadmap (ADR-007).

## Vision
Suar consolidates common Linux server operations into one browser-based control center.

## Principles
- Agentless: no dedicated Suar agent on managed servers.
- Web-first: browser is the primary client.
- SSH-first: SSH/SFTP are primary server communication mechanisms.
- Operations-focused: observe, access, operate, troubleshoot.
- Security-first: credentials, authorization and auditability are first-class.
- Immutable-friendly: Suar itself is containerized and does not require host package installation.

## Core Areas
Dashboard, Servers, Terminal, Metrics, Files, Logs, Services, Containers, Jobs, Alerts, Certificates, Activity.

## MVP
- Authentication
- Server inventory
- SSH connection testing
- SSH key/password credentials
- Host key verification
- Server overview
- Capability detection
- Web terminal
- Basic host metrics
- Groups
- Basic audit events

## Deferred
Kubernetes, Terraform, Ansible replacement, cloud provisioning, CI/CD, SIEM, full Grafana replacement, automatic provisioning, DNS/firewall administration, plugin marketplace, desktop client.

## Success Criteria
An operator can add a Linux server, verify SSH, inspect basic system information, open an interactive terminal, observe basic metrics, organize servers into groups, and see who performed important actions.
