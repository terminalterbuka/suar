# ADR-012: Scheduled Monitoring Activation

Status: Accepted (v0.5.0)

## Context

Phase 5 built a complete monitoring runtime: a bounded fixed-command
collector, a dedicated SSH executor, a scheduler with incremental server
enumeration, separate scheduled/on-demand reservation buckets, a worker pool,
and atomic latest-snapshot persistence. Phase 6 exposed the resulting read
model through Fleet and Server Detail routes. However, production wiring
constructed the scheduler but started only the worker pool, so no scheduled
job ever entered the queue. Snapshots changed only when a user explicitly
requested a refresh, which contradicted the approved v0.5.0 contract.

## Decision

The application runtime starts monitoring through one explicit method,
`monitoringRuntime.StartMonitoring`, which:

1. starts the fixed worker pool first, so a consumer exists before any job can
   be enqueued, then
2. starts the single scheduler producer, which registers with the lifecycle
   wait group before `Start` returns.

`Scheduler.Start` is idempotent and launches exactly one goroutine. Its first
tick is immediate; subsequent ticks use `SUAR_MONITORING_INTERVAL` (default
60s) with `±SUAR_MONITORING_JITTER_PERCENT` (default ±10%), clamped by the
collection poll timeout. Each tick cleans expired state, enumerates servers
in bounded `ListAfter` batches, skips servers with an active job (at most one
job per server), and enqueues scheduled work into its own reservation bucket.
Scheduled jobs persist the latest snapshot through the same worker path as
on-demand refreshes but write no per-job audit events. Manual refreshes keep
their own bucket, cooldown, fail-closed requested audit, and HTTP 202 contract.

Shutdown begins monitoring, cancels the scheduler context, joins the producer,
drains HTTP handlers, waits for reservations, closes the job queue, drains
workers within `SUAR_SHUTDOWN_TIMEOUT`, stops terminals, and closes the
database last. If any wait exceeds its budget, the database is deliberately
not closed explicitly. `SUAR_MONITORING_ENABLED=false` constructs no runtime
components and registers no refresh routes.

## Consequences

- Every managed server is polled over SSH shortly after startup and then
  roughly once a minute; deployments must budget this steady background SSH
  load and the startup burst, including sshd connection limits.
- Only the latest snapshot per server is retained. There is no history,
  time series, alerting, or job-status endpoint.
- Scheduled execution emits no completion/failure audit event; audit remains
  tied to explicit refresh requests. This is intentional and keeps audit
  volume independent of fleet size.
- A scheduled job sets the same per-server cooldown as a manual job, so a
  refresh arriving near a scheduled poll may join it or be rejected with
  `cooldown_active`.
- The scheduler producer is now a real participant in graceful shutdown;
  `WaitProducer` is a meaningful wait rather than a zero-counter no-op.
