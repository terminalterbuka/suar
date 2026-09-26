# ADR-007: Project Name "Suar"

Status: Accepted

The project was developed through v0.1.1 under the working name **OpsBeacon**. Before
creating the remote repository or any public release, it was renamed to **Suar**
(v0.1.2).

*Suar* is the Indonesian word associated with a lighthouse/beacon. It keeps the
conceptual inspiration of the Lightkeeper project while giving this project its own
identity. Suar is an independent implementation, not a fork, clone or rewrite of
Lightkeeper, and it contains no Lightkeeper source code.

## Identity
- Product name: Suar
- Tagline: Observe. Access. Operate.
- Binary / CLI: `suar` (`suar serve`, `suar healthcheck`, `suar version`)
- Go module: `suar`
- Environment variables: `SUAR_*`
- Container image: `localhost/suar`; compose project `suar`, data volume `suar-data`

## Consequences
- The `OPSBEACON_*` environment variables were replaced without compatibility aliases,
  because no release had been published.
- The default SQLite file name changed from `opsbeacon.db` to `suar.db`. Pre-release
  development databases under the old name are not picked up automatically.
- The old name remains only in historical records (CHANGELOG entries for v0.1.0/v0.1.1
  and the original Phase 0 prompt).
