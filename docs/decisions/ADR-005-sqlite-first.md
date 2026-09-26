# ADR-005: SQLite-first Persistence

Status: Accepted

SQLite is the default early-release database. It keeps deployment simple while allowing a later PostgreSQL backend if the persistence layer avoids unnecessary SQLite-specific assumptions.
