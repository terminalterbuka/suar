# ADR-006: Semantic Versioning and Task Releases

Status: Accepted

Suar uses Semantic Versioning from the beginning. Initial version: **v0.1.0**.

Every completed repository-changing task must produce a versioned progress point and changelog entry.

Example:
```text
v0.1.0 -> v0.1.1 -> v0.2.0 -> v0.2.1 -> v0.3.0
```

The version must describe actual repository state and must never imply work that was not implemented.
