# ADR-008: Authentication Core

Status: Accepted (v0.2.0)

Password hashing is Argon2id (m=19456 KiB, t=2, p=1) via `golang.org/x/crypto/argon2`, stored in PHC string format so parameters can be upgraded later without breaking old hashes. Login verification and username lookup burn one hash even when the username is unknown, keeping the timing of both paths uniform and not leaking account existence.

Passwords are never stored or logged anywhere other than the hash column. Bootstrap admin credentials come from `SUAR_BOOTSTRAP_ADMIN_USERNAME` / `SUAR_BOOTSTRAP_ADMIN_PASSWORD` environment variables, apply only when zero users exist, never overwrite an existing administrator and are not carried in configuration structures that can be logged.

Sessions are opaque 32-byte tokens from `crypto/rand`. Only the SHA-256 hex hash of a token is stored; the raw token lives solely in the client cookie. The cookie is HttpOnly, SameSite=Lax, Path=/ and Secure automatically in production (explicit override for development over plain HTTP). The backend is the sole authority: a 401 from any API call sends the SPA to `/login`; nothing credential-like is kept in browser storage.

CSRF is handled with two layers instead of assuming SameSite=Lax is sufficient: the cookie is SameSite=Lax and, in addition, every non-GET/HEAD/OPTIONS API request must present an Origin header matching the Host. This covers cross-site POSTs from browsers that ignore SameSite. A token-based CSRF scheme was rejected for now because the SPA is same-origin only; revisit if cross-origin API use or a native client appears.

Login rate limiting is a per-IP fixed-window counter, process-local in memory with no external dependency. This is documented as a single-instance limitation: it resets on restart and does not account for trusted reverse proxies (X-Forwarded-For is deliberately not trusted). Failures return generic `invalid credentials`, so responses do not reveal whether the username exists.

Roles (admin/operator/viewer) are persisted and validated in v0.2.0 but not enforced; enforcement is the v0.2.1 milestone.
