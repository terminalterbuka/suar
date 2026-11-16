# ADR-010: Server Credentials, Host-Key Trust and SSH Lifecycle

Status: Accepted (v0.3.0)

## Credential vault

Server credentials (SSH passwords and private keys) are encrypted at rest with AES-256-GCM in a dedicated domain-free package (`backend/internal/vault`). Each ciphertext carries the versioned format `v1.<nonce>.<sealed>` (base64 RawStdEncoding parts) so the format can evolve — key-rotation tooling, algorithm changes — without a migration. A fresh random nonce is drawn per encryption, bounded input sizes prevent unbounded allocations, and decryption never panics on malformed input.

The Additional Authenticated Data binds every credential ciphertext to its owning server ID (`suar:server-credential:v1:server-id:<id>`). Hostname and port are deliberately excluded: both change through legitimate updates, and an AAD that followed them would silently invalidate every stored credential on rename. The consequence is intentional and security-relevant: a ciphertext copied to another row fails to decrypt, so row-level theft of the database plus a key compromise cannot be replayed across servers by rearranging rows.

The master key is 32 bytes from `crypto/rand` base64-encoded, supplied either inline (`SUAR_CREDENTIAL_KEY`) or through a secret file (`SUAR_CREDENTIAL_KEY_FILE`, consumed from Docker/Podman secret mounts). Setting both is a startup error; setting neither soft-fails: Suar runs with the inventory readable and manageable while every credential operation returns `503 key_unavailable`. There is never a plaintext fallback and the vault never logs key material; file content is never in errors, the path may be. Secret files must be regular files per `Lstat` (directories, FIFOs and symlinks are rejected); modes such as 0400/0444 are accepted because container secret mounts ship them.

## Host-key trust

Host keys are never trusted automatically — not on first contact, not on scan, not on test. Trust is an explicit operator action with a TOFU-with-verification flow: a scan handshake captures the candidate key from the wire without authenticating and without persisting anything; the operator verifies the SHA256 fingerprint out-of-band (console access, infrastructure records); storing the key requires a *fresh* scan whose fingerprint matches the one the operator confirmed, and the stored key is always the wire-received key, never a client-supplied value. `DELETE /host-key` revokes; every later connection fails with `host_key_untrusted` until trust is re-established.

Connections verify strictly against the stored key. A differing wire key produces the `host_key_changed` outcome with both fingerprints, never authenticates, and never mutates stored state: replacing a changed key is a deliberate operator action (revoke, scan, verify, trust), mirroring how `ssh` handles MITM warnings.

## SSH lifecycle

`SUAR_SSH_CONNECT_TIMEOUT` is one overall budget for TCP dial, SSH handshake and authentication: they are one process in `ssh.NewClientConn`, so splitting budgets would either exceed the operator's intent or cut off authentication mid-way. One context deadline is set before dial; the same absolute deadline is placed on the TCP connection for the handshake; once setup completes the deadline is cleared so it cannot disturb later command sessions, which are governed by `SUAR_SSH_COMMAND_TIMEOUT` per command. The SSH library flattens i/o-timeout errors, so timeout classification relies on the connection deadline's i/o error and the attempt context state rather than typed network errors.

Context cancellation frees blocked local waits: a watcher closes the underlying connection while dial/handshake/auth block, and a per-command watcher closes the session while a command runs, so cancellation and timeouts never depend on a remote peer cooperating. Goroutines exit when their wait completes. Terminating a remote process after a timeout is best-effort: closing the session stops the local wait but does not guarantee the remote process dies immediately; commands in this milestone are read-only detection commands, so the residual risk is bounded.

Capability detection runs sequentially on a single SSH connection with a fixed, read-only command set (`uname`, `hostname`, `cat /etc/os-release`, `command -v …`, `--version` for docker/podman). Nothing from request input is ever executed remotely, and per-command stdout/stderr are capped at 64 KiB each with excess discarded, so a runaway remote command cannot grow memory without bound.

## Consequences

- A lost or rotated master key renders stored credentials undecryptable (`credentialStatus: "unavailable"`); the remedy is re-entering credentials, which is acceptable because credentials are re-enterable secrets, not irreplaceable data.
- Key rotation invalidates nothing structurally: ciphertexts decrypt under the new key only if re-encrypted, which the unavailable status surfaces per server.
- The strict host-key flow adds operator steps to onboarding; this is the deliberate cost of agentless SSH security and matches the product's promise of strict verification.
- Per-command sessions avoid shared connection deadlines, so one slow command cannot break others; parallel commands on one connection are deferred until a milestone needs them.
