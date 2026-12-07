# Security Policy

## Cryptographic Invariants
- Ephemeral X25519 keys are generated per session via `crypto.getRandomValues` and zeroized immediately upon session teardown.
- Shared secrets are never used directly; directional symmetric keys are derived via HKDF-SHA256 bound to the full handshake transcript.
- ChaCha20-Poly1305 nonces are strictly monotonic per direction; any sequence regression or AAD mismatch aborts the session.

## Reporting a Vulnerability
Open a private security advisory on GitHub (`kpushkar08/dead-drop`) with reproduction steps and affected commit hash.
