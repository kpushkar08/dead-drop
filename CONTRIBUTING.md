# Contributing to dead-drop

Thanks for your interest in dead-drop. This is a security-focused project, so the bar for changes is higher than usual: correctness and reviewability matter more than speed or features.

> **Status:** dead-drop is not audited. Do not use it for real secrets yet.

## Ways to Contribute

- **Report a bug:** open an [Issue](https://github.com/kpushkar08/dead-drop/issues) with steps to reproduce, expected vs. actual behavior, and your browser/Node version.
- **Report a vulnerability:** do **not** open a public Issue. Follow [SECURITY.md](SECURITY.md) (or use GitHub's "Report a vulnerability" button under the Security tab).
- **Review the protocol:** read [docs/PROTOCOL.md](docs/PROTOCOL.md) and tell us where it is ambiguous, weak, or wrong. Protocol review is the most valuable contribution right now.
- **Add tests:** extra test vectors, edge cases, and fuzz/property tests are always welcome.
- **Implement a roadmap phase:** see the Roadmap in the README. Please open an Issue first to agree on the design.

## Getting Started

```bash
git clone https://github.com/<your-username>/dead-drop.git
cd dead-drop
npm install
npm test
npm run build
```

All three commands must pass before you start changing code.

Create a branch for your work:

```bash
git checkout -b feature/short-description
```

## Ground Rules for Cryptographic Code

Anything under `src/crypto/` is held to these rules:

1. **No hand-rolled primitives.** Use audited libraries for X25519, HKDF, SHA-256, and ChaCha20-Poly1305. Do not implement a primitive yourself.
2. **No new crypto dependencies without discussion.** Open an Issue first. Explain why the dependency is needed, who maintains it, and whether it has been audited.
3. **Every crypto change needs tests.** New or changed behavior must come with known-answer vectors (RFC 7748, RFC 5869, RFC 8439, or Wycheproof) where they exist, plus negative tests: tampered ciphertext, wrong AAD, replayed or reordered messages, wrong keys, and invalid or low-order points.
4. **Fail closed.** On any verification failure, throw or return an error. Never fall back to a weaker mode, and never continue with partial results.
5. **Constant-time comparisons** for any secret-dependent equality check. Never use `===` on MACs, tags, keys, or SAS values.
6. **No secrets in logs, errors, or test snapshots.** Error messages must not include key material, plaintext, or nonces.
7. **Zeroize keys when done.** JavaScript cannot guarantee this (garbage collector, runtime copies), so treat it as best effort and do not claim stronger guarantees in docs or comments.
8. **Randomness only from the platform CSPRNG** (`crypto.getRandomValues` or equivalent). Never use `Math.random()`.
9. **Protocol changes update the spec.** If a change affects the handshake, key schedule, message format, or AAD, update `docs/PROTOCOL.md` in the same PR and bump the protocol version string if the wire format changes.

## Code Standards

- **Strict TypeScript.** The project uses a strict `tsconfig`. No `any`, no `@ts-ignore` without a comment explaining why.
- **Small, pure functions** with explicit types. Keep side effects at the edges.
- **Use `Uint8Array`** for all binary data. Avoid strings for keys or ciphertext.
- **Explicit encoding.** Any length, counter, or integer serialized into a transcript, nonce, or AAD must have a documented, fixed byte order and width.
- **Comment the "why".** Especially for anything security-relevant: what attack does this line prevent?
- **No dead code, no commented-out code.**

## Tests

- Tests live in `tests/`, mirroring `src/` (for example `src/crypto/aead.ts` is tested in `tests/crypto/`).
- Run the full suite with `npm test`.
- Bug fixes need a regression test that fails before the fix and passes after.
- Prefer deterministic tests. If a test needs randomness, seed it or inject the random source.

## Dependencies and CI

- Commit the lockfile (`package-lock.json`) with any dependency change.
- Keep the dependency list as small as possible. Every dependency is attack surface.
- Run `npm audit` before opening a PR and mention any findings.
- CI runs install, test, and build on every push and PR. A PR cannot be merged with a failing check.

## Commit Messages

Short, imperative, and specific:

```
Add Wycheproof vectors for ChaCha20-Poly1305
Reject low-order X25519 points in handshake
Fix counter overflow check in AEAD
Document SAS derivation in PROTOCOL.md
```

## Pull Request Checklist

- [ ] `npm test` and `npm run build` pass locally
- [ ] New or changed behavior has tests, including negative cases
- [ ] No new dependency (or it was discussed in an Issue first)
- [ ] `docs/PROTOCOL.md` updated if the protocol or wire format changed
- [ ] README roadmap/status updated if a phase changed
- [ ] No secrets, keys, or sensitive data in code, logs, or test output
- [ ] The PR description explains **what** changed, **why**, and any security implications

Then push your branch and open a Pull Request against `main`. Expect careful review and questions. For crypto changes that is normal and not a rejection.

## Code of Conduct

Be respectful and constructive. Critique the code and the design, not the person. Harassment or discrimination of any kind will not be tolerated.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
