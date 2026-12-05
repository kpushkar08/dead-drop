# dead-drop

Zero-server, end-to-end encrypted peer-to-peer file and clipboard transfer protocol for cross-platform browsers.

## Current Status: Phase 1 Complete (Cryptographic Core)

- **Key Exchange:** Ephemeral X25519 per session with RFC 7748 low-order point rejection (`src/crypto/handshake.ts`)
- **Key Derivation:** HKDF-SHA256 bound to full handshake transcript (`"dead-drop/v1" || pk_R || pk_S || token`), deriving directional TX/RX keys and a 6-digit Short Authentication String (SAS)
- **Data Encryption:** ChaCha20-Poly1305 AEAD (`src/crypto/aead.ts`) with strictly monotonic 64-bit counter nonces, structured AAD binding, anti-replay tracking, and explicit key zeroization
- **Verification:** Known-answer test suite validating RFC 7748, RFC 5869, tamper rejection, and replay protection (`tests/crypto/crypto.test.ts`)

## Threat Model

- **Protects against:** Passive network eavesdroppers, malicious Wi-Fi access points, curious signaling relays, and past-session decryption upon later device compromise (forward secrecy).
- **Does not protect against:** Compromised endpoint devices, users who skip out-of-band SAS verification, or traffic-analysis metadata (file size, transfer timing).

## Build & Verify

~~~bash
npm install
npm test
npm run build
~~~

## Roadmap

- [x] **Phase 0:** Repository architecture, strict TypeScript config, threat model, GitHub Actions CI
- [x] **Phase 1:** X25519 handshake, HKDF-SHA256 transcript key schedule, ChaCha20-Poly1305 AEAD, RFC test vectors
- [ ] **Phase 2:** Serverless WebRTC data channel transport + encrypted bidirectional clipboard
- [ ] **Phase 3:** QR/PIN out-of-band pairing with single-use token expiry
- [ ] **Phase 4:** Chunked zero-RAM file streaming with backpressure & whole-file integrity hash
