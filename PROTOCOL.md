# dead-drop Protocol Specification

**Version:** `dead-drop/v1` (draft)
**Status:** Phase 1 (cryptographic core) implemented. Transport, pairing, and streaming are planned.

> **How to read this document.** Sections marked **[Implemented]** describe behavior already in the code and should be checked against `src/crypto/`. Sections marked **[Planned]** describe the roadmap and may change. Items marked **OPEN** are unresolved design questions. This spec is a living draft: if the code and this document disagree, that is a bug in one of them, so please file an Issue.
>
> dead-drop is **not audited**. Do not use it for real secrets yet.

---

## 1. Goals and Non-Goals

### Goals

- Transfer files and clipboard contents directly between two browsers with end-to-end encryption.
- Require no application server that handles plaintext or keys. Any signaling relay is untrusted.
- Provide forward secrecy: compromise of a device later must not reveal past sessions.
- Let the two users detect an active man-in-the-middle through out-of-band verification.

### Non-Goals

- Protecting against a compromised endpoint device.
- Protecting users who skip out-of-band verification.
- Hiding traffic metadata such as file size and transfer timing.
- Anonymity or hiding that two parties are communicating.

See the Threat Model in the README for the full statement.

---

## 2. Roles and Terminology

| Term | Meaning |
| ---- | ------- |
| **Receiver (R)** | The party that creates the drop and shares the pairing token. |
| **Sender (S)** | The party that joins using the token. |
| **Token** | A single-use secret shared out of band (QR code or PIN), [Planned] Phase 3. |
| **Signaling relay** | An untrusted service that only forwards setup messages. It never sees plaintext or keys. |
| **SAS** | Short Authentication String: a 6-digit code both users compare out of band to detect a MITM. |
| **pk_R, pk_S** | Ephemeral X25519 public keys of the Receiver and Sender. |
| **TX / RX keys** | Directional symmetric keys derived from the handshake. |

---

## 3. Cryptographic Primitives [Implemented]

| Purpose | Primitive | Standard |
| ------- | --------- | -------- |
| Key exchange | X25519 (ephemeral, one keypair per session) | RFC 7748 |
| Key derivation | HKDF with SHA-256 | RFC 5869 |
| Authenticated encryption | ChaCha20-Poly1305 | RFC 8439 |
| Hash | SHA-256 | FIPS 180-4 |

Implementations MUST use audited library code for these primitives and MUST NOT implement them by hand.

---

## 4. Handshake [Implemented]

Source: `src/crypto/handshake.ts`

### 4.1 Message flow

```mermaid
sequenceDiagram
    participant R as Receiver (R)
    participant L as Signaling relay (untrusted)
    participant S as Sender (S)

    Note over R,S: Out of band: R shows token (QR / PIN) to S  [Planned, Phase 3]
    R->>R: Generate ephemeral X25519 keypair (sk_R, pk_R)
    S->>S: Generate ephemeral X25519 keypair (sk_S, pk_S)
    R->>L: pk_R
    L->>S: pk_R
    S->>L: pk_S
    L->>R: pk_S
    R->>R: Reject pk_S if low-order; shared = X25519(sk_R, pk_S)
    S->>S: Reject pk_R if low-order; shared = X25519(sk_S, pk_R)
    R->>R: HKDF(shared, transcript) -> TX, RX, SAS
    S->>S: HKDF(shared, transcript) -> TX, RX, SAS
    Note over R,S: Users compare the 6-digit SAS out of band
    R-->>S: Encrypted messages (ChaCha20-Poly1305)
    S-->>R: Encrypted messages (ChaCha20-Poly1305)
```

### 4.2 Ephemeral keys

Each session generates a fresh X25519 keypair on both sides. Private keys are never reused across sessions and are zeroized after the shared secret is computed (best effort in JavaScript).

### 4.3 Low-order point rejection

After receiving the peer's public key, each side MUST reject it if it is a low-order point, per the RFC 7748 guidance, and MUST also reject an all-zero shared secret. On rejection the handshake aborts with no fallback.

### 4.4 Transcript

The handshake transcript binds the derived keys to everything exchanged:

```
transcript = "dead-drop/v1" || pk_R || pk_S || token
```

| Field | Encoding |
| ----- | -------- |
| `"dead-drop/v1"` | ASCII bytes, fixed string |
| `pk_R`, `pk_S` | 32 bytes each, raw X25519 public keys |
| `token` | OPEN: fixed length or length-prefixed? |

**OPEN (encoding):** if the token can vary in length, the token field MUST be length-prefixed (for example a 2-byte big-endian length) so that two different inputs can never produce the same transcript bytes. With a fixed-length token this is not needed, but the length must then be stated here.

**OPEN (channel binding):** once WebRTC is added in Phase 2, the DTLS certificate fingerprints from the session description SHOULD be added to the transcript. Otherwise a malicious signaling relay could substitute fingerprints and the end-to-end layer would no longer be tied to the actual transport.

---

## 5. Key Schedule [Implemented]

HKDF-SHA256 (RFC 5869) derives all session material from the X25519 shared secret and the transcript.

```
shared      = X25519(own_sk, peer_pk)
PRK         = HKDF-Extract(salt = <OPEN>, IKM = shared)
okm         = HKDF-Expand(PRK, info = <OPEN: label || transcript>, L = <OPEN>)
```

Outputs:

| Output | Size | Use |
| ------ | ---- | --- |
| `key_R2S` | 32 bytes | Encrypts messages from Receiver to Sender |
| `key_S2R` | 32 bytes | Encrypts messages from Sender to Receiver |
| `sas_bytes` | OPEN | Source of the 6-digit SAS |

**Directionality.** The Receiver's TX key is the Sender's RX key and vice versa. Using separate keys per direction means each side's nonce counter starts at 0 without any risk of the two sides reusing a (key, nonce) pair.

> **Fill in before release:** replace each OPEN above with the exact salt, `info` string, output length, and byte layout used in `src/crypto/handshake.ts`. A second implementer must be able to interoperate from this document alone.

---

## 6. Short Authentication String (SAS) [Implemented]

The SAS is a 6-digit decimal code derived from the key schedule. Both users read it aloud or compare it visually over a separate channel. If the codes match, no active attacker sits between them.

### 6.1 Derivation

```
sas = (uint32_be(sas_bytes[0..4]) mod 1,000,000), zero-padded to 6 digits
```

**OPEN:** confirm the exact derivation matches the code.

### 6.2 Strength and known limitation

Six digits is about 20 bits of entropy. Without further protection, an active attacker could generate ephemeral keys repeatedly until the SAS shown on both legs happens to match, which takes on the order of a million attempts and is cheap.

**OPEN (mitigation):** choose and document one of the following.

1. **Commitment step (ZRTP-style).** The party that reveals its public key second commits to it first by sending a hash of `pk` before seeing the other side's key. This prevents grinding.
2. **High-entropy secret token.** The token is exchanged only out of band, never through the relay, has enough entropy that the attacker cannot guess it, and is bound into the transcript so a wrong token produces a different SAS.
3. **Longer SAS.** Increase length or use a word list for more bits.

Until one of these is specified and tested, the README's claim that SAS verification detects a MITM should be read as conditional on the token being secret.

---

## 7. Message Encryption [Implemented]

Source: `src/crypto/aead.ts`

### 7.1 AEAD

All application data is encrypted with ChaCha20-Poly1305 using the directional key for the sender's side. The authentication tag is 16 bytes.

### 7.2 Nonce

| Property | Rule |
| -------- | ---- |
| Construction | 96-bit nonce built from a 64-bit counter |
| Layout | OPEN: for example 4 zero bytes followed by the counter as 8 bytes big-endian |
| Start | Counter starts at 0 for each direction |
| Increment | Strictly monotonic, +1 per message, never reused |
| Exhaustion | When the counter reaches its maximum, the sender MUST refuse to encrypt and the session MUST be re-keyed or closed |

**OPEN:** add a test that confirms encryption fails closed at counter exhaustion.

### 7.3 Associated data (AAD)

AAD binds each ciphertext to its context so it cannot be moved elsewhere.

```
aad = "dead-drop/v1" || direction || message_type || counter || <OPEN: additional fields>
```

**OPEN:** list the exact AAD fields and encoding used by `src/crypto/aead.ts`.

### 7.4 Receiving and anti-replay

The receiver MUST:

1. Check that the counter is strictly greater than the highest counter accepted so far (or within a documented window, if reordering is allowed).
2. Authenticate and decrypt. Any failure MUST reject the message and MUST NOT advance receiver state.
3. Only after successful decryption, record the counter as seen.

Duplicate, replayed, or out-of-order messages are rejected.

### 7.5 Key zeroization

Keys SHOULD be overwritten when a session ends. In JavaScript this is best effort only, because of garbage collection and runtime copies, and is not a security guarantee.

---

## 8. Message Format

### 8.1 Frame (OPEN)

The wire format for encrypted frames is not yet fixed. A proposed layout:

```
+---------+-----------+----------+------------+---------+
| version | type (1B) | counter  | ciphertext | tag     |
| (1B)    |           | (8B, BE) | (variable) | (16B)   |
+---------+-----------+----------+------------+---------+
```

### 8.2 Message types

| Type | Meaning | Phase |
| ---- | ------- | ----- |
| `CLIPBOARD` | Clipboard text payload | Planned, Phase 2 |
| `FILE_META` | File name, size, hash, chunk size | Planned, Phase 4 |
| `FILE_CHUNK` | One encrypted chunk of file data | Planned, Phase 4 |
| `FILE_END` | Marks the final chunk and carries the whole-file hash | Planned, Phase 4 |
| `CLOSE` | Orderly end of session | Planned |

---

## 9. Transport [Planned, Phase 2]

- A serverless WebRTC data channel carries the encrypted frames. The signaling relay only forwards the setup messages (public keys, session descriptions) and is untrusted.
- The data channel's own DTLS encryption is treated as defense in depth. Confidentiality and authenticity do **not** rely on it, because the end-to-end layer above is authoritative.
- **OPEN:** channel binding of DTLS fingerprints into the transcript (see section 4.4).

---

## 10. Pairing [Planned, Phase 3]

- The Receiver displays a QR code or PIN carrying a single-use token.
- The token expires after first use and after a short time limit.
- The token MUST travel out of band and MUST NOT be sent through the signaling relay.
- **OPEN:** token length, entropy, encoding, and expiry duration.
- **OPEN:** behavior on repeated wrong guesses (lockout or abort).

---

## 11. File Streaming [Planned, Phase 4]

- Files are split into fixed-size chunks and streamed with backpressure, so the whole file is never held in memory.
- Each chunk is encrypted as its own AEAD message.
- **Truncation resistance.** The chunk index MUST be bound into the nonce or AAD, and the final chunk MUST be explicitly marked so that a stream cut short is detected.
- **Integrity.** A whole-file hash is carried inside the encrypted stream and verified after the last chunk. A mismatch MUST discard the file.
- **OPEN:** chunk size, hash algorithm, and handling of resumption.

---

## 12. Threat Model Summary

| Threat | Mitigated? | How |
| ------ | ---------- | --- |
| Passive network eavesdropper | Yes | E2E AEAD |
| Malicious Wi-Fi access point | Yes | E2E AEAD, SAS verification |
| Curious signaling relay | Yes | Relay sees only public keys |
| Active MITM during handshake | Conditional | Depends on SAS verification and the mitigation chosen in section 6.2 |
| Later device compromise exposing past sessions | Yes | Ephemeral keys give forward secrecy |
| Replay or reordering of messages | Yes | Monotonic counter, anti-replay tracking |
| Message tampering | Yes | AEAD tag, AAD binding |
| Compromised endpoint | No | Out of scope |
| User skips SAS verification | No | Out of scope |
| Traffic analysis (size, timing) | No | Out of scope |

---

## 13. Versioning

The string `dead-drop/v1` appears in the transcript and AAD. Any change to the handshake, key schedule, AAD, or frame format MUST change this string, so that incompatible implementations fail to derive matching keys instead of silently misbehaving.

---

## 14. Testing Requirements

- Known-answer tests for RFC 7748 (X25519), RFC 5869 (HKDF), and RFC 8439 (ChaCha20-Poly1305).
- Wycheproof vectors for X25519 and ChaCha20-Poly1305.
- Negative tests: low-order points, tampered ciphertext or tag, wrong AAD, wrong key, replayed counter, reordered counter, and counter exhaustion.
- Property or fuzz tests on random message sequences.

---

## 15. Open Questions Checklist

- [ ] Exact HKDF salt, `info`, and output length (section 5)
- [ ] Token encoding in the transcript (section 4.4)
- [ ] SAS derivation and grinding mitigation (section 6)
- [ ] Nonce byte layout (section 7.2)
- [ ] Full AAD field list (section 7.3)
- [ ] Wire frame format (section 8)
- [ ] DTLS fingerprint channel binding (sections 4.4, 9)
- [ ] Token length, entropy, and expiry (section 10)
- [ ] Chunk size and file hash (section 11)

---

## References

- RFC 7748: Elliptic Curves for Security (X25519)
- RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
- RFC 8439: ChaCha20 and Poly1305 for IETF Protocols
- Project Wycheproof: https://github.com/C2SP/wycheproof
