# dead-drop Protocol Specification (v1)

## 1. Threat Model
- **Protected against:** Passive network eavesdroppers, rogue Wi-Fi access points, curious signaling relays, and past-session decryption upon later device compromise (forward secrecy).
- **Out of scope:** Compromised endpoint OS/browser, users bypassing out-of-band SAS verification, and network-level traffic analysis (chunk sizes, transfer timing).

## 2. Cryptographic Handshake (v1)
1. **Receiver (Initiator)** generates ephemeral X25519 keypair `(sk_R, pk_R)` and displays QR containing `{ v: 1, fp: SHA256(pk_R)[0..16], offer, token, exp }`.
2. **Sender (Responder)** scans QR, verifies `exp` and `fp`, generates ephemeral `(sk_S, pk_S)`, and transmits `pk_S` alongside WebRTC Answer.
3. **Shared Secret:** Both compute `Z = X25519(sk_self, pk_peer)`. Reject if `Z == 0^32` (RFC 7748 low-order point check).
4. **Key Schedule (HKDF-SHA256):**
   - `transcript = "dead-drop/v1" || pk_R || pk_S || token`
   - `salt = SHA256(transcript)`
   - `key_R_to_S = HKDF(sha256, Z, salt, "dead-drop/v1/r2s", 32)`
   - `key_S_to_R = HKDF(sha256, Z, salt, "dead-drop/v1/s2r", 32)`
   - `sas_bytes  = HKDF(sha256, Z, salt, "dead-drop/v1/sas", 4)` -> 6-digit numeric SAS code.
5. **Mutual Confirmation:** Both peers visually confirm the 6-digit SAS code before sending application payloads.

## 3. Record Framing & AEAD
- **Cipher:** ChaCha20-Poly1305 (RFC 8439)
- **Nonce (96-bit):** `0x00000000 || uint64_be(seq_num)` (strictly monotonic per direction; session aborts at `2^53 - 1`).
- **AAD:** `uint8(version) || uint8(msg_type) || file_id (16B) || uint64_be(chunk_index) || uint64_be(total_chunks)`
