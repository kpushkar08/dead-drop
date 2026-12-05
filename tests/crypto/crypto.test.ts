import { describe, expect, test } from 'vitest';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  computePublicKeyFingerprint,
  computeSharedSecret,
  constantTimeEqual,
  deriveSessionKeys,
  generateEphemeralKeyPair,
  zeroizeBytes,
} from '../../src/crypto/handshake.js';
import { MessageType, SecureChannelCipher } from '../../src/crypto/aead.js';

describe('RFC 7748 X25519 Test Vectors & Hardening', () => {
  test('matches RFC 7748 Section 6.1 Diffie-Hellman test vector', () => {
    const alicePriv = hexToBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const alicePubExpected = '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a';

    const bobPriv = hexToBytes('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
    const bobPubExpected = 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f';

    const sharedExpected = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';

    const alicePub = x25519.getPublicKey(alicePriv);
    const bobPub = x25519.getPublicKey(bobPriv);

    expect(bytesToHex(alicePub)).toBe(alicePubExpected);
    expect(bytesToHex(bobPub)).toBe(bobPubExpected);

    const sharedAB = computeSharedSecret(alicePriv, bobPub);
    const sharedBA = computeSharedSecret(bobPriv, alicePub);

    expect(bytesToHex(sharedAB)).toBe(sharedExpected);
    expect(bytesToHex(sharedBA)).toBe(sharedExpected);
  });

  test('rejects all-zero low-order peer public key', () => {
    const kp = generateEphemeralKeyPair();
    const zeroPub = new Uint8Array(32);
    expect(() => computeSharedSecret(kp.secretKey, zeroPub)).toThrow(/low-order|invalid private or public key/i);
  });
});

describe('RFC 5869 HKDF-SHA256 Test Vector & Session Key Schedule', () => {
  test('matches RFC 5869 Appendix A.1 Test Case 1', () => {
    const ikm = hexToBytes('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b');
    const salt = hexToBytes('000102030405060708090a0b0c');
    const info = hexToBytes('f0f1f2f3f4f5f6f7f8f9');
    const okmExpected =
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865';

    const okm = hkdf(sha256, ikm, salt, info, 42);
    expect(bytesToHex(okm)).toBe(okmExpected);
  });

  test('derives matching cross-directional keys and identical 6-digit SAS', () => {
    const receiver = generateEphemeralKeyPair();
    const sender = generateEphemeralKeyPair();
    const token = crypto.getRandomValues(new Uint8Array(16));

    const zReceiver = computeSharedSecret(receiver.secretKey, sender.publicKey);
    const zSender = computeSharedSecret(sender.secretKey, receiver.publicKey);

    const keysR = deriveSessionKeys({
      role: 'receiver',
      sharedSecret: zReceiver,
      receiverPublicKey: receiver.publicKey,
      senderPublicKey: sender.publicKey,
      sessionToken: token,
    });

    const keysS = deriveSessionKeys({
      role: 'sender',
      sharedSecret: zSender,
      receiverPublicKey: receiver.publicKey,
      senderPublicKey: sender.publicKey,
      sessionToken: token,
    });

    expect(keysR.sasCode).toMatch(/^\d{6}$/);
    expect(keysR.sasCode).toBe(keysS.sasCode);
    expect(constantTimeEqual(keysR.txKey, keysS.rxKey)).toBe(true);
    expect(constantTimeEqual(keysR.rxKey, keysS.txKey)).toBe(true);
    expect(constantTimeEqual(keysR.txKey, keysR.rxKey)).toBe(false);

    const fp = computePublicKeyFingerprint(receiver.publicKey);
    expect(fp.length).toBe(16);

    keysR.zeroize();
    keysS.zeroize();
    expect(keysR.txKey.every((b) => b === 0)).toBe(true);
  });
});

describe('ChaCha20-Poly1305 AEAD & Anti-Replay Framing', () => {
  const zeroFileId = new Uint8Array(16);

  function createPair() {
    const r = generateEphemeralKeyPair();
    const s = generateEphemeralKeyPair();
    const token = crypto.getRandomValues(new Uint8Array(16));
    const z = computeSharedSecret(r.secretKey, s.publicKey);

    const keysR = deriveSessionKeys({
      role: 'receiver',
      sharedSecret: z,
      receiverPublicKey: r.publicKey,
      senderPublicKey: s.publicKey,
      sessionToken: token,
    });
    const keysS = deriveSessionKeys({
      role: 'sender',
      sharedSecret: z,
      receiverPublicKey: r.publicKey,
      senderPublicKey: s.publicKey,
      sessionToken: token,
    });

    const chanR = new SecureChannelCipher(keysR.txKey, keysR.rxKey);
    const chanS = new SecureChannelCipher(keysS.txKey, keysS.rxKey);
    zeroizeBytes(z);
    keysR.zeroize();
    keysS.zeroize();
    return { chanR, chanS };
  }

  test('encrypts and decrypts bidirectional messages cleanly', () => {
    const { chanR, chanS } = createPair();
    const msg = new TextEncoder().encode('hello from macOS to iOS over WebRTC');
    const meta = {
      msgType: MessageType.CLIPBOARD_TEXT,
      fileId: zeroFileId,
      chunkIndex: 0,
      totalChunks: 1,
    };

    const sealed = chanS.seal(msg, meta);
    const opened = chanR.open(sealed.seq, sealed.ciphertext, meta);
    expect(new TextDecoder().decode(opened)).toBe('hello from macOS to iOS over WebRTC');
  });

  test('rejects tampered ciphertext, modified AAD, replay, and out-of-order frames', () => {
    const { chanR, chanS } = createPair();
    const meta = {
      msgType: MessageType.FILE_CHUNK,
      fileId: crypto.getRandomValues(new Uint8Array(16)),
      chunkIndex: 0,
      totalChunks: 3,
    };

    const frame0 = chanS.seal(new Uint8Array([1, 2, 3, 4]), meta);
    const frame1 = chanS.seal(new Uint8Array([5, 6, 7, 8]), { ...meta, chunkIndex: 1 });

    expect(() => chanR.open(frame1.seq, frame1.ciphertext, { ...meta, chunkIndex: 1 })).toThrow(
      /sequence violation/i
    );

    expect(() => chanR.open(frame0.seq, frame0.ciphertext, { ...meta, chunkIndex: 99 })).toThrow();

    const corrupted = new Uint8Array(frame0.ciphertext);
    corrupted[0]! ^= 0xff;
    expect(() => chanR.open(frame0.seq, corrupted, meta)).toThrow();

    const plain0 = chanR.open(frame0.seq, frame0.ciphertext, meta);
    expect(plain0).toEqual(new Uint8Array([1, 2, 3, 4]));
    expect(() => chanR.open(frame0.seq, frame0.ciphertext, meta)).toThrow(/sequence violation/i);
  });
});
