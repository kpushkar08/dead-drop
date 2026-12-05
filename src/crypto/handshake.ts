import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

export const PROTOCOL_LABEL = 'dead-drop/v1';

export type PeerRole = 'receiver' | 'sender';

export interface KeyPair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

export interface SessionKeys {
  txKey: Uint8Array;
  rxKey: Uint8Array;
  sasCode: string;
  zeroize: () => void;
}

const encoder = new TextEncoder();

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const totalLen = arrays.reduce((sum, arr) => sum + arr.length, 0);
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

export function zeroizeBytes(buf: Uint8Array): void {
  buf.fill(0);
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function isAllZero(buf: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < buf.length; i++) {
    acc |= buf[i]!;
  }
  return acc === 0;
}

export function generateEphemeralKeyPair(): KeyPair {
  const secretKey = new Uint8Array(32);
  crypto.getRandomValues(secretKey);
  const publicKey = x25519.getPublicKey(secretKey);
  return { secretKey, publicKey };
}

export function computePublicKeyFingerprint(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== 32) {
    throw new Error('Invalid X25519 public key length');
  }
  return sha256(publicKey).subarray(0, 16);
}

export function computeSharedSecret(mySecretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
  if (mySecretKey.length !== 32 || peerPublicKey.length !== 32) {
    throw new Error('X25519 keys must be 32 bytes');
  }
  const shared = x25519.getSharedSecret(mySecretKey, peerPublicKey);
  if (isAllZero(shared)) {
    zeroizeBytes(shared);
    throw new Error('Rejected all-zero X25519 shared secret (low-order peer public key)');
  }
  return shared;
}

export function deriveSessionKeys(params: {
  role: PeerRole;
  sharedSecret: Uint8Array;
  receiverPublicKey: Uint8Array;
  senderPublicKey: Uint8Array;
  sessionToken: Uint8Array;
}): SessionKeys {
  const { role, sharedSecret, receiverPublicKey, senderPublicKey, sessionToken } = params;

  if (isAllZero(sharedSecret)) {
    throw new Error('Cannot derive session keys from all-zero shared secret');
  }
  if (receiverPublicKey.length !== 32 || senderPublicKey.length !== 32) {
    throw new Error('Public keys must be 32 bytes');
  }
  if (sessionToken.length < 16) {
    throw new Error('Session token must be at least 16 bytes');
  }

  const transcript = concatBytes(
    encoder.encode(PROTOCOL_LABEL),
    receiverPublicKey,
    senderPublicKey,
    sessionToken
  );
  const salt = sha256(transcript);

  const r2sKey = hkdf(sha256, sharedSecret, salt, encoder.encode(`${PROTOCOL_LABEL}/r2s`), 32);
  const s2rKey = hkdf(sha256, sharedSecret, salt, encoder.encode(`${PROTOCOL_LABEL}/s2r`), 32);
  const sasRaw = hkdf(sha256, sharedSecret, salt, encoder.encode(`${PROTOCOL_LABEL}/sas`), 4);

  const view = new DataView(sasRaw.buffer, sasRaw.byteOffset, sasRaw.byteLength);
  const sasNumber = view.getUint32(0, false) % 1_000_000;
  const sasCode = sasNumber.toString().padStart(6, '0');

  zeroizeBytes(sasRaw);

  const txKey = role === 'receiver' ? r2sKey : s2rKey;
  const rxKey = role === 'receiver' ? s2rKey : r2sKey;

  return {
    txKey,
    rxKey,
    sasCode,
    zeroize: () => {
      zeroizeBytes(txKey);
      zeroizeBytes(rxKey);
    },
  };
}
