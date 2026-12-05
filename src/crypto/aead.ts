import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { zeroizeBytes } from './handshake.js';

export const PROTOCOL_VERSION = 1;

export enum MessageType {
  HANDSHAKE_CONFIRM = 0x01,
  CLIPBOARD_TEXT = 0x02,
  FILE_HEADER = 0x03,
  FILE_CHUNK = 0x04,
  FILE_ACK = 0x05,
  FILE_COMPLETE = 0x06,
  SESSION_CLOSE = 0x07,
}

export interface FrameMetadata {
  msgType: MessageType;
  fileId: Uint8Array;
  chunkIndex: number;
  totalChunks: number;
}

const MAX_SAFE_SEQ = Number.MAX_SAFE_INTEGER;

export function encodeCounterNonce(seq: number): Uint8Array {
  if (!Number.isInteger(seq) || seq < 0 || seq > MAX_SAFE_SEQ) {
    throw new Error(`Invalid or exhausted sequence counter: ${seq}`);
  }
  const nonce = new Uint8Array(12);
  const view = new DataView(nonce.buffer);
  view.setBigUint64(4, BigInt(seq), false);
  return nonce;
}

export function buildFrameAAD(meta: FrameMetadata): Uint8Array {
  if (meta.fileId.length !== 16) {
    throw new Error('fileId must be exactly 16 bytes');
  }
  if (!Number.isInteger(meta.chunkIndex) || meta.chunkIndex < 0) {
    throw new Error('Invalid chunkIndex');
  }
  if (!Number.isInteger(meta.totalChunks) || meta.totalChunks < 0) {
    throw new Error('Invalid totalChunks');
  }

  const aad = new Uint8Array(34);
  const view = new DataView(aad.buffer);
  aad[0] = PROTOCOL_VERSION;
  aad[1] = meta.msgType;
  aad.set(meta.fileId, 2);
  view.setBigUint64(18, BigInt(meta.chunkIndex), false);
  view.setBigUint64(26, BigInt(meta.totalChunks), false);
  return aad;
}

export class SecureChannelCipher {
  private txKey: Uint8Array;
  private rxKey: Uint8Array;
  private txSeq = 0;
  private rxHighestSeq = -1;
  private rxSeenWindow = new Set<number>();
  private closed = false;

  constructor(txKey: Uint8Array, rxKey: Uint8Array) {
    if (txKey.length !== 32 || rxKey.length !== 32) {
      throw new Error('ChaCha20-Poly1305 keys must be 32 bytes');
    }
    this.txKey = new Uint8Array(txKey);
    this.rxKey = new Uint8Array(rxKey);
  }

  seal(plaintext: Uint8Array, meta: FrameMetadata): { seq: number; ciphertext: Uint8Array } {
    if (this.closed) {
      throw new Error('Channel cipher is closed');
    }
    const seq = this.txSeq;
    if (seq > MAX_SAFE_SEQ) {
      this.close();
      throw new Error('Nonce counter exhausted; session terminated');
    }
    this.txSeq += 1;

    const nonce = encodeCounterNonce(seq);
    const aad = buildFrameAAD(meta);
    const cipher = chacha20poly1305(this.txKey, nonce, aad);
    const ciphertext = cipher.encrypt(plaintext);

    return { seq, ciphertext };
  }

  open(
    seq: number,
    ciphertext: Uint8Array,
    meta: FrameMetadata,
    options: { allowOutOfOrder?: boolean; maxWindowSize?: number } = {}
  ): Uint8Array {
    if (this.closed) {
      throw new Error('Channel cipher is closed');
    }
    const allowOutOfOrder = options.allowOutOfOrder ?? false;
    const maxWindowSize = options.maxWindowSize ?? 1024;

    if (!allowOutOfOrder) {
      if (seq !== this.rxHighestSeq + 1) {
        throw new Error(`Strict sequence violation: expected ${this.rxHighestSeq + 1}, got ${seq}`);
      }
    } else {
      if (this.rxSeenWindow.has(seq) || seq <= this.rxHighestSeq - maxWindowSize) {
        throw new Error(`Replay or stale sequence rejected: ${seq}`);
      }
    }

    const nonce = encodeCounterNonce(seq);
    const aad = buildFrameAAD(meta);
    const cipher = chacha20poly1305(this.rxKey, nonce, aad);
    const plaintext = cipher.decrypt(ciphertext);

    if (!allowOutOfOrder) {
      this.rxHighestSeq = seq;
    } else {
      this.rxSeenWindow.add(seq);
      if (seq > this.rxHighestSeq) {
        this.rxHighestSeq = seq;
        for (const seen of this.rxSeenWindow) {
          if (seen <= this.rxHighestSeq - maxWindowSize) {
            this.rxSeenWindow.delete(seen);
          }
        }
      }
    }

    return plaintext;
  }

  close(): void {
    if (!this.closed) {
      zeroizeBytes(this.txKey);
      zeroizeBytes(this.rxKey);
      this.rxSeenWindow.clear();
      this.closed = true;
    }
  }
}
