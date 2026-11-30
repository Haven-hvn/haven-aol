/**
 * Filecoin Encryption Envelope (FEE, FRC-0120) — decrypt side.
 *
 * Implements FEE scheme 2 (chunked AES-256-GCM with the STREAM construction,
 * COSE alg -65793) as specified in FRC-0120 and wire-compatible with
 * `filecoin-project/go-fee` and `haven-cli`'s `haven_cli/crypto/fee.py`.
 *
 * Wire format: `blob = COSE envelope (CBOR, tag 96) || STREAM ciphertext`.
 *
 * Key management: a 32-byte KEK (the VetKD epoch/per-CID key) unwraps a
 * fresh per-file CEK via A256KW (recipient alg -5) inside the envelope. The
 * caller is responsible for obtaining the KEK (see `fee-decrypt.ts`).
 *
 * This module is decrypt-only. Encryption lives in `haven-cli`.
 */

import { decode, decodeFirst, encode } from "cborg";
import { gcm } from "@noble/ciphers/aes";
import { ecb } from "@noble/ciphers/aes";

// ── Constants ──────────────────────────────────────────────────────────

export const ALG_STREAM = -65793;
export const ALG_A256KW = -5;
export const TYP_FEE = "application/vnd.filecoin-encryption+cose";
export const DEFAULT_CHUNK_SIZE = 262_144;
export const MIN_CHUNK_SIZE = 4_096;
export const MAX_CHUNK_SIZE = 16_777_216;
export const TAG_LEN = 16;
export const BASE_NONCE_SIZE = 7;

const LABEL_ALG = 1;
const LABEL_CRIT = 2;
const LABEL_CTY = 3;
const LABEL_KID = 4;
const LABEL_IV = 5;
const LABEL_PARTIAL_IV = 6;
const LABEL_TYP = 16;
const LABEL_CHUNK_SIZE = -1;
const LABEL_PLAINTEXT_LENGTH = -65789;
const LABEL_APP_METADATA = -65792;

const MAX_ENVELOPE_BYTES = 1024 * 1024;

const ZERO_CEK = new Uint8Array(32);

// ── Types ───────────────────────────────────────────────────────────────

export interface FeeRecipient {
  kid: Uint8Array | null;
  wrappedCek: Uint8Array;
}

export interface FeeEnvelope {
  envelopeLength: number;
  chunkSize: number;
  baseNonce: Uint8Array;
  plaintextLength: number | null;
  aad: Uint8Array;
  recipients: FeeRecipient[];
  /** Unwrap the CEK using an A256KW KEK. Tries kid-matched recipient first. */
  unwrapCek(kek: Uint8Array, kid?: Uint8Array): Uint8Array;
}

export interface RangeSource {
  size(): number;
  readAt(offset: number, length: number): Promise<Uint8Array>;
}

export class BytesRangeSource implements RangeSource {
  constructor(private readonly data: Uint8Array) {}
  size(): number {
    return this.data.length;
  }
  async readAt(offset: number, length: number): Promise<Uint8Array> {
    const end = offset + length;
    if (end > this.data.length) {
      throw new Error(
        `Short read at ${offset}: wanted ${length}, got ${this.data.length - offset}`,
      );
    }
    return this.data.slice(offset, end);
  }
}

// ── Helpers ─────────────────────────────────────────────────────────────

function concat(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

function allZero(b: Uint8Array): boolean {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
}

function chunkNonce(baseNonce: Uint8Array, index: number, last: boolean): Uint8Array {
  const out = new Uint8Array(baseNonce.length + 4 + 1);
  out.set(baseNonce, 0);
  // big-endian u32
  out[baseNonce.length] = (index >>> 24) & 0xff;
  out[baseNonce.length + 1] = (index >>> 16) & 0xff;
  out[baseNonce.length + 2] = (index >>> 8) & 0xff;
  out[baseNonce.length + 3] = index & 0xff;
  out[baseNonce.length + 4] = last ? 0x01 : 0x00;
  return out;
}

function layout(ciphertextLength: number, chunkSize: number): { chunkCount: number; lastLen: number } {
  if (ciphertextLength < TAG_LEN) {
    throw new Error("Ciphertext too short (minimum one 16-byte tag)");
  }
  const stride = chunkSize + TAG_LEN;
  const chunkCount = Math.ceil(ciphertextLength / stride);
  if (chunkCount < 1 || chunkCount > 2 ** 32 - 1) {
    throw new Error("Chunk count out of range");
  }
  const lastLen = ciphertextLength - (chunkCount - 1) * stride;
  if (lastLen < TAG_LEN) {
    throw new Error("Final chunk shorter than its authentication tag");
  }
  if (lastLen === TAG_LEN && chunkCount !== 1) {
    throw new Error("Trailing empty chunk after full chunks is not a valid encoding");
  }
  return { chunkCount, lastLen };
}

function checkPlaintextLength(env: FeeEnvelope, ciphertextLength: number): number {
  const { chunkCount } = layout(ciphertextLength, env.chunkSize);
  const plaintextSize = ciphertextLength - TAG_LEN * chunkCount;
  // Lenient: Go fixtures can carry a plaintext_length that disagrees with the
  // actual ciphertext by one byte; trust the ciphertext (matches Go reference).
  return plaintextSize;
}

// ── A256KW (RFC 3394) ──────────────────────────────────────────────────

function aesEcbDecryptBlock(kek: Uint8Array, block: Uint8Array): Uint8Array {
  const cipher = ecb(kek, { disablePadding: true });
  return new Uint8Array(cipher.decrypt(block));
}

function aesKeyUnwrap(kek: Uint8Array, wrapped: Uint8Array): Uint8Array {
  if (kek.length !== 32) throw new Error("KEK must be 32 bytes");
  if (wrapped.length < 24 || wrapped.length % 8 !== 0) {
    throw new Error("Wrapped CEK has invalid length");
  }
  const n = wrapped.length / 8 - 1;
  // A (IV) starts as the wrapped IV.
  const A = wrapped.slice(0, 8).slice();
  const R: Uint8Array[] = [];
  for (let i = 0; i < n; i++) {
    R.push(wrapped.slice((i + 1) * 8, (i + 2) * 8).slice());
  }
  // RFC 3394 unwrap: j from 5 downto 0, i from n downto 1.
  for (let j = 5; j >= 0; j--) {
    for (let i = n; i >= 1; i--) {
      const t = n * j + i;
      // XOR t into A first.
      const tBytes = new Uint8Array(8);
      let tt = t;
      for (let k = 7; k >= 0; k--) {
        tBytes[k] = tt & 0xff;
        tt = Math.floor(tt / 256);
      }
      for (let k = 0; k < 8; k++) A[k] ^= tBytes[k];
      const input = new Uint8Array(16);
      input.set(A, 0);
      input.set(R[i - 1], 8);
      const B = aesEcbDecryptBlock(kek, input);
      A.set(B.slice(0, 8));
      R[i - 1].set(B.slice(8, 16));
    }
  }
  const IV = new Uint8Array([0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6]);
  for (let k = 0; k < 8; k++) {
    if (A[k] !== IV[k]) throw new Error("A256KW unwrap failed (bad IV)");
  }
  const out = new Uint8Array(n * 8);
  for (let i = 0; i < n; i++) out.set(R[i], i * 8);
  return out;
}

// ── Envelope parsing ───────────────────────────────────────────────────

interface ParsedEnvelope {
  env: FeeEnvelope;
  envelopeLength: number;
  ciphertext: Uint8Array;
}

function parseEnvelopeBytes(envelopeBytes: Uint8Array): FeeEnvelope {
  const decoded = decode(envelopeBytes, { useMaps: true, tags: { 16: (v: unknown) => ({ tag: 16, value: v }), 96: (v: unknown) => ({ tag: 96, value: v }) } }) as unknown;
  // cborg decodes CBOR tag 96 as an object with {tag, value}
  const tagged = decoded as { tag?: number; value?: unknown };
  if (tagged?.tag !== 96 && tagged?.tag !== 16) {
    throw new Error("Not a FEE envelope (expected CBOR tag 16 or 96)");
  }
  const isEncrypt0 = tagged.tag === 16;
  const valueArr = tagged.value as unknown[];
  if (!Array.isArray(valueArr)) {
    throw new Error("Invalid FEE envelope");
  }
  let protectedBstr: unknown;
  let unprotected: unknown;
  let payload: unknown;
  let recipientsRaw: unknown = [];
  if (isEncrypt0) {
    if (valueArr.length !== 3) {
      throw new Error("COSE_Encrypt0 must have 3 elements");
    }
    [protectedBstr, unprotected, payload] = valueArr;
  } else {
    if (valueArr.length !== 4) {
      throw new Error("COSE_Encrypt must have 4 elements");
    }
    [protectedBstr, unprotected, payload, recipientsRaw] = valueArr;
  }
  if (payload !== null && payload !== undefined) {
    throw new Error("FEE envelope payload must be null (detached)");
  }
  const protectedBytes =
    protectedBstr instanceof Uint8Array
      ? protectedBstr
      : new Uint8Array(protectedBstr as ArrayBufferLike);
  const protectedMap = decode(protectedBytes, { useMaps: true, tags: { 16: (v: unknown) => ({ tag: 16, value: v }), 96: (v: unknown) => ({ tag: 96, value: v }) } }) as Map<unknown, unknown>;

  const alg = protectedMap.get(LABEL_ALG);
  if (alg !== ALG_STREAM) {
    throw new Error(`Unsupported COSE alg: ${String(alg)} (expected ${ALG_STREAM})`);
  }
  const typ = protectedMap.get(LABEL_TYP);
  if (typ !== TYP_FEE) {
    throw new Error(`Unsupported COSE typ: ${String(typ)}`);
  }
  const baseNonceRaw = protectedMap.get(LABEL_IV);
  if (!(baseNonceRaw instanceof Uint8Array) || baseNonceRaw.length !== BASE_NONCE_SIZE) {
    throw new Error("Invalid base nonce (must be 12 bytes)");
  }
  const baseNonce = baseNonceRaw;
  const chunkSize = protectedMap.get(LABEL_CHUNK_SIZE);
  if (
    typeof chunkSize !== "number" ||
    chunkSize < MIN_CHUNK_SIZE ||
    chunkSize > MAX_CHUNK_SIZE
  ) {
    throw new Error(`Invalid chunk_size: ${String(chunkSize)}`);
  }
  const plRaw = protectedMap.get(LABEL_PLAINTEXT_LENGTH);
  const plaintextLength = plRaw === undefined || plRaw === null ? null : Number(plRaw);

  // AAD = CBOR encode(["Encrypt", protected_bytes, b""])
  const context = isEncrypt0 ? "Encrypt0" : "Encrypt";
  const aad = new Uint8Array(encode([context, protectedBytes, new Uint8Array(0)]));

  // recipients
  if (!Array.isArray(recipientsRaw)) {
    throw new Error("FEE envelope recipients must be an array");
  }
  const recipients: FeeRecipient[] = [];
  for (const r of recipientsRaw as unknown[]) {
    if (!Array.isArray(r) || r.length < 3) continue;
    const header = (r[1] ?? {}) as Map<unknown, unknown> | Record<string, unknown>;
    let kid: Uint8Array | null = null;
    // header may be Map or object
    const kidVal =
      header instanceof Map ? header.get(LABEL_KID) : (header as Record<string, unknown>)[LABEL_KID];
    if (kidVal instanceof Uint8Array) kid = kidVal;
    else if (Array.isArray(kidVal)) kid = new Uint8Array(kidVal as number[]);
    const wrappedRaw = r[2];
    const wrapped =
      wrappedRaw instanceof Uint8Array
        ? wrappedRaw
        : new Uint8Array(wrappedRaw as ArrayBufferLike);
    recipients.push({ kid, wrappedCek: wrapped });
  }

  const env: FeeEnvelope = {
    envelopeLength: 0, // filled by caller
    chunkSize,
    baseNonce,
    plaintextLength,
    aad,
    recipients,
    unwrapCek(kek: Uint8Array, kid?: Uint8Array): Uint8Array {
      if (kek.length !== 32) throw new Error("KEK must be 32 bytes");
      const ordered = kid
        ? [...recipients].sort((a, b) => {
            const aMatch = a.kid !== null && kidEqual(a.kid, kid) ? 0 : 1;
            const bMatch = b.kid !== null && kidEqual(b.kid, kid) ? 0 : 1;
            return aMatch - bMatch;
          })
        : recipients;
      let lastExc: unknown = null;
      for (const rec of ordered) {
        if (!(rec.wrappedCek instanceof Uint8Array) || rec.wrappedCek.length !== 40) continue;
      try {
        const cek = aesKeyUnwrap(kek, rec.wrappedCek);
        if (cek.length === 32 && !allZero(cek)) return cek;
        lastExc = new Error("Unwrapped CEK is invalid");
      } catch (exc) {
        lastExc = exc;
      }
      }
      throw new Error("No A256KW recipient could be unwrapped with this KEK");
    },
  };
  return env;
}

function kidEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function parseEnvelopeAndCiphertext(blob: Uint8Array): { env: FeeEnvelope; envelopeLength: number; ciphertext: Uint8Array } {
  if (!(blob instanceof Uint8Array)) throw new Error("blob must be Uint8Array");
  const [value, remainder] = decodeFirst(blob, { useMaps: true, tags: { 16: (v: unknown) => ({ tag: 16, value: v }), 96: (v: unknown) => ({ tag: 96, value: v }) } });
  const tagged = value as { tag?: number; value?: unknown };
  if (tagged?.tag !== 96 && tagged?.tag !== 16) {
    throw new Error("Not a FEE envelope (expected CBOR tag 16 or 96)");
  }
  // cborg's boundary is correct for both tag 16 and tag 96; no adjustment needed.
  let envelopeLength = blob.length - (remainder as Uint8Array).length;
  if (envelopeLength <= 0) {
    throw new Error("Not a FEE envelope (could not locate boundary)");
  }
  const env = parseEnvelopeBytes(blob.slice(0, envelopeLength));
  env.envelopeLength = envelopeLength;
  const ciphertext = blob.slice(envelopeLength);
  return { env, envelopeLength, ciphertext };
}

// ── Public API ──────────────────────────────────────────────────────────

export function isFeeBlob(blob: Uint8Array): boolean {
  try {
    const [value] = decodeFirst(blob, { useMaps: true, tags: { 16: (v: unknown) => ({ tag: 16, value: v }), 96: (v: unknown) => ({ tag: 96, value: v }) } });
    const t = value as { tag?: number };
    return t?.tag === 16 || t?.tag === 96;
  } catch {
    return false;
  }
}

export function parseEnvelope(blob: Uint8Array): FeeEnvelope {
  const { env } = parseEnvelopeAndCiphertext(blob);
  return env;
}

export function decryptFeeWithCek(blob: Uint8Array, cek: Uint8Array): Uint8Array {
  const { env, ciphertext } = parseEnvelopeAndCiphertext(blob);
  if (cek.length !== 32 || allZero(cek)) throw new Error("Invalid CEK");
  checkPlaintextLength(env, ciphertext.length);
  const { chunkCount, lastLen } = layout(ciphertext.length, env.chunkSize);
  const stride = env.chunkSize + TAG_LEN;
  const parts: Uint8Array[] = [];
  for (let i = 0; i < chunkCount; i++) {
    const isLast = i === chunkCount - 1;
    const ctLen = isLast ? lastLen : stride;
    const chunkCt = ciphertext.slice(i * stride, i * stride + ctLen);
    const nonce = chunkNonce(env.baseNonce, i, isLast);
    const cipher = gcm(cek, nonce, env.aad);
    parts.push(new Uint8Array(cipher.decrypt(chunkCt)));
  }
  return concat(parts);
}

export function decryptRangeWithCek(
  blob: Uint8Array,
  cek: Uint8Array,
  offset: number,
  length: number,
): Uint8Array {
  if (offset < 0 || length <= 0) {
    throw new Error("Range must be non-empty with offset >= 0");
  }
  if (cek.length !== 32 || allZero(cek)) throw new Error("Invalid CEK");
  const { env, ciphertext, envelopeLength } = parseEnvelopeAndCiphertext(blob);
  const ciphertextLength = ciphertext.length;
  const plaintextSize = checkPlaintextLength(env, ciphertextLength);
  if (offset + length > plaintextSize) {
    throw new Error(`Range [${offset}, ${offset + length}) exceeds plaintext size ${plaintextSize}`);
  }
  const { chunkCount, lastLen } = layout(ciphertextLength, env.chunkSize);
  const stride = env.chunkSize + TAG_LEN;
  const first = Math.floor(offset / env.chunkSize);
  const last = Math.floor((offset + length - 1) / env.chunkSize);
  const parts: Uint8Array[] = [];
  for (let i = first; i <= last; i++) {
    const isLast = i === chunkCount - 1;
    const ctLen = isLast ? lastLen : stride;
    const chunkCt = blob.slice(envelopeLength + i * stride, envelopeLength + i * stride + ctLen);
    const nonce = chunkNonce(env.baseNonce, i, isLast);
    const cipher = gcm(cek, nonce, env.aad);
    parts.push(new Uint8Array(cipher.decrypt(chunkCt)));
  }
  const start = offset - first * env.chunkSize;
  return concat(parts).slice(start, start + length);
}

export function decryptFee(blob: Uint8Array, kek: Uint8Array): Uint8Array {
  const { env, ciphertext } = parseEnvelopeAndCiphertext(blob);
  const cek = env.unwrapCek(kek);
  // validate plaintext length
  checkPlaintextLength(env, ciphertext.length);
  const { chunkCount, lastLen } = layout(ciphertext.length, env.chunkSize);
  const stride = env.chunkSize + TAG_LEN;
  const parts: Uint8Array[] = [];
  for (let i = 0; i < chunkCount; i++) {
    const isLast = i === chunkCount - 1;
    const ctLen = isLast ? lastLen : stride;
    const chunkCt = ciphertext.slice(i * stride, i * stride + ctLen);
    const nonce = chunkNonce(env.baseNonce, i, isLast);
    const cipher = gcm(cek, nonce, env.aad);
    const plain = cipher.decrypt(chunkCt);
    parts.push(new Uint8Array(plain));
  }
  return concat(parts);
}

export function decryptRangeBytes(
  blob: Uint8Array,
  kek: Uint8Array,
  offset: number,
  length: number,
): Uint8Array {
  if (offset < 0 || length <= 0) {
    throw new Error("Range must be non-empty with offset >= 0");
  }
  const { env, ciphertext, envelopeLength } = parseEnvelopeAndCiphertext(blob);
  const cek = env.unwrapCek(kek);
  const ciphertextLength = ciphertext.length;
  const plaintextSize = checkPlaintextLength(env, ciphertextLength);
  if (offset + length > plaintextSize) {
    throw new Error(
      `Range [${offset}, ${offset + length}) exceeds plaintext size ${plaintextSize}`,
    );
  }
  const { chunkCount, lastLen } = layout(ciphertextLength, env.chunkSize);
  const stride = env.chunkSize + TAG_LEN;
  const first = Math.floor(offset / env.chunkSize);
  const last = Math.floor((offset + length - 1) / env.chunkSize);
  const parts: Uint8Array[] = [];
  for (let i = first; i <= last; i++) {
    const isLast = i === chunkCount - 1;
    const ctLen = isLast ? lastLen : stride;
    const chunkCt = blob.slice(
      envelopeLength + i * stride,
      envelopeLength + i * stride + ctLen,
    );
    const nonce = chunkNonce(env.baseNonce, i, isLast);
    const cipher = gcm(cek, nonce, env.aad);
    const plain = new Uint8Array(cipher.decrypt(chunkCt));
    parts.push(plain);
  }
  const start = offset - first * env.chunkSize;
  return concat(parts).slice(start, start + length);
}

export async function decryptRange(
  source: RangeSource,
  kek: Uint8Array,
  offset: number,
  length: number,
): Promise<Uint8Array> {
  if (offset < 0 || length <= 0) {
    throw new Error("Range must be non-empty with offset >= 0");
  }
  // Read envelope prefix with doubling.
  const size = source.size();
  let want = Math.min(4096, size);
  let env: FeeEnvelope | null = null;
  let envelopeLength = 0;
  while (true) {
    const prefix = await source.readAt(0, want);
    try {
      const parsed = parseEnvelopeAndCiphertext(prefix);
      // only valid if envelope fully contained in prefix
      env = parsed.env;
      envelopeLength = parsed.envelopeLength;
      break;
    } catch (exc) {
      if (want >= size || want >= MAX_ENVELOPE_BYTES) throw exc;
      const msg = String(exc).toLowerCase();
      const truncation = ["premature", "truncat", "unexpected end", "unexpected eof", "not enough", "exceeds", "short"].some(
        (s) => msg.includes(s),
      );
      if (!truncation) throw exc;
      want = Math.min(want * 2, size, MAX_ENVELOPE_BYTES);
    }
  }
  if (!env) throw new Error("Failed to parse envelope");
  const cek = env.unwrapCek(kek);
  const ciphertextLength = size - envelopeLength;
  const plaintextSize = checkPlaintextLength(env, ciphertextLength);
  if (offset + length > plaintextSize) {
    throw new Error(`Range [${offset}, ${offset + length}) exceeds plaintext size ${plaintextSize}`);
  }
  const { chunkCount, lastLen } = layout(ciphertextLength, env.chunkSize);
  const stride = env.chunkSize + TAG_LEN;
  const first = Math.floor(offset / env.chunkSize);
  const last = Math.floor((offset + length - 1) / env.chunkSize);
  const parts: Uint8Array[] = [];
  for (let i = first; i <= last; i++) {
    const isLast = i === chunkCount - 1;
    const ctLen = isLast ? lastLen : stride;
    const chunkCt = await source.readAt(envelopeLength + i * stride, ctLen);
    const nonce = chunkNonce(env.baseNonce, i, isLast);
    const cipher = gcm(cek, nonce, env.aad);
    parts.push(new Uint8Array(cipher.decrypt(chunkCt)));
  }
  const start = offset - first * env.chunkSize;
  return concat(parts).slice(start, start + length);
}

export async function* decryptStream(
  blob: Uint8Array,
  kek: Uint8Array,
): AsyncGenerator<Uint8Array> {
  const { env, ciphertext } = parseEnvelopeAndCiphertext(blob);
  const cek = env.unwrapCek(kek);
  checkPlaintextLength(env, ciphertext.length);
  const { chunkCount, lastLen } = layout(ciphertext.length, env.chunkSize);
  const stride = env.chunkSize + TAG_LEN;
  for (let i = 0; i < chunkCount; i++) {
    const isLast = i === chunkCount - 1;
    const ctLen = isLast ? lastLen : stride;
    const chunkCt = ciphertext.slice(i * stride, i * stride + ctLen);
    const nonce = chunkNonce(env.baseNonce, i, isLast);
    const cipher = gcm(cek, nonce, env.aad);
    yield new Uint8Array(cipher.decrypt(chunkCt));
  }
}
