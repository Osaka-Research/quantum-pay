import crypto from 'node:crypto';

export const QUARKS_PER_PQP = 1_000_000;
export const ZERO_HASH = '0'.repeat(64);

/**
 * Error thrown for invalid signatures, double spends, insufficient balance, or ledger violations.
 */
export class LedgerError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = 'LedgerError';
    this.code = code;
  }
}

/**
 * Deterministic canonical JSON serialization (sorted keys).
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new TypeError('Canonical JSON does not support NaN or Infinity');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? 'null' : canonicalize(v))).join(',')}]`;
  }
  if (typeof value.toJSON === 'function') {
    return canonicalize(value.toJSON());
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
}

/**
 * @param {unknown} value
 * @returns {Buffer}
 */
export function canonicalBytes(value) {
  return Buffer.from(canonicalize(value), 'utf8');
}

/**
 * Quantum-resistant SHA3-256 (FIPS 202) hex digest.
 *
 * @param {Buffer | Uint8Array | string} data
 * @returns {string}
 */
export function sha3Hex(data) {
  return crypto.createHash('sha3-256').update(data).digest('hex');
}

/**
 * @param {Buffer | Uint8Array} buf
 * @returns {string}
 */
export function toBase64Url(buf) {
  return Buffer.from(buf).toString('base64url');
}

/**
 * @param {string} str
 * @returns {Buffer}
 */
export function fromBase64Url(str) {
  if (typeof str !== 'string' || str.length === 0) {
    throw new LedgerError('INVALID_ENCODING', 'Expected non-empty base64url string');
  }
  return Buffer.from(str, 'base64url');
}

/**
 * Convert PQP (e.g. 1.25 or "0.0005") into exact integer quarks.
 *
 * @param {number | string} pqp
 * @returns {number}
 */
export function toQuarks(pqp) {
  const num = typeof pqp === 'string' ? Number(pqp) : pqp;
  if (!Number.isFinite(num) || num < 0) {
    throw new LedgerError('INVALID_AMOUNT', `Invalid PQP amount: ${pqp}`);
  }
  const quarks = Math.round(num * QUARKS_PER_PQP);
  if (!Number.isSafeInteger(quarks)) {
    throw new LedgerError('INVALID_AMOUNT', `Amount exceeds safe integer range: ${pqp}`);
  }
  return quarks;
}

/**
 * Format integer quarks as a readable PQP string (e.g. 1500000 -> "1.500000 PQP").
 *
 * @param {number} quarks
 * @returns {string}
 */
export function formatPQP(quarks) {
  const sign = quarks < 0 ? '-' : '';
  const abs = Math.abs(Math.trunc(quarks));
  const whole = Math.floor(abs / QUARKS_PER_PQP);
  const frac = String(abs % QUARKS_PER_PQP).padStart(6, '0');
  return `${sign}${whole}.${frac} PQP`;
}

/**
 * Validate a positive or non-negative integer quark amount.
 *
 * @param {number} value
 * @param {{ allowZero?: boolean, label?: string }} [opts]
 */
export function assertQuarks(value, { allowZero = false, label = 'amount' } = {}) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) {
    throw new LedgerError('INVALID_AMOUNT', `${label} must be a safe integer (quarks)`);
  }
  if (allowZero ? value < 0 : value <= 0) {
    throw new LedgerError(
      'INVALID_AMOUNT',
      `${label} must be ${allowZero ? '>= 0' : '> 0'} quarks`,
    );
  }
}

/**
 * Compute SHA3-256 Merkle root over an array of hex transaction IDs.
 * Uses domain separation (`0x00` leaf prefix, `0x01` internal node prefix) to prevent second-preimage attacks.
 *
 * @param {string[]} txIds
 * @returns {string}
 */
export function computeMerkleRoot(txIds) {
  if (!Array.isArray(txIds) || txIds.length === 0) {
    return ZERO_HASH;
  }
  let level = txIds.map((id) => sha3Hex(`leaf:${id}`));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(sha3Hex(`node:${left}:${right}`));
    }
    level = next;
  }
  return level[0];
}

/**
 * Generate a Merkle inclusion proof for `txId` within `txIds`.
 *
 * @param {string[]} txIds
 * @param {string} txId
 * @returns {Array<{ position: 'left' | 'right', hash: string }>}
 */
export function createMerkleProof(txIds, txId) {
  let idx = txIds.indexOf(txId);
  if (idx === -1) {
    throw new LedgerError('TX_NOT_IN_BLOCK', `Transaction ${txId} not found in block`);
  }
  let level = txIds.map((id) => sha3Hex(`leaf:${id}`));
  const proof = [];
  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const siblingHash = level[siblingIdx] ?? level[idx];
    proof.push({ position: isRight ? 'left' : 'right', hash: siblingHash });

    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(sha3Hex(`node:${left}:${right}`));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return proof;
}

/**
 * Verify a SHA3-256 Merkle inclusion proof against a block's `merkleRoot`.
 *
 * @param {{ txId: string, proof: Array<{ position: 'left' | 'right', hash: string }>, merkleRoot: string }} params
 * @returns {boolean}
 */
export function verifyMerkleProof({ txId, proof, merkleRoot }) {
  let hash = sha3Hex(`leaf:${txId}`);
  for (const step of proof) {
    if (step.position === 'left') {
      hash = sha3Hex(`node:${step.hash}:${hash}`);
    } else if (step.position === 'right') {
      hash = sha3Hex(`node:${hash}:${step.hash}`);
    } else {
      return false;
    }
  }
  return hash === merkleRoot;
}
