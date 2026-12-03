import {
  LedgerError,
  assertQuarks,
  canonicalBytes,
  sha3Hex,
} from './crypto.js';
import { deriveAddress, isValidAddress, verifyMlDsa } from './wallet.js';

export const TX_TYPES = Object.freeze({
  COINBASE: 'coinbase',
  TRANSFER: 'transfer',
  ESCROW_LOCK: 'escrow_lock',
  ESCROW_RELEASE: 'escrow_release',
  ESCROW_REFUND: 'escrow_refund',
  CHANNEL_OPEN: 'channel_open',
  CHANNEL_CLOSE: 'channel_close',
});

/**
 * Compute deterministic SHA3-256 transaction ID over unsigned transaction fields.
 *
 * @param {object} tx
 * @returns {string}
 */
export function computeTxId(tx) {
  const { txId, signature, ...unsigned } = tx;
  return sha3Hex(canonicalBytes(unsigned));
}

/**
 * Create a coinbase reward transaction (unsigned; only valid as tx[0] of a mined block).
 *
 * @param {{ to: string, amount: number, blockIndex: number, memo?: string }} params
 * @returns {object}
 */
export function createCoinbaseTx({ to, amount, blockIndex, memo = 'block-reward' }) {
  if (!isValidAddress(to)) {
    throw new LedgerError('INVALID_ADDRESS', `Invalid coinbase recipient address: ${to}`);
  }
  assertQuarks(amount, { label: 'coinbase amount' });
  const unsigned = {
    v: 'pq-pay/tx-v1',
    type: TX_TYPES.COINBASE,
    to,
    amount,
    blockIndex,
    memo,
  };
  return { ...unsigned, txId: computeTxId(unsigned) };
}

/**
 * Build and ML-DSA sign a transaction from an `AgentWallet`.
 *
 * @param {object} params
 * @param {import('./wallet.js').AgentWallet} params.wallet
 * @param {string} params.type
 * @param {number} params.nonce
 * @param {number} [params.fee=10]
 * @param {string} [params.to]
 * @param {number} [params.amount]
 * @param {Record<string, unknown>} [params.data]
 * @param {string} [params.memo]
 * @returns {object}
 */
export function createSignedTx({
  wallet,
  type,
  nonce,
  fee = 10,
  to = null,
  amount = 0,
  data = {},
  memo = '',
}) {
  if (!Object.values(TX_TYPES).includes(type) || type === TX_TYPES.COINBASE) {
    throw new LedgerError('INVALID_TX_TYPE', `Invalid signed tx type: ${type}`);
  }
  if (!Number.isSafeInteger(nonce) || nonce < 0) {
    throw new LedgerError('INVALID_NONCE', 'Transaction nonce must be a non-negative integer');
  }
  assertQuarks(fee, { allowZero: true, label: 'fee' });

  if (to !== null && !isValidAddress(to)) {
    throw new LedgerError('INVALID_ADDRESS', `Invalid recipient address: ${to}`);
  }

  if (type === TX_TYPES.TRANSFER || type === TX_TYPES.ESCROW_LOCK || type === TX_TYPES.CHANNEL_OPEN) {
    if (!to) {
      throw new LedgerError('MISSING_RECIPIENT', `Transaction type ${type} requires a "to" address`);
    }
    assertQuarks(amount, { label: 'amount' });
  } else {
    assertQuarks(amount, { allowZero: true, label: 'amount' });
  }

  const unsigned = {
    v: 'pq-pay/tx-v1',
    type,
    from: wallet.address,
    to,
    amount,
    fee,
    nonce,
    timestamp: new Date().toISOString(),
    level: wallet.level,
    publicKey: wallet.publicKey,
    data,
    memo,
  };
  const txId = computeTxId(unsigned);
  const signature = wallet.sign(canonicalBytes({ ...unsigned, txId }));
  return { ...unsigned, txId, signature };
}

/**
 * Cryptographically verify a signed transaction's structure, txId, address binding, and ML-DSA signature.
 *
 * @param {object} tx
 * @returns {boolean}
 */
export function verifySignedTx(tx) {
  if (!tx || tx.v !== 'pq-pay/tx-v1') {
    throw new LedgerError('INVALID_TX', 'Unsupported or malformed transaction');
  }
  if (tx.type === TX_TYPES.COINBASE) {
    throw new LedgerError('INVALID_TX', 'Coinbase transactions cannot be verified as signed txs');
  }
  if (!isValidAddress(tx.from)) {
    throw new LedgerError('INVALID_ADDRESS', `Invalid sender address: ${tx.from}`);
  }
  if (tx.to !== null && !isValidAddress(tx.to)) {
    throw new LedgerError('INVALID_ADDRESS', `Invalid recipient address: ${tx.to}`);
  }
  assertQuarks(tx.fee, { allowZero: true, label: 'fee' });
  assertQuarks(tx.amount, { allowZero: true, label: 'amount' });
  if (!Number.isSafeInteger(tx.nonce) || tx.nonce < 0) {
    throw new LedgerError('INVALID_NONCE', 'Transaction nonce must be a non-negative integer');
  }

  // Verify address cryptographically matches embedded public key
  const derivedFrom = deriveAddress(tx.level, tx.publicKey);
  if (derivedFrom !== tx.from) {
    throw new LedgerError(
      'ADDRESS_MISMATCH',
      `Transaction sender ${tx.from} does not match embedded ML-DSA public key`,
    );
  }

  // Verify deterministic txId
  const expectedTxId = computeTxId(tx);
  if (tx.txId !== expectedTxId) {
    throw new LedgerError('TXID_MISMATCH', 'Transaction ID does not match payload');
  }

  // Verify ML-DSA signature
  const { signature, ...withoutSig } = tx;
  const sigOk = verifyMlDsa({
    level: tx.level,
    publicKey: tx.publicKey,
    data: canonicalBytes(withoutSig),
    signature,
  });
  if (!sigOk) {
    throw new LedgerError('INVALID_SIGNATURE', `ML-DSA signature invalid for tx ${tx.txId}`);
  }
  return true;
}
