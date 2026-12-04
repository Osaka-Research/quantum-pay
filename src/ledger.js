import {
  LedgerError,
  QUARKS_PER_PQP,
  ZERO_HASH,
  canonicalBytes,
  computeMerkleRoot,
  createMerkleProof,
  sha3Hex,
  verifyMerkleProof,
} from './crypto.js';
import {
  TX_TYPES,
  computeTxId,
  createCoinbaseTx,
  verifySignedTx,
} from './transaction.js';
import { isValidAddress, verifyMlDsa } from './wallet.js';

/**
 * Verify an off-chain payment channel voucher signed by the channel payer's ML-DSA key.
 *
 * @param {object} voucher
 * @param {object} channel
 * @returns {boolean}
 */
export function verifyChannelVoucher(voucher, channel) {
  if (!voucher || voucher.v !== 'pq-pay/voucher-v1') {
    throw new LedgerError('INVALID_VOUCHER', 'Malformed channel voucher');
  }
  if (voucher.channelId !== channel.channelId) {
    throw new LedgerError('CHANNEL_MISMATCH', 'Voucher channelId does not match channel');
  }
  if (voucher.payer !== channel.payer || voucher.payee !== channel.payee) {
    throw new LedgerError('CHANNEL_PARTY_MISMATCH', 'Voucher parties do not match channel');
  }
  if (!Number.isSafeInteger(voucher.seq) || voucher.seq < 1) {
    throw new LedgerError('INVALID_VOUCHER', 'Voucher seq must be a positive integer');
  }
  if (
    !Number.isSafeInteger(voucher.cumulativeAmount) ||
    voucher.cumulativeAmount < 0 ||
    voucher.cumulativeAmount > channel.deposit
  ) {
    throw new LedgerError(
      'VOUCHER_EXCEEDS_DEPOSIT',
      `Voucher amount ${voucher.cumulativeAmount} exceeds channel deposit ${channel.deposit}`,
    );
  }
  const { signature, ...unsigned } = voucher;
  const ok = verifyMlDsa({
    level: channel.payerLevel,
    publicKey: channel.payerPublicKey,
    data: canonicalBytes(unsigned),
    signature,
  });
  if (!ok) {
    throw new LedgerError('INVALID_SIGNATURE', 'Channel voucher ML-DSA signature is invalid');
  }
  return true;
}

/**
 * Compute the SHA3-256 header hash of a block.
 *
 * @param {object} header
 * @returns {string}
 */
export function computeBlockHash(header) {
  return sha3Hex(canonicalBytes(header));
}

/**
 * Post-Quantum AI Agent Micropayment Blockchain & State Machine (`PQP`).
 *
 * - ML-DSA (FIPS 204) transaction & voucher signatures
 * - SHA3-256 (FIPS 202) block hashes, PoW, and domain-separated Merkle trees
 * - Native AI agent primitives: transfers, conditional task escrows (HTLC/approval),
 *   and instant off-chain micropayment channels settled on-chain
 */
export class PQLedger {
  /**
   * @param {{ difficulty?: number, blockReward?: number, genesisTimestamp?: string, payeeOnlyChannelCloseBlock?: number, maxMempoolSize?: number }} [options]
   */
  constructor(options = {}) {
    this.difficulty = options.difficulty ?? 2; // leading hex zeros in SHA3-256 block hash
    this.blockReward = options.blockReward ?? 10 * QUARKS_PER_PQP; // 10 PQP per block
    this.payeeOnlyChannelCloseBlock = options.payeeOnlyChannelCloseBlock ?? 0;
    this.maxMempoolSize = options.maxMempoolSize ?? 500;
    /** @type {object[]} */
    this.chain = [];
    /** @type {object[]} */
    this.mempool = [];
    /** @type {object | null} */
    this._mempoolState = null;

    this._resetState();

    const genesisHeader = {
      v: 'pq-pay/block-v1',
      index: 0,
      timestamp: options.genesisTimestamp ?? '2026-01-01T00:00:00.000Z',
      prevHash: ZERO_HASH,
      merkleRoot: ZERO_HASH,
      difficulty: 0,
      nonce: 0,
    };
    this.chain.push({
      header: genesisHeader,
      hash: computeBlockHash(genesisHeader),
      transactions: [],
    });
  }

  _resetState() {
    /** @type {Map<string, number>} */
    this.balances = new Map();
    /** @type {Map<string, number>} */
    this.nonces = new Map();
    /** @type {Map<string, object>} */
    this.escrows = new Map();
    /** @type {Map<string, object>} */
    this.channels = new Map();
    /** @type {Map<string, { blockIndex: number, txIndex: number }>} */
    this.txIndex = new Map();
    this._mempoolState = null;
  }

  /**
   * @returns {object}
   */
  getLatestBlock() {
    return this.chain[this.chain.length - 1];
  }

  /**
   * @returns {number}
   */
  getHeight() {
    return this.chain.length - 1;
  }

  /**
   * @param {string} address
   * @returns {number} balance in quarks
   */
  getBalance(address) {
    return this.balances.get(address) ?? 0;
  }

  /**
   * @param {string} address
   * @returns {number} next expected nonce
   */
  getNonce(address) {
    return this.nonces.get(address) ?? 0;
  }

  /**
   * Next available nonce accounting for queued mempool transactions by `address`.
   *
   * @param {string} address
   * @returns {number}
   */
  getPendingNonce(address) {
    let n = this.getNonce(address);
    for (const tx of this.mempool) {
      if (tx.from === address && tx.nonce >= n) {
        n = tx.nonce + 1;
      }
    }
    return n;
  }

  /**
   * Clone a state snapshot for dry-run validation.
   *
   * @param {object} [source=this]
   */
  _cloneState(source = this) {
    return {
      balances: new Map(source.balances),
      nonces: new Map(source.nonces),
      escrows: new Map([...source.escrows.entries()].map(([k, v]) => [k, structuredClone(v)])),
      channels: new Map([...source.channels.entries()].map(([k, v]) => [k, structuredClone(v)])),
    };
  }

  /**
   * Execute a single signed transaction against a mutable state snapshot.
   *
   * @param {object} state
   * @param {object} tx
   * @param {number} blockIndex
   */
  _applySignedTx(state, tx, blockIndex) {
    verifySignedTx(tx);

    const expectedNonce = state.nonces.get(tx.from) ?? 0;
    if (tx.nonce !== expectedNonce) {
      throw new LedgerError(
        'INVALID_NONCE',
        `Expected nonce ${expectedNonce} for ${tx.from}, got ${tx.nonce}`,
      );
    }

    const debit = (addr, amt) => {
      const bal = state.balances.get(addr) ?? 0;
      if (bal < amt) {
        throw new LedgerError(
          'INSUFFICIENT_BALANCE',
          `Address ${addr} has ${bal} quarks, needs ${amt}`,
        );
      }
      state.balances.set(addr, bal - amt);
    };
    const credit = (addr, amt) => {
      state.balances.set(addr, (state.balances.get(addr) ?? 0) + amt);
    };

    switch (tx.type) {
      case TX_TYPES.TRANSFER: {
        debit(tx.from, tx.amount + tx.fee);
        credit(tx.to, tx.amount);
        break;
      }

      case TX_TYPES.ESCROW_LOCK: {
        const expiresAtBlock = tx.data?.expiresAtBlock;
        if (!Number.isSafeInteger(expiresAtBlock) || expiresAtBlock <= blockIndex) {
          throw new LedgerError(
            'INVALID_ESCROW',
            `expiresAtBlock (${expiresAtBlock}) must be > current block ${blockIndex}`,
          );
        }
        debit(tx.from, tx.amount + tx.fee);
        state.escrows.set(tx.txId, {
          escrowId: tx.txId,
          payer: tx.from,
          payee: tx.to,
          amount: tx.amount,
          taskHash: tx.data?.taskHash ?? null,
          secretHash: tx.data?.secretHash ?? null,
          expiresAtBlock,
          status: 'locked',
          createdBlock: blockIndex,
        });
        break;
      }

      case TX_TYPES.ESCROW_RELEASE: {
        const escrowId = tx.data?.escrowId;
        const escrow = state.escrows.get(escrowId);
        if (!escrow || escrow.status !== 'locked') {
          throw new LedgerError('ESCROW_NOT_LOCKED', `Escrow ${escrowId} is not open/locked`);
        }
        if (blockIndex >= escrow.expiresAtBlock) {
          throw new LedgerError(
            'ESCROW_EXPIRED',
            `Escrow ${escrowId} expired at block ${escrow.expiresAtBlock} and can only be refunded by payer`,
          );
        }
        debit(tx.from, tx.fee);

        if (tx.from === escrow.payer) {
          // Payer explicitly approves task completion
        } else if (tx.from === escrow.payee && escrow.secretHash) {
          // Trustless HTLC release: payee reveals preimage matching SHA3-256 secretHash
          const preimage = tx.data?.preimage;
          if (typeof preimage !== 'string' || sha3Hex(preimage) !== escrow.secretHash) {
            throw new LedgerError(
              'INVALID_PREIMAGE',
              'Escrow HTLC preimage does not match secretHash',
            );
          }
        } else {
          throw new LedgerError(
            'UNAUTHORIZED_RELEASE',
            `Address ${tx.from} cannot release escrow ${escrowId}`,
          );
        }

        escrow.status = 'released';
        escrow.resultHash = tx.data?.resultHash ?? null;
        escrow.settledBlock = blockIndex;
        credit(escrow.payee, escrow.amount);
        break;
      }

      case TX_TYPES.ESCROW_REFUND: {
        const escrowId = tx.data?.escrowId;
        const escrow = state.escrows.get(escrowId);
        if (!escrow || escrow.status !== 'locked') {
          throw new LedgerError('ESCROW_NOT_LOCKED', `Escrow ${escrowId} is not open/locked`);
        }
        if (tx.from !== escrow.payer) {
          throw new LedgerError('UNAUTHORIZED_REFUND', 'Only escrow payer can request refund');
        }
        if (blockIndex < escrow.expiresAtBlock) {
          throw new LedgerError(
            'ESCROW_NOT_EXPIRED',
            `Escrow cannot be refunded until block ${escrow.expiresAtBlock} (current: ${blockIndex})`,
          );
        }
        debit(tx.from, tx.fee);
        escrow.status = 'refunded';
        escrow.settledBlock = blockIndex;
        credit(escrow.payer, escrow.amount);
        break;
      }

      case TX_TYPES.CHANNEL_OPEN: {
        const expiresAtBlock = tx.data?.expiresAtBlock;
        if (!Number.isSafeInteger(expiresAtBlock) || expiresAtBlock <= blockIndex) {
          throw new LedgerError(
            'INVALID_CHANNEL',
            `Channel expiresAtBlock (${expiresAtBlock}) must be > current block ${blockIndex}`,
          );
        }
        debit(tx.from, tx.amount + tx.fee);
        state.channels.set(tx.txId, {
          channelId: tx.txId,
          payer: tx.from,
          payerLevel: tx.level,
          payerPublicKey: tx.publicKey,
          payee: tx.to,
          deposit: tx.amount,
          expiresAtBlock,
          status: 'open',
          openedBlock: blockIndex,
        });
        break;
      }

      case TX_TYPES.CHANNEL_CLOSE: {
        const channelId = tx.data?.channelId;
        const channel = state.channels.get(channelId);
        if (!channel || channel.status !== 'open') {
          throw new LedgerError('CHANNEL_NOT_OPEN', `Payment channel ${channelId} is not open`);
        }
        debit(tx.from, tx.fee);

        const voucher = tx.data?.voucher ?? null;
        let paidToPayee = 0;

        if (voucher) {
          const enforcePayeeOnly = blockIndex >= this.payeeOnlyChannelCloseBlock;
          if (enforcePayeeOnly) {
            // Unidirectional channel security (active from payeeOnlyChannelCloseBlock):
            // ONLY the payee may settle with a voucher so the payer cannot settle
            // using an older, lower-value voucher.
            if (tx.from !== channel.payee) {
              throw new LedgerError(
                'UNAUTHORIZED_CLOSE',
                'Only channel payee may close a channel with a signed voucher',
              );
            }
          } else if (tx.from !== channel.payee && tx.from !== channel.payer) {
            throw new LedgerError('UNAUTHORIZED_CLOSE', 'Only channel participants may close');
          }
          verifyChannelVoucher(voucher, channel);
          paidToPayee = voucher.cumulativeAmount;
        } else {
          // Timeout refund with 0 spent (only payer after expiresAtBlock)
          if (tx.from !== channel.payer) {
            throw new LedgerError('VOUCHER_REQUIRED', 'Payee must supply a signed voucher to close');
          }
          if (blockIndex < channel.expiresAtBlock) {
            throw new LedgerError(
              'CHANNEL_NOT_EXPIRED',
              `Channel timeout refund unavailable until block ${channel.expiresAtBlock}`,
            );
          }
        }

        const refundToPayer = channel.deposit - paidToPayee;
        if (paidToPayee > 0) credit(channel.payee, paidToPayee);
        if (refundToPayer > 0) credit(channel.payer, refundToPayer);

        channel.status = 'closed';
        channel.settledAmount = paidToPayee;
        channel.refundedAmount = refundToPayer;
        channel.closedBlock = blockIndex;
        break;
      }

      default:
        throw new LedgerError('INVALID_TX_TYPE', `Unsupported transaction type: ${tx.type}`);
    }

    state.nonces.set(tx.from, expectedNonce + 1);
  }

  /**
   * Validate and admit a signed transaction into the mempool in O(1) time
   * using incremental mempool state and a bounded queue cap (`maxMempoolSize`).
   *
   * @param {object} tx
   * @returns {object}
   */
  submitTransaction(tx) {
    if (this.mempool.length >= this.maxMempoolSize) {
      throw new LedgerError(
        'MEMPOOL_FULL',
        `Mempool capacity (${this.maxMempoolSize}) reached`,
      );
    }

    // Apply ONLY the new tx against a clone of the incremental mempool state (O(1) ML-DSA verify)
    const baseState = this._mempoolState ?? this;
    const nextState = this._cloneState(baseState);
    const nextBlockIndex = this.chain.length;
    this._applySignedTx(nextState, tx, nextBlockIndex);

    if (this.txIndex.has(tx.txId) || this.mempool.some((t) => t.txId === tx.txId)) {
      throw new LedgerError('DUPLICATE_TX', `Transaction ${tx.txId} already exists`);
    }

    this._mempoolState = nextState;
    this.mempool.push(tx);
    return tx;
  }

  /**
   * Mine pending mempool transactions into a new SHA3-256 Proof-of-Work block.
   *
   * @param {string} minerAddress
   * @returns {object} Mined block
   */
  mineBlock(minerAddress) {
    if (!isValidAddress(minerAddress)) {
      throw new LedgerError('INVALID_ADDRESS', `Invalid miner address: ${minerAddress}`);
    }

    const blockIndex = this.chain.length;
    const sim = this._cloneState();
    const included = [];
    let totalFees = 0;

    for (const tx of this.mempool) {
      try {
        this._applySignedTx(sim, tx, blockIndex);
        included.push(tx);
        totalFees += tx.fee;
      } catch {
        // Drop invalid/stale mempool tx
      }
    }

    const coinbase = createCoinbaseTx({
      to: minerAddress,
      amount: this.blockReward + totalFees,
      blockIndex,
    });
    sim.balances.set(minerAddress, (sim.balances.get(minerAddress) ?? 0) + coinbase.amount);

    const transactions = [coinbase, ...included];
    const merkleRoot = computeMerkleRoot(transactions.map((t) => t.txId));
    const prevHash = this.getLatestBlock().hash;
    const prefix = '0'.repeat(this.difficulty);

    let nonce = 0;
    const timestamp = new Date().toISOString();
    let header;
    let hash;
    while (true) {
      header = {
        v: 'pq-pay/block-v1',
        index: blockIndex,
        timestamp,
        prevHash,
        merkleRoot,
        difficulty: this.difficulty,
        nonce,
      };
      hash = computeBlockHash(header);
      if (hash.startsWith(prefix)) break;
      nonce++;
    }

    const block = { header, hash, transactions };

    // Commit state
    this.chain.push(block);
    this.balances = sim.balances;
    this.nonces = sim.nonces;
    this.escrows = sim.escrows;
    this.channels = sim.channels;
    for (let i = 0; i < transactions.length; i++) {
      this.txIndex.set(transactions[i].txId, { blockIndex, txIndex: i });
    }
    this.mempool = [];
    this._mempoolState = null;

    return block;
  }

  /**
   * Generate a SHA3-256 Merkle inclusion proof for a mined transaction.
   *
   * @param {string} txId
   * @returns {{ txId: string, blockIndex: number, blockHash: string, merkleRoot: string, proof: Array<{ position: 'left'|'right', hash: string }> }}
   */
  getMerkleProof(txId) {
    const loc = this.txIndex.get(txId);
    if (!loc) {
      throw new LedgerError('TX_NOT_FOUND', `Transaction ${txId} is not mined on chain`);
    }
    const block = this.chain[loc.blockIndex];
    const txIds = block.transactions.map((t) => t.txId);
    const proof = createMerkleProof(txIds, txId);
    return {
      txId,
      blockIndex: loc.blockIndex,
      blockHash: block.hash,
      merkleRoot: block.header.merkleRoot,
      proof,
    };
  }

  /**
   * Re-verify the entire blockchain from genesis: block hashes, operator PoW difficulty,
   * SHA3-256 Merkle roots, coinbase rewards, ML-DSA signatures, nonces, and balances.
   *
   * @param {{ minDifficulty?: number, expectedBlockReward?: number }} [options]
   * @returns {{ valid: true, height: number, totalTransactions: number }}
   */
  validateChain(options = {}) {
    const minDifficulty = options.minDifficulty ?? this.difficulty;
    const expectedBlockReward = options.expectedBlockReward ?? this.blockReward;

    if (this.chain.length === 0) {
      throw new LedgerError('EMPTY_CHAIN', 'Blockchain has no genesis block');
    }
    const genesis = this.chain[0];
    if (genesis.header.index !== 0 || genesis.header.prevHash !== ZERO_HASH) {
      throw new LedgerError('INVALID_GENESIS', 'Genesis block header is invalid');
    }
    if (computeBlockHash(genesis.header) !== genesis.hash) {
      throw new LedgerError('HASH_MISMATCH', 'Genesis block hash mismatch');
    }

    const sim = {
      balances: new Map(),
      nonces: new Map(),
      escrows: new Map(),
      channels: new Map(),
    };
    let totalTransactions = 0;

    for (let i = 1; i < this.chain.length; i++) {
      const block = this.chain[i];
      const prev = this.chain[i - 1];

      if (block.header.index !== i) {
        throw new LedgerError('INVALID_BLOCK_INDEX', `Expected block index ${i}`);
      }
      if (block.header.prevHash !== prev.hash) {
        throw new LedgerError('CHAIN_BROKEN', `Block ${i} prevHash does not link to block ${i - 1}`);
      }
      const computedHash = computeBlockHash(block.header);
      if (computedHash !== block.hash) {
        throw new LedgerError('HASH_MISMATCH', `Block ${i} hash mismatch`);
      }
      if (
        !Number.isSafeInteger(block.header.difficulty) ||
        block.header.difficulty < minDifficulty
      ) {
        throw new LedgerError(
          'INSUFFICIENT_DIFFICULTY',
          `Block ${i} difficulty ${block.header.difficulty} is below required minimum ${minDifficulty}`,
        );
      }
      if (!block.hash.startsWith('0'.repeat(block.header.difficulty))) {
        throw new LedgerError('INVALID_POW', `Block ${i} does not satisfy PoW difficulty`);
      }

      const txIds = block.transactions.map((t) => t.txId);
      const expectedRoot = computeMerkleRoot(txIds);
      if (block.header.merkleRoot !== expectedRoot) {
        throw new LedgerError('MERKLE_MISMATCH', `Block ${i} Merkle root mismatch`);
      }

      if (block.transactions.length === 0 || block.transactions[0].type !== TX_TYPES.COINBASE) {
        throw new LedgerError('MISSING_COINBASE', `Block ${i} must begin with a coinbase tx`);
      }

      let fees = 0;
      for (let j = 1; j < block.transactions.length; j++) {
        this._applySignedTx(sim, block.transactions[j], i);
        fees += block.transactions[j].fee;
      }

      const coinbase = block.transactions[0];
      if (computeTxId(coinbase) !== coinbase.txId) {
        throw new LedgerError('TXID_MISMATCH', `Block ${i} coinbase txId mismatch`);
      }
      if (coinbase.amount !== expectedBlockReward + fees) {
        throw new LedgerError(
          'INVALID_COINBASE',
          `Block ${i} coinbase reward ${coinbase.amount} does not match expected ${expectedBlockReward + fees}`,
        );
      }
      sim.balances.set(coinbase.to, (sim.balances.get(coinbase.to) ?? 0) + coinbase.amount);
      totalTransactions += block.transactions.length;
    }

    return { valid: true, height: this.chain.length - 1, totalTransactions };
  }

  /**
   * Export ledger to portable JSON.
   *
   * @returns {object}
   */
  toJSON() {
    return {
      v: 'pq-pay/chain-v1',
      difficulty: this.difficulty,
      blockReward: this.blockReward,
      rules: {
        payeeOnlyChannelCloseBlock: this.payeeOnlyChannelCloseBlock,
      },
      chain: structuredClone(this.chain),
      mempool: structuredClone(this.mempool),
    };
  }

  /**
   * Restore and cryptographically validate a ledger from JSON.
   * Pass `expectedDifficulty` and/or `expectedBlockReward` to enforce operator consensus
   * parameters instead of trusting values declared inside the imported chain file.
   *
   * @param {object} json
   * @param {{ expectedDifficulty?: number, expectedBlockReward?: number, payeeOnlyChannelCloseBlock?: number }} [options]
   * @returns {PQLedger}
   */
  static fromJSON(json, options = {}) {
    if (!json || json.v !== 'pq-pay/chain-v1' || !Array.isArray(json.chain)) {
      throw new LedgerError('INVALID_CHAIN_JSON', 'Unrecognized chain JSON format');
    }

    const difficulty = options.expectedDifficulty ?? json.difficulty;
    const blockReward = options.expectedBlockReward ?? json.blockReward;
    // Security: do NOT let an untrusted imported chain file relax payeeOnlyChannelCloseBlock;
    // default to strict (0) unless the operator explicitly specifies a legacy activation height.
    const payeeOnlyChannelCloseBlock = options.payeeOnlyChannelCloseBlock ?? 0;

    if (
      options.expectedDifficulty !== undefined &&
      json.difficulty < options.expectedDifficulty
    ) {
      throw new LedgerError(
        'INSUFFICIENT_DIFFICULTY',
        `Imported chain difficulty ${json.difficulty} is below operator requirement ${options.expectedDifficulty}`,
      );
    }
    if (
      options.expectedBlockReward !== undefined &&
      json.blockReward !== options.expectedBlockReward
    ) {
      throw new LedgerError(
        'INVALID_BLOCK_REWARD',
        `Imported chain blockReward ${json.blockReward} does not match operator requirement ${options.expectedBlockReward}`,
      );
    }

    const ledger = new PQLedger({
      difficulty,
      blockReward,
      genesisTimestamp: json.chain[0]?.header?.timestamp,
      payeeOnlyChannelCloseBlock,
      maxMempoolSize: options.maxMempoolSize,
    });
    ledger.chain = structuredClone(json.chain);
    ledger.validateChain({
      minDifficulty: difficulty,
      expectedBlockReward: blockReward,
    });

    // Rebuild live state from validated chain
    ledger._resetState();
    for (let i = 1; i < ledger.chain.length; i++) {
      const block = ledger.chain[i];
      for (let j = 1; j < block.transactions.length; j++) {
        ledger._applySignedTx(ledger, block.transactions[j], i);
      }
      const cb = block.transactions[0];
      ledger.balances.set(cb.to, (ledger.balances.get(cb.to) ?? 0) + cb.amount);
      for (let j = 0; j < block.transactions.length; j++) {
        ledger.txIndex.set(block.transactions[j].txId, { blockIndex: i, txIndex: j });
      }
    }

    ledger.mempool = [];
    for (const tx of json.mempool ?? []) {
      ledger.submitTransaction(tx);
    }
    return ledger;
  }
}

export { verifyMerkleProof };
