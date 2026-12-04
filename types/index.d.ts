export const QUARKS_PER_PQP: 1000000;
export const ZERO_HASH: string;

export type WalletLevel = 'L1' | 'L3' | 'L5';

export class LedgerError extends Error {
  readonly code: string;
  constructor(code: string, message: string);
}

export function canonicalize(value: unknown): string;
export function canonicalBytes(value: unknown): Buffer;
export function sha3Hex(data: Buffer | Uint8Array | string): string;
export function toBase64Url(buf: Buffer | Uint8Array): string;
export function fromBase64Url(str: string): Buffer;
export function toQuarks(pqp: number | string): number;
export function formatPQP(quarks: number): string;
export function assertQuarks(value: number, opts?: { allowZero?: boolean; label?: string }): void;

export interface MerkleProofStep {
  position: 'left' | 'right';
  hash: string;
}

export function computeMerkleRoot(txIds: string[]): string;
export function createMerkleProof(txIds: string[], txId: string): MerkleProofStep[];
export function verifyMerkleProof(params: {
  txId: string;
  proof: MerkleProofStep[];
  merkleRoot: string;
}): boolean;

export function deriveAddress(level: WalletLevel, publicKeyB64: string): string;
export function isValidAddress(address: string): boolean;
export function verifyMlDsa(params: {
  level: WalletLevel;
  publicKey: string;
  data: Buffer | Uint8Array;
  signature: string;
}): boolean;

export class AgentWallet {
  readonly label: string;
  readonly level: WalletLevel;
  readonly algorithm: string;
  readonly address: string;
  readonly publicKey: string;
  readonly createdAt: string;

  static generate(options?: { label?: string; level?: WalletLevel }): AgentWallet;
  static fromJSON(json: Record<string, unknown>, options?: { passphrase?: string }): AgentWallet;

  sign(data: Buffer | Uint8Array): string;
  exportJSON(options?: { passphrase?: string }): Record<string, unknown>;
}

export const TX_TYPES: Readonly<{
  COINBASE: 'coinbase';
  TRANSFER: 'transfer';
  ESCROW_LOCK: 'escrow_lock';
  ESCROW_RELEASE: 'escrow_release';
  ESCROW_REFUND: 'escrow_refund';
  CHANNEL_OPEN: 'channel_open';
  CHANNEL_CLOSE: 'channel_close';
}>;

export type TxType = (typeof TX_TYPES)[keyof typeof TX_TYPES];

export interface SignedTransaction {
  v: 'pq-pay/tx-v1';
  type: Exclude<TxType, 'coinbase'>;
  from: string;
  to: string | null;
  amount: number;
  fee: number;
  nonce: number;
  timestamp: string;
  level: WalletLevel;
  publicKey: string;
  data: Record<string, unknown>;
  memo: string;
  txId: string;
  signature: string;
}

export function computeTxId(tx: Record<string, unknown>): string;
export function createCoinbaseTx(params: {
  to: string;
  amount: number;
  blockIndex: number;
  memo?: string;
}): Record<string, unknown>;
export function createSignedTx(params: {
  wallet: AgentWallet;
  type: Exclude<TxType, 'coinbase'>;
  nonce: number;
  fee?: number;
  to?: string | null;
  amount?: number;
  data?: Record<string, unknown>;
  memo?: string;
}): SignedTransaction;
export interface SignedInvoice {
  v: 'pq-pay/invoice-v1';
  invoiceId: string;
  tool: string;
  argsHash: string;
  priceQuarks: number;
  payTo: string;
  issuedAt: string;
  expiresAt: string;
  mac: string;
}

export interface TxPaymentClaim {
  v: 'pq-pay/tx-claim-v1';
  txId: string;
  payer: string;
  payee: string;
  tool: string;
  argsHash: string;
  invoiceId: string | null;
  invoice?: SignedInvoice;
  timestamp: string;
  signature: string;
}

export function createTxPaymentClaim(params: {
  wallet: AgentWallet;
  txId: string;
  payee: string;
  tool: string;
  args?: unknown;
  invoiceId?: string | null;
  invoice?: SignedInvoice | null;
}): TxPaymentClaim;

export function verifyTxPaymentClaim(params: {
  claim: TxPaymentClaim;
  confirmedTx: SignedTransaction;
  expectedPayee: string;
  expectedTool: string;
  expectedArgs: unknown;
  maxAgeMs?: number;
  nowMs?: number;
}): boolean;

export function verifySignedTx(tx: SignedTransaction): boolean;

export interface ChannelVoucher {
  v: 'pq-pay/voucher-v1';
  channelId: string;
  payer: string;
  payee: string;
  seq: number;
  cumulativeAmount: number;
  tool: string;
  callHash: string | null;
  timestamp: string;
  signature: string;
}

export function computeBlockHash(header: Record<string, unknown>): string;
export function verifyChannelVoucher(voucher: ChannelVoucher, channel: Record<string, unknown>): boolean;

export class PQLedger {
  difficulty: number;
  blockReward: number;
  chain: Array<Record<string, unknown>>;
  mempool: SignedTransaction[];
  balances: Map<string, number>;
  nonces: Map<string, number>;
  escrows: Map<string, Record<string, unknown>>;
  channels: Map<string, Record<string, unknown>>;

  constructor(options?: {
    difficulty?: number;
    blockReward?: number;
    genesisTimestamp?: string;
    payeeOnlyChannelCloseBlock?: number;
    maxMempoolSize?: number;
  });
  getLatestBlock(): Record<string, unknown>;
  getHeight(): number;
  getBalance(address: string): number;
  getNonce(address: string): number;
  getPendingNonce(address: string): number;
  submitTransaction(tx: SignedTransaction): SignedTransaction;
  mineBlock(minerAddress: string): Record<string, unknown>;
  getMerkleProof(txId: string): {
    txId: string;
    blockIndex: number;
    blockHash: string;
    merkleRoot: string;
    proof: MerkleProofStep[];
  };
  validateChain(options?: {
    minDifficulty?: number;
    expectedBlockReward?: number;
  }): { valid: true; height: number; totalTransactions: number };
  toJSON(): Record<string, unknown>;
  static fromJSON(
    json: Record<string, unknown>,
    options?: {
      expectedDifficulty?: number;
      expectedBlockReward?: number;
      payeeOnlyChannelCloseBlock?: number;
      maxMempoolSize?: number;
    },
  ): PQLedger;
}

export class PaymentChannelPayer {
  readonly channelId: string;
  readonly deposit: number;
  readonly remaining: number;
  seq: number;
  cumulativeAmount: number;

  constructor(params: {
    channelId: string;
    payerWallet: AgentWallet;
    payeeAddress: string;
    deposit: number;
  });
  issueVoucher(params: { amount: number; tool?: string; callRef?: unknown }): ChannelVoucher;
}

export interface PaymentChannelPayeeState {
  channelId: string;
  lastSeq: number;
  lastCumulative: number;
  latestVoucher: ChannelVoucher | null;
}

export class PaymentChannelPayee {
  lastSeq: number;
  lastCumulative: number;
  latestVoucher: ChannelVoucher | null;

  constructor(params: { channel: Record<string, unknown>; payeeWallet: AgentWallet });
  validateVoucher(
    voucher: ChannelVoucher,
    requiredDelta?: number,
  ): { paidDelta: number; cumulativeAmount: number; seq: number; remaining: number };
  commitVoucher(
    voucher: ChannelVoucher,
    requiredDelta?: number,
  ): { paidDelta: number; cumulativeAmount: number; seq: number; remaining: number };
  acceptVoucher(
    voucher: ChannelVoucher,
    requiredDelta?: number,
  ): { paidDelta: number; cumulativeAmount: number; seq: number; remaining: number };
  exportState(): PaymentChannelPayeeState;
  static fromState(
    state: PaymentChannelPayeeState,
    params: { channel: Record<string, unknown>; payeeWallet: AgentWallet },
  ): PaymentChannelPayee;
  buildSettlementTx(params: { nonce: number; fee?: number }): SignedTransaction;
}

import type http from 'node:http';

export function createNodeServer(params: {
  ledger: PQLedger;
  providerWallet?: AgentWallet | null;
  tools?: Record<string, { priceQuarks: number; handler: (args: any) => any }>;
  adminToken?: string | null;
  allowCustomMinerAddress?: boolean;
  chainPath?: string | null;
  statePath?: string | null;
  providerPath?: string | null;
  invoiceSecret?: string | null;
  minChannelSafetyBlocks?: number;
  invoiceTtlMs?: number;
}): http.Server;

export function writeJsonAtomic(filePath: string, data: unknown, options?: { mode?: number }): void;
export function writeJsonExclusive(
  filePath: string,
  data: unknown,
  options?: { mode?: number; label?: string },
): void;
export function assertDistinctPaths(
  entries: Array<{ name: string; filePath: string | null | undefined }>,
): void;
export function acquireFileLock(
  targetPath: string,
  options?: { timeoutMs?: number; retryIntervalMs?: number },
): () => void;
export function withFileLock<T>(
  targetPath: string,
  fn: () => T,
  options?: { timeoutMs?: number },
): T;
