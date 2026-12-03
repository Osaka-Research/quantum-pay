import { LedgerError, assertQuarks, canonicalBytes, sha3Hex } from './crypto.js';
import { TX_TYPES, createSignedTx } from './transaction.js';
import { verifyChannelVoucher } from './ledger.js';

/**
 * Off-chain payment channel client used by a paying AI agent to stream
 * instant ML-DSA signed micropayments (vouchers) for tool/API calls without
 * waiting for on-chain block confirmations on every call.
 */
export class PaymentChannelPayer {
  /**
   * @param {{ channelId: string, payerWallet: import('./wallet.js').AgentWallet, payeeAddress: string, deposit: number }} params
   */
  constructor({ channelId, payerWallet, payeeAddress, deposit }) {
    assertQuarks(deposit, { label: 'deposit' });
    this.channelId = channelId;
    this.wallet = payerWallet;
    this.payeeAddress = payeeAddress;
    this.deposit = deposit;
    this.seq = 0;
    this.cumulativeAmount = 0;
  }

  /**
   * Remaining unspent deposit in quarks.
   *
   * @returns {number}
   */
  get remaining() {
    return this.deposit - this.cumulativeAmount;
  }

  /**
   * Sign a new cumulative ML-DSA payment voucher paying `deltaQuarks` for a tool/API call.
   *
   * @param {{ amount: number, tool?: string, callRef?: unknown }} params
   * @returns {object}
   */
  issueVoucher({ amount, tool = 'generic', callRef = null }) {
    assertQuarks(amount, { label: 'voucher delta' });
    const nextTotal = this.cumulativeAmount + amount;
    if (nextTotal > this.deposit) {
      throw new LedgerError(
        'CHANNEL_DEPLETED',
        `Channel has ${this.remaining} quarks left, cannot pay ${amount}`,
      );
    }

    this.seq += 1;
    this.cumulativeAmount = nextTotal;

    const unsigned = {
      v: 'pq-pay/voucher-v1',
      channelId: this.channelId,
      payer: this.wallet.address,
      payee: this.payeeAddress,
      seq: this.seq,
      cumulativeAmount: this.cumulativeAmount,
      tool,
      callHash: callRef !== null ? sha3Hex(canonicalBytes(callRef)) : null,
      timestamp: new Date().toISOString(),
    };
    const signature = this.wallet.sign(canonicalBytes(unsigned));
    return { ...unsigned, signature };
  }
}

/**
 * Off-chain payment channel verifier used by a tool-provider AI agent.
 * Verifies ML-DSA vouchers locally (~1ms) and keeps the highest-value voucher
 * ready for single-tx on-chain settlement.
 */
export class PaymentChannelPayee {
  /**
   * @param {{ channel: object, payeeWallet: import('./wallet.js').AgentWallet }} params
   */
  constructor({ channel, payeeWallet }) {
    if (!channel || channel.status !== 'open') {
      throw new LedgerError('CHANNEL_NOT_OPEN', 'Channel must be open on-chain');
    }
    if (channel.payee !== payeeWallet.address) {
      throw new LedgerError('CHANNEL_PARTY_MISMATCH', 'Wallet is not the payee of this channel');
    }
    this.channel = structuredClone(channel);
    this.wallet = payeeWallet;
    this.lastSeq = 0;
    this.lastCumulative = 0;
    this.latestVoucher = null;
  }

  /**
   * Accept and verify a new off-chain ML-DSA voucher.
   * Ensures strictly increasing sequence number and >= required incremental payment.
   *
   * @param {object} voucher
   * @param {number} [requiredDelta=1]
   * @returns {{ paidDelta: number, cumulativeAmount: number, seq: number, remaining: number }}
   */
  acceptVoucher(voucher, requiredDelta = 1) {
    assertQuarks(requiredDelta, { label: 'requiredDelta' });
    verifyChannelVoucher(voucher, this.channel);

    if (voucher.seq <= this.lastSeq) {
      throw new LedgerError(
        'STALE_VOUCHER',
        `Voucher seq ${voucher.seq} must be > last accepted seq ${this.lastSeq}`,
      );
    }
    const delta = voucher.cumulativeAmount - this.lastCumulative;
    if (delta < requiredDelta) {
      throw new LedgerError(
        'UNDERPAID_VOUCHER',
        `Expected at least ${requiredDelta} quarks, got ${delta}`,
      );
    }

    this.lastSeq = voucher.seq;
    this.lastCumulative = voucher.cumulativeAmount;
    this.latestVoucher = voucher;

    return {
      paidDelta: delta,
      cumulativeAmount: this.lastCumulative,
      seq: this.lastSeq,
      remaining: this.channel.deposit - this.lastCumulative,
    };
  }

  /**
   * Build an ML-DSA signed `channel_close` transaction to settle the latest voucher on-chain.
   *
   * @param {{ nonce: number, fee?: number }} params
   * @returns {object}
   */
  buildSettlementTx({ nonce, fee = 10 }) {
    if (!this.latestVoucher) {
      throw new LedgerError('NO_VOUCHER', 'No voucher accepted yet to settle');
    }
    return createSignedTx({
      wallet: this.wallet,
      type: TX_TYPES.CHANNEL_CLOSE,
      nonce,
      fee,
      data: {
        channelId: this.channel.channelId,
        voucher: this.latestVoucher,
      },
      memo: `settle:${this.lastSeq}-calls`,
    });
  }
}
