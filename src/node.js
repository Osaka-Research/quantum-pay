import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { LedgerError, canonicalBytes, formatPQP, sha3Hex } from './crypto.js';
import { PaymentChannelPayee } from './channel.js';
import { TX_TYPES, verifyTxPaymentClaim } from './transaction.js';

function sendJson(res, status, data, headers = {}) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    ...headers,
  });
  res.end(body);
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 1024 * 1024) {
      throw new LedgerError('PAYLOAD_TOO_LARGE', 'Request body exceeds 1 MiB');
    }
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new LedgerError('INVALID_JSON', 'Request body must be valid JSON');
  }
}

function constantTimeTokenMatch(expected, actual) {
  if (typeof expected !== 'string' || typeof actual !== 'string') return false;
  const a = crypto.createHash('sha256').update(expected).digest();
  const b = crypto.createHash('sha256').update(actual).digest();
  return crypto.timingSafeEqual(a, b);
}

function writeJsonAtomic(filePath, data, { mode } = {}) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmpPath = `${resolved}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const options = mode !== undefined ? { encoding: 'utf8', mode } : { encoding: 'utf8' };
  fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, options);
  if (mode !== undefined) {
    fs.chmodSync(tmpPath, mode);
  }
  fs.renameSync(tmpPath, resolved);
  if (mode !== undefined) {
    fs.chmodSync(resolved, mode);
  }
}

/**
 * Create a zero-dependency HTTP JSON RPC & HTTP 402 AI Agent Payment Gateway server.
 *
 * Security controls:
 *   - `POST /mine` is disabled by default unless `adminToken` is configured, requires
 *     `Authorization: Bearer <adminToken>`, locks mining rewards to `providerWallet`
 *     unless `allowCustomMinerAddress: true` is set, and persists `chainPath` atomically
 *     before returning success.
 *   - `POST /tx` persists `chainPath` atomically before acknowledging admission.
 *   - `POST /tool/execute` accepts either:
 *       1) Instant off-chain ML-DSA `pq-pay/voucher-v1`: must match requested `tool`,
 *          match `callHash === sha3Hex(canonicalBytes(args))`, and the channel must have
 *          at least `minChannelSafetyBlocks` remaining before `expiresAtBlock`.
 *       2) Payer-signed `pq-pay/tx-claim-v1`: proves via ML-DSA signature that the caller
 *          controls `confirmedTx.from` of an already-mined `transfer` tx paying >= price
 *          to `providerWallet`, binds `tool`, `argsHash`, and single-use `invoiceId`
 *          (when issued via HTTP 402), and rejects replayed txIds.
 *   - Two-phase validate -> execute -> commit so failed tool handlers never consume payments.
 *   - Durable `statePath` (`0600`) persists channel voucher sequences, consumed txIds, and
 *     active single-use invoices across restarts.
 *
 * @param {object} params
 * @param {import('./ledger.js').PQLedger} params.ledger
 * @param {import('./wallet.js').AgentWallet} [params.providerWallet]
 * @param {Record<string, { priceQuarks: number, handler: (args: any) => any }>} [params.tools]
 * @param {string | null} [params.adminToken]
 * @param {boolean} [params.allowCustomMinerAddress=false]
 * @param {string | null} [params.chainPath]
 * @param {string | null} [params.statePath]
 * @param {number} [params.minChannelSafetyBlocks=2]
 * @param {number} [params.invoiceTtlMs=600000]
 * @returns {http.Server}
 */
export function createNodeServer({
  ledger,
  providerWallet = null,
  tools = {},
  adminToken = null,
  allowCustomMinerAddress = false,
  chainPath = null,
  statePath = null,
  minChannelSafetyBlocks = 2,
  invoiceTtlMs = 10 * 60 * 1000,
}) {
  /** @type {Map<string, PaymentChannelPayee>} */
  const activeReceivers = new Map();
  /** @type {Set<string>} */
  const consumedTxIds = new Set();
  /** @type {Map<string, { invoiceId: string, tool: string, argsHash: string, priceQuarks: number, payTo: string, expiresAt: number }>} */
  const activeInvoices = new Map();
  /** @type {Set<string>} */
  const inFlightKeys = new Set();

  // Restore persisted channel voucher sequences, consumed txIds, and open invoices on startup
  if (statePath && fs.existsSync(statePath)) {
    const saved = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    if (saved?.v === 'pq-pay/node-state-v1') {
      for (const txId of saved.consumedTxIds ?? []) {
        if (typeof txId === 'string') consumedTxIds.add(txId);
      }
      const now = Date.now();
      for (const inv of Object.values(saved.invoices ?? {})) {
        if (inv && typeof inv.invoiceId === 'string' && inv.expiresAt > now) {
          activeInvoices.set(inv.invoiceId, inv);
        }
      }
      if (providerWallet && saved.channels && typeof saved.channels === 'object') {
        for (const [channelId, chState] of Object.entries(saved.channels)) {
          const channel = ledger.channels.get(channelId);
          if (channel && channel.status === 'open' && channel.payee === providerWallet.address) {
            activeReceivers.set(
              channelId,
              PaymentChannelPayee.fromState(chState, { channel, payeeWallet: providerWallet }),
            );
          }
        }
      }
    }
  }

  function persistChain() {
    if (!chainPath) return;
    writeJsonAtomic(chainPath, ledger.toJSON());
  }

  function pruneExpiredInvoices() {
    const now = Date.now();
    for (const [id, inv] of activeInvoices) {
      if (inv.expiresAt <= now) activeInvoices.delete(id);
    }
  }

  function persistState() {
    if (!statePath) return;
    pruneExpiredInvoices();
    const channels = {};
    for (const [channelId, receiver] of activeReceivers.entries()) {
      channels[channelId] = receiver.exportState();
    }
    writeJsonAtomic(
      statePath,
      {
        v: 'pq-pay/node-state-v1',
        channels,
        consumedTxIds: [...consumedTxIds],
        invoices: Object.fromEntries(activeInvoices),
      },
      { mode: 0o600 },
    );
  }

  const defaultTools = {
    'ai.summarize': {
      priceQuarks: 5_000, // 0.005 PQP
      handler: (args) => ({
        summary: `Summary of ${String(args?.text ?? '').slice(0, 60)}`,
        tokens: String(args?.text ?? '').split(/\s+/).filter(Boolean).length,
      }),
    },
    'data.price': {
      priceQuarks: 1_000, // 0.001 PQP
      handler: (args) => ({
        symbol: String(args?.symbol ?? 'PQP').toUpperCase(),
        priceUsd: 1.0,
        verifiedAt: new Date().toISOString(),
      }),
    },
    ...tools,
  };

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const method = req.method ?? 'GET';
      const pathname = url.pathname;

      if (method === 'GET' && pathname === '/status') {
        const latest = ledger.getLatestBlock();
        return sendJson(res, 200, {
          currency: 'PQP',
          height: ledger.getHeight(),
          latestHash: latest.hash,
          difficulty: ledger.difficulty,
          blockRewardQuarks: ledger.blockReward,
          mempoolSize: ledger.mempool.length,
          openEscrows: [...ledger.escrows.values()].filter((e) => e.status === 'locked').length,
          openChannels: [...ledger.channels.values()].filter((c) => c.status === 'open').length,
          providerAddress: providerWallet?.address ?? null,
          miningEnabled: Boolean(adminToken),
        });
      }

      if (method === 'GET' && pathname.startsWith('/balance/')) {
        const address = decodeURIComponent(pathname.slice('/balance/'.length));
        const quarks = ledger.getBalance(address);
        return sendJson(res, 200, {
          address,
          quarks,
          formatted: formatPQP(quarks),
          nonce: ledger.getNonce(address),
          pendingNonce: ledger.getPendingNonce(address),
        });
      }

      if (method === 'GET' && pathname === '/blocks') {
        return sendJson(res, 200, { height: ledger.getHeight(), blocks: ledger.chain });
      }

      if (method === 'GET' && pathname.startsWith('/blocks/')) {
        const idx = Number(pathname.slice('/blocks/'.length));
        if (!Number.isSafeInteger(idx) || idx < 0 || idx >= ledger.chain.length) {
          return sendJson(res, 404, { error: 'BLOCK_NOT_FOUND', message: `No block at index ${idx}` });
        }
        return sendJson(res, 200, ledger.chain[idx]);
      }

      if (method === 'GET' && pathname.startsWith('/proof/')) {
        const txId = decodeURIComponent(pathname.slice('/proof/'.length));
        const proof = ledger.getMerkleProof(txId);
        return sendJson(res, 200, proof);
      }

      if (method === 'POST' && pathname === '/tx') {
        const body = await readJsonBody(req);
        const tx = ledger.submitTransaction(body);
        persistChain();
        return sendJson(res, 202, { accepted: true, txId: tx.txId, mempoolSize: ledger.mempool.length });
      }

      if (method === 'POST' && pathname === '/mine') {
        if (!adminToken) {
          return sendJson(res, 403, {
            error: 'MINING_DISABLED',
            message: 'POST /mine is disabled unless adminToken is configured on the node',
          });
        }
        const authHeader = req.headers.authorization;
        const providedToken =
          typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
            ? authHeader.slice('Bearer '.length)
            : null;
        if (!providedToken || !constantTimeTokenMatch(adminToken, providedToken)) {
          return sendJson(res, 401, {
            error: 'UNAUTHORIZED',
            message: 'Valid Authorization: Bearer <adminToken> header is required to mine',
          });
        }

        const body = await readJsonBody(req);
        if (body.minerAddress && !allowCustomMinerAddress) {
          return sendJson(res, 403, {
            error: 'CUSTOM_MINER_FORBIDDEN',
            message: 'Caller-supplied minerAddress is disabled on this node',
          });
        }
        const minerAddress = allowCustomMinerAddress
          ? (body.minerAddress ?? providerWallet?.address)
          : providerWallet?.address;
        if (!minerAddress) {
          return sendJson(res, 503, {
            error: 'NO_MINER_ADDRESS',
            message: 'Node has no configured providerWallet for mining rewards',
          });
        }

        const block = ledger.mineBlock(minerAddress);
        persistChain();
        return sendJson(res, 201, {
          mined: true,
          index: block.header.index,
          hash: block.hash,
          merkleRoot: block.header.merkleRoot,
          txCount: block.transactions.length,
        });
      }

      if (method === 'POST' && pathname === '/tool/execute') {
        if (!providerWallet) {
          return sendJson(res, 503, {
            error: 'NO_PROVIDER_WALLET',
            message: 'Node has no providerWallet configured for paid tools',
          });
        }

        const body = await readJsonBody(req);
        const toolName = body.tool;
        const toolArgs = body.args ?? {};
        const toolSpec = defaultTools[toolName];
        if (!toolSpec) {
          return sendJson(res, 404, { error: 'TOOL_NOT_FOUND', message: `Unknown tool "${toolName}"` });
        }

        const requestArgsHash = sha3Hex(canonicalBytes(toolArgs));
        const paymentHeader = req.headers['x-pq-payment'];
        if (!paymentHeader || typeof paymentHeader !== 'string') {
          pruneExpiredInvoices();
          const invoiceId = crypto.randomUUID();
          const invoice = {
            invoiceId,
            tool: toolName,
            argsHash: requestArgsHash,
            priceQuarks: toolSpec.priceQuarks,
            payTo: providerWallet.address,
            expiresAt: Date.now() + invoiceTtlMs,
          };
          activeInvoices.set(invoiceId, invoice);
          persistState();

          return sendJson(
            res,
            402,
            {
              error: 'PAYMENT_REQUIRED',
              invoiceId,
              memo: `invoice:${invoiceId}`,
              tool: toolName,
              argsHash: requestArgsHash,
              priceQuarks: toolSpec.priceQuarks,
              priceFormatted: formatPQP(toolSpec.priceQuarks),
              payTo: providerWallet.address,
              expiresAt: new Date(invoice.expiresAt).toISOString(),
              accepts: ['pq-pay/voucher-v1', 'pq-pay/tx-claim-v1'],
              header: 'X-PQ-Payment (base64url JSON)',
            },
            {
              'x-pq-invoice-id': invoiceId,
              'x-pq-pay-to': providerWallet.address,
              'x-pq-price-quarks': String(toolSpec.priceQuarks),
            },
          );
        }

        let payment;
        try {
          payment = JSON.parse(Buffer.from(paymentHeader, 'base64url').toString('utf8'));
        } catch {
          throw new LedgerError('INVALID_PAYMENT_HEADER', 'X-PQ-Payment must be base64url JSON');
        }

        // Phase 1: Validate payment WITHOUT consuming it yet
        let lockKey = null;
        let commitPayment = null;

        if (payment.v === 'pq-pay/voucher-v1') {
          const channel = ledger.channels.get(payment.channelId);
          if (!channel || channel.status !== 'open') {
            throw new LedgerError('CHANNEL_NOT_OPEN', `Channel ${payment.channelId} is not open`);
          }
          // Reject expired or near-expiry channels so payer cannot race a timeout refund
          const currentHeight = ledger.getHeight();
          if (currentHeight + minChannelSafetyBlocks >= channel.expiresAtBlock) {
            throw new LedgerError(
              'CHANNEL_EXPIRING_OR_EXPIRED',
              `Channel ${payment.channelId} expires at block ${channel.expiresAtBlock} (current height ${currentHeight}, safety window ${minChannelSafetyBlocks} blocks)`,
            );
          }
          // Bind signed voucher fields strictly to this tool & request arguments
          if (payment.tool !== toolName) {
            throw new LedgerError(
              'VOUCHER_TOOL_MISMATCH',
              `Voucher signed for tool "${payment.tool}", not "${toolName}"`,
            );
          }
          if (payment.callHash !== requestArgsHash) {
            throw new LedgerError(
              'VOUCHER_ARGS_MISMATCH',
              'Voucher callHash must match SHA3-256 of canonical tool arguments',
            );
          }

          lockKey = `channel:${payment.channelId}`;
          if (inFlightKeys.has(lockKey)) {
            return sendJson(res, 409, {
              error: 'PAYMENT_IN_FLIGHT',
              message: `Another paid request is currently executing on channel ${payment.channelId}`,
            });
          }

          let receiver = activeReceivers.get(payment.channelId);
          if (!receiver) {
            receiver = new PaymentChannelPayee({ channel, payeeWallet: providerWallet });
          }

          receiver.validateVoucher(payment, toolSpec.priceQuarks);

          commitPayment = () => {
            const accepted = receiver.commitVoucher(payment, toolSpec.priceQuarks);
            activeReceivers.set(payment.channelId, receiver);
            persistState();
            return { mode: 'channel_voucher', channelId: payment.channelId, ...accepted };
          };
        } else if (payment.v === 'pq-pay/tx-claim-v1') {
          pruneExpiredInvoices();
          const txId = payment.txId;
          if (typeof txId !== 'string' || txId.length === 0) {
            throw new LedgerError('INVALID_CLAIM', 'Payment claim is missing txId');
          }
          if (consumedTxIds.has(txId)) {
            throw new LedgerError(
              'PAYMENT_ALREADY_USED',
              `Transaction ${txId} was already redeemed for a previous tool execution`,
            );
          }

          // Require single-use invoice issued by this gateway
          const invoiceId = payment.invoiceId;
          const invoice = typeof invoiceId === 'string' ? activeInvoices.get(invoiceId) : null;
          if (!invoice) {
            throw new LedgerError(
              'INVALID_INVOICE',
              'Direct transfer redemption requires a valid, unexpired single-use invoiceId from HTTP 402',
            );
          }
          if (invoice.tool !== toolName || invoice.argsHash !== requestArgsHash) {
            throw new LedgerError(
              'INVOICE_MISMATCH',
              'Invoice does not match requested tool or arguments',
            );
          }

          const loc = ledger.txIndex.get(txId);
          if (!loc) {
            return sendJson(res, 402, {
              error: 'PAYMENT_UNCONFIRMED',
              message: `Transaction ${txId} is not confirmed on-chain yet. Mine/confirm it first or use an instant channel_voucher.`,
            });
          }

          const confirmedTx = ledger.chain[loc.blockIndex].transactions[loc.txIndex];
          if (confirmedTx.type !== TX_TYPES.TRANSFER) {
            throw new LedgerError(
              'INVALID_PAYMENT_TYPE',
              `Confirmed transaction ${txId} has type "${confirmedTx.type}", expected "${TX_TYPES.TRANSFER}"`,
            );
          }
          if (confirmedTx.to !== providerWallet.address || confirmedTx.amount < invoice.priceQuarks) {
            throw new LedgerError(
              'INSUFFICIENT_PAYMENT',
              `Confirmed transfer must pay at least ${invoice.priceQuarks} quarks to ${providerWallet.address}`,
            );
          }
          if (confirmedTx.memo !== `invoice:${invoiceId}`) {
            throw new LedgerError(
              'INVOICE_MEMO_MISMATCH',
              `Confirmed transfer memo must equal "invoice:${invoiceId}"`,
            );
          }

          // Cryptographically verify that the caller controls confirmedTx.from and signed this request
          verifyTxPaymentClaim({
            claim: payment,
            confirmedTx,
            expectedPayee: providerWallet.address,
            expectedTool: toolName,
            expectedArgs: toolArgs,
          });

          lockKey = `tx:${txId}`;
          if (inFlightKeys.has(lockKey)) {
            return sendJson(res, 409, {
              error: 'PAYMENT_IN_FLIGHT',
              message: `Transaction ${txId} is already being redeemed by an in-flight request`,
            });
          }

          commitPayment = () => {
            consumedTxIds.add(txId);
            activeInvoices.delete(invoiceId);
            persistState();
            return {
              mode: 'confirmed_transfer_claim',
              txId,
              invoiceId,
              blockIndex: loc.blockIndex,
              amount: confirmedTx.amount,
            };
          };
        } else if (payment.v === 'pq-pay/tx-v1') {
          throw new LedgerError(
            'UNSIGNED_CLAIM_REJECTED',
            'Raw transactions cannot redeem a tool call directly; send a payer-signed pq-pay/tx-claim-v1 bound to an HTTP 402 invoiceId.',
          );
        } else {
          throw new LedgerError('UNSUPPORTED_PAYMENT', 'Unsupported X-PQ-Payment payload');
        }

        // Phase 2: Execute tool handler; ONLY commit payment if handler succeeds
        inFlightKeys.add(lockKey);
        try {
          let result;
          try {
            result = await toolSpec.handler(toolArgs);
          } catch (handlerErr) {
            return sendJson(res, 500, {
              error: 'TOOL_EXECUTION_FAILED',
              message: handlerErr?.message ?? 'Tool handler threw an error',
              paymentConsumed: false,
            });
          }

          const receipt = commitPayment();
          return sendJson(res, 200, { ok: true, tool: toolName, receipt, result });
        } finally {
          inFlightKeys.delete(lockKey);
        }
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `No route for ${method} ${pathname}` });
    } catch (err) {
      const status = err instanceof LedgerError ? 400 : 500;
      return sendJson(res, status, {
        error: err.code ?? 'INTERNAL_ERROR',
        message: err.message,
      });
    }
  });
}
