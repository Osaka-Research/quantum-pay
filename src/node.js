import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { LedgerError, formatPQP } from './crypto.js';
import { PaymentChannelPayee } from './channel.js';
import { TX_TYPES } from './transaction.js';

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

function writePrivateJsonAtomic(filePath, data) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmpPath = `${resolved}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });
  fs.chmodSync(tmpPath, 0o600);
  fs.renameSync(tmpPath, resolved);
  fs.chmodSync(resolved, 0o600);
}

/**
 * Create a zero-dependency HTTP JSON RPC & HTTP 402 AI Agent Payment Gateway server.
 *
 * Security controls:
 *   - `POST /mine` is disabled by default unless `adminToken` is configured, requires
 *     `Authorization: Bearer <adminToken>`, and locks mining rewards to `providerWallet`
 *     unless `allowCustomMinerAddress: true` is explicitly set.
 *   - `POST /tool/execute` accepts either:
 *       1) Instant off-chain ML-DSA `channel_voucher` (validated before handler execution,
 *          committed only if the tool succeeds so failed calls never burn a voucher).
 *       2) Confirmed on-chain `transfer` transaction (must be type === 'transfer', mined
 *          on-chain, paying >= priceQuarks to providerWallet, and not previously consumed).
 *   - Durable `statePath` persists accepted channel voucher sequences and consumed txIds
 *     with `0600` permissions so restarts cannot reset sequence counters or allow replays.
 *
 * @param {object} params
 * @param {import('./ledger.js').PQLedger} params.ledger
 * @param {import('./wallet.js').AgentWallet} [params.providerWallet]
 * @param {Record<string, { priceQuarks: number, handler: (args: any) => any }>} [params.tools]
 * @param {string | null} [params.adminToken]
 * @param {boolean} [params.allowCustomMinerAddress=false]
 * @param {string | null} [params.statePath]
 * @returns {http.Server}
 */
export function createNodeServer({
  ledger,
  providerWallet = null,
  tools = {},
  adminToken = null,
  allowCustomMinerAddress = false,
  statePath = null,
}) {
  /** @type {Map<string, PaymentChannelPayee>} */
  const activeReceivers = new Map();
  /** @type {Set<string>} */
  const consumedTxIds = new Set();
  /** @type {Set<string>} */
  const inFlightKeys = new Set();

  // Restore persisted channel voucher sequences & consumed txIds on startup
  if (statePath && fs.existsSync(statePath)) {
    const saved = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    if (saved?.v === 'pq-pay/node-state-v1') {
      for (const txId of saved.consumedTxIds ?? []) {
        if (typeof txId === 'string') consumedTxIds.add(txId);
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

  function persistState() {
    if (!statePath) return;
    const channels = {};
    for (const [channelId, receiver] of activeReceivers.entries()) {
      channels[channelId] = receiver.exportState();
    }
    writePrivateJsonAtomic(statePath, {
      v: 'pq-pay/node-state-v1',
      channels,
      consumedTxIds: [...consumedTxIds],
    });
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
        const toolSpec = defaultTools[toolName];
        if (!toolSpec) {
          return sendJson(res, 404, { error: 'TOOL_NOT_FOUND', message: `Unknown tool "${toolName}"` });
        }

        const paymentHeader = req.headers['x-pq-payment'];
        if (!paymentHeader || typeof paymentHeader !== 'string') {
          return sendJson(
            res,
            402,
            {
              error: 'PAYMENT_REQUIRED',
              tool: toolName,
              priceQuarks: toolSpec.priceQuarks,
              priceFormatted: formatPQP(toolSpec.priceQuarks),
              payTo: providerWallet.address,
              accepts: ['channel_voucher', 'confirmed_transfer_tx'],
              header: 'X-PQ-Payment (base64url JSON)',
            },
            {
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

          // Validate only — do NOT advance seq/cumulative until handler succeeds
          receiver.validateVoucher(payment, toolSpec.priceQuarks);

          commitPayment = () => {
            const accepted = receiver.commitVoucher(payment, toolSpec.priceQuarks);
            activeReceivers.set(payment.channelId, receiver);
            persistState();
            return { mode: 'channel_voucher', channelId: payment.channelId, ...accepted };
          };
        } else if (payment.v === 'pq-pay/tx-v1' || typeof payment.txId === 'string') {
          const txId = payment.txId;
          if (typeof txId !== 'string' || txId.length === 0) {
            throw new LedgerError('INVALID_PAYMENT', 'Payment transaction is missing txId');
          }
          if (payment.type !== undefined && payment.type !== TX_TYPES.TRANSFER) {
            throw new LedgerError(
              'INVALID_PAYMENT_TYPE',
              `Only confirmed "${TX_TYPES.TRANSFER}" transactions are accepted as tool payment, got "${payment.type}"`,
            );
          }
          if (consumedTxIds.has(txId)) {
            throw new LedgerError(
              'PAYMENT_ALREADY_USED',
              `Transaction ${txId} was already redeemed for a previous tool execution`,
            );
          }

          // Look up canonical confirmed transaction on-chain (never execute on unconfirmed mempool tx)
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
          if (confirmedTx.to !== providerWallet.address || confirmedTx.amount < toolSpec.priceQuarks) {
            throw new LedgerError(
              'INSUFFICIENT_PAYMENT',
              `Confirmed transfer must pay at least ${toolSpec.priceQuarks} quarks to ${providerWallet.address}`,
            );
          }

          lockKey = `tx:${txId}`;
          if (inFlightKeys.has(lockKey)) {
            return sendJson(res, 409, {
              error: 'PAYMENT_IN_FLIGHT',
              message: `Transaction ${txId} is already being redeemed by an in-flight request`,
            });
          }

          commitPayment = () => {
            consumedTxIds.add(txId);
            persistState();
            return {
              mode: 'confirmed_transfer_tx',
              txId,
              blockIndex: loc.blockIndex,
              amount: confirmedTx.amount,
            };
          };
        } else {
          throw new LedgerError('UNSUPPORTED_PAYMENT', 'Unsupported X-PQ-Payment payload');
        }

        // Phase 2: Execute tool handler; ONLY commit payment if handler succeeds
        inFlightKeys.add(lockKey);
        try {
          let result;
          try {
            result = await toolSpec.handler(body.args ?? {});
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
