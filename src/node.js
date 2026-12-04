import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { LedgerError, canonicalBytes, formatPQP, sha3Hex } from './crypto.js';
import { PaymentChannelPayee } from './channel.js';
import { TX_TYPES, verifyTxPaymentClaim } from './transaction.js';
import { acquireFileLock, assertDistinctPaths, writeJsonAtomic } from './storage.js';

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

function constantTimeEqual(expected, actual) {
  if (typeof expected !== 'string' || typeof actual !== 'string') return false;
  const a = crypto.createHash('sha256').update(expected).digest();
  const b = crypto.createHash('sha256').update(actual).digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Derive a deterministic per-provider HMAC key for stateless HTTP 402 invoices
 * so unpaid quotes require ZERO memory and ZERO disk writes while remaining
 * verifiable across server restarts.
 */
function deriveInvoiceKey(providerWallet, explicitSecret) {
  if (explicitSecret) {
    return crypto.createHash('sha256').update(explicitSecret).digest();
  }
  if (!providerWallet) {
    return crypto.randomBytes(32);
  }
  const privDer = providerWallet.privateKey.export({ type: 'pkcs8', format: 'der' });
  try {
    return crypto
      .createHash('sha256')
      .update(Buffer.concat([privDer, Buffer.from('|pq-pay/invoice-hmac-v1', 'utf8')]))
      .digest();
  } finally {
    privDer.fill(0);
  }
}

function signInvoice(invoiceBody, invoiceKey) {
  const mac = crypto
    .createHmac('sha256', invoiceKey)
    .update(canonicalBytes(invoiceBody))
    .digest('base64url');
  return { ...invoiceBody, mac };
}

function verifyInvoice(invoice, invoiceKey) {
  if (!invoice || invoice.v !== 'pq-pay/invoice-v1' || typeof invoice.mac !== 'string') {
    throw new LedgerError('INVALID_INVOICE', 'Malformed or missing signed invoice');
  }
  const { mac, ...body } = invoice;
  const expectedMac = crypto
    .createHmac('sha256', invoiceKey)
    .update(canonicalBytes(body))
    .digest('base64url');
  if (!constantTimeEqual(expectedMac, mac)) {
    throw new LedgerError('INVALID_INVOICE', 'Invoice HMAC verification failed');
  }
  return body;
}

/**
 * Create a zero-dependency HTTP JSON RPC & HTTP 402 AI Agent Payment Gateway server.
 *
 * Security controls:
 *   - Rejects conflicting storage paths (`chainPath`, `statePath`, `providerPath`) and
 *     rejects unexpected JSON formats in an existing `statePath` before serving requests.
 *   - Holds exclusive advisory file locks on `chainPath` and `statePath` for the lifetime
 *     of the server (released on `server.close()`), preventing concurrent CLI overwrites.
 *   - `POST /mine` requires constant-time `Authorization: Bearer <adminToken>` (disabled by
 *     default), forbids custom `minerAddress` unless opted in, and persists `chainPath`
 *     atomically before returning.
 *   - HTTP 402 issues **stateless HMAC-signed invoices** (zero memory & zero disk writes on
 *     unpaid traffic). Paid-in-time transfers remain redeemable even after `invoice.expiresAt`
 *     as long as the confirming block timestamp is `<= invoice.expiresAt`.
 *   - Channel vouchers enforce expiry safety margin (`minChannelSafetyBlocks`), strict
 *     `tool` & `callHash` binding, two-phase validate -> execute -> commit (failed tools
 *     never consume payment), and durable `0600` state persistence.
 *
 * @param {object} params
 * @param {import('./ledger.js').PQLedger} params.ledger
 * @param {import('./wallet.js').AgentWallet} [params.providerWallet]
 * @param {Record<string, { priceQuarks: number, handler: (args: any) => any }>} [params.tools]
 * @param {string | null} [params.adminToken]
 * @param {boolean} [params.allowCustomMinerAddress=false]
 * @param {string | null} [params.chainPath]
 * @param {string | null} [params.statePath]
 * @param {string | null} [params.providerPath]
 * @param {string | null} [params.invoiceSecret]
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
  providerPath = null,
  invoiceSecret = null,
  minChannelSafetyBlocks = 2,
  invoiceTtlMs = 10 * 60 * 1000,
}) {
  // Reject overlapping paths before reading or writing any files
  assertDistinctPaths([
    { name: 'chainPath', filePath: chainPath },
    { name: 'statePath', filePath: statePath },
    { name: 'providerPath', filePath: providerPath },
  ]);

  /** @type {Array<() => void>} */
  const lockReleasers = [];
  const releaseAllLocks = () => {
    while (lockReleasers.length > 0) {
      const rel = lockReleasers.pop();
      rel?.();
    }
  };

  /** @type {Map<string, PaymentChannelPayee>} */
  const activeReceivers = new Map();
  /** @type {Set<string>} */
  const consumedTxIds = new Set();
  /** @type {Set<string>} */
  const consumedInvoiceIds = new Set();
  /** @type {Set<string>} */
  const inFlightKeys = new Set();

  try {
    if (chainPath) lockReleasers.push(acquireFileLock(chainPath));
    if (statePath) lockReleasers.push(acquireFileLock(statePath));

    // Strictly validate existing statePath BEFORE serving requests (never silently clobber another file!)
    if (statePath && fs.existsSync(statePath)) {
      let saved;
      try {
        saved = JSON.parse(fs.readFileSync(statePath, 'utf8'));
      } catch {
        throw new LedgerError(
          'INVALID_STATE_FILE',
          `Existing state file "${statePath}" is not valid JSON; refusing to overwrite`,
        );
      }
      if (!saved || saved.v !== 'pq-pay/node-state-v1') {
        throw new LedgerError(
          'INVALID_STATE_FILE',
          `Existing file "${statePath}" has unexpected format (v=${saved?.v ?? 'none'}); refusing to overwrite`,
        );
      }
      for (const txId of saved.consumedTxIds ?? []) {
        if (typeof txId === 'string') consumedTxIds.add(txId);
      }
      for (const invId of saved.consumedInvoiceIds ?? []) {
        if (typeof invId === 'string') consumedInvoiceIds.add(invId);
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
  } catch (err) {
    releaseAllLocks();
    throw err;
  }

  const invoiceKey = deriveInvoiceKey(providerWallet, invoiceSecret);

  function persistChain() {
    if (!chainPath) return;
    writeJsonAtomic(chainPath, ledger.toJSON());
  }

  function persistState() {
    if (!statePath) return;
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
        consumedInvoiceIds: [...consumedInvoiceIds],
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

  const server = http.createServer(async (req, res) => {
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
        if (!providedToken || !constantTimeEqual(adminToken, providedToken)) {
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
          // Stateless HMAC-signed invoice: O(1) CPU, 0 memory, 0 disk writes on unpaid traffic
          const now = Date.now();
          const invoiceId = crypto.randomUUID();
          const invoice = signInvoice(
            {
              v: 'pq-pay/invoice-v1',
              invoiceId,
              tool: toolName,
              argsHash: requestArgsHash,
              priceQuarks: toolSpec.priceQuarks,
              payTo: providerWallet.address,
              issuedAt: new Date(now).toISOString(),
              expiresAt: new Date(now + invoiceTtlMs).toISOString(),
            },
            invoiceKey,
          );

          return sendJson(
            res,
            402,
            {
              error: 'PAYMENT_REQUIRED',
              invoiceId,
              invoice,
              memo: `invoice:${invoiceId}`,
              tool: toolName,
              argsHash: requestArgsHash,
              priceQuarks: toolSpec.priceQuarks,
              priceFormatted: formatPQP(toolSpec.priceQuarks),
              payTo: providerWallet.address,
              expiresAt: invoice.expiresAt,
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
          const currentHeight = ledger.getHeight();
          if (currentHeight + minChannelSafetyBlocks >= channel.expiresAtBlock) {
            throw new LedgerError(
              'CHANNEL_EXPIRING_OR_EXPIRED',
              `Channel ${payment.channelId} expires at block ${channel.expiresAtBlock} (current height ${currentHeight}, safety window ${minChannelSafetyBlocks} blocks)`,
            );
          }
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

          // Verify stateless HMAC-signed invoice from HTTP 402
          const verifiedInvoice = verifyInvoice(payment.invoice, invoiceKey);
          const invoiceId = verifiedInvoice.invoiceId;
          if (payment.invoiceId !== invoiceId) {
            throw new LedgerError('INVOICE_MISMATCH', 'Claim invoiceId does not match signed invoice');
          }
          if (consumedInvoiceIds.has(invoiceId)) {
            throw new LedgerError(
              'INVOICE_ALREADY_USED',
              `Invoice ${invoiceId} was already redeemed`,
            );
          }
          if (
            verifiedInvoice.payTo !== providerWallet.address ||
            verifiedInvoice.tool !== toolName ||
            verifiedInvoice.argsHash !== requestArgsHash
          ) {
            throw new LedgerError(
              'INVOICE_MISMATCH',
              'Signed invoice does not match requested tool, arguments, or provider',
            );
          }

          const loc = ledger.txIndex.get(txId);
          if (!loc) {
            // If unconfirmed and invoice already expired, reject clearly
            if (Date.now() > Date.parse(verifiedInvoice.expiresAt)) {
              throw new LedgerError('INVOICE_EXPIRED', `Invoice ${invoiceId} expired before confirmation`);
            }
            return sendJson(res, 402, {
              error: 'PAYMENT_UNCONFIRMED',
              message: `Transaction ${txId} is not confirmed on-chain yet. Mine/confirm it first or use an instant channel_voucher.`,
            });
          }

          const confirmedBlock = ledger.chain[loc.blockIndex];
          const confirmedTx = confirmedBlock.transactions[loc.txIndex];

          // Honor payments that confirmed on-chain BEFORE invoice.expiresAt even if redeemed later!
          const blockMs = Date.parse(confirmedBlock.header.timestamp);
          const invoiceExpiresMs = Date.parse(verifiedInvoice.expiresAt);
          if (!Number.isFinite(blockMs) || blockMs > invoiceExpiresMs) {
            throw new LedgerError(
              'INVOICE_EXPIRED',
              `Payment confirmed at ${confirmedBlock.header.timestamp}, after invoice expiry ${verifiedInvoice.expiresAt}`,
            );
          }

          if (confirmedTx.type !== TX_TYPES.TRANSFER) {
            throw new LedgerError(
              'INVALID_PAYMENT_TYPE',
              `Confirmed transaction ${txId} has type "${confirmedTx.type}", expected "${TX_TYPES.TRANSFER}"`,
            );
          }
          if (
            confirmedTx.to !== providerWallet.address ||
            confirmedTx.amount < verifiedInvoice.priceQuarks
          ) {
            throw new LedgerError(
              'INSUFFICIENT_PAYMENT',
              `Confirmed transfer must pay at least ${verifiedInvoice.priceQuarks} quarks to ${providerWallet.address}`,
            );
          }
          if (confirmedTx.memo !== `invoice:${invoiceId}`) {
            throw new LedgerError(
              'INVOICE_MEMO_MISMATCH',
              `Confirmed transfer memo must equal "invoice:${invoiceId}"`,
            );
          }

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
            consumedInvoiceIds.add(invoiceId);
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
            'Raw transactions cannot redeem a tool call directly; send a payer-signed pq-pay/tx-claim-v1 bound to an HTTP 402 invoice.',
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

  server.on('close', releaseAllLocks);
  return server;
}
