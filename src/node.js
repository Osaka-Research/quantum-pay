import http from 'node:http';
import { LedgerError, formatPQP } from './crypto.js';
import { PaymentChannelPayee } from './channel.js';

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

/**
 * Create a zero-dependency HTTP JSON RPC & HTTP 402 AI Agent Payment Gateway server.
 *
 * Endpoints:
 *   GET  /status               — Chain height, difficulty, head hash, mempool count
 *   GET  /balance/:address     — Account balance (quarks + PQP) & nonce
 *   GET  /blocks               — List blocks
 *   GET  /blocks/:index        — Block by height
 *   GET  /proof/:txId          — SHA3-256 Merkle inclusion proof for a mined tx
 *   POST /tx                   — Submit an ML-DSA signed transaction to the mempool
 *   POST /mine                 — Mine pending mempool txs (`{ minerAddress }`)
 *   POST /tool/execute         — HTTP 402 Payment-Required AI tool endpoint accepting
 *                                an on-chain signed tx OR an instant off-chain channel voucher
 *
 * @param {object} params
 * @param {import('./ledger.js').PQLedger} params.ledger
 * @param {import('./wallet.js').AgentWallet} [params.providerWallet]
 * @param {Record<string, { priceQuarks: number, handler: (args: any) => any }>} [params.tools]
 * @returns {http.Server}
 */
export function createNodeServer({ ledger, providerWallet = null, tools = {} }) {
  /** @type {Map<string, PaymentChannelPayee>} */
  const activeReceivers = new Map();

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
        const body = await readJsonBody(req);
        const minerAddress = body.minerAddress ?? providerWallet?.address;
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
          // HTTP 402 Payment Required quote (x402-style post-quantum challenge)
          return sendJson(
            res,
            402,
            {
              error: 'PAYMENT_REQUIRED',
              tool: toolName,
              priceQuarks: toolSpec.priceQuarks,
              priceFormatted: formatPQP(toolSpec.priceQuarks),
              payTo: providerWallet.address,
              accepts: ['channel_voucher', 'signed_tx'],
              header: 'X-PQ-Payment (base64url JSON)',
            },
            { 'x-pq-pay-to': providerWallet.address, 'x-pq-price-quarks': String(toolSpec.priceQuarks) },
          );
        }

        let payment;
        try {
          payment = JSON.parse(Buffer.from(paymentHeader, 'base64url').toString('utf8'));
        } catch {
          throw new LedgerError('INVALID_PAYMENT_HEADER', 'X-PQ-Payment must be base64url JSON');
        }

        let receipt;
        if (payment.v === 'pq-pay/voucher-v1') {
          const channel = ledger.channels.get(payment.channelId);
          if (!channel || channel.status !== 'open') {
            throw new LedgerError('CHANNEL_NOT_OPEN', `Channel ${payment.channelId} is not open`);
          }
          let receiver = activeReceivers.get(payment.channelId);
          if (!receiver) {
            receiver = new PaymentChannelPayee({ channel, payeeWallet: providerWallet });
            activeReceivers.set(payment.channelId, receiver);
          }
          const accepted = receiver.acceptVoucher(payment, toolSpec.priceQuarks);
          receipt = { mode: 'channel_voucher', channelId: payment.channelId, ...accepted };
        } else if (payment.v === 'pq-pay/tx-v1') {
          if (payment.to !== providerWallet.address || payment.amount < toolSpec.priceQuarks) {
            throw new LedgerError(
              'INSUFFICIENT_PAYMENT',
              `Signed tx must pay at least ${toolSpec.priceQuarks} quarks to ${providerWallet.address}`,
            );
          }
          ledger.submitTransaction(payment);
          receipt = { mode: 'signed_tx', txId: payment.txId, amount: payment.amount };
        } else {
          throw new LedgerError('UNSUPPORTED_PAYMENT', 'Unsupported X-PQ-Payment payload');
        }

        const result = await toolSpec.handler(body.args ?? {});
        return sendJson(res, 200, { ok: true, tool: toolName, receipt, result });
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
