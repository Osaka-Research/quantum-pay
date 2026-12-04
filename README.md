# quantum-pay

**Zero-dependency Post-Quantum Micropayment Cryptocurrency (`PQP`) for AI Agents.**

**Website & Interactive Simulator:** https://osaka-research.github.io/quantum-pay/

```bash
npx quantum-pay demo
```

> Requires **Node.js >= 24.0.0** (uses native OpenSSL 3.5+ NIST **ML-DSA / FIPS 204** signatures and **SHA3-256 / FIPS 202** Merkle trees, with **0 external dependencies**).

### Quick Install & Direct CLI

```bash
# Generate an encrypted ML-DSA-65 AI agent wallet (0600 permissions, pq1... address)
npx quantum-pay wallet --label planner --passphrase "your-secret-passphrase"

# Start a persistent HTTP 402 AI Agent Payment Node (requires saved --provider wallet)
npx quantum-pay node --port 8402 --chain ./chain.json --provider ./planner.wallet.json --passphrase "your-secret-passphrase"

# Or install as a dependency
npm install quantum-pay
```

## Why a Post-Quantum Currency for AI Agents?

Classical blockchains rely on ECDSA/Ed25519 signatures (vulnerable to quantum Shor's algorithm) and aren't designed for sub-cent, sub-millisecond machine-to-machine tool payments.

`quantum-pay` (`PQP`, `1 PQP = 1,000,000 quarks`) is built specifically for autonomous AI agent economies:

1. **Quantum-Safe Agent Wallets (`pq1...`)**
   - Backed by NIST **ML-DSA** (`L1` ML-DSA-44, `L3` ML-DSA-65 default, `L5` ML-DSA-87).
   - Checksummed `pq1<hex>` addresses with `scrypt` + `AES-256-GCM` passphrase-encrypted wallet storage.
2. **SHA3-256 Merkle Settlement Chain**
   - Every transaction is signed with ML-DSA, validated against strict nonces & balances, and committed into SHA3-256 Proof-of-Work blocks with domain-separated Merkle inclusion proofs.
3. **Conditional Task Escrows (Pay-on-Verified-Output / HTLC)**
   - A planner agent locks `PQP` against a `taskHash` + optional SHA3-256 hashlock (`secretHash`) until `expiresAtBlock`.
   - Before expiry, funds release atomically when the payer approves the result or the worker reveals the valid preimage. Once expired (`block >= expiresAtBlock`), claims are blocked and the payer can reclaim locked funds via `escrow_refund`.
4. **Instant Off-Chain Micropayment Channels**
   - Agents open a channel once on-chain, then stream hundreds of ML-DSA signed per-tool-call vouchers off-chain (~1–2 ms per call, 0 block wait) and settle the net total in a single on-chain transaction.
5. **HTTP 402 (`Payment Required`) AI Tool Gateway Node**
   - Built-in zero-dependency HTTP JSON RPC & x402-style paywall server that quotes tool prices in `PQP` and executes paid agent tools upon receiving a valid `X-PQ-Payment` ML-DSA signed tx or channel voucher.

## JavaScript / TypeScript API

```js
import {
  AgentWallet,
  PQLedger,
  PaymentChannelPayee,
  PaymentChannelPayer,
  TX_TYPES,
  createSignedTx,
  formatPQP,
  toQuarks,
  verifyMerkleProof,
} from 'quantum-pay';

// 1. Create post-quantum ML-DSA-65 wallets
const planner = AgentWallet.generate({ label: 'planner', level: 'L3' });
const toolAgent = AgentWallet.generate({ label: 'tool-provider', level: 'L3' });

// 2. Start ledger & mine a block
const ledger = new PQLedger({ difficulty: 2 });
ledger.mineBlock(planner.address);

// 3. Open an instant micropayment channel (deposit 1.0 PQP)
const openTx = createSignedTx({
  wallet: planner,
  type: TX_TYPES.CHANNEL_OPEN,
  nonce: ledger.getPendingNonce(planner.address),
  to: toolAgent.address,
  amount: toQuarks(1.0),
  data: { expiresAtBlock: ledger.getHeight() + 20 },
});
ledger.submitTransaction(openTx);
ledger.mineBlock(planner.address);

// 4. Stream instant off-chain ML-DSA vouchers per tool call
const payer = new PaymentChannelPayer({
  channelId: openTx.txId,
  payerWallet: planner,
  payeeAddress: toolAgent.address,
  deposit: toQuarks(1.0),
});
const payee = new PaymentChannelPayee({
  channel: ledger.channels.get(openTx.txId),
  payeeWallet: toolAgent,
});

const v1 = payer.issueVoucher({ amount: toQuarks(0.005), tool: 'ai.summarize' });
payee.acceptVoucher(v1, toQuarks(0.005));

// 5. Settle net channel balance in 1 on-chain tx & verify Merkle proof
const closeTx = payee.buildSettlementTx({ nonce: 0, fee: 0 });
ledger.submitTransaction(closeTx);
ledger.mineBlock(planner.address);

console.log('Provider earned:', formatPQP(ledger.getBalance(toolAgent.address)));
console.log('Merkle proof valid:', verifyMerkleProof(ledger.getMerkleProof(closeTx.txId)));
```

## HTTP 402 Node Endpoints

Start the server:

```bash
npx quantum-pay node --port 8402
```

| Endpoint | Method | Description |
| --- | --- | --- |
| `/status` | `GET` | Chain height, head hash, difficulty, mempool & open channels |
| `/balance/:address` | `GET` | Balance (`quarks` + formatted `PQP`) and next nonce |
| `/blocks` / `/blocks/:index` | `GET` | Inspect mined blocks |
| `/proof/:txId` | `GET` | SHA3-256 Merkle inclusion proof for a mined transaction |
| `/tx` | `POST` | Submit an ML-DSA signed transaction to mempool |
| `/mine` | `POST` | Admin-only block mining (disabled unless `--admin-token` is set; requires `Authorization: Bearer <token>`, persists `--chain` atomically before responding) |
| `/tool/execute` | `POST` | HTTP 402 paywalled AI tool endpoint (`X-PQ-Payment`: tool/args-bound `pq-pay/voucher-v1` or payer-signed `pq-pay/tx-claim-v1` bound to a single-use HTTP 402 `invoiceId`) |

## Cryptographic Specification

| Component | Algorithm | Standard |
| --- | --- | --- |
| Transaction & Voucher Signatures | `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` | NIST FIPS 204 |
| Block Hashing, PoW, TxIDs, HTLC | `SHA3-256` | NIST FIPS 202 |
| Merkle Tree | Domain-separated `SHA3-256` (`leaf:` / `node:`) | — |
| Address Checksum | `pq1` + 40 hex + 4-hex `SHA3-256` checksum | — |
| Wallet Encryption at Rest | `scrypt` + `AES-256-GCM` | RFC 7914 / SP 800-38D |

## Local Development

```bash
git clone https://github.com/Osaka-Research/quantum-pay.git
cd quantum-pay
npm test
npm run demo
```

## License

MIT
