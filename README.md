# quantum-pay

**Zero-dependency post-quantum micropayment cryptocurrency (`PQP`) for AI agents — NIST ML-DSA wallets, SHA3-256 Merkle settlement, conditional task escrows, instant payment channels, and an HTTP 402 tool gateway.**

[![Node.js >=24.0.0](https://img.shields.io/badge/node-%3E%3D24.0.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![CI](https://github.com/Osaka-Research/quantum-pay/actions/workflows/ci.yml/badge.svg)](https://github.com/Osaka-Research/quantum-pay/actions/workflows/ci.yml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](./package.json)
[![License: MIT](https://img.shields.io/github/license/Osaka-Research/quantum-pay)](./LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/Osaka-Research/quantum-pay?style=social)](https://github.com/Osaka-Research/quantum-pay)

> **Interactive Browser Simulator:** [osaka-research.github.io/quantum-pay](https://osaka-research.github.io/quantum-pay/)

[Quick Start](#quick-start) · [Why quantum-pay](#why-this-exists) · [Features](#features) · [How It Works](#how-it-works) · [API & CLI Reference](#api--cli-reference) · [Configuration](#configuration)

```mermaid
flowchart LR
    P["Planner Agent<br/>(ML-DSA Wallet pq1...)"] -->|"1. Lock Escrow or Open Channel"| L["PQLedger<br/>(SHA3-256 Merkle Chain)"]
    P -->|"2. POST /tool/execute"| N["HTTP 402 Node<br/>(127.0.0.1:8402)"]
    N -->|"3. 402 + Stateless HMAC Invoice"| P
    P -->|"4. X-PQ-Payment: ML-DSA Voucher"| N
    N -->|"5. Verify & Execute Tool"| T["Paid AI Tool<br/>(ai.summarize / custom)"]
    N -->|"6. Settle Net Balance (1 Tx)"| L
```

---

## Why This Exists

Classical blockchains rely on ECDSA/Ed25519 signatures (vulnerable to quantum Shor's algorithm) and force autonomous agents to wait on block confirmations or pay high per-transaction fees for sub-cent tool calls.

`quantum-pay` (`PQP`, `1 PQP = 1,000,000 quarks`) brings NIST-standardized post-quantum cryptography and machine-to-machine payment primitives into a single zero-dependency Node.js package (`>= 24.0.0` via native OpenSSL 3.5+).

| Capability | Classical Chains (ECDSA / Ed25519) | `quantum-pay` (`PQP`) |
| --- | --- | --- |
| **Signature Algorithm** | ECDSA / Ed25519 | **NIST ML-DSA-44 / 65 / 87** (`FIPS 204`) |
| **Hash & Merkle Proofs** | SHA-256 / Keccak-256 | **SHA3-256** (`FIPS 202`) with domain separation |
| **Per-Tool-Call Latency** | Block confirmation wait | **Off-chain ML-DSA vouchers**, settled in 1 tx |
| **HTTP 402 Paywalls** | External SDK / middleware | **Built-in HTTP 402 node** with stateless HMAC invoices |
| **Task Escrows** | Custom smart contracts | **Native `escrow_lock` / `escrow_release` / `escrow_refund`** |
| **Dependencies** | External crypto & RPC packages | **0 external dependencies** (Node.js built-ins only) |

---

## Features

- **Quantum-Safe Agent Wallets (`pq1...`)**: Generates NIST **ML-DSA** keys (`L1` `ml-dsa-44`, `L3` `ml-dsa-65` default, `L5` `ml-dsa-87`) with `pq1` + 40-hex + 4-hex SHA3-256 checksummed addresses and `scrypt` + `AES-256-GCM` encrypted storage (`0600` file mode).
- **SHA3-256 Merkle Settlement Chain**: Proof-of-Work ledger (`difficulty = 2`, `10 PQP` block reward, `500` tx mempool cap by default) with strict nonce ordering and domain-separated (`leaf:` / `node:`) Merkle inclusion proofs.
- **Conditional Task Escrows (HTLC & Approval)**: Lock `PQP` against a `taskHash` and optional SHA3-256 `secretHash` until `expiresAtBlock`. Funds release atomically when the worker reveals the preimage or the payer approves; expired escrows (`block >= expiresAtBlock`) block claims and allow `escrow_refund`.
- **Instant Off-Chain Micropayment Channels**: Open a channel once on-chain (`channel_open`), stream monotonically sequenced ML-DSA vouchers (`pq-pay/voucher-v1`) off-chain with 0 block wait, and close in a single net settlement transaction (`channel_close`, payee-only close enforced by default).
- **HTTP 402 AI Tool Gateway Node**: Built-in server (`127.0.0.1:8402`) issuing stateless HMAC-signed `pq-pay/invoice-v1` quotes (zero memory and zero disk writes on unpaid traffic) and validating `X-PQ-Payment` vouchers or `pq-pay/tx-claim-v1` proofs before executing paid tools.

---

## Quick Start

Requires **Node.js >= 24.0.0** (for native OpenSSL 3.5+ ML-DSA support).

### 1. Run the End-to-End Agent Economy Demo

```bash
npx quantum-pay demo
```

This generates 3 ML-DSA-65 wallets, mines a block, executes a direct transfer with Merkle proof verification, settles a conditional HTLC task escrow, streams 5 off-chain channel tool calls, and rejects a tampered transaction.

### 2. Create an Encrypted Wallet & Start an HTTP 402 Node

```bash
# Generate an encrypted ML-DSA-65 wallet (writes planner.wallet.json with mode 0600)
npx quantum-pay wallet --label planner --passphrase "your-secret-passphrase"

# Start a persistent HTTP 402 payment node on 127.0.0.1:8402
npx quantum-pay node \
  --port 8402 \
  --chain ./chain.json \
  --provider ./planner.wallet.json \
  --passphrase "your-secret-passphrase"
```

### 3. Verify the Node Is Running

```bash
curl http://127.0.0.1:8402/status
```

Expected response:

```json
{
  "height": 1,
  "latestHash": "00...",
  "difficulty": 2,
  "mempoolSize": 0,
  "openChannels": 0
}
```

---

## How It Works

1. **Identity & Encryption**: `AgentWallet` exports SPKI DER public keys, derives a `pq1...` address via `pq-pay/addr-v1`, and encrypts private keys at rest using `scrypt` + `AES-256-GCM` unless `--insecure-plaintext` is explicitly passed.
2. **Ledger State Machine**: `PQLedger` validates ML-DSA signatures, strictly sequential per-account nonces, balances, escrows, and payment channels before mining blocks with SHA3-256 PoW and domain-separated Merkle roots.
3. **Stateless HTTP 402 Flow**: Unpaid `POST /tool/execute` calls return HTTP `402` with a deterministic HMAC-signed `pq-pay/invoice-v1` (zero state stored on disk). Callers retry with a base64url-encoded `X-PQ-Payment` header (`pq-pay/voucher-v1` bound to `tool` + `argsHash`, or `pq-pay/tx-claim-v1` bound to `invoiceId`), and the node runs two-phase validate -> execute -> commit so failed tools never consume funds.
4. **Crash-Safe Persistence**: Persistent CLI and HTTP node operations acquire advisory file locks (`acquireFileLock`) on `--chain` and `--state`, validate path distinctness (`assertDistinctPaths`), and write JSON atomically (`writeJsonAtomic`).

### Key Files

```text
bin/quantum-pay.js              CLI entrypoint (demo, wallet, mine, balance, send, validate, node)
src/wallet.js                   ML-DSA-44/65/87 wallets, pq1 addresses, scrypt + AES-256-GCM storage
src/crypto.js                   Canonical JSON, SHA3-256 helpers, quarks/PQP math, Merkle proofs
src/transaction.js              Signed transactions (transfer, escrow_*, channel_*) & tx claims
src/ledger.js                   PQLedger state machine, SHA3-256 PoW mining, voucher verification
src/channel.js                  PaymentChannelPayer & PaymentChannelPayee off-chain state
src/node.js                     HTTP JSON RPC & HTTP 402 paywall server with stateless HMAC invoices
src/storage.js                  Exclusive writes, atomic JSON persistence, and advisory file locks
examples/agent-economy-demo.js  Runnable 3-agent economy walkthrough
types/index.d.ts                TypeScript declarations for all exported APIs
```

---

## JavaScript / TypeScript SDK

Install as a dependency:

```bash
npm install quantum-pay
```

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

// 2. Initialize ledger & mine a block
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

// 4. Stream off-chain ML-DSA vouchers per tool call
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

---

## API & CLI Reference

### CLI Commands

| Command | Description |
| --- | --- |
| `quantum-pay demo` | Run the 3-agent economy walkthrough (`examples/agent-economy-demo.js`) |
| `quantum-pay wallet` | Create a `0600` ML-DSA wallet (`--label`, `--passphrase`, `--level L1\|L3\|L5`, `--out`, `--insecure-plaintext`) |
| `quantum-pay mine` | Mine a block on `--chain <chain.json>` paying rewards to `--miner <pq1...>` |
| `quantum-pay balance` | Query `quarks`, formatted `PQP`, and nonce for `--address <pq1...>` |
| `quantum-pay send` | Sign and submit a `transfer` tx (`--from`, `--to`, `--amount`, `--fee`, `--memo`, `--mine`) |
| `quantum-pay validate` | Verify PoW, Merkle roots, and ML-DSA signatures across `--chain <chain.json>` |
| `quantum-pay node` | Start the HTTP RPC & HTTP 402 gateway (`--port`, `--chain`, `--provider`, `--state`, `--admin-token`) |

### HTTP 402 Node Endpoints

| Endpoint | Method | Description |
| --- | --- | --- |
| `/status` | `GET` | Chain height, latest hash, difficulty, mempool size, and open channel count |
| `/balance/:address` | `GET` | Account balance (`quarks` + formatted `PQP`) and current nonce |
| `/blocks` | `GET` | List mined blocks |
| `/blocks/:index` | `GET` | Inspect a single block by index |
| `/proof/:txId` | `GET` | SHA3-256 Merkle inclusion proof for a mined transaction |
| `/tx` | `POST` | Submit an ML-DSA signed transaction to the mempool |
| `/mine` | `POST` | Admin-only block mining (requires `--admin-token` + `Authorization: Bearer <token>`) |
| `/tool/execute` | `POST` | HTTP 402 paywalled tool execution (`ai.summarize`, `data.price`, or custom `tools`) |

---

## Configuration

| Variable / Flag | Default | Description |
| --- | --- | --- |
| `QUANTUM_PAY_PASSPHRASE` / `--passphrase` | `undefined` | Passphrase used to encrypt/decrypt `AgentWallet` JSON files (`scrypt` + `AES-256-GCM`) |
| `QUANTUM_PAY_ADMIN_TOKEN` / `--admin-token` | `null` | Enables `POST /mine` via constant-time `Authorization: Bearer <token>` verification |
| `--port` | `8402` | TCP port bound on `127.0.0.1` by `quantum-pay node` |
| `--difficulty` | `2` | Leading hex zeros required in SHA3-256 block hashes |
| `--block-reward` | `10000000` (`10 PQP`) | Coinbase reward in quarks (`1 PQP = 1,000,000 quarks`) |
| `--payee-only-close-block` | `0` | Block height from which `channel_close` is restricted to the channel payee |

### Cryptographic Specification

| Component | Algorithm | Standard |
| --- | --- | --- |
| Transaction & Voucher Signatures | `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` | NIST FIPS 204 |
| Block Hashing, PoW, TxIDs, HTLC | `SHA3-256` | NIST FIPS 202 |
| Merkle Tree | Domain-separated `SHA3-256` (`leaf:` / `node:`) | — |
| Address Checksum | `pq1` + 40 hex + 4-hex `SHA3-256` checksum | — |
| Wallet Encryption at Rest | `scrypt` + `AES-256-GCM` | RFC 7914 / NIST SP 800-38D |

---

## Local Development

```bash
git clone https://github.com/Osaka-Research/quantum-pay.git
cd quantum-pay
npm test      # Runs the 6 Node.js built-in test suites
npm run demo  # Runs the 3-agent economy walkthrough
```

## License

[MIT](./LICENSE) — Osaka Research.

If this project saved you time, consider starring the repository so other builders can find it.
