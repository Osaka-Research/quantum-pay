import { performance } from 'node:perf_hooks';
import {
  AgentWallet,
  PQLedger,
  PaymentChannelPayee,
  PaymentChannelPayer,
  TX_TYPES,
  createSignedTx,
  formatPQP,
  sha3Hex,
  toQuarks,
  verifyMerkleProof,
} from '../src/index.js';

function ms(start) {
  return `${(performance.now() - start).toFixed(2)} ms`;
}

console.log('=== quantum-pay: Post-Quantum AI Agent Micropayment Currency (PQP) Demo ===\n');

// 1. Create NIST ML-DSA-65 (FIPS 204) wallets for 3 AI agents
let t = performance.now();
const planner = AgentWallet.generate({ label: 'planner-agent', level: 'L3' });
const toolAgent = AgentWallet.generate({ label: 'tool-provider-agent', level: 'L3' });
const worker = AgentWallet.generate({ label: 'research-worker-agent', level: 'L3' });
console.log(`1. Generated 3 ML-DSA-65 AI Agent Wallets in ${ms(t)}`);
console.log(`   Planner  : ${planner.address}`);
console.log(`   Provider : ${toolAgent.address}`);
console.log(`   Worker   : ${worker.address}`);

// 2. Initialize Post-Quantum Ledger & mine Block 1 to fund Planner Agent
const ledger = new PQLedger({ difficulty: 2 });
t = performance.now();
const b1 = ledger.mineBlock(planner.address);
console.log(`\n2. Mined Block #${b1.header.index} (SHA3-256 PoW) in ${ms(t)}`);
console.log(`   Hash    : ${b1.hash}`);
console.log(`   Planner : ${formatPQP(ledger.getBalance(planner.address))}`);

// 3. Direct ML-DSA signed micropayment + SHA3-256 Merkle inclusion proof
const directTx = createSignedTx({
  wallet: planner,
  type: TX_TYPES.TRANSFER,
  nonce: ledger.getPendingNonce(planner.address),
  to: worker.address,
  amount: toQuarks(0.25),
  memo: 'bootstrap-gas',
});
ledger.submitTransaction(directTx);
const b2 = ledger.mineBlock(planner.address);
const proof = ledger.getMerkleProof(directTx.txId);
const proofValid = verifyMerkleProof(proof);
console.log(`\n3. Direct ML-DSA Transfer mined in Block #${b2.header.index}:`);
console.log(`   Sent 0.250000 PQP -> Worker | Merkle Proof Verified: ${proofValid}`);

// 4. Conditional Task Escrow (HTLC): Planner locks 1.5 PQP; Worker claims by revealing task secret
const deliverableSecret = 'verified-report-preimage-2026';
const secretHash = sha3Hex(deliverableSecret);
const lockTx = createSignedTx({
  wallet: planner,
  type: TX_TYPES.ESCROW_LOCK,
  nonce: ledger.getPendingNonce(planner.address),
  to: worker.address,
  amount: toQuarks(1.5),
  data: {
    taskHash: sha3Hex('audit-smart-contracts'),
    secretHash,
    expiresAtBlock: ledger.getHeight() + 10,
  },
  memo: 'escrow:audit-task',
});
ledger.submitTransaction(lockTx);
ledger.mineBlock(planner.address);

const releaseTx = createSignedTx({
  wallet: worker,
  type: TX_TYPES.ESCROW_RELEASE,
  nonce: ledger.getPendingNonce(worker.address),
  data: {
    escrowId: lockTx.txId,
    preimage: deliverableSecret,
    resultHash: sha3Hex('report:0-critical-bugs'),
  },
});
ledger.submitTransaction(releaseTx);
ledger.mineBlock(planner.address);
console.log(`\n4. Conditional Task Escrow (SHA3-256 HTLC) settled atomically:`);
console.log(`   Worker balance after claiming 1.500000 PQP escrow: ${formatPQP(ledger.getBalance(worker.address))}`);

// 5. Instant Off-Chain Payment Channel: Stream 5 paid AI tool calls in ms, settle in 1 tx
const openChannelTx = createSignedTx({
  wallet: planner,
  type: TX_TYPES.CHANNEL_OPEN,
  nonce: ledger.getPendingNonce(planner.address),
  to: toolAgent.address,
  amount: toQuarks(2.0),
  data: { expiresAtBlock: ledger.getHeight() + 20 },
  memo: 'channel:tool-streaming',
});
ledger.submitTransaction(openChannelTx);
ledger.mineBlock(planner.address);

const payerCh = new PaymentChannelPayer({
  channelId: openChannelTx.txId,
  payerWallet: planner,
  payeeAddress: toolAgent.address,
  deposit: toQuarks(2.0),
});
const payeeCh = new PaymentChannelPayee({
  channel: ledger.channels.get(openChannelTx.txId),
  payeeWallet: toolAgent,
});

const toolCalls = [
  { tool: 'search.web', price: toQuarks(0.002) },
  { tool: 'ai.summarize', price: toQuarks(0.005) },
  { tool: 'code.lint', price: toQuarks(0.003) },
  { tool: 'db.query', price: toQuarks(0.004) },
  { tool: 'ai.embed', price: toQuarks(0.006) },
];

t = performance.now();
for (const call of toolCalls) {
  const voucher = payerCh.issueVoucher({
    amount: call.price,
    tool: call.tool,
    callRef: { tool: call.tool, ts: Date.now() },
  });
  payeeCh.acceptVoucher(voucher, call.price);
}
const streamTime = ms(t);

// Give provider a tiny fee balance or settle with fee=0
const settleTx = payeeCh.buildSettlementTx({
  nonce: ledger.getPendingNonce(toolAgent.address),
  fee: 0,
});
ledger.submitTransaction(settleTx);
ledger.mineBlock(planner.address);

console.log(`\n5. Off-Chain Micropayment Channel (5 ML-DSA signed tool calls):`);
console.log(`   Streamed & verified 5 calls off-chain in ${streamTime} (0 block wait!)`);
console.log(`   Settled in 1 on-chain tx -> Provider earned ${formatPQP(ledger.getBalance(toolAgent.address))}`);

// 6. Verify forged signature rejection
const forged = structuredClone(directTx);
forged.amount = toQuarks(999);
try {
  ledger.submitTransaction(forged);
} catch (err) {
  console.log(`\n6. Forged / tampered transaction REJECTED:`);
  console.log(`   [${err.code}] ${err.message}`);
}

// 7. Full chain validation from Genesis
const validation = ledger.validateChain();
console.log(`\n7. Full Post-Quantum Chain Validation:`);
console.log(`   Valid: ${validation.valid} | Height: ${validation.height} blocks | Total Txs: ${validation.totalTransactions}`);
console.log('\n=== Demo completed successfully ===');
