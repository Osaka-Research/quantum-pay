import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  AgentWallet,
  LedgerError,
  PQLedger,
  PaymentChannelPayee,
  PaymentChannelPayer,
  TX_TYPES,
  createNodeServer,
  createSignedTx,
  formatPQP,
  isValidAddress,
  sha3Hex,
  toQuarks,
  verifyMerkleProof,
} from '../src/index.js';

test('AgentWallet generates valid checksummed pq1 addresses across L1, L3, L5 and encrypts at rest', () => {
  for (const level of ['L1', 'L3', 'L5']) {
    const w = AgentWallet.generate({ label: `agent-${level}`, level });
    assert.equal(isValidAddress(w.address), true);
    assert.equal(isValidAddress(`${w.address.slice(0, -1)}0` === w.address ? `${w.address.slice(0, -1)}1` : `${w.address.slice(0, -1)}0`), false);

    const enc = w.exportJSON({ passphrase: 'quantum-passphrase' });
    assert.equal(enc.v, 'pq-pay/wallet-enc-v1');
    assert.throws(
      () => AgentWallet.fromJSON(enc, { passphrase: 'wrong' }),
      (err) => err instanceof LedgerError && err.code === 'DECRYPTION_FAILED',
    );
    const restored = AgentWallet.fromJSON(enc, { passphrase: 'quantum-passphrase' });
    assert.equal(restored.address, w.address);
  }
});

test('PQLedger processes ML-DSA transfers, enforces nonces/balances, and verifies SHA3-256 Merkle proofs', () => {
  const alice = AgentWallet.generate({ label: 'alice', level: 'L3' });
  const bob = AgentWallet.generate({ label: 'bob', level: 'L5' });
  const ledger = new PQLedger({ difficulty: 1 });

  ledger.mineBlock(alice.address); // 10 PQP
  assert.equal(ledger.getBalance(alice.address), toQuarks(10));

  const tx1 = createSignedTx({
    wallet: alice,
    type: TX_TYPES.TRANSFER,
    nonce: 0,
    fee: 100,
    to: bob.address,
    amount: toQuarks(2.5),
    memo: 'task-payment',
  });
  ledger.submitTransaction(tx1);

  // Double spend with same nonce rejected
  const doubleSpend = createSignedTx({
    wallet: alice,
    type: TX_TYPES.TRANSFER,
    nonce: 0,
    fee: 100,
    to: bob.address,
    amount: toQuarks(1),
  });
  assert.throws(
    () => ledger.submitTransaction(doubleSpend),
    (err) => err instanceof LedgerError && err.code === 'INVALID_NONCE',
  );

  // Overspend rejected
  const overspend = createSignedTx({
    wallet: alice,
    type: TX_TYPES.TRANSFER,
    nonce: 1,
    fee: 100,
    to: bob.address,
    amount: toQuarks(500),
  });
  assert.throws(
    () => ledger.submitTransaction(overspend),
    (err) => err instanceof LedgerError && err.code === 'INSUFFICIENT_BALANCE',
  );

  // Tampered tx rejected
  const tampered = structuredClone(tx1);
  tampered.amount = toQuarks(9);
  assert.throws(
    () => ledger.submitTransaction(tampered),
    (err) => err instanceof LedgerError && err.code === 'TXID_MISMATCH',
  );

  ledger.mineBlock(bob.address);
  assert.equal(ledger.getBalance(bob.address), toQuarks(12.5) + 100);
  assert.equal(formatPQP(toQuarks(2.5)), '2.500000 PQP');

  // Merkle proof verification
  const proof = ledger.getMerkleProof(tx1.txId);
  assert.equal(verifyMerkleProof(proof), true);
  assert.equal(verifyMerkleProof({ ...proof, txId: 'f'.repeat(64) }), false);

  // Persistence roundtrip & tamper detection
  const exported = ledger.toJSON();
  const restored = PQLedger.fromJSON(exported);
  assert.equal(restored.validateChain().valid, true);
  assert.equal(restored.getBalance(bob.address), ledger.getBalance(bob.address));

  const corrupted = structuredClone(exported);
  corrupted.chain[2].transactions[1].amount += 1;
  assert.throws(() => PQLedger.fromJSON(corrupted));
});

test('Conditional Task Escrow supports HTLC preimage claim, payer approval, and timeout refund', () => {
  const buyer = AgentWallet.generate({ label: 'buyer' });
  const worker = AgentWallet.generate({ label: 'worker' });
  const ledger = new PQLedger({ difficulty: 1 });
  ledger.mineBlock(buyer.address);

  // HTLC escrow claimed by worker with secret preimage
  const secret = 'agent-proof-preimage';
  const lock1 = createSignedTx({
    wallet: buyer,
    type: TX_TYPES.ESCROW_LOCK,
    nonce: 0,
    fee: 0,
    to: worker.address,
    amount: toQuarks(3),
    data: {
      taskHash: sha3Hex('summarize-docs'),
      secretHash: sha3Hex(secret),
      expiresAtBlock: ledger.getHeight() + 5,
    },
  });
  ledger.submitTransaction(lock1);
  ledger.mineBlock(buyer.address);

  // Wrong preimage rejected
  const badClaim = createSignedTx({
    wallet: worker,
    type: TX_TYPES.ESCROW_RELEASE,
    nonce: 0,
    fee: 0,
    data: { escrowId: lock1.txId, preimage: 'wrong-secret' },
  });
  assert.throws(
    () => ledger.submitTransaction(badClaim),
    (err) => err instanceof LedgerError && err.code === 'INVALID_PREIMAGE',
  );

  // Correct preimage succeeds
  const goodClaim = createSignedTx({
    wallet: worker,
    type: TX_TYPES.ESCROW_RELEASE,
    nonce: 0,
    fee: 0,
    data: { escrowId: lock1.txId, preimage: secret },
  });
  ledger.submitTransaction(goodClaim);
  ledger.mineBlock(buyer.address);
  assert.equal(ledger.getBalance(worker.address), toQuarks(3));

  // Expired escrow refunded back to buyer
  const lock2 = createSignedTx({
    wallet: buyer,
    type: TX_TYPES.ESCROW_LOCK,
    nonce: 1,
    fee: 0,
    to: worker.address,
    amount: toQuarks(2),
    data: { expiresAtBlock: ledger.getHeight() + 3 },
  });
  ledger.submitTransaction(lock2);
  ledger.mineBlock(buyer.address); // next block is expiresAtBlock - 1

  // Early refund fails
  const earlyRefund = createSignedTx({
    wallet: buyer,
    type: TX_TYPES.ESCROW_REFUND,
    nonce: 2,
    fee: 0,
    data: { escrowId: lock2.txId },
  });
  assert.throws(
    () => ledger.submitTransaction(earlyRefund),
    (err) => err instanceof LedgerError && err.code === 'ESCROW_NOT_EXPIRED',
  );

  ledger.mineBlock(buyer.address); // advance to expiresAtBlock
  ledger.submitTransaction(earlyRefund);
  ledger.mineBlock(buyer.address);
  assert.equal(ledger.escrows.get(lock2.txId).status, 'refunded');
});

test('Off-chain PaymentChannel streams ML-DSA vouchers and settles net balance in 1 on-chain tx', () => {
  const payer = AgentWallet.generate({ label: 'payer' });
  const provider = AgentWallet.generate({ label: 'provider' });
  const ledger = new PQLedger({ difficulty: 1 });
  ledger.mineBlock(payer.address); // 10 PQP

  const openTx = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_OPEN,
    nonce: 0,
    fee: 0,
    to: provider.address,
    amount: toQuarks(1),
    data: { expiresAtBlock: ledger.getHeight() + 10 },
  });
  ledger.submitTransaction(openTx);
  ledger.mineBlock(payer.address);

  const client = new PaymentChannelPayer({
    channelId: openTx.txId,
    payerWallet: payer,
    payeeAddress: provider.address,
    deposit: toQuarks(1),
  });
  const receiver = new PaymentChannelPayee({
    channel: ledger.channels.get(openTx.txId),
    payeeWallet: provider,
  });

  const v1 = client.issueVoucher({ amount: toQuarks(0.1), tool: 'search.web' });
  const v2 = client.issueVoucher({ amount: toQuarks(0.25), tool: 'ai.summarize' });

  receiver.acceptVoucher(v1, toQuarks(0.1));
  // Replaying v1 rejected
  assert.throws(
    () => receiver.acceptVoucher(v1, toQuarks(0.1)),
    (err) => err instanceof LedgerError && err.code === 'STALE_VOUCHER',
  );

  const acc2 = receiver.acceptVoucher(v2, toQuarks(0.25));
  assert.equal(acc2.cumulativeAmount, toQuarks(0.35));

  const settleTx = receiver.buildSettlementTx({ nonce: 0, fee: 0 });
  ledger.submitTransaction(settleTx);
  ledger.mineBlock(payer.address);

  assert.equal(ledger.getBalance(provider.address), toQuarks(0.35));
  assert.equal(ledger.channels.get(openTx.txId).status, 'closed');
  assert.equal(ledger.channels.get(openTx.txId).refundedAmount, toQuarks(0.65));
  assert.equal(ledger.validateChain().valid, true);
});

test('HTTP 402 Node Server serves RPC endpoints and enforces ML-DSA payment for AI tools', async () => {
  const payer = AgentWallet.generate({ label: 'http-payer' });
  const provider = AgentWallet.generate({ label: 'http-provider' });
  const ledger = new PQLedger({ difficulty: 1 });
  ledger.mineBlock(payer.address);

  // Open a payment channel on-chain
  const openTx = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_OPEN,
    nonce: 0,
    fee: 0,
    to: provider.address,
    amount: toQuarks(1),
    data: { expiresAtBlock: ledger.getHeight() + 20 },
  });
  ledger.submitTransaction(openTx);
  ledger.mineBlock(payer.address);

  const server = createNodeServer({ ledger, providerWallet: provider });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const statusRes = await fetch(`${base}/status`);
    assert.equal(statusRes.status, 200);
    const status = await statusRes.json();
    assert.equal(status.currency, 'PQP');
    assert.equal(status.height, 2);

    // 1. Unpaid tool call gets HTTP 402 Payment Required quote
    const unpaidRes = await fetch(`${base}/tool/execute`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tool: 'ai.summarize', args: { text: 'Post quantum agents rock' } }),
    });
    assert.equal(unpaidRes.status, 402);
    const quote = await unpaidRes.json();
    assert.equal(quote.error, 'PAYMENT_REQUIRED');
    assert.equal(quote.payTo, provider.address);

    // 2. Paid tool call with off-chain ML-DSA channel voucher succeeds immediately
    const chClient = new PaymentChannelPayer({
      channelId: openTx.txId,
      payerWallet: payer,
      payeeAddress: provider.address,
      deposit: toQuarks(1),
    });
    const voucher = chClient.issueVoucher({ amount: quote.priceQuarks, tool: 'ai.summarize' });
    const paidRes = await fetch(`${base}/tool/execute`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-pq-payment': Buffer.from(JSON.stringify(voucher), 'utf8').toString('base64url'),
      },
      body: JSON.stringify({ tool: 'ai.summarize', args: { text: 'Post quantum agents rock' } }),
    });
    assert.equal(paidRes.status, 200);
    const paidBody = await paidRes.json();
    assert.equal(paidBody.ok, true);
    assert.equal(paidBody.receipt.mode, 'channel_voucher');
    assert.equal(paidBody.receipt.paidDelta, quote.priceQuarks);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('CLI end-to-end workflow: wallet, mine, send, balance, validate', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-pay-cli-'));
  const cli = path.resolve('bin/quantum-pay.js');
  const chainFile = path.join(tmpDir, 'chain.json');
  const runCli = (args) =>
    JSON.parse(execFileSync(process.execPath, [cli, ...args], { encoding: 'utf8' }));

  try {
    const w1 = runCli([
      'wallet',
      '--label',
      'alice',
      '--out',
      path.join(tmpDir, 'alice.wallet.json'),
      '--passphrase',
      'secret',
    ]);
    const w2 = runCli(['wallet', '--label', 'bob', '--out', path.join(tmpDir, 'bob.wallet.json')]);

    runCli(['mine', '--chain', chainFile, '--miner', w1.address, '--difficulty', '1']);
    runCli([
      'send',
      '--chain',
      chainFile,
      '--from',
      w1.walletFile,
      '--passphrase',
      'secret',
      '--to',
      w2.address,
      '--amount',
      '1.25',
      '--mine',
    ]);

    const bal = runCli(['balance', '--chain', chainFile, '--address', w2.address]);
    assert.equal(bal.quarks, toQuarks(1.25));

    const val = runCli(['validate', '--chain', chainFile]);
    assert.equal(val.valid, true);
    assert.equal(val.height, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
