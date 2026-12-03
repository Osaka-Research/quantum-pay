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

function b64urlJson(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

test('AgentWallet generates valid checksummed pq1 addresses across L1, L3, L5 and encrypts at rest', () => {
  for (const level of ['L1', 'L3', 'L5']) {
    const w = AgentWallet.generate({ label: `agent-${level}`, level });
    assert.equal(isValidAddress(w.address), true);
    assert.equal(
      isValidAddress(
        `${w.address.slice(0, -1)}0` === w.address
          ? `${w.address.slice(0, -1)}1`
          : `${w.address.slice(0, -1)}0`,
      ),
      false,
    );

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
  ledger.mineBlock(buyer.address);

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

  ledger.mineBlock(buyer.address);
  ledger.submitTransaction(earlyRefund);
  ledger.mineBlock(buyer.address);
  assert.equal(ledger.escrows.get(lock2.txId).status, 'refunded');
});

test('Off-chain PaymentChannel prevents payer from closing with an old lower-value voucher', () => {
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
  assert.throws(
    () => receiver.acceptVoucher(v1, toQuarks(0.1)),
    (err) => err instanceof LedgerError && err.code === 'STALE_VOUCHER',
  );
  const acc2 = receiver.acceptVoucher(v2, toQuarks(0.25));
  assert.equal(acc2.cumulativeAmount, toQuarks(0.35));

  // SECURITY: Payer must NOT be allowed to settle on-chain with old voucher v1 to short-change payee!
  const cheatingCloseTx = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_CLOSE,
    nonce: 1,
    fee: 0,
    data: { channelId: openTx.txId, voucher: v1 },
  });
  assert.throws(
    () => ledger.submitTransaction(cheatingCloseTx),
    (err) => err instanceof LedgerError && err.code === 'UNAUTHORIZED_CLOSE',
  );

  // Legitimate payee settlement with latest voucher v2 succeeds
  const settleTx = receiver.buildSettlementTx({ nonce: 0, fee: 0 });
  ledger.submitTransaction(settleTx);
  ledger.mineBlock(payer.address);

  assert.equal(ledger.getBalance(provider.address), toQuarks(0.35));
  assert.equal(ledger.channels.get(openTx.txId).status, 'closed');
  assert.equal(ledger.channels.get(openTx.txId).refundedAmount, toQuarks(0.65));
  assert.equal(ledger.validateChain().valid, true);
});

test('HTTP Node enforces mining auth, confirmed transfer-only paywall, restart replay protection, and handler rollback', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantum-pay-node-'));
  const statePath = path.join(tmpDir, 'node-state.json');

  const payer = AgentWallet.generate({ label: 'http-payer' });
  const provider = AgentWallet.generate({ label: 'http-provider' });
  const attacker = AgentWallet.generate({ label: 'attacker' });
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

  let shouldFail = true;
  const startServer = async (opts = {}) => {
    const srv = createNodeServer({
      ledger,
      providerWallet: provider,
      statePath,
      tools: {
        'flaky.tool': {
          priceQuarks: 2_000,
          handler: () => {
            if (shouldFail) throw new Error('upstream timeout');
            return { ok: 'recovered' };
          },
        },
      },
      ...opts,
    });
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    return { srv, base: `http://127.0.0.1:${srv.address().port}` };
  };

  try {
    // --- 1. POST /mine disabled without adminToken ---
    let { srv, base } = await startServer();
    try {
      const disabledMine = await fetch(`${base}/mine`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ minerAddress: attacker.address }),
      });
      assert.equal(disabledMine.status, 403);
      assert.equal((await disabledMine.json()).error, 'MINING_DISABLED');
    } finally {
      await new Promise((r) => srv.close(r));
    }

    // --- 2. POST /mine requires valid Bearer adminToken & forbids arbitrary minerAddress ---
    ({ srv, base } = await startServer({ adminToken: 'super-secret-admin-token' }));
    try {
      const unauthMine = await fetch(`${base}/mine`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(unauthMine.status, 401);

      const customMinerMine = await fetch(`${base}/mine`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer super-secret-admin-token',
        },
        body: JSON.stringify({ minerAddress: attacker.address }),
      });
      assert.equal(customMinerMine.status, 403);
      assert.equal((await customMinerMine.json()).error, 'CUSTOM_MINER_FORBIDDEN');

      const authedMine = await fetch(`${base}/mine`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer super-secret-admin-token',
        },
        body: JSON.stringify({}),
      });
      assert.equal(authedMine.status, 201);

      // --- 3. Paywall rejects non-transfer tx (escrow_lock) AND unconfirmed mempool transfer ---
      const escrowTx = createSignedTx({
        wallet: payer,
        type: TX_TYPES.ESCROW_LOCK,
        nonce: ledger.getPendingNonce(payer.address),
        fee: 0,
        to: provider.address,
        amount: toQuarks(0.5),
        data: { expiresAtBlock: ledger.getHeight() + 10 },
      });
      const escrowAttempt = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(escrowTx),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: { text: 'hello' } }),
      });
      assert.equal(escrowAttempt.status, 400);
      assert.equal((await escrowAttempt.json()).error, 'INVALID_PAYMENT_TYPE');

      // Unconfirmed transfer (only submitted to mempool, NOT mined yet) -> 402 PAYMENT_UNCONFIRMED
      const payTx = createSignedTx({
        wallet: payer,
        type: TX_TYPES.TRANSFER,
        nonce: ledger.getPendingNonce(payer.address),
        fee: 0,
        to: provider.address,
        amount: 5_000,
      });
      ledger.submitTransaction(payTx);
      const unconfirmedAttempt = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(payTx),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: { text: 'hello' } }),
      });
      assert.equal(unconfirmedAttempt.status, 402);
      assert.equal((await unconfirmedAttempt.json()).error, 'PAYMENT_UNCONFIRMED');

      // Once mined on-chain, confirmed transfer works ONCE and cannot be reused
      ledger.mineBlock(provider.address);
      const confirmedOk = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(payTx),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: { text: 'hello' } }),
      });
      assert.equal(confirmedOk.status, 200);

      const reuseConfirmed = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(payTx),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: { text: 'hello again' } }),
      });
      assert.equal(reuseConfirmed.status, 400);
      assert.equal((await reuseConfirmed.json()).error, 'PAYMENT_ALREADY_USED');

      // --- 4. Failed tool handler does NOT consume voucher; caller can retry with same voucher ---
      const chClient = new PaymentChannelPayer({
        channelId: openTx.txId,
        payerWallet: payer,
        payeeAddress: provider.address,
        deposit: toQuarks(1),
      });
      const v1 = chClient.issueVoucher({ amount: 2_000, tool: 'flaky.tool' });

      const failedRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(v1),
        },
        body: JSON.stringify({ tool: 'flaky.tool', args: {} }),
      });
      assert.equal(failedRes.status, 500);
      const failedBody = await failedRes.json();
      assert.equal(failedBody.paymentConsumed, false);

      // Retry with the exact same voucher v1 succeeds once handler recovers!
      shouldFail = false;
      const retryRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(v1),
        },
        body: JSON.stringify({ tool: 'flaky.tool', args: {} }),
      });
      assert.equal(retryRes.status, 200);
      assert.equal((await retryRes.json()).ok, true);

      // Verify state file permissions are 0600
      assert.equal(fs.statSync(statePath).mode & 0o777, 0o600);

      // Close first server to simulate full restart
      await new Promise((r) => srv.close(r));

      // --- 5. After server restart, replaying v1 OR payTx is STILL rejected! ---
      ({ srv, base } = await startServer({ adminToken: 'super-secret-admin-token' }));
      const replayAfterRestart = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(v1),
        },
        body: JSON.stringify({ tool: 'flaky.tool', args: {} }),
      });
      assert.equal(replayAfterRestart.status, 400);
      assert.equal((await replayAfterRestart.json()).error, 'STALE_VOUCHER');

      const replayTxAfterRestart = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(payTx),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: { text: 'replay' } }),
      });
      assert.equal(replayTxAfterRestart.status, 400);
      assert.equal((await replayTxAfterRestart.json()).error, 'PAYMENT_ALREADY_USED');
    } finally {
      await new Promise((r) => srv.close(r));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI enforces passphrase-encrypted wallets by default with 0600 permissions', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantum-pay-cli-'));
  const cli = path.resolve('bin/quantum-pay.js');
  const chainFile = path.join(tmpDir, 'chain.json');
  const runCli = (args) =>
    JSON.parse(execFileSync(process.execPath, [cli, ...args], { encoding: 'utf8' }));

  try {
    // Refuses to create unencrypted wallet without --passphrase or --insecure-plaintext
    assert.throws(() =>
      execFileSync(
        process.execPath,
        [cli, 'wallet', '--label', 'unsafe', '--out', path.join(tmpDir, 'unsafe.wallet.json')],
        { encoding: 'utf8', stdio: 'pipe' },
      ),
    );

    const w1 = runCli([
      'wallet',
      '--label',
      'alice',
      '--out',
      path.join(tmpDir, 'alice.wallet.json'),
      '--passphrase',
      'secret',
    ]);
    assert.equal(w1.encryptedAtRest, true);
    assert.equal(fs.statSync(w1.walletFile).mode & 0o777, 0o600);

    const w2 = runCli([
      'wallet',
      '--label',
      'bob',
      '--out',
      path.join(tmpDir, 'bob.wallet.json'),
      '--insecure-plaintext',
    ]);
    assert.equal(w2.encryptedAtRest, false);
    assert.equal(fs.statSync(w2.walletFile).mode & 0o777, 0o600);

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
