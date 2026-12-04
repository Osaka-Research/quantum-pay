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
  computeBlockHash,
  createNodeServer,
  createSignedTx,
  createTxPaymentClaim,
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

test('PQLedger enforces nonces, Merkle proofs, and operator consensus rules on chain import', () => {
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

  // Operator consensus enforcement on import (cannot spoof lower difficulty or higher block reward)
  const exported = ledger.toJSON();
  const restored = PQLedger.fromJSON(exported, {
    expectedDifficulty: 1,
    expectedBlockReward: toQuarks(10),
  });
  assert.equal(restored.validateChain().valid, true);

  assert.throws(
    () => PQLedger.fromJSON(exported, { expectedDifficulty: 3 }),
    (err) => err instanceof LedgerError && err.code === 'INSUFFICIENT_DIFFICULTY',
  );
  assert.throws(
    () => PQLedger.fromJSON(exported, { expectedBlockReward: toQuarks(5) }),
    (err) => err instanceof LedgerError && err.code === 'INVALID_BLOCK_REWARD',
  );

  // Block-level difficulty downgrade inside chain rejected even if chain.difficulty looks fine
  const downgradedBlockChain = structuredClone(exported);
  downgradedBlockChain.chain[1].header.difficulty = 0;
  downgradedBlockChain.chain[1].hash = computeBlockHash(downgradedBlockChain.chain[1].header);
  downgradedBlockChain.chain[2].header.prevHash = downgradedBlockChain.chain[1].hash;
  downgradedBlockChain.chain[2].hash = computeBlockHash(downgradedBlockChain.chain[2].header);
  assert.throws(
    () => PQLedger.fromJSON(downgradedBlockChain, { expectedDifficulty: 1 }),
    (err) => err instanceof LedgerError && err.code === 'INSUFFICIENT_DIFFICULTY',
  );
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

test('PaymentChannel enforces payee-only close from activation height while loading historical chains', () => {
  const payer = AgentWallet.generate({ label: 'payer' });
  const provider = AgentWallet.generate({ label: 'provider' });

  // 1. Default new chain enforces payee-only close from block 0
  const ledger = new PQLedger({ difficulty: 1 });
  ledger.mineBlock(payer.address);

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
  receiver.acceptVoucher(v2, toQuarks(0.25));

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

  const settleTx = receiver.buildSettlementTx({ nonce: 0, fee: 0 });
  ledger.submitTransaction(settleTx);
  ledger.mineBlock(payer.address);
  assert.equal(ledger.getBalance(provider.address), toQuarks(0.35));

  // 2. Historical chain compatibility: payer-submitted close at block 3 reloads when activation is block 4
  const legacyLedger = new PQLedger({ difficulty: 1, payeeOnlyChannelCloseBlock: 4 });
  legacyLedger.mineBlock(payer.address); // block 1
  const legOpen = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_OPEN,
    nonce: 0,
    fee: 0,
    to: provider.address,
    amount: toQuarks(1),
    data: { expiresAtBlock: 10 },
  });
  legacyLedger.submitTransaction(legOpen);
  legacyLedger.mineBlock(payer.address); // block 2

  const legClient = new PaymentChannelPayer({
    channelId: legOpen.txId,
    payerWallet: payer,
    payeeAddress: provider.address,
    deposit: toQuarks(1),
  });
  const legV1 = legClient.issueVoucher({ amount: toQuarks(0.2), tool: 'legacy.tool' });
  const legClose = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_CLOSE,
    nonce: 1,
    fee: 0,
    data: { channelId: legOpen.txId, voucher: legV1 },
  });
  legacyLedger.submitTransaction(legClose);
  legacyLedger.mineBlock(payer.address); // block 3 (< activation block 4)

  // Reloads cleanly with activation height preserved
  const reloadedLegacy = PQLedger.fromJSON(legacyLedger.toJSON());
  assert.equal(reloadedLegacy.validateChain().valid, true);
  assert.equal(reloadedLegacy.getBalance(provider.address), toQuarks(0.2));

  // At block >= 4, payer-submitted close is now rejected on the migrated chain!
  const postActivationOpen = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_OPEN,
    nonce: 2,
    fee: 0,
    to: provider.address,
    amount: toQuarks(1),
    data: { expiresAtBlock: 20 },
  });
  reloadedLegacy.submitTransaction(postActivationOpen);
  reloadedLegacy.mineBlock(payer.address); // block 4
  const postClient = new PaymentChannelPayer({
    channelId: postActivationOpen.txId,
    payerWallet: payer,
    payeeAddress: provider.address,
    deposit: toQuarks(1),
  });
  const postVoucher = postClient.issueVoucher({ amount: toQuarks(0.1), tool: 'new.tool' });
  const blockedPayerClose = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_CLOSE,
    nonce: 3,
    fee: 0,
    data: { channelId: postActivationOpen.txId, voucher: postVoucher },
  });
  assert.throws(
    () => reloadedLegacy.submitTransaction(blockedPayerClose),
    (err) => err instanceof LedgerError && err.code === 'UNAUTHORIZED_CLOSE',
  );
});

test('HTTP Node enforces payer-signed transfer claims, chain persistence, voucher expiry & tool/args binding, and rollback', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantum-pay-node-'));
  const chainPath = path.join(tmpDir, 'chain.json');
  const statePath = path.join(tmpDir, 'node-state.json');

  const payer = AgentWallet.generate({ label: 'http-payer' });
  const provider = AgentWallet.generate({ label: 'http-provider' });
  const attacker = AgentWallet.generate({ label: 'attacker' });
  let ledger = new PQLedger({ difficulty: 1 });
  ledger.mineBlock(payer.address);

  // Open a normal channel (long expiry) and a soon-expiring channel
  const openTx = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_OPEN,
    nonce: 0,
    fee: 0,
    to: provider.address,
    amount: toQuarks(1),
    data: { expiresAtBlock: ledger.getHeight() + 30 },
  });
  const expiringOpenTx = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_OPEN,
    nonce: 1,
    fee: 0,
    to: provider.address,
    amount: toQuarks(1),
    data: { expiresAtBlock: ledger.getHeight() + 2 },
  });
  ledger.submitTransaction(openTx);
  ledger.submitTransaction(expiringOpenTx);
  ledger.mineBlock(payer.address); // height = 2; expiringOpenTx expires at block 3 (within safety window 2!)
  fs.writeFileSync(chainPath, JSON.stringify(ledger.toJSON(), null, 2));

  let shouldFail = true;
  const startServer = async (currentLedger, opts = {}) => {
    const srv = createNodeServer({
      ledger: currentLedger,
      providerWallet: provider,
      chainPath,
      statePath,
      minChannelSafetyBlocks: 2,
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
    let { srv, base } = await startServer(ledger, { adminToken: 'admin-secret' });
    try {
      // --- 1. Request HTTP 402 single-use invoice ---
      const summaryArgs = { text: 'quantum security audit' };
      const quoteRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ tool: 'ai.summarize', args: summaryArgs }),
      });
      assert.equal(quoteRes.status, 402);
      const quote = await quoteRes.json();
      assert.ok(quote.invoiceId);

      // Submit transfer bound to invoice memo via HTTP POST /tx & mine via POST /mine
      const payTx = createSignedTx({
        wallet: payer,
        type: TX_TYPES.TRANSFER,
        nonce: ledger.getPendingNonce(payer.address),
        fee: 0,
        to: provider.address,
        amount: quote.priceQuarks,
        memo: `invoice:${quote.invoiceId}`,
      });
      const txRes = await fetch(`${base}/tx`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payTx),
      });
      assert.equal(txRes.status, 202);

      // Verify POST /tx persisted mempool to chainPath BEFORE returning
      const persistedAfterTx = JSON.parse(fs.readFileSync(chainPath, 'utf8'));
      assert.equal(persistedAfterTx.mempool.length, 1);

      const mineRes = await fetch(`${base}/mine`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer admin-secret',
        },
        body: JSON.stringify({}),
      });
      assert.equal(mineRes.status, 201);

      // Verify POST /mine persisted mined block to chainPath BEFORE returning
      const reloadedFromDisk = PQLedger.fromJSON(JSON.parse(fs.readFileSync(chainPath, 'utf8')), {
        expectedDifficulty: 1,
      });
      assert.equal(reloadedFromDisk.getHeight(), 3);

      // --- 2. Raw unsigned transfer rejected; attacker-signed claim rejected! ---
      const rawAttempt = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(payTx),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: summaryArgs }),
      });
      assert.equal(rawAttempt.status, 400);
      assert.equal((await rawAttempt.json()).error, 'UNSIGNED_CLAIM_REJECTED');

      // Attacker sees public payTx.txId on chain and signs a claim with attacker's wallet -> REJECTED!
      const stolenClaim = createTxPaymentClaim({
        wallet: attacker,
        txId: payTx.txId,
        payee: provider.address,
        tool: 'ai.summarize',
        args: summaryArgs,
        invoiceId: quote.invoiceId,
      });
      const attackerRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(stolenClaim),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: summaryArgs }),
      });
      assert.equal(attackerRes.status, 400);
      assert.equal((await attackerRes.json()).error, 'PAYER_MISMATCH');

      // Legitimate payer-signed claim bound to single-use invoice succeeds ONCE
      const validClaim = createTxPaymentClaim({
        wallet: payer,
        txId: payTx.txId,
        payee: provider.address,
        tool: 'ai.summarize',
        args: summaryArgs,
        invoiceId: quote.invoiceId,
      });
      const okClaimRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(validClaim),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: summaryArgs }),
      });
      assert.equal(okClaimRes.status, 200);

      // --- 3. Channel voucher expiry safety window & strict tool/callHash binding ---
      const expiringClient = new PaymentChannelPayer({
        channelId: expiringOpenTx.txId,
        payerWallet: payer,
        payeeAddress: provider.address,
        deposit: toQuarks(1),
      });
      const expVoucher = expiringClient.issueVoucher({
        amount: 5_000,
        tool: 'ai.summarize',
        callRef: summaryArgs,
      });
      const expRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(expVoucher),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: summaryArgs }),
      });
      assert.equal(expRes.status, 400);
      assert.equal((await expRes.json()).error, 'CHANNEL_EXPIRING_OR_EXPIRED');

      const chClient = new PaymentChannelPayer({
        channelId: openTx.txId,
        payerWallet: payer,
        payeeAddress: provider.address,
        deposit: toQuarks(1),
      });

      // Wrong tool name in voucher -> REJECTED without burning seq
      const wrongToolVoucher = chClient.issueVoucher({
        amount: 2_000,
        tool: 'other.tool',
        callRef: { x: 1 },
      });
      const wrongToolRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(wrongToolVoucher),
        },
        body: JSON.stringify({ tool: 'flaky.tool', args: { x: 1 } }),
      });
      assert.equal(wrongToolRes.status, 400);
      assert.equal((await wrongToolRes.json()).error, 'VOUCHER_TOOL_MISMATCH');

      // Wrong callHash/args in voucher -> REJECTED
      const wrongArgsVoucher = chClient.issueVoucher({
        amount: 2_000,
        tool: 'flaky.tool',
        callRef: { x: 999 },
      });
      const wrongArgsRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(wrongArgsVoucher),
        },
        body: JSON.stringify({ tool: 'flaky.tool', args: { x: 1 } }),
      });
      assert.equal(wrongArgsRes.status, 400);
      assert.equal((await wrongArgsRes.json()).error, 'VOUCHER_ARGS_MISMATCH');

      // Properly bound voucher: handler fails -> NOT consumed -> retry succeeds!
      const goodVoucher = chClient.issueVoucher({
        amount: 2_000,
        tool: 'flaky.tool',
        callRef: { x: 1 },
      });
      const failRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(goodVoucher),
        },
        body: JSON.stringify({ tool: 'flaky.tool', args: { x: 1 } }),
      });
      assert.equal(failRes.status, 500);
      assert.equal((await failRes.json()).paymentConsumed, false);

      shouldFail = false;
      const retryRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(goodVoucher),
        },
        body: JSON.stringify({ tool: 'flaky.tool', args: { x: 1 } }),
      });
      assert.equal(retryRes.status, 200);

      // Restart node from persisted chainPath + statePath -> replay still blocked!
      await new Promise((r) => srv.close(r));
      ledger = PQLedger.fromJSON(JSON.parse(fs.readFileSync(chainPath, 'utf8')), {
        expectedDifficulty: 1,
      });
      ({ srv, base } = await startServer(ledger, { adminToken: 'admin-secret' }));

      const replayRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(goodVoucher),
        },
        body: JSON.stringify({ tool: 'flaky.tool', args: { x: 1 } }),
      });
      assert.equal(replayRes.status, 400);
      assert.equal((await replayRes.json()).error, 'STALE_VOUCHER');
    } finally {
      await new Promise((r) => srv.close(r));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI enforces passphrase-encrypted wallets, 0600 permissions, and exclusive file creation', () => {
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

    const aliceFile = path.join(tmpDir, 'alice.wallet.json');
    const w1 = runCli([
      'wallet',
      '--label',
      'alice',
      '--out',
      aliceFile,
      '--passphrase',
      'secret',
    ]);
    assert.equal(w1.encryptedAtRest, true);
    assert.equal(fs.statSync(aliceFile).mode & 0o777, 0o600);

    // Refuses to overwrite existing wallet file!
    assert.throws(() =>
      execFileSync(
        process.execPath,
        [cli, 'wallet', '--label', 'alice', '--out', aliceFile, '--passphrase', 'new-secret'],
        { encoding: 'utf8', stdio: 'pipe' },
      ),
    );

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

    const val = runCli(['validate', '--chain', chainFile, '--difficulty', '1']);
    assert.equal(val.valid, true);
    assert.equal(val.height, 2);

    // Operator higher difficulty rejects chain
    assert.throws(() =>
      execFileSync(
        process.execPath,
        [cli, 'validate', '--chain', chainFile, '--difficulty', '5'],
        { encoding: 'utf8', stdio: 'pipe' },
      ),
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
