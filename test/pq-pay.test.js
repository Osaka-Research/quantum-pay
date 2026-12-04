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
  acquireFileLock,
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

test('PQLedger enforces nonces, mempool cap, Merkle proofs, and operator consensus rules', () => {
  const alice = AgentWallet.generate({ label: 'alice', level: 'L3' });
  const bob = AgentWallet.generate({ label: 'bob', level: 'L5' });
  const ledger = new PQLedger({ difficulty: 1, maxMempoolSize: 2 });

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

  // Fill mempool cap (2) and verify 3rd tx rejected with MEMPOOL_FULL
  const tx2 = createSignedTx({
    wallet: alice,
    type: TX_TYPES.TRANSFER,
    nonce: 1,
    fee: 10,
    to: bob.address,
    amount: toQuarks(0.5),
  });
  ledger.submitTransaction(tx2);

  const tx3 = createSignedTx({
    wallet: alice,
    type: TX_TYPES.TRANSFER,
    nonce: 2,
    fee: 10,
    to: bob.address,
    amount: toQuarks(0.5),
  });
  assert.throws(
    () => ledger.submitTransaction(tx3),
    (err) => err instanceof LedgerError && err.code === 'MEMPOOL_FULL',
  );

  ledger.mineBlock(bob.address);
  assert.equal(ledger.getBalance(bob.address), toQuarks(13) + 110);
  assert.equal(formatPQP(toQuarks(2.5)), '2.500000 PQP');

  // Merkle proof verification
  const proof = ledger.getMerkleProof(tx1.txId);
  assert.equal(verifyMerkleProof(proof), true);
  assert.equal(verifyMerkleProof({ ...proof, txId: 'f'.repeat(64) }), false);

  // Operator consensus enforcement on import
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

test('Conditional Task Escrow blocks post-expiry claims and allows payer refund after deadline', () => {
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

  // Lock escrow with HTLC preimage and short deadline
  const secret2 = 'late-preimage';
  const lock2 = createSignedTx({
    wallet: buyer,
    type: TX_TYPES.ESCROW_LOCK,
    nonce: 1,
    fee: 0,
    to: worker.address,
    amount: toQuarks(2),
    data: { secretHash: sha3Hex(secret2), expiresAtBlock: ledger.getHeight() + 3 },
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

  // Advance chain to deadline block -> payee can NO LONGER claim even with valid preimage!
  ledger.mineBlock(buyer.address);
  const lateClaim = createSignedTx({
    wallet: worker,
    type: TX_TYPES.ESCROW_RELEASE,
    nonce: 1,
    fee: 0,
    data: { escrowId: lock2.txId, preimage: secret2 },
  });
  assert.throws(
    () => ledger.submitTransaction(lateClaim),
    (err) => err instanceof LedgerError && err.code === 'ESCROW_EXPIRED',
  );

  // Payer refund now succeeds
  ledger.submitTransaction(earlyRefund);
  ledger.mineBlock(buyer.address);
  assert.equal(ledger.escrows.get(lock2.txId).status, 'refunded');
});

test('PaymentChannel enforces payee-only close by default and requires explicit opt-in for legacy chains', () => {
  const payer = AgentWallet.generate({ label: 'payer' });
  const provider = AgentWallet.generate({ label: 'provider' });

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
  legacyLedger.mineBlock(payer.address); // block 3

  const legacyJson = legacyLedger.toJSON();

  // Without explicit operator override, untrusted JSON cannot relax payee-only close rule!
  assert.throws(
    () => PQLedger.fromJSON(legacyJson),
    (err) => err instanceof LedgerError && err.code === 'UNAUTHORIZED_CLOSE',
  );

  // With explicit operator activation height, historical block 3 loads cleanly...
  const migrated = PQLedger.fromJSON(legacyJson, { payeeOnlyChannelCloseBlock: 4 });
  assert.equal(migrated.validateChain().valid, true);
  assert.equal(migrated.getBalance(provider.address), toQuarks(0.2));

  // ...while new blocks >= 4 strictly reject payer-submitted closes
  const newOpen = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_OPEN,
    nonce: 2,
    fee: 0,
    to: provider.address,
    amount: toQuarks(1),
    data: { expiresAtBlock: 20 },
  });
  migrated.submitTransaction(newOpen);
  migrated.mineBlock(payer.address); // block 4
  const newClient = new PaymentChannelPayer({
    channelId: newOpen.txId,
    payerWallet: payer,
    payeeAddress: provider.address,
    deposit: toQuarks(1),
  });
  const newVoucher = newClient.issueVoucher({ amount: toQuarks(0.1), tool: 'new.tool' });
  const blockedClose = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_CLOSE,
    nonce: 3,
    fee: 0,
    data: { channelId: newOpen.txId, voucher: newVoucher },
  });
  assert.throws(
    () => migrated.submitTransaction(blockedClose),
    (err) => err instanceof LedgerError && err.code === 'UNAUTHORIZED_CLOSE',
  );
});

test('HTTP Node rejects path conflicts & bad state files, issues zero-disk-write invoices, honors paid-in-time claims, and locks chainPath', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantum-pay-node-'));
  const chainPath = path.join(tmpDir, 'chain.json');
  const statePath = path.join(tmpDir, 'node-state.json');
  const providerPath = path.join(tmpDir, 'provider.wallet.json');
  const wrongFormatPath = path.join(tmpDir, 'wrong.json');

  const payer = AgentWallet.generate({ label: 'http-payer' });
  const provider = AgentWallet.generate({ label: 'http-provider' });
  const attacker = AgentWallet.generate({ label: 'attacker' });
  fs.writeFileSync(providerPath, JSON.stringify(provider.exportJSON({ passphrase: 'pw' })), {
    mode: 0o600,
  });
  fs.writeFileSync(wrongFormatPath, JSON.stringify({ v: 'pq-pay/wallet-v1', precious: true }));

  let ledger = new PQLedger({ difficulty: 1 });
  ledger.mineBlock(payer.address);
  const openTx = createSignedTx({
    wallet: payer,
    type: TX_TYPES.CHANNEL_OPEN,
    nonce: 0,
    fee: 0,
    to: provider.address,
    amount: toQuarks(1),
    data: { expiresAtBlock: ledger.getHeight() + 30 },
  });
  ledger.submitTransaction(openTx);
  ledger.mineBlock(payer.address);
  fs.writeFileSync(chainPath, JSON.stringify(ledger.toJSON(), null, 2));

  try {
    // 1. Reject overlapping storage paths
    assert.throws(
      () =>
        createNodeServer({
          ledger,
          providerWallet: provider,
          chainPath,
          statePath: chainPath,
        }),
      (err) => err instanceof LedgerError && err.code === 'PATH_CONFLICT',
    );
    assert.throws(
      () =>
        createNodeServer({
          ledger,
          providerWallet: provider,
          providerPath,
          statePath: providerPath,
        }),
      (err) => err instanceof LedgerError && err.code === 'PATH_CONFLICT',
    );

    // 2. Reject existing state file with unexpected format (never clobbers a wallet/chain file!)
    assert.throws(
      () =>
        createNodeServer({
          ledger,
          providerWallet: provider,
          statePath: wrongFormatPath,
        }),
      (err) => err instanceof LedgerError && err.code === 'INVALID_STATE_FILE',
    );
    assert.equal(JSON.parse(fs.readFileSync(wrongFormatPath, 'utf8')).precious, true);

    // 3. Start valid node with short invoiceTtlMs to test paid-in-time late redemption
    const startServer = async (currentLedger, opts = {}) => {
      const srv = createNodeServer({
        ledger: currentLedger,
        providerWallet: provider,
        chainPath,
        statePath,
        providerPath,
        adminToken: 'admin-secret',
        invoiceTtlMs: 500,
        ...opts,
      });
      await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
      return { srv, base: `http://127.0.0.1:${srv.address().port}` };
    };

    let { srv, base } = await startServer(ledger);
    try {
      // While node is running, another writer trying to lock chainPath is blocked!
      assert.throws(
        () => acquireFileLock(chainPath, { timeoutMs: 80 }),
        (err) => err instanceof LedgerError && err.code === 'FILE_LOCKED',
      );

      // 4. Unpaid HTTP 402 quote is stateless -> does NOT write statePath to disk!
      const summaryArgs = { text: 'paid before expiry' };
      const quoteRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ tool: 'ai.summarize', args: summaryArgs }),
      });
      assert.equal(quoteRes.status, 402);
      const quote = await quoteRes.json();
      assert.equal(fs.existsSync(statePath), false);

      // Customer pays & gets confirmed BEFORE invoice.expiresAt (within 500ms)
      const payTx = createSignedTx({
        wallet: payer,
        type: TX_TYPES.TRANSFER,
        nonce: ledger.getPendingNonce(payer.address),
        fee: 0,
        to: provider.address,
        amount: quote.priceQuarks,
        memo: `invoice:${quote.invoiceId}`,
      });
      assert.equal(
        (
          await fetch(`${base}/tx`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(payTx),
          })
        ).status,
        202,
      );
      assert.equal(
        (
          await fetch(`${base}/mine`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              authorization: 'Bearer admin-secret',
            },
            body: JSON.stringify({}),
          })
        ).status,
        201,
      );

      // Wait until AFTER invoice.expiresAt (600ms > 500ms) before redeeming!
      await new Promise((r) => setTimeout(r, 600));

      // Attacker still cannot hijack it
      const badClaim = createTxPaymentClaim({
        wallet: attacker,
        txId: payTx.txId,
        payee: provider.address,
        tool: 'ai.summarize',
        args: summaryArgs,
        invoice: quote.invoice,
      });
      assert.equal(
        (
          await fetch(`${base}/tool/execute`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              'x-pq-payment': b64urlJson(badClaim),
            },
            body: JSON.stringify({ tool: 'ai.summarize', args: summaryArgs }),
          })
        ).status,
        400,
      );

      // Customer's late redemption STILL SUCCEEDS because block confirmed before invoice.expiresAt!
      const validClaim = createTxPaymentClaim({
        wallet: payer,
        txId: payTx.txId,
        payee: provider.address,
        tool: 'ai.summarize',
        args: summaryArgs,
        invoice: quote.invoice,
      });
      const lateOkRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(validClaim),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: summaryArgs }),
      });
      assert.equal(lateOkRes.status, 200);
      assert.equal(fs.existsSync(statePath), true);

      // Shut down server -> locks released!
      await new Promise((r) => srv.close(r));
      const rel = acquireFileLock(chainPath, { timeoutMs: 100 });
      rel();

      // Restart node from disk -> replaying redeemed txId/invoiceId still rejected!
      ledger = PQLedger.fromJSON(JSON.parse(fs.readFileSync(chainPath, 'utf8')), {
        expectedDifficulty: 1,
      });
      ({ srv, base } = await startServer(ledger));
      const replayRes = await fetch(`${base}/tool/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-pq-payment': b64urlJson(validClaim),
        },
        body: JSON.stringify({ tool: 'ai.summarize', args: summaryArgs }),
      });
      assert.equal(replayRes.status, 400);
      assert.equal((await replayRes.json()).error, 'PAYMENT_ALREADY_USED');
    } finally {
      await new Promise((r) => srv.close(r));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI requires saved --provider for persistent node and enforces exclusive encrypted wallets', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantum-pay-cli-'));
  const cli = path.resolve('bin/quantum-pay.js');
  const chainFile = path.join(tmpDir, 'chain.json');
  const runCli = (args) =>
    JSON.parse(execFileSync(process.execPath, [cli, ...args], { encoding: 'utf8' }));

  try {
    // Persistent node without --provider MUST fail immediately (prevents stranding funds!)
    assert.throws(() =>
      execFileSync(process.execPath, [cli, 'node', '--chain', chainFile], {
        encoding: 'utf8',
        stdio: 'pipe',
      }),
    );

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

    // Refuses to overwrite existing wallet file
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
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
