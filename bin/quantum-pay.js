#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  AgentWallet,
  PQLedger,
  TX_TYPES,
  createNodeServer,
  createSignedTx,
  formatPQP,
  toQuarks,
} from '../src/index.js';

function printHelp() {
  console.log(`quantum-pay — Post-Quantum Micropayment Cryptocurrency CLI for AI Agents (PQP)
Crypto: NIST ML-DSA (FIPS 204) + SHA3-256 (FIPS 202) Merkle Settlement Chain

Usage:
  quantum-pay demo
  quantum-pay wallet --label <name> --passphrase <pw> [--level L1|L3|L5] [--out <file.wallet.json>] [--insecure-plaintext]
  quantum-pay mine --chain <chain.json> --miner <pq1...> [--difficulty <n>]
  quantum-pay balance --chain <chain.json> --address <pq1...>
  quantum-pay send --chain <chain.json> --from <wallet.json> --to <pq1...> --amount <pqp> [--fee <quarks>] [--memo <text>] [--passphrase <pw>] [--mine]
  quantum-pay validate --chain <chain.json>
  quantum-pay node [--port 8402] [--chain <chain.json>] [--state <node-state.json>] [--provider <wallet.json>] [--passphrase <pw>] [--admin-token <token>]
`);
}

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    }
  }
  return flags;
}

function requireFlag(flags, name) {
  if (!flags[name] || flags[name] === true) {
    throw new Error(`Missing required flag --${name}`);
  }
  return String(flags[name]);
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function writeJson(filePath, data, { mode } = {}) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const options = mode !== undefined ? { encoding: 'utf8', mode } : { encoding: 'utf8' };
  fs.writeFileSync(resolved, `${JSON.stringify(data, null, 2)}\n`, options);
  if (mode !== undefined) {
    fs.chmodSync(resolved, mode);
  }
}

function loadOrCreateLedger(chainPath, difficulty = 2) {
  if (fs.existsSync(chainPath)) {
    return PQLedger.fromJSON(readJson(chainPath));
  }
  return new PQLedger({ difficulty });
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    printHelp();
    return;
  }

  const flags = parseFlags(rest);
  const passphrase =
    typeof flags.passphrase === 'string'
      ? flags.passphrase
      : process.env.QUANTUM_PAY_PASSPHRASE || undefined;

  switch (cmd) {
    case 'demo': {
      await import('../examples/agent-economy-demo.js');
      break;
    }

    case 'wallet': {
      const label = typeof flags.label === 'string' ? flags.label : 'agent';
      const level = typeof flags.level === 'string' ? flags.level : 'L3';
      const allowPlaintext = Boolean(flags['insecure-plaintext']);
      if (!passphrase && !allowPlaintext) {
        throw new Error(
          'Refusing to write an unencrypted wallet by default. Pass --passphrase <pw> (or set QUANTUM_PAY_PASSPHRASE), or explicitly opt in with --insecure-plaintext.',
        );
      }

      const wallet = AgentWallet.generate({ label, level });
      const outPath = typeof flags.out === 'string' ? flags.out : `${label}.wallet.json`;
      writeJson(outPath, wallet.exportJSON({ passphrase }), { mode: 0o600 });
      console.log(
        JSON.stringify(
          {
            label: wallet.label,
            address: wallet.address,
            level: wallet.level,
            algorithm: wallet.algorithm,
            walletFile: outPath,
            fileMode: '0600',
            encryptedAtRest: Boolean(passphrase),
          },
          null,
          2,
        ),
      );
      break;
    }

    case 'mine': {
      const chainPath = requireFlag(flags, 'chain');
      const miner = requireFlag(flags, 'miner');
      const difficulty = flags.difficulty ? Number(flags.difficulty) : 2;
      const ledger = loadOrCreateLedger(chainPath, difficulty);
      const block = ledger.mineBlock(miner);
      writeJson(chainPath, ledger.toJSON());
      console.log(
        JSON.stringify(
          {
            mined: true,
            blockIndex: block.header.index,
            hash: block.hash,
            merkleRoot: block.header.merkleRoot,
            txCount: block.transactions.length,
            minerBalance: formatPQP(ledger.getBalance(miner)),
          },
          null,
          2,
        ),
      );
      break;
    }

    case 'balance': {
      const chainPath = requireFlag(flags, 'chain');
      const address = requireFlag(flags, 'address');
      const ledger = loadOrCreateLedger(chainPath);
      const quarks = ledger.getBalance(address);
      console.log(
        JSON.stringify(
          {
            address,
            quarks,
            formatted: formatPQP(quarks),
            nonce: ledger.getNonce(address),
          },
          null,
          2,
        ),
      );
      break;
    }

    case 'send': {
      const chainPath = requireFlag(flags, 'chain');
      const fromFile = requireFlag(flags, 'from');
      const to = requireFlag(flags, 'to');
      const amountQuarks = toQuarks(requireFlag(flags, 'amount'));
      const fee = flags.fee ? Number(flags.fee) : 10;
      const memo = typeof flags.memo === 'string' ? flags.memo : '';

      const wallet = AgentWallet.fromJSON(readJson(fromFile), { passphrase });
      const ledger = loadOrCreateLedger(chainPath);
      const tx = createSignedTx({
        wallet,
        type: TX_TYPES.TRANSFER,
        nonce: ledger.getPendingNonce(wallet.address),
        fee,
        to,
        amount: amountQuarks,
        memo,
      });
      ledger.submitTransaction(tx);

      let minedBlock = null;
      if (flags.mine) {
        minedBlock = ledger.mineBlock(wallet.address);
      }
      writeJson(chainPath, ledger.toJSON());
      console.log(
        JSON.stringify(
          {
            txId: tx.txId,
            from: tx.from,
            to: tx.to,
            amount: formatPQP(tx.amount),
            minedInBlock: minedBlock ? minedBlock.header.index : null,
          },
          null,
          2,
        ),
      );
      break;
    }

    case 'validate': {
      const chainPath = requireFlag(flags, 'chain');
      const ledger = PQLedger.fromJSON(readJson(chainPath));
      const status = ledger.validateChain();
      console.log(JSON.stringify(status, null, 2));
      break;
    }

    case 'node': {
      const port = flags.port ? Number(flags.port) : 8402;
      const ledger =
        typeof flags.chain === 'string'
          ? loadOrCreateLedger(flags.chain)
          : new PQLedger({ difficulty: 2 });
      const providerWallet =
        typeof flags.provider === 'string'
          ? AgentWallet.fromJSON(readJson(flags.provider), { passphrase })
          : AgentWallet.generate({ label: 'node-provider' });
      const adminToken =
        typeof flags['admin-token'] === 'string'
          ? flags['admin-token']
          : process.env.QUANTUM_PAY_ADMIN_TOKEN || null;
      const statePath =
        typeof flags.state === 'string'
          ? flags.state
          : typeof flags.chain === 'string'
            ? `${flags.chain}.node-state.json`
            : null;

      const server = createNodeServer({
        ledger,
        providerWallet,
        adminToken,
        statePath,
      });
      server.listen(port, '127.0.0.1', () => {
        console.log(
          JSON.stringify(
            {
              listening: `http://127.0.0.1:${port}`,
              providerAddress: providerWallet.address,
              height: ledger.getHeight(),
              miningEnabled: Boolean(adminToken),
              statePath,
            },
            null,
            2,
          ),
        );
      });
      break;
    }

    default:
      throw new Error(`Unknown command "${cmd}". Run "quantum-pay --help" for usage.`);
  }
}

main().catch((err) => {
  console.error(`[quantum-pay error] ${err.code ? `${err.code}: ` : ''}${err.message}`);
  process.exitCode = 1;
});
