import crypto from 'node:crypto';
import {
  LedgerError,
  fromBase64Url,
  sha3Hex,
  toBase64Url,
} from './crypto.js';

export const WALLET_LEVELS = Object.freeze({
  L1: Object.freeze({ level: 'L1', dsa: 'ml-dsa-44' }),
  L3: Object.freeze({ level: 'L3', dsa: 'ml-dsa-65' }),
  L5: Object.freeze({ level: 'L5', dsa: 'ml-dsa-87' }),
});

/**
 * Derive a checksummed post-quantum address (`pq1<40-hex><4-checksum>`)
 * from an ML-DSA public key (base64url SPKI DER) and security level.
 *
 * @param {'L1'|'L3'|'L5'} level
 * @param {string} publicKeyB64
 * @returns {string}
 */
export function deriveAddress(level, publicKeyB64) {
  if (!WALLET_LEVELS[level]) {
    throw new LedgerError('UNSUPPORTED_LEVEL', `Unsupported wallet level: ${level}`);
  }
  const body = `pq1${sha3Hex(`pq-pay/addr-v1|${level}|${publicKeyB64}`).slice(0, 40)}`;
  const checksum = sha3Hex(`pq-pay/chk-v1|${body}`).slice(0, 4);
  return `${body}${checksum}`;
}

/**
 * Verify that an address matches the `pq1` format and 4-hex SHA3-256 checksum.
 *
 * @param {string} address
 * @returns {boolean}
 */
export function isValidAddress(address) {
  if (typeof address !== 'string' || !/^pq1[0-9a-f]{44}$/.test(address)) {
    return false;
  }
  const body = address.slice(0, 43);
  const checksum = address.slice(43);
  return sha3Hex(`pq-pay/chk-v1|${body}`).slice(0, 4) === checksum;
}

/**
 * Verify an ML-DSA signature given a base64url SPKI public key and level.
 *
 * @param {{ level: 'L1'|'L3'|'L5', publicKey: string, data: Buffer | Uint8Array, signature: string }} params
 * @returns {boolean}
 */
export function verifyMlDsa({ level, publicKey, data, signature }) {
  const profile = WALLET_LEVELS[level];
  if (!profile) {
    throw new LedgerError('UNSUPPORTED_LEVEL', `Unsupported wallet level: ${level}`);
  }
  const keyObj = crypto.createPublicKey({
    key: fromBase64Url(publicKey),
    format: 'der',
    type: 'spki',
  });
  if (keyObj.asymmetricKeyType !== profile.dsa) {
    throw new LedgerError(
      'KEY_TYPE_MISMATCH',
      `Expected ${profile.dsa} key, got ${keyObj.asymmetricKeyType}`,
    );
  }
  return crypto.verify(null, data, keyObj, fromBase64Url(signature));
}

/**
 * Post-quantum ML-DSA (FIPS 204) wallet for an AI agent.
 */
export class AgentWallet {
  /**
   * @param {object} params
   */
  constructor({ label, level, createdAt, privateKey, publicKey }) {
    const profile = WALLET_LEVELS[level];
    if (!profile) {
      throw new LedgerError('UNSUPPORTED_LEVEL', `Unsupported wallet level: ${level}`);
    }
    this.label = label;
    this.level = level;
    this.algorithm = profile.dsa;
    this.createdAt = createdAt;
    this.privateKey = privateKey;
    this.publicKeyObj = publicKey;
    this.publicKey = toBase64Url(publicKey.export({ type: 'spki', format: 'der' }));
    this.address = deriveAddress(level, this.publicKey);
  }

  /**
   * Generate a fresh post-quantum AI agent wallet.
   *
   * @param {{ label?: string, level?: 'L1'|'L3'|'L5' }} [options]
   * @returns {AgentWallet}
   */
  static generate(options = {}) {
    const level = options.level ?? 'L3';
    const profile = WALLET_LEVELS[level];
    if (!profile) {
      throw new LedgerError('UNSUPPORTED_LEVEL', `Unsupported wallet level: ${level}`);
    }
    const { privateKey, publicKey } = crypto.generateKeyPairSync(profile.dsa);
    return new AgentWallet({
      label: options.label ?? 'agent-wallet',
      level,
      createdAt: new Date().toISOString(),
      privateKey,
      publicKey,
    });
  }

  /**
   * Sign bytes with this wallet's ML-DSA private key.
   *
   * @param {Buffer | Uint8Array} data
   * @returns {string} base64url signature
   */
  sign(data) {
    return toBase64Url(crypto.sign(null, data, this.privateKey));
  }

  /**
   * Export wallet to JSON (optionally passphrase-encrypted using scrypt + AES-256-GCM).
   *
   * @param {{ passphrase?: string }} [options]
   * @returns {object}
   */
  exportJSON(options = {}) {
    const payload = {
      v: 'pq-pay/wallet-v1',
      label: this.label,
      level: this.level,
      algorithm: this.algorithm,
      address: this.address,
      createdAt: this.createdAt,
      privateKey: toBase64Url(this.privateKey.export({ type: 'pkcs8', format: 'der' })),
    };

    if (!options.passphrase) return payload;

    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.scryptSync(options.passphrase, salt, 32, { N: 16384, r: 8, p: 1 });
    try {
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      cipher.setAAD(Buffer.from(`pq-pay/wallet-enc-v1|${this.address}`, 'utf8'));
      const ct = Buffer.concat([
        cipher.update(Buffer.from(JSON.stringify(payload), 'utf8')),
        cipher.final(),
      ]);
      return {
        v: 'pq-pay/wallet-enc-v1',
        label: this.label,
        level: this.level,
        address: this.address,
        kdf: { alg: 'scrypt', N: 16384, r: 8, p: 1, salt: toBase64Url(salt) },
        iv: toBase64Url(iv),
        authTag: toBase64Url(cipher.getAuthTag()),
        ciphertext: toBase64Url(ct),
      };
    } finally {
      key.fill(0);
    }
  }

  /**
   * Restore a wallet from JSON exported via `exportJSON`.
   *
   * @param {object} json
   * @param {{ passphrase?: string }} [options]
   * @returns {AgentWallet}
   */
  static fromJSON(json, options = {}) {
    let data = json;
    if (json?.v === 'pq-pay/wallet-enc-v1') {
      if (!options.passphrase) {
        throw new LedgerError('PASSPHRASE_REQUIRED', 'Encrypted wallet requires a passphrase');
      }
      const key = crypto.scryptSync(options.passphrase, fromBase64Url(json.kdf.salt), 32, {
        N: json.kdf.N,
        r: json.kdf.r,
        p: json.kdf.p,
      });
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, fromBase64Url(json.iv));
        decipher.setAAD(Buffer.from(`pq-pay/wallet-enc-v1|${json.address}`, 'utf8'));
        decipher.setAuthTag(fromBase64Url(json.authTag));
        const plain = Buffer.concat([
          decipher.update(fromBase64Url(json.ciphertext)),
          decipher.final(),
        ]);
        data = JSON.parse(plain.toString('utf8'));
      } catch {
        throw new LedgerError('DECRYPTION_FAILED', 'Wrong passphrase or corrupted wallet file');
      } finally {
        key.fill(0);
      }
    }

    if (data?.v !== 'pq-pay/wallet-v1' || typeof data.privateKey !== 'string') {
      throw new LedgerError('INVALID_WALLET', 'Unrecognized wallet JSON format');
    }

    const privateKey = crypto.createPrivateKey({
      key: fromBase64Url(data.privateKey),
      format: 'der',
      type: 'pkcs8',
    });
    const publicKey = crypto.createPublicKey(privateKey);
    const wallet = new AgentWallet({
      label: data.label,
      level: data.level,
      createdAt: data.createdAt,
      privateKey,
      publicKey,
    });
    if (data.address && wallet.address !== data.address) {
      throw new LedgerError('ADDRESS_MISMATCH', 'Wallet keys do not match stored address');
    }
    return wallet;
  }
}
