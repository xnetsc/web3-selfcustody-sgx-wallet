// 密钥交换模式：只有 RSA / ECC / PQC 三种，由客户端传入的公钥字段名
// 区分（rsaPublicKey / ecdhPublicKey / kemPublicKey），必须且只能传一种。
// 导入/导出的私钥保护通道按三种模式各做端到端往返。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import Database from 'better-sqlite3';

import { ALL_TABLE_SQLS } from '../sgx-enclave/src/database/schema.js';
import { SessionManager } from '../sgx-enclave/src/modules/key-management/session-manager.js';
import { KeyImporter } from '../sgx-enclave/src/modules/key-management/key-import.js';
import { KeyExporter } from '../sgx-enclave/src/modules/key-management/key-export.js';
import {
  generateECDHKeyPair, generateKemKeyPair,
  decapsulateKem,
  deriveSharedSecret, derivePqcSharedSecret,
  encrypt, decrypt,
} from '../sgx-enclave/src/modules/key-management/ecdh.js';

const USER = 'user-modes';
const TEST_PRIVKEY = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
const CHAINS = [{ chainId: 1, coinType: 60 }];

function makeDb() {
  const db = new Database(':memory:');
  for (const t of ALL_TABLE_SQLS) {
    db.exec(t.sql);
    for (const idx of t.indexes || []) db.exec(idx);
  }
  return db;
}

function makeConnMgr(db) {
  return {
    readQuery(sql, params = []) { return db.prepare(sql).all(...params); },
    writeQuery(sql, params = []) { return db.prepare(sql).run(...params); },
  };
}

function makeFakeEngine(db) {
  let counter = 0;
  const adapter = {
    all: (sql, params = []) => db.prepare(sql).all(...params),
    run: (sql, params = []) => db.prepare(sql).run(...params),
    get: (sql, params = []) => db.prepare(sql).get(...params),
    query: (sql, params = []) => db.prepare(sql).run(...params),
  };
  return {
    nodeId: 'test-node',
    hlc: { tick: () => String(++counter).padStart(16, '0') },
    async write(fn) {
      db.exec('BEGIN');
      try {
        const result = await fn(adapter);
        db.exec('COMMIT');
        return result;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    },
  };
}

function makeStack() {
  const db = makeDb();
  const connMgr = makeConnMgr(db);
  const engine = makeFakeEngine(db);
  const sessionManager = new SessionManager(connMgr, engine);
  const importer = new KeyImporter(sessionManager, {}, { engine });
  const exporter = new KeyExporter({}, connMgr, { engine });
  return { db, importer, exporter };
}

function makeRsaKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return {
    publicPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function rsaDecryptAesKey(privatePem, encryptedAESKey) {
  return crypto.privateDecrypt(
    { key: privatePem, padding: crypto.constants.RSA_PKCS1_PADDING },
    Buffer.from(encryptedAESKey, 'base64')
  );
}

function storedPrivKey(db) {
  const rows = db.prepare('SELECT private_key FROM wallets WHERE user_id = ?').all(USER);
  assert.equal(rows.length, 1);
  return rows[0].private_key.replace(/^0x/, '').toLowerCase();
}

// ---- 导入 ----

test('import ecc: client passes ecdhPublicKey; enclave returns its ephemeral key and the round-trip stores the wallet', async () => {
  const { db, importer } = makeStack();
  const client = generateECDHKeyPair();
  const session = await importer.initImport(USER, 'private_key', 300, { ecdhPublicKey: client.publicKey });
  assert.equal(session.keyType, 'ecc');
  assert.ok(session.enclavePublicKey);
  assert.equal(session.kemCiphertext, undefined);

  const key = deriveSharedSecret(client.privateKey, session.enclavePublicKey);
  await importer.completeImport(session.sessionId, encrypt(key, TEST_PRIVKEY), null, CHAINS);
  assert.equal(storedPrivKey(db), TEST_PRIVKEY);
});

test('import ecc: data encrypted under a different key cannot be imported', async () => {
  const { importer } = makeStack();
  const client = generateECDHKeyPair();
  const session = await importer.initImport(USER, 'private_key', 300, { ecdhPublicKey: client.publicKey });
  const wrongKey = deriveSharedSecret(generateECDHKeyPair().privateKey, session.enclavePublicKey);
  await assert.rejects(() => importer.completeImport(session.sessionId, encrypt(wrongKey, TEST_PRIVKEY), null, CHAINS));
});

test('import pqc: client passes kemPublicKey; enclave encapsulates and the round-trip stores the wallet', async () => {
  const { db, importer } = makeStack();
  const clientKem = generateKemKeyPair();
  const session = await importer.initImport(USER, 'private_key', 300, { kemPublicKey: clientKem.kemPublicKey });
  assert.equal(session.keyType, 'pqc');
  assert.ok(session.kemCiphertext);
  assert.equal(session.enclavePublicKey, undefined);

  const kemSecret = decapsulateKem(clientKem.kemSecretKey, session.kemCiphertext);
  const key = derivePqcSharedSecret(kemSecret);
  await importer.completeImport(session.sessionId, encrypt(key, TEST_PRIVKEY), null, CHAINS);
  assert.equal(storedPrivKey(db), TEST_PRIVKEY);
});

test('import rsa: client passes rsaPublicKey; enclave returns an RSA-wrapped AES key and the round-trip stores the wallet', async () => {
  const { db, importer } = makeStack();
  const rsa = makeRsaKeyPair();
  const session = await importer.initImport(USER, 'private_key', 300, { rsaPublicKey: rsa.publicPem });
  assert.equal(session.keyType, 'rsa-2048');
  assert.ok(session.encryptedAESKey);

  const aesKey = rsaDecryptAesKey(rsa.privatePem, session.encryptedAESKey);
  await importer.completeImport(session.sessionId, encrypt(aesKey, TEST_PRIVKEY), null, CHAINS);
  assert.equal(storedPrivKey(db), TEST_PRIVKEY);
});

test('import: no key exchange field is rejected (a mode must be passed)', async () => {
  const { importer } = makeStack();
  await assert.rejects(() => importer.initImport(USER, 'private_key', 300, {}), /Exactly one key exchange field/);
  await assert.rejects(() => importer.initImport(USER, 'private_key', 300), /Exactly one key exchange field/);
});

test('import: two key exchange fields are rejected (modes are not combinable)', async () => {
  const { importer } = makeStack();
  const client = generateECDHKeyPair();
  const clientKem = generateKemKeyPair();
  await assert.rejects(
    () => importer.initImport(USER, 'private_key', 300, { ecdhPublicKey: client.publicKey, kemPublicKey: clientKem.kemPublicKey }),
    /Exactly one key exchange field/
  );
});

// ---- 导出 ----

async function seedWallet(importer) {
  const client = generateECDHKeyPair();
  const session = await importer.initImport(USER, 'private_key', 300, { ecdhPublicKey: client.publicKey });
  const key = deriveSharedSecret(client.privateKey, session.enclavePublicKey);
  await importer.completeImport(session.sessionId, encrypt(key, TEST_PRIVKEY), null, CHAINS);
}

function decryptExport(key, res) {
  return decrypt(key, res.encryptedWalletData.ciphertext, res.encryptedWalletData.iv, res.encryptedWalletData.authTag).toString('utf8');
}

test('export ecc: client passes ecdhPublicKey and recovers the private key', async () => {
  const { db, importer, exporter } = makeStack();
  await seedWallet(importer);
  const walletId = db.prepare('SELECT wallet_id FROM wallets WHERE user_id = ?').get(USER).wallet_id;

  const client = generateECDHKeyPair();
  const res = await exporter.initiateExport(USER, [{ walletId, addresses: [] }], { ecdhPublicKey: client.publicKey });
  assert.equal(res.keyType, 'ecc');
  assert.ok(res.enclavePublicKey && res.encryptedWalletData);

  const key = deriveSharedSecret(client.privateKey, res.enclavePublicKey);
  assert.ok(decryptExport(key, res).toLowerCase().includes(TEST_PRIVKEY));
});

test('export pqc: client passes kemPublicKey and recovers the private key', async () => {
  const { db, importer, exporter } = makeStack();
  await seedWallet(importer);
  const walletId = db.prepare('SELECT wallet_id FROM wallets WHERE user_id = ?').get(USER).wallet_id;

  const clientKem = generateKemKeyPair();
  const res = await exporter.initiateExport(USER, [{ walletId, addresses: [] }], { kemPublicKey: clientKem.kemPublicKey });
  assert.equal(res.keyType, 'pqc');
  assert.ok(res.kemCiphertext && res.encryptedWalletData);
  assert.equal(res.enclavePublicKey, undefined);

  const kemSecret = decapsulateKem(clientKem.kemSecretKey, res.kemCiphertext);
  const key = derivePqcSharedSecret(kemSecret);
  assert.ok(decryptExport(key, res).toLowerCase().includes(TEST_PRIVKEY));
});

test('export rsa: client passes rsaPublicKey and recovers the private key', async () => {
  const { db, importer, exporter } = makeStack();
  await seedWallet(importer);
  const walletId = db.prepare('SELECT wallet_id FROM wallets WHERE user_id = ?').get(USER).wallet_id;

  const rsa = makeRsaKeyPair();
  const res = await exporter.initiateExport(USER, [{ walletId, addresses: [] }], { rsaPublicKey: rsa.publicPem });
  assert.equal(res.keyType, 'rsa-2048');
  assert.ok(res.encryptedAESKey && res.encryptedWalletData);

  const aesKey = rsaDecryptAesKey(rsa.privatePem, res.encryptedAESKey);
  assert.ok(decryptExport(aesKey, res).toLowerCase().includes(TEST_PRIVKEY));
});

test('export: no key exchange field, or two fields, is rejected', async () => {
  const { db, importer, exporter } = makeStack();
  await seedWallet(importer);
  const walletId = db.prepare('SELECT wallet_id FROM wallets WHERE user_id = ?').get(USER).wallet_id;
  const info = [{ walletId, addresses: [] }];

  await assert.rejects(() => exporter.initiateExport(USER, info, {}), /Exactly one key exchange field/);
  const client = generateECDHKeyPair();
  const clientKem = generateKemKeyPair();
  await assert.rejects(
    () => exporter.initiateExport(USER, info, { ecdhPublicKey: client.publicKey, kemPublicKey: clientKem.kemPublicKey }),
    /Exactly one key exchange field/
  );
});
