// 密钥交换模式选择（客户端传哪种用哪种）：混合（ECDH + ML-KEM-768）、
// 纯 PQC（只用 ML-KEM-768）、纯 ECDH——导入/导出的私钥保护通道端到端
import { test } from 'node:test';
import assert from 'node:assert/strict';
import Database from 'better-sqlite3';

import { ALL_TABLE_SQLS } from '../sgx-enclave/src/database/schema.js';
import { SessionManager } from '../sgx-enclave/src/modules/key-management/session-manager.js';
import { KeyImporter } from '../sgx-enclave/src/modules/key-management/key-import.js';
import { KeyExporter } from '../sgx-enclave/src/modules/key-management/key-export.js';
import {
  generateECDHKeyPair, generateHybridKeyPair, generateKemKeyPair,
  encapsulateHybrid, decapsulateHybrid,
  encapsulateKem, decapsulateKem,
  deriveSharedSecret, deriveHybridSharedSecret, derivePqcSharedSecret,
  encrypt, decrypt,
} from '../sgx-enclave/src/modules/key-management/ecdh.js';

const USER = 'user-hybrid';
const TEST_PRIVKEY = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';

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

// 客户端侧：用会话给出的两把 enclave 公钥算出会话密钥并加密明文
function clientEncryptForImport(session, plaintext) {
  const client = generateECDHKeyPair();
  const { kemCiphertext, kemSharedSecret } = encapsulateHybrid(session.enclaveKemPublicKey);
  const key = deriveHybridSharedSecret(client.privateKey, session.enclavePublicKey, kemSharedSecret);
  return { peerPublicKey: client.publicKey, kemCiphertext, encryptedData: encrypt(key, plaintext) };
}

async function importTestKey(importer) {
  const session = await importer.initImport(USER, 'private_key', 300, null);
  const { peerPublicKey, kemCiphertext, encryptedData } = clientEncryptForImport(session, TEST_PRIVKEY);
  await importer.completeImport(session.sessionId, peerPublicKey, encryptedData, null, [{ chainId: 1, coinType: 60 }], null, kemCiphertext);
  return session;
}

test('import: hybrid session is the default, client hybrid encryption round-trips into a stored wallet', async () => {
  const { db, importer } = makeStack();
  const session = await importTestKey(importer);
  assert.equal(session.keyType, 'hybrid');
  assert.ok(session.enclavePublicKey && session.enclaveKemPublicKey);

  const rows = db.prepare('SELECT wallet_id, private_key FROM wallets WHERE user_id = ?').all(USER);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].private_key.replace(/^0x/, '').toLowerCase(), TEST_PRIVKEY);
});

test('import: a KEM ciphertext from a different encapsulation cannot decrypt (secrets are bound per-session)', async () => {
  const { importer } = makeStack();
  const session = await importer.initImport(USER, 'private_key', 300, null);
  const good = clientEncryptForImport(session, TEST_PRIVKEY);
  const other = encapsulateHybrid(session.enclaveKemPublicKey); // 同公钥、另一份秘密
  await assert.rejects(
    () => importer.completeImport(session.sessionId, good.peerPublicKey, good.encryptedData, null, [{ chainId: 1, coinType: 60 }], null, other.kemCiphertext)
  );
});

test('export: hybrid mode encrypts wallet data under the combined secret; client recovers the private key', async () => {
  const { db, importer, exporter } = makeStack();
  await importTestKey(importer);
  const walletId = db.prepare('SELECT wallet_id FROM wallets WHERE user_id = ?').get(USER).wallet_id;

  const clientEcdh = generateECDHKeyPair();
  const clientKem = generateHybridKeyPair();
  const res = await exporter.initiateExport(USER, [{ walletId, addresses: [] }], {
    peerPublicKey: clientEcdh.publicKey,
    peerKemPublicKey: clientKem.kemPublicKey,
  });
  assert.equal(res.keyType, 'hybrid');
  assert.ok(res.enclavePublicKey && res.kemCiphertext && res.encryptedWalletData);

  const kemSecret = decapsulateHybrid(clientKem.kemSecretKey, res.kemCiphertext);
  const key = deriveHybridSharedSecret(clientEcdh.privateKey, res.enclavePublicKey, kemSecret);
  const plaintext = decrypt(key, res.encryptedWalletData.ciphertext, res.encryptedWalletData.iv, res.encryptedWalletData.authTag).toString('utf8');
  assert.ok(plaintext.toLowerCase().includes(TEST_PRIVKEY));
});

test('export: without a KEM public key the legacy ECDH mode still works (rolling-upgrade peers)', async () => {
  const { db, importer, exporter } = makeStack();
  await importTestKey(importer);
  const walletId = db.prepare('SELECT wallet_id FROM wallets WHERE user_id = ?').get(USER).wallet_id;

  const client = generateECDHKeyPair();
  const res = await exporter.initiateExport(USER, [{ walletId, addresses: [] }], { peerPublicKey: client.publicKey });
  assert.equal(res.keyType, 'ecdh');
});

// 客户端侧：纯 PQC 导入——向会话的 enclave KEM 公钥封装，KEM 秘密单独派生会话密钥
function clientEncryptForPqcImport(session, plaintext) {
  const { kemCiphertext, kemSharedSecret } = encapsulateKem(session.enclaveKemPublicKey);
  const key = derivePqcSharedSecret(kemSharedSecret);
  return { kemCiphertext, encryptedData: encrypt(key, plaintext) };
}

test('import: client selecting pqc gets a KEM-only session; PQC-only encryption round-trips into a stored wallet', async () => {
  const { db, importer } = makeStack();
  const session = await importer.initImport(USER, 'private_key', 300, null, 'pqc');
  assert.equal(session.keyType, 'pqc');
  assert.ok(session.enclaveKemPublicKey);
  assert.equal(session.enclavePublicKey, undefined);

  const { kemCiphertext, encryptedData } = clientEncryptForPqcImport(session, TEST_PRIVKEY);
  await importer.completeImport(session.sessionId, null, encryptedData, null, [{ chainId: 1, coinType: 60 }], null, kemCiphertext);

  const rows = db.prepare('SELECT wallet_id, private_key FROM wallets WHERE user_id = ?').all(USER);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].private_key.replace(/^0x/, '').toLowerCase(), TEST_PRIVKEY);
});

test('import: a KEM ciphertext from a different PQC encapsulation cannot decrypt', async () => {
  const { importer } = makeStack();
  const session = await importer.initImport(USER, 'private_key', 300, null, 'pqc');
  const good = clientEncryptForPqcImport(session, TEST_PRIVKEY);
  const other = encapsulateKem(session.enclaveKemPublicKey); // 同公钥、另一份秘密
  await assert.rejects(
    () => importer.completeImport(session.sessionId, null, good.encryptedData, null, [{ chainId: 1, coinType: 60 }], null, other.kemCiphertext)
  );
});

test('import: client selecting ecdh gets an ECDH-only session (no KEM material) and it round-trips', async () => {
  const { db, importer } = makeStack();
  const session = await importer.initImport(USER, 'private_key', 300, null, 'ecdh');
  assert.equal(session.keyType, 'ecdh');
  assert.ok(session.enclavePublicKey);
  assert.equal(session.enclaveKemPublicKey, undefined);

  const client = generateECDHKeyPair();
  const key = deriveSharedSecret(client.privateKey, session.enclavePublicKey);
  await importer.completeImport(session.sessionId, client.publicKey, encrypt(key, TEST_PRIVKEY), null, [{ chainId: 1, coinType: 60 }], null, null);

  const rows = db.prepare('SELECT wallet_id, private_key FROM wallets WHERE user_id = ?').all(USER);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].private_key.replace(/^0x/, '').toLowerCase(), TEST_PRIVKEY);
});

test('import: an unsupported keyType selection is rejected', async () => {
  const { importer } = makeStack();
  await assert.rejects(() => importer.initImport(USER, 'private_key', 300, null, 'unknown-mode'));
});

test('export: client passing only a KEM public key gets PQC mode; KEM-only derivation recovers the private key', async () => {
  const { db, importer, exporter } = makeStack();
  await importTestKey(importer);
  const walletId = db.prepare('SELECT wallet_id FROM wallets WHERE user_id = ?').get(USER).wallet_id;

  const clientKem = generateKemKeyPair();
  const res = await exporter.initiateExport(USER, [{ walletId, addresses: [] }], {
    peerKemPublicKey: clientKem.kemPublicKey,
  });
  assert.equal(res.keyType, 'pqc');
  assert.ok(res.kemCiphertext && res.encryptedWalletData);
  assert.equal(res.enclavePublicKey, undefined);

  const kemSecret = decapsulateKem(clientKem.kemSecretKey, res.kemCiphertext);
  const key = derivePqcSharedSecret(kemSecret);
  const plaintext = decrypt(key, res.encryptedWalletData.ciphertext, res.encryptedWalletData.iv, res.encryptedWalletData.authTag).toString('utf8');
  assert.ok(plaintext.toLowerCase().includes(TEST_PRIVKEY));
});
