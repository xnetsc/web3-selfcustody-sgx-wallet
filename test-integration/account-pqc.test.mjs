// 账户钥匙成对 PQC：新建/导入钱包行带成对 ML-DSA 钥匙，签名点可对同一摘要副签并验过
import { test } from 'node:test';
import assert from 'node:assert/strict';
import Database from 'better-sqlite3';

import { ALL_TABLE_SQLS } from '../sgx-enclave/src/database/schema.js';
import { WalletManager } from '../sgx-enclave/src/modules/wallet-management/wallet-manager.js';
import { TransactionSigner } from '../sgx-enclave/src/modules/signing/transaction-signer.js';
import { createCoSignature, verifyCoSignature, requireCoSignature, generateAccountPqcKeyPair } from '../sgx-enclave/src/modules/pqc/account-keys.js';

function makeDb() {
  const db = new Database(':memory:');
  for (const t of ALL_TABLE_SQLS) {
    db.exec(t.sql);
    for (const idx of t.indexes || []) db.exec(idx);
  }
  return db;
}

function makeFakeEngine(db) {
  let counter = 0;
  const adapter = {
    all: (sql, params = []) => db.prepare(sql).all(...params),
    run: (sql, params = []) => db.prepare(sql).run(...params),
    get: (sql, params = []) => db.prepare(sql).get(...params),
    query: (sql, params = []) => db.prepare(sql).all(...params),
  };
  return {
    nodeId: 'test-node',
    hlc: { tick: () => String(++counter).padStart(16, '0') },
    async write(fn, _shardKey) {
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

function makeWalletManager(db) {
  const connMgr = {
    readQuery: (sql, params = []) => db.prepare(sql).all(...params),
    writeQuery: (sql, params = []) => db.prepare(sql).run(...params),
  };
  return new WalletManager(connMgr, makeFakeEngine(db));
}

test('native wallet creation stores an independent PQC pair on every row', async () => {
  const db = makeDb();
  const wm = makeWalletManager(db);
  const created = await wm.createNativeWallet('user-1', null, [{ chainId: 1, coinType: 60 }]);
  const rows = db.prepare('SELECT pqc_public_key, pqc_private_key FROM wallets WHERE user_id = ?').all('user-1');
  assert.equal(rows.length, created.wallets.length);
  for (const row of rows) {
    assert.equal(row.pqc_public_key.length, 1952 * 2);
    assert.equal(row.pqc_private_key.length, 4032 * 2);
  }
  // 取钱包时带出成对字段
  const w = await wm.getWalletByAddress('user-1', 1, created.wallets[0].address);
  assert.equal(w.pqcPublicKey, rows[0].pqc_public_key);
});

test('imported private-key wallet also gets a pair; co-signature over the tx digest verifies', async () => {
  const db = makeDb();
  const wm = makeWalletManager(db);
  const priv = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
  const { address } = await wm.importPrivateKey('user-2', null, priv, 1, 60);
  const w = await wm.getWalletByAddress('user-2', 1, address);
  assert.ok(w.pqcPublicKey && w.pqcPrivateKey);

  const signer = new TransactionSigner({}, {});
  const result = signer.signRawTransaction({
    type: 0, chainId: 1, to: '0x000000000000000000000000000000000000dEaD',
    value: '1000', data: '0x', nonce: 0, gasLimit: 21000, gasPrice: '1000000000',
  }, '0x' + priv);
  assert.ok(result.unsignedHash);
  const co = createCoSignature(w, result.unsignedHash);
  assert.ok(co);
  assert.equal(co.publicKey, w.pqcPublicKey);
  assert.equal(verifyCoSignature(co.publicKey, result.unsignedHash, co.signature), true);
});

test('requireCoSignature: no pair returns null; a present pair must produce or throw', () => {
  const digest = 'ab'.repeat(32);
  assert.equal(requireCoSignature({ pqcPublicKey: null, pqcPrivateKey: null }, digest), null);
  assert.equal(requireCoSignature({}, digest), null);

  const pair = generateAccountPqcKeyPair();
  const row = { pqcPublicKey: pair.publicKey, pqcPrivateKey: pair.secretKey };
  const co = requireCoSignature(row, digest);
  assert.ok(co);
  assert.equal(verifyCoSignature(co.publicKey, digest, co.signature), true);

  // 有钥匙却产不出副签（摘要缺失 / 私钥材料损坏）一律抛错，不许退回无副签
  assert.throws(() => requireCoSignature(row, null));
  assert.throws(() => requireCoSignature({ pqcPublicKey: pair.publicKey, pqcPrivateKey: 'abcd' }, digest));
});
