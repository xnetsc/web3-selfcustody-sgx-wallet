// PQC 身份（ML-DSA-65）：首次生成即落盘、身份信息整组签名、声明绑定哈希
import { test } from 'node:test';
import assert from 'node:assert/strict';
import Database from 'better-sqlite3';
import { PqcIdentity, verifyIdentityInfo, verifyDeclaration, attestationBoundHash } from '../sgx-enclave/src/modules/pqc/pqc-identity.js';

const MEASUREMENT = {
  mrenclave: 'aa'.repeat(32),
  mrsigner: 'bb'.repeat(32),
  isvprodid: 7,
  isvsvn: 3,
};

function makeIdentity(db, measurement = MEASUREMENT) {
  return new PqcIdentity({
    connectionManager: { db },
    measurementProvider: () => measurement,
  });
}

test('first run generates a key and persists it; a second instance over the same store loads the same key', () => {
  const db = new Database(':memory:');
  const a = makeIdentity(db);
  const pubA = a.getPublicKeyHex();
  assert.equal(pubA.length, 1952 * 2); // ML-DSA-65 公钥 1952 字节

  const b = makeIdentity(db);
  assert.equal(b.getPublicKeyHex(), pubA);
});

test('identity info is signed as a whole: verifies as issued, any field tamper breaks it', () => {
  const id = makeIdentity(new Database(':memory:'));
  const info = id.getIdentityInfo();
  assert.equal(info.mrenclave, MEASUREMENT.mrenclave);
  assert.equal(info.isvsvn, 3);
  assert.equal(verifyIdentityInfo(info), true);

  assert.equal(verifyIdentityInfo({ ...info, mrenclave: 'cc'.repeat(32) }), false);
  assert.equal(verifyIdentityInfo({ ...info, isvsvn: 4 }), false);
  assert.equal(verifyIdentityInfo({ ...info, pqcPublicKey: makeIdentity(new Database(':memory:')).getPublicKeyHex() }), false);
});

test('declaration binds the given hash: verifies for that hash only, measurement tamper breaks it', () => {
  const id = makeIdentity(new Database(':memory:'));
  const bound = attestationBoundHash('{"result":1}');
  const decl = id.createDeclaration(bound);
  assert.equal(verifyDeclaration(decl), true);
  assert.equal(verifyDeclaration(decl, bound), true);
  assert.equal(verifyDeclaration(decl, attestationBoundHash('{"result":2}')), false);
  assert.equal(verifyDeclaration({ ...decl, mrsigner: 'dd'.repeat(32) }, bound), false);
});

test('without SGX measurements the info still signs and verifies (fields null)', () => {
  const id = makeIdentity(new Database(':memory:'), null);
  const info = id.getIdentityInfo();
  assert.equal(info.mrenclave, null);
  assert.equal(verifyIdentityInfo(info), true);
});
