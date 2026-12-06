// PQC 身份（ML-DSA-65）：首次生成即落盘、身份信息整组签名、声明绑定哈希
import { test } from 'node:test';
import assert from 'node:assert/strict';
import Database from 'better-sqlite3';
import { createHash } from 'crypto';
import { PqcIdentity, verifyIdentityInfo, verifyIdentityQuote, verifyDeclaration, attestationBoundHash } from '../sgx-enclave/src/modules/pqc/pqc-identity.js';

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

test('hasIdentityKey only checks, never creates: false on a fresh store until initialization establishes the pair', () => {
  const db = new Database(':memory:');
  const a = makeIdentity(db);
  assert.equal(a.hasIdentityKey(), false);
  assert.equal(a.hasIdentityKey(), false); // 查两次还是没有：检查本身不建钥匙
  a.ensureKey(); // 初始化确立钥匙
  assert.equal(a.hasIdentityKey(), true);
  const b = makeIdentity(db); // 同一存储的另一实例：查得到已确立的那对
  assert.equal(b.hasIdentityKey(), true);
  assert.equal(b.getPublicKeyHex(), a.getPublicKeyHex());
});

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

// 按真实 Quote 布局（48 字节头 + 384 字节报告体）造一份绑定给定签名原文的 Quote
function fakeQuoteProvider(measurement) {
  return (payload) => {
    const quote = Buffer.alloc(48 + 384 + 4);
    const body = quote.subarray(48, 48 + 384);
    Buffer.from(measurement.mrenclave, 'hex').copy(body, 64);
    Buffer.from(measurement.mrsigner, 'hex').copy(body, 128);
    body.writeUInt16LE(measurement.isvprodid, 256);
    body.writeUInt16LE(measurement.isvsvn, 258);
    createHash('sha256').update(payload).digest().copy(body, 320);
    return quote.toString('hex');
  };
}

test('identity info carries an SGX quote bound to the signed payload: binding verifies, tamper breaks it', () => {
  const id = new PqcIdentity({
    connectionManager: { db: new Database(':memory:') },
    measurementProvider: () => MEASUREMENT,
    quoteProvider: fakeQuoteProvider(MEASUREMENT),
  });
  const info = id.getIdentityInfo();
  assert.ok(info.attestationQuote, 'quote attached');
  assert.equal(verifyIdentityQuote(info), true);

  // 度量被改：Quote 报告体度量与自称度量对不上
  assert.equal(verifyIdentityQuote({ ...info, mrenclave: 'cc'.repeat(32) }), false);
  // 公钥被换：签名原文变了，REPORTDATA 的哈希对不上
  assert.equal(verifyIdentityQuote({ ...info, pqcPublicKey: makeIdentity(new Database(':memory:')).getPublicKeyHex() }), false);
});

test('without a quote (non-SGX) the field is null and quote verification fails closed', () => {
  const id = new PqcIdentity({
    connectionManager: { db: new Database(':memory:') },
    measurementProvider: () => MEASUREMENT,
    quoteProvider: () => '',
  });
  const info = id.getIdentityInfo();
  assert.equal(info.attestationQuote, null);
  assert.equal(verifyIdentityQuote(info), false);
  assert.equal(verifyIdentityInfo(info), true);
});
