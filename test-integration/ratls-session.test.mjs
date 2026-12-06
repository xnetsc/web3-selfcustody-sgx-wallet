/**
 * RA-TLS PQC 会话层测试 —— 门内 ML-KEM 密钥交换 + 密封传输
 *
 * - 双方由各自视角派生的会话：发送/接收方向密钥交叉一致
 * - 密封信封双向往返；重放、乱序、篡改、明文混入、错会话一律解不开
 * - KEM 密文签名（pqc-identity）：验签通过；密文或任一证书哈希被改即失败
 *
 * 运行: node --test test-integration/ratls-session.test.mjs
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'module';
import { deriveRatlsSession, sealMessage, openMessage } from '../sgx-enclave/src/modules/pqc/ratls-session.js';
import { generateKemKeyPair, encapsulateKem, decapsulateKem } from '../sgx-enclave/src/modules/key-management/ecdh.js';
import { PqcIdentity, verifyKemCiphertext } from '../sgx-enclave/src/modules/pqc/pqc-identity.js';

const require_fn = createRequire(import.meta.url);
const Database = require_fn('../sgx-enclave/node_modules/better-sqlite3');

const CERT_A = 'aa'.repeat(32);
const CERT_B = 'bb'.repeat(32);

// 模拟一次完整的门内 KEM 互换，返回双方各自视角的会话
function establishSessions() {
  const kemA = generateKemKeyPair();
  const kemB = generateKemKeyPair();
  const encByA = encapsulateKem(kemB.kemPublicKey); // A 向 B 封装
  const encByB = encapsulateKem(kemA.kemPublicKey); // B 向 A 封装
  const secretAtB = decapsulateKem(kemB.kemSecretKey, encByA.kemCiphertext).toString('hex');
  const secretAtA = decapsulateKem(kemA.kemSecretKey, encByB.kemCiphertext).toString('hex');
  const sessionA = deriveRatlsSession({
    ownCertPubKeyHash: CERT_A, peerCertPubKeyHash: CERT_B,
    ownOutSecretHex: encByA.kemSharedSecret.toString('hex'), peerInSecretHex: secretAtA,
  });
  const sessionB = deriveRatlsSession({
    ownCertPubKeyHash: CERT_B, peerCertPubKeyHash: CERT_A,
    ownOutSecretHex: encByB.kemSharedSecret.toString('hex'), peerInSecretHex: secretAtB,
  });
  return { sessionA, sessionB };
}

test('ratls session: directional keys cross-match between the two endpoints', () => {
  const { sessionA, sessionB } = establishSessions();
  assert.ok(sessionA.sendKey.equals(sessionB.recvKey));
  assert.ok(sessionA.recvKey.equals(sessionB.sendKey));
  assert.ok(!sessionA.sendKey.equals(sessionA.recvKey));
});

test('ratls session: sealed messages round-trip in both directions', () => {
  const { sessionA, sessionB } = establishSessions();
  const m1 = sealMessage(sessionA, '{"type":"handshake","nodeId":"A"}');
  assert.equal(openMessage(sessionB, m1), '{"type":"handshake","nodeId":"A"}');
  const m2 = sealMessage(sessionB, '{"type":"pin-check"}');
  assert.equal(openMessage(sessionA, m2), '{"type":"pin-check"}');
  // 计数器独立推进：第二条 A→B 仍可开
  const m3 = sealMessage(sessionA, 'third');
  assert.equal(openMessage(sessionB, m3), 'third');
});

test('ratls session: replay, out-of-order, tampering and plaintext are all rejected', () => {
  const { sessionA, sessionB } = establishSessions();
  const m1 = sealMessage(sessionA, 'one');
  const m2 = sealMessage(sessionA, 'two');
  assert.equal(openMessage(sessionB, m2), null); // 乱序：先到第二条
  assert.equal(openMessage(sessionB, m1), 'one');
  assert.equal(openMessage(sessionB, m1), null); // 重放：同一信封第二次
  assert.equal(openMessage(sessionB, m2), 'two');

  const m3 = sealMessage(sessionA, 'three');
  const tampered = JSON.parse(m3);
  tampered.d = Buffer.from('x'.repeat(40)).toString('base64');
  assert.equal(openMessage(sessionB, JSON.stringify(tampered)), null); // 篡改密文
  assert.equal(openMessage(sessionB, '{"type":"handshake"}'), null); // 明文混入
  assert.equal(openMessage(sessionB, 'not json'), null);
});

test('ratls session: a session derived from different secrets cannot open the envelope', () => {
  const { sessionA } = establishSessions();
  const other = establishSessions();
  const m = sealMessage(sessionA, 'secret');
  assert.equal(openMessage(other.sessionB, m), null);
});

test('kem ciphertext signature: verifies against the identity key and binds both cert hashes', () => {
  const identity = new PqcIdentity({
    connectionManager: { db: new Database(':memory:') },
    measurementProvider: () => ({ mrenclave: 'a1'.repeat(32), mrsigner: 'a2'.repeat(32), isvprodid: 1, isvsvn: 1 }),
  });
  const signed = { ciphertext: 'cd'.repeat(1088), ownCertPubKeyHash: CERT_A, peerCertPubKeyHash: CERT_B };
  const signature = identity.signKemCiphertext(signed);
  const pub = identity.getPublicKeyHex();
  assert.equal(verifyKemCiphertext(pub, signed, signature), true);
  assert.equal(verifyKemCiphertext(pub, { ...signed, ciphertext: 'ef'.repeat(1088) }, signature), false);
  assert.equal(verifyKemCiphertext(pub, { ...signed, peerCertPubKeyHash: CERT_A }, signature), false);
  assert.equal(verifyKemCiphertext(pub, { ...signed, ownCertPubKeyHash: CERT_B }, signature), false);
});
