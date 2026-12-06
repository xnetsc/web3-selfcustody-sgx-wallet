/**
 * PQC RA-TLS 证书测试 —— ML-DSA-65 自签证书 + 声明内嵌原 Quote 扩展位
 *
 *   1. 生成的证书能被 TLS 栈加载，内嵌声明可提取且绑定哈希就是证书
 *      公钥（SPKI）的 SHA256；
 *   2. 内嵌声明走完整核对（签名 + 合约生效登记）能过；绑定哈希不符、
 *      度量被改都不过；
 *   3. 旧 ECDSA 证书（含 Gramine 形态的 Quote 扩展）提取不到声明，
 *      不会被误认成 PQC 证书；
 *   4. 两张 PQC 证书能完成双向 TLS 1.3 握手并协商出混合组
 *      X25519MLKEM768，服务端能从对端证书里提取声明。
 *
 * 运行: node --test test-integration/ratls-cert.test.mjs
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'module';
import { createHash, X509Certificate } from 'node:crypto';
import { createSecureContext } from 'node:tls';
import tls from 'node:tls';
import { PqcIdentity } from '../sgx-enclave/src/modules/pqc/pqc-identity.js';
import { generatePqcRatlsCertificate, extractEmbeddedDeclaration, isPqcRatlsSupported } from '../sgx-enclave/src/modules/pqc/ratls-cert.js';
import { verifyDeclarationWithRegistry } from '../sgx-enclave/src/modules/pqc/declaration-verifier.js';

const require_fn = createRequire(import.meta.url);
const Database = require_fn('../sgx-enclave/node_modules/better-sqlite3');
const { generateRaTlsCertificate } = require_fn('../sgx-enclave/node_modules/@xnetx/sgx-ra-tls-verify/index.mjs');

const MEASUREMENT = { mrenclave: 'c1'.repeat(32), mrsigner: 'c2'.repeat(32), isvprodid: 1, isvsvn: 1 };

function makeIdentity() {
  return new PqcIdentity({
    connectionManager: { db: new Database(':memory:') },
    measurementProvider: () => MEASUREMENT,
  });
}

function makeRegistryStub(identity, registered = true) {
  return {
    async getActiveEnclaveIdentity(pubKeyHex) {
      if (!registered) return null;
      if (pubKeyHex.replace(/^0x/, '') !== identity.getPublicKeyHex()) return null;
      return { entryId: 1, ...MEASUREMENT, status: 1 };
    },
    async refreshCache() {},
    getPinnedIdentity: () => null,
  };
}

function spkiHashOf(certPem) {
  const spki = new X509Certificate(certPem).publicKey.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(spki).digest('hex');
}

test('PQC cert: supported on this runtime, loads into TLS, declaration extracts and verifies', async () => {
  assert.equal(isPqcRatlsSupported(), true);
  const identity = makeIdentity();
  const { certPem, keyPem, spkiHash } = generatePqcRatlsCertificate({
    makeDeclaration: (h) => identity.createDeclaration(h),
  });
  createSecureContext({ cert: certPem, key: keyPem }); // 加载不过会抛
  assert.equal(spkiHash, spkiHashOf(certPem));

  const decl = extractEmbeddedDeclaration(certPem);
  assert.ok(decl, 'embedded declaration must extract');
  assert.equal(decl.boundHash, spkiHash);
  assert.equal(decl.pqcPublicKey, identity.getPublicKeyHex());

  const registry = makeRegistryStub(identity);
  assert.equal(await verifyDeclarationWithRegistry(decl, registry, spkiHash), true);
  // 绑定哈希对不上（如声明被搬到另一张证书上）→ 不过
  assert.equal(await verifyDeclarationWithRegistry(decl, registry, '00'.repeat(32)), false);
  // 度量被改 → 签名与登记都对不上 → 不过
  const tampered = { ...decl, mrenclave: 'ff'.repeat(32) };
  assert.equal(await verifyDeclarationWithRegistry(tampered, registry, spkiHash), false);
  // 登记缺失 → 不过
  assert.equal(await verifyDeclarationWithRegistry(decl, makeRegistryStub(identity, false), spkiHash), false);
});

test('PQC cert: legacy ECDSA certs (incl. Gramine quote extension) yield no embedded declaration', async () => {
  const withQuote = await generateRaTlsCertificate({
    produceQuote: async () => Buffer.alloc(1024, 7),
    subjectCommonName: 'SGX RA-TLS',
    validityDays: 365,
  });
  assert.equal(extractEmbeddedDeclaration(withQuote.certPem), null);
  const noQuote = await generateRaTlsCertificate({
    produceQuote: async () => null,
    subjectCommonName: 'SGX RA-TLS',
    validityDays: 365,
  });
  assert.equal(extractEmbeddedDeclaration(noQuote.certPem), null);
  assert.equal(extractEmbeddedDeclaration('not a cert'), null);
});

test('PQC cert: mutual TLS 1.3 handshake negotiates the hybrid group; server extracts peer declaration', async () => {
  const idA = makeIdentity();
  const idB = makeIdentity();
  const a = generatePqcRatlsCertificate({ makeDeclaration: (h) => idA.createDeclaration(h) });
  const b = generatePqcRatlsCertificate({ makeDeclaration: (h) => idB.createDeclaration(h) });

  let peerDecl = null;
  const server = tls.createServer(
    { cert: a.certPem, key: a.keyPem, requestCert: true, rejectUnauthorized: false, ecdhCurve: 'X25519MLKEM768' },
    (sock) => {
      peerDecl = extractEmbeddedDeclaration(sock.getPeerCertificate(true).raw);
      sock.end();
    },
  );
  server.on('tlsClientError', (e) => assert.fail('tlsClientError: ' + e.message));
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  const client = tls.connect({
    port: server.address().port, host: '127.0.0.1',
    cert: b.certPem, key: b.keyPem, rejectUnauthorized: false, ecdhCurve: 'X25519MLKEM768',
  });
  await new Promise((res, rej) => { client.once('secureConnect', res); client.once('error', rej); });
  assert.equal(client.getProtocol(), 'TLSv1.3');
  assert.equal(client.getEphemeralKeyInfo().name, 'X25519MLKEM768');
  await new Promise((r) => setTimeout(r, 200));
  assert.ok(peerDecl, 'server must extract the peer declaration from its certificate');
  assert.equal(peerDecl.pqcPublicKey, idB.getPublicKeyHex());
  assert.equal(peerDecl.boundHash, b.spkiHash);
  client.end();
  server.close();
});
