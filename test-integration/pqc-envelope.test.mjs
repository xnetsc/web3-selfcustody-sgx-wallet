// HTTP 应答信封换新：成功应答带 PQC 声明（度量组 + SHA256(data) 的 ML-DSA 签名）
import { test } from 'node:test';
import assert from 'node:assert/strict';
import Database from 'better-sqlite3';
import { createApp } from '../sgx-enclave/src/server.js';
import { EnclaveInfoHandler } from '../sgx-enclave/src/api/enclave-info.js';
import { PqcIdentity, verifyDeclaration, verifyIdentityInfo, attestationBoundHash } from '../sgx-enclave/src/modules/pqc/pqc-identity.js';

const MEASUREMENT = {
  mrenclave: 'cd'.repeat(32),
  mrsigner: 'ef'.repeat(32),
  isvprodid: 5,
  isvsvn: 9,
};

function makeApp() {
  const pqcIdentity = new PqcIdentity({
    connectionManager: { db: new Database(':memory:') },
    measurementProvider: () => MEASUREMENT,
  });
  pqcIdentity.ensureKey(); // 初始化时确立身份钥匙（走不走 PQC 以此为准）
  const contractClient = {
    getEnclaveWhitelist: () => [],
    getCodeRepository: () => 'repo',
    getRuntimeParams: () => ({}),
  };
  const enclaveInfoHandler = new EnclaveInfoHandler({ contractClient, pqcIdentity });
  return { app: createApp({ enclaveInfoHandler }, null, null, pqcIdentity), pqcIdentity };
}

async function postInfo(app) {
  const server = app.listen(0);
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/api/enclave/info`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    return { status: res.status, raw: await res.json() };
  } finally {
    server.close();
  }
}

test('success responses carry a PQC declaration bound to the response body hash', async () => {
  const { app } = makeApp();
  const { status, raw } = await postInfo(app);
  assert.equal(status, 200);
  assert.equal(raw.attestationQuote, undefined); // 旧 quote 信封退场
  const decl = raw.attestation;
  assert.ok(decl, 'attestation declaration present');
  assert.equal(decl.mrenclave, MEASUREMENT.mrenclave);
  assert.equal(decl.isvsvn, 9);
  assert.equal(decl.boundHash, attestationBoundHash(raw.data));
  assert.equal(verifyDeclaration(decl, attestationBoundHash(raw.data)), true);
  // 篡改 body 后绑定即失效
  assert.equal(verifyDeclaration(decl, attestationBoundHash(raw.data + ' ')), false);
});

test('enclave info returns the signed PQC identity info for contract handoff', async () => {
  const { app, pqcIdentity } = makeApp();
  const { raw } = await postInfo(app);
  const body = JSON.parse(raw.data);
  assert.ok(body.pqcIdentity);
  assert.equal(body.pqcIdentity.pqcPublicKey, pqcIdentity.getPublicKeyHex());
  assert.equal(verifyIdentityInfo(body.pqcIdentity), true);
});
