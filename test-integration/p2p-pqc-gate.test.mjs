/**
 * PQC 声明门端到端测试 —— 两个真实 SyncManager（WSS）+ 真实 PqcIdentity
 *
 * 强制模式下注入 PQC 身份与合约客户端后，注册前的身份验证改走 PQC
 * 声明：双方在连接建立后互发声明（绑定各自证书公钥哈希），验签并以
 * 合约生效登记比对度量与公钥，通过才注册。
 *   场景 1：登记齐全 → 双向注册成功（peer 出现在对方的连接表里）
 *   场景 2：登记缺失（合约查不到生效条目）→ 双方都不注册，连接关闭
 *
 * 运行: node --test test-integration/p2p-pqc-gate.test.mjs
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SyncManager } from '../sgx-enclave/src/sync/sync-manager.js';
import { PqcIdentity } from '../sgx-enclave/src/modules/pqc/pqc-identity.js';
import { generatePqcRatlsCertificate } from '../sgx-enclave/src/modules/pqc/ratls-cert.js';

const require_fn = createRequire(import.meta.url);
const Database = require_fn('../sgx-enclave/node_modules/better-sqlite3');
const { HLC } = require_fn('../sgx-enclave/node_modules/@xnetx/raft-hlc-sync/index.js');
const { generateRaTlsCertificate } = require_fn('../sgx-enclave/node_modules/@xnetx/sgx-ra-tls-verify/index.mjs');
const { ALL_TABLE_SQLS } = await import('../sgx-enclave/src/database/schema.js');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function createDb() {
  const db = new Database(':memory:');
  db.pragma('journal_mode = WAL');
  for (const { sql, indexes } of ALL_TABLE_SQLS) {
    db.exec(sql);
    for (const idx of indexes) db.exec(idx);
  }
  return db;
}

const MEASUREMENTS = {
  A: { mrenclave: 'a1'.repeat(32), mrsigner: 'a2'.repeat(32), isvprodid: 1, isvsvn: 1 },
  B: { mrenclave: 'b1'.repeat(32), mrsigner: 'b2'.repeat(32), isvprodid: 1, isvsvn: 1 },
};

function makeIdentity(which) {
  return new PqcIdentity({
    connectionManager: { db: new Database(':memory:') },
    measurementProvider: () => MEASUREMENTS[which],
  });
}

// 合约客户端桩：登记表按公钥索引；registered=false 时模拟查不到生效条目
function makeRegistryStub(identities, registered) {
  const byPubKey = new Map();
  for (const [which, id] of Object.entries(identities)) {
    byPubKey.set(id.getPublicKeyHex(), { entryId: 1, ...MEASUREMENTS[which], status: 1 });
  }
  return {
    async getActiveEnclaveIdentity(pubKeyHex) {
      if (!registered) return null;
      return byPubKey.get(pubKeyHex.replace(/^0x/, '')) || null;
    },
    async refreshCache() {},
    getPinnedIdentity: () => null,
  };
}

async function makeNode({ which, port, peerUrls, registry, identity, allowNonRaTls = false }) {
  const { certPem, keyPem } = await generateRaTlsCertificate({
    produceQuote: async () => null,
    subjectCommonName: 'SGX RA-TLS',
    validityDays: 365,
  });
  const certPath = path.join(os.tmpdir(), `pqc-gate-${which}-${port}.pem`);
  fs.writeFileSync(certPath, certPem);
  const mgr = new SyncManager({
    db: createDb(),
    hlc: new HLC('pqc-gate-' + which, () => ({ value: Date.now(), unit: 'ms' })),
    peerUrls,
    listenPort: port,
    contractClient: registry,
    pqcIdentity: identity,
    getMinQuorum: () => 1,
    raTlsOptions: { certPath, keyPem, allowNonRaTls },
    verifier: null,
  });
  return mgr;
}

async function waitFor(fn, timeoutMs) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    if (fn()) return true;
    await sleep(100);
  }
  return fn();
}

test('PQC gate: both nodes register when the registry has their active entries', async () => {
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, true);
  // 注意：节点须用与登记桩同一把身份钥匙——这里直接复用同一实例
  const a = await makeNode({ which: 'A', port: 3391, peerUrls: [], registry, identity: idA });
  const b = await makeNode({ which: 'B', port: 3392, peerUrls: ['wss://127.0.0.1:3391'], registry, identity: idB });
  try {
    await a.start();
    await b.start();
    const okA = await waitFor(() => a._peerWsMap.size > 0, 8000);
    const okB = await waitFor(() => b._peerWsMap.size > 0, 8000);
    assert.ok(okA && okB, `both sides registered (A=${okA}, B=${okB})`);
  } finally {
    a.stop(); b.stop();
  }
});

test('PQC gate: no registration when the registry has no active entry', async () => {
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, false);
  const a = await makeNode({ which: 'A', port: 3393, peerUrls: [], registry, identity: idA });
  const b = await makeNode({ which: 'B', port: 3394, peerUrls: ['wss://127.0.0.1:3393'], registry, identity: idB });
  try {
    await a.start();
    await b.start();
    await sleep(3000);
    assert.equal(a._peerWsMap.size, 0);
    assert.equal(b._peerWsMap.size, 0);
  } finally {
    a.stop(); b.stop();
  }
});

test('PQC gate: identity present but no contract client — gate is broken and rejects instead of falling back to Quote verification', async () => {
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const a = await makeNode({ which: 'A', port: 3395, peerUrls: [], registry: null, identity: idA });
  const b = await makeNode({ which: 'B', port: 3396, peerUrls: ['wss://127.0.0.1:3395'], registry: null, identity: idB });
  try {
    assert.equal(a._pqcGateBroken, true);
    assert.equal(b._pqcGateBroken, true);
    await a.start();
    await b.start();
    await sleep(3000);
    assert.equal(a._peerWsMap.size, 0);
    assert.equal(b._peerWsMap.size, 0);
  } finally {
    a.stop(); b.stop();
  }
});

test('PQC gate: mandatory whenever an identity exists, even with allowNonRaTls=true — registers with complete registry', async () => {
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, true);
  const a = await makeNode({ which: 'A', port: 3397, peerUrls: [], registry, identity: idA, allowNonRaTls: true });
  const b = await makeNode({ which: 'B', port: 3398, peerUrls: ['wss://127.0.0.1:3397'], registry, identity: idB, allowNonRaTls: true });
  try {
    await a.start();
    await b.start();
    const okA = await waitFor(() => a._peerWsMap.size > 0, 8000);
    const okB = await waitFor(() => b._peerWsMap.size > 0, 8000);
    assert.ok(okA && okB, `both sides registered via the gate (A=${okA}, B=${okB})`);
  } finally {
    a.stop(); b.stop();
  }
});

test('PQC gate: allowNonRaTls=true does not bypass the gate — no registration when the registry lacks entries', async () => {
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, false);
  const a = await makeNode({ which: 'A', port: 3399, peerUrls: [], registry, identity: idA, allowNonRaTls: true });
  const b = await makeNode({ which: 'B', port: 3400, peerUrls: ['wss://127.0.0.1:3399'], registry, identity: idB, allowNonRaTls: true });
  try {
    await a.start();
    await b.start();
    await sleep(3000);
    assert.equal(a._peerWsMap.size, 0);
    assert.equal(b._peerWsMap.size, 0);
  } finally {
    a.stop(); b.stop();
  }
});

test('PQC gate: registration establishes a sealed ML-KEM session and pin-check completes over it', async () => {
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, true);
  const a = await makeNode({ which: 'A', port: 3403, peerUrls: [], registry, identity: idA });
  const b = await makeNode({ which: 'B', port: 3404, peerUrls: ['wss://127.0.0.1:3403'], registry, identity: idB });
  try {
    await a.start();
    await b.start();
    const okA = await waitFor(() => a._peerWsMap.size > 0, 8000);
    const okB = await waitFor(() => b._peerWsMap.size > 0, 8000);
    assert.ok(okA && okB, 'both sides registered');

    // 双方连接上都挂了密封会话，且方向密钥交叉一致（同一份 KEM 秘密派生）
    const wsA = [...a._peerWsMap.values()][0];
    const wsB = [...b._peerWsMap.values()][0];
    assert.ok(wsA._pqcSession && wsB._pqcSession, 'PQC session attached on both ends');
    assert.ok(wsA._pqcSession.sendKey.equals(wsB._pqcSession.recvKey), 'A send key == B recv key');
    assert.ok(wsA._pqcSession.recvKey.equals(wsB._pqcSession.sendKey), 'A recv key == B send key');

    // pin-check 与其 ack 都走密封信封：能完成即证明密封通道双向可用
    const pinA = await waitFor(() => a._pinCheckedPeers.size > 0, 8000);
    const pinB = await waitFor(() => b._pinCheckedPeers.size > 0, 8000);
    assert.ok(pinA && pinB, `pin-check completed over the sealed channel (A=${pinA}, B=${pinB})`);
  } finally {
    a.stop(); b.stop();
  }
});

test('TLS layer: the sync handshake negotiates the hybrid PQ group X25519MLKEM768 when the stack supports it', async () => {
  const { createSecureContext } = await import('node:tls');
  let supported = true;
  try { createSecureContext({ ecdhCurve: 'X25519MLKEM768' }); } catch { supported = false; }
  if (!supported) return; // 旧运行时无此组：机密性由门内 ML-KEM 会话层保证，不在此断言
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, true);
  const a = await makeNode({ which: 'A', port: 3405, peerUrls: [], registry, identity: idA });
  const b = await makeNode({ which: 'B', port: 3406, peerUrls: ['wss://127.0.0.1:3405'], registry, identity: idB });
  try {
    await a.start();
    await b.start();
    const ok = await waitFor(() => a._peerWsMap.size > 0 && b._peerWsMap.size > 0, 8000);
    assert.ok(ok, 'both sides registered');
    const wsB = [...b._peerWsMap.values()][0];
    const info = wsB._socket.getEphemeralKeyInfo();
    assert.equal(info.name, 'X25519MLKEM768');
  } finally {
    a.stop(); b.stop();
  }
});

test('PQC gate: an ECC-only TLS peer is refused — no downgrade of the key exchange', async () => {
  const { createHash, X509Certificate } = await import('node:crypto');
  const { WebSocket } = require_fn('../sgx-enclave/node_modules/ws');
  const { generateKemKeyPair } = await import('../sgx-enclave/src/modules/key-management/ecdh.js');
  let supported = true;
  try { createSecureContextProbe(); } catch { supported = false; }
  function createSecureContextProbe() {
    const { createSecureContext } = require_fn('node:tls');
    createSecureContext({ ecdhCurve: 'X25519MLKEM768' });
  }
  if (!supported) return; // 旧运行时无混合组可拒，不在此断言

  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, true);
  const a = await makeNode({ which: 'A', port: 3407, peerUrls: [], registry, identity: idA });
  // 冒充对端：证书齐全、声明真实有效（身份 B 已登记），但 TLS 只肯 X25519
  const { certPem, keyPem } = await generateRaTlsCertificate({
    produceQuote: async () => null,
    subjectCommonName: 'SGX RA-TLS',
    validityDays: 365,
  });
  const spki = new X509Certificate(certPem).publicKey.export({ type: 'spki', format: 'der' });
  const certHash = createHash('sha256').update(spki).digest('hex');
  const kem = generateKemKeyPair();
  const bound = createHash('sha256').update(`${certHash}:${kem.kemPublicKey}`, 'utf8').digest('hex');
  const declaration = idB.createDeclaration(bound);

  let closed = false;
  const ws = new WebSocket('wss://127.0.0.1:3407', {
    cert: certPem, key: keyPem, rejectUnauthorized: false, ecdhCurve: 'X25519',
  });
  ws.on('open', () => {
    ws.send(JSON.stringify({ type: 'pqc-attestation', declaration, kemPublicKey: kem.kemPublicKey }));
  });
  ws.on('close', () => { closed = true; });
  ws.on('error', () => { closed = true; });
  try {
    await a.start();
    await sleep(3500);
    assert.equal(a._peerWsMap.size, 0); // 未注册：要么握手层无共同组直接失败，要么门内查到非混合组拒绝
    assert.ok(closed, 'ECC-only connection did not survive');
  } finally {
    try { ws.close(); } catch {}
    a.stop();
  }
});

// ---------- 证书内嵌模式（PQC 证书） ----------

async function makePqcCertNode({ which, port, peerUrls, registry, identity }) {
  const { certPem, keyPem } = generatePqcRatlsCertificate({
    makeDeclaration: (h) => identity.createDeclaration(h),
  });
  const certPath = path.join(os.tmpdir(), `pqc-gate-cert-${which}-${port}.pem`);
  fs.writeFileSync(certPath, certPem);
  return new SyncManager({
    db: createDb(),
    hlc: new HLC('pqc-gate-cert-' + which, () => ({ value: Date.now(), unit: 'ms' })),
    peerUrls,
    listenPort: port,
    contractClient: registry,
    pqcIdentity: identity,
    getMinQuorum: () => 1,
    raTlsOptions: { certPath, keyPem, allowNonRaTls: false },
    verifier: null,
  });
}

test('PQC gate (cert mode): both nodes with PQC certs register via embedded declarations', async () => {
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, true);
  const a = await makePqcCertNode({ which: 'A', port: 3411, peerUrls: [], registry, identity: idA });
  const b = await makePqcCertNode({ which: 'B', port: 3412, peerUrls: ['wss://127.0.0.1:3411'], registry, identity: idB });
  try {
    assert.ok(a._ownEmbeddedDeclaration && b._ownEmbeddedDeclaration, 'both certs carry embedded declarations');
    await a.start();
    await b.start();
    const okA = await waitFor(() => a._peerWsMap.size > 0, 8000);
    const okB = await waitFor(() => b._peerWsMap.size > 0, 8000);
    assert.ok(okA && okB, `both sides registered via cert mode (A=${okA}, B=${okB})`);
  } finally {
    a.stop(); b.stop();
  }
});

test('PQC gate (cert mode): no registration when the registry has no active entry', async () => {
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, false);
  const a = await makePqcCertNode({ which: 'A', port: 3413, peerUrls: [], registry, identity: idA });
  const b = await makePqcCertNode({ which: 'B', port: 3414, peerUrls: ['wss://127.0.0.1:3413'], registry, identity: idB });
  try {
    await a.start();
    await b.start();
    await sleep(3500);
    assert.equal(a._peerWsMap.size, 0);
    assert.equal(b._peerWsMap.size, 0);
  } finally {
    a.stop(); b.stop();
  }
});

test('PQC gate (mixed certs): PQC cert node and ECDSA cert node fall back to message mode and register', async () => {
  const idA = makeIdentity('A');
  const idB = makeIdentity('B');
  const registry = makeRegistryStub({ A: idA, B: idB }, true);
  const a = await makePqcCertNode({ which: 'A', port: 3415, peerUrls: [], registry, identity: idA });
  const b = await makeNode({ which: 'B', port: 3416, peerUrls: ['wss://127.0.0.1:3415'], registry, identity: idB });
  try {
    assert.ok(a._ownEmbeddedDeclaration, 'A has a PQC cert');
    assert.equal(b._ownEmbeddedDeclaration, null, 'B has an ECDSA cert');
    await a.start();
    await b.start();
    const okA = await waitFor(() => a._peerWsMap.size > 0, 8000);
    const okB = await waitFor(() => b._peerWsMap.size > 0, 8000);
    assert.ok(okA && okB, `mixed pair registered via message mode (A=${okA}, B=${okB})`);
  } finally {
    a.stop(); b.stop();
  }
});
