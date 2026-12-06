/**
 * 平台签名 PQC 化测试：WhitelistVerifier 以 ML-DSA-65 验签，
 * 平台身份句柄 = keccak256(公钥)，白名单按句柄查合约（桩）。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
// 平台钥匙在测试里现生成：noble 包随 sgx-enclave 的依赖安装，按其路径引入
import { ml_dsa65 } from '../sgx-enclave/node_modules/@noble/post-quantum/ml-dsa.js';
import { WhitelistVerifier, platformPublicKeyHash } from '../sgx-enclave/src/modules/whitelist/whitelist-verifier.js';

const platform = ml_dsa65.keygen();
const other = ml_dsa65.keygen();
const platformHash = platformPublicKeyHash(platform.publicKey);
const payload = JSON.stringify({ userId: 'alice', action: 'sign' });

function makeVerifier(whitelisted) {
  return new WhitelistVerifier({
    isPlatformWhitelisted: (hash) => whitelisted.has(hash.toLowerCase()),
  });
}

function signPayload(secretKey, data) {
  return '0x' + Buffer.from(ml_dsa65.sign(Buffer.from(data, 'utf8'), secretKey)).toString('hex');
}

const platformPubHex = '0x' + Buffer.from(platform.publicKey).toString('hex');

test('platform signature: 白名单内公钥验签通过，返回公钥哈希', () => {
  const verifier = makeVerifier(new Set([platformHash]));
  const result = verifier.verifyRequest(payload, signPayload(platform.secretKey, payload), platformPubHex);
  assert.equal(result.valid, true);
  assert.equal(result.publicKeyHash, platformHash);
  assert.equal(result.publicKeyHash, ethers.keccak256(platform.publicKey).toLowerCase());
});

test('platform signature: 公钥不在白名单被拒', () => {
  const verifier = makeVerifier(new Set());
  const result = verifier.verifyRequest(payload, signPayload(platform.secretKey, payload), platformPubHex);
  assert.equal(result.valid, false);
  assert.match(result.reason, /not in platform whitelist/);
});

test('platform signature: 签名与公钥不配对被拒', () => {
  const verifier = makeVerifier(new Set([platformHash, platformPublicKeyHash(other.publicKey)]));
  const result = verifier.verifyRequest(payload, signPayload(platform.secretKey, payload), '0x' + Buffer.from(other.publicKey).toString('hex'));
  assert.equal(result.valid, false);
});

test('platform signature: payload 被篡改被拒', () => {
  const verifier = makeVerifier(new Set([platformHash]));
  const result = verifier.verifyRequest(payload + ' ', signPayload(platform.secretKey, payload), platformPubHex);
  assert.equal(result.valid, false);
});

test('platform signature: 格式非法被拒（短公钥 / 短签名 / 非 hex）', () => {
  const verifier = makeVerifier(new Set([platformHash]));
  assert.equal(verifier.verifyRequest(payload, signPayload(platform.secretKey, payload), '0x1234').valid, false);
  assert.equal(verifier.verifyRequest(payload, '0x1234', platformPubHex).valid, false);
  assert.equal(verifier.verifyRequest(payload, 'zzzz', platformPubHex).valid, false);
  assert.equal(verifier.verifyRequest(payload, signPayload(platform.secretKey, payload), undefined).valid, false);
});

test('platform signature: verifySignature 只验签不查白名单', () => {
  const verifier = makeVerifier(new Set());
  const ok = verifier.verifySignature(payload, signPayload(platform.secretKey, payload), platformPubHex);
  assert.equal(ok.valid, true);
  assert.equal(ok.publicKeyHash, platformHash);
  const bad = verifier.verifySignature(payload, signPayload(other.secretKey, payload), platformPubHex);
  assert.equal(bad.valid, false);
});
