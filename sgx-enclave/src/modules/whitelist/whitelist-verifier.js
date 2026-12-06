/**
 * 白名单验证模块
 * 验证中心化平台请求签名（ML-DSA-65）并检查平台白名单
 * 作为 14 项检查清单第 1 项的底层实现
 *
 * 平台签名纯粹是身份认证：平台以 ML-DSA 钥匙对请求 payload 签名，
 * 请求同时递进公钥原文（ML-DSA 签名无法从签名恢复公钥）。SGX 验签
 * 通过后，以 keccak256(公钥) 为平台身份句柄查合约白名单——白名单
 * 条目存的正是这个哈希，与 enclave 身份登记同一口径。
 */

import { ethers } from 'ethers';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

/** ML-DSA-65 公钥 / 签名长度（字节） */
export const PLATFORM_PQC_PUBLIC_KEY_LENGTH = 1952;
export const PLATFORM_PQC_SIGNATURE_LENGTH = 3309;

/**
 * hex 字符串转字节（允许 0x 前缀）；格式非法返回 null
 * @param {*} value
 * @returns {Buffer|null}
 */
function hexToBytes(value) {
  if (typeof value !== 'string') return null;
  const hex = value.startsWith('0x') || value.startsWith('0X') ? value.slice(2) : value;
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}

/**
 * 平台身份句柄：keccak256(ML-DSA 公钥)
 * @param {Buffer|Uint8Array} publicKeyBytes
 * @returns {string} 0x 前缀小写 hex
 */
export function platformPublicKeyHash(publicKeyBytes) {
  return ethers.keccak256(publicKeyBytes).toLowerCase();
}

export class WhitelistVerifier {
  /**
   * @param {import('../contract-client/index.js').ContractClient} contractClient - 合约交互客户端实例
   */
  constructor(contractClient) {
    if (!contractClient) {
      throw new Error('WhitelistVerifier requires a ContractClient instance');
    }
    this._contractClient = contractClient;
  }

  /**
   * 验证请求签名并检查白名单
   *
   * @param {string|Buffer} payload - 请求体内容（被签名的原始数据）
   * @param {string} signature - ML-DSA-65 签名（十六进制，可带 0x 前缀）
   * @param {string} publicKey - 平台 ML-DSA-65 公钥（十六进制，可带 0x 前缀）
   * @returns {{ valid: boolean, publicKeyHash: string|null, publicKey: string|null, reason: string }}
   */
  verifyRequest(payload, signature, publicKey) {
    const checked = this._checkSignature(payload, signature, publicKey);
    if (!checked.valid) {
      console.log(`[WhitelistVerifier] verifyRequest: REJECTED - ${checked.reason}`);
      return checked;
    }

    // 检查公钥哈希是否在平台白名单
    const isWhitelisted = this._contractClient.isPlatformWhitelisted(checked.publicKeyHash);
    if (!isWhitelisted) {
      console.log(`[WhitelistVerifier] verifyRequest: REJECTED - public key ${checked.publicKeyHash} not in whitelist`);
      return { ...checked, valid: false, reason: 'Public key not in platform whitelist' };
    }

    console.log(`[WhitelistVerifier] verifyRequest: PASSED - public key ${checked.publicKeyHash} is whitelisted`);
    return { ...checked, reason: 'OK' };
  }

  /**
   * 仅验证签名（不检查白名单），返回签名方的公钥哈希
   *
   * @param {string|Buffer} payload - 被签名的原始数据
   * @param {string} signature - ML-DSA-65 签名（十六进制）
   * @param {string} publicKey - 平台 ML-DSA-65 公钥（十六进制）
   * @returns {{ valid: boolean, publicKeyHash: string|null, publicKey: string|null, reason: string }}
   */
  verifySignature(payload, signature, publicKey) {
    return this._checkSignature(payload, signature, publicKey);
  }

  /**
   * 验签公共逻辑：格式校验 + ML-DSA 验签 + 计算公钥哈希
   * @private
   */
  _checkSignature(payload, signature, publicKey) {
    const invalid = (reason) => ({ valid: false, publicKeyHash: null, publicKey: null, reason });

    const publicKeyBytes = hexToBytes(publicKey);
    if (!publicKeyBytes || publicKeyBytes.length !== PLATFORM_PQC_PUBLIC_KEY_LENGTH) {
      return invalid('Invalid platform public key format');
    }
    const signatureBytes = hexToBytes(signature);
    if (!signatureBytes || signatureBytes.length !== PLATFORM_PQC_SIGNATURE_LENGTH) {
      return invalid('Invalid signature format');
    }
    const messageBytes = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload ?? ''), 'utf8');

    let verified = false;
    try {
      verified = ml_dsa65.verify(signatureBytes, messageBytes, publicKeyBytes);
    } catch {
      verified = false;
    }
    const publicKeyHash = platformPublicKeyHash(publicKeyBytes);
    if (!verified) {
      return { valid: false, publicKeyHash, publicKey: '0x' + publicKeyBytes.toString('hex'), reason: 'Invalid signature' };
    }
    return { valid: true, publicKeyHash, publicKey: '0x' + publicKeyBytes.toString('hex'), reason: 'OK' };
  }

  /**
   * 直接检查公钥哈希是否在白名单（不做签名验证）
   *
   * @param {string} publicKeyHash - keccak256(平台公钥)，0x hex
   * @returns {boolean}
   */
  isWhitelisted(publicKeyHash) {
    return this._contractClient.isPlatformWhitelisted(publicKeyHash);
  }
}
