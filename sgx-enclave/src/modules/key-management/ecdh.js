/**
 * ECDH 密钥交换模块
 * 使用 prime256v1（NIST P-256 / secp256r1）曲线，与 Node.js 标准一致
 */

import crypto from 'crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

/**
 * 生成 ECDH 密钥对
 * @returns {{ publicKey: string, privateKey: string }} hex 编码的公钥和私钥
 */
export function generateECDHKeyPair() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    publicKey: ecdh.getPublicKey('hex'),
    privateKey: ecdh.getPrivateKey('hex'),
  };
}

/**
 * 派生对称密钥（共享秘密 → SHA-256 → 32 字节 AES 密钥）
 * @param {string} myPrivateKey - 己方 ECDH 私钥（hex）
 * @param {string} peerPublicKey - 对方 ECDH 公钥（hex）
 * @returns {Buffer} 32 字节对称密钥
 */
function rawEcdhSecret(myPrivateKey, peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(myPrivateKey, 'hex');
  return ecdh.computeSecret(peerPublicKey, 'hex');
}

export function deriveSharedSecret(myPrivateKey, peerPublicKey) {
  const sharedSecret = rawEcdhSecret(myPrivateKey, peerPublicKey);
  return crypto.createHash('sha256').update(sharedSecret).digest();
}

/**
 * AES-256-GCM 加密
 * @param {Buffer} key - 32 字节密钥
 * @param {Buffer|string} plaintext - 明文
 * @returns {{ ciphertext: string, iv: string, authTag: string }} 均为 hex 编码
 */
export function encrypt(key, plaintext) {
  const iv = crypto.randomBytes(12); // GCM 推荐 12 字节 IV
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintextBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext, 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ciphertext: encrypted.toString('hex'),
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex'),
  };
}

/**
 * AES-256-GCM 解密
 * @param {Buffer} key - 32 字节密钥
 * @param {string} ciphertext - 密文（hex）
 * @param {string} iv - 初始化向量（hex）
 * @param {string} authTag - 认证标签（hex）
 * @returns {Buffer} 明文
 */
export function decrypt(key, ciphertext, iv, authTag) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    key,
    Buffer.from(iv, 'hex')
  );
  decipher.setAuthTag(Buffer.from(authTag, 'hex'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(ciphertext, 'hex')),
    decipher.final(),
  ]);
  return decrypted;
}

const PQC_KDF_SALT = Buffer.from('SGXW-PQC-KEY-v1', 'utf8');

function toHex(buf) {
  return Buffer.from(buf).toString('hex');
}

// ============ PQC 密钥交换（ML-KEM-768） ============
//
// PQC 模式下密钥协商只用 ML-KEM 本身：
// 会话密钥 = HKDF-SHA256(KEM 共享秘密，盐 SGXW-PQC-KEY-v1)。
// KEM 钥匙每会话临时生成、用后即弃，带前向保密。

/**
 * 生成 ML-KEM-768 密钥对
 * @returns {{ kemPublicKey: string, kemSecretKey: string }} 均为 hex
 */
export function generateKemKeyPair() {
  const kem = ml_kem768.keygen();
  return {
    kemPublicKey: toHex(kem.publicKey),
    kemSecretKey: toHex(kem.secretKey),
  };
}

/**
 * 向对方的 ML-KEM 公钥封装一份共享秘密
 * @param {string} peerKemPublicKeyHex
 * @returns {{ kemCiphertext: string, kemSharedSecret: Buffer }}
 */
export function encapsulateKem(peerKemPublicKeyHex) {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(Buffer.from(peerKemPublicKeyHex, 'hex'));
  return { kemCiphertext: toHex(cipherText), kemSharedSecret: Buffer.from(sharedSecret) };
}

/**
 * 用本方 ML-KEM 私钥解封装对方的密文，得到同一份共享秘密
 * @param {string} kemSecretKeyHex
 * @param {string} kemCiphertextHex
 * @returns {Buffer}
 */
export function decapsulateKem(kemSecretKeyHex, kemCiphertextHex) {
  return Buffer.from(ml_kem768.decapsulate(
    Buffer.from(kemCiphertextHex, 'hex'),
    Buffer.from(kemSecretKeyHex, 'hex')
  ));
}

/**
 * 纯 PQC 派生会话密钥：HKDF-SHA256(KEM 共享秘密)
 * @param {Buffer} kemSharedSecret - ML-KEM 共享秘密（封装或解封装所得）
 * @returns {Buffer} 32 字节会话密钥（用作 AES-256-GCM 密钥）
 */
export function derivePqcSharedSecret(kemSharedSecret) {
  return Buffer.from(crypto.hkdfSync('sha256', kemSharedSecret, PQC_KDF_SALT, Buffer.alloc(0), 32));
}
