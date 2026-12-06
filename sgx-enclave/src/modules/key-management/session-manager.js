/**
 * 导入会话管理器
 * 管理密钥交换的临时会话（创建/查找）
 *
 * 会话删除由 completeImport 事务内执行（保证原子性），
 * 过期清理由 schema.js 的 cleanExpiredSessions 定时执行。
 *
 * 密钥交换只有三种方式，由客户端传入的公钥字段名区分（必须传一种）：
 * - RSA：客户端传 rsaPublicKey，SGX 生成 AES-256 密钥并用 RSA 加密返回；
 *   客户端用 AES 密钥加密数据
 * - ECC：客户端传 ecdhPublicKey（自己的 ECDH 公钥），SGX 生成临时 ECDH
 *   密钥对并当场派生共享密钥存入会话，返回 SGX 公钥；客户端以同一共享
 *   密钥加密数据
 * - PQC：客户端传 kemPublicKey（自己的 ML-KEM 公钥），SGX 向其封装一份
 *   秘密并派生会话密钥存入会话，返回 KEM 密文；客户端解封装得到同一
 *   会话密钥加密数据
 * 三种方式的会话行都直接存最终会话密钥（hex），完成导入时统一取用。
 */

import { v4 as uuidv4 } from 'uuid';
import { generateECDHKeyPair, deriveSharedSecret, encapsulateKem, derivePqcSharedSecret } from './ecdh.js';
import { generateAESKey, encryptAESKeyWithRSA, validateAndDetectRSAPublicKey } from './rsa.js';
import { getMonotonicSqliteNow, getMonotonicSqliteAfter } from '../../utils/monotonic-clock.js';

export class SessionManager {
  /**
   * @param {import('../../database/connection-manager.js').default} connectionManager
   * @param {import('@xnetx/raft-hlc-sync').SyncEngine} engine
   */
  constructor(connectionManager, engine) {
    if (!connectionManager) {
      throw new Error('SessionManager requires a ConnectionManager instance');
    }
    this._db = connectionManager;
    this._engine = engine;
  }

  /**
   * 创建导入会话（ECC 模式）
   * 客户端传入自己的 ECDH 公钥；SGX 生成临时 ECDH 密钥对，当场派生
   * 共享密钥并存入会话行，返回 SGX 公钥：客户端以自己的私钥与 SGX
   * 公钥派生出同一共享密钥加密数据。
   *
   * @param {string} userId - 用户 ID
   * @param {string} importType - 'private_key' | 'mnemonic'
   * @param {number} expireSeconds - 过期时间（秒）
   * @param {string} clientEcdhPublicKey - 客户端 ECDH 公钥（hex）
   * @returns {Promise<{ sessionId: string, enclavePublicKey: string, keyType: string }>}
   */
  async createECDHSession(userId, importType, expireSeconds, clientEcdhPublicKey) {
    this._validateCommonParams(userId, importType, expireSeconds);
    if (!clientEcdhPublicKey) {
      throw new Error('ecdhPublicKey is required for ECC mode');
    }

    const sessionId = uuidv4();
    const keyPair = generateECDHKeyPair();
    const sharedKey = deriveSharedSecret(keyPair.privateKey, clientEcdhPublicKey);

    console.log(`[SessionManager] createECDHSession: userId=${userId}, importType=${importType}, expireSeconds=${expireSeconds}, sessionId=${sessionId}`);

    await this._engine.write(async (db) => {
      const ts = this._engine.hlc.tick();
      db.run(
        `INSERT INTO import_sessions (session_id, user_id, key_type, secret_key, import_type, created_at, expires_at, _hlc)
         VALUES (?, ?, 'ecc', ?, ?, ?, ?, ?)`,
        [sessionId, userId, sharedKey.toString('hex'), importType, getMonotonicSqliteNow(), getMonotonicSqliteAfter(expireSeconds), ts]
      );
    }, userId);

    console.log(`[SessionManager] createECDHSession: session persisted`);

    return {
      sessionId,
      enclavePublicKey: keyPair.publicKey,
      keyType: 'ecc',
    };
  }

  /**
   * 创建导入会话（PQC 模式）
   * 客户端传入自己的 ML-KEM-768 公钥；SGX 向其封装一份秘密，派生的
   * 会话密钥存入会话行，KEM 密文返回给客户端：客户端以自己的 KEM
   * 私钥解封装得到同一份秘密、派生出同一会话密钥加密数据。
   *
   * @param {string} userId - 用户 ID
   * @param {string} importType - 'private_key' | 'mnemonic' | 'batch'
   * @param {number} expireSeconds - 过期时间（秒）
   * @param {string} clientKemPublicKey - 客户端 ML-KEM 公钥（hex）
   * @returns {Promise<{ sessionId: string, kemCiphertext: string, keyType: string }>}
   */
  async createPqcSession(userId, importType, expireSeconds, clientKemPublicKey) {
    this._validateCommonParams(userId, importType, expireSeconds);
    if (!clientKemPublicKey) {
      throw new Error('kemPublicKey is required for PQC mode');
    }

    const sessionId = uuidv4();
    const { kemCiphertext, kemSharedSecret } = encapsulateKem(clientKemPublicKey);
    const sharedKey = derivePqcSharedSecret(kemSharedSecret);

    console.log(`[SessionManager] createPqcSession: userId=${userId}, importType=${importType}, expireSeconds=${expireSeconds}, sessionId=${sessionId}`);

    await this._engine.write(async (db) => {
      const ts = this._engine.hlc.tick();
      db.run(
        `INSERT INTO import_sessions (session_id, user_id, key_type, secret_key, import_type, created_at, expires_at, _hlc)
         VALUES (?, ?, 'pqc', ?, ?, ?, ?, ?)`,
        [sessionId, userId, sharedKey.toString('hex'), importType, getMonotonicSqliteNow(), getMonotonicSqliteAfter(expireSeconds), ts]
      );
    }, userId);

    console.log(`[SessionManager] createPqcSession: session persisted`);

    return {
      sessionId,
      kemCiphertext,
      keyType: 'pqc',
    };
  }

  /**
   * 创建导入会话（RSA 模式）
   * 客户端提供 RSA 公钥，SGX 生成 AES-256 密钥并用 RSA 公钥加密返回
   * AES 密钥明文存入数据库，供后续解密使用
   *
   * @param {string} userId - 用户 ID
   * @param {string} importType - 'private_key' | 'mnemonic'
   * @param {number} expireSeconds - 过期时间（秒）
   * @param {string} rsaPublicKey - 客户端 RSA 公钥（PEM 或 Base64 DER）
   * @returns {Promise<{ sessionId: string, encryptedAESKey: string, keyType: string }>}
   */
  async createRSASession(userId, importType, expireSeconds, rsaPublicKey) {
    this._validateCommonParams(userId, importType, expireSeconds);

    if (!rsaPublicKey) {
      throw new Error('rsaPublicKey is required for RSA mode');
    }

    // 验证并检测 RSA 公钥类型
    const rsaResult = validateAndDetectRSAPublicKey(rsaPublicKey);
    if (!rsaResult.valid) {
      throw new Error(`Invalid RSA public key: ${rsaResult.error}`);
    }

    const sessionId = uuidv4();
    const aesKey = generateAESKey();
    const encryptedAESKey = encryptAESKeyWithRSA(rsaPublicKey, aesKey);

    console.log(`[SessionManager] createRSASession: userId=${userId}, importType=${importType}, keyType=${rsaResult.keyType}, expireSeconds=${expireSeconds}, sessionId=${sessionId}`);

    await this._engine.write(async (db) => {
      const ts = this._engine.hlc.tick();
      db.run(
        `INSERT INTO import_sessions (session_id, user_id, key_type, secret_key, import_type, created_at, expires_at, _hlc)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [sessionId, userId, rsaResult.keyType, aesKey.toString('hex'), importType, getMonotonicSqliteNow(), getMonotonicSqliteAfter(expireSeconds), ts]
      );
    }, userId);

    console.log(`[SessionManager] createRSASession: session persisted, keyType=${rsaResult.keyType}`);

    return {
      sessionId,
      encryptedAESKey,
      keyType: rsaResult.keyType,
    };
  }

  /**
   * 查找有效会话（校验过期时间）
   *
   * @param {string} sessionId - 会话 ID
   * @returns {Promise<{ sessionId: string, userId: string, secretKey: string, keyType: string, importType: string } | null>}
   */
  async findSession(sessionId) {
    if (!sessionId) {
      throw new Error('sessionId is required');
    }

    console.log(`[SessionManager] findSession: sessionId=${sessionId}`);

    const rows = await this._db.readQuery(
      `SELECT session_id, user_id, key_type, secret_key, import_type FROM import_sessions WHERE session_id = ? AND expires_at > ?`,
      [sessionId, getMonotonicSqliteNow()]
    );

    if (rows.length === 0) {
      console.log(`[SessionManager] findSession: not found or expired`);
      return null;
    }

    console.log(`[SessionManager] findSession: found, userId=${rows[0].user_id}, keyType=${rows[0].key_type}, importType=${rows[0].import_type}`);

    return {
      sessionId: rows[0].session_id,
      userId: rows[0].user_id,
      secretKey: rows[0].secret_key,
      keyType: rows[0].key_type,
      importType: rows[0].import_type,
    };
  }

  /**
   * 校验公共参数
   * @private
   */
  _validateCommonParams(userId, importType, expireSeconds) {
    if (!userId) {
      throw new Error('userId is required');
    }
    if (!importType || !['private_key', 'mnemonic', 'batch'].includes(importType)) {
      throw new Error('importType must be "private_key", "mnemonic", or "batch"');
    }
    if (!expireSeconds || expireSeconds <= 0) {
      throw new Error('expireSeconds must be a positive number');
    }
  }
}
