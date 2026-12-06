/**
 * 钱包导入模块
 * 两步导入流程：初始化密钥交换 → 接收加密数据并解密存储
 *
 * 密钥交换只有三种方式，由客户端在 init 时传入的公钥字段名区分
 * （必须传一种，传哪种用哪种）：
 * - RSA：传 rsaPublicKey，SGX 生成 AES 密钥并用 RSA 加密返回；客户端用 AES 密钥加密数据
 * - ECC：传 ecdhPublicKey（客户端 ECDH 公钥），SGX 生成临时密钥对当场派生共享密钥，返回 SGX 公钥
 * - PQC：传 kemPublicKey（客户端 ML-KEM 公钥），SGX 向其封装秘密并派生会话密钥，返回 KEM 密文
 *
 * 支持批量导入：一次可导入多个钱包（私钥 + 助记词混合，可跨 userId）
 * walletId 规则（按 userId 分组）：
 * - 每个钱包项可单独指定 walletId
 * - 同一 userId 下未指定 walletId 的钱包共用一个随机生成的 walletId
 * - 不同 userId 各自独立生成 sharedWalletId
 */

import crypto from 'crypto';
import { decrypt } from './ecdh.js';
import { generateAccountPqcKeyPair } from '../pqc/account-keys.js';
import { validateMnemonic, deriveWallet, privateKeyToAddress } from '../wallet-management/hd-wallet.js';
import { createConnProxy } from '../../sync/sync-adapter.js';
import { getMonotonicSqliteNow } from '../../utils/monotonic-clock.js';
const DEFAULT_IMPORT_TTL_SECONDS = 300 // 5 分钟

export class KeyImporter {
  /**
   * @param {import('./session-manager.js').SessionManager} sessionManager
   * @param {import('../wallet-management/wallet-manager.js').WalletManager} walletManager
   * @param {Object} [options]
   * @param {import('@xnetx/raft-hlc-sync').SyncEngine} [options.engine]
   */
  constructor(sessionManager, walletManager, options = {}) {
    if (!sessionManager) {
      throw new Error('KeyImporter requires a SessionManager instance');
    }
    if (!walletManager) {
      throw new Error('KeyImporter requires a WalletManager instance');
    }
    this._sessionManager = sessionManager;
    this._walletManager = walletManager;
    this._engine = options.engine;
    this._importTtlSeconds = options.importTtlSeconds || DEFAULT_IMPORT_TTL_SECONDS;
  }

  /**
   * 第一步：创建导入会话。密钥交换方式由客户端传入的公钥字段名区分，
   * 必须且只能传一种：
   * - 传 rsaPublicKey：RSA 模式，返回 RSA 加密后的 AES 密钥
   * - 传 ecdhPublicKey：ECC 模式，返回 SGX 临时 ECDH 公钥
   * - 传 kemPublicKey：PQC 模式，返回 KEM 密文
   *
   * @param {string} userId - 用户 ID
   * @param {string} importType - 'private_key' | 'mnemonic' | 'batch'
   * @param {number} expireSeconds - 会话过期时间（秒）
   * @param {Object} keyExchangeParams - { rsaPublicKey? | ecdhPublicKey? | kemPublicKey? } 三选一
   * @returns {Promise<Object>} ECC: { sessionId, enclavePublicKey, keyType } | PQC: { sessionId, kemCiphertext, keyType } | RSA: { sessionId, encryptedAESKey, keyType }
   */
  async initImport(userId, importType, expireSeconds, keyExchangeParams = {}) {
    const modes = [
      ['rsa', keyExchangeParams.rsaPublicKey],
      ['ecc', keyExchangeParams.ecdhPublicKey],
      ['pqc', keyExchangeParams.kemPublicKey],
    ].filter(([, v]) => !!v);
    if (modes.length !== 1) {
      throw new Error('Exactly one key exchange field is required for import: rsaPublicKey (RSA), ecdhPublicKey (ECC) or kemPublicKey (PQC)');
    }
    const mode = modes[0][0];
    console.log(`[KeyImporter] initImport: userId=${userId}, importType=${importType}, expireSeconds=${expireSeconds}, mode=${mode}`);

    let result;
    if (mode === 'rsa') {
      result = await this._sessionManager.createRSASession(userId, importType, expireSeconds, keyExchangeParams.rsaPublicKey);
    } else if (mode === 'ecc') {
      result = await this._sessionManager.createECDHSession(userId, importType, expireSeconds, keyExchangeParams.ecdhPublicKey);
    } else {
      result = await this._sessionManager.createPqcSession(userId, importType, expireSeconds, keyExchangeParams.kemPublicKey);
    }

    console.log(`[KeyImporter] initImport: session created, sessionId=${result.sessionId}, keyType=${result.keyType}`);
    return result;
  }

  /**
   * 第二步：接收加密数据，解密后批量存入钱包
   *
   * 三种模式的会话行都直接存最终会话密钥（RSA 存 AES 密钥、ECC/PQC 存
   * init 时派生好的共享密钥），本步统一取会话密钥解密，无需客户端再
   * 提供任何密钥交换材料。
   *
   * @param {string} sessionId - 会话 ID
   * @param {Object} encryptedData - 加密数据 { ciphertext, iv, authTag }（均为 hex）
   * @param {string|null} [walletId] - 钱包 ID（单个导入时使用，可选）
   * @param {Array<{chainId: number, coinType: number}>} [chains] - 链列表（单个导入时使用）
   * @returns {Promise<Object>} 导入结果
   */
  async completeImport(sessionId, encryptedData, walletId, chains, allowedUserIds = null) {
    console.log(`[KeyImporter] completeImport: sessionId=${sessionId}`);

    // 1. 查找会话（校验过期）
    const session = await this._sessionManager.findSession(sessionId);
    if (!session) {
      console.log(`[KeyImporter] completeImport: FAILED - session not found or expired`);
      throw new Error('Session not found or expired');
    }
    console.log(`[KeyImporter] completeImport: session found, userId=${session.userId}, keyType=${session.keyType}, importType=${session.importType}`);

    // 2. 解密密钥就是会话行里存的最终会话密钥（三种模式一致）
    const decryptionKey = Buffer.from(session.secretKey, 'hex');

    // 3. AES-256-GCM 解密
    const decrypted = decrypt(
      decryptionKey,
      encryptedData.ciphertext,
      encryptedData.iv,
      encryptedData.authTag
    );
    const plaintext = decrypted.toString('utf8');

    // 4. 所有 DB 写操作在 engine.write() 内完成：导入钱包 + 删除会话（原子性 + 2PC）
    return this._engine.write(async (db) => {
      const conn = createConnProxy(db);
      const ts = this._engine.hlc.tick();

      let result;
      if (session.importType === 'batch') {
        result = this._batchImportInTransaction(conn, session.userId, plaintext, ts, allowedUserIds);
      } else {
        result = this._singleImportInTransaction(conn, session.userId, session.importType, plaintext, walletId, chains, ts);
      }

      // 在同一事务中删除会话（确保导入和会话删除的原子性）
      conn.query('DELETE FROM import_sessions WHERE session_id = ?', [sessionId]);
      console.log(`[KeyImporter] completeImport: session ${sessionId} deleted in transaction`);

      return result;
    }, session.userId);
  }

  /**
   * 单个导入（事务内执行，接受事务连接）
   * 注意：better-sqlite3 事务回调必须是同步函数
   * @private
   */
  _singleImportInTransaction(conn, userId, importType, plaintext, walletId, chains, ts) {
    const finalWalletId = walletId || crypto.randomUUID();
    let result;

    if (importType === 'private_key') {
      const address = privateKeyToAddress(plaintext);
      const pair = generateAccountPqcKeyPair();
      conn.query(
        `INSERT INTO wallets (user_id, wallet_id, wallet_type, mnemonic, chain_id, coin_type, address, private_key, pqc_public_key, pqc_private_key, created_at, _hlc)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [userId, finalWalletId, 'imported_key', null, chains[0].chainId, chains[0].coinType, address, plaintext, pair.publicKey, pair.secretKey, getMonotonicSqliteNow(), ts]
      );
      result = { walletId: finalWalletId, address };
    } else if (importType === 'mnemonic') {
      if (!validateMnemonic(plaintext)) {
        throw new Error('Invalid mnemonic');
      }
      // 查询已有的链（避免重复生成）
      const existingRows = conn.query(
        'SELECT chain_id FROM wallets WHERE user_id = ? AND wallet_id = ?',
        [userId, finalWalletId]
      );
      const existingChainIds = new Set(existingRows.map((r) => r.chain_id));

      const wallets = [];
      for (const chain of chains) {
        if (existingChainIds.has(chain.chainId)) continue;
        const derived = deriveWallet(plaintext, chain.coinType);
        const pair = generateAccountPqcKeyPair();
        conn.query(
          `INSERT INTO wallets (user_id, wallet_id, wallet_type, mnemonic, chain_id, coin_type, address, private_key, derivation_path, pqc_public_key, pqc_private_key, created_at, _hlc)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [userId, finalWalletId, 'imported_mnemonic', plaintext, chain.chainId, chain.coinType, derived.address, derived.privateKey, derived.derivationPath, pair.publicKey, pair.secretKey, getMonotonicSqliteNow(), ts]
        );
        wallets.push({
          chainId: chain.chainId,
          coinType: chain.coinType,
          address: derived.address,
          privateKey: derived.privateKey,
          derivationPath: derived.derivationPath,
        });
      }
      result = { walletId: finalWalletId, wallets };
    }

    console.log(`[KeyImporter] _singleImportInTransaction: success, importType=${importType}`);
    return result;
  }

  /**
   * 批量导入：解密后得到 JSON 数组，逐个导入（支持多 userId）
   *
   * 输入格式（解密后的 JSON 数组）：
   * [
   *   { userId?: 'user-A', type: 'private_key', data: '0xabc...', walletId?: 'my-wallet', chains: [{chainId: 1, coinType: 60}] },
   *   { userId?: 'user-B', type: 'mnemonic', data: 'word1 word2 ...', chains: [{chainId: 1, coinType: 60}, {chainId: 56, coinType: 60}] },
   * ]
   *
   * userId 规则：
   * - 每个 item 可单独指定 userId
   * - 未指定 userId 的使用 defaultUserId（会话级别的 userId）
   *
   * walletId 规则（按 userId 分组）：
   * - 指定了 walletId 的用指定的
   * - 同一 userId 下未指定 walletId 的共用一个随机生成的 walletId
   * - 不同 userId 各自独立生成 sharedWalletId
   *
   * @param {string} defaultUserId - 会话级别的默认 userId
   * @param {string} jsonText - 解密后的 JSON 字符串
   * @returns {Promise<{ results: Array, sharedWalletIds: Object<string, string> }>}
   * @private
   */
  _batchImportInTransaction(conn, defaultUserId, jsonText, ts, allowedUserIds = null) { // ts = hlc.tick() from caller
    let items;
    try {
      items = JSON.parse(jsonText);
    } catch (err) {
      throw new Error('Invalid batch import data: not valid JSON');
    }

    if (!Array.isArray(items) || items.length === 0) {
      throw new Error('Batch import requires a non-empty array of wallet items');
    }

    // 预校验所有 item
    for (const item of items) {
      if (!item.type || !item.data) {
        throw new Error('Each wallet item must have type and data');
      }
      if (!item.chains || item.chains.length === 0) {
        throw new Error('Each wallet item must have a non-empty chains array');
      }
      if (!item.userId && !defaultUserId) {
        throw new Error('Each wallet item must have userId (or session must have a default userId)');
      }
    }

    const sharedWalletIdMap = {}; // userId -> sharedWalletId
    const results = [];

    for (const item of items) {
      const itemUserId = item.userId || defaultUserId;

      // 应急授权批量导入约束：每个条目的目标 userId 必须在授权范围内，
      // 任一条目越界则整笔事务回滚（与导入、会话删除同事务）
      if (allowedUserIds && !allowedUserIds.includes(itemUserId)) {
        throw new Error(`Batch import item userId ${itemUserId} is not in the allowed user set for this import`);
      }

      // 确定 walletId：指定的 > 按 userId 分组的 sharedWalletId
      let itemWalletId = item.walletId;
      if (!itemWalletId) {
        if (!sharedWalletIdMap[itemUserId]) {
          sharedWalletIdMap[itemUserId] = crypto.randomUUID();
        }
        itemWalletId = sharedWalletIdMap[itemUserId];
      }

      if (item.type === 'private_key') {
        const address = privateKeyToAddress(item.data);
        const pair = generateAccountPqcKeyPair();
        conn.query(
          `INSERT INTO wallets (user_id, wallet_id, wallet_type, mnemonic, chain_id, coin_type, address, private_key, pqc_public_key, pqc_private_key, created_at, _hlc)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [itemUserId, itemWalletId, 'imported_key', null, item.chains[0].chainId, item.chains[0].coinType, address, item.data, pair.publicKey, pair.secretKey, getMonotonicSqliteNow(), ts]
        );
        results.push({ walletId: itemWalletId, address });
      } else if (item.type === 'mnemonic') {
        if (!validateMnemonic(item.data)) {
          throw new Error('Invalid mnemonic in batch item');
        }
        const wallets = [];
        for (const chain of item.chains) {
          const derived = deriveWallet(item.data, chain.coinType);
          const pair = generateAccountPqcKeyPair();
          conn.query(
            `INSERT INTO wallets (user_id, wallet_id, wallet_type, mnemonic, chain_id, coin_type, address, private_key, derivation_path, pqc_public_key, pqc_private_key, created_at, _hlc)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [itemUserId, itemWalletId, 'imported_mnemonic', item.data, chain.chainId, chain.coinType, derived.address, derived.privateKey, derived.derivationPath, pair.publicKey, pair.secretKey, getMonotonicSqliteNow(), ts]
          );
          wallets.push({
            chainId: chain.chainId,
            coinType: chain.coinType,
            address: derived.address,
            privateKey: derived.privateKey,
            derivationPath: derived.derivationPath,
          });
        }
        results.push({ walletId: itemWalletId, wallets });
      } else {
        throw new Error(`Unknown import type: ${item.type}`);
      }

      console.log(`[KeyImporter] _batchImportInTransaction: imported ${item.type}, userId=${itemUserId}, walletId=${itemWalletId}`);
    }

    console.log(`[KeyImporter] _batchImportInTransaction: success, count=${results.length}, sharedWalletIds=${JSON.stringify(sharedWalletIdMap)}`);
    return { results, sharedWalletIds: sharedWalletIdMap };
  }
}
