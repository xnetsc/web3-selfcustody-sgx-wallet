/**
 * 私钥导入流程 API
 * 两步导入：初始化（密钥交换）→ 完成导入（解密并存储）
 *
 * 支持四种密钥交换方式，由客户端选定（传哪种用哪种）：
 * - 混合（默认）：不传 rsaPublicKey 与 keyType，返回 SGX ECDH 公钥 + ML-KEM 公钥
 * - PQC：传 keyType='pqc'，只用 ML-KEM-768 协商，返回 SGX KEM 公钥
 * - ECDH：传 keyType='ecdh'，返回 SGX ECDH 公钥（prime256v1）
 * - RSA：传入 rsaPublicKey，返回 RSA 加密后的 AES-256 密钥
 * 加密使用 AES-256-GCM
 *
 * 两步操作均强制要求用户 WebAuthn Passkey 签名，平台无法绕过用户授权静默导入私钥。
 *
 * HTTP body 仅包含 { payload, platformSignature, platformPublicKey }，
 * 所有业务参数从验证后的 payload 解析获取。
 *
 * userIntentJson 规范：
 *   handleInit:     { purpose: "key_import_init", userId, importType }
 *   handleComplete: { purpose: "key_import_complete", userId, sessionId, walletId, chains }
 */

import { verifyWebAuthnSignature } from '../modules/webauthn/verifier.js';

export class KeyImportHandler {
  /**
   * @param {Object} deps
   * @param {import('../modules/whitelist/whitelist-verifier.js').WhitelistVerifier} deps.whitelistVerifier
   * @param {import('../modules/key-management/key-import.js').KeyImporter} deps.keyImporter
   * @param {import('../modules/webauthn/passkey-manager.js').PasskeyManager} [deps.passkeyManager]
   * @param {import('../modules/webauthn/challenge-manager.js').WebAuthnChallengeManager} [deps.challengeManager]
   */
  constructor(deps) {
    if (!deps.whitelistVerifier) throw new Error('KeyImportHandler requires whitelistVerifier');
    if (!deps.keyImporter) throw new Error('KeyImportHandler requires keyImporter');
    this._whitelist = deps.whitelistVerifier;
    this._keyImporter = deps.keyImporter;
    this._passkey = deps.passkeyManager || null;
    this._challenge = deps.challengeManager || null;
    // 应急授权校验器（可选注入）：init/complete 两步都实时重验，
    // init 与 complete 之间授权被撤销时 complete 被阻断
    this._emergency = deps.emergencyAuthorizer || null;
  }

  /**
   * 第一步：初始化导入会话（密钥交换）
   *
   * 强制要求用户 WebAuthn Passkey 签名。
   *
   * payload JSON: { userId, credentialId, importType, webauthnSignature, rawChallenge, userIntentJson, rsaPublicKey?, keyType? }
   * - 传入 rsaPublicKey：RSA 模式，返回 encryptedAESKey
   * - 传 keyType='pqc'：PQC 模式，只用 ML-KEM 协商，返回 enclaveKemPublicKey
   * - 传 keyType='ecdh'：ECDH 模式，返回 enclavePublicKey
   * - 都不传（或 keyType='hybrid'）：混合模式，返回 enclavePublicKey + enclaveKemPublicKey
   * - TTL 由服务端 runtimeParams.session.importTtlSeconds 控制（默认 300 秒），调用方不可指定
   *
   * userIntentJson: { purpose: "key_import_init", userId, importType }
   *
   * @param {Object} request - HTTP body: { payload, platformSignature, platformPublicKey }
   * @returns {Promise<Object>} 响应含 keyType 字段标明密钥交换类型
   */
  async handleInit(request) {
    // 1. 验证平台白名单签名
    const whitelistResult = this._whitelist.verifyRequest(request.payload, request.platformSignature, request.platformPublicKey);
    if (!whitelistResult.valid) {
      console.log(`[KeyImport] handleInit: REJECTED - ${whitelistResult.reason}`);
      throw new Error(`Platform verification failed: ${whitelistResult.reason}`);
    }

    // 2. 解析验证过的 payload，替换 request
    try {
      request = JSON.parse(request.payload);
    } catch (err) {
      throw new Error('Invalid payload: must be valid JSON');
    }

    console.log(`[KeyImport] handleInit: userId=${request.userId}, importType=${request.importType}`);

    if (!request.userId) {
      throw new Error('userId is required');
    }
    if (!request.importType) {
      throw new Error('importType is required');
    }

    // 3. 授权验证：应急授权（治理）或强制用户 WebAuthn 签名，平台不得绕过
    if (request.emergencyAuthorizationJson) {
      await this._verifyEmergency(request, whitelistResult.publicKeyHash, 'handleInit', {
        importType: request.importType,
      });
      console.log(`[KeyImport] handleInit: emergency authorization verification passed`);
    } else {
      if (!request.webauthnSignature) {
        throw new Error('webauthnSignature is required: key import must be authorized by the user');
      }
      await this._verifyUserWebAuthn(request, 'handleInit', 'key_import_init', {
        purpose: 'key_import_init',
        userId: request.userId,
        importType: request.importType,
      });
      console.log(`[KeyImport] handleInit: WebAuthn verification passed`);
    }

    // 4. 创建导入会话（客户端传哪种密钥交换参数就用哪种：rsaPublicKey → RSA，
    //    keyType='pqc'/'ecdh' → 对应单算法协商，都不传 → 混合）
    const session = await this._keyImporter.initImport(
      request.userId,
      request.importType,
      this._keyImporter._importTtlSeconds,
      request.rsaPublicKey || null,
      request.keyType || null
    );

    console.log(`[KeyImport] handleInit: session created, sessionId=${session.sessionId}, keyType=${session.keyType}`);

    // 5. 构建响应（根据 keyType 返回不同字段）
    const response = {
      sessionId: session.sessionId,
      keyType: session.keyType,
    };

    if (session.keyType === 'hybrid') {
      response.enclavePublicKey = session.enclavePublicKey;
      response.enclaveKemPublicKey = session.enclaveKemPublicKey;
    } else if (session.keyType === 'pqc') {
      response.enclaveKemPublicKey = session.enclaveKemPublicKey;
    } else if (session.keyType === 'ecdh') {
      response.enclavePublicKey = session.enclavePublicKey;
    } else {
      response.encryptedAESKey = session.encryptedAESKey;
    }

    return response;
  }

  /**
   * 第二步：完成导入（客户端加密后的数据 → SGX 解密并存储）
   *
   * 强制要求用户 WebAuthn Passkey 签名。
   *
   * payload JSON: { sessionId, userId, credentialId, webauthnSignature, rawChallenge, userIntentJson, encryptedData, peerPublicKey?, kemCiphertext?, walletId?, chains? }
   * - 混合模式：peerPublicKey 与 kemCiphertext 都必填
   * - PQC 模式：kemCiphertext 必填，peerPublicKey 无需
   * - ECDH 模式：peerPublicKey 必填
   * - RSA 模式：peerPublicKey 无需（当前会话已存储 AES 密钥）
   *
   * userIntentJson 绑定 userId、sessionId、walletId、chains，防止平台篡改关键参数：
   * - userId：防止平台替换成另一个用户（与 Passkey 归属绑定）
   * - sessionId：防止平台替换成另一个用户的会话
   * - walletId：防止平台替换 walletId 覆盖已有钱包（null 表示不指定）
   * - chains：防止平台替换链列表导致派生不同地址（null 表示不指定）
   *
   * @param {Object} request - HTTP body: { payload, platformSignature, platformPublicKey }
   * @returns {Promise<{ success: boolean, walletId?: string, addresses?: Object[], results?: Object[], sharedWalletIds?: Object<string,string> }>}
   */
  async handleComplete(request) {
    // 1. 验证平台白名单签名
    const whitelistResult = this._whitelist.verifyRequest(request.payload, request.platformSignature, request.platformPublicKey);
    if (!whitelistResult.valid) {
      console.log(`[KeyImport] handleComplete: REJECTED - ${whitelistResult.reason}`);
      throw new Error(`Platform verification failed: ${whitelistResult.reason}`);
    }

    // 2. 解析验证过的 payload，替换 request
    try {
      request = JSON.parse(request.payload);
    } catch (err) {
      throw new Error('Invalid payload: must be valid JSON');
    }

    console.log(`[KeyImport] handleComplete: sessionId=${request.sessionId}`);

    if (!request.sessionId) {
      throw new Error('sessionId is required');
    }
    if (!request.encryptedData) {
      throw new Error('encryptedData is required');
    }

    // 3. 授权验证：应急授权（治理，complete 时重新全量验证）或强制用户 WebAuthn 签名
    //    userIntentJson 绑定关键参数，防止平台篡改
    let emergencyCtx = null;
    let emergencyAllowedUserIds = null;
    let emergencyTargetUserId = null;
    let emergencyImportType = null;
    if (request.emergencyAuthorizationJson) {
      // 目标用户以导入会话为准（会话在 init 时按应急授权校验后创建）
      const session = await this._keyImporter._sessionManager.findSession(request.sessionId);
      if (!session) {
        throw new Error('Session not found or expired');
      }
      emergencyTargetUserId = session.userId;
      emergencyImportType = session.importType;
      const actualChains = (request.chains || []).map((c) => (c && typeof c === 'object' ? c.chainId : c));
      emergencyCtx = await this._verifyEmergency(request, whitelistResult.publicKeyHash, 'handleComplete', {
        importType: session.importType,
        ...(request.chains ? { chains: actualChains } : {}),
      }, emergencyTargetUserId);
      emergencyAllowedUserIds = emergencyCtx.authorizedUserIds;
      console.log(`[KeyImport] handleComplete: emergency authorization verification passed`);
    } else {
      if (!request.webauthnSignature) {
        throw new Error('webauthnSignature is required: key import must be authorized by the user');
      }
      await this._verifyUserWebAuthn(request, 'handleComplete', 'key_import_complete', {
        purpose: 'key_import_complete',
        userId: request.userId,
        sessionId: request.sessionId,
        walletId: request.walletId || null,
        chains: request.chains || null,
      });
      console.log(`[KeyImport] handleComplete: WebAuthn verification passed`);
    }

    // 4. 完成导入（根据会话 keyType 自动选择解密方式；
    //    应急批量导入时 allowedUserIds 约束每个条目的目标用户，越界整笔回滚）
    const result = await this._keyImporter.completeImport(
      request.sessionId,
      request.peerPublicKey || null,
      request.encryptedData,
      request.walletId,
      request.chains,
      emergencyAllowedUserIds,
      request.kemCiphertext || null
    );

    // 应急路径：为实际导入到的每个用户各记一次使用并各写一条执行日志
    // （日志 detail 只记 importType 与 walletId，绝不含任何密钥材料）
    let emergencyExecutionLogs = [];
    if (emergencyCtx) {
      const importedUserIds = result.sharedWalletIds
        ? Object.keys(result.sharedWalletIds)
        : [emergencyTargetUserId];
      for (const uid of importedUserIds) {
        const usedCount = await this._emergency.recordUse(emergencyCtx.auth, uid, 'key_import');
        const uidWalletId = result.sharedWalletIds ? result.sharedWalletIds[uid] : result.walletId;
        emergencyExecutionLogs.push(await this._emergency.recordExecution(emergencyCtx, {
          platformPublicKeyHash: whitelistResult.publicKeyHash,
          userId: uid,
          operation: 'key_import',
          executionIndex: usedCount,
          detail: { importType: emergencyImportType, walletId: uidWalletId || null },
          outcome: { walletId: uidWalletId || null },
        }));
      }
    }

    // 5. 返回结果（区分单个/批量）
    if (result.results) {
      // 批量导入（支持多 userId，sharedWalletIds 按 userId 分组）
      console.log(`[KeyImport] handleComplete: batch success, count=${result.results.length}, sharedWalletIds=${JSON.stringify(result.sharedWalletIds)}`);
      return {
        success: true,
        results: result.results,
        sharedWalletIds: result.sharedWalletIds,
        ...(emergencyCtx ? {
          emergencyAuthorizationId: emergencyCtx.auth.authorizationId,
          executionLog: emergencyExecutionLogs[0] || null,
          ...(emergencyExecutionLogs.length > 1 ? { executionLogs: emergencyExecutionLogs } : {}),
        } : {}),
      };
    } else {
      // 单个导入
      console.log(`[KeyImport] handleComplete: success, walletId=${result.walletId}`);
      return {
        success: true,
        walletId: result.walletId,
        addresses: result.addresses || [],
        ...(emergencyCtx ? {
          emergencyAuthorizationId: emergencyCtx.auth.authorizationId,
          executionLog: emergencyExecutionLogs[0] || null,
          ...(emergencyExecutionLogs.length > 1 ? { executionLogs: emergencyExecutionLogs } : {}),
        } : {}),
      };
    }
  }

  /**
   * 应急授权校验（payload 携带 emergencyAuthorizationJson 时替代用户意图签名）
   * @param {Object} request - 解析后的 payload
   * @param {string} platformPublicKeyHash - 平台信封公钥哈希
   * @param {string} callerName
   * @param {Object} actualParams - 本次实际参数（与 policy 声明比对）
   * @param {string} [targetUserId] - 目标用户，缺省取 request.userId
   * @returns {Promise<Object>} EmergencyAuthorizer.verify 的批准结果
   * @private
   */
  async _verifyEmergency(request, platformPublicKeyHash, callerName, actualParams, targetUserId) {
    if (!this._emergency) {
      throw new Error('Emergency authorization is not enabled on this enclave');
    }
    const result = await this._emergency.verify({
      authorizationJson: request.emergencyAuthorizationJson,
      signature: request.emergencySignature,
      platformPublicKeyHash,
      operation: 'key_import',
      userId: targetUserId || request.userId,
      actualParams,
    });
    if (!result.approved) {
      throw new Error(`Emergency authorization verification failed: ${result.reason}`);
    }
    console.log(`[KeyImport] ${callerName}: emergency authorization approved, authorizationId=${result.auth.authorizationId}`);
    return result;
  }

  /**
   * 验证用户端 WebAuthn 签名 + userIntent 业务参数比对
   *
   * 验证流程：
   *   1. 检查 passkeyManager 和 challengeManager 是否已注入
   *   2. 验证凭证归属（credentialId 必须属于 userId）
   *   3. 验证 rawChallenge 存在性（通过 challengeManager）
   *   4. 计算 intentHash = SHA256(rawChallenge + userIntentJson)
   *   5. 验证 WebAuthn 签名（expectedChallenge = intentHash）
   *   6. 解析 userIntentJson 并与 intentFields 比对
   *
   * @param {Object} request - 包含 credentialId, webauthnSignature, rawChallenge, userIntentJson
   * @param {string} callerName - 调用方名称（日志用）
   * @param {string} purpose - 挑战值用途
   * @param {Object} intentFields - 需要与 userIntentJson 比对的业务参数字段（key-value 对）
   * @private
   */
  async _verifyUserWebAuthn(request, callerName, purpose, intentFields = {}) {
    if (!this._passkey || !this._challenge) {
      throw new Error('User-side WebAuthn import requires passkeyManager and challengeManager');
    }
    if (!request.userId) throw new Error('Both userId and credentialId are required');
    if (!request.credentialId) throw new Error('Both userId and credentialId are required');
    if (!request.rawChallenge) throw new Error('rawChallenge is required for user-side import');
    if (!request.userIntentJson) throw new Error('userIntentJson is required for user-side import');

    // Passkey 归属验证
    const ownershipValid = await this._passkey.verifyPasskeyOwnership(request.userId, request.credentialId);
    if (!ownershipValid) {
      console.log(`[KeyImport] ${callerName}: REJECTED - passkey not bound to userId=${request.userId}`);
      throw new Error('Passkey not bound to this user');
    }

    const passkey = await this._passkey.getPasskey(request.userId, request.credentialId);
    if (!passkey) {
      throw new Error('Passkey not found');
    }

    // 验证 userIntentJson 是合法 JSON
    let intent;
    try {
      intent = JSON.parse(request.userIntentJson);
    } catch {
      throw new Error('userIntentJson must be a valid JSON string');
    }

    // WebAuthn 签名验证（intentHash = SHA256(rawChallenge + userIntentJson)）
    const sigResult = await verifyWebAuthnSignature({
      userId: request.userId,
      credentialId: request.credentialId,
      webauthnSignature: request.webauthnSignature,
      challengeManager: this._challenge,
      purpose,
      rawChallenge: request.rawChallenge,
      userIntentJson: request.userIntentJson,
      publicKeyCose: passkey.publicKeyCose,
    });

    if (!sigResult.verified) {
      console.log(`[KeyImport] ${callerName}: REJECTED - WebAuthn signature invalid: ${sigResult.reason}`);
      throw new Error(`WebAuthn verification failed: ${sigResult.reason}`);
    }

    // 验证 userIntentJson 中的业务参数与实际请求参数一致
    for (const [key, actualValue] of Object.entries(intentFields)) {
      const intentValue = intent[key];
      const intentStr = JSON.stringify(intentValue);
      const actualStr = JSON.stringify(actualValue);
      if (intentStr !== actualStr) {
        console.log(`[KeyImport] ${callerName}: REJECTED - userIntent.${key} mismatch: signed="${intentStr}", actual="${actualStr}"`);
        throw new Error(`userIntent parameter mismatch: ${key} was signed as ${intentStr} but actual value is ${actualStr}`);
      }
    }
    console.log(`[KeyImport] ${callerName}: userIntent verification passed`);
  }
}
