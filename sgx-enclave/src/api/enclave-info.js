/**
 * Enclave 信息查询 API
 * 返回 Enclave 白名单及公开信息，供客户端 TEE 验证；注入 PQC 身份服务
 * 时一并返回本实例的 PQC 身份信息（度量组 + 公钥，整组带 PQC 签名）——
 * 这是把身份信息提交合约转交登记的取材出口，任何人可随时查询。
 *
 * 无需鉴权（公开信息）
 */

export class EnclaveInfoHandler {
  /**
   * @param {Object} deps
   * @param {import('../modules/contract-client/index.js').ContractClient} deps.contractClient
   * @param {import('../modules/pqc/pqc-identity.js').PqcIdentity} [deps.pqcIdentity]
   */
  constructor(deps) {
    if (!deps.contractClient) throw new Error('EnclaveInfoHandler requires contractClient');
    this._contract = deps.contractClient;
    this._pqcIdentity = deps.pqcIdentity || null;
  }

  /**
   * 获取 Enclave 信息
   *
   * 无需 payload，直接返回 Enclave 公开信息
   *
   * @param {Object} request - HTTP body（可为空）
   * @returns {Promise<Object>}
   */
  async handleGetInfo(request) {
    console.log(`[EnclaveInfo] handleGetInfo`);

    const enclaveWhitelist = this._contract.getEnclaveWhitelist();
    const codeRepository = this._contract.getCodeRepository();
    const runtimeParams = this._contract.getRuntimeParams();

    console.log(`[EnclaveInfo] handleGetInfo: success`);

    const info = {
      enclaveWhitelist,
      codeRepository,
      runtimeParams,
    };
    if (this._pqcIdentity && this._pqcIdentity.hasIdentityKey()) {
      info.pqcIdentity = this._pqcIdentity.getIdentityInfo();
    }
    return info;
  }
}
