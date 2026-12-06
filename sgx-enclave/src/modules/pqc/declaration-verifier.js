/**
 * PQC 声明的完整验证：签名 + 合约生效登记比对
 *
 * 一份声明可信须同时满足三件：
 * 1. 签名验过（签名出自声明自带的 PQC 公钥、覆盖度量组与绑定哈希）；
 * 2. 该公钥在合约上有一条生效状态的身份登记；
 * 3. 声明中的度量与登记条目逐字相等。
 * 任一不满足即拒绝；合约读不到时 getActiveEnclaveIdentity 抛错，调用方
 * 按 fail-closed 处理（拒绝）。HTTP 应答校验与节点间同步的证书声明
 * 验证共用本函数，保证两处验证口径一致。
 */

import { verifyDeclaration } from './pqc-identity.js';

/**
 * @param {Object} decl - PqcIdentity.createDeclaration 的产物
 * @param {import('../contract-client/index.js').ContractClient} contractClient
 * @param {string} [expectedBoundHash] - 期望的绑定哈希（如应答数据的 SHA256）
 * @returns {Promise<boolean>}
 */
export async function verifyDeclarationWithRegistry(decl, contractClient, expectedBoundHash = null) {
  if (!decl || typeof decl !== 'object') return false;
  if (!verifyDeclaration(decl, expectedBoundHash)) return false;
  const entry = await contractClient.getActiveEnclaveIdentity(decl.pqcPublicKey);
  if (!entry) return false;
  return (
    entry.mrenclave === decl.mrenclave &&
    entry.mrsigner === decl.mrsigner &&
    entry.isvprodid === decl.isvprodid &&
    entry.isvsvn === decl.isvsvn
  );
}
