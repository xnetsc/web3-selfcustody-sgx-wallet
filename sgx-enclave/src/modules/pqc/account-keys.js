/**
 * 账户 PQC 钥匙对（与 ECC 账户钥匙成对）
 *
 * 每个钱包行（一条 ECC 私钥）在 enclave 内创建时，同时生成一对独立随机
 * 的 ML-DSA-65 钥匙：与 ECC 钥匙绑定记入同一行账户记录、随节点同步。
 * 两把钥匙独立随机生成——PQC 私钥不由 ECC 私钥或任何可被 ECC 攻破后
 * 推出的材料派生；轮换与撤销以整对为单位。
 *
 * 管钱点的双签：交易签名时，ECC 对交易摘要签名之外，PQC 钥匙对同一
 * 摘要再签一份（createCoSignature），两份签名一起构成该操作被本账户
 * 钥匙对确认的证据。ECC 链上签名格式不变，PQC 签名只存在于 enclave
 * 的签名结果中，供准入层核验。
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

const encoder = new TextEncoder();
const CO_SIGN_DOMAIN = encoder.encode('SGXW-ACCT-COSIGN-v1\n');

function toHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function fromHex(hex) {
  return Buffer.from(String(hex).replace(/^0x/, ''), 'hex');
}

/** 生成一对账户 PQC 钥匙（hex 编码） */
export function generateAccountPqcKeyPair() {
  const { publicKey, secretKey } = ml_dsa65.keygen();
  return { publicKey: toHex(publicKey), secretKey: toHex(secretKey) };
}

function coSignMessage(digestHex) {
  const digest = fromHex(digestHex);
  const msg = new Uint8Array(CO_SIGN_DOMAIN.length + digest.length);
  msg.set(CO_SIGN_DOMAIN, 0);
  msg.set(digest, CO_SIGN_DOMAIN.length);
  return msg;
}

/**
 * 对操作摘要做 PQC 副签。
 * @param {{ pqcPrivateKey?: string, pqcPublicKey?: string }} walletRow - 钱包行（含成对 PQC 字段）
 * @param {string} digestHex - 与 ECC 签名同一份操作摘要（hex，如交易 unsignedHash）
 * @returns {null | { publicKey: string, signature: string }} 无成对钥匙（如改造前的存量行）返回 null
 */
export function createCoSignature(walletRow, digestHex) {
  if (!walletRow?.pqcPrivateKey || !walletRow?.pqcPublicKey || !digestHex) return null;
  const signature = ml_dsa65.sign(coSignMessage(digestHex), fromHex(walletRow.pqcPrivateKey));
  return { publicKey: walletRow.pqcPublicKey, signature: toHex(signature) };
}

/**
 * 强制版副签：钱包行没有成对 PQC 钥匙（存量行）时返回 null；有钥匙时
 * 必须产出副签——摘要缺失、钥匙材料损坏等任何产不出的情况一律抛错，
 * 由调用方让本次签名失败，绝不退回只有 ECC 签名的结果。
 */
export function requireCoSignature(walletRow, digestHex) {
  if (!walletRow?.pqcPrivateKey || !walletRow?.pqcPublicKey) return null;
  if (!digestHex) throw new Error('PQC co-signature required but operation digest is missing');
  const co = createCoSignature(walletRow, digestHex);
  if (!co) throw new Error('PQC co-signature required but could not be produced');
  return co;
}

/** 验一份 PQC 副签（摘要与签名须与 createCoSignature 的输入一致） */
export function verifyCoSignature(publicKeyHex, digestHex, signatureHex) {
  if (!publicKeyHex || !digestHex || !signatureHex) return false;
  try {
    return ml_dsa65.verify(fromHex(signatureHex), coSignMessage(digestHex), fromHex(publicKeyHex));
  } catch {
    return false;
  }
}
