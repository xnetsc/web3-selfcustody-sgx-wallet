/**
 * RA-TLS 同步通道的 PQC 会话层
 *
 * 节点同步的认证与机密性不依赖 TLS 标准本身：认证由 PQC 声明门完成
 * （ML-DSA 声明 + 合约生效登记），机密性在本层完成——声明门内用
 * ML-KEM-768 互换共享秘密（封装密文由发送方身份钥匙签名，见
 * pqc-identity 的 signKemCiphertext），派生出方向分离的 AES-256-GCM
 * 密钥，注册后的全部同步消息以密封信封传输。TLS 只剩传输通道：
 * 其 ECDHE 被攻破（含事后解密）也拿不到密封层内的业务数据。
 *
 * 会话密钥派生（双方同算）：以证书公钥哈希较小的一方为 side0。
 *   X = side0 封装产生的共享秘密，Y = side1 封装产生的共享秘密
 *   master = HKDF-SHA256(X ‖ Y, salt='SGXW-RATLS-PQC-v1',
 *                        info=side0CertHash + '\n' + side1CertHash)
 *   side0→side1 密钥 = HKDF-SHA256(master, info='SGXW-RATLS-DIR-0TO1')
 *   side1→side0 密钥 = HKDF-SHA256(master, info='SGXW-RATLS-DIR-1TO0')
 * nonce 为 4 字节零 + 8 字节大端计数器（每方向独立、从 0 严格递增）：
 * WebSocket/TCP 保证连接内有序，接收方只接受恰好等于期望计数器的
 * nonce——连接内重放与乱序一并拒绝。
 */

import crypto from 'node:crypto';

const KDF_SALT = 'SGXW-RATLS-PQC-v1';
const DIR_0_TO_1 = 'SGXW-RATLS-DIR-0TO1';
const DIR_1_TO_0 = 'SGXW-RATLS-DIR-1TO0';
export const SEALED_MESSAGE_TYPE = 'pqc-sealed';

function hkdf(ikm, salt, info, length = 32) {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, Buffer.from(salt, 'utf8'), Buffer.from(info, 'utf8'), length));
}

/**
 * 由双方的 KEM 共享秘密派生本端视角的会话（发送/接收两把方向密钥）。
 * @param {object} params
 * @param {string} params.ownCertPubKeyHash - 本端证书公钥哈希 hex
 * @param {string} params.peerCertPubKeyHash - 对端证书公钥哈希 hex
 * @param {string} params.ownOutSecretHex - 本端向对端 KEM 公钥封装产生的共享秘密
 * @param {string} params.peerInSecretHex - 对端向本端 KEM 公钥封装、本端解封装得到的共享秘密
 * @returns {{ sendKey: Buffer, recvKey: Buffer, sendCounter: number, recvCounter: number }}
 */
export function deriveRatlsSession({ ownCertPubKeyHash, peerCertPubKeyHash, ownOutSecretHex, peerInSecretHex }) {
  const ownIsSide0 = ownCertPubKeyHash < peerCertPubKeyHash;
  const side0Secret = ownIsSide0 ? ownOutSecretHex : peerInSecretHex;
  const side1Secret = ownIsSide0 ? peerInSecretHex : ownOutSecretHex;
  const side0Hash = ownIsSide0 ? ownCertPubKeyHash : peerCertPubKeyHash;
  const side1Hash = ownIsSide0 ? peerCertPubKeyHash : ownCertPubKeyHash;
  const ikm = Buffer.concat([Buffer.from(side0Secret, 'hex'), Buffer.from(side1Secret, 'hex')]);
  const master = hkdf(ikm, KDF_SALT, `${side0Hash}\n${side1Hash}`);
  const key0to1 = hkdf(master, KDF_SALT, DIR_0_TO_1);
  const key1to0 = hkdf(master, KDF_SALT, DIR_1_TO_0);
  return {
    sendKey: ownIsSide0 ? key0to1 : key1to0,
    recvKey: ownIsSide0 ? key1to0 : key0to1,
    sendCounter: 0,
    recvCounter: 0,
  };
}

function nonceFor(counter) {
  const nonce = Buffer.alloc(12);
  nonce.writeBigUInt64BE(BigInt(counter), 4);
  return nonce;
}

/**
 * 密封一条同步消息，返回密封信封的 JSON 字符串。
 * @param {object} session - deriveRatlsSession 的返回值（计数器就地递增）
 * @param {string} plaintext
 * @returns {string}
 */
export function sealMessage(session, plaintext) {
  const nonce = nonceFor(session.sendCounter++);
  const cipher = crypto.createCipheriv('aes-256-gcm', session.sendKey, nonce);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const sealed = Buffer.concat([ct, cipher.getAuthTag()]);
  return JSON.stringify({
    type: SEALED_MESSAGE_TYPE,
    n: nonce.toString('base64'),
    d: sealed.toString('base64'),
  });
}

/**
 * 打开一条密封信封。nonce 计数器不等于期望值、解密或认证失败都返回
 * null（调用方丢弃该消息）；成功才推进接收计数器。
 * @param {object} session
 * @param {string} msgStr
 * @returns {string | null}
 */
export function openMessage(session, msgStr) {
  let msg;
  try { msg = JSON.parse(msgStr); } catch { return null; }
  if (!msg || msg.type !== SEALED_MESSAGE_TYPE || typeof msg.n !== 'string' || typeof msg.d !== 'string') return null;
  const nonce = Buffer.from(msg.n, 'base64');
  if (nonce.length !== 12 || nonce.readBigUInt64BE(4) !== BigInt(session.recvCounter)) return null;
  const sealed = Buffer.from(msg.d, 'base64');
  if (sealed.length <= 16) return null;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', session.recvKey, nonce);
    decipher.setAuthTag(sealed.subarray(sealed.length - 16));
    const pt = Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()]);
    session.recvCounter++;
    return pt.toString('utf8');
  } catch {
    return null;
  }
}
