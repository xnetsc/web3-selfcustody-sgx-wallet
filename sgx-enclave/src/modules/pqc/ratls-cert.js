/**
 * RA-TLS 的 PQC 证书：ML-DSA-65 自签证书，PQC 声明嵌在证书里原 SGX
 * Quote 所在的扩展位（Intel SGX 扩展 OID 1.2.840.113741.1.13.1）。
 *
 * 证书在这里纯粹是借 TLS 接口建连接的形式载体：TLS 栈不验它的链
 * （自签、无 CA），证书合不合法由我们自己的验证决定——对端证书里
 * 嵌的声明经合约生效登记核对（签名、度量、公钥哈希）并校验其绑定
 * 哈希等于本证书公钥（SPKI DER）的 SHA256，与原 Quote 以
 * REPORTDATA 绑证书公钥是同一位置、同一语义，只是证明换成 PQC 的。
 * 证书密钥本身也用 ML-DSA-65：握手中的 CertificateVerify 由它签。
 * 密钥交换就是 TLS 自己的，没有 TLS 之外的密钥协商：能承载
 * ML-DSA 证书的栈默认协商混合组 X25519MLKEM768。
 *
 * ML-DSA 证书要求 TLS 栈认识 ML-DSA（OpenSSL 3.5+ / Node 24+）；
 * isPqcRatlsSupported() 做一次真实生成+加载探测，不支持的运行时
 * 返回 false，调用方保留原 ECDSA 证书——那种节点拿不出内嵌 PQC
 * 声明，过不了任何 PQC 对端的声明门（见 sync-manager 的声明门）。
 */

import { generateKeyPairSync, sign, createHash, X509Certificate } from 'node:crypto';
import { createSecureContext } from 'node:tls';
import { randomBytes } from 'node:crypto';

// ML-DSA-65 算法 OID 2.16.840.1.101.3.4.3.18
const MLDSA65_OID_BYTES = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const CN_OID_BYTES = [0x55, 0x04, 0x03];
// Intel SGX 扩展 OID 1.2.840.113741.1.13.1 的完整 TLV（原 Quote 所在位）
const SGX_EXTENSION_OID_TLV = Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01]);

// ---------- DER 编码（长度用最短形式） ----------

function derLength(n) {
  if (n < 128) return Buffer.from([n]);
  if (n < 256) return Buffer.from([0x81, n]);
  if (n < 65536) return Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.from([0x83, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
}
function derTlv(tag, body) {
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}
const derSeq = (body) => derTlv(0x30, body);
const derSet = (body) => derTlv(0x31, body);
const derOid = (bytes) => derTlv(0x06, Buffer.from(bytes));
const derOctetString = (body) => derTlv(0x04, body);
const derBitString = (body) => derTlv(0x03, Buffer.concat([Buffer.from([0]), body]));
const derUtf8 = (s) => derTlv(0x0c, Buffer.from(s, 'utf8'));
const derInteger = (b) => derTlv(0x02, b);
const derExplicit = (n, body) => derTlv(0xa0 + n, body);

function derUtcTime(date) {
  const p = (v) => String(v).padStart(2, '0');
  const s = p(date.getUTCFullYear() % 100) + p(date.getUTCMonth() + 1) + p(date.getUTCDate())
    + p(date.getUTCHours()) + p(date.getUTCMinutes()) + p(date.getUTCSeconds()) + 'Z';
  return derTlv(0x17, Buffer.from(s, 'ascii'));
}

function derToPem(der, label) {
  const lines = der.toString('base64').match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

// ---------- 证书生成 ----------

function buildCertificateDer({ publicKey, privateKey, declaration, validityDays }) {
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const algId = derSeq(derOid(MLDSA65_OID_BYTES));
  const name = derSeq(derSet(derSeq(Buffer.concat([derOid(CN_OID_BYTES), derUtf8('SGX RA-TLS')]))));
  const notBefore = new Date();
  const notAfter = new Date(notBefore.getTime() + validityDays * 24 * 3600 * 1000);
  const validity = derSeq(Buffer.concat([derUtcTime(notBefore), derUtcTime(notAfter)]));
  const serial = randomBytes(16);
  serial[0] &= 0x7f;
  const declBytes = Buffer.from(JSON.stringify(declaration), 'utf8');
  const extension = derSeq(Buffer.concat([SGX_EXTENSION_OID_TLV, derOctetString(declBytes)]));
  const tbs = derSeq(Buffer.concat([
    derExplicit(0, derInteger(Buffer.from([2]))),
    derInteger(serial),
    algId,
    name,
    validity,
    name,
    spkiDer,
    derExplicit(3, derSeq(extension)),
  ]));
  const signature = sign(null, tbs, privateKey);
  return derSeq(Buffer.concat([tbs, algId, derBitString(signature)]));
}

/**
 * 生成一张 PQC RA-TLS 证书。声明的绑定哈希须在签发时就绑住这张证书
 * 的公钥，故声明由回调按 SPKI 哈希现做：makeDeclaration(spkiHashHex)
 * 返回要嵌入的声明对象（PqcIdentity.createDeclaration 的产物）。
 * @returns {{ certPem: string, keyPem: string, spkiHash: string }}
 */
export function generatePqcRatlsCertificate({ makeDeclaration, validityDays = 365 } = {}) {
  if (typeof makeDeclaration !== 'function') throw new Error('makeDeclaration is required');
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const spkiHash = createHash('sha256').update(spkiDer).digest('hex');
  const declaration = makeDeclaration(spkiHash);
  if (!declaration || typeof declaration !== 'object') throw new Error('makeDeclaration must return a declaration object');
  const certDer = buildCertificateDer({ publicKey, privateKey, declaration, validityDays });
  return {
    certPem: derToPem(certDer, 'CERTIFICATE'),
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    spkiHash,
  };
}

let _supported = null;
/**
 * 本运行时能不能用 ML-DSA 证书：真实生成一张并让 TLS 栈加载一次。
 * 加载不过（旧 OpenSSL 不认 ML-DSA 的 OID）即 false，结果缓存。
 */
export function isPqcRatlsSupported() {
  if (_supported !== null) return _supported;
  try {
    const { certPem, keyPem } = generatePqcRatlsCertificate({ makeDeclaration: () => ({ probe: true }) });
    createSecureContext({ cert: certPem, key: keyPem });
    _supported = true;
  } catch {
    _supported = false;
  }
  return _supported;
}

// ---------- 嵌入声明提取 ----------

/** 读一个 DER TLV 的长度字段，返回 { length, headerLength }；非法返回 null */
function readDerLength(buf, offset) {
  if (offset >= buf.length) return null;
  const first = buf[offset];
  if (first < 128) return { length: first, headerLength: 1 };
  const count = first & 0x7f;
  if (count === 0 || count > 3 || offset + count >= buf.length) return null;
  let length = 0;
  for (let i = 0; i < count; i++) length = length * 256 + buf[offset + 1 + i];
  return { length, headerLength: 1 + count };
}

/**
 * 从证书（PEM 或 DER）里取出嵌在 SGX 扩展位的 PQC 声明。没有该扩展、
 * 或扩展内容不是形状完整的声明对象时返回 null（调用方据此走原路径）。
 */
export function extractEmbeddedDeclaration(certPemOrDer) {
  try {
    const raw = Buffer.isBuffer(certPemOrDer) ? certPemOrDer : new X509Certificate(certPemOrDer).raw;
    const idx = raw.indexOf(SGX_EXTENSION_OID_TLV);
    if (idx < 0) return null;
    let pos = idx + SGX_EXTENSION_OID_TLV.length;
    // 扩展 SEQUENCE 里 OID 之后可能是 critical 布尔（本实现不发，容忍跳过）
    if (raw[pos] === 0x01) {
      const boolLen = readDerLength(raw, pos + 1);
      if (!boolLen) return null;
      pos += 1 + boolLen.headerLength + boolLen.length;
    }
    if (raw[pos] !== 0x04) return null;
    const lenInfo = readDerLength(raw, pos + 1);
    if (!lenInfo) return null;
    const start = pos + 1 + lenInfo.headerLength;
    const value = raw.subarray(start, start + lenInfo.length);
    if (value.length !== lenInfo.length) return null;
    const decl = JSON.parse(value.toString('utf8'));
    if (!decl || typeof decl !== 'object') return null;
    if (typeof decl.boundHash !== 'string' || typeof decl.pqcPublicKey !== 'string' || typeof decl.signature !== 'string') return null;
    return decl;
  } catch {
    return null;
  }
}
