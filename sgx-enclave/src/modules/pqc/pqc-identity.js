/**
 * Enclave 的 PQC 身份（ML-DSA-65）
 *
 * 每个 enclave 实例有一把长期的 PQC 身份钥匙，职责是证明「我是哪一份
 * 代码、此刻出示的声明出自我手」——取代 DCAP Quote 在实例身份上的角色：
 *
 * - 首次运行（本地还没有钥匙）时在 enclave 内随机生成，立即落本地存储；
 *   之后每次启动都加载同一把，永不重新生成。存储丢失即新实例，须重新走
 *   合约转交登记（见合约的 enclave 身份登记）。
 * - 私钥永不出 enclave：只存本地非同步表（不经同步引擎，不复制到对端
 *   节点——每个实例有自己的钥匙与自己的登记条目）。
 * - 身份信息（度量组 + 公钥）整组以本钥匙签名，任何人可随时查询：签名
 *   保证字段在转交途中不可改动；这份信息经合约转交接口上链、由合约
 *   owner 批准生效后，即成为各验证方验声明的锚。
 * - 身份信息同时附带一份真实的 SGX Quote，其 REPORTDATA 是身份签名
 *   原文的 SHA256。它只是随身份信息给出的数据：本模块不对它提供
 *   任何验证——验 Quote 是验证方自己的事，用他自己的标准 SGX 验证
 *   对这份字节做，与出示方无关。
 * - 声明（declaration）：对（度量组 + 公钥 + 一个绑定哈希）签名。绑定
 *   哈希的用途由场景决定：HTTP 应答绑应答数据的 SHA256（原 REPORTDATA
 *   的角色），RA-TLS 绑本端证书公钥哈希。声明是静态的，新鲜度不靠它
 *   本身——连接场景由 TLS 握手转录提供，声明只管身份与度量绑定。
 *
 * 度量本身仍由 CPU 计算与自报告（见 self-measurement.js），本模块只做
 * 签名与验证，不改变度量逻辑。
 */

import { createHash } from 'crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { readSelfMeasurement } from '../remote-attestation/self-measurement.js';
import { getAttestationQuote } from '../remote-attestation/index.js';

const IDENTITY_DOMAIN = 'SGXW-PQC-IDENTITY-v1';
const DECLARATION_DOMAIN = 'SGXW-PQC-DECL-v1';

function hex(buf) {
  return Buffer.from(buf).toString('hex');
}

function measurementFields(m) {
  return {
    mrenclave: m?.mrenclave ?? null,
    mrsigner: m?.mrsigner ?? null,
    isvprodid: m?.isvprodid ?? null,
    isvsvn: m?.isvsvn ?? null,
  };
}

/** 身份信息的签名原文（字段顺序固定，null 记空串） */
export function buildIdentityPayload(info) {
  const lines = [
    IDENTITY_DOMAIN,
    info.mrenclave ?? '',
    info.mrsigner ?? '',
    info.isvprodid ?? '',
    info.isvsvn ?? '',
    info.pqcPublicKey ?? '',
  ];
  return Buffer.from(lines.join('\n'), 'utf8');
}

/** 声明的签名原文：身份字段 + 绑定哈希 */
export function buildDeclarationPayload(decl) {
  const lines = [
    DECLARATION_DOMAIN,
    decl.mrenclave ?? '',
    decl.mrsigner ?? '',
    decl.isvprodid ?? '',
    decl.isvsvn ?? '',
    decl.pqcPublicKey ?? '',
    decl.boundHash ?? '',
  ];
  return Buffer.from(lines.join('\n'), 'utf8');
}

function signPayload(secretKey, payload) {
  return hex(ml_dsa65.sign(payload, secretKey));
}

function verifyPayload(publicKeyHex, payload, signatureHex) {
  try {
    if (typeof publicKeyHex !== 'string' || typeof signatureHex !== 'string') return false;
    return ml_dsa65.verify(
      Buffer.from(signatureHex, 'hex'),
      payload,
      Buffer.from(publicKeyHex, 'hex')
    );
  } catch {
    return false;
  }
}

/**
 * 校验一份身份信息：签名须出自信息自带的公钥、且覆盖全部字段。
 * 只证明「出示者持有对应私钥、字段未被改动」；信息可不可信取决于该
 * 公钥是否已在合约上以生效状态登记（验证方查合约完成，见合约客户端）。
 */
export function verifyIdentityInfo(info) {
  if (!info || typeof info !== 'object') return false;
  return verifyPayload(info.pqcPublicKey, buildIdentityPayload(info), info.signature);
}

/**
 * 校验一份声明的签名（不含度量与登记状态比对，那是验证方结合合约
 * 登记条目做的）。expectedBoundHash 给出时一并核对绑定哈希。
 */
export function verifyDeclaration(decl, expectedBoundHash = null) {
  if (!decl || typeof decl !== 'object') return false;
  if (expectedBoundHash !== null && decl.boundHash !== expectedBoundHash) return false;
  return verifyPayload(decl.pqcPublicKey, buildDeclarationPayload(decl), decl.signature);
}

/** 应答数据绑定哈希：与原 quote 的 REPORTDATA 同一口径（SHA256(data) 的 hex） */
export function attestationBoundHash(dataString) {
  return createHash('sha256').update(dataString).digest('hex');
}

export class PqcIdentity {
  /**
   * @param {Object} deps
   * @param {import('../../database/connection-manager.js').default} deps.connectionManager - 仅用其本地库（非同步表）
   * @param {Function} [deps.measurementProvider] - () => 度量对象 | null，默认读 /dev/attestation/report
   * @param {Function} [deps.quoteProvider] - (payloadBuffer) => Quote hex | ''，默认取真实 SGX Quote
   */
  constructor(deps) {
    // 本地库句柄：优先 deps.db，其次连接管理器的原始库。原始执行函数在
    // 构造时单独提取自持——与 ConnectionManager 自身的做法一致，使得
    // trapRawDatabases() 装探针后本模块仍能读写这张本地表（探针防的是
    // 绕过统一引擎写同步库，本表是实例本地数据、不参与同步）。
    const rawDb = deps.db
      || (typeof deps.connectionManager?.getDatabase === 'function' ? deps.connectionManager.getDatabase() : null)
      || deps.connectionManager?.db
      || null;
    if (!rawDb) {
      // 身份钥匙必须落本地库：没有库句柄是接线错误，当场报错，
      // 不造一把只在进程内有效的临时钥匙顶替。
      throw new Error('PqcIdentity requires a database handle (deps.db or deps.connectionManager)');
    }
    this._prepare = rawDb.prepare.bind(rawDb);
    this._exec = rawDb.exec.bind(rawDb);
    this._measurementProvider = deps.measurementProvider || readSelfMeasurement;
    this._quoteProvider = deps.quoteProvider || getAttestationQuote;
    this._secretKey = null;
    this._publicKey = null;
    this._identityQuote = null;
    this._exec(`CREATE TABLE IF NOT EXISTS pqc_identity (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      secret_key BLOB NOT NULL,
      public_key BLOB NOT NULL,
      created_at TEXT NOT NULL
    )`);
  }

  /** 加载已有钥匙；没有则首次生成并立即落盘（落盘后才可用） */
  ensureKey() {
    if (this._secretKey) return;
    const row = this._prepare('SELECT secret_key, public_key FROM pqc_identity WHERE id = 1').get();
    if (row) {
      this._secretKey = row.secret_key;
      this._publicKey = row.public_key;
      return;
    }
    const { publicKey, secretKey } = ml_dsa65.keygen();
    this._prepare(
      'INSERT OR IGNORE INTO pqc_identity (id, secret_key, public_key, created_at) VALUES (1, ?, ?, ?)'
    ).run(secretKey, publicKey, new Date().toISOString());
    const stored = this._prepare('SELECT secret_key, public_key FROM pqc_identity WHERE id = 1').get();
    this._secretKey = stored.secret_key;
    this._publicKey = stored.public_key;
    console.log('[PqcIdentity] PQC identity key ready (ML-DSA-65)');
  }

  /**
   * 初始化时确立的那对身份钥匙在不在：只查不建——内存里已有，或本
   * 地表里有（查到顺带加载），都没有即 false。本方法永不生成钥匙：
   * 钥匙只在初始化（ensureKey）时确立，后续各处凭本检查决定走不走
   * PQC，不许在用到时临时造一对出来。
   */
  hasIdentityKey() {
    if (this._secretKey && this._publicKey) return true;
    const row = this._prepare('SELECT secret_key, public_key FROM pqc_identity WHERE id = 1').get();
    if (row) {
      this._secretKey = row.secret_key;
      this._publicKey = row.public_key;
      return true;
    }
    return false;
  }

  getPublicKeyHex() {
    this.ensureKey();
    return hex(this._publicKey);
  }

  _measurement() {
    try {
      return measurementFields(this._measurementProvider());
    } catch {
      return measurementFields(null);
    }
  }

  /**
   * 本实例的身份信息（整组签名）：公钥 + 当前度量 + 签名，并附带一份
   * 真实 SGX Quote（REPORTDATA = 签名原文的 SHA256）作为数据随行。
   * 身份字段在本实例生命周期内不变，Quote 只生成一次并缓存；非 SGX
   * 环境取不到 Quote 时该字段为 null。
   * 这是交给合约转交接口上链的那份材料，也是管理员查询的出口。
   */
  getIdentityInfo() {
    this.ensureKey();
    const info = {
      ...this._measurement(),
      pqcPublicKey: hex(this._publicKey),
    };
    info.signature = signPayload(this._secretKey, buildIdentityPayload(info));
    info.attestationQuote = this._quoteFor(info);
    return info;
  }

  _quoteFor(info) {
    const payload = buildIdentityPayload(info);
    const payloadHash = createHash('sha256').update(payload).digest('hex');
    if (this._identityQuote && this._identityQuote.payloadHash === payloadHash) {
      return this._identityQuote.quote;
    }
    let quote = null;
    try {
      quote = this._quoteProvider(payload) || null;
    } catch {
      quote = null;
    }
    this._identityQuote = { payloadHash, quote };
    return quote;
  }

  /**
   * 签发一份声明：绑定给定的哈希（应答数据哈希或证书公钥哈希）。
   * @param {string} boundHashHex - 64 位小写 hex
   */
  createDeclaration(boundHashHex) {
    this.ensureKey();
    const decl = {
      ...this._measurement(),
      pqcPublicKey: hex(this._publicKey),
      boundHash: boundHashHex,
    };
    decl.signature = signPayload(this._secretKey, buildDeclarationPayload(decl));
    return decl;
  }
}
