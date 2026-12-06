/**
 * 自度量读取：enclave 读自己的 SGX REPORT，取度量字段
 *
 * 度量由 CPU 在装载时算出（SHA-256 累积），本模块只读不算：经 Gramine 的
 * /dev/attestation/report 拿到本 enclave 的 REPORT 本体后按 SGX 报告布局
 * 解析出 MRENCLAVE / MRSIGNER / ISVPRODID / ISVSVN。非 SGX 环境
 * （Direct 模式）下设备文件不存在，返回 null，与 quote 读取的降级口径一致。
 */

import fs from 'fs';

const ATTESTATION_USER_REPORT_DATA = '/dev/attestation/user_report_data';
const ATTESTATION_REPORT = '/dev/attestation/report';

// SGX REPORT 布局（REPORTBODY 384 字节 + keyid/mac）：
//   MRENCLAVE @64（32B），MRSIGNER @128（32B），
//   ISVPRODID @256（uint16 LE），ISVSVN @258（uint16 LE），REPORTDATA @320（64B）
const OFF_MRENCLAVE = 64;
const OFF_MRSIGNER = 128;
const OFF_ISVPRODID = 256;
const OFF_ISVSVN = 258;
const REPORT_MIN_LENGTH = 384;

/**
 * 读取本 enclave 的度量值
 * @returns {{ mrenclave: string, mrsigner: string, isvprodid: number, isvsvn: number } | null}
 *   hex 小写字符串；非 SGX 环境或读取失败返回 null
 */
export function readSelfMeasurement() {
  try {
    // 先把 user_report_data 置零再读 report：只需要报告本体里的度量字段，
    // 不让上一次 quote 请求残留的 reportdata 混入
    fs.writeFileSync(ATTESTATION_USER_REPORT_DATA, Buffer.alloc(64, 0));
    const report = fs.readFileSync(ATTESTATION_REPORT);
    if (!report || report.length < REPORT_MIN_LENGTH) return null;
    return {
      mrenclave: report.subarray(OFF_MRENCLAVE, OFF_MRENCLAVE + 32).toString('hex'),
      mrsigner: report.subarray(OFF_MRSIGNER, OFF_MRSIGNER + 32).toString('hex'),
      isvprodid: report.readUInt16LE(OFF_ISVPRODID),
      isvsvn: report.readUInt16LE(OFF_ISVSVN),
    };
  } catch {
    return null;
  }
}
