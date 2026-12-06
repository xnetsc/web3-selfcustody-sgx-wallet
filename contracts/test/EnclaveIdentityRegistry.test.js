// Enclave 身份登记（PQC 转交）：提交 → 批准 → 生效 / 置无效，批量逐条语义
import pkg from "hardhat";
const { ethers } = pkg;
import { expect } from "chai";

const PUBKEY_LEN = 1952; // ML-DSA-65 公钥
const SIG_LEN = 3309; // ML-DSA-65 签名

function submission(overrides = {}) {
  const base = {
    mrenclave: ethers.hexlify(ethers.randomBytes(32)),
    mrsigner: ethers.hexlify(ethers.randomBytes(32)),
    isvprodid: 1,
    isvsvn: 2,
    pqcPublicKey: ethers.hexlify(ethers.randomBytes(PUBKEY_LEN)),
    identitySignature: ethers.hexlify(ethers.randomBytes(SIG_LEN)),
    ...overrides,
  };
  base.identityProof = ethers.concat([base.pqcPublicKey, base.identitySignature]);
  return base;
}

// 合约入参只带 identityProof（公钥与签名拼接）
function asArg(sub) {
  const { pqcPublicKey, identitySignature, ...rest } = sub;
  return rest;
}
function asArgs(subs) { return subs.map(asArg); }


// 静态调用 submitEnclaveIdentities 拿逐条结果（不落链）
async function submitStatic(contract, subs, from) {
  const data = contract.interface.encodeFunctionData("submitEnclaveIdentities", [asArgs(subs)]);
  const out = await ethers.provider.call({ to: await contract.getAddress(), data, from });
  return [...contract.interface.decodeFunctionResult("submitEnclaveIdentities", out)[0]];
}

describe("Enclave identity registry (PQC handoff)", function () {
  let contract, owner, other;

  beforeEach(async function () {
    [owner, other] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("WalletTrustContract");
    contract = await Factory.deploy();
    await contract.waitForDeployment();
  });

  it("submit lands as Pending with fields, submitter and event; not yet active", async function () {
    const sub = submission();
    await expect(contract.connect(other).submitEnclaveIdentities([asArg(sub)]))
      .to.emit(contract, "EnclaveIdentitySubmitted")
      .withArgs(1, ethers.keccak256(sub.pqcPublicKey));

    const entry = await contract.getEnclaveIdentityEntry(1);
    expect(entry.entryId).to.equal(1n);
    expect(entry.mrenclave).to.equal(sub.mrenclave);
    expect(entry.status).to.equal(0); // Pending
    expect(entry.submitter).to.equal(other.address);
    expect(await contract.getEnclaveIdentityProof(1)).to.equal(sub.identityProof);

    const active = await contract.getActiveEnclaveIdentityByPubKey(sub.pqcPublicKey);
    expect(active.entryId).to.equal(0n); // 未批准不产生信任
  });

  it("approve is owner-only and flips Pending to Active; the entry becomes the verification anchor", async function () {
    const sub = submission();
    await contract.submitEnclaveIdentities([asArg(sub)]);
    await expect(contract.connect(other).approveEnclaveIdentities([1]))
      .to.be.revertedWithCustomError(contract, "OwnableUnauthorizedAccount");

    await expect(contract.approveEnclaveIdentities([1]))
      .to.emit(contract, "EnclaveIdentityApproved").withArgs(1);

    const active = await contract.getActiveEnclaveIdentityByPubKey(sub.pqcPublicKey);
    expect(active.entryId).to.equal(1n);
    expect(active.status).to.equal(1); // Active
    expect(active.mrenclave).to.equal(sub.mrenclave);
  });

  it("batch results are per-item: invalid items are skipped, valid ones still land", async function () {
    const good = submission();
    const badLen = submission({ pqcPublicKey: ethers.hexlify(ethers.randomBytes(100)) });
    const zeroMr = submission({ mrenclave: ethers.ZeroHash });
    const results = await submitStatic(contract, [good, badLen, zeroMr], owner.address);
    expect(results).to.deep.equal([true, false, false]);
    await contract.submitEnclaveIdentities(asArgs([good, badLen, zeroMr]));
    const entry = await contract.getEnclaveIdentityEntry(1);
    expect(entry.mrenclave).to.equal(good.mrenclave); // 只有合格的那条落盘
    await expect(contract.getEnclaveIdentityEntry(2)).to.be.revertedWith("Entry not found");
  });

  it("duplicate public key is rejected while Pending or Active, allowed as a new entry after Invalid", async function () {
    const sub = submission();
    let r = await submitStatic(contract, [sub, sub], owner.address);
    expect(r).to.deep.equal([true, false]); // 同批第二条看到第一条的待批准状态
    await contract.submitEnclaveIdentities([asArg(sub)]);
    await contract.approveEnclaveIdentities([1]);
    r = await submitStatic(contract, [sub], owner.address);
    expect(r).to.deep.equal([false]); // 生效中不可重复

    await contract.invalidateEnclaveIdentities([1]);
    r = await submitStatic(contract, [sub], owner.address);
    expect(r).to.deep.equal([true]); // 无效后可重提，新条目
    await contract.submitEnclaveIdentities([asArg(sub)]);
    const active = await contract.getActiveEnclaveIdentityByPubKey(sub.pqcPublicKey);
    expect(active.entryId).to.equal(0n); // 新条目仍待批准
  });

  it("invalidate is terminal and works from both Pending and Active; unknown ids report false per item", async function () {
    const a = submission();
    const b = submission();
    await contract.submitEnclaveIdentities(asArgs([a, b]));
    await contract.approveEnclaveIdentities([2]);

    const r = await contract.invalidateEnclaveIdentities.staticCall([1, 2, 99]);
    expect(r).to.deep.equal([true, true, false]);
    await contract.invalidateEnclaveIdentities([1, 2, 99]);

    const r2 = await contract.approveEnclaveIdentities.staticCall([1, 2]);
    expect(r2).to.deep.equal([false, false]); // 无效不可复活
    const active = await contract.getActiveEnclaveIdentityByPubKey(b.pqcPublicKey);
    expect(active.entryId).to.equal(0n); // 生效条目被置无效即刻失去锚地位
  });

  it("approve batch is sequential: a repeated id in one batch succeeds once", async function () {
    await contract.submitEnclaveIdentities([asArg(submission())]);
    const r = await contract.approveEnclaveIdentities.staticCall([1, 1]);
    expect(r).to.deep.equal([true, false]);
  });

  it("batch size cap reverts the whole transaction", async function () {
    const many = Array.from({ length: 33 }, () => submission());
    await expect(contract.submitEnclaveIdentities(asArgs(many))).to.be.revertedWith("Batch too large");
    await expect(contract.approveEnclaveIdentities(new Array(33).fill(1))).to.be.revertedWith("Batch too large");
  });
});
