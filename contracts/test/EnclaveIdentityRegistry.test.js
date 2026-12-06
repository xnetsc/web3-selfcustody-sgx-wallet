// Enclave 身份登记（PQC 转交）：提交 → 批准 → 生效 / 置无效，批量逐条语义。
// 链上只存度量组与公钥哈希：公钥原文与签名不上链，owner 批准前在链下
// 从 enclave 的身份信息接口取得原文验签核对。
import pkg from "hardhat";
const { ethers } = pkg;
import { expect } from "chai";

function submission(overrides = {}) {
  return {
    mrenclave: ethers.hexlify(ethers.randomBytes(32)),
    mrsigner: ethers.hexlify(ethers.randomBytes(32)),
    isvprodid: 1,
    isvsvn: 2,
    pqcPublicKeyHash: ethers.hexlify(ethers.randomBytes(32)),
    ...overrides,
  };
}

// 静态调用 submitEnclaveIdentities 拿逐条结果（不落链）
async function submitStatic(contract, subs, from) {
  const data = contract.interface.encodeFunctionData("submitEnclaveIdentities", [subs]);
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
    await expect(contract.connect(other).submitEnclaveIdentities([sub]))
      .to.emit(contract, "EnclaveIdentitySubmitted")
      .withArgs(1, sub.pqcPublicKeyHash);

    const entry = await contract.getEnclaveIdentityEntry(1);
    expect(entry.entryId).to.equal(1n);
    expect(entry.mrenclave).to.equal(sub.mrenclave);
    expect(entry.pqcPublicKeyHash).to.equal(sub.pqcPublicKeyHash);
    expect(entry.status).to.equal(0); // Pending
    expect(entry.submitter).to.equal(other.address);

    const active = await contract.getActiveEnclaveIdentityByPubKeyHash(sub.pqcPublicKeyHash);
    expect(active.entryId).to.equal(0n); // 未批准不产生信任
  });

  it("approve is owner-only and flips Pending to Active; the entry becomes the verification anchor", async function () {
    const sub = submission();
    await contract.submitEnclaveIdentities([sub]);
    await expect(contract.connect(other).approveEnclaveIdentities([1]))
      .to.be.revertedWithCustomError(contract, "OwnableUnauthorizedAccount");

    await expect(contract.approveEnclaveIdentities([1]))
      .to.emit(contract, "EnclaveIdentityApproved").withArgs(1);

    const active = await contract.getActiveEnclaveIdentityByPubKeyHash(sub.pqcPublicKeyHash);
    expect(active.entryId).to.equal(1n);
    expect(active.status).to.equal(1); // Active
    expect(active.mrenclave).to.equal(sub.mrenclave);
  });

  it("batch results are per-item: invalid items are skipped, valid ones still land", async function () {
    const good = submission();
    const zeroHash = submission({ pqcPublicKeyHash: ethers.ZeroHash });
    const zeroMr = submission({ mrenclave: ethers.ZeroHash });
    const results = await submitStatic(contract, [good, zeroHash, zeroMr], owner.address);
    expect(results).to.deep.equal([true, false, false]);
    await contract.submitEnclaveIdentities([good, zeroHash, zeroMr]);
    const entry = await contract.getEnclaveIdentityEntry(1);
    expect(entry.mrenclave).to.equal(good.mrenclave); // 只有合格的那条落盘
    await expect(contract.getEnclaveIdentityEntry(2)).to.be.revertedWith("Entry not found");
  });

  it("pendings for one key may coexist; at most one entry per key is ever Active", async function () {
    const hash = ethers.hexlify(ethers.randomBytes(32));
    const a = submission({ pqcPublicKeyHash: hash });
    const b = submission({ pqcPublicKeyHash: hash });
    const r = await submitStatic(contract, [a, b], owner.address);
    expect(r).to.deep.equal([true, true]); // 待批准可并存
    await contract.submitEnclaveIdentities([a, b]);

    await contract.approveEnclaveIdentities([1]);
    const r2 = await contract.approveEnclaveIdentities.staticCall([2]);
    expect(r2).to.deep.equal([false]); // 已有生效条目，第二条批准被拒
    const r3 = await submitStatic(contract, [a], owner.address);
    expect(r3).to.deep.equal([false]); // 生效期间不可再提交

    await contract.invalidateEnclaveIdentities([1]);
    await contract.approveEnclaveIdentities([2]); // 第一条置无效后第二条可生效
    const active = await contract.getActiveEnclaveIdentityByPubKeyHash(hash);
    expect(active.entryId).to.equal(2n);
    expect(active.mrenclave).to.equal(b.mrenclave);
  });

  it("invalidate is terminal and works from both Pending and Active; unknown ids report false per item", async function () {
    const a = submission();
    const b = submission();
    await contract.submitEnclaveIdentities([a, b]);
    await contract.approveEnclaveIdentities([2]);

    const r = await contract.invalidateEnclaveIdentities.staticCall([1, 2, 99]);
    expect(r).to.deep.equal([true, true, false]);
    await contract.invalidateEnclaveIdentities([1, 2, 99]);

    const r2 = await contract.approveEnclaveIdentities.staticCall([1, 2]);
    expect(r2).to.deep.equal([false, false]); // 无效不可复活
    const active = await contract.getActiveEnclaveIdentityByPubKeyHash(b.pqcPublicKeyHash);
    expect(active.entryId).to.equal(0n); // 生效条目被置无效即刻失去锚地位
  });

  it("approve batch is sequential: a repeated id in one batch succeeds once", async function () {
    await contract.submitEnclaveIdentities([submission()]);
    const r = await contract.approveEnclaveIdentities.staticCall([1, 1]);
    expect(r).to.deep.equal([true, false]);
  });

  it("batch size cap reverts the whole transaction", async function () {
    const many = Array.from({ length: 33 }, () => submission());
    await expect(contract.submitEnclaveIdentities(many)).to.be.revertedWith("Batch too large");
    await expect(contract.approveEnclaveIdentities(new Array(33).fill(1))).to.be.revertedWith("Batch too large");
  });
});
