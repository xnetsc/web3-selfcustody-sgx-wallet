/**
 * WalletTrustContract ABI - Human-Readable format for ethers.js v6
 * 仅包含 SGX 端需要调用的 view 函数
 */
export const CONTRACT_ABI = [
  // ===== 配置查询 =====
  'function getRuntimeParams() view returns (string)',
  'function getCodeRepository() view returns (string)',
  'function getPublicInfo() view returns (string, string, tuple(bytes32 mrenclave, bytes32 mrsigner, uint16 isvprodid, uint16 isvsvn, string description)[])',

  // ===== RPC TLS CA 证书 =====
  'function getRpcTlsCaCert() view returns (string)',

  // ===== Enclave 白名单（RA-TLS 验证用） =====
  'function getEnclaveWhitelist() view returns (tuple(bytes32 mrenclave, bytes32 mrsigner, uint16 isvprodid, uint16 isvsvn, string description)[])',
  'function isEnclaveWhitelisted(bytes32) view returns (bool)',
  'function submitEnclaveIdentities(tuple(bytes32 mrenclave, bytes32 mrsigner, uint16 isvprodid, uint16 isvsvn, bytes identityProof)[] submissions) returns (bool[])',
  'function approveEnclaveIdentities(uint256[] ids) returns (bool[])',
  'function invalidateEnclaveIdentities(uint256[] ids) returns (bool[])',
  'function getEnclaveIdentityEntry(uint256 id) view returns (uint256 entryId, bytes32 mrenclave, bytes32 mrsigner, uint16 isvprodid, uint16 isvsvn, uint8 status, address submitter, uint64 submittedAt)',
  'function getEnclaveIdentityProof(uint256 id) view returns (bytes)',
  'function getActiveEnclaveIdentityByPubKey(bytes pqcPublicKey) view returns (uint256 entryId, bytes32 mrenclave, bytes32 mrsigner, uint16 isvprodid, uint16 isvsvn, uint8 status)',

  // ===== 平台白名单（条目是平台 ML-DSA 公钥的 keccak256 哈希） =====
  'function getPlatformWhitelist() view returns (bytes32[])',
  'function isPlatformWhitelisted(bytes32) view returns (bool)',

  // ===== 授权撤销 =====
  'function isAuthorizationRevoked(string, string) view returns (bool)',
  'function getRevokedAuthorizations(string) view returns (tuple(string authorizationId, bytes32 grantee, bytes32 passkeyPubKeyX, bytes32 passkeyPubKeyY, uint256 revokedAt)[])',

  // ===== Passkey 恢复 =====
  'function passkeyRecoveryExists(string, bytes32) view returns (bool)',
  'function getPasskeyRecovery(string, bytes32) view returns (bytes32 oldPubKeyHash, string uuid, string memo, uint256 createdAt)',

  // ===== 治理 Passkey 指定 + 应急授权（SGX 每次执行实时查询，不走缓存） =====
  'function isGovernancePasskey(string, bytes32) view returns (bool)',
  'function emergencyAuthorizationExists(string) view returns (bool)',
  'function getEmergencyAuthorization(string) view returns (bytes32 authHash, string operatorUserId, bytes32 operatorPubKeyHash, bytes32 grantee, uint256 createdAt, uint256 expiresAt, bool revoked, bool exists)',

  // ===== 账本指定 + 出金目标配置 + 链读链配置（SGX 实时查询，不走缓存） =====
  'function getLedger(string) view returns (string ownerUserId, bytes32 ownerPubKeyHash, bool enabled, bool exists)',
  'function getLedgerPoolAddresses(string, uint256, address) view returns (address[])',
  'function isCollectionAddress(address) view returns (bool)',
  'function getCollectionPayoutTargets(string, uint256, address, address) view returns (address[])',
  'function getLedgerWithdrawalPolicy(string, address) view returns (uint256 maxSingleAmount, uint256 maxDailyAmount, bool exists)',
  'function getChainRpcConfig(uint256) view returns (string chainName, string[] rpcUrls, string[] caCerts, uint256 confirmations, bool exists)',

  // ===== 合约迁移目标（无需鉴权，所有人可读） =====
  'function getMigrationTarget() view returns (string rpcUrl, string contractAddress, uint256 chainId, string rpcTlsCaCert)',
];
