# SGX Enclave HTTP API Documentation

---

## Overview

- **Port**: Environment variable `SGX_HTTP_PORT`, defaults to `3000`
- **Base URL**: `http://localhost:3000`
- **All endpoints use `POST`**, Content-Type: `application/json`
- **20 endpoints in total** (challenge values are provided uniformly by `/api/challenge`)

---

## Common Request Format

Except for `/api/enclave/info`, the HTTP body of all endpoints is:

```json
{
  "payload": "<JSON string>",
  "platformSignature": "<ML-DSA-65 signature>",
  "platformPublicKey": "<ML-DSA-65 public key>"
}
```

- `payload`: JSON string (type string, not object). Each endpoint parses the payload into different fields; see the **payload field definitions** for each endpoint.
- `platformSignature`: The platform's ML-DSA-65 signature over the raw `payload` string bytes. Hex format (3309 bytes). The platform signature is purely an identity authentication: the server verifies the signature against `platformPublicKey` and checks whether `keccak256(platformPublicKey)` is in the platform whitelist of the on-chain contract. That hash is the platform's identity handle — wherever an authorization names its grantee, it names this hash.
- `platformPublicKey`: The platform's ML-DSA-65 public key. Hex format (1952 bytes). ML-DSA signatures do not recover the public key, so the key travels with the request.

After signature verification, the server executes `request = JSON.parse(payload)` and subsequent business logic reads fields from the parsed object.

**Common curl request example**:

```bash
curl -X POST http://localhost:3000/api/<endpoint>   -H "Content-Type: application/json"   -d '{
    "payload": "{\"field1\":\"value1\",\"field2\":\"value2\"}",
    "platformSignature": "0xabc123...signature_hex",
    "platformPublicKey": "0xabc123...public_key_hex"
  }'
```

---

## Common Response Format

All endpoints return a uniform HTTP response:

```json
{
  "attestation": {
    "mrenclave": "<hex>",
    "mrsigner": "<hex>",
    "isvprodid": 0,
    "isvsvn": 0,
    "pqcPublicKey": "<ML-DSA-65 public key hex>",
    "boundHash": "<SHA256 of the data field, hex>",
    "signature": "<ML-DSA-65 signature hex>"
  },
  "data": "<JSON serialized string of handler return value>"
}
```

- `attestation`: The enclave's PQC attestation declaration. The enclave holds a long-term ML-DSA-65 identity key (generated on first run, never leaves the enclave); the declaration signs the measurement set (mrenclave/mrsigner/isvprodid/isvsvn), the identity public key, and `boundHash` = SHA256 of the `data` field. To verify a response: verify the declaration signature, then check that the declaration's public key has an **active** entry in the on-chain enclave identity registry and that the entry's measurement set matches the declaration's exactly.
- `data`: JSON string of the handler return value; the client must deserialize it with `JSON.parse(data)`.

**Error Response** (HTTP 400/401/404/500):

```json
{ "error": "Error description" }
```

**HTTP Status Codes**:

| Status Code | Meaning |
|-------------|---------|
| 200 | Request processed successfully |
| 400 | Missing or malformed request parameters |
| 401 | Platform signature verification failed or WebAuthn authentication failed |
| 403 | Account is frozen (security protection mechanism) |
| 404 | Resource does not exist |
| 500 | Internal server error |

---

## WebAuthn Signature Format

The `webauthnSignature` field structure used in the endpoints below (Browser WebAuthn API assertion response format):

| Sub-field | Type | Description |
|-----------|------|-------------|
| `authenticatorData` | string | Authenticator data, base64url encoded |
| `clientDataJSON` | string | Client data JSON, base64url encoded (includes challenge, origin, etc.) |
| `signature` | string | P256 signature, base64url encoded (DER format) |

> **Note**: The `challenge` field does not need to be passed separately; the server automatically extracts and validates it from `clientDataJSON`.

---

## Endpoint List

| No. | Path | Purpose |
|-----|------|---------|
| 1 | `/api/challenge` | **Unified challenge interface** (supports all purposes) |
| 2 | `/api/passkey/register/complete` | Passkey registration — submit registration result |
| 3 | `/api/passkey/delete` | Delete Passkey |
| 4 | `/api/passkey/list` | List user's Passkeys |
| 5 | `/api/wallet/create` | Create wallet |
| 6 | `/api/wallet/list` | List wallets |
| 7 | `/api/wallet/get` | Get wallet details |
| 8 | `/api/wallet/delete` | Delete wallet container |
| 9 | `/api/wallet/entry/delete` | Delete a single logical wallet |
| 10 | `/api/auth/status` | Query authorization status |
| 11 | `/api/tx/sign` | Transaction signing |
| 12 | `/api/key/import/init` | Key import — initialize |
| 13 | `/api/key/import/complete` | Key import — complete |
| 14 | `/api/key/export/init` | Key export — initialize |
| 15 | `/api/key/export/complete` | Key export — confirm |
| 16 | `/api/evidence/get` | Evidence — query single record |
| 17 | `/api/evidence/list` | Evidence — list records summary |
| 18 | `/api/enclave/info` | Query Enclave info (no authentication required) |
| 19 | `/api/admin/userId/list` | Admin — list all users |
| 20 | `/api/auth/revoke` | Authorization revocation — platform-forwarded, stored locally by SGX |
| 21 | `/api/auth/revocation/query` | Query locally cached revocation records (no authentication) |

---

## 1. POST /api/challenge

**Unified challenge interface**. All operations that require a WebAuthn signature obtain a challenge value through this interface. The verification logic and returned content depend on the `purpose` field.

### Challenge Security Mechanism

**Full flow** (for non-`register` purposes):

**Step 1**: Call `/api/challenge` to get `rawChallenge` (pure random value)

```
// payload
{ "purpose": "wallet_create", "userId": "user-xxx", "credentialId": "cred-xxx" }
// response data
{ "challenge": "rawChallenge_base64url", "userId": "user-xxx", "expiresAt": "..." }
```

**Step 2**: The client constructs `userIntentJson`, computes `intentHash`, and signs with Passkey

```
userIntentJson = JSON.stringify({ purpose, userId, ...business parameters })
intentHash = SHA256(rawChallenge + userIntentJson)
webauthnSignature = Passkey.sign(intentHash)
```

**Step 3**: Call the business endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

```json
// payload (wallet/create example)
{
  "userId": "user-xxx",
  "credentialId": "cred-xxx",
  "rawChallenge": "rawChallenge_base64url",
  "userIntentJson": "{\"purpose\":\"wallet_create\",\"userId\":\"user-xxx\",\"chains\":[{\"chainId\":\"1\"}]}",
  "webauthnSignature": { "authenticatorData": "...", "clientDataJSON": "...", "signature": "..." },
  "chains": [{ "chainId": "1" }]
}
```

**Server-side verification flow** (business endpoint):

1. Query the challenge record by `rawChallenge`; reject if it does not exist (replay protection)
2. Compute `intentHash = SHA256(rawChallenge + userIntentJson)`
3. Verify WebAuthn signature (`expectedChallenge = intentHash`)
4. Parse `userIntentJson` and compare fields one by one with actual business parameters (prevent platform parameter substitution)
5. Consume (delete) the challenge record

> **Note**: The WebAuthn challenge for the authorization JSON (`authorizationJson` field in `/api/tx/sign`) is computed by the client itself (`SHA256(authorizationJson)`); the `/api/challenge` interface is not required.

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `purpose` | string | Yes | Operation purpose (see enum below) |
| `userId` | string | Depends on purpose | `register` is optional (auto-generated if omitted), required for other purposes |
| `credentialId` | string | Required when not `register` | Passkey credential ID (base64url encoded), used to verify Passkey ownership |

`purpose` enum values:

| Value | Corresponding Operation | Requires Passkey Ownership Verification |
|-------|-------------------------|----------------------------------------|
| `register` | New user Passkey registration | No (userId optional) |
| `register_passkey` | Existing user adding a new Passkey | Yes |
| `wallet_create` | Create wallet | Yes |
| `wallet_delete` | Delete wallet container | Yes |
| `passkey_delete` | Delete Passkey | Yes |
| `wallet_entry_delete` | Delete a single logical wallet | Yes |
| `key_export` | Key export initialization | Yes |
| `key_export_confirm` | Key export confirmation (authorize wallet deletion) | Yes |
| `evidence_query` | Evidence query (user-initiated) | Yes |
| `key_import_init` | User-side key import initialization | Yes |
| `key_import_complete` | User-side key import completion | Yes |

**`userIntentJson` field specifications for each purpose** (used in business requests, not passed in this interface):

| purpose | userIntentJson required fields | Description |
|---------|-------------------------------|-------------|
| `register_passkey` | `{ purpose, userId }` | Used when an existing user adds a new Passkey |
| `wallet_create` | `{ purpose, userId, chains, mnemonicStrength? }` | `chains` is an array of chain configurations; `mnemonicStrength` is optional |
| `wallet_delete` | `{ purpose, userId, walletId }` | Specify the wallet ID to delete |
| `passkey_delete` | `{ purpose, userId, credentialIdsToDelete }` | Specify the list of credential IDs to delete |
| `wallet_entry_delete` | `{ purpose, userId, walletId, address }` | Specify the logical wallet address to delete |
| `key_export` (hybrid) | `{ purpose, userId, exportInfo, peerPublicKey, peerKemPublicKey }` | `exportInfo` is `[{walletId, addresses}]`; empty `addresses` exports all private keys under that walletId; elements can be plain address strings or `{address, chainId}` objects (exact chain match); `peerPublicKey` is the client ECDH public key (hex) to prevent man-in-the-middle substitution |
| `key_export` (PQC) | `{ purpose, userId, exportInfo, peerKemPublicKey }` | Passing only `peerKemPublicKey` (client ML-KEM-768 public key, hex) selects PQC mode: key agreement uses ML-KEM only; `exportInfo` semantics as above; `peerKemPublicKey` in the intent prevents man-in-the-middle substitution |
| `key_export` (ECDH) | `{ purpose, userId, exportInfo, peerPublicKey }` | Passing only `peerPublicKey` selects ECDH mode; `exportInfo` semantics as above |
| `key_export` (RSA) | `{ purpose, userId, exportInfo, rsaPublicKey }` | `exportInfo` is `[{walletId, addresses}]`; empty `addresses` exports all private keys under that walletId; elements can be plain address strings or `{address, chainId}` objects (exact chain match); `rsaPublicKey` is the client RSA public key (raw PEM string) to prevent man-in-the-middle substitution |
| `key_export_confirm` | `{ purpose, userId, sessionId }` | Confirm data received and authorize wallet deletion; `sessionId` prevents substitution |
| `evidence_query` | `{ purpose, userId, authorizationId? }` | Provide `authorizationId` when querying a specific authorization |
| `key_import_init` | `{ purpose, userId, importType }` | User-side import initialization; `importType` prevents platform substitution of import type |
| `key_import_complete` | `{ purpose, userId, sessionId, walletId, chains }` | User-side import completion; `userId` binds to Passkey ownership; `sessionId` prevents session substitution; `walletId`/`chains` prevent platform tampering of storage target and derivation chains (can be null) |

> **Important**:
> - `userIntentJson` is passed in the **business endpoint** payload (not this interface), not here.
> - Values in `userIntentJson` must not be transformed; the server compares them directly with actual request parameters, and rejects any mismatch.
> - For `key_export`, `peerPublicKey`/`rsaPublicKey` must be included in `userIntentJson` to prevent man-in-the-middle substitution of key exchange parameters.
> - `intentHash = SHA256(rawChallenge + userIntentJson)`; the client uses this hash as the WebAuthn challenge for signing.

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `challenge` | string | Base64url encoded pure random challenge value (rawChallenge, TTL 300 seconds) |
| `userId` | string | User ID (server-generated if not provided for `register`) |
| `expiresAt` | string | Challenge expiration time (ISO 8601) |

**Request Example (Passkey registration, no credentialId required)**:

```json
{
  "payload": "{\"purpose\":\"register\",\"userId\":\"user-xxx\"}",
  "platformSignature": "0x...",
  "platformPublicKey": "0x..."
}
```

**Request Example (Wallet creation, only userId + credentialId required)**:

```json
{
  "payload": "{\"purpose\":\"wallet_create\",\"userId\":\"user-xxx\",\"credentialId\":\"cred-xxx\"}",
  "platformSignature": "0x...",
  "platformPublicKey": "0x..."
}
```

> **Explanation**: The `challenge` returned by this interface is a pure random value (rawChallenge). After receiving it, the client must construct `userIntentJson`, compute `intentHash = SHA256(rawChallenge + userIntentJson)`, sign `intentHash` with Passkey, and finally carry `rawChallenge + userIntentJson + webauthnSignature` in the business endpoint.

---

## 2. POST /api/passkey/register/complete

Second step of the Passkey registration flow. Submits the response data after the WebAuthn registration ceremony completes; the server uses `@simplewebauthn/server` to verify and extract the COSE public key for storage.

Three scenarios are supported:
- **Scenario A (No Passkey, purpose=register)**: Submit `attestationResponse` directly, using the `purpose=register` challenge value
  - `userId` is optional: if provided, that userId is used; if not, it is retrieved from the challenge record (random userId generated by the challenge interface)
  - Applicable to brand-new users (userId does not exist) or existing accounts without a Passkey
  - ⚠️ **Security enhancement**: If registering for an existing account (userId exists) and the account has wallets (mnemonic or raw private key), the account is automatically frozen (see Appendix E)
  - ⚠️ **Frozen account replacement**: If the account is already frozen, re-registering via `purpose=register` will replace the old frozen Passkey, and the freeze timer resets (default 72 hours, configurable; see Appendix E)
- **Scenario B (Existing Passkey, purpose=register_passkey)**: Also provide `existingCredentialId` + `existingWebauthnSignature`, using the `purpose=register_passkey` challenge value
  - `userId` must be provided
  - ⚠️ Frozen accounts are not allowed to use `purpose=register_passkey`
- **Scenario C (Passkey recovery, purpose=register)**: User lost all Passkeys; Owner authorizes recovery through the contract
  - `userId` must be provided, **without** `existingWebauthnSignature`
  - Precondition: Owner has called `setPasskeyRecovery(userId, newPubKeyHash, oldPubKeyHash, uuid, memo)` in the contract
  - Owner-trust model: once SGX finds a contract entry matching `(userId, SHA256(newPublicKeyCose))`, it executes unconditionally; `oldPubKeyHash` is not checked against existing Passkeys (audit information only)
  - Force replacement: deletes all Passkeys of the account and keeps only the new one; takes precedence over every other scenario (including frozen-account replacement), regardless of the account's prior state
  - After replacement the freeze record is cleared and the account returns to a normal, unfrozen state (no new freeze); response includes `recovery=true`, `recoveryUuid` and `stateNormalized=true`
  - The same key cannot be used to reset twice: if the entry's key is already present in the account and the account is not frozen, running recovery with that key again errors out (regardless of how many Passkeys the account has or how much time has passed); if that key is no longer in the account, or the account is frozen again, the state no longer matches and recovery may run again
  - ⚠️ This feature is unavailable when the contract is unavailable

> **Security enhancement**: To prevent attackers from exploiting this backdoor to impersonate a bound Passkey and steal assets, when an existing account (with wallets) binds a Passkey via Scenario A, the system automatically freezes the account (default 72 hours, configurable). See Appendix E.

**Scenario B Security Flow**:
1. Client calls `/api/challenge` (`purpose=register_passkey`) to get `challenge1`
2. Client creates a new Passkey with `challenge1` → obtains `newCredentialId` and `newPublicKeyCose`
3. Client computes `existingChallenge = SHA256(challenge1 + newCredentialId + newPublicKeyCoseBase64url)`
4. Client signs `existingChallenge` with the existing Passkey (`existingWebauthnSignature`)
5. Server verifies both signatures to ensure the new Passkey's public key and ID are not substituted midway

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Required for Scenario B, optional for Scenario A | User ID. If omitted in Scenario A, retrieved from the challenge record (random userId generated by the challenge interface) |
| `attestationResponse` | object | Yes | WebAuthn registration response (sub-fields below) |
| `existingCredentialId` | string | Required for Scenario B | Existing Passkey credential ID (used for identity verification) |
| `existingWebauthnSignature` | object | Required for Scenario B | Existing Passkey's WebAuthn signature (challenge = SHA256(challenge1 + newCredentialId + newPublicKeyCoseBase64url)) |

`attestationResponse` sub-fields (Browser WebAuthn API registration response format):

| Sub-field | Type | Required | Description |
|-----------|------|----------|-------------|
| `id` | string | Yes | Base64url encoded credential ID |
| `rawId` | string | Yes | Base64url encoded credential ID (same as `id`) |
| `response.attestationObject` | string | Yes | Base64url encoded attestation object (CBOR format) |
| `response.clientDataJSON` | string | Yes | Base64url encoded clientDataJSON (includes challenge, origin) |
| `type` | string | Yes | Fixed as `"public-key"` |

> **Note**:
> - The server extracts `challenge` from `clientDataJSON` and compares it with the challenge value stored in the database (one-time use)
> - The server extracts `origin` from `clientDataJSON` and uses it as `expectedOrigin` and `expectedRPID` (no phishing verification)
> - The public key is stored in COSE format; the client does not need to provide `publicKeyX/Y`
> - In Scenario B, the challenge of `existingWebauthnSignature` is not directly generated by the server; it is `SHA256(challenge1 + newCredentialId + newPublicKeyCoseBase64url)`, so the existing Passkey's signature binds the new Passkey's public key and ID, preventing substitution midway

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Fixed `true` |
| `userId` | string | User ID |
| `credentialId` | string | Registered credential ID (base64url) |
| `isFirstPasskey` | boolean | `true` when there was no Passkey under this userId before (including brand-new users and existing accounts without a Passkey) |
| `recovery` | boolean | Optional. `true` means this registration is a contract-authorized Passkey recovery (Scenario C) |
| `recoveryUuid` | string | Optional. Unique identifier of the recovery entry, only returned when `recovery=true` |
| `frozen` | boolean | Optional. `true` means the account has been frozen (Scenario A binding to an account with wallets; Scenario C recovery does not freeze) |
| `stateNormalized` | boolean | Optional. `true` means this registration was a Scenario C recovery and the account state was normalized (only the new Passkey remains, freeze cleared) |
| `freezeUntil` | string | Optional. Freeze deadline (ISO 8601 format), only returned when `frozen=true` |

---

## 3. POST /api/passkey/delete

Delete Passkeys (batch supported). If no Passkeys remain for the user after deletion, all user data is cascaded (wallets, authorization states, etc.).

**Prerequisite Steps**:
1. Call `/api/challenge` (purpose=`passkey_delete`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson = { purpose, userId, credentialIdsToDelete }`
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `credentialId` | string | Yes | Passkey credential ID used to initiate the operation (for authentication) |
| `webauthnSignature` | object | Yes | WebAuthn assertion signature (see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | Yes | Raw challenge value obtained from `/api/challenge` (base64url) |
| `userIntentJson` | string | Yes | User intent JSON string: `{ purpose, userId, credentialIdsToDelete }` |
| `credentialIdsToDelete` | string[] | Yes | List of Passkey credential IDs to delete (must match `userIntentJson.credentialIdsToDelete`) |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Fixed `true` |
| `deletedCount` | number | Actual number of Passkeys deleted |
| `accountDeleted` | boolean | `true` when no Passkeys remain after deletion (triggers cascade deletion) |

---

## 4. POST /api/passkey/list

List all Passkeys bound to the user.

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `userId` | string | User ID |
| `passkeys` | array | Passkey list |
| `passkeys[].credentialId` | string | Credential ID (base64url) |
| `passkeys[].createdAt` | string | Registration time (ISO 8601) |
| `passkeys[].signCount` | number | Signature counter |

---

## 5. POST /api/wallet/create

Create a native HD wallet. The enclave internally generates a mnemonic and derives multi-chain addresses according to the specified chain list.

**Prerequisite Steps**:
1. Call `/api/challenge` (purpose=`wallet_create`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson = { purpose, userId, chains, mnemonicStrength? }`
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `credentialId` | string | Yes | Passkey credential ID |
| `webauthnSignature` | object | Yes | WebAuthn assertion signature (see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | Yes | Raw challenge value obtained from `/api/challenge` (base64url) |
| `userIntentJson` | string | Yes | User intent JSON string: `{ purpose, userId, chains, mnemonicStrength? }` |
| `walletId` | string | No | Wallet ID. If omitted, the server randomly generates one (UUIDv4) |
| `chains` | object[] | Yes | Chain configuration array, specifying chains to derive addresses for (must match `userIntentJson.chains`) |
| `mnemonicStrength` | number | No | Mnemonic strength, default 128 (12 words), optional 256 (24 words) (must match `userIntentJson.mnemonicStrength`) |

`chains` array element fields:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `chainId` | string | Yes | Chain ID (e.g. `"1"` for Ethereum mainnet) |
| `coinType` | number | No | BIP-44 coin type (e.g. 60 for ETH) |
| `derivationPath` | string | No | Custom derivation path (e.g. `"m/44'/60'/0'/0/0"`) |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Fixed `true` |
| `walletId` | string | Wallet ID |
| `addresses` | array | Derived address list for each chain |
| `addresses[].chainId` | string | Chain ID |
| `addresses[].address` | string | Derived address |

---

## 6. POST /api/wallet/list

List all wallets of the user (platform signature only, no WebAuthn required).

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Fixed `true` |
| `wallets` | array | Wallet list |
| `wallets[].walletId` | string | Wallet ID |
| `wallets[].type` | string | Wallet type (`native` or `imported`) |
| `wallets[].createdAt` | string | Creation time (ISO 8601) |

---

## 7. POST /api/wallet/get

Query detailed information of the specified wallet (including address list). Platform signature only, no WebAuthn required.

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `walletId` | string | Yes | Wallet ID |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `userId` | string | User ID |
| `walletId` | string | Wallet ID |
| `wallet` | object | Wallet details |
| `wallet.walletId` | string | Wallet ID |
| `wallet.type` | string | Wallet type |
| `wallet.addresses` | array | Address list |
| `wallet.addresses[].chainId` | string | Chain ID |
| `wallet.addresses[].address` | string | Address |

---

## 8. POST /api/wallet/delete

Delete the entire wallet container and all logical wallets under it.

**Prerequisite Steps**:
1. Call `/api/challenge` (purpose=`wallet_delete`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson = { purpose, userId, walletId }`
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `credentialId` | string | Yes | Passkey credential ID |
| `webauthnSignature` | object | Yes | WebAuthn assertion signature (see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | Yes | Raw challenge value obtained from `/api/challenge` (base64url) |
| `userIntentJson` | string | Yes | User intent JSON string: `{ purpose, userId, walletId }` |
| `walletId` | string | Yes | Wallet ID to delete (must match `userIntentJson.walletId`) |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Fixed `true` |
| `walletId` | string | Deleted wallet ID |

---

## 9. POST /api/wallet/entry/delete

Delete a single logical wallet within the wallet container by address.

**Prerequisite Steps**:
1. Call `/api/challenge` (purpose=`wallet_entry_delete`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson = { purpose, userId, walletId, address }`
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `credentialId` | string | Yes | Passkey credential ID |
| `webauthnSignature` | object | Yes | WebAuthn assertion signature (see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | Yes | Raw challenge value obtained from `/api/challenge` (base64url) |
| `userIntentJson` | string | Yes | User intent JSON string: `{ purpose, userId, walletId, address }` |
| `walletId` | string | Yes | Wallet container ID (must match `userIntentJson.walletId`) |
| `address` | string | Yes | Logical wallet address to delete (must match `userIntentJson.address`) |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Fixed `true` |
| `walletId` | string | Wallet container ID |
| `address` | string | Deleted logical wallet address |

---

## 10. POST /api/auth/status

Query the cumulative usage and status of an authorization.

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `authorizationId` | string | Yes | Authorization ID |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `authorizationId` | string | Authorization ID |
| `userId` | string | User ID |
| `grantee` | string | Grantee platform public key hash |
| `status` | string | Status: `active` / `revoked` / `expired` / `exceeded` |
| `totalAmountUsed` | string | Total cumulative amount used |
| `totalCountUsed` | number | Total cumulative count used |
| `createdAt` | string | Creation time (ISO 8601) |
| `updatedAt` | string | Last update time (ISO 8601) |
| `tokenStates` | array | Per-token usage details |
| `tokenStates[].chainId` | string | Chain ID |
| `tokenStates[].tokenAddress` | string | Token contract address |
| `tokenStates[].amountUsed` | string | Amount used for this token |

---

## 11. POST /api/tx/sign

Transaction signing. After authorization verification, the server signs the transaction with the private key inside the enclave.

Two modes are supported, distinguished by whether the `transaction` object contains a `rawTxHex` field:
- **Mode 1 (txParams)**: The platform provides structured transaction parameters; all fields are considered trusted
- **Mode 2/3 (rawTxHex)**: The platform provides raw transaction bytes; the server parses all auth-relevant fields from the raw bytes (does not trust explicit fields provided by the platform)

> **Important**: `authorizationJson` must be a **string** (without `webauthnSignature`); `webauthnSignature` is passed separately.
> The client computes the SHA256 hash of the `authorizationJson` string as the WebAuthn challenge, and the server computes the same hash to verify the signature.

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `authorizationJson` | string | Yes | Authorization JSON string (without `webauthnSignature`, used for hash computation) |
| `webauthnSignature` | object | Yes | WebAuthn assertion signature (see "WebAuthn Signature Format" above) |
| `transaction` | object | Yes | Transaction object (sub-fields below; choose one of the two modes) |
| `guid` | string | Yes | Unique request ID (replay protection) |

`authorizationJson` parsed fields (without `webauthnSignature`):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `authorizationId` | string | Yes | Authorization ID |
| `grantee` | string[] | Yes | Grantee platform public key hash array |
| `credentialId` | string | Yes | Passkey credential ID |
| `scope` | object | Yes | Authorization scope (targetAddresses, signingWallets, tokenRestrictions, etc.) |
| `timePolicy` | object | Yes | Time policy (deadline, cronWindows, etc.) |
| `revocationPolicy` | object | Yes | Revocation policy (`allowContractUnavailable` required) |
| `createdAt` | string | Yes | Creation time (ISO 8601) |

**`transaction` sub-fields (Mode 1: txParams, structured parameters)**:

| Sub-field | Type | Required | Description |
|-----------|------|----------|-------------|
| `chainId` | string | Yes | Chain ID |
| `fromAddress` | string | Yes | Sender address |
| `toAddress` | string | Yes | Recipient address |
| `amount` | string | Yes | Transaction amount |
| `tokenAddress` | string | Yes | Token contract address (use `"{chainId}_native"` for native tokens, e.g. `"1_native"`) |
| `type` | number | Yes | Transaction type (`0`=Legacy, `2`=EIP-1559), must be explicitly provided |
| `data` | string | No | Transaction data field |
| `nonce` | number | No | Transaction nonce |
| `gasLimit` | string | No | Gas limit |
| `gasPrice` | string | No | Gas price (Legacy mode) |
| `maxFeePerGas` | string | No | Max fee per gas (EIP-1559 mode) |
| `maxPriorityFeePerGas` | string | No | Max priority fee per gas (EIP-1559 mode) |
| `value` | string | No | Native token transfer amount (Wei string) |

**`transaction` sub-fields (Mode 2/3: rawTxHex, raw bytes)**:

| Sub-field | Type | Required | Description |
|-----------|------|----------|-------------|
| `rawTxHex` | string | Yes | Raw transaction bytes (hex encoded, with `0x` prefix). The server parses chainId, toAddress, amount, tokenAddress and other auth-relevant fields from the raw bytes; does not trust explicit fields provided by the platform |
| `walletAddress` | string | Yes | Signing wallet address (sender address, used to query the private key from the DB) |

> **Mode 2/3 Security Notes**:
> - Fields parsed by the server from `rawTxHex` (chainId, toAddress, amount, tokenAddress) are used for authorization; the platform cannot bypass restrictions through explicit fields
> - Supported recognized Ethereum transaction types (Legacy/EIP-2930/EIP-1559/EIP-7702) and arbitrary binary data
> - Recognized types (Mode 2): sign the pre-constructed bytes directly and return `signedTransaction`
> - Unrecognized types (Mode 3): perform Ethereum format signing (`eth_sign`) and return `signedTransaction`

**`data` field (after JSON.parse, success)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | `true` means signing succeeded |
| `signedTransaction` | string | Signed transaction raw data (hex) |
| `txHash` | string | Transaction hash (for Mode 3 arbitrary data signing, it is the message hash) |
| `pqcCoSignature` | object | Present when the signing wallet has a paired PQC key: `{ publicKey, signature }` — an ML-DSA-65 signature by the wallet's paired PQC key over the same operation digest the ECC key signed (the transaction unsigned hash, or the message hash in Mode 3) |

**`data` field (after JSON.parse, authorization verification failure)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | `false` |
| `step` | number | Failed verification step number |
| `reason` | string | Failure reason description |

---

## 12. POST /api/key/import/init

First step of key import. Initializes a key exchange session. The client selects the key exchange mode — whichever mode the client asks for is the one used:

- **Hybrid mode (default)**: Do not pass `rsaPublicKey` or `keyType` (or pass `keyType: "hybrid"`); the Enclave generates an ECDH key pair (prime256v1) **and** an ML-KEM-768 key pair, returning both public keys. The client encapsulates a shared secret to the Enclave's KEM public key, and the session key is derived with HKDF-SHA256 over (ECDH raw secret ‖ KEM shared secret) — the transmitted private key stays protected as long as either mechanism holds.
- **PQC mode**: Pass `keyType: "pqc"`; the Enclave generates an ML-KEM-768 key pair only, returning `enclaveKemPublicKey`. Key agreement uses ML-KEM only (no ECDH): the session key is HKDF-SHA256 over the KEM shared secret alone (salt `SGXW-PQC-KEY-v1`).
- **ECDH mode**: Pass `keyType: "ecdh"`; the Enclave generates an ECDH key pair (prime256v1) only, returning `enclavePublicKey`; key agreement uses ECDH only.
- **RSA mode**: Pass `rsaPublicKey` (client RSA public key, PEM or Base64 DER); the Enclave generates a 256-bit AES key, encrypts it with RSA/PKCS1Padding (PKCS#1 v1.5), and returns it. The client decrypts the AES key with its own RSA private key and uses it for subsequent data encryption. `rsaPublicKey` takes precedence over `keyType`.

Supported RSA public key sizes: 1024, 2048, 3072 (automatically detected from the public key; no extra specification needed).

**Security Requirement**: Both steps of import mandatorily require the user's WebAuthn Passkey signature; the platform cannot silently import private keys without user authorization.

**Prerequisite Steps**:
1. Call `/api/challenge` (purpose=`key_import_init`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson = { purpose: "key_import_init", userId, importType }`
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `importType` | string | Yes | Import type: `private_key` (raw private key), `mnemonic` (mnemonic), or `batch` (batch) |
| `rsaPublicKey` | string | No | Client RSA public key (PEM or Base64 DER). If passed, uses RSA mode (takes precedence over `keyType`) |
| `keyType` | string | No | Key exchange mode selected by the client: `"hybrid"` (default when omitted), `"pqc"` (ML-KEM-768 only), or `"ecdh"` (ECDH only) |
| `credentialId` | string | Yes | Passkey credential ID (base64url encoded) |
| `webauthnSignature` | object | Yes | WebAuthn assertion signature (see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | Yes | Raw challenge value obtained from `/api/challenge` (base64url) |
| `userIntentJson` | string | Yes | User intent JSON string: `{ purpose: "key_import_init", userId, importType }` |

**`data` field (after JSON.parse, hybrid mode)**:

| Field | Type | Description |
|-------|------|-------------|
| `sessionId` | string | Session ID |
| `keyType` | string | Fixed `"hybrid"` |
| `enclavePublicKey` | string | Enclave ECDH public key (prime256v1, uncompressed hex, starts with 04) |
| `enclaveKemPublicKey` | string | Enclave ML-KEM-768 public key (hex) |

**`data` field (after JSON.parse, PQC mode)**:

| Field | Type | Description |
|-------|------|-------------|
| `sessionId` | string | Session ID |
| `keyType` | string | Fixed `"pqc"` |
| `enclaveKemPublicKey` | string | Enclave ML-KEM-768 public key (hex) |

**`data` field (after JSON.parse, ECDH mode)**:

| Field | Type | Description |
|-------|------|-------------|
| `sessionId` | string | Session ID |
| `keyType` | string | Fixed `"ecdh"` |
| `enclavePublicKey` | string | Enclave ECDH public key (prime256v1, uncompressed hex, starts with 04) |

**`data` field (after JSON.parse, RSA mode)**:

| Field | Type | Description |
|-------|------|-------------|
| `sessionId` | string | Session ID |
| `keyType` | string | `"rsa-1024"` / `"rsa-2048"` / `"rsa-3072"` |
| `encryptedAESKey` | string | AES-256 key encrypted with the client RSA public key (Base64) |

---

## 13. POST /api/key/import/complete

Second step of key import. The client encrypts the private key/mnemonic with the symmetric key and submits it; the Enclave decrypts and stores it.

The decryption method is automatically determined by the session's `keyType`:
- **Hybrid**: Must pass `peerPublicKey` and `kemCiphertext` (the ML-KEM ciphertext from encapsulating to the session's `enclaveKemPublicKey`); the server combines both secrets to derive the session key and decrypt
- **PQC**: Must pass `kemCiphertext` only; the server decapsulates it and derives the session key from the KEM shared secret alone
- **ECDH**: Must pass `peerPublicKey` only; the server derives the session key from the ECDH shared secret
- **RSA**: No `peerPublicKey` needed; the server uses the stored AES key to decrypt

**Security Requirement**: Mandatorily requires the user's WebAuthn Passkey signature; `sessionId` must be included in `userIntentJson` to prevent substitution midway.

**Prerequisite Steps**:
1. Call `/api/challenge` (purpose=`key_import_complete`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson = { purpose: "key_import_complete", userId, sessionId, walletId, chains }` (use `null` for `walletId`/`chains` when not specified)
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `sessionId` | string | Yes | Session ID from initialization (must match `userIntentJson.sessionId`) |
| `peerPublicKey` | string | Required for hybrid and ECDH | Client ECDH public key (hex, uncompressed starting with 04); not needed for PQC or RSA mode |
| `kemCiphertext` | string | Required for hybrid and PQC | ML-KEM-768 encapsulation ciphertext (hex) produced against the session's `enclaveKemPublicKey`; not needed for ECDH or RSA mode |
| `encryptedData` | object | Yes | AES-256-GCM encrypted private key/mnemonic data |
| `walletId` | string | No | Wallet ID. If omitted, randomly generated |
| `chains` | object[] | No | Chain configuration array (used for multi-chain address derivation when importing mnemonic) |
| `userId` | string | Yes | User ID (for Passkey ownership verification, must match `userIntentJson.userId`) |
| `credentialId` | string | Yes | Passkey credential ID (base64url encoded) |
| `webauthnSignature` | object | Yes | WebAuthn assertion signature (see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | Yes | Raw challenge value obtained from `/api/challenge` (base64url) |
| `userIntentJson` | string | Yes | User intent JSON string: `{ purpose: "key_import_complete", userId, sessionId, walletId, chains }` (use `null` for `walletId`/`chains` when not specified; must match actual request parameters) |

`encryptedData` sub-fields:

| Sub-field | Type | Description |
|-----------|------|-------------|
| `ciphertext` | string | AES-256-GCM encrypted data (Base64) |
| `iv` | string | Initialization vector (Base64, 12 bytes) |
| `authTag` | string | GCM authentication tag (Base64, 16 bytes) |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Fixed `true` |
| `walletId` | string | Imported wallet ID |
| `addresses` | array | Derived address list |
| `addresses[].chainId` | string | Chain ID |
| `addresses[].address` | string | Address |

---

## 14. POST /api/key/export/init

First step of key export. Initializes a batch key exchange session, encrypts multiple wallet data and returns them all at once. Requires WebAuthn signature confirmation. Supports two modes, both encrypt and return data at init time:

- **Hybrid mode**: Pass `peerPublicKey` **and** `peerKemPublicKey`; the Enclave generates an ephemeral ECDH key pair and encapsulates a shared secret to the client's ML-KEM-768 public key; the session key is HKDF-SHA256 over (ECDH raw secret ‖ KEM shared secret). Returns `enclavePublicKey` + `kemCiphertext` + `encryptedData`.
- **PQC mode**: Pass only `peerKemPublicKey`; the Enclave encapsulates a shared secret to the client's ML-KEM-768 public key and derives the session key from the KEM shared secret alone (HKDF-SHA256, salt `SGXW-PQC-KEY-v1`) — key agreement uses ML-KEM only, no ECDH. Returns `kemCiphertext` + `encryptedData`.
- **ECDH mode**: Pass only `peerPublicKey`; the Enclave generates an ECDH key pair, derives the shared key to encrypt wallet data, and returns `enclavePublicKey` + `encryptedData`.
- **RSA mode**: Pass `rsaPublicKey`; the Enclave generates an AES-256 key to encrypt wallet data, encrypts the AES key with RSA/PKCS1Padding, and returns `encryptedAESKey` + `encryptedData`.
- One of `peerPublicKey`, `peerKemPublicKey` or `rsaPublicKey` must be provided — whichever the client passes is the agreement used; `rsaPublicKey` takes precedence.

**Batch Export Notes**:
- `exportInfo` is an array; each element specifies a `walletId` and the `addresses` to export
- When `addresses` is an empty array, exports **all** private keys under that `walletId`
- When `addresses` has values, each element can be:
  - A plain address string `"0x..."`: exports the private key for that address on all chains
  - An `{address, chainId}` object: precisely exports the private key for the specified address on the specified chain (the same address on different chains can be exported separately)
- All wallet data is encrypted into a single JSON object and returned at once; only one WebAuthn signature is required

**Prerequisite Steps**:
1. Call `/api/challenge` (purpose=`key_export`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson` (hybrid: `{ purpose, userId, exportInfo, peerPublicKey, peerKemPublicKey }`, PQC: `{ purpose, userId, exportInfo, peerKemPublicKey }`, ECDH: `{ purpose, userId, exportInfo, peerPublicKey }`, or RSA: `{ purpose, userId, exportInfo, rsaPublicKey }`)
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

> **Note**: `peerPublicKey`/`rsaPublicKey` must be included in `userIntentJson` to prevent man-in-the-middle substitution of key exchange parameters. `exportInfo` must also be included in `userIntentJson` to prevent the platform from substituting the export scope.

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `credentialId` | string | Yes | Passkey credential ID |
| `webauthnSignature` | object | Yes | WebAuthn assertion signature (see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | Yes | Raw challenge value obtained from `/api/challenge` (base64url) |
| `userIntentJson` | string | Yes | User intent JSON string (includes exportInfo, peerPublicKey or rsaPublicKey) |
| `exportInfo` | array | Yes | Export info array (must match `userIntentJson.exportInfo`) |
| `peerPublicKey` | string | Required for hybrid/ECDH | Client ECDH public key (hex, uncompressed starting with 04); passing it together with `peerKemPublicKey` selects hybrid mode, passing it alone selects ECDH mode (must exactly match `userIntentJson.peerPublicKey`) |
| `peerKemPublicKey` | string | Required for hybrid/PQC | Client ML-KEM-768 public key (hex); passing it alone selects PQC mode (ML-KEM-only key agreement), passing it together with `peerPublicKey` selects hybrid mode (must exactly match `userIntentJson.peerKemPublicKey`) |
| `rsaPublicKey` | string | Required for RSA | Client RSA public key (PEM or Base64 DER); takes precedence over the other two (must exactly match `userIntentJson.rsaPublicKey`) |

`exportInfo` array element fields:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `walletId` | string | Yes | Wallet container ID |
| `addresses` | array | Yes | List of addresses to export. Empty array means export all private keys under that walletId. Elements can be: plain address string (all chains) or `{address: string, chainId: number}` object (exact chain match) |

**`data` field (after JSON.parse, hybrid mode)**:

| Field | Type | Description |
|-------|------|-------------|
| `sessionId` | string | Export session ID |
| `keyType` | string | Fixed `"hybrid"` |
| `enclavePublicKey` | string | Enclave ECDH public key (prime256v1, uncompressed hex) |
| `kemCiphertext` | string | ML-KEM-768 encapsulation ciphertext (hex) for the client's `peerKemPublicKey` |
| `encryptedData` | object | AES-256-GCM encrypted wallet data (includes ciphertext, iv, authTag) |

**`data` field (after JSON.parse, PQC mode)**:

| Field | Type | Description |
|-------|------|-------------|
| `sessionId` | string | Export session ID |
| `keyType` | string | Fixed `"pqc"` |
| `kemCiphertext` | string | ML-KEM-768 encapsulation ciphertext (hex) for the client's `peerKemPublicKey` |
| `encryptedData` | object | AES-256-GCM encrypted wallet data (includes ciphertext, iv, authTag) |

**`data` field (after JSON.parse, ECDH mode)**:

| Field | Type | Description |
|-------|------|-------------|
| `sessionId` | string | Export session ID |
| `keyType` | string | Fixed `"ecdh"` |
| `enclavePublicKey` | string | Enclave ECDH public key (prime256v1, uncompressed hex) |
| `encryptedData` | object | AES-256-GCM encrypted wallet data (includes ciphertext, iv, authTag) |

**`data` field (after JSON.parse, RSA mode)**:

| Field | Type | Description |
|-------|------|-------------|
| `sessionId` | string | Export session ID |
| `keyType` | string | `"rsa-1024"` / `"rsa-2048"` / `"rsa-3072"` |
| `encryptedAESKey` | string | AES-256 key encrypted with the client RSA public key (Base64) |
| `encryptedData` | object | AES-256-GCM encrypted wallet data (includes ciphertext, iv, authTag) |

**Decrypted wallet data format (batch)**:

> **Structure Notes**:
> - The top-level `wallets` array is grouped by `walletId`; each element represents a **wallet container**
> - Each container's `wallets` array contains all **logical wallets** under that container (one mnemonic = one logical wallet; raw private key wallets are each independent)
> - Each logical wallet's `keys` array contains private keys for all chains under that mnemonic (or a single private key for raw private key wallets)
> - For raw private key wallets (`imported_key`), `mnemonic` is `null` and the `keys` array has only one element

```json
{
  "userId": "user-xxx",
  "wallets": [
    {
      "userId": "user-xxx",
      "walletId": "wallet-001",
      "wallets": [
        {
          "walletType": "native",
          "mnemonic": "word1 word2 ... word12",
          "keys": [
            { "chainId": 1, "coinType": 60, "address": "0x...", "privateKey": "0x...", "derivationPath": "m/44'/60'/0'/0/0", "pqcPublicKey": "<hex>", "pqcPrivateKey": "<hex>" },
            { "chainId": 137, "coinType": 60, "address": "0x...", "privateKey": "0x...", "derivationPath": "m/44'/60'/0'/0/0", "pqcPublicKey": "<hex>", "pqcPrivateKey": "<hex>" }
          ]
        },
        {
          "walletType": "imported_mnemonic",
          "mnemonic": "another word1 word2 ... word12",
          "keys": [
            { "chainId": 1, "coinType": 60, "address": "0x...", "privateKey": "0x...", "derivationPath": "m/44'/60'/0'/0/0" }
          ]
        },
        {
          "walletType": "imported_key",
          "mnemonic": null,
          "keys": [
            { "chainId": 1, "coinType": 60, "address": "0x...", "privateKey": "0x...", "derivationPath": null }
          ]
        }
      ]
    },
    {
      "userId": "user-xxx",
      "walletId": "wallet-002",
      "wallets": [
        {
          "walletType": "native",
          "mnemonic": "word1 word2 ... word12",
          "keys": [
            { "chainId": 10, "coinType": 60, "address": "0x...", "privateKey": "0x...", "derivationPath": "m/44'/60'/0'/0/0" }
          ]
        }
      ]
    }
  ]
}
```

---

## 15. POST /api/key/export/complete

Second step of key export. The client confirms that it has received and decrypted the data, then notifies the SGX to delete the exported wallet data.

Both modes are the same: data was already returned at init time; complete only deletes the wallet and does not return encrypted data.

> ⚠️ **Security Note**: This operation **irreversibly deletes the wallet**. It must verify the user's WebAuthn signature to prevent an attacker who obtained the `sessionId` from triggering wallet deletion before the user has successfully decrypted the data.

**Prerequisite Steps**:
1. Call `/api/challenge` (purpose=`key_export_confirm`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson = { purpose, userId, sessionId }`
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `credentialId` | string | Yes | Passkey credential ID |
| `webauthnSignature` | object | Yes | WebAuthn assertion signature (see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | Yes | Raw challenge value obtained from `/api/challenge` (base64url) |
| `userIntentJson` | string | Yes | User intent JSON string: `{ purpose, userId, sessionId }` |
| `sessionId` | string | Yes | Export session ID from initialization (must match `userIntentJson.sessionId`, prevents session ID substitution) |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Fixed `true` |
| `walletIds` | string[] | List of deleted wallet IDs |
| `deletedCount` | number | Actual number of database rows deleted |
| `deleted` | boolean | Whether deletion was successful (deletedCount > 0) |

---

## 16. POST /api/evidence/get

Query a single authorization original record for dispute evidence.

The payload distinguishes two initiation methods:
- **Platform-initiated**: Payload does not contain `credentialId`/`webauthnSignature`; the server verifies the platform public key hash is in the authorization's grantee list
- **User-initiated (platform relayed)**: Payload contains `credentialId` + `webauthnSignature`; additionally verifies the WebAuthn signature

**Prerequisite Steps for user-initiated**:
1. Call `/api/challenge` (purpose=`evidence_query`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson = { purpose, userId, authorizationId? }`
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `authorizationId` | string | Yes | Authorization ID |
| `credentialId` | string | No | Passkey credential ID (required for user-initiated) |
| `webauthnSignature` | object | No | WebAuthn assertion signature (required for user-initiated, see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | No | Raw challenge value obtained from `/api/challenge` (required for user-initiated) |
| `userIntentJson` | string | No | User intent JSON string (required for user-initiated): `{ purpose, userId, authorizationId? }` |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `authorizationId` | string | Authorization ID |
| `userId` | string | User ID |
| `grantee` | string[] | Grantee platform public key hash list |
| `authorizationJson` | object | Authorization original JSON |
| `authorizationHash` | string | SHA256 hash of the authorization original (base64url) |
| `createdAt` | string | Creation time (ISO 8601) |

---

## 17. POST /api/evidence/list

List all authorization record summaries for the user, for dispute evidence. The payload distinguishes initiation methods the same way as endpoint 16.

**Prerequisite Steps for user-initiated**:
1. Call `/api/challenge` (purpose=`evidence_query`) to get `rawChallenge` (pure random value)
2. Construct `userIntentJson = { purpose, userId }` (without `authorizationId`)
3. Compute `intentHash = SHA256(rawChallenge + userIntentJson)` and sign `intentHash` with Passkey
4. Call this endpoint carrying `rawChallenge + userIntentJson + webauthnSignature`

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `credentialId` | string | No | Passkey credential ID (required for user-initiated) |
| `webauthnSignature` | object | No | WebAuthn assertion signature (required for user-initiated, see "WebAuthn Signature Format" above), challenge = intentHash |
| `rawChallenge` | string | No | Raw challenge value obtained from `/api/challenge` (required for user-initiated) |
| `userIntentJson` | string | No | User intent JSON string (required for user-initiated): `{ purpose, userId }` |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `userId` | string | User ID |
| `records` | array | Authorization record summary list |
| `records[].authorizationId` | string | Authorization ID |
| `records[].grantee` | string[] | Grantee platform public key hash list |
| `records[].authorizationHash` | string | SHA256 hash of the authorization original |
| `records[].createdAt` | string | Creation time (ISO 8601) |

---

## 18. POST /api/enclave/info

Query Enclave public information. **No authentication required**; does not need payload/platformSignature.

**Payload Field Definitions**: None (HTTP body can be empty or any JSON)

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `enclaveWhitelist` | array | Enclave whitelist list (mrenclave/mrsigner, etc.) |
| `codeRepository` | string | Code repository URL |
| `runtimeParams` | object | Runtime parameters (session TTL, attestation config, etc.) |
| `pqcIdentity` | object | This instance's PQC identity info: `{ mrenclave, mrsigner, isvprodid, isvsvn, pqcPublicKey, signature, attestationQuote }` — the measurement set and identity public key, signed as a whole by the identity key, plus a genuine SGX Quote whose REPORTDATA is the SHA-256 of the signed identity payload (proof the fields originate from a real SGX enclave; `null` off SGX). This is the material submitted to the on-chain identity registry for approval |

---

## 19. POST /api/admin/userId/list

Admin endpoint: list all users' authorization ID lists (no sensitive information). Supports pagination.

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `page` | number | No | Page number, starting from 1, default 1 |
| `pageSize` | number | No | Page size, default 100, max 1000 |

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Fixed `true` |
| `users` | array | User list |
| `users[].userId` | string | User ID |
| `users[].authorizationIds` | string[] | Authorization ID list for this user |
| `totalUsers` | number | Total user count |
| `page` | number | Current page number |
| `pageSize` | number | Page size |
| `totalPages` | number | Total page count |

---

## 20. POST /api/auth/revoke

The routine revocation channel: the user signs a revocation statement, the platform forwards it, and SGX verifies the user's signature and stores the revocation directly in its local database. The on-chain `revokeAuthorization` is only a fallback — when the platform refuses to forward, the user revokes on-chain directly, bypassing the platform; SGX discovers it during the signing-time revocation check on a local miss and caches it.

**Revocation check order (step 6 of transaction signing)**: the local revocation table is checked first; a hit is authoritative and no contract call is made. On a local miss the contract is queried, and a found revocation is cached locally with `source=contract`. The `source` field distinguishes record origins: `platform` (stored via this endpoint, independent of the contract) vs `contract` (a cache of the on-chain state). The enclave's periodic cleanup cycle **fully syncs** on-chain revocations into the local database (per-user on-chain lists are stored as `contract`-sourced records, with expiry/hash backfilled from the locally stored authorization record), and within the same sync a `contract`-sourced record whose on-chain record no longer exists is deleted and logged (`platform` records are unaffected; users whose contract call fails are skipped entirely). Once the revoked authorization itself expires, its revocation record is deleted and logged for operations monitoring.

**Revocation signature (identical to the contract's `revokeAuthorization`; the same signature can be forwarded or submitted on-chain)**:

```
digest = SHA256(utf8(userId) || utf8(authorizationId) || grantee public key hash as 32 bytes)
```

Signed by the user's Passkey (P256). SGX checks that the submitted X/Y match the Passkey bound to `credentialId` and that the signature is valid; the outer platform signature only proves the forwarder is whitelisted and cannot substitute for the user's signature.

**Payload Field Definitions**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `userId` | string | Yes | User ID |
| `authorizationId` | string | Yes | Authorization ID to revoke |
| `grantee` | string | Yes | Grantee platform public key hash (bound into the revocation signature) |
| `credentialId` | string | Yes | Credential ID of the Passkey that signed the revocation |
| `passkeyPubKeyX` / `passkeyPubKeyY` | string | Yes | Passkey P256 public key coordinates (bytes32 hex) |
| `signatureR` / `signatureS` | string | Yes | P256 signature (bytes32 hex) |
| `authorizationJson` | string | Conditional | Original authorization JSON string; required when SGX has no stored record of this authorization, and stored after its signature verifies |
| `authorizationSignature` | object | Conditional | The original authorization's WebAuthn signature, paired with `authorizationJson` |

The revoked authorization's expiry is taken only from a verified authorization record (a stored record, or an `authorizationJson` whose signature verified in this request) — never from a bare time field in the request.

**`data` field (after JSON.parse)**:

| Field | Type | Description |
|-------|------|-------------|
| `revoked` | boolean | Always `true` |
| `userId` / `authorizationId` / `grantee` | string | The revoked authorization |
| `source` | string | Always `platform` |
| `revocationRecord` | object | The stored revocation record (`source`, `revokedAt`, `authorizationExpiresAt`, `authorizationHash`, etc.) |
| `authorizationRecord` | object | The authorization record (original JSON, hash, creation time) |

The whole response `data` (including both records) is covered by the response envelope's PQC declaration (bound to SHA256 of `data`), so verifying the declaration against the on-chain registry proves SGX recorded exactly this revocation against exactly this authorization record.

---

## 21. POST /api/auth/revocation/query

Query the revocation records cached locally by SGX. **Public endpoint, no authentication of any kind** (no platform signature, no Passkey). It reads only the local table and never queries the contract: records stored via platform forwarding (`source=platform`) and records cached from the contract (`source=contract`) are both returned.

**Request fields** (sent directly, or inside `payload`):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `keys` | array | One of the three modes | Batch exact query: `[{ userId, authorizationId }, ...]`, **at most 5 keys per request; more is an error** |
| `userId` | string | At least one key | User ID (part of the primary key) |
| `authorizationId` | string | At least one key | Authorization ID (part of the primary key) |
| `grantee` | string | No | Filter by grantee platform public key hash |
| `source` | string | No | Filter by source: `platform` / `contract` |
| `page` | number | No | List page number, starting from 1, default 1 |
| `pageSize` | number | No | List page size, default 10, **minimum 1, maximum 10**; out-of-range values are rejected |

Matching is exact (equality on the given key fields, no fuzzy search). Batch exact query (`keys`) returns, per key, `revoked` (boolean — whether that revocation record exists) and `revocationRecord` (the record's original data), so a user or platform can confirm the existence and contents of several revocations in one call. When both `userId` and `authorizationId` are given directly, the query is exact for a single record with the same `revoked` / `revocationRecord` pair (`null` when absent). With any one or more key fields, it is a list query returning the current page of `revocationRecords` (original data) plus the total `count` and `totalPages` (and `page`, `pageSize`). Each record includes `source`, `revokedAt`, `authorizationExpiresAt`, `authorizationHash`, and `grantee`.

---

## Appendix A: Endpoint Route Summary

**Main endpoints (recommended)**:

| Route | Description | Authentication Level |
|-------|-------------|---------------------|
| `POST /api/challenge` | **Unified challenge interface** (all purposes) | Platform signature (+ Passkey ownership verification when not `register`) |
| `POST /api/passkey/register/complete` | Passkey registration - submit WebAuthn registration response | Platform signature |
| `POST /api/passkey/delete` | Passkey deletion | Platform signature + WebAuthn signature |
| `POST /api/passkey/list` | Passkey list query | Platform signature |
| `POST /api/wallet/create` | Wallet creation | Platform signature + WebAuthn signature |
| `POST /api/wallet/list` | Wallet list query | Platform signature |
| `POST /api/wallet/get` | Wallet detail query | Platform signature |
| `POST /api/wallet/delete` | Wallet deletion | Platform signature + WebAuthn signature |
| `POST /api/wallet/entry/delete` | Single logical wallet deletion | Platform signature + WebAuthn signature |
| `POST /api/auth/status` | Authorization status query | Platform signature |
| `POST /api/auth/revoke` | Authorization revocation (platform-forwarded) | Platform signature + user's P256 revocation signature |
| `POST /api/auth/revocation/query` | Local revocation record query | No authentication |
| `POST /api/tx/sign` | Transaction signing | Platform signature + authorization verification + WebAuthn signature |
| `POST /api/key/import/init` | Key import - initialize (private key/mnemonic) | Platform signature (+ WebAuthn signature for user-side import) |
| `POST /api/key/import/complete` | Key import - complete | Platform signature (+ WebAuthn signature for user-side import) |
| `POST /api/key/export/init` | Key export - initialize (export as-is) | Platform signature + WebAuthn signature |
| `POST /api/key/export/complete` | Key export - confirm deletion (irreversible) | Platform signature + WebAuthn signature |
| `POST /api/evidence/get` | Evidence query - single authorization record | Platform signature + grantee **or** WebAuthn signature |
| `POST /api/evidence/list` | Evidence query - authorization record list | Platform signature **or** WebAuthn signature |
| `POST /api/enclave/info` | Enclave info query | No authentication required |
| `POST /api/admin/userId/list` | Admin user list | Platform signature |

---

## Appendix B: Write Operation Flow (Requires WebAuthn Signature)

The following write operations require **two steps** (using `wallet_create` as an example):

**Step 1**: Call `/api/challenge` to get `rawChallenge` (pure random value)

```json
// payload
{
  "purpose": "wallet_create",
  "userId": "user-xxx",
  "credentialId": "cred-xxx"
}
// response data
{
  "challenge": "rawChallenge_base64url",
  "userId": "user-xxx",
  "expiresAt": "2026-04-06T06:00:00.000Z"
}
```

**Step 2**: The client constructs `userIntentJson`, computes `intentHash`, signs with Passkey, then calls the write operation endpoint

```
userIntentJson = JSON.stringify({ purpose, userId, chains, ... })
intentHash = SHA256(rawChallenge + userIntentJson)
webauthnSignature = Passkey.sign(intentHash)
```

```json
// payload (wallet/create example)
{
  "userId": "user-xxx",
  "credentialId": "cred-xxx",
  "rawChallenge": "rawChallenge_base64url",
  "userIntentJson": "{\\"purpose\\":\\"wallet_create\\",\\"userId\\":\\"user-xxx\\",\\"chains\\":[{\\"chainId\\":\\"1\\"}]}",
  "webauthnSignature": {
    "authenticatorData": "base64url_authenticator_data",
    "clientDataJSON": "base64url_client_data_json_with_intentHash",
    "signature": "base64url_der_signature"
  },
  "chains": [{ "chainId": "1" }]
}
```

> **Business Endpoint Verification Logic**:
> 1. Query the challenge record by `rawChallenge`; reject if it does not exist (replay protection)
> 2. Compute `intentHash = SHA256(rawChallenge + userIntentJson)`
> 3. Verify WebAuthn signature (`expectedChallenge = intentHash`)
> 4. Parse `userIntentJson` and compare fields one by one with actual business parameters (prevent platform parameter substitution)
> 5. Consume (delete) the challenge record

**Security Guarantees**:
- `intentHash = SHA256(rawChallenge + userIntentJson)` binds randomness (replay protection) and business semantics (parameter tamper protection) together
- The platform cannot substitute business parameters after the user signs, because any modification would cause intentHash mismatch
- `rawChallenge` ensures each challenge is unique, preventing replay attacks
- Parameters in `userIntentJson` must match actual business request parameters; the server compares field by field

---

## Appendix C: Elliptic Curve Usage Rules

| Scenario | Curve |
|----------|-------|
| Key exchange for import/export | Hybrid: prime256v1 (P-256) ECDH + ML-KEM-768, combined via HKDF-SHA256 |
| WebAuthn signature | P-256 (secp256r1) |
| Platform signature | secp256k1 |
| On-chain transaction signing | secp256k1 |

---

## Appendix D: Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `SGX_HTTP_PORT` | HTTP server listening port | `3000` |
| `CONTRACT_RPC_URL` | Blockchain RPC URL | - |
| `CONTRACT_CHAIN_ID` | Chain ID | - |
| `CONTRACT_ADDRESS` | WalletTrustContract address | - |
| `PLATFORM_WHITELIST` | Platform whitelist addresses (comma-separated) | - |
| `FREEZE_DURATION_SECONDS` | Account freeze duration (seconds); contract `runtimeParams.security.freezeDurationSeconds` takes precedence | `259200` (72 hours) |
| `RUNTIME_PARAMS` | Runtime parameters JSON (session TTL, etc.) | `{}` |
| `SYNC_NODES` | Sync node WSS addresses (comma-separated, optional) | - |

---

## Appendix E: Account Freeze Mechanism

### Trigger Conditions

When an existing account (userId exists) binds a Passkey via `/api/passkey/register/complete` Scenario A (no Passkey, purpose=register), and the account has at least one wallet (mnemonic wallet or raw private key wallet), the account is automatically frozen.

**Conditions that do not trigger freeze**:
- Brand-new user (userId does not exist)
- Existing account but no wallets
- Scenario B (existing Passkey, adding a new Passkey)

### Freeze Rules

> **Core Principle**: Freeze does not automatically lift. After the freeze period expires, a signed request must be made using the Passkey bound at freeze time; only after the request succeeds is the freeze permanently lifted. Otherwise, the account remains frozen.

**Freeze Duration Configuration** (highest priority first):

| Source | Config Path | Description |
|--------|------------|-------------|
| Smart contract | `runtimeParams.security.freezeDurationSeconds` | Contract config, highest priority |
| Environment variable | `FREEZE_DURATION_SECONDS` | Used when contract is not configured |
| Code default | - | 259200 seconds (72 hours) |

| Phase | Time Range | Behavior |
|-------|-----------|----------|
| Freeze period | Within configured duration after freeze starts (default 72 hours) | **All requests** for this userId are rejected (HTTP 403) |
| Unfreeze condition period | After freeze period expires | Only requests with `webauthnSignature` using the Passkey bound at freeze time (matching credentialId) are allowed; unsigned requests are still rejected |
| Unfreeze | After freeze period expires, a signed request using the bound Passkey succeeds | Permanently lifts the freeze; all endpoints return to normal |

**Detailed Rules After Freeze Period Expires**:

| Request Type | credentialId Match | webauthnSignature | Result |
|-------------|-------------------|-------------------|--------|
| Any | No match | - | Rejected (403) |
| Any | Match | None (e.g. `/api/challenge`, `/api/wallet/list`) | Rejected (403) |
| Any | Match | Present | Allowed; permanently lifts freeze after success |

### Exempt Endpoints

The following endpoints are not affected by account freeze and can be called normally even when the account is frozen:

| Endpoint | Description |
|----------|-------------|
| `/api/enclave/info` | Enclave info query (no authentication required) |
| `/api/admin/userId/list` | Admin user list (platform signature) |
| `/api/auth/revocation/query` | Local revocation record query (no authentication) |
| `/api/passkey/register/complete` | Passkey registration/recovery (freeze state handled inside the handler) |

### Freeze Response Format

Requests rejected during the freeze period return HTTP 403:

```json
{
  "error": "Account is frozen: new passkey bound to existing account with wallets, account suspended until 2026-04-11 12:00:00"
}
```

Requests without webauthnSignature after the freeze period return HTTP 403:

```json
{
  "error": "Account is frozen: passkey signature required to unfreeze account"
}
```

Requests with non-matching credentialId after the freeze period return HTTP 403:

```json
{
  "error": "Account is frozen: request must use the passkey that was bound during registration to unfreeze account"
}
```

### Registration Endpoint Freeze Response

When `/api/passkey/register/complete` triggers a freeze, the registration itself still succeeds (Passkey is bound), but the response includes freeze information:

```json
{
  "success": true,
  "userId": "user-xxx",
  "credentialId": "cred-xxx",
  "isFirstPasskey": true,
  "frozen": true,
  "freezeUntil": "2026-04-11 12:00:00"
}
```

### Security Design Rationale

This mechanism is designed to prevent the following attack scenario:

1. An attacker learns a user's userId
2. The user created an account through platform batch import (has wallets but no Passkey)
3. The attacker exploits Scenario A's "existing account Passkey binding" feature to bind their own Passkey
4. The attacker uses the bound Passkey to access the user's wallet assets

The freeze period (default 72 hours, configurable via contract or environment variable) provides a time window for the user and platform to discover the anomaly and take action. After the freeze period expires, only a signed request using the Passkey bound at freeze time can lift the freeze, ensuring that the Passkey holder's asset access rights are protected. The freeze does not automatically lift over time — a signed request must be actively made to verify Passkey ownership before the account can be restored.

### Frozen Account Passkey Replacement

When an account is in a frozen state, re-registering a Passkey via `purpose=register` is allowed. This mechanism provides a dispute buffer period for the true account owner (exception: if the new Passkey matches an Owner recovery entry in the contract, Scenario C applies instead — force replacement with the freeze cleared and the account back to normal, without the re-freeze logic of this section):

**Replacement Flow**:
1. Call `/api/challenge` (`purpose=register`) to get a challenge (frozen accounts allow this purpose)
2. Create a new Passkey
3. Call `/api/passkey/register/complete` to submit the registration

**Replacement Effects**:
- The old frozen Passkey is deleted
- The new Passkey is registered
- The freeze timer resets from the current moment (default 72 hours, configurable)
- The frozen credentialId is updated to the new Passkey's credentialId

**Design Purpose**: If the previous registration was fraudulent, the true account owner can re-register. Each re-registration extends the freeze period, providing more buffer time for dispute resolution rather than forcing an unlock after expiration.

**Limitations**:
- Frozen accounts are not allowed to use `purpose=register_passkey` (because the frozen Passkey's signature cannot be verified)
- After replacement, the account remains frozen; the new freeze period must expire before a signed request can lift the freeze
