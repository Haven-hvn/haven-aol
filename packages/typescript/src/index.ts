/** Haven-AOL — decrypt-side library for conditional token-gated access on DFINITY ICP. */

// ── v1 (unchanged — see Sprint 0 §"v1 must not change") ──────────────────────

// Types
export type {
  Chain,
  GateMetadata,
  GateRequest,
  GateResult,
  GateError,
  InsufficientBalanceError,
  DecryptOptions,
  GateRequestTypedData,
  BatchGateRequest,
  BatchKeyEntry,
  BatchGateResult,
  BatchGateRequestTypedData,
} from "./types.js";
export { VALID_CHAINS } from "./types.js";

// Functions
export { parseGateMetadata, parseGateMetadataAny } from "./metadata.js";
export { computeDerivationInput } from "./derivation.js";
export { createTransportKeyPair, recoverVetKey, ibeDecryptAesKey, decryptFile } from "./crypto.js";
export { requestDecryptionKey, requestDecryptionKeyV3, batchRequestDecryptionKey, batchRequestDecryptionKeyV3, fetchVerificationKey, fetchVerificationKeyV4, fetchAttestationPublicKey, getCurrentEpoch } from "./canister.js";
export { decryptGatedFileFee } from "./fee-decrypt.js";
export type { DecryptFeeOptions } from "./fee-decrypt.js";
export { buildGateRequestTypedData, buildBatchGateRequestTypedData, parseSignatureHex } from "./eip712.js";

// ── v3 (additive — see tasking/sprint-3-shared-sdks/02-typescript-sdk-v3.md) ─

export type { GateMetadataV3Json, GateRequestV3TypedData } from "./v3.js";
export {
  EPOCH_LENGTH_SECONDS,
  GATE_METADATA_VERSION_V3,
  EIP712_GATE_REQUEST_V3_TYPE_STRING,
  EIP712_GATE_REQUEST_V3_TYPEHASH,
  currentEpoch,
  computeDerivationInputV3,
  buildGateMetadataV3,
  gateMetadataV3ToJson,
  isGateMetadataV3,
  parseGateMetadataV3,
  buildGateRequestV3TypedData,
} from "./v3.js";

// ── FEE (FRC-0120) decrypt side ─────────────────────────────────────────
export type { FeeEnvelope, FeeRecipient, RangeSource } from "./fee.js";
export {
  ALG_STREAM,
  ALG_A256KW,
  TYP_FEE,
  DEFAULT_CHUNK_SIZE,
  MIN_CHUNK_SIZE,
  MAX_CHUNK_SIZE,
  TAG_LEN,
  BASE_NONCE_SIZE,
  isFeeBlob,
  parseEnvelope,
  decryptFee,
  decryptFeeWithCek,
  decryptRangeBytes,
  decryptRangeWithCek,
  decryptRange,
  decryptStream,
  BytesRangeSource,
} from "./fee.js";

export type { GateMetadataV4Json, GateRequestV4TypedData } from "./v4.js";
export {
  GATE_METADATA_VERSION_V4,
  EIP712_GATE_REQUEST_V4_TYPE_STRING,
  EIP712_GATE_REQUEST_V4_TYPEHASH,
  MARKET_CAP_CACHE_TTL_SECONDS,
  BOND_ADDRESSES,
  isBondAddress,
  computeDerivationInputV4,
  buildGateMetadataV4,
  gateMetadataV4ToJson,
  isGateMetadataV4,
  parseGateMetadataV4,
  buildGateRequestV4TypedData,
} from "./v4.js";

// ── Haven OS cross-site bridge (haven-os:v1) ──────────────────────────────────

export type {
  HavenOsBridgeConfig,
  HavenOsBridgeWalletInfo,
  HavenOsWelcomePayload,
  HavenOsGateKeyResult,
  HavenOsGateKeyQuery,
  HavenOsUnlockGateParams,
  HavenOsBridgeRequest,
  HavenOsBridgeResponse,
  HavenOsBridgeHello,
  HavenOsBridgeWelcome,
  HavenOsBridgeEvent,
  HavenOsBridgeMessage,
  BridgeEip1193Provider,
  HavenOsBridgeClient,
} from "./os-bridge.js";
export {
  HAVEN_OS_BRIDGE_CHANNEL,
  isTrustedHavenOsOrigin,
  getHavenOsBridge,
  registerHavenOsBridge,
} from "./os-bridge.js";
