/**
 * End-to-end orchestrated FEE decryption flow for Haven-AOL.
 *
 * Mirrors `decryptGatedFile` (decrypt.ts) but targets the FEE wire format
 * (FRC-0120) produced by haven-cli >= 7ac8859. Supports both gate modes:
 *
 *   - v1 (per-CID): KEK bound to a single CID.
 *   - v3 (per-epoch): KEK bound to (chain, token, threshold, epoch).
 *
 * The caller provides the pre-fetched encrypted FEE blob bytes; IPFS/Filecoin
 * fetching is the caller's responsibility. Range decryption is supported via
 * `rangeOffset` / `rangeLength` (both must be supplied together).
 */

import { HttpAgent, AnonymousIdentity } from "@icp-sdk/core/agent";
import { DecryptOptions } from "./types.js";
import { parseGateMetadataAny } from "./metadata.js";
import { GateMetadataV3Json, isGateMetadataV3, computeDerivationInputV3 } from "./v3.js";
import { HavenAolError } from "./decrypt.js";
import { createTransportKeyPair, recoverVetKey, ibeDecryptAesKey } from "./crypto.js";
import { requestDecryptionKey, requestDecryptionKeyV3 } from "./canister.js";
import { computeDerivationInput } from "./derivation.js";
import { decryptFee, decryptRangeBytes } from "./fee.js";

export interface DecryptFeeOptions extends DecryptOptions {
  /** If both supplied, decrypt only that plaintext byte range. */
  rangeOffset?: number;
  rangeLength?: number;
}

/**
 * Decrypt a FEE-encrypted gated file end-to-end.
 *
 * Returns the full plaintext (or the requested range) as Uint8Array.
 */
export async function decryptGatedFileFee(
  options: DecryptFeeOptions,
): Promise<Uint8Array> {
  const {
    gateMetadataJson,
    evmAddress,
    encryptedFileBytes,
    canisterId,
    host,
    fetchRootKey,
    rangeOffset,
    rangeLength,
  } = options;

  if ((rangeOffset === undefined) !== (rangeLength === undefined)) {
    throw new Error("--offset and --length must be supplied together");
  }

  // 1. Parse gate metadata (v1 or v3).
  const parsed = parseGateMetadataAny(gateMetadataJson);
  if (!parsed) {
    throw new Error("Invalid or unsupported gate metadata");
  }
  const isV3 = isGateMetadataV3(parsed);

  const chain = parsed.chain;
  const tokenAddress = parsed.tokenAddress;
  const threshold = isV3 ? BigInt(parsed.threshold) : parsed.threshold;
  const encryptedAesKey = parsed.encryptedAesKey;

  // 2. Compute derivation input.
  let derivationInput: Uint8Array;
  if (isV3) {
    derivationInput = await computeDerivationInputV3(
      chain,
      tokenAddress,
      threshold,
      parsed.epoch,
    );
  } else {
    derivationInput = await computeDerivationInput(chain, tokenAddress, threshold, parsed.cid);
  }

  // 3. Create anonymous agent (canister checks EVM balance, not ICP identity).
  const agent = await HttpAgent.create({ host, identity: new AnonymousIdentity() });
  if (fetchRootKey) await agent.fetchRootKey();

  // 4. Ephemeral transport key pair.
  const { secretKey, publicKey } = createTransportKeyPair();

  // 5. Call canister.
  const nonce = options.nonce;
  const signature = options.signature;
  const eip712ChainId = options.eip712ChainId;
  const eip712VerifyingContract = options.eip712VerifyingContract;

  let result;
  if (isV3) {
    result = await requestDecryptionKeyV3(agent, canisterId, {
      chain,
      tokenAddress,
      threshold,
      epoch: BigInt(parsed.epoch),
      evmAddress,
      transportPublicKey: publicKey,
      nonce,
      signature,
      eip712ChainId,
      eip712VerifyingContract,
    });
  } else {
    result = await requestDecryptionKey(agent, canisterId, {
      chain,
      tokenAddress,
      threshold,
      cid: parsed.cid,
      evmAddress,
      transportPublicKey: publicKey,
      nonce,
      signature,
      eip712ChainId,
      eip712VerifyingContract,
    });
  }

  if ("err" in result) {
    throw new HavenAolError(result.err);
  }

  // 6. Recover VetKD key + IBE-decrypt the KEK.
  const { encryptedKey, verificationKey } = result.ok;
  const vetKey = recoverVetKey(encryptedKey, secretKey, verificationKey, derivationInput);
  const kek = ibeDecryptAesKey(encryptedAesKey, vetKey);

  // 7. Decrypt FEE blob (full or range).
  if (rangeOffset !== undefined && rangeLength !== undefined) {
    return decryptRangeBytes(encryptedFileBytes, kek, rangeOffset, rangeLength);
  }
  return decryptFee(encryptedFileBytes, kek);
}
