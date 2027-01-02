/**
 * KeyLight Vault v2 — Canonical Binary AAD Builder
 *
 * Uses length-prefixed binary framing:
 *   LP(x) = uint32be(x.byteLength) || x
 * to avoid JSON.stringify() key-order and whitespace ambiguity.
 */

const textEncoder = new TextEncoder();

export const VAULT_FORMAT = "keylight-vault";
export const VAULT_VERSION = 2;
const MAX_UINT32 = 4294967295;

export function utf8(str) {
  return textEncoder.encode(String(str));
}

export function u32be(value) {
  if (!Number.isInteger(value) || value < 0 || value > MAX_UINT32) {
    throw new RangeError(`Expected uint32 integer, got ${value}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) {
    if (!(arr instanceof Uint8Array)) {
      throw new TypeError("concatBytes expects Uint8Array arguments");
    }
    total += arr.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.byteLength;
  }
  return out;
}

export function lp(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("lp expects Uint8Array");
  }
  return concatBytes(u32be(bytes.byteLength), bytes);
}

/**
 * Builds AAD_HEADER shared across password slot and vault entry AEAD contexts.
 * All binary fields must already be decoded to Uint8Array.
 */
export function buildHeaderAad({
  format = VAULT_FORMAT,
  version = VAULT_VERSION,
  vaultIdBytes,
  crypto,
  kdf,
  argon2SaltBytes,
  pbkdf2SaltBytes,
  hkdfSaltBytes,
  mlKem1024PublicKeyBytes,
  x448PublicKeyBytes,
}) {
  return concatBytes(
    lp(utf8(format)),
    u32be(version),
    lp(vaultIdBytes),
    lp(utf8(crypto.kdf)),
    lp(utf8(crypto.aead)),
    lp(utf8(crypto.kem)),
    u32be(kdf.argon2id.version),
    u32be(kdf.argon2id.memoryKiB),
    u32be(kdf.argon2id.iterations),
    u32be(kdf.argon2id.parallelism),
    u32be(kdf.argon2id.hashLen),
    lp(argon2SaltBytes),
    lp(utf8(kdf.pbkdf2.hash)),
    u32be(kdf.pbkdf2.iterations),
    u32be(kdf.pbkdf2.hashLen),
    lp(pbkdf2SaltBytes),
    lp(hkdfSaltBytes),
    lp(mlKem1024PublicKeyBytes),
    lp(x448PublicKeyBytes)
  );
}

/**
 * Builds a stable header AAD for hybrid-kem recovery slots.
 * Intentionally excludes mutable password KDF parameters and salts so that
 * changeMasterPasswordV2 does not invalidate existing recovery bundles.
 */
export function buildRecoveryHeaderAad({
  format = VAULT_FORMAT,
  version = VAULT_VERSION,
  vaultIdBytes,
  crypto,
  mlKem1024PublicKeyBytes,
  x448PublicKeyBytes,
}) {
  return concatBytes(
    lp(utf8(format)),
    u32be(version),
    lp(vaultIdBytes),
    lp(utf8(crypto.kdf)),
    lp(utf8(crypto.aead)),
    lp(utf8(crypto.kem)),
    lp(mlKem1024PublicKeyBytes),
    lp(x448PublicKeyBytes)
  );
}

export function buildPasswordSlotAad({ slotId, headerAad }) {
  return concatBytes(lp(utf8("slot:password")), lp(utf8(slotId)), headerAad);
}

export function buildHybridKemSlotAad({
  slotId,
  mlKem1024CiphertextBytes,
  x448EphemeralPublicKeyBytes,
  slotHkdfSaltBytes,
  recoveryHeaderAad,
}) {
  return concatBytes(
    lp(utf8("slot:hybrid-kem")),
    lp(utf8(slotId)),
    lp(mlKem1024CiphertextBytes),
    lp(x448EphemeralPublicKeyBytes),
    lp(slotHkdfSaltBytes),
    recoveryHeaderAad
  );
}

export function buildVaultAad({ updatedAt, headerAad }) {
  return concatBytes(lp(utf8("vault:entries")), lp(utf8(updatedAt)), headerAad);
}

export function buildHybridKemContext({
  mlKem1024CiphertextBytes,
  mlKem1024PublicKeyBytes,
  x448EphemeralPublicKeyBytes,
  x448PublicKeyBytes,
}) {
  return concatBytes(
    lp(mlKem1024CiphertextBytes),
    lp(mlKem1024PublicKeyBytes),
    lp(x448EphemeralPublicKeyBytes),
    lp(x448PublicKeyBytes)
  );
}
