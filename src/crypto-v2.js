/**
 * KeyLight Vault v2 — Hybrid Post-Quantum Cryptographic Core
 *
 * KDF:      Argon2id (hash-wasm) + PBKDF2-HMAC-SHA-512 (Web Crypto) -> HKDF-SHA-512
 * AEAD:     XChaCha20-Poly1305 (inner, @noble/ciphers) -> AES-256-GCM (outer, Web Crypto)
 * KEM:      ML-KEM-1024 (@noble/post-quantum) + X448 (@noble/curves) -> HKDF-SHA-512
 * Envelope: DEK (64B random) separated from KEK keySlots (password / hybrid-kem)
 */

import { argon2id } from "hash-wasm";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { x448 } from "@noble/curves/ed448.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  VAULT_FORMAT,
  VAULT_VERSION,
  utf8,
  concatBytes,
  buildHeaderAad,
  buildRecoveryHeaderAad,
  buildPasswordSlotAad,
  buildHybridKemSlotAad,
  buildVaultAad,
  buildHybridKemContext,
} from "./aad.js";

const textDecoder = new TextDecoder();

export const STORAGE_KEY_V1 = "keylight_vault_v1";
export const STORAGE_KEY_V1_BACKUP = "keylight_vault_v1_backup";
export const STORAGE_KEY_V2 = "keylight_vault_v2";

export const CRYPTO_SUITE = Object.freeze({
  kdf: "argon2id+pbkdf2-sha512+hkdf-sha512",
  aead: "xchacha20-poly1305+aes-256-gcm",
  kem: "ml-kem-1024+x448+hkdf-sha512",
});

export const DEFAULT_KDF_CONFIG = Object.freeze({
  argon2id: Object.freeze({
    version: 19,
    memoryKiB: 65536, // 64 MiB (safe ceiling for mobile Safari)
    iterations: 3,
    parallelism: 1,
    hashLen: 64,
  }),
  pbkdf2: Object.freeze({
    hash: "SHA-512",
    iterations: 600000,
    hashLen: 64,
  }),
});

export const MIN_MASTER_PASSWORD_LENGTH = 12;

export function hasWebCrypto() {
  return Boolean(globalThis.crypto && globalThis.crypto.subtle);
}

export function randomBytes(length) {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function zeroize(...buffers) {
  for (const buf of buffers) {
    if (buf instanceof Uint8Array) {
      buf.fill(0);
    }
  }
}

export function isAllZero(bytes) {
  let acc = 0;
  for (const byte of bytes) {
    acc |= byte;
  }
  return acc === 0;
}

export function bytesToBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(input) {
  if (typeof input !== "string" || input.length === 0) {
    throw new Error("Invalid base64url input");
  }
  let base64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = base64.length % 4;
  if (pad === 2) base64 += "==";
  else if (pad === 3) base64 += "=";
  else if (pad === 1) throw new Error("Invalid base64url length");

  const binary = atob(base64);
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

function normalizePassword(password) {
  if (typeof password !== "string") {
    throw new TypeError("Master password must be a string");
  }
  return password.normalize("NFKC");
}

function resolveKdfOptions(options = {}) {
  const a = options.argon2id ?? {};
  const p = options.pbkdf2 ?? {};
  return {
    argon2id: {
      version: 19,
      memoryKiB: a.memoryKiB ?? DEFAULT_KDF_CONFIG.argon2id.memoryKiB,
      iterations: a.iterations ?? DEFAULT_KDF_CONFIG.argon2id.iterations,
      parallelism: a.parallelism ?? DEFAULT_KDF_CONFIG.argon2id.parallelism,
      hashLen: 64,
    },
    pbkdf2: {
      hash: "SHA-512",
      iterations: p.iterations ?? DEFAULT_KDF_CONFIG.pbkdf2.iterations,
      hashLen: 64,
    },
  };
}

function assertIdentityPrivate(identityPrivate) {
  if (
    !identityPrivate ||
    typeof identityPrivate.mlKem1024SecretKey !== "string" ||
    identityPrivate.mlKem1024SecretKey.length === 0 ||
    typeof identityPrivate.x448SecretKey !== "string" ||
    identityPrivate.x448SecretKey.length === 0
  ) {
    throw new Error("Missing identityPrivate keys");
  }
}

/**
 * RFC 5869 HKDF-SHA-512 Extract & Expand via Web Crypto HMAC-SHA-512.
 */
async function hkdfExtractSha512(saltBytes, ikmBytes) {
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    saltBytes,
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"]
  );
  const prk = await crypto.subtle.sign("HMAC", hmacKey, ikmBytes);
  return new Uint8Array(prk);
}

async function hkdfExpandDirectSha512(prkBytes, infoBytes, length) {
  const hashLen = 64;
  if (length <= 0 || length > 255 * hashLen) {
    throw new RangeError(`Invalid HKDF-Expand length: ${length}`);
  }
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    prkBytes,
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"]
  );
  const blocks = Math.ceil(length / hashLen);
  const okm = new Uint8Array(blocks * hashLen);
  let prev = new Uint8Array(0);
  for (let i = 1; i <= blocks; i += 1) {
    const input = concatBytes(prev, infoBytes, new Uint8Array([i]));
    const block = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, input));
    okm.set(block, (i - 1) * hashLen);
    prev = block;
  }
  return okm.slice(0, length);
}

/**
 * Hybrid KDF: Argon2id + PBKDF2-HMAC-SHA-512 -> HKDF-SHA-512
 */
export async function derivePasswordKek(masterPassword, kdfSpec) {
  const normalized = normalizePassword(masterPassword);
  const passwordBytes = utf8(normalized);
  const argonSalt = base64UrlToBytes(kdfSpec.argon2id.salt);
  const pbkdf2Salt = base64UrlToBytes(kdfSpec.pbkdf2.salt);
  const hkdfSalt = base64UrlToBytes(kdfSpec.hkdfSalt);

  let argonOut = null;
  let pbkdf2KeyMaterial = null;
  let pbkdf2Out = null;
  let ikm = null;
  let prk = null;
  try {
    argonOut = await argon2id({
      password: normalized,
      salt: argonSalt,
      memorySize: kdfSpec.argon2id.memoryKiB,
      iterations: kdfSpec.argon2id.iterations,
      parallelism: kdfSpec.argon2id.parallelism,
      hashLength: kdfSpec.argon2id.hashLen,
      outputType: "binary",
    });

    pbkdf2KeyMaterial = await crypto.subtle.importKey(
      "raw",
      passwordBytes,
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    pbkdf2Out = new Uint8Array(
      await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          salt: pbkdf2Salt,
          iterations: kdfSpec.pbkdf2.iterations,
          hash: "SHA-512",
        },
        pbkdf2KeyMaterial,
        kdfSpec.pbkdf2.hashLen * 8
      )
    );

    ikm = concatBytes(argonOut, pbkdf2Out);
    prk = await hkdfExtractSha512(hkdfSalt, ikm);

    const keyXChaCha = await hkdfExpandDirectSha512(
      prk,
      utf8("keylight/v2/kek/pw/xchacha20poly1305"),
      32
    );
    const keyAes = await hkdfExpandDirectSha512(
      prk,
      utf8("keylight/v2/kek/pw/aes256gcm"),
      32
    );
    return { keyXChaCha, keyAes };
  } finally {
    zeroize(passwordBytes, argonOut, pbkdf2Out, ikm, prk);
  }
}

export function generateIdentityKeyPair() {
  const pq = ml_kem1024.keygen();
  const classic = x448.keygen();
  return {
    identity: {
      mlKem1024PublicKey: bytesToBase64Url(pq.publicKey),
      x448PublicKey: bytesToBase64Url(classic.publicKey),
    },
    identityPrivate: {
      mlKem1024SecretKey: bytesToBase64Url(pq.secretKey),
      x448SecretKey: bytesToBase64Url(classic.secretKey),
    },
  };
}

export async function encapsulateHybridKem(identity, slotHkdfSaltBytes) {
  const pkPq = base64UrlToBytes(identity.mlKem1024PublicKey);
  const pkCl = base64UrlToBytes(identity.x448PublicKey);

  const { cipherText: ctPq, sharedSecret: ssPq } = ml_kem1024.encapsulate(pkPq);
  const ephemeral = x448.keygen();
  const ssCl = x448.getSharedSecret(ephemeral.secretKey, pkCl);

  if (isAllZero(ssCl)) {
    zeroize(ephemeral.secretKey, ssPq, ssCl);
    throw new Error("X448 shared secret rejected (all-zero output)");
  }

  let kemIkm = null;
  let prk = null;
  try {
    kemIkm = concatBytes(ssPq, ssCl);
    const kemContext = buildHybridKemContext({
      mlKem1024CiphertextBytes: ctPq,
      mlKem1024PublicKeyBytes: pkPq,
      x448EphemeralPublicKeyBytes: ephemeral.publicKey,
      x448PublicKeyBytes: pkCl,
    });
    prk = await hkdfExtractSha512(slotHkdfSaltBytes, kemIkm);
    const keyXChaCha = await hkdfExpandDirectSha512(
      prk,
      concatBytes(utf8("keylight/v2/kek/kem/xchacha20poly1305"), kemContext),
      32
    );
    const keyAes = await hkdfExpandDirectSha512(
      prk,
      concatBytes(utf8("keylight/v2/kek/kem/aes256gcm"), kemContext),
      32
    );
    return {
      mlKem1024CiphertextBytes: ctPq,
      x448EphemeralPublicKeyBytes: ephemeral.publicKey,
      keyXChaCha,
      keyAes,
    };
  } finally {
    zeroize(ephemeral.secretKey, ssPq, ssCl, kemIkm, prk);
  }
}

export async function decapsulateHybridKem(slot, identity, identityPrivate) {
  const pkPq = base64UrlToBytes(identity.mlKem1024PublicKey);
  const skPq = base64UrlToBytes(identityPrivate.mlKem1024SecretKey);
  const pkCl = base64UrlToBytes(identity.x448PublicKey);
  const skCl = base64UrlToBytes(identityPrivate.x448SecretKey);
  const ctPq = base64UrlToBytes(slot.mlKem1024Ciphertext);
  const epkCl = base64UrlToBytes(slot.x448EphemeralPublicKey);
  const slotHkdfSaltBytes = base64UrlToBytes(slot.hkdfSalt);

  let ssPq = null;
  let ssCl = null;
  let kemIkm = null;
  let prk = null;
  try {
    ssPq = ml_kem1024.decapsulate(ctPq, skPq);
    ssCl = x448.getSharedSecret(skCl, epkCl);
    if (isAllZero(ssCl)) {
      throw new Error("X448 shared secret rejected (all-zero output)");
    }
    kemIkm = concatBytes(ssPq, ssCl);
    const kemContext = buildHybridKemContext({
      mlKem1024CiphertextBytes: ctPq,
      mlKem1024PublicKeyBytes: pkPq,
      x448EphemeralPublicKeyBytes: epkCl,
      x448PublicKeyBytes: pkCl,
    });
    prk = await hkdfExtractSha512(slotHkdfSaltBytes, kemIkm);
    const keyXChaCha = await hkdfExpandDirectSha512(
      prk,
      concatBytes(utf8("keylight/v2/kek/kem/xchacha20poly1305"), kemContext),
      32
    );
    const keyAes = await hkdfExpandDirectSha512(
      prk,
      concatBytes(utf8("keylight/v2/kek/kem/aes256gcm"), kemContext),
      32
    );
    return { keyXChaCha, keyAes };
  } finally {
    zeroize(skPq, skCl, ssPq, ssCl, kemIkm, prk);
  }
}

export async function deriveDekKeys(dekBytes, vaultIdBytes) {
  let prk = null;
  try {
    prk = await hkdfExtractSha512(vaultIdBytes, dekBytes);
    const keyXChaCha = await hkdfExpandDirectSha512(
      prk,
      utf8("keylight/v2/dek/xchacha20poly1305"),
      32
    );
    const keyAes = await hkdfExpandDirectSha512(
      prk,
      utf8("keylight/v2/dek/aes256gcm"),
      32
    );
    return { keyXChaCha, keyAes };
  } finally {
    zeroize(prk);
  }
}

/**
 * Cascade AEAD: inner XChaCha20-Poly1305 -> outer AES-256-GCM
 */
export async function cascadeEncrypt(plaintext, keyXChaCha, keyAes, nonceXChaCha, ivAes, aad) {
  const innerCipher = xchacha20poly1305(keyXChaCha, nonceXChaCha, aad);
  const ctInner = innerCipher.encrypt(plaintext);
  const aesKey = await crypto.subtle.importKey("raw", keyAes, "AES-GCM", false, [
    "encrypt",
  ]);
  const ctOuter = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: ivAes, additionalData: aad },
      aesKey,
      ctInner
    )
  );
  return ctOuter;
}

export async function cascadeDecrypt(ciphertextOuter, keyXChaCha, keyAes, nonceXChaCha, ivAes, aad) {
  const aesKey = await crypto.subtle.importKey("raw", keyAes, "AES-GCM", false, [
    "decrypt",
  ]);
  const ctInner = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: ivAes, additionalData: aad },
      aesKey,
      ciphertextOuter
    )
  );
  const innerCipher = xchacha20poly1305(keyXChaCha, nonceXChaCha, aad);
  return innerCipher.decrypt(ctInner);
}

function headerAadFromRecord(record) {
  return buildHeaderAad({
    format: record.format,
    version: record.version,
    vaultIdBytes: base64UrlToBytes(record.vaultId),
    crypto: record.crypto,
    kdf: record.kdf,
    argon2SaltBytes: base64UrlToBytes(record.kdf.argon2id.salt),
    pbkdf2SaltBytes: base64UrlToBytes(record.kdf.pbkdf2.salt),
    hkdfSaltBytes: base64UrlToBytes(record.kdf.hkdfSalt),
    mlKem1024PublicKeyBytes: base64UrlToBytes(record.identity.mlKem1024PublicKey),
    x448PublicKeyBytes: base64UrlToBytes(record.identity.x448PublicKey),
  });
}

function recoveryHeaderAadFromRecord(record) {
  return buildRecoveryHeaderAad({
    format: record.format,
    version: record.version,
    vaultIdBytes: base64UrlToBytes(record.vaultId),
    crypto: record.crypto,
    mlKem1024PublicKeyBytes: base64UrlToBytes(record.identity.mlKem1024PublicKey),
    x448PublicKeyBytes: base64UrlToBytes(record.identity.x448PublicKey),
  });
}

export function validateVaultV2Structure(record) {
  if (!record || typeof record !== "object") return false;
  if (record.format !== VAULT_FORMAT || record.version !== VAULT_VERSION) return false;
  if (!record.vaultId || !record.createdAt || !record.updatedAt) return false;
  if (
    !record.crypto ||
    record.crypto.kdf !== CRYPTO_SUITE.kdf ||
    record.crypto.aead !== CRYPTO_SUITE.aead ||
    record.crypto.kem !== CRYPTO_SUITE.kem
  ) {
    return false;
  }
  if (!record.kdf?.argon2id?.salt || !record.kdf?.pbkdf2?.salt || !record.kdf?.hkdfSalt) {
    return false;
  }
  if (!record.identity?.mlKem1024PublicKey || !record.identity?.x448PublicKey) {
    return false;
  }
  if (!Array.isArray(record.keySlots) || record.keySlots.length === 0) return false;
  if (!record.vault?.nonceXChaCha || !record.vault?.ivAesGcm || !record.vault?.ciphertext) {
    return false;
  }
  return true;
}

export async function createVaultV2(masterPassword, entries = [], options = {}) {
  const now = new Date().toISOString();
  const kdfOpts = resolveKdfOptions(options.kdf);
  const vaultIdBytes = randomBytes(16);
  const dekBytes = randomBytes(64);
  const { identity, identityPrivate } = generateIdentityKeyPair();

  const kdf = {
    argon2id: {
      ...kdfOpts.argon2id,
      salt: bytesToBase64Url(randomBytes(32)),
    },
    pbkdf2: {
      ...kdfOpts.pbkdf2,
      salt: bytesToBase64Url(randomBytes(32)),
    },
    hkdfSalt: bytesToBase64Url(randomBytes(32)),
  };

  const record = {
    format: VAULT_FORMAT,
    version: VAULT_VERSION,
    vaultId: bytesToBase64Url(vaultIdBytes),
    createdAt: now,
    updatedAt: now,
    crypto: { ...CRYPTO_SUITE },
    kdf,
    identity,
    keySlots: [],
    vault: null,
  };

  const headerAad = headerAadFromRecord(record);

  const pwSlotId = "pw-default";
  const pwAad = buildPasswordSlotAad({ slotId: pwSlotId, headerAad });
  const pwNonce = randomBytes(24);
  const pwIv = randomBytes(12);
  const wrappedPayloadBytes = utf8(
    JSON.stringify({
      dek: bytesToBase64Url(dekBytes),
      identityPrivate,
    })
  );

  const kekPw = await derivePasswordKek(masterPassword, record.kdf);
  try {
    const pwCt = await cascadeEncrypt(
      wrappedPayloadBytes,
      kekPw.keyXChaCha,
      kekPw.keyAes,
      pwNonce,
      pwIv,
      pwAad
    );
    record.keySlots.push({
      slotId: pwSlotId,
      type: "password",
      nonceXChaCha: bytesToBase64Url(pwNonce),
      ivAesGcm: bytesToBase64Url(pwIv),
      ciphertext: bytesToBase64Url(pwCt),
    });
  } finally {
    zeroize(kekPw.keyXChaCha, kekPw.keyAes, wrappedPayloadBytes);
  }

  const dekKeys = await deriveDekKeys(dekBytes, vaultIdBytes);
  const entriesBytes = utf8(JSON.stringify(entries));
  try {
    const vaultNonce = randomBytes(24);
    const vaultIv = randomBytes(12);
    const vaultAad = buildVaultAad({ updatedAt: now, headerAad });
    const vaultCt = await cascadeEncrypt(
      entriesBytes,
      dekKeys.keyXChaCha,
      dekKeys.keyAes,
      vaultNonce,
      vaultIv,
      vaultAad
    );
    record.vault = {
      nonceXChaCha: bytesToBase64Url(vaultNonce),
      ivAesGcm: bytesToBase64Url(vaultIv),
      ciphertext: bytesToBase64Url(vaultCt),
    };
  } finally {
    zeroize(dekKeys.keyXChaCha, dekKeys.keyAes, entriesBytes);
  }

  return { record, dekBytes, identityPrivate };
}

export async function unlockVaultV2(record, masterPassword) {
  if (!validateVaultV2Structure(record)) {
    throw new Error("Invalid KeyLight v2 vault structure");
  }
  const pwSlot = record.keySlots.find((s) => s.type === "password");
  if (!pwSlot) {
    throw new Error("No password key slot found in vault");
  }

  const headerAad = headerAadFromRecord(record);
  const pwAad = buildPasswordSlotAad({ slotId: pwSlot.slotId, headerAad });
  const kekPw = await derivePasswordKek(masterPassword, record.kdf);

  let wrappedBytes = null;
  let dekBytes = null;
  let dekKeys = null;
  let entriesBytes = null;
  try {
    wrappedBytes = await cascadeDecrypt(
      base64UrlToBytes(pwSlot.ciphertext),
      kekPw.keyXChaCha,
      kekPw.keyAes,
      base64UrlToBytes(pwSlot.nonceXChaCha),
      base64UrlToBytes(pwSlot.ivAesGcm),
      pwAad
    );
    const wrapped = JSON.parse(textDecoder.decode(wrappedBytes));
    dekBytes = base64UrlToBytes(wrapped.dek);
    const vaultIdBytes = base64UrlToBytes(record.vaultId);
    dekKeys = await deriveDekKeys(dekBytes, vaultIdBytes);

    const vaultAad = buildVaultAad({ updatedAt: record.updatedAt, headerAad });
    entriesBytes = await cascadeDecrypt(
      base64UrlToBytes(record.vault.ciphertext),
      dekKeys.keyXChaCha,
      dekKeys.keyAes,
      base64UrlToBytes(record.vault.nonceXChaCha),
      base64UrlToBytes(record.vault.ivAesGcm),
      vaultAad
    );
    const entries = JSON.parse(textDecoder.decode(entriesBytes));
    if (!Array.isArray(entries)) {
      throw new Error("Decrypted vault entries payload is not an array");
    }
    return {
      entries,
      dekBytes,
      identityPrivate: wrapped.identityPrivate,
    };
  } finally {
    zeroize(kekPw.keyXChaCha, kekPw.keyAes, wrappedBytes, dekKeys?.keyXChaCha, dekKeys?.keyAes, entriesBytes);
  }
}

export async function updateVaultEntriesV2(record, dekBytes, entries) {
  const updatedAt = new Date().toISOString();
  const nextRecord = { ...record, updatedAt };
  const headerAad = headerAadFromRecord(nextRecord);
  const vaultAad = buildVaultAad({ updatedAt, headerAad });
  const vaultIdBytes = base64UrlToBytes(nextRecord.vaultId);
  const dekKeys = await deriveDekKeys(dekBytes, vaultIdBytes);
  const entriesBytes = utf8(JSON.stringify(entries));
  try {
    const vaultNonce = randomBytes(24);
    const vaultIv = randomBytes(12);
    const vaultCt = await cascadeEncrypt(
      entriesBytes,
      dekKeys.keyXChaCha,
      dekKeys.keyAes,
      vaultNonce,
      vaultIv,
      vaultAad
    );
    nextRecord.vault = {
      nonceXChaCha: bytesToBase64Url(vaultNonce),
      ivAesGcm: bytesToBase64Url(vaultIv),
      ciphertext: bytesToBase64Url(vaultCt),
    };
    return nextRecord;
  } finally {
    zeroize(dekKeys.keyXChaCha, dekKeys.keyAes, entriesBytes);
  }
}

export async function changeMasterPasswordV2(
  record,
  dekBytes,
  identityPrivate,
  newMasterPassword,
  options = {}
) {
  assertIdentityPrivate(identityPrivate);

  const kdfOpts = resolveKdfOptions(options.kdf);
  const newKdf = {
    argon2id: {
      ...kdfOpts.argon2id,
      salt: bytesToBase64Url(randomBytes(32)),
    },
    pbkdf2: {
      ...kdfOpts.pbkdf2,
      salt: bytesToBase64Url(randomBytes(32)),
    },
    hkdfSalt: bytesToBase64Url(randomBytes(32)),
  };

  const updatedAt = new Date().toISOString();
  const nextRecord = {
    ...record,
    updatedAt,
    kdf: newKdf,
    keySlots: record.keySlots.filter((s) => s.type !== "password"),
  };

  const oldHeaderAad = headerAadFromRecord(record);
  const oldVaultAad = buildVaultAad({ updatedAt: record.updatedAt, headerAad: oldHeaderAad });
  const vaultIdBytes = base64UrlToBytes(record.vaultId);
  const dekKeys = await deriveDekKeys(dekBytes, vaultIdBytes);

  let entriesBytes = null;
  let wrappedPayloadBytes = null;
  let kekPw = null;
  try {
    entriesBytes = await cascadeDecrypt(
      base64UrlToBytes(record.vault.ciphertext),
      dekKeys.keyXChaCha,
      dekKeys.keyAes,
      base64UrlToBytes(record.vault.nonceXChaCha),
      base64UrlToBytes(record.vault.ivAesGcm),
      oldVaultAad
    );

    const newHeaderAad = headerAadFromRecord(nextRecord);
    const pwSlotId = "pw-default";
    const pwAad = buildPasswordSlotAad({ slotId: pwSlotId, headerAad: newHeaderAad });
    const pwNonce = randomBytes(24);
    const pwIv = randomBytes(12);
    wrappedPayloadBytes = utf8(
      JSON.stringify({
        dek: bytesToBase64Url(dekBytes),
        identityPrivate,
      })
    );
    kekPw = await derivePasswordKek(newMasterPassword, newKdf);
    const pwCt = await cascadeEncrypt(
      wrappedPayloadBytes,
      kekPw.keyXChaCha,
      kekPw.keyAes,
      pwNonce,
      pwIv,
      pwAad
    );
    nextRecord.keySlots.unshift({
      slotId: pwSlotId,
      type: "password",
      nonceXChaCha: bytesToBase64Url(pwNonce),
      ivAesGcm: bytesToBase64Url(pwIv),
      ciphertext: bytesToBase64Url(pwCt),
    });

    const newVaultNonce = randomBytes(24);
    const newVaultIv = randomBytes(12);
    const newVaultAad = buildVaultAad({ updatedAt, headerAad: newHeaderAad });
    const newVaultCt = await cascadeEncrypt(
      entriesBytes,
      dekKeys.keyXChaCha,
      dekKeys.keyAes,
      newVaultNonce,
      newVaultIv,
      newVaultAad
    );
    nextRecord.vault = {
      nonceXChaCha: bytesToBase64Url(newVaultNonce),
      ivAesGcm: bytesToBase64Url(newVaultIv),
      ciphertext: bytesToBase64Url(newVaultCt),
    };
    return nextRecord;
  } finally {
    zeroize(
      dekKeys.keyXChaCha,
      dekKeys.keyAes,
      entriesBytes,
      wrappedPayloadBytes,
      kekPw?.keyXChaCha,
      kekPw?.keyAes
    );
  }
}

export async function addHybridKemRecoverySlotV2(
  record,
  dekBytes,
  identityPrivate,
  slotId = "kem-recovery-01"
) {
  assertIdentityPrivate(identityPrivate);

  const existingSlot = record.keySlots.find((s) => s.slotId === slotId);
  if (existingSlot && existingSlot.type === "password") {
    throw new Error(`slotId "${slotId}" conflicts with an existing password slot`);
  }

  const { identity: recoveryPublic, identityPrivate: recoveryPrivate } =
    generateIdentityKeyPair();
  const slotHkdfSaltBytes = randomBytes(32);
  const encap = await encapsulateHybridKem(recoveryPublic, slotHkdfSaltBytes);

  const recoveryHeaderAad = recoveryHeaderAadFromRecord(record);
  const slotAad = buildHybridKemSlotAad({
    slotId,
    mlKem1024CiphertextBytes: encap.mlKem1024CiphertextBytes,
    x448EphemeralPublicKeyBytes: encap.x448EphemeralPublicKeyBytes,
    slotHkdfSaltBytes,
    recoveryHeaderAad,
  });

  const nonce = randomBytes(24);
  const iv = randomBytes(12);
  const wrappedPayloadBytes = utf8(
    JSON.stringify({
      dek: bytesToBase64Url(dekBytes),
      identityPrivate,
    })
  );
  try {
    const ct = await cascadeEncrypt(
      wrappedPayloadBytes,
      encap.keyXChaCha,
      encap.keyAes,
      nonce,
      iv,
      slotAad
    );
    const nextRecord = {
      ...record,
      keySlots: [
        ...record.keySlots.filter((s) => s.type === "password" || s.slotId !== slotId),
        {
          slotId,
          type: "hybrid-kem",
          mlKem1024Ciphertext: bytesToBase64Url(encap.mlKem1024CiphertextBytes),
          x448EphemeralPublicKey: bytesToBase64Url(encap.x448EphemeralPublicKeyBytes),
          hkdfSalt: bytesToBase64Url(slotHkdfSaltBytes),
          nonceXChaCha: bytesToBase64Url(nonce),
          ivAesGcm: bytesToBase64Url(iv),
          ciphertext: bytesToBase64Url(ct),
        },
      ],
    };
    return {
      record: nextRecord,
      recoveryKeyBundle: {
        slotId,
        vaultId: record.vaultId,
        identity: recoveryPublic,
        identityPrivate: recoveryPrivate,
      },
    };
  } finally {
    zeroize(encap.keyXChaCha, encap.keyAes, wrappedPayloadBytes);
  }
}

export async function unlockVaultWithRecoveryKeyV2(record, recoveryKeyBundle) {
  const slot = record.keySlots.find(
    (s) => s.type === "hybrid-kem" && s.slotId === recoveryKeyBundle.slotId
  );
  if (!slot) {
    throw new Error(`Recovery slot not found: ${recoveryKeyBundle.slotId}`);
  }
  const kek = await decapsulateHybridKem(
    slot,
    recoveryKeyBundle.identity,
    recoveryKeyBundle.identityPrivate
  );
  const recoveryHeaderAad = recoveryHeaderAadFromRecord(record);
  const slotAad = buildHybridKemSlotAad({
    slotId: slot.slotId,
    mlKem1024CiphertextBytes: base64UrlToBytes(slot.mlKem1024Ciphertext),
    x448EphemeralPublicKeyBytes: base64UrlToBytes(slot.x448EphemeralPublicKey),
    slotHkdfSaltBytes: base64UrlToBytes(slot.hkdfSalt),
    recoveryHeaderAad,
  });

  let wrappedBytes = null;
  let dekBytes = null;
  let dekKeys = null;
  let entriesBytes = null;
  try {
    wrappedBytes = await cascadeDecrypt(
      base64UrlToBytes(slot.ciphertext),
      kek.keyXChaCha,
      kek.keyAes,
      base64UrlToBytes(slot.nonceXChaCha),
      base64UrlToBytes(slot.ivAesGcm),
      slotAad
    );
    const wrapped = JSON.parse(textDecoder.decode(wrappedBytes));
    dekBytes = base64UrlToBytes(wrapped.dek);
    const identityPrivate = wrapped.identityPrivate;
    assertIdentityPrivate(identityPrivate);

    const vaultIdBytes = base64UrlToBytes(record.vaultId);
    dekKeys = await deriveDekKeys(dekBytes, vaultIdBytes);
    const headerAad = headerAadFromRecord(record);
    const vaultAad = buildVaultAad({ updatedAt: record.updatedAt, headerAad });
    entriesBytes = await cascadeDecrypt(
      base64UrlToBytes(record.vault.ciphertext),
      dekKeys.keyXChaCha,
      dekKeys.keyAes,
      base64UrlToBytes(record.vault.nonceXChaCha),
      base64UrlToBytes(record.vault.ivAesGcm),
      vaultAad
    );
    const entries = JSON.parse(textDecoder.decode(entriesBytes));
    return { entries, dekBytes, identityPrivate };
  } finally {
    zeroize(
      kek.keyXChaCha,
      kek.keyAes,
      wrappedBytes,
      dekKeys?.keyXChaCha,
      dekKeys?.keyAes,
      entriesBytes
    );
  }
}

/**
 * Legacy v1 decrypt helper.
 * Fixes the original hardcoded PBKDF2_ITERATIONS bug by reading record.iterations.
 */
export async function decryptVaultV1(v1Record, masterPassword) {
  if (!v1Record || !v1Record.salt || !v1Record.iv || !v1Record.data) {
    throw new Error("Invalid KeyLight v1 vault record");
  }
  const iterations = Number(v1Record.iterations) || 150000;
  const saltBytes = base64ToBytes(v1Record.salt);
  const ivBytes = base64ToBytes(v1Record.iv);
  const cipherBytes = base64ToBytes(v1Record.data);

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    utf8(masterPassword),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const key = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: ivBytes },
    key,
    cipherBytes
  );
  const parsed = JSON.parse(textDecoder.decode(plaintext));
  return Array.isArray(parsed) ? parsed : [];
}

/**
 * Atomic-safe v1 -> v2 migration with full in-memory read-back verification.
 */
export async function migrateV1ToV2(v1Record, masterPassword, options = {}) {
  const entries = await decryptVaultV1(v1Record, masterPassword);
  const created = await createVaultV2(masterPassword, entries, options);

  const serialized = JSON.stringify(created.record);
  const reparsed = JSON.parse(serialized);
  const verified = await unlockVaultV2(reparsed, masterPassword);
  zeroize(verified.dekBytes);

  if (JSON.stringify(verified.entries) !== JSON.stringify(entries)) {
    zeroize(created.dekBytes);
    throw new Error("v1->v2 migration verification mismatch");
  }

  return {
    record: created.record,
    serialized,
    entries,
    dekBytes: created.dekBytes,
    identityPrivate: created.identityPrivate,
  };
}
