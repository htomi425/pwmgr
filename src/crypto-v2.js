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

export const KDF_BOUNDS = Object.freeze({
  argon2id: Object.freeze({
    version: 19,
    minMemoryKiB: 19456, // 19 MiB (OWASP minimum)
    maxMemoryKiB: 262144, // 256 MiB
    minIterations: 2,
    maxIterations: 16,
    minParallelism: 1,
    maxParallelism: 8,
    hashLen: 64,
    minSaltBytes: 16,
    maxSaltBytes: 64,
  }),
  pbkdf2: Object.freeze({
    hash: "SHA-512",
    minIterations: 210000, // OWASP PBKDF2-HMAC-SHA512 minimum
    maxIterations: 5000000,
    hashLen: 64,
    minSaltBytes: 16,
    maxSaltBytes: 64,
  }),
  minHkdfSaltBytes: 16,
  maxHkdfSaltBytes: 64,
});

export const V1_MAX_ITERATIONS = 5000000;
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

function assertStrongMasterPassword(password) {
  const normalized = normalizePassword(password);
  if ([...normalized].length < MIN_MASTER_PASSWORD_LENGTH) {
    throw new Error(
      `Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters`
    );
  }
  return normalized;
}

function isIntInRange(value, min, max) {
  return Number.isInteger(value) && value >= min && value <= max;
}

function decodeBase64UrlInRange(input, minBytes, maxBytes, label) {
  const bytes = base64UrlToBytes(input);
  if (bytes.byteLength < minBytes || bytes.byteLength > maxBytes) {
    throw new RangeError(
      `${label} length ${bytes.byteLength} out of range [${minBytes}, ${maxBytes}]`
    );
  }
  return bytes;
}

/**
 * Validates KDF parameters and salt lengths strictly before running Argon2id/PBKDF2
 * (KDF executes before AEAD verification, so unbounded values allow OOM/hang DoS).
 */
export function validateKdfSpec(kdfSpec, { requireSalts = true } = {}) {
  if (!kdfSpec || typeof kdfSpec !== "object") {
    throw new Error("Invalid KDF specification");
  }
  const a = kdfSpec.argon2id;
  const p = kdfSpec.pbkdf2;
  const ab = KDF_BOUNDS.argon2id;
  const pb = KDF_BOUNDS.pbkdf2;

  if (!a || typeof a !== "object") {
    throw new Error("Missing Argon2id KDF parameters");
  }
  if (a.version !== ab.version) {
    throw new RangeError(`Unsupported Argon2id version: ${a.version}`);
  }
  if (!isIntInRange(a.memoryKiB, ab.minMemoryKiB, ab.maxMemoryKiB)) {
    throw new RangeError(
      `Argon2id memoryKiB ${a.memoryKiB} out of range [${ab.minMemoryKiB}, ${ab.maxMemoryKiB}]`
    );
  }
  if (!isIntInRange(a.iterations, ab.minIterations, ab.maxIterations)) {
    throw new RangeError(
      `Argon2id iterations ${a.iterations} out of range [${ab.minIterations}, ${ab.maxIterations}]`
    );
  }
  if (!isIntInRange(a.parallelism, ab.minParallelism, ab.maxParallelism)) {
    throw new RangeError(
      `Argon2id parallelism ${a.parallelism} out of range [${ab.minParallelism}, ${ab.maxParallelism}]`
    );
  }
  if (a.hashLen !== ab.hashLen) {
    throw new RangeError(`Argon2id hashLen must be ${ab.hashLen}`);
  }

  if (!p || typeof p !== "object") {
    throw new Error("Missing PBKDF2 KDF parameters");
  }
  if (p.hash !== pb.hash) {
    throw new RangeError(`Unsupported PBKDF2 hash: ${p.hash}`);
  }
  if (!isIntInRange(p.iterations, pb.minIterations, pb.maxIterations)) {
    throw new RangeError(
      `PBKDF2 iterations ${p.iterations} out of range [${pb.minIterations}, ${pb.maxIterations}]`
    );
  }
  if (p.hashLen !== pb.hashLen) {
    throw new RangeError(`PBKDF2 hashLen must be ${pb.hashLen}`);
  }

  if (!requireSalts) {
    return null;
  }

  const argonSalt = decodeBase64UrlInRange(
    a.salt,
    ab.minSaltBytes,
    ab.maxSaltBytes,
    "Argon2id salt"
  );
  const pbkdf2Salt = decodeBase64UrlInRange(
    p.salt,
    pb.minSaltBytes,
    pb.maxSaltBytes,
    "PBKDF2 salt"
  );
  const hkdfSalt = decodeBase64UrlInRange(
    kdfSpec.hkdfSalt,
    KDF_BOUNDS.minHkdfSaltBytes,
    KDF_BOUNDS.maxHkdfSaltBytes,
    "HKDF salt"
  );
  return { argonSalt, pbkdf2Salt, hkdfSalt };
}

function resolveKdfOptions(options = {}) {
  const a = options.argon2id ?? {};
  const p = options.pbkdf2 ?? {};
  const resolved = {
    argon2id: {
      version: a.version ?? DEFAULT_KDF_CONFIG.argon2id.version,
      memoryKiB: a.memoryKiB ?? DEFAULT_KDF_CONFIG.argon2id.memoryKiB,
      iterations: a.iterations ?? DEFAULT_KDF_CONFIG.argon2id.iterations,
      parallelism: a.parallelism ?? DEFAULT_KDF_CONFIG.argon2id.parallelism,
      hashLen: a.hashLen ?? DEFAULT_KDF_CONFIG.argon2id.hashLen,
    },
    pbkdf2: {
      hash: p.hash ?? DEFAULT_KDF_CONFIG.pbkdf2.hash,
      iterations: p.iterations ?? DEFAULT_KDF_CONFIG.pbkdf2.iterations,
      hashLen: p.hashLen ?? DEFAULT_KDF_CONFIG.pbkdf2.hashLen,
    },
  };
  validateKdfSpec(resolved, { requireSalts: false });
  return resolved;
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
  const { argonSalt, pbkdf2Salt, hkdfSalt } = validateKdfSpec(kdfSpec, {
    requireSalts: true,
  });
  const normalized = normalizePassword(masterPassword);
  const passwordBytes = utf8(normalized);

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

function isValidKeySlot(slot) {
  if (!slot || typeof slot !== "object") return false;
  if (typeof slot.slotId !== "string" || slot.slotId.length === 0) return false;
  if (
    typeof slot.nonceXChaCha !== "string" ||
    slot.nonceXChaCha.length === 0 ||
    typeof slot.ivAesGcm !== "string" ||
    slot.ivAesGcm.length === 0 ||
    typeof slot.ciphertext !== "string" ||
    slot.ciphertext.length === 0
  ) {
    return false;
  }
  if (slot.type === "password") {
    return true;
  }
  if (slot.type === "hybrid-kem") {
    return (
      typeof slot.mlKem1024Ciphertext === "string" &&
      slot.mlKem1024Ciphertext.length > 0 &&
      typeof slot.x448EphemeralPublicKey === "string" &&
      slot.x448EphemeralPublicKey.length > 0 &&
      typeof slot.hkdfSalt === "string" &&
      slot.hkdfSalt.length > 0
    );
  }
  return false;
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
  try {
    validateKdfSpec(record.kdf, { requireSalts: true });
  } catch {
    return false;
  }
  if (!record.identity?.mlKem1024PublicKey || !record.identity?.x448PublicKey) {
    return false;
  }
  if (!Array.isArray(record.keySlots) || record.keySlots.length === 0) return false;
  if (!record.keySlots.every(isValidKeySlot)) return false;
  if (!record.vault?.nonceXChaCha || !record.vault?.ivAesGcm || !record.vault?.ciphertext) {
    return false;
  }
  return true;
}

export async function createVaultV2(masterPassword, entries = [], options = {}) {
  assertStrongMasterPassword(masterPassword);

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
  const pwSlots = record.keySlots.filter((s) => s.type === "password");
  if (pwSlots.length === 0) {
    throw new Error("No password key slot found in vault");
  }

  const headerAad = headerAadFromRecord(record);
  const kekPw = await derivePasswordKek(masterPassword, record.kdf);

  let wrappedBytes = null;
  let wrapped = null;
  let dekBytes = null;
  let dekKeys = null;
  let entriesBytes = null;
  let lastError = null;
  try {
    for (const pwSlot of pwSlots) {
      const pwAad = buildPasswordSlotAad({ slotId: pwSlot.slotId, headerAad });
      try {
        wrappedBytes = await cascadeDecrypt(
          base64UrlToBytes(pwSlot.ciphertext),
          kekPw.keyXChaCha,
          kekPw.keyAes,
          base64UrlToBytes(pwSlot.nonceXChaCha),
          base64UrlToBytes(pwSlot.ivAesGcm),
          pwAad
        );
        wrapped = JSON.parse(textDecoder.decode(wrappedBytes));
        break;
      } catch (err) {
        zeroize(wrappedBytes);
        wrappedBytes = null;
        wrapped = null;
        lastError = err;
      }
    }

    if (!wrapped) {
      throw lastError ?? new Error("Failed to unlock any password key slot");
    }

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
  assertStrongMasterPassword(newMasterPassword);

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
  if (!validateVaultV2Structure(record)) {
    throw new Error("Invalid KeyLight v2 vault structure");
  }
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
    if (!Array.isArray(entries)) {
      throw new Error("Decrypted vault entries payload is not an array");
    }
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
 * Fixes the original hardcoded PBKDF2_ITERATIONS bug by reading record.iterations,
 * bounds iterations to prevent DoS hangs, and rejects non-array plaintext payloads.
 */
export async function decryptVaultV1(v1Record, masterPassword) {
  if (!v1Record || !v1Record.salt || !v1Record.iv || !v1Record.data) {
    throw new Error("Invalid KeyLight v1 vault record");
  }
  const iterations =
    v1Record.iterations === undefined || v1Record.iterations === null
      ? 150000
      : Number(v1Record.iterations);
  if (!isIntInRange(iterations, 1, V1_MAX_ITERATIONS)) {
    throw new RangeError(
      `Invalid KeyLight v1 PBKDF2 iterations: ${v1Record.iterations} (must be integer in [1, ${V1_MAX_ITERATIONS}])`
    );
  }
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
  if (!Array.isArray(parsed)) {
    throw new Error("Decrypted KeyLight v1 vault payload is not an array");
  }
  return parsed;
}

/**
 * Atomic-safe v1 -> v2 migration with full in-memory read-back verification.
 * Pass `options.newMasterPassword` to decrypt a legacy (< 12 char) v1 vault
 * while enforcing the v2 minimum password length on the migrated vault.
 */
export async function migrateV1ToV2(v1Record, masterPassword, options = {}) {
  const { newMasterPassword, ...createOptions } = options;
  const targetPassword = newMasterPassword !== undefined ? newMasterPassword : masterPassword;
  const entries = await decryptVaultV1(v1Record, masterPassword);
  const created = await createVaultV2(targetPassword, entries, createOptions);

  const serialized = JSON.stringify(created.record);
  const reparsed = JSON.parse(serialized);
  const verified = await unlockVaultV2(reparsed, targetPassword);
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
