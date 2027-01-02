import test from "node:test";
import assert from "node:assert/strict";
import {
  u32be,
  utf8,
  lp,
  concatBytes,
  buildHeaderAad,
  buildRecoveryHeaderAad,
  buildPasswordSlotAad,
  buildHybridKemSlotAad,
  buildVaultAad,
} from "../src/aad.js";

function sampleHeaderArgs(overrides = {}) {
  return {
    format: "keylight-vault",
    version: 2,
    vaultIdBytes: new Uint8Array(16).fill(1),
    crypto: {
      kdf: "argon2id+pbkdf2-sha512+hkdf-sha512",
      aead: "xchacha20-poly1305+aes-256-gcm",
      kem: "ml-kem-1024+x448+hkdf-sha512",
    },
    kdf: {
      argon2id: { version: 19, memoryKiB: 65536, iterations: 3, parallelism: 1, hashLen: 64 },
      pbkdf2: { hash: "SHA-512", iterations: 600000, hashLen: 64 },
    },
    argon2SaltBytes: new Uint8Array(32).fill(2),
    pbkdf2SaltBytes: new Uint8Array(32).fill(3),
    hkdfSaltBytes: new Uint8Array(32).fill(4),
    mlKem1024PublicKeyBytes: new Uint8Array(1568).fill(5),
    x448PublicKeyBytes: new Uint8Array(56).fill(6),
    ...overrides,
  };
}

test("u32be encodes big-endian uint32", () => {
  assert.deepEqual(u32be(0), new Uint8Array([0, 0, 0, 0]));
  assert.deepEqual(u32be(0x01020304), new Uint8Array([1, 2, 3, 4]));
  assert.throws(() => u32be(-1), RangeError);
});

test("lp prefixes exact byte length", () => {
  const payload = utf8("keylight");
  const framed = lp(payload);
  assert.equal(framed.byteLength, 4 + payload.byteLength);
  assert.deepEqual(framed.slice(0, 4), new Uint8Array([0, 0, 0, 8]));
  assert.deepEqual(framed.slice(4), payload);
});

test("buildHeaderAad is deterministic and sensitive to any parameter change", () => {
  const base = buildHeaderAad(sampleHeaderArgs());
  const again = buildHeaderAad(sampleHeaderArgs());
  assert.deepEqual(base, again);

  const alteredVersion = buildHeaderAad(sampleHeaderArgs({ version: 1 }));
  assert.notDeepEqual(base, alteredVersion);

  const alteredSalt = buildHeaderAad(
    sampleHeaderArgs({ argon2SaltBytes: new Uint8Array(32).fill(9) })
  );
  assert.notDeepEqual(base, alteredSalt);
});

test("slot and vault AADs are domain-separated", () => {
  const headerAad = buildHeaderAad(sampleHeaderArgs());
  const recoveryHeaderAad = buildRecoveryHeaderAad(sampleHeaderArgs());
  const pw = buildPasswordSlotAad({ slotId: "s1", headerAad });
  const kem = buildHybridKemSlotAad({
    slotId: "s1",
    mlKem1024CiphertextBytes: new Uint8Array(1568).fill(7),
    x448EphemeralPublicKeyBytes: new Uint8Array(56).fill(8),
    slotHkdfSaltBytes: new Uint8Array(32).fill(9),
    recoveryHeaderAad,
  });
  const vault = buildVaultAad({ updatedAt: "2027-01-02T00:00:00.000Z", headerAad });

  assert.notDeepEqual(pw, kem);
  assert.notDeepEqual(pw, vault);
  assert.notDeepEqual(kem, vault);
  assert.ok(concatBytes(new Uint8Array(0), headerAad).byteLength === headerAad.byteLength);
});
