import test from "node:test";
import assert from "node:assert/strict";
import {
  KDF_BOUNDS,
  MIN_MASTER_PASSWORD_LENGTH,
  V1_MAX_ITERATIONS,
  createVaultV2,
  unlockVaultV2,
  updateVaultEntriesV2,
  changeMasterPasswordV2,
  addHybridKemRecoverySlotV2,
  unlockVaultWithRecoveryKeyV2,
  decryptVaultV1,
  migrateV1ToV2,
  validateKdfSpec,
  validateVaultV2Structure,
  zeroize,
} from "../src/crypto-v2.js";

const FAST_KDF = {
  argon2id: {
    memoryKiB: KDF_BOUNDS.argon2id.minMemoryKiB,
    iterations: KDF_BOUNDS.argon2id.minIterations,
    parallelism: KDF_BOUNDS.argon2id.minParallelism,
  },
  pbkdf2: {
    iterations: KDF_BOUNDS.pbkdf2.minIterations,
  },
};

const SAMPLE_ENTRIES = [
  {
    id: "entry-1",
    title: "GitHub",
    category: "仕事",
    url: "https://github.com",
    username: "user@example.com",
    password: "Correct-Horse-Battery-Staple-2027!",
    note: "2FA enabled",
    updatedAt: "2027-01-02T00:00:00.000Z",
  },
];

async function createLegacyV1(payload, masterPassword, iterations = 12345) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const km = await crypto.subtle.importKey("raw", enc.encode(masterPassword), "PBKDF2", false, [
    "deriveKey",
  ]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    km,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(payload)))
  );
  const toB64 = (u8) => Buffer.from(u8).toString("base64");
  return {
    version: 1,
    iterations,
    salt: toB64(salt),
    iv: toB64(iv),
    data: toB64(ct),
    updatedAt: "2027-01-01T00:00:00.000Z",
  };
}

test("createVaultV2 and unlockVaultV2 round-trip", async () => {
  const created = await createVaultV2("my-strong-passphrase-123", SAMPLE_ENTRIES, {
    kdf: FAST_KDF,
  });
  const unlocked = await unlockVaultV2(created.record, "my-strong-passphrase-123");
  assert.deepEqual(unlocked.entries, SAMPLE_ENTRIES);
  zeroize(created.dekBytes, unlocked.dekBytes);

  await assert.rejects(() => unlockVaultV2(created.record, "wrong-passphrase-123"));
});

test("createVaultV2 and changeMasterPasswordV2 reject weak passwords", async () => {
  const shortPw = "a".repeat(MIN_MASTER_PASSWORD_LENGTH - 1);
  await assert.rejects(
    () => createVaultV2(shortPw, SAMPLE_ENTRIES, { kdf: FAST_KDF }),
    /at least 12 characters/
  );

  const created = await createVaultV2("my-strong-passphrase-123", SAMPLE_ENTRIES, {
    kdf: FAST_KDF,
  });
  await assert.rejects(
    () =>
      changeMasterPasswordV2(created.record, created.dekBytes, created.identityPrivate, shortPw, {
        kdf: FAST_KDF,
      }),
    /at least 12 characters/
  );
  zeroize(created.dekBytes);
});

test("KDF bounds reject out-of-range parameters on generation and validation", async () => {
  const tooLowMemory = {
    argon2id: { memoryKiB: 1024, iterations: 2, parallelism: 1 },
    pbkdf2: { iterations: 210000 },
  };
  await assert.rejects(
    () => createVaultV2("my-strong-passphrase-123", SAMPLE_ENTRIES, { kdf: tooLowMemory }),
    /memoryKiB/
  );

  const tooLowPbkdf = {
    argon2id: { memoryKiB: 19456, iterations: 2, parallelism: 1 },
    pbkdf2: { iterations: 1000 },
  };
  await assert.rejects(
    () => createVaultV2("my-strong-passphrase-123", SAMPLE_ENTRIES, { kdf: tooLowPbkdf }),
    /PBKDF2 iterations/
  );

  const created = await createVaultV2("my-strong-passphrase-123", SAMPLE_ENTRIES, {
    kdf: FAST_KDF,
  });

  const oomRecord = structuredClone(created.record);
  oomRecord.kdf.argon2id.memoryKiB = KDF_BOUNDS.argon2id.maxMemoryKiB + 1;
  assert.equal(validateVaultV2Structure(oomRecord), false);
  await assert.rejects(() => unlockVaultV2(oomRecord, "my-strong-passphrase-123"));

  const hangPbkdfRecord = structuredClone(created.record);
  hangPbkdfRecord.kdf.pbkdf2.iterations = KDF_BOUNDS.pbkdf2.maxIterations + 1;
  assert.equal(validateVaultV2Structure(hangPbkdfRecord), false);
  assert.throws(() => validateKdfSpec(hangPbkdfRecord.kdf), /PBKDF2 iterations/);

  const badSaltRecord = structuredClone(created.record);
  badSaltRecord.kdf.argon2id.salt = Buffer.alloc(8, 1).toString("base64url");
  assert.equal(validateVaultV2Structure(badSaltRecord), false);
  assert.throws(() => validateKdfSpec(badSaltRecord.kdf), /Argon2id salt length/);

  const badParallelismRecord = structuredClone(created.record);
  badParallelismRecord.kdf.argon2id.parallelism = KDF_BOUNDS.argon2id.maxParallelism + 1;
  assert.equal(validateVaultV2Structure(badParallelismRecord), false);

  const badHashLenRecord = structuredClone(created.record);
  badHashLenRecord.kdf.argon2id.hashLen = 32;
  assert.equal(validateVaultV2Structure(badHashLenRecord), false);

  zeroize(created.dekBytes);
});

test("tampering with AAD-protected metadata fails decryption", async () => {
  const created = await createVaultV2("my-strong-passphrase-123", SAMPLE_ENTRIES, {
    kdf: FAST_KDF,
  });
  const tamperedUpdatedAt = { ...created.record, updatedAt: "2099-01-01T00:00:00.000Z" };
  await assert.rejects(() => unlockVaultV2(tamperedUpdatedAt, "my-strong-passphrase-123"));

  const tamperedPbkdf = structuredClone(created.record);
  tamperedPbkdf.kdf.pbkdf2.iterations += 1;
  await assert.rejects(() => unlockVaultV2(tamperedPbkdf, "my-strong-passphrase-123"));
  zeroize(created.dekBytes);
});

test("unlockVaultV2 tries all password slots if a fake slot is prepended", async () => {
  const created = await createVaultV2("my-strong-passphrase-123", SAMPLE_ENTRIES, {
    kdf: FAST_KDF,
  });
  const fakeSlot = {
    slotId: "pw-fake-front",
    type: "password",
    nonceXChaCha: Buffer.alloc(24, 9).toString("base64url"),
    ivAesGcm: Buffer.alloc(12, 9).toString("base64url"),
    ciphertext: Buffer.alloc(64, 9).toString("base64url"),
  };
  const poisonedRecord = {
    ...created.record,
    keySlots: [fakeSlot, ...created.record.keySlots],
  };
  const unlocked = await unlockVaultV2(poisonedRecord, "my-strong-passphrase-123");
  assert.deepEqual(unlocked.entries, SAMPLE_ENTRIES);
  zeroize(created.dekBytes, unlocked.dekBytes);
});

test("updateVaultEntriesV2 and changeMasterPasswordV2 preserve entries", async () => {
  const created = await createVaultV2("old-passphrase-12345", SAMPLE_ENTRIES, {
    kdf: FAST_KDF,
  });
  const updatedEntries = [
    ...SAMPLE_ENTRIES,
    { ...SAMPLE_ENTRIES[0], id: "entry-2", title: "Example" },
  ];
  const updatedRecord = await updateVaultEntriesV2(
    created.record,
    created.dekBytes,
    updatedEntries
  );
  const rotatedRecord = await changeMasterPasswordV2(
    updatedRecord,
    created.dekBytes,
    created.identityPrivate,
    "new-passphrase-67890",
    { kdf: FAST_KDF }
  );

  await assert.rejects(() => unlockVaultV2(rotatedRecord, "old-passphrase-12345"));
  const unlocked = await unlockVaultV2(rotatedRecord, "new-passphrase-67890");
  assert.deepEqual(unlocked.entries, updatedEntries);
  zeroize(created.dekBytes, unlocked.dekBytes);
});

test("hybrid KEM recovery slot remains valid after password change and preserves identityPrivate", async () => {
  const created = await createVaultV2("master-passphrase-12345", SAMPLE_ENTRIES, {
    kdf: FAST_KDF,
  });
  const { record, recoveryKeyBundle } = await addHybridKemRecoverySlotV2(
    created.record,
    created.dekBytes,
    created.identityPrivate
  );

  const rotatedRecord = await changeMasterPasswordV2(
    record,
    created.dekBytes,
    created.identityPrivate,
    "rotated-passphrase-67890",
    { kdf: FAST_KDF }
  );

  const recovered = await unlockVaultWithRecoveryKeyV2(rotatedRecord, recoveryKeyBundle);
  assert.deepEqual(recovered.entries, SAMPLE_ENTRIES);
  assert.deepEqual(recovered.identityPrivate, created.identityPrivate);

  const resetAfterRecovery = await changeMasterPasswordV2(
    rotatedRecord,
    recovered.dekBytes,
    recovered.identityPrivate,
    "post-recovery-passphrase-99999",
    { kdf: FAST_KDF }
  );
  const unlockedAfterReset = await unlockVaultV2(
    resetAfterRecovery,
    "post-recovery-passphrase-99999"
  );
  assert.deepEqual(unlockedAfterReset.entries, SAMPLE_ENTRIES);
  assert.deepEqual(unlockedAfterReset.identityPrivate, created.identityPrivate);
  zeroize(created.dekBytes, recovered.dekBytes, unlockedAfterReset.dekBytes);
});

test("addHybridKemRecoverySlotV2 rejects password slotId collisions", async () => {
  const created = await createVaultV2("master-passphrase-12345", SAMPLE_ENTRIES, {
    kdf: FAST_KDF,
  });
  await assert.rejects(
    () =>
      addHybridKemRecoverySlotV2(
        created.record,
        created.dekBytes,
        created.identityPrivate,
        "pw-default"
      ),
    /conflicts with an existing password slot/
  );
  zeroize(created.dekBytes);
});

test("changeMasterPasswordV2 rejects missing identityPrivate", async () => {
  const created = await createVaultV2("master-passphrase-12345", SAMPLE_ENTRIES, {
    kdf: FAST_KDF,
  });
  await assert.rejects(
    () =>
      changeMasterPasswordV2(created.record, created.dekBytes, undefined, "new-pass-123456", {
        kdf: FAST_KDF,
      }),
    /Missing identityPrivate/
  );
  zeroize(created.dekBytes);
});

test("decryptVaultV1 rejects non-array plaintext and unbounded iterations", async () => {
  const nonArrayV1 = await createLegacyV1({ corrupt: true }, "legacy-pass-12345", 12345);
  await assert.rejects(
    () => decryptVaultV1(nonArrayV1, "legacy-pass-12345"),
    /not an array/
  );

  const tooHighIterV1 = { ...nonArrayV1, iterations: V1_MAX_ITERATIONS + 1 };
  await assert.rejects(
    () => decryptVaultV1(tooHighIterV1, "legacy-pass-12345"),
    /iterations/
  );

  const zeroIterV1 = { ...nonArrayV1, iterations: 0 };
  await assert.rejects(
    () => decryptVaultV1(zeroIterV1, "legacy-pass-12345"),
    /iterations/
  );
});

test("migrateV1ToV2 reads non-default v1 iterations and verifies round-trip", async () => {
  const v1 = await createLegacyV1(SAMPLE_ENTRIES, "legacy-pass-12345", 12345);
  const migrated = await migrateV1ToV2(v1, "legacy-pass-12345", { kdf: FAST_KDF });
  assert.equal(migrated.record.version, 2);
  assert.deepEqual(migrated.entries, SAMPLE_ENTRIES);

  const unlocked = await unlockVaultV2(JSON.parse(migrated.serialized), "legacy-pass-12345");
  assert.deepEqual(unlocked.entries, SAMPLE_ENTRIES);
  zeroize(migrated.dekBytes, unlocked.dekBytes);
});

test("migrateV1ToV2 migrates short legacy v1 password when newMasterPassword is provided", async () => {
  const v1 = await createLegacyV1(SAMPLE_ENTRIES, "short6", 1000);

  await assert.rejects(
    () => migrateV1ToV2(v1, "short6", { kdf: FAST_KDF }),
    /at least 12/i
  );

  await assert.rejects(
    () => migrateV1ToV2(v1, "short6", { kdf: FAST_KDF, newMasterPassword: "too-short" }),
    /at least 12/i
  );

  const newPass = "upgraded-v2-strong-passphrase";
  const migrated = await migrateV1ToV2(v1, "short6", {
    kdf: FAST_KDF,
    newMasterPassword: newPass,
  });
  assert.equal(migrated.record.version, 2);
  assert.deepEqual(migrated.entries, SAMPLE_ENTRIES);

  const unlocked = await unlockVaultV2(JSON.parse(migrated.serialized), newPass);
  assert.deepEqual(unlocked.entries, SAMPLE_ENTRIES);

  await assert.rejects(
    () => unlockVaultV2(JSON.parse(migrated.serialized), "short6")
  );
  zeroize(migrated.dekBytes, unlocked.dekBytes);
});
