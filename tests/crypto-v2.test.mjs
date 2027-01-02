import test from "node:test";
import assert from "node:assert/strict";
import {
  createVaultV2,
  unlockVaultV2,
  updateVaultEntriesV2,
  changeMasterPasswordV2,
  addHybridKemRecoverySlotV2,
  unlockVaultWithRecoveryKeyV2,
  migrateV1ToV2,
  zeroize,
} from "../src/crypto-v2.js";

const FAST_KDF = {
  argon2id: { memoryKiB: 1024, iterations: 1, parallelism: 1 },
  pbkdf2: { iterations: 1000 },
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

async function createLegacyV1(entries, masterPassword, iterations = 12345) {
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
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(entries)))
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

test("migrateV1ToV2 reads non-default v1 iterations and verifies round-trip", async () => {
  const v1 = await createLegacyV1(SAMPLE_ENTRIES, "legacy-pass-12345", 12345);
  const migrated = await migrateV1ToV2(v1, "legacy-pass-12345", { kdf: FAST_KDF });
  assert.equal(migrated.record.version, 2);
  assert.deepEqual(migrated.entries, SAMPLE_ENTRIES);

  const unlocked = await unlockVaultV2(JSON.parse(migrated.serialized), "legacy-pass-12345");
  assert.deepEqual(unlocked.entries, SAMPLE_ENTRIES);
  zeroize(migrated.dekBytes, unlocked.dekBytes);
});
