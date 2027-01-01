import { test, assert } from "vite-plus/test";
import crypto from "node:crypto";
import {
	createV1KeyBackup,
	createV1MigrationRecoveryKey,
	decryptV1ClaimPinHash,
	deriveBackupFactorHash,
	encodeBackupMessagePack,
	keyBackupPrimitives,
	unwrapLifetimeV3ClaimWithSgxPrivateKey,
	unwrapV1ClaimWithSgxPrivateKey,
} from "./key_backup.ts";
import { inspectBackupBlob } from "./key_backup_blob.ts";
import {
	buildLifetimeBackupRequest,
	KeyBackupRestoreError,
	restoreLifetimeKeyBackup,
	restoreV1KeyBackup,
	secretCandidates,
	type KeyBackupRestoreService,
} from "./key_backup_restore.ts";

async function assertRejectsStage(
	promise: Promise<unknown>,
	stage: string,
): Promise<KeyBackupRestoreError> {
	try {
		await promise;
	} catch (error) {
		assert.ok(error instanceof KeyBackupRestoreError, "expected KeyBackupRestoreError");
		assert.equal((error as KeyBackupRestoreError).stage, stage);
		return error as KeyBackupRestoreError;
	}
	throw new Error("expected promise to reject");
}

test("inspectBackupBlob identifies MessagePack layouts without exposing values", async () => {
	const sgx = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
	const secret = Buffer.alloc(32, 7);
	const backup = await createV1KeyBackup({
		mid: "u-test-mid",
		pin: "test-only-pin",
		timestamp: 1_700_000_000_000,
		sgxPublicKeys: [sgx.publicKey],
		entries: [
			{ metadata: [1, 7], value: secret },
			{ metadata: [2], value: "test-only-pin" },
		],
	});
	const header = inspectBackupBlob(backup.header);
	assert.equal(header.format, "messagepack");
	assert.equal(header.kind, "v1-header-or-claim");
	assert.equal(header.version, 2);
	assert.ok(header.fields.some((f) => f.path === "2" && f.type === "binary" && f.length === 64));
	assert.ok(header.fields.some((f) => f.path === "4" && f.meaning?.includes("payload SHA-256")));
	const payload = inspectBackupBlob(backup.payload.toString("base64"));
	assert.equal(payload.format, "base64-messagepack");
	assert.equal(payload.kind, "v1-payload");
	assert.ok(payload.fields.some((f) => f.path === "1.0.1" && f.inferred));
	const binaryString = inspectBackupBlob(backup.payload.toString("binary"));
	assert.equal(binaryString.kind, "v1-payload");
	const rendered = JSON.stringify([header, payload]);
	assert.ok(!rendered.includes(secret.toString("base64")));
	assert.ok(!rendered.includes("test-only-pin"));
	backup.seed.fill(0);
});

test("inspectBackupBlob distinguishes JSON, Thrift Compact, Protobuf, and unknown data", () => {
	const json = inspectBackupBlob(JSON.stringify({ version: 1, items: [1, 2] }));
	assert.equal(json.format, "json");
	assert.ok(json.fields.some((f) => f.path === "0.version" || f.path === "version"));
	// Thrift Compact: field 1 binary "ab", field 2 i32 300, STOP.
	const thrift = inspectBackupBlob(Buffer.from([0x18, 2, 0x61, 0x62, 0x15, 0xd8, 0x04, 0x00]));
	assert.equal(thrift.format, "thrift-compact");
	assert.deepEqual(
		thrift.fields.map((f) => [f.index, f.type, f.length]),
		[
			[1, "binary", 2],
			[2, "integer", undefined],
		],
	);
	// Protobuf: field 1 varint 150, field 2 length-delimited "abc".
	const protobuf = inspectBackupBlob(Buffer.from([0x08, 0x96, 0x01, 0x12, 3, 0x61, 0x62, 0x63]));
	assert.equal(protobuf.format, "protobuf");
	assert.deepEqual(
		protobuf.fields.map((f) => f.index),
		[1, 2],
	);
	const unknown = inspectBackupBlob(Buffer.from([0xc1, 0xc1, 0xc1]));
	assert.equal(unknown.format, "unknown");
	assert.ok(unknown.error);
	const extra = inspectBackupBlob(encodeBackupMessagePack([1, Buffer.alloc(16), Buffer.alloc(4)]));
	assert.equal(extra.kind, "unknown");
});

test("secretCandidates orders the confirmed PIN form first and marks inferred forms", () => {
	const candidates = secretCandidates({ pin: "123456", password: "pw" });
	assert.deepEqual(
		candidates.map((c) => [c.label, c.inferred ?? false]),
		[
			["pin", false],
			["password:ARGON2_PASSWORD", true],
			["password:ARGON2_PIN", true],
			["pin:ARGON2_PASSWORD", true],
		],
	);
	assert.deepEqual(secretCandidates({}), []);
});

async function mockRestoreService() {
	const sgx = crypto.createECDH("prime256v1");
	sgx.generateKeys();
	const mid = "u-test-mid";
	const pin = "test-only-pin";
	const privateKey = Buffer.alloc(32, 9);
	const backup = await createV1KeyBackup({
		mid,
		pin,
		timestamp: 1_700_000_000_000,
		sgxPublicKeys: [sgx.getPublicKey(undefined, "uncompressed").subarray(1)],
		entries: [
			{ metadata: [1, 7], value: privateKey },
			{ metadata: [2], value: pin },
			{ metadata: [3, 1_700_000_000_000], value: Buffer.alloc(16, 3) },
			{ metadata: [99], value: Buffer.alloc(4, 1) },
		],
	});
	const expectedPinHash = await deriveBackupFactorHash(pin, mid, "ARGON2_PIN");
	let restoreCalls = 0;
	const service: KeyBackupRestoreService = {
		getE2EEKeyBackupInfo: async () => ({
			blobHeaderHash: backup.headerHash.toString("hex"),
			blobPayloadHash: backup.payloadHash.toString("hex"),
			missingKeyIds: [],
		}),
		getE2EEKeyBackupCertificates: async () => ({ urlHashList: ["hash-a"] }),
		restoreE2EEKeyBackup: async ({ request }) => {
			restoreCalls++;
			const claim = Buffer.from(request.restoreClaim, "binary");
			const claimSeed = unwrapV1ClaimWithSgxPrivateKey(claim, sgx.getPrivateKey());
			const pinHash = decryptV1ClaimPinHash(claim, claimSeed, mid);
			if (!pinHash.equals(expectedPinHash)) throw new Error("INVALID_PIN");
			return {
				recoveryKey: createV1MigrationRecoveryKey(claimSeed, backup.seed).toString("binary"),
				blobPayload: backup.payload.toString("binary"),
			};
		},
	};
	return {
		service,
		mid,
		pin,
		privateKey,
		sgxPublicKey: sgx.getPublicKey(undefined, "uncompressed").subarray(1),
		calls: () => restoreCalls,
		dispose: () => {
			backup.seed.fill(0);
			expectedPinHash.fill(0);
		},
	};
}

test("restoreV1KeyBackup imports keys through a mock SGX server", async () => {
	const mock = await mockRestoreService();
	try {
		const imported: { keyId: number; privateKey: Buffer }[] = [];
		let masterKey: Buffer | undefined;
		const result = await restoreV1KeyBackup(mock.service, {
			mid: mock.mid,
			pin: mock.pin,
			sgxPublicKeys: [mock.sgxPublicKey],
			importKey: async (key) => {
				imported.push({ keyId: key.keyId, privateKey: Buffer.from(key.privateKey) });
			},
			importMasterKey: async ({ key }) => {
				masterKey = Buffer.from(key);
			},
		});
		assert.deepEqual(result.importedKeyIds, [7]);
		assert.deepEqual(imported[0].privateKey, mock.privateKey);
		assert.deepEqual(masterKey, Buffer.alloc(16, 3));
		assert.equal(result.pinEntry, "matched");
		assert.deepEqual(result.unknownEntryTypes, [99]);
		assert.equal(result.recoveryKey.kind, "v1-recovery-key");
		assert.equal(result.blobPayload.kind, "v1-payload");
		assert.equal(mock.calls(), 1);
		assert.ok(!JSON.stringify(result).includes(mock.pin));
	} finally {
		mock.dispose();
	}
});

test(
	"restoreV1KeyBackup reports stages and only retries candidates when opted in",
	{ timeout: 30000 },
	async () => {
		const mock = await mockRestoreService();
		try {
			const noBackup: KeyBackupRestoreService = {
				...mock.service,
				getE2EEKeyBackupInfo: async () => ({ missingKeyIds: [7] }),
			};
			await assertRejectsStage(
				restoreV1KeyBackup(noBackup, {
					mid: mock.mid,
					pin: mock.pin,
					sgxPublicKeys: [mock.sgxPublicKey],
					importKey: async () => {},
				}),
				"info",
			);
			const noCerts = await assertRejectsStage(
				restoreV1KeyBackup(mock.service, {
					mid: mock.mid,
					pin: mock.pin,
					importKey: async () => {},
				}),
				"certificates",
			);
			assert.match(noCerts.message, /1 certificate url hash/);
			const wrongPin = await assertRejectsStage(
				restoreV1KeyBackup(mock.service, {
					mid: mock.mid,
					pin: "wrong-pin",
					password: "wrong-password",
					sgxPublicKeys: [mock.sgxPublicKey],
					importKey: async () => {},
				}),
				"restore",
			);
			assert.equal(wrongPin.attempts.length, 1);
			assert.equal(mock.calls(), 1);
			const retried = await assertRejectsStage(
				restoreV1KeyBackup(mock.service, {
					mid: mock.mid,
					pin: "wrong-pin",
					password: "wrong-password",
					sgxPublicKeys: [mock.sgxPublicKey],
					allowMultipleRestoreAttempts: true,
					importKey: async () => {},
				}),
				"restore",
			);
			assert.equal(retried.attempts.length, 4);
			assert.equal(mock.calls(), 5);
			assert.ok(!JSON.stringify(retried.attempts).includes("wrong-pin"));
		} finally {
			mock.dispose();
		}
	},
);

test("Lifetime backup request builds and restores through a mock claim transport", async () => {
	const sgx = crypto.createECDH("prime256v1");
	sgx.generateKeys();
	const sgxPublicKey = sgx.getPublicKey(undefined, "uncompressed").subarray(1);
	const mid = "u" + "m".repeat(32);
	const masterKey = Buffer.alloc(16, 5);
	const factorHash = Buffer.alloc(16, 6);
	const letterPrivate = Buffer.alloc(32, 1);
	const privateDer = Buffer.concat([
		Buffer.from("302e020100300506032b656e04220420", "hex"),
		letterPrivate,
	]);
	const letterPublic = Buffer.from(
		crypto
			.createPublicKey(crypto.createPrivateKey({ key: privateDer, format: "der", type: "pkcs8" }))
			.export({ format: "der", type: "spki" }),
	).subarray(-32);
	const request = buildLifetimeBackupRequest({
		mid,
		timestamp: 200,
		masterKeyTimestamp: 100,
		masterKey,
		factors: [{ type: 1, hash16: factorHash }],
		sgxPublicKeys: [sgxPublicKey],
		contents: [
			{
				keyId: 7,
				content: {
					type: 1,
					contentTimestamp: 200,
					masterKeyTimestamp: 100,
					privateKey: letterPrivate,
					publicKey: letterPublic,
				},
			},
			{
				content: {
					type: 2,
					contentTimestamp: 200,
					masterKeyTimestamp: 100,
					ifsKey: Buffer.alloc(32, 3),
				},
			},
		],
	});
	assert.equal(inspectBackupBlob(request.blobHeader).kind, "lifetime-v3-header");
	assert.deepEqual(request.payloadDataList[0].metadata, { e2ee: { e2EEPublicKeyId: 7 } });
	assert.deepEqual(request.payloadDataList[1].metadata, { singleValue: { type: 1 } });
	request.seed.fill(0);

	const imported: Buffer[] = [];
	let ifsKey: Buffer | undefined;
	const result = await restoreLifetimeKeyBackup({
		mid,
		factorType: 1,
		factorHash,
		sgxPublicKeys: [sgxPublicKey],
		sendClaim: async (claim) => {
			assert.equal(inspectBackupBlob(claim).kind, "lifetime-v3-claim");
			const claimSeed = unwrapLifetimeV3ClaimWithSgxPrivateKey(claim, sgx.getPrivateKey());
			const material = keyBackupPrimitives.hkdfSha256(
				claimSeed,
				Buffer.from(mid),
				"V2_RESTORE_SEED",
				28,
			);
			const ad = Buffer.concat([Buffer.from([2, 0]), Buffer.from([200, 0, 0, 0, 0, 0, 0, 0])]);
			const recoveryKey = encodeBackupMessagePack([
				2,
				200,
				keyBackupPrimitives.aesGcmEncrypt(
					material.subarray(0, 16),
					material.subarray(16),
					ad,
					masterKey,
				),
			]);
			return {
				recoveryKey,
				payloads: request.payloadDataList.map((item) => item.blobPayload),
			};
		},
		importKey: async ({ privateKey, publicKey }) => {
			assert.deepEqual(publicKey, letterPublic);
			imported.push(Buffer.from(privateKey));
		},
		importIfsKey: async (key) => {
			ifsKey = Buffer.from(key);
		},
	});
	assert.deepEqual(imported, [letterPrivate]);
	assert.deepEqual(ifsKey, Buffer.alloc(32, 3));
	assert.equal(result.ifsKeyImported, true);
	assert.equal(result.recoveryKey.kind, "lifetime-v2-recovery-key");
	assert.deepEqual(
		result.payloads.map((p) => p.kind),
		["lifetime-v2-payload", "lifetime-v2-payload"],
	);
});
