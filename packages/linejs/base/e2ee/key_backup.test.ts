import { test, assert } from "vite-plus/test";

async function assertRejects(promise: Promise<unknown>, expected?: RegExp): Promise<void> {
	let error: unknown;
	try {
		await promise;
	} catch (caught) {
		error = caught;
	}
	assert.ok(error instanceof Error, "expected promise to reject with an Error");
	if (expected) assert.match(error.message, expected);
}
import crypto from "node:crypto";
import {
	createV1KeyBackup,
	decodeBackupMessagePack,
	createLifetimeV2Payload,
	createLifetimeV3Header,
	createLifetimeV3RestoreClaim,
	createV1RestoreClaim,
	decryptLifetimeV2Payload,
	decryptLifetimeV2RecoveryKey,
	decryptLifetimeV3ClaimFactorHash,
	decryptLifetimeV3HeaderSlot,
	decryptV1HeaderSeedWithShared,
	decryptV1RecoveryKey,
	decryptV1ClaimPinHash,
	decryptV1Payload,
	encodeBackupMessagePack,
	unwrapV1HeaderWithSgxPrivateKey,
	unwrapV1ClaimWithSgxPrivateKey,
	unwrapLifetimeV3HeaderWithSgxPrivateKey,
	unwrapLifetimeV3ClaimWithSgxPrivateKey,
	keyBackupPrimitives,
} from "./key_backup.ts";

test("backup MessagePack round-trips arrays, binary, strings, and safe integers", () => {
	const value = [
		1,
		-2,
		9_007_199_254_740_993n,
		"pin",
		Buffer.from([0, 255]),
		[true, null],
	] as const;
	const decoded = decodeBackupMessagePack(encodeBackupMessagePack(value as never));
	assert.deepEqual(decoded, [
		1,
		-2,
		9_007_199_254_740_993n,
		"pin",
		Buffer.from([0, 255]),
		[true, null],
	]);
	assert.throws(() => decodeBackupMessagePack(Buffer.from([0xc1])));
	assert.throws(() => decodeBackupMessagePack(Buffer.from([0xc4, 3, 1])));
	assert.throws(() => decodeBackupMessagePack(Buffer.from([1, 2])));
});

test("V1 restore claim recovers a payload seed locally", async () => {
	const sgx = crypto.createECDH("prime256v1");
	sgx.generateKeys();
	const mid = "u-test-mid";
	const claim = await createV1RestoreClaim({
		mid,
		timestamp: 11,
		pinHash: Buffer.alloc(16, 9),
		sgxPublicKeys: [sgx.getPublicKey(undefined, "uncompressed").subarray(1)],
	});
	const unwrapped = unwrapV1ClaimWithSgxPrivateKey(claim.claim, sgx.getPrivateKey());
	assert.deepEqual(decryptV1ClaimPinHash(claim.claim, unwrapped, mid), Buffer.alloc(16, 9));
	const seed = Buffer.alloc(16, 7);
	const material = keyBackupPrimitives.hkdfSha256(claim.seed, undefined, "RESTORE_SEED", 32);
	const recoveryKey = encodeBackupMessagePack([
		1,
		keyBackupPrimitives.aesCtr(material.subarray(0, 16), material.subarray(16), seed),
	]);
	assert.deepEqual(decryptV1RecoveryKey(recoveryKey, claim.seed), seed);
	assert.equal(unwrapped.length, 16);
});

test("Lifetime V2 payload round-trips LetterSealing and InitialFullSync content", () => {
	const masterKey = Buffer.alloc(16, 5);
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
	const letter = {
		type: 1 as const,
		contentTimestamp: 101,
		masterKeyTimestamp: 100,
		privateKey: letterPrivate,
		publicKey: letterPublic,
	};
	assert.deepEqual(
		decryptLifetimeV2Payload(createLifetimeV2Payload(masterKey, letter), masterKey),
		letter,
	);
	const ifs = {
		type: 2 as const,
		contentTimestamp: 102,
		masterKeyTimestamp: 100,
		ifsKey: Buffer.alloc(32, 3),
	};
	assert.deepEqual(
		decryptLifetimeV2Payload(createLifetimeV2Payload(masterKey, ifs), masterKey),
		ifs,
	);
	const tampered = createLifetimeV2Payload(masterKey, ifs);
	const decoded = decodeBackupMessagePack(tampered) as unknown[];
	(decoded[5] as Buffer)[0] ^= 1;
	assert.throws(() =>
		decryptLifetimeV2Payload(encodeBackupMessagePack(decoded as never), masterKey),
	);
});

test("Lifetime V3 slots and restore claims unwrap locally", () => {
	const sgx = crypto.createECDH("prime256v1");
	sgx.generateKeys();
	const mid = "u" + "m".repeat(32);
	const masterKey = Buffer.alloc(16, 8);
	const factorHash = Buffer.alloc(16, 6);
	const header = createLifetimeV3Header({
		mid,
		timestamp: 100,
		masterKeyTimestamp: 99,
		masterKey,
		factors: [{ type: 1, hash16: factorHash }],
		sgxPublicKeys: [sgx.getPublicKey(undefined, "uncompressed").subarray(1)],
	});
	const seed = unwrapLifetimeV3HeaderWithSgxPrivateKey(header.header, sgx.getPrivateKey());
	assert.deepEqual(decryptLifetimeV3HeaderSlot(header.header, seed, 0, factorHash), masterKey);
	const claim = createLifetimeV3RestoreClaim({
		mid,
		timestamp: 100,
		factorType: 1,
		factorHash,
		sgxPublicKeys: [sgx.getPublicKey(undefined, "uncompressed").subarray(1)],
	});
	assert.equal(unwrapLifetimeV3ClaimWithSgxPrivateKey(claim.claim, sgx.getPrivateKey()).length, 16);
	assert.deepEqual(
		decryptLifetimeV3ClaimFactorHash(
			claim.claim,
			unwrapLifetimeV3ClaimWithSgxPrivateKey(claim.claim, sgx.getPrivateKey()),
		),
		factorHash,
	);
	const rkey = keyBackupPrimitives.hkdfSha256(claim.seed, Buffer.from(mid), "V2_RESTORE_SEED", 28);
	const recovery = encodeBackupMessagePack([
		2,
		100,
		keyBackupPrimitives.aesGcmEncrypt(
			rkey.subarray(0, 16),
			rkey.subarray(16),
			Buffer.concat([Buffer.from([2, 0]), Buffer.from([100, 0, 0, 0, 0, 0, 0, 0])]),
			masterKey,
		),
	]);
	assert.deepEqual(decryptLifetimeV2RecoveryKey(recovery, claim.seed, mid), masterKey);
});

test("V1 backup wraps for SGX and decrypts payload entries", async () => {
	const sgx = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
	const rawPublic = sgx.publicKey;
	const result = await createV1KeyBackup({
		mid: "u-test-mid",
		pin: "test-only-pin",
		timestamp: 1_700_000_000_000,
		sgxPublicKeys: [rawPublic],
		entries: [
			{ metadata: [1, 7], value: Buffer.alloc(32, 7) },
			{ metadata: [2], value: "test-only-pin" },
			{ metadata: [3, 1_700_000_000_000], value: Buffer.alloc(16, 3) },
		],
	});
	const header = decodeBackupMessagePack(result.header) as unknown[];
	assert.equal(header[0], 2);
	assert.equal((header[2] as Buffer).length, 64);
	assert.equal((header[4] as Buffer).length, 32);
	assert.equal((header[4] as Buffer).equals(result.payloadHash), true);
	assert.equal(result.headerHash.length, 32);
	const shared = unwrapV1HeaderWithSgxPrivateKey(result.header, sgx.privateKey);
	assert.equal(shared.length, 32);
	assert.deepEqual(
		await decryptV1HeaderSeedWithShared(
			result.header,
			result.payload,
			"test-only-pin",
			"u-test-mid",
			shared,
		),
		result.seed,
	);
	await assertRejects(
		decryptV1HeaderSeedWithShared(result.header, result.payload, "wrong-pin", "u-test-mid", shared),
	);
	const plain = decryptV1Payload(result.payload, result.seed);
	assert.equal(plain.metadata.length, 3);
	assert.deepEqual(plain.values[0], Buffer.alloc(32, 7));
	assert.equal(plain.values[1], "test-only-pin");
	assert.deepEqual(plain.values[2], Buffer.alloc(16, 3));
	assert.throws(() => decryptV1Payload(result.payload, Buffer.alloc(16)));
	result.seed.fill(0);
});

test("SGX certificate input reports invalid certificate data clearly", async () => {
	await assertRejects(
		createV1KeyBackup({
			mid: "u-test-mid",
			pin: "test-only-pin",
			timestamp: 1,
			entries: [{ metadata: [1], value: Buffer.alloc(32) }],
			sgxPublicKeys: [Buffer.from("not a certificate")],
		}),
		/X.509 certificate/,
	);
});
